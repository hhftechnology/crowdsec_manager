package httpapi

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/hhftechnology/crowdsec-manager/internal/auth"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// Accounts answers setup, sign-in and who is signed in. A nil one answers that they are not built.
type Accounts struct {
	Auth  *auth.Service
	Setup *auth.Setup
}

// The answers of sign-in, in one place so that the words stay the same.
//
//nolint:gochecknoglobals // fixed texts, never changed
var (
	setupCode        = Problem{Code: "setup_code", Message: "This is not the code the server wrote to its log.", Fix: "Copy the newest code from the server's log. After a restart, or after reset-admin, only the new code works."}
	setupDone        = Problem{Code: "setup_done", Message: "An admin exists already.", Fix: "Sign in. Locked out? Run crowdsec-manager reset-admin on the server."}
	nameTaken        = Problem{Code: "name_taken", Message: "Someone else has this name already.", Fix: "Choose another name."}
	signInFailed     = Problem{Code: "sign_in_failed", Message: "The name or the password is wrong.", Fix: "Try again. Locked out? An admin can run crowdsec-manager reset-admin on the server."}
	tooManyTries     = Problem{Code: "too_many_tries", Message: "Too many tries failed.", Fix: "Wait, then try again. The answer says how long."}
	busy             = Problem{Code: "busy", Message: "Too many sign-ins at once.", Fix: "Try again in a moment."}
	changedMeanwhile = Problem{Code: "sign_in_again", Message: "The password changed while it was checked.", Fix: "Sign in again."}
	peopleOnly       = Problem{Code: "people_only", Message: "A token can't make another token.", Fix: "Sign in as a person to make one."}
	badToken         = Problem{Code: "invalid", Message: "A token needs a name of up to 100 characters and a role up to your own.", Fix: "Change it and try again."}
	noSuchToken      = Problem{Code: "no_such_token", Message: "There is no such token.", Fix: "It may have been deleted already. The list shows those that are left."}
	badLimit         = Problem{Code: "invalid", Message: "limit is not valid.", Fix: "Send a number from 1 to 200."}
	badCursor        = Problem{Code: "invalid", Message: "cursor is not valid.", Fix: "Pass back the next value of the previous page."}
	internalFail     = Problem{Code: "internal", Message: "Something went wrong inside CrowdSec Manager.", Fix: "The server's log says what."}
)

// Who tells the gate who sent r.
func (a *Accounts) Who(r *http.Request) (Person, bool) {
	p, ok := a.Auth.Who(r)
	return Person{ID: p.ID, Name: p.Name, Role: Role(p.Role), Token: p.Token}, ok
}

// GetSetup says whether the web app shows setup or sign-in.
func (a *Accounts) GetSetup(ctx context.Context, _ v1.GetSetupRequestObject) (v1.GetSetupResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	needed, err := a.Setup.Needed(ctx)
	if err != nil {
		return nil, failBecause(http.StatusInternalServerError, internalFail, err)
	}
	return v1.GetSetup200JSONResponse{Needed: needed}, nil
}

// SetUp makes the admin with the code from the log, and signs them in.
func (a *Accounts) SetUp(ctx context.Context, req v1.SetUpRequestObject) (v1.SetUpResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	r, ok := requestFrom(ctx)
	if !ok || req.Body == nil {
		return nil, Fail(http.StatusBadRequest, unreadable)
	}
	p, err := a.Setup.Use(ctx, req.Body.Code, text(req.Body.Name), text(req.Body.Password))
	if err != nil {
		return nil, accountError(err)
	}
	id, err := a.Auth.Start(ctx, p)
	if err != nil {
		return nil, accountError(err)
	}
	cookie := a.Auth.Cookie(r, id).String()
	return v1.SetUp201JSONResponse{Body: me(p), Headers: v1.SetUp201ResponseHeaders{SetCookie: &cookie}}, nil
}

// SignIn checks a name and a password, and starts a session.
func (a *Accounts) SignIn(ctx context.Context, req v1.SignInRequestObject) (v1.SignInResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	r, ok := requestFrom(ctx)
	if !ok || req.Body == nil {
		return nil, Fail(http.StatusBadRequest, unreadable)
	}
	in, err := a.Auth.SignInWith(ctx, a.Auth.Visitor(r), a.Auth.Device(r), req.Body.Name, text(req.Body.Password))
	if w, ok := errors.AsType[*auth.WaitError](err); ok {
		seconds := int(math.Ceil(w.Wait.Seconds()))
		return v1.SignIn429JSONResponse{Body: problem(tooManyTries), Headers: v1.SignIn429ResponseHeaders{RetryAfter: &seconds}}, nil
	}
	if err != nil {
		return nil, accountError(err)
	}
	// Both cookies go in their own headers; the generated answer would replace one with the other.
	setCookie(ctx, a.Auth.Cookie(r, in.Session))
	if in.Device != "" {
		setCookie(ctx, a.Auth.DeviceCookie(r, in.Device))
	}
	return v1.SignIn204Response{}, nil
}

// SignOut ends the session of this browser.
func (a *Accounts) SignOut(ctx context.Context, _ v1.SignOutRequestObject) (v1.SignOutResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	r, ok := requestFrom(ctx)
	if !ok {
		return nil, Fail(http.StatusBadRequest, unreadable)
	}
	if err := a.Auth.SignOut(ctx, r); err != nil {
		return nil, failBecause(http.StatusInternalServerError, internalFail, err)
	}
	cookie := a.Auth.EndCookie(r).String()
	return v1.SignOut204Response{Headers: v1.SignOut204ResponseHeaders{SetCookie: &cookie}}, nil
}

// GetMe says who is signed in.
func (a *Accounts) GetMe(ctx context.Context, _ v1.GetMeRequestObject) (v1.GetMeResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	p, ok := PersonFrom(ctx)
	if !ok {
		return nil, Fail(http.StatusUnauthorized, signIn)
	}
	return v1.GetMe200JSONResponse(me(auth.Person{Name: p.Name, Role: auth.Role(p.Role)})), nil
}

// accountError turns what accounts said into an answer. Details stay in the log.
func accountError(err error) error {
	switch {
	case errors.Is(err, auth.ErrSetupCode):
		return Fail(http.StatusForbidden, setupCode)
	case errors.Is(err, auth.ErrSetupDone):
		return Fail(http.StatusConflict, setupDone)
	case errors.Is(err, store.ErrNameTaken):
		return Fail(http.StatusConflict, nameTaken)
	case errors.Is(err, auth.ErrSignInFailed):
		return Fail(http.StatusUnauthorized, signInFailed)
	case errors.Is(err, auth.ErrBusy):
		return Fail(http.StatusServiceUnavailable, busy)
	case errors.Is(err, store.ErrPasswordChanged):
		return Fail(http.StatusConflict, changedMeanwhile)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return failBecause(http.StatusServiceUnavailable, busy, err)
	}
	for _, invalid := range []error{auth.ErrShortPassword, auth.ErrLongPassword, auth.ErrNoName, auth.ErrLongName} {
		if errors.Is(err, invalid) {
			return Fail(http.StatusUnprocessableEntity, Problem{Code: "invalid", Message: capital(invalid.Error()) + ".", Fix: "Change it and try again."})
		}
	}
	return failBecause(http.StatusInternalServerError, internalFail, err)
}

func me(p auth.Person) v1.Me {
	return v1.Me{Name: p.Name, Role: map[auth.Role]v1.Role{auth.Viewer: v1.Viewer, auth.Operator: v1.Operator, auth.Admin: v1.Admin}[p.Role]}
}

func problem(p Problem) v1.Problem {
	fix := p.Fix
	return v1.Problem{Code: p.Code, Message: p.Message, Fix: &fix}
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func capital(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// ListTokens lists the tokens of programs, a page at a time.
func (a *Accounts) ListTokens(ctx context.Context, req v1.ListTokensRequestObject) (v1.ListTokensResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	var after int64
	if req.Params.Cursor != nil {
		c := *req.Params.Cursor
		n, err := strconv.ParseInt(c, 10, 64)
		if err != nil || n < 1 || c[0] == '+' {
			return nil, Fail(http.StatusBadRequest, badCursor)
		}
		after = n
	}
	limit := 50
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
		if limit < 1 || limit > 200 {
			return nil, Fail(http.StatusBadRequest, badLimit)
		}
	}
	tokens, more, err := a.Auth.Tokens(ctx, after, limit)
	if err != nil {
		return nil, failBecause(http.StatusInternalServerError, internalFail, err)
	}
	answer := v1.ListTokens200JSONResponse{Items: []v1.Token{}}
	for _, t := range tokens {
		answer.Items = append(answer.Items, token(t))
	}
	if more {
		next := strconv.FormatInt(tokens[len(tokens)-1].ID, 10)
		answer.Next = &next
	}
	return answer, nil
}

// MakeToken makes a token for a program and shows its secret this once.
func (a *Accounts) MakeToken(ctx context.Context, req v1.MakeTokenRequestObject) (v1.MakeTokenResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	p, ok := PersonFrom(ctx)
	if !ok || req.Body == nil {
		return nil, Fail(http.StatusBadRequest, unreadable)
	}
	if p.Token != 0 {
		return nil, Fail(http.StatusForbidden, peopleOnly)
	}
	role, ok := roles[req.Body.Role]
	if !ok {
		return nil, Fail(http.StatusUnprocessableEntity, badToken)
	}
	secret, t, err := a.Auth.MakeToken(ctx, auth.Person{ID: p.ID, Name: p.Name, Role: auth.Role(p.Role)}, req.Body.Name, role)
	if errors.Is(err, auth.ErrBadToken) {
		return nil, Fail(http.StatusUnprocessableEntity, badToken)
	}
	if err != nil {
		return nil, failBecause(http.StatusInternalServerError, internalFail, err)
	}
	return v1.MakeToken201JSONResponse{Secret: secret, Token: token(t)}, nil
}

// DeleteToken deletes a token.
func (a *Accounts) DeleteToken(ctx context.Context, req v1.DeleteTokenRequestObject) (v1.DeleteTokenResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	err := a.Auth.DeleteToken(ctx, req.Id)
	if errors.Is(err, store.ErrNoToken) {
		return v1.DeleteToken404JSONResponse(problem(noSuchToken)), nil
	}
	if err != nil {
		return nil, failBecause(http.StatusInternalServerError, internalFail, err)
	}
	return v1.DeleteToken204Response{}, nil
}

// GetMyAddress says which address the manager sees for the caller.
func (a *Accounts) GetMyAddress(ctx context.Context, _ v1.GetMyAddressRequestObject) (v1.GetMyAddressResponseObject, error) {
	if a == nil {
		return nil, later()
	}
	r, ok := requestFrom(ctx)
	if !ok {
		return nil, Fail(http.StatusBadRequest, unreadable)
	}
	return v1.GetMyAddress200JSONResponse{Address: a.Auth.Visitor(r).String()}, nil
}

//nolint:gochecknoglobals // a fixed table
var roles = map[v1.Role]auth.Role{v1.Viewer: auth.Viewer, v1.Operator: auth.Operator, v1.Admin: auth.Admin}

func token(t store.Token) v1.Token {
	out := v1.Token{Id: t.ID, Name: t.Name, Role: me(auth.Person{Role: auth.Role(t.Role)}).Role, MadeBy: t.By, Made: t.Made}
	if !t.Used.IsZero() {
		used := t.Used
		out.Used = &used
	}
	return out
}
