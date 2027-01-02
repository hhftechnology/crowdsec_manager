package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
)

// Problem is the only error format clients ever see.
type Problem struct {
	Code    string `json:"code"`          // stable, for programs
	Message string `json:"message"`       // plain words, for people
	Fix     string `json:"fix,omitempty"` // what to do next
}

// failure is what Fail returns. cause, when set, goes to the log and never to the caller.
type failure struct {
	status  int
	problem Problem
	cause   error
}

func (f *failure) Error() string {
	if f.cause != nil {
		return fmt.Sprintf("%d %s: %v", f.status, f.problem.Code, f.cause)
	}
	return fmt.Sprintf("%d %s", f.status, f.problem.Code)
}

func (f *failure) Unwrap() error { return f.cause }

// Fail is what a handler returns to answer with status and p. Any other error becomes
// 502 crowdsec_failed, and its text goes only to the log.
func Fail(status int, p Problem) error { return &failure{status: status, problem: p} }

// failBecause is Fail with a cause for the log.
func failBecause(status int, p Problem, cause error) error {
	return &failure{status: status, problem: p, cause: cause}
}

// The answers of the gate and of the generated code, in one place so that the words stay the same.
//
//nolint:gochecknoglobals // fixed texts, never changed
var (
	signIn       = Problem{Code: "sign_in", Message: "Sign in to continue.", Fix: "Sign in, or send a token of yours."}
	wrongRole    = Problem{Code: "role", Message: "Your role cannot do this.", Fix: "Ask an admin."}
	wrongOrigin  = Problem{Code: "wrong_origin", Message: "This request came from another site.", Fix: "Open CrowdSec Manager at its own address and try again there."}
	noSuchRoute  = Problem{Code: "no_such_route", Message: "This address does not exist.", Fix: "The API description lists the addresses."}
	unreadable   = Problem{Code: "body", Message: "The request could not be read.", Fix: "Send JSON as the API describes it."}
	tooLarge     = Problem{Code: "too_large", Message: "The request is larger than 1 MB.", Fix: "Send less at a time."}
	notJSON      = Problem{Code: "not_json", Message: "The request is not JSON.", Fix: "Send it with Content-Type: application/json."}
	crowdsecFail = Problem{Code: "crowdsec_failed", Message: "CrowdSec did not accept this.", Fix: "Open Health to see why."}
	notBuilt     = Problem{Code: "not_built", Message: "This part of CrowdSec Manager is not built yet.", Fix: "A later version has it."}
)

// badRequest answers what the generated code could not read: a value in the address or a header,
// or the body. The value itself is left out: it is whatever the caller sent.
func badRequest(w http.ResponseWriter, _ *http.Request, err error) {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		write(w, http.StatusRequestEntityTooLarge, tooLarge)
		return
	}
	if name := paramName(err); name != "" {
		write(w, http.StatusBadRequest, Problem{Code: "invalid", Message: fmt.Sprintf("%s is missing or not valid.", name), Fix: "Send it as the API describes it."})
		return
	}
	write(w, http.StatusBadRequest, unreadable)
}

// paramName is the name of the value that the generated code could not read, or "" for the body.
func paramName(err error) string {
	if e, ok := errors.AsType[*v1.InvalidParamFormatError](err); ok {
		return e.ParamName
	}
	if e, ok := errors.AsType[*v1.RequiredHeaderError](err); ok {
		return e.ParamName
	}
	if e, ok := errors.AsType[*v1.RequiredParamError](err); ok {
		return e.ParamName
	}
	if e, ok := errors.AsType[*v1.UnmarshalingParamError](err); ok {
		return e.ParamName
	}
	if e, ok := errors.AsType[*v1.TooManyValuesForParamError](err); ok {
		return e.ParamName
	}
	if e, ok := errors.AsType[*v1.UnescapedCookieParamError](err); ok {
		return e.ParamName
	}
	return ""
}

// answerError answers for an error that a handler returned.
func answerError(log *slog.Logger) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		f, ok := errors.AsType[*failure](err)
		if !ok {
			f = &failure{status: http.StatusBadGateway, problem: crowdsecFail, cause: err}
		}
		if f.cause != nil {
			// Details go to the log, not to the caller.
			log.ErrorContext(r.Context(), "request failed", "route", r.Pattern, "status", f.status, "error", f.cause)
		}
		write(w, f.status, f.problem)
	}
}

func write(w http.ResponseWriter, status int, p Problem) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p) // the caller has gone away; nothing left to tell it
}
