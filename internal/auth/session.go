package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// Role is ordered: each role can do everything the one before it can.
type Role int

// The three roles, numbered as the database stores them.
const (
	Viewer Role = iota + 1
	Operator
	Admin
)

// Person is who is calling. Token is the number of the token a program used, and 0 for a person.
type Person struct {
	ID    int64
	Name  string
	Role  Role
	Token int64
}

var (
	// ErrSignInFailed is the one answer for a wrong name and a wrong password, so neither can be told apart.
	ErrSignInFailed = errors.New("the name or the password is wrong")
	// ErrBadToken means a token needs a name and a role no higher than its maker's.
	ErrBadToken = errors.New("a token needs a name and a role up to your own")
)

// WaitError means too many tries failed. A right password is refused with it too.
type WaitError struct{ Wait time.Duration }

func (e *WaitError) Error() string {
	return fmt.Sprintf("too many tries failed; try again in %s", e.Wait.Round(time.Second))
}

const (
	cookieName  = "csm_session"
	tokenPrefix = "csm_"
	idle        = 7 * 24 * time.Hour  // a session ends after this without use
	lifetime    = 30 * 24 * time.Hour // and after this in all
	secretSize  = 32
	mostTracked = 10_000 // addresses and names the slow-down remembers
)

// Service answers who is calling, and signs people in and out.
type Service struct {
	db      *store.DB
	log     *slog.Logger
	trusted []netip.Prefix
	limit   *Limiter
	dummy   string // checked for a name that doesn't exist, so it costs the same as a wrong password
}

// New returns the service. trusted are the proxies whose X-Forwarded-For counts.
func New(db *store.DB, log *slog.Logger, trusted []netip.Prefix) (*Service, error) {
	dummy, err := Hash(rand.Text())
	if err != nil {
		return nil, err
	}
	return &Service{db: db, log: log, trusted: trusted, limit: NewLimiter(mostTracked), dummy: dummy}, nil
}

// Visitor returns the address that the slow-down counts for r.
func (s *Service) Visitor(r *http.Request) netip.Addr { return VisitorAddress(r, s.trusted) }

// SignIn checks a name and a password and returns a new session. Every answer but a wait costs one hash.
func (s *Service) SignIn(ctx context.Context, visitor netip.Addr, name, password string) (string, error) {
	now := time.Now()
	if wait := s.limit.Wait(now, visitor, name); wait > 0 {
		return "", &WaitError{Wait: wait}
	}
	p, hash, err := s.db.PersonByName(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNoPerson) {
		return "", err
	}
	known := err == nil && hash != ""
	if !known {
		hash = s.dummy
	}
	if !Check(hash, password) || !known {
		s.limit.Fail(now, visitor, name)
		s.log.InfoContext(ctx, "A sign-in failed", "address", visitor)
		return "", ErrSignInFailed
	}
	s.limit.Forget(name)
	if err := s.db.DeleteOldSessions(ctx, now.Add(-idle), now.Add(-lifetime)); err != nil {
		s.log.WarnContext(ctx, "Ended sessions could not be deleted", "err", err)
	}
	return s.Start(ctx, person(p))
}

// Start makes a new session for someone who proved who they are.
func (s *Service) Start(ctx context.Context, p Person) (string, error) {
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("make a session: %w", err)
	}
	if err := s.db.AddSession(ctx, hashOf(raw), p.ID, time.Now()); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// SignOut ends the session of r, if it has one.
func (s *Service) SignOut(ctx context.Context, r *http.Request) error {
	raw, ok := sessionOf(r)
	if !ok {
		return nil
	}
	return s.db.DeleteSession(ctx, hashOf(raw))
}

// Who tells who sent r: a person by the session cookie, or a program by its token in Authorization.
// When Authorization is there, the cookie doesn't count. The role is read fresh each time, so a
// change counts from the next request.
func (s *Service) Who(r *http.Request) (Person, bool) {
	ctx := r.Context()
	if len(r.Header.Values("Authorization")) > 0 {
		return s.byToken(ctx, r.Header.Values("Authorization"))
	}
	raw, ok := sessionOf(r)
	if !ok {
		return Person{}, false
	}
	now := time.Now()
	p, err := s.db.SessionOf(ctx, hashOf(raw), now, now.Add(-idle), now.Add(-lifetime))
	if err != nil {
		if !errors.Is(err, store.ErrNoSession) {
			s.log.ErrorContext(ctx, "A session could not be checked", "err", err)
		}
		return Person{}, false
	}
	return person(p), true
}

func (s *Service) byToken(ctx context.Context, values []string) (Person, bool) {
	secret, ok := strings.CutPrefix(values[0], "Bearer "+tokenPrefix)
	if len(values) != 1 || !ok {
		return Person{}, false
	}
	raw, ok := decode(secret)
	if !ok {
		return Person{}, false
	}
	t, err := s.db.TokenOf(ctx, hashOf(raw), time.Now())
	if err != nil {
		if !errors.Is(err, store.ErrNoToken) {
			s.log.ErrorContext(ctx, "A token could not be checked", "err", err)
		}
		return Person{}, false
	}
	return Person{Name: t.Name, Role: Role(t.Role), Token: t.ID}, true
}

// Cookie carries a session. It is Secure unless r came over plain HTTP from a private address.
func (s *Service) Cookie(r *http.Request, session string) *http.Cookie {
	//nolint:gosec // G124: Secure is left out only over plain HTTP from a private address, where a browser would drop the cookie
	return &http.Cookie{Name: cookieName, Value: session, Path: "/", MaxAge: int(lifetime / time.Second),
		HttpOnly: true, Secure: secure(r, s.trusted), SameSite: http.SameSiteStrictMode}
}

// EndCookie tells the browser to forget the session.
func (s *Service) EndCookie(r *http.Request) *http.Cookie {
	c := s.Cookie(r, "") //nolint:gosec // G124: the same cookie as above, now empty

	c.MaxAge = -1
	return c
}

// MakeToken makes a token for a program and returns its secret, which is shown this once.
func (s *Service) MakeToken(ctx context.Context, by Person, name string, role Role) (string, store.Token, error) {
	name = strings.TrimSpace(name)
	if name == "" || role < Viewer || role > Admin || role > by.Role {
		return "", store.Token{}, ErrBadToken
	}
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", store.Token{}, fmt.Errorf("make a token: %w", err)
	}
	t, err := s.db.AddToken(ctx, hashOf(raw), store.Token{Name: name, Role: int(role), By: by.Name, Made: time.Now()})
	if err != nil {
		return "", store.Token{}, err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw), t, nil
}

// Tokens lists tokens after the one numbered after, at most limit of them, up to 200.
func (s *Service) Tokens(ctx context.Context, after int64, limit int) ([]store.Token, error) {
	return s.db.Tokens(ctx, after, min(max(limit, 1), 200))
}

// DeleteToken deletes a token. A program that uses it is refused from its next request.
func (s *Service) DeleteToken(ctx context.Context, id int64) error { return s.db.DeleteToken(ctx, id) }

func sessionOf(r *http.Request) ([]byte, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, false
	}
	return decode(c.Value)
}

// decode reads a secret, exactly as we write them, so each secret has one spelling.
func decode(s string) ([]byte, bool) {
	if len(s) != base64.RawURLEncoding.EncodedLen(secretSize) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return raw, err == nil && len(raw) == secretSize
}

func hashOf(raw []byte) []byte {
	sum := sha256.Sum256(raw)
	return sum[:]
}
