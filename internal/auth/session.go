package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

	checked string // the password hash that this person just proved, for Start
}

var (
	// ErrSignInFailed is the one answer for a wrong name and a wrong password, so neither can be told apart.
	ErrSignInFailed = errors.New("the name or the password is wrong")
	// ErrBadToken means a token needs a name and a role no higher than its maker's, and only a person
	// can make one, so a leaked token can't make the next.
	ErrBadToken = errors.New("a token needs a name and a role up to your own, and only a person can make one")
)

// WaitError means too many tries failed. A right password is refused with it too.
type WaitError struct{ Wait time.Duration }

func (e *WaitError) Error() string {
	return fmt.Sprintf("too many tries failed; try again in %s", e.Wait.Round(time.Second))
}

const (
	cookieName   = "csm_session"
	deviceCookie = "csm_device"
	deviceLife   = 365 * 24 * time.Hour // a browser is known this long after it signed in
	tokenPrefix  = "csm_"
	idle         = 7 * 24 * time.Hour  // a session ends after this without use
	lifetime     = 30 * 24 * time.Hour // and after this in all
	secretSize   = 32
	mostTracked  = 10_000 // addresses and names the slow-down remembers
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

// SignedIn is what a right name and password give: a new session, and the browser's device cookie.
type SignedIn struct{ Session, Device string }

// SignIn checks a name and a password and returns a new session, for a caller without a device cookie.
func (s *Service) SignIn(ctx context.Context, visitor netip.Addr, name, password string) (string, error) {
	in, err := s.SignInWith(ctx, visitor, "", name, password)
	return in.Session, err
}

// SignInWith checks a name and a password and returns a new session. device is the browser's device
// cookie, or empty: a browser that signed in as this person before is held only by its own slow-down, so
// nobody can keep a person out by guessing at their name. Every answer but a wait costs one hash, except
// for a name or password longer than anyone types.
func (s *Service) SignInWith(ctx context.Context, visitor netip.Addr, device, name, password string) (SignedIn, error) {
	now := time.Now()
	name = strings.TrimSpace(name)
	if name == "" || tooLong(name) || len(password) > mostPassword {
		return SignedIn{}, s.refuseAtOnce(ctx, now, visitor)
	}
	p, hashed, err := s.db.PersonByName(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNoPerson) {
		return SignedIn{}, err
	}
	known := err == nil && hashed != ""
	deviceKey := s.knownDevice(ctx, device, p.ID, now)
	done, wait := s.limit.Begin(now, visitor, name, deviceKey)
	if wait > 0 {
		return SignedIn{}, &WaitError{Wait: wait}
	}
	outcome := tryFailed
	defer func() { done(outcome) }()
	if !known {
		hashed = s.dummy
	}
	ok, err := check(ctx, hashed, password)
	if err != nil {
		outcome = tryUnknown
		return SignedIn{}, err
	}
	if !ok || !known {
		s.log.InfoContext(ctx, "A sign-in failed", "address", visitor)
		return SignedIn{}, ErrSignInFailed
	}
	outcome = tryOK
	signedIn := person(p)
	signedIn.checked = hashed
	return s.finish(ctx, signedIn, deviceKey, now)
}

// refuseAtOnce answers a try whose name or password no one types. It is refused before the slow-down
// looks at the name: such tries cost no hash, so they must not be able to fill it and push out the
// names that wait. They count against the address. Setup never stores a blank name.
func (s *Service) refuseAtOnce(ctx context.Context, now time.Time, visitor netip.Addr) error {
	if wait := s.limit.waitAddress(now, visitor); wait > 0 {
		return &WaitError{Wait: wait}
	}
	s.limit.failAddress(now, visitor)
	s.log.InfoContext(ctx, "A sign-in failed", "address", visitor)
	return ErrSignInFailed
}

// finish starts the session of someone who signed in, and gives the browser a new device cookie, so a
// browser stays known for a year after its last sign-in. The old cookie, when it was known as
// oldDevice, counts no more.
func (s *Service) finish(ctx context.Context, p Person, oldDevice string, now time.Time) (SignedIn, error) {
	if err := s.db.DeleteOldSessions(ctx, now.Add(-idle), now.Add(-lifetime)); err != nil {
		s.log.WarnContext(ctx, "Ended sessions could not be deleted", "err", err)
	}
	session, err := s.Start(ctx, p)
	if err != nil {
		return SignedIn{}, err
	}
	device := s.newDevice(ctx, p.ID, now)
	if old, err := hex.DecodeString(oldDevice); err == nil && len(old) > 0 && device != "" {
		if err := s.db.DeleteDevice(ctx, old); err != nil {
			s.log.WarnContext(ctx, "A replaced browser cookie could not be forgotten", "err", err)
		}
	}
	return SignedIn{Session: session, Device: device}, nil
}

// knownDevice returns the slow-down's key for device when it is a browser on which person signed in
// within a year: the hex of its SHA-256. Otherwise it is "". It looks the cookie up whether or not the person exists, so the time it
// takes tells nothing about the name.
func (s *Service) knownDevice(ctx context.Context, device string, person int64, now time.Time) string {
	raw, ok := decode(device)
	if !ok {
		return ""
	}
	hash := hashOf(raw)
	who, err := s.db.DeviceOf(ctx, hash, now.Add(-deviceLife))
	if err != nil {
		if !errors.Is(err, store.ErrNoDevice) {
			s.log.WarnContext(ctx, "A browser could not be looked up", "err", err)
		}
		return ""
	}
	if person == 0 || who != person {
		return ""
	}
	return hex.EncodeToString(hash)
}

// newDevice notes a new browser of person and returns its cookie, or "" when that fails: the sign-in
// itself worked, and the browser is then only as trusted as any other.
func (s *Service) newDevice(ctx context.Context, person int64, now time.Time) string {
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		s.log.WarnContext(ctx, "A browser could not be noted", "err", err)
		return ""
	}
	if err := s.db.AddDevice(ctx, hashOf(raw), person, now); err != nil {
		s.log.WarnContext(ctx, "A browser could not be noted", "err", err)
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Device returns the device cookie that r carries, or "".
func (s *Service) Device(r *http.Request) string {
	c, err := r.Cookie(deviceCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// DeviceCookie carries the mark of a browser that signed in. It goes only to sign-in, and lasts a year.
func (s *Service) DeviceCookie(r *http.Request, device string) *http.Cookie {
	//nolint:gosec // G124: Secure is left out only over plain HTTP from a private address, as for the session
	return &http.Cookie{Name: deviceCookie, Value: device, Path: "/api/v1/session", MaxAge: int(deviceLife / time.Second),
		HttpOnly: true, Secure: secure(r, s.trusted), SameSite: http.SameSiteStrictMode}
}

// Start makes a new session for someone who just proved who they are, as SignIn and Setup.Use return
// them. It fails when their password changed meanwhile, for example by reset-admin.
func (s *Service) Start(ctx context.Context, p Person) (string, error) {
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("make a session: %w", err)
	}
	if err := s.db.AddSession(ctx, hashOf(raw), p.ID, p.checked, time.Now()); err != nil {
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
	scheme, credentials, _ := strings.Cut(values[0], " ")
	secret, ok := strings.CutPrefix(credentials, tokenPrefix)
	if len(values) != 1 || !strings.EqualFold(scheme, "Bearer") || !ok {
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

// MakeToken makes a token for a program and returns its secret, which is shown this once. The token
// never has more than its maker has now, and goes when its maker goes.
func (s *Service) MakeToken(ctx context.Context, by Person, name string, role Role) (string, store.Token, error) {
	name = strings.TrimSpace(name)
	if name == "" || tooLong(name) || role < Viewer || role > Admin || role > by.Role || by.ID == 0 || by.Token != 0 {
		return "", store.Token{}, ErrBadToken
	}
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", store.Token{}, fmt.Errorf("make a token: %w", err)
	}
	t, err := s.db.AddToken(ctx, hashOf(raw), store.Token{Name: name, Role: int(role), ByID: by.ID, Made: time.Now()})
	if err != nil {
		return "", store.Token{}, err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw), t, nil
}

// Tokens lists tokens after the one numbered after, at most limit of them, up to 200. more tells
// whether others come after them.
func (s *Service) Tokens(ctx context.Context, after int64, limit int) (tokens []store.Token, more bool, err error) {
	limit = min(max(limit, 1), 200)
	tokens, err = s.db.Tokens(ctx, after, limit+1)
	if len(tokens) > limit {
		return tokens[:limit], true, err
	}
	return tokens, false, err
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
