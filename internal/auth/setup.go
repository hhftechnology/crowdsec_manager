package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

var (
	// ErrSetupCode means the code is wrong. It is the answer for a code from before a restart too.
	ErrSetupCode = errors.New("this code is not the one the server printed; look in its log, or run reset-admin")
	// ErrSetupDone means an admin exists and no reset code waits.
	ErrSetupDone = errors.New("an admin exists already; sign in, or run reset-admin on the server")
	// ErrNoName means the first admin is being made, and the name is empty.
	ErrNoName = errors.New("give a name for the first admin")
	// ErrLongName means the name has more than 100 characters.
	ErrLongName = errors.New("a name can have at most 100 characters")
)

const mostName = 100 // characters

// resetFor is how long a code from reset-admin works.
const resetFor = time.Hour

// Setup makes the first admin with a code that only the server's log shows. The code is kept in
// memory alone, so a restart makes a new one and the old one is dead.
type Setup struct {
	db  *store.DB
	log *slog.Logger

	mu   sync.Mutex // one try at a time, so twenty at once make one admin
	code string     // as normalized; empty when there is none
}

// NewSetup logs a new code when no admin can sign in.
func NewSetup(ctx context.Context, db *store.DB, log *slog.Logger) (*Setup, error) {
	has, err := db.HasAdmin(ctx)
	if err != nil {
		return nil, err
	}
	s := &Setup{db: db, log: log}
	if !has {
		code := newCode()
		s.code = normalize(code)
		log.WarnContext(ctx, "No admin can sign in yet. Open the manager and make one with this code. It works once, until the server restarts", "code", code)
	}
	return s, nil
}

// Use makes the admin with a code. The code is the one in the log, or one from reset-admin, which
// sets a new password for that admin. An admin who is there keeps their name, so name is needed only
// when the first admin is made. Written by hand, capitals and dashes don't matter.
func (s *Setup) Use(ctx context.Context, code, name, password string) (Person, error) {
	name = strings.TrimSpace(name)
	if tooLong(name) {
		return Person{}, ErrLongName
	}
	if err := checkPassword(password); err != nil {
		return Person{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	given := normalize(code)
	var reset []byte // nil: the code of the log
	if s.code == "" || subtle.ConstantTimeCompare([]byte(given), []byte(s.code)) != 1 {
		sum := sha256.Sum256([]byte(given))
		reset = sum[:]
		if err := s.resetWaits(ctx, reset); err != nil {
			return Person{}, err
		}
	}
	hashed, err := hash(ctx, password)
	if err != nil {
		return Person{}, err
	}
	p, err := s.db.ClaimAdmin(ctx, reset, name, hashed, time.Now())
	switch {
	case errors.Is(err, store.ErrAdminExists):
		s.code = ""
		return Person{}, ErrSetupDone
	case errors.Is(err, store.ErrNoAdminCode):
		return Person{}, ErrSetupCode // it ended while the password was hashed
	case errors.Is(err, store.ErrNeedName):
		return Person{}, ErrNoName
	case err != nil:
		return Person{}, err
	}
	s.code = "" // an admin can sign in now, so the code of the log has done its work
	s.log.InfoContext(ctx, "An admin was set up", "name", p.Name)
	admin := person(p)
	admin.checked = hashed
	return admin, nil
}

// Needed tells whether a setup code works now: the code of the log, until the admin is made, or a code
// from reset-admin, until it is used or ends.
func (s *Setup) Needed(ctx context.Context) (bool, error) {
	s.mu.Lock()
	live := s.code != ""
	s.mu.Unlock()
	if live {
		return true, nil
	}
	return s.db.AdminCodeWaits(ctx, nil, time.Now())
}

// resetWaits returns nil when code is a reset code that works, and else the error for the answer.
func (s *Setup) resetWaits(ctx context.Context, code []byte) error {
	now := time.Now()
	if ok, err := s.db.AdminCodeWaits(ctx, code, now); err != nil || ok {
		return err
	}
	if s.code != "" {
		return ErrSetupCode
	}
	others, err := s.db.AdminCodeWaits(ctx, nil, now)
	switch {
	case err != nil:
		return err
	case others:
		return ErrSetupCode
	}
	return ErrSetupDone
}

// ResetAdmin is for the reset-admin command, also while the server runs. It ends every session,
// takes the password of the admin called name, or of the first admin when name is empty, and returns a
// code for the next setup, which works for an hour. Other people stay as they are. admin is zero when
// there was none and the code will make one.
func ResetAdmin(ctx context.Context, db *store.DB, name string) (code string, admin Person, err error) {
	code = newCode()
	sum := sha256.Sum256([]byte(normalize(code)))
	p, err := db.ResetAdmin(ctx, strings.TrimSpace(name), sum[:], time.Now().Add(resetFor))
	if err != nil {
		return "", Person{}, err
	}
	return code, person(p), nil
}

// newCode returns 20 letters and digits in groups of 5: about 100 bits.
func newCode() string {
	t := rand.Text()[:20]
	return fmt.Sprintf("%s-%s-%s-%s", t[:5], t[5:10], t[10:15], t[15:])
}

func normalize(code string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, code)
}

func tooLong(name string) bool {
	return len(name) > 4*mostName || utf8.RuneCountInString(name) > mostName
}

func person(p store.Person) Person { return Person{ID: p.ID, Name: p.Name, Role: Role(p.Role)} }
