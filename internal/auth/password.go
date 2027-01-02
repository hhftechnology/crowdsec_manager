// Package auth signs people and programs in: the first admin, passwords, sessions, tokens and the
// slow-down for guessing. It knows nothing of routes; the API asks it who is calling.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

var (
	// ErrShortPassword means the password has fewer than 12 characters. It is the only rule for people.
	ErrShortPassword = errors.New("the password needs 12 characters or more")
	// ErrLongPassword means the password is longer than anyone types. It keeps waiting requests small.
	ErrLongPassword = errors.New("the password can have at most 4096 bytes")
	// ErrBusy means too many passwords wait to be checked. Nothing was checked.
	ErrBusy = errors.New("too many sign-ins at once; try again in a moment")
)

const (
	mostPassword = 4096 // bytes
	mostWaiting  = 64   // hashes that may wait, about 2.5 s of work; more are refused at once
)

// The cost of one hash, as OWASP advises for argon2id. 19 MiB is also what one sign-in costs in memory.
const (
	memory  = 19 * 1024 // KiB
	rounds  = 2
	lanes   = 1
	keySize = 32
	saltLen = 16
)

// argon lets one hash run at a time in the whole program, so many sign-ins at once cost the memory
// of one. It also counts them, for the tests.
//
//nolint:gochecknoglobals // one limit for the program; a value per service would let two of them double it
var argon = struct {
	turn          chan struct{}
	count, peak   atomic.Int64
	busy, waiting atomic.Int64
}{turn: make(chan struct{}, 1)}

// Hash returns password as argon2id in the PHC text format, with a new salt.
func Hash(password string) (string, error) { return hash(context.Background(), password) }

func hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("make a salt: %w", err)
	}
	key, err := derive(ctx, password, salt, memory, rounds, lanes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, rounds, lanes,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Check tells whether password matches hash. A hash it can't read matches nothing. The cost is read
// from the hash, so passwords stored with an older cost still work, up to a limit that keeps a
// changed database from costing all the memory.
func Check(hash, password string) bool {
	ok, _ := check(context.Background(), hash, password)
	return ok
}

// check is Check, and says when it could not check: the queue was full, or ctx ended first.
func check(ctx context.Context, hash, password string) (bool, error) {
	c, ok := parse(hash)
	if !ok {
		return false, nil
	}
	got, err := derive(ctx, password, c.salt, c.m, c.t, c.p)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, c.want) == 1, nil
}

type cost struct {
	m, t       uint32
	p          uint8
	salt, want []byte
}

// parse reads a hash in the PHC text format, as Hash writes it.
func parse(hash string) (cost, bool) {
	var c cost
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return c, false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &c.m, &c.t, &c.p); err != nil || c.m < 8 || c.m > 4*memory || c.t < 1 || c.t > 10 || c.p != lanes {
		return c, false
	}
	var err error
	if c.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil || len(c.salt) < 8 {
		return c, false
	}
	c.want, err = base64.RawStdEncoding.DecodeString(parts[5])
	return c, err == nil && len(c.want) == keySize
}

// derive waits for its turn, unless too many wait already or ctx ends first.
func derive(ctx context.Context, password string, salt []byte, m, t uint32, p uint8) ([]byte, error) {
	if argon.waiting.Add(1) > mostWaiting {
		argon.waiting.Add(-1)
		return nil, ErrBusy
	}
	select {
	case argon.turn <- struct{}{}:
		argon.waiting.Add(-1)
	case <-ctx.Done():
		argon.waiting.Add(-1)
		return nil, ctx.Err()
	}
	defer func() { <-argon.turn }()
	argon.count.Add(1)
	if n := argon.busy.Add(1); n > argon.peak.Load() {
		argon.peak.Store(n)
	}
	defer argon.busy.Add(-1)
	key := argon2.IDKey([]byte(password), salt, t, m, p, keySize)
	// The 19 MiB it used are garbage now. Left to the collector, the next hash would take 19 more
	// first, and a burst of sign-ins would hold twice the memory. A collection of the small rest of
	// the heap costs far less than the hash did.
	runtime.GC()
	return key, nil
}

func checkPassword(password string) error {
	switch {
	case len(password) > mostPassword:
		return ErrLongPassword
	case utf8.RuneCountInString(password) < 12:
		return ErrShortPassword
	}
	return nil
}
