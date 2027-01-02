// Package auth signs people and programs in: the first admin, passwords, sessions, tokens and the
// slow-down for guessing. It knows nothing of routes; the API asks it who is calling.
package auth

import (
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

// ErrShortPassword means the password has fewer than 12 characters. It is the only rule.
var ErrShortPassword = errors.New("the password needs 12 characters or more")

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
	turn        chan struct{}
	count, peak atomic.Int64
	busy        atomic.Int64
}{turn: make(chan struct{}, 1)}

// Hash returns password as argon2id in the PHC text format, with a new salt.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("make a salt: %w", err)
	}
	key := derive(password, salt, memory, rounds, lanes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, rounds, lanes,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Check tells whether password matches hash. A hash it can't read matches nothing. The cost is read
// from the hash, so passwords stored with an older cost still work, up to a limit that keeps a
// changed database from costing all the memory.
func Check(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m < 8 || m > 4*memory || t < 1 || t > 10 || p != lanes {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != keySize {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt, m, t, p), want) == 1
}

func derive(password string, salt []byte, m, t uint32, p uint8) []byte {
	argon.turn <- struct{}{}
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
	return key
}

func checkPassword(password string) error {
	if utf8.RuneCountInString(password) < 12 {
		return ErrShortPassword
	}
	return nil
}
