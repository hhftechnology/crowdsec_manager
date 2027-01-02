// Package pair brings a manager and a helper together, once. The manager makes a code that names its key. The
// helper brings a key of its own and uses the code to prove that it may come. From then on both only need keys.
package pair

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const (
	codeTime    = 10 * time.Minute
	pairingTime = 15 * time.Second // for all of it, on both sides
	maxText     = 1 << 10          // question and answer are far smaller
	codeStart   = "CSM-"
)

// The reasons why a pairing fails. They read the same on the manager and on the helper.
var (
	// ErrUnknownCode means the manager never made this code, or has forgotten it.
	ErrUnknownCode = store.ErrNoCode
	// ErrCodeUsed means another helper has used the code.
	ErrCodeUsed = store.ErrCodeUsed
	// ErrCodeExpired means the ten minutes are over.
	ErrCodeExpired = store.ErrCodeExpired
	// ErrOtherManager means that not the manager that made the code has answered. It did not get the code.
	ErrOtherManager = errors.New("the manager at this address is not the one that made the code, or something on the way answers for it; check the address after --server, and make the code on that manager")
	// ErrNotWaiting means the manager has no code that could be used now, so it did not even ask for ours.
	ErrNotWaiting = errors.New("the manager is not waiting for a helper: the code has expired, or it was used or replaced; make a new one on the manager with: crowdsec-manager helper code")
	// ErrPaused means the code is wrong, and so were many others from this address. A right one still works.
	ErrPaused = errors.New("this code does not work, and neither did others from this address; check it, wait one minute and try again")
	// ErrBusy means too many helpers are pairing right now.
	ErrBusy = errors.New("too many helpers are pairing at this moment; wait one minute and try again")

	errFailed  = errors.New("the manager could not finish the pairing; its log says why")
	errSameKey = errors.New("this helper has the same key as the manager; was its data folder copied?")
	errBadCode = errors.New("this is not a complete pairing code: it starts with csm- and has 52 letters and digits after that")
)

// refusal is how a reason travels from the manager to the helper.
type refusal struct {
	word   string
	status int
	err    error
}

func refusals() []refusal {
	return []refusal{
		{"unknown", http.StatusForbidden, ErrUnknownCode},
		{"used", http.StatusForbidden, ErrCodeUsed},
		{"expired", http.StatusForbidden, ErrCodeExpired},
		{"not-waiting", http.StatusConflict, ErrNotWaiting},
		{"paused", http.StatusTooManyRequests, ErrPaused},
		{"busy", http.StatusServiceUnavailable, ErrBusy},
		{"failed", http.StatusInternalServerError, errFailed}, // the last one stands for all that is not listed
	}
}

// refusalFor finds the word for an error.
func refusalFor(err error) refusal {
	all := refusals()
	for _, r := range all {
		if errors.Is(err, r.err) {
			return r
		}
	}
	return all[len(all)-1]
}

// reason finds the error for a word, or nil.
func reason(word string) error {
	for _, r := range refusals() {
		if r.word == word {
			return r.err
		}
	}
	return nil
}

// Code lets one helper in. Whoever has it can pair, so it is shown once and never logged.
type Code struct {
	Secret  [16]byte
	Manager [16]byte // the first half of the SHA-256 of the manager's public key
}

var _ slog.LogValuer = Code{}

// String is the whole code with its secret, for the person who asked for it.
func (c Code) String() string {
	return strings.ToLower(codeStart) + encoding().EncodeToString(append(c.Secret[:], c.Manager[:]...))
}

// LogValue keeps the code out of logs, should somebody pass it there.
func (c Code) LogValue() slog.Value { return slog.StringValue("(a pairing code)") }

// hash is what the manager stores and the helper remembers instead of the code.
func (c Code) hash() [32]byte { return sha256.Sum256(c.Secret[:]) }

// ParseCode reads what a person typed. Spaces and lower case are fine. Its errors never repeat the text.
func ParseCode(s string) (Code, error) {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s))
	text, ok := strings.CutPrefix(s, codeStart)
	raw, err := encoding().DecodeString(text)
	var c Code
	if !ok || err != nil || len(raw) != len(c.Secret)+len(c.Manager) || encoding().EncodeToString(raw) != text {
		return Code{}, errBadCode
	}
	copy(c.Secret[:], raw)
	copy(c.Manager[:], raw[len(c.Secret):])
	return c, nil
}

func encoding() *base32.Encoding { return base32.StdEncoding.WithPadding(base32.NoPadding) }

// managerID is the part of a code that names the manager.
func managerID(own ed25519.PrivateKey) [16]byte { return keyID(own.Public().(ed25519.PublicKey)) }

func keyID(key ed25519.PublicKey) [16]byte {
	sum := sha256.Sum256(key)
	return [16]byte(sum[:16])
}
