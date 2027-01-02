package pair

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// Manager makes codes and lets helpers in. It answers GET /helper/pair.
type Manager struct {
	ends   context.Context
	db     *store.DB
	key    ed25519.PrivateKey
	caller func(*http.Request) netip.Addr
	log    *slog.Logger
	door   *door
	limit  time.Duration // for one whole pairing
}

// question is what the helper sends, once it knows that the right manager listens.
type question struct {
	Code []byte `json:"code"` // only its secret half
}

// answer is what it gets if it may not come in. Otherwise there is nothing to say.
type answer struct {
	Refused string `json:"refused"`
}

// NewManager returns the manager's side. Pairings that run when ctx ends are cut off.
// caller says which address a request came from.
func NewManager(ctx context.Context, db *store.DB, key ed25519.PrivateKey, caller func(*http.Request) netip.Addr, log *slog.Logger) *Manager {
	return &Manager{ends: ctx, db: db, key: key, caller: caller, log: log, door: newDoor(), limit: pairingTime}
}

// NewCode makes a code for one helper and says until when it works. Only its hash is stored. who asked for it is
// stored too. Without a name the helper gets one like helper-1. A new code for a name replaces an unused one.
func (m *Manager) NewCode(ctx context.Context, who, name string) (Code, time.Time, error) {
	if name != "" {
		if err := link.CheckName(name); err != nil {
			return Code{}, time.Time{}, err
		}
		if _, err := strconv.Atoi(name); err == nil {
			return Code{}, time.Time{}, errors.New("the name of a helper cannot be a number, because helpers are also removed by number")
		}
	}
	c := Code{Manager: managerID(m.key)}
	_, _ = rand.Read(c.Secret[:]) // never fails
	now := time.Now()
	ends := now.Add(codeTime).Truncate(time.Second)
	if _, err := m.db.AddCode(ctx, c.hash(), who, name, now, ends); err != nil {
		return Code{}, time.Time{}, err
	}
	return c, ends, nil
}

// Join lets the helper with this key in, if the secret is right. The caller made sure that the helper holds the
// private key too. The same key with the same secret gets the same helper again.
func (m *Manager) Join(ctx context.Context, secret [16]byte, key ed25519.PublicKey) (store.Helper, error) {
	h, _, err := m.join(ctx, secret, key)
	return h, err
}

// join is Join, and says how we knew the helper before. That is empty for a new one.
func (m *Manager) join(ctx context.Context, secret [16]byte, key ed25519.PublicKey) (h, before store.Helper, err error) {
	if key.Equal(m.key.Public()) {
		return store.Helper{}, store.Helper{}, errSameKey
	}
	return m.db.UseCode(ctx, sha256.Sum256(secret[:]), key, time.Now())
}

// ServeHTTP takes the call of a helper and pairs with it. Who cannot succeed is refused before the connection is
// taken over, because that is when it starts to cost something.
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), m.limit)
	defer cancel()
	stop := context.AfterFunc(m.ends, cancel) //nolint:contextcheck // the server stops while r goes on, and both must end this
	defer stop()
	from := block(m.caller(r))
	p, err := m.door.enter(from, cancel)
	if err != nil {
		refuse(w, err)
		return
	}
	defer m.door.leave(p)
	waiting, err := m.db.CodeWaiting(ctx, time.Now())
	if err != nil {
		m.log.Error("cannot tell if a helper may pair", "error", err)
	} else if !waiting {
		err = ErrNotWaiting
	}
	if err != nil {
		refuse(w, err)
		return
	}
	c, err := link.AcceptPairing(w, r)
	if err != nil {
		m.log.Debug("no pairing", "address", from.Addr(), "error", err)
		return
	}
	if err := link.ServePairing(ctx, c, m.key, func(helper ed25519.PublicKey) http.Handler { return m.answer(p, helper) }); err != nil {
		m.log.Debug("a pairing ended early", "address", from.Addr(), "error", err)
	}
}

func refuse(w http.ResponseWriter, err error) {
	r := refusalFor(err)
	retryLater(w, r)
	link.Refuse(w, r.status, r.word)
}

func retryLater(w http.ResponseWriter, r refusal) {
	if r.status == http.StatusTooManyRequests || r.status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", strconv.Itoa(int(pauseTime.Seconds())))
	}
}

// answer handles what one helper asks inside its encrypted connection.
func (m *Manager) answer(p *place, helper ed25519.PublicKey) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		var q question
		var secret [16]byte
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxText)).Decode(&q); err != nil || len(q.Code) != len(secret) {
			http.Error(w, "this is not how a helper asks", http.StatusBadRequest) // without err, which can hold a part of the secret
			return
		}
		copy(secret[:], q.Code)
		if !m.door.asks(p) {
			return // its connection is being closed
		}
		err := m.try(r.Context(), p.from, secret, helper)
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		why := refusalFor(err)
		retryLater(w, why)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(why.status)
		// This fails only when the helper has gone, and then nobody is left to tell.
		_ = json.NewEncoder(w).Encode(answer{Refused: why.word})
	})
	return mux
}

// try lets a helper in or counts a wrong code, and logs what happened. A right code works during a pause too:
// nobody can guess one, and behind a proxy we may take a stranger and the helper for the same caller.
func (m *Manager) try(ctx context.Context, from netip.Prefix, secret [16]byte, key ed25519.PublicKey) error {
	h, before, err := m.join(ctx, secret, key)
	switch {
	case err == nil && before.ID == 0:
		m.log.Info("helper paired", "helper", h.Name, "number", h.ID, "address", from.Addr())
	case err == nil && before.Name == h.Name:
		m.log.Info("helper paired again", "helper", h.Name, "number", h.ID, "address", from.Addr())
	case err == nil:
		m.log.Info("helper paired again", "helper", h.Name, "before", before.Name, "number", h.ID, "address", from.Addr())
	case errors.Is(err, ErrUnknownCode), errors.Is(err, ErrCodeUsed), errors.Is(err, ErrCodeExpired):
		switch m.door.wrong(from, time.Now()) {
		case paused:
			return ErrPaused // and no line in the log, or a stranger could fill it
		case pauseBegins:
			m.log.Warn("too many wrong pairing codes, further ones are ignored for a minute", "address", from.Addr(), "error", err)
		case counted:
			m.log.Debug("wrong pairing code", "address", from.Addr(), "error", err)
		}
	default:
		m.log.Error("could not pair a helper", "address", from.Addr(), "error", err)
	}
	return err
}
