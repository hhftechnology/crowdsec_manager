package pair

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// Join pairs this helper with the manager and returns the manager's key. The code is sent only after the other
// side proved to be the manager that made it. Doing it again with the same code and key does no harm.
func Join(ctx context.Context, manager *url.URL, c Code, own ed25519.PrivateKey) (ed25519.PublicKey, error) {
	return join(ctx, manager, c, own, pairingTime)
}

func join(ctx context.Context, manager *url.URL, c Code, own ed25519.PrivateKey, limit time.Duration) (ed25519.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err := link.DialPairing(ctx, manager)
	if err != nil {
		if refused, ok := errors.AsType[*link.RefusedError](err); ok && reason(refused.Why) != nil {
			return nil, reason(refused.Why)
		}
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	var key ed25519.PublicKey
	inside, err := link.PairingClient(ctx, conn, own, func(k ed25519.PublicKey) error {
		if keyID(k) != c.Manager {
			return ErrOtherManager
		}
		key = k
		return nil
	})
	if errors.Is(err, ErrOtherManager) {
		return nil, ErrOtherManager // without the words about encryption around it
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = inside.Close() }()
	if err := ask(ctx, inside, c); err != nil {
		return nil, err
	}
	return key, nil
}

func ask(ctx context.Context, inside *http.ClientConn, c Code) error {
	body, err := json.Marshal(question{Code: c.Secret[:]})
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://manager/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := inside.RoundTrip(r)
	if err != nil {
		return fmt.Errorf("the manager gave no answer, so run the same command again: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNoContent {
		return nil
	}
	var a answer
	// An answer that can't be read has no known word either.
	_ = json.NewDecoder(io.LimitReader(res.Body, maxText)).Decode(&a)
	if err := reason(a.Refused); err != nil {
		return err
	}
	return fmt.Errorf("the manager answered with status %d, which this helper does not understand; do both have the same version?", res.StatusCode)
}

// Start makes sure that this helper is paired with the manager that made the code. What it needs later lies in
// dir. A code that was used here before is not used again, because a container starts with the same command
// each time; then paired is false. Nobody else may be able to put files there.
func Start(ctx context.Context, dir string, manager *url.URL, c Code) (paired bool, err error) {
	if err := checkFolder(dir); err != nil {
		return false, err
	}
	own, err := makeKey(dir, ours)
	if err != nil {
		return false, err
	}
	old, err := Load(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err == nil && old.Code == c.hash() {
		if old.Manager.String() == manager.String() {
			return false, nil
		}
		old.Manager = manager // it has moved; its key shows that it is the same one
		return false, old.save(dir)
	}
	key, err := Join(ctx, manager, c, own)
	if err != nil {
		return false, err
	}
	if err := (Saved{Manager: manager, Key: key, Code: c.hash()}).save(dir); err != nil {
		return false, fmt.Errorf("the manager let this helper in, but that could not be saved; repair it and run the same command again: %w", err)
	}
	return true, nil
}
