package link_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// pairingServer answers pairings with h, and tells how each one ended.
func pairingServer(t *testing.T, own ed25519.PrivateKey, h func(ed25519.PublicKey) http.Handler) (string, <-chan error) {
	t.Helper()
	ended := make(chan error, 1)
	m := http.NewServeMux()
	m.HandleFunc("GET /helper/pair", func(w http.ResponseWriter, r *http.Request) {
		c, err := link.AcceptPairing(w, r)
		if err != nil {
			ended <- err
			return
		}
		ended <- link.ServePairing(r.Context(), c, own, h)
	})
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv.URL, ended
}

func TestPairing(t *testing.T) {
	t.Parallel()
	mPub, mKey, _ := ed25519.GenerateKey(nil)
	hPub, hKey, _ := ed25519.GenerateKey(nil)
	var seen ed25519.PublicKey
	to, ended := pairingServer(t, mKey, func(k ed25519.PublicKey) http.Handler {
		seen = k
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	})
	call := func(check func(ed25519.PublicKey) error) (*http.ClientConn, error) {
		c, err := link.DialPairing(t.Context(), address(t, to))
		if err != nil {
			t.Fatal(err)
		}
		return link.PairingClient(t.Context(), c, hKey, check)
	}

	refused := errors.New("not this one")
	if _, err := call(func(ed25519.PublicKey) error { return refused }); !errors.Is(err, refused) {
		t.Errorf("the check said no, and the error is %v", err)
	}
	if err := <-ended; err == nil || seen != nil {
		t.Errorf("the manager learned the key %v, %v", seen, err)
	}

	cc, err := call(func(k ed25519.PublicKey) error {
		if !k.Equal(mPub) {
			t.Error("the check saw another key")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := send(t.Context(), t, cc, "/", nil)
	if err != nil || r.StatusCode != http.StatusNoContent || r.ProtoMajor != 1 {
		t.Fatalf("got %v, %v", r, err)
	}
	_ = r.Body.Close()
	if err := <-ended; err != nil { // one request, then the manager hangs up by itself
		t.Error(err)
	}
	if !seen.Equal(hPub) {
		t.Error("the manager saw another key than the helper's")
	}
}

func TestPairingWithTheSameKey(t *testing.T) {
	t.Parallel()
	_, key, _ := ed25519.GenerateKey(nil)
	to, ended := pairingServer(t, key, nil)
	c, err := link.DialPairing(t.Context(), address(t, to))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := link.PairingClient(t.Context(), c, key, func(ed25519.PublicKey) error { return nil }); err == nil || !strings.Contains(err.Error(), "same key") {
		t.Errorf("got %v", err)
	}
	if err := <-ended; err == nil {
		t.Error("the manager accepted its own key")
	}
}

func TestPairingStops(t *testing.T) {
	t.Parallel()
	_, key, _ := ed25519.GenerateKey(nil)
	srv, in := manager(t)
	c := dial(t, srv.URL)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := link.ServePairing(ctx, (<-in).conn, key, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("the manager: %v", err)
	}
	if _, err := link.PairingClient(ctx, c, key, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("the helper: %v", err)
	}
}

func TestRefusedWithAReason(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		link.Refuse(w, http.StatusTooManyRequests, "paused")
	}))
	defer srv.Close()
	_, err := link.DialPairing(t.Context(), address(t, srv.URL))
	refused, ok := errors.AsType[*link.RefusedError](err)
	if !ok || refused.Why != "paused" || strings.Contains(err.Error(), "paused") { // anyone on the way can write the word
		t.Errorf("got %v", err)
	}
}

func TestParseAddress(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"https://manager.example.com", " http://192.0.2.1:8080/csm\n", "https://me:hunter2@manager.example.com"} {
		if u, err := link.ParseAddress(good); err != nil || u.String() != strings.TrimSpace(good) {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "manager.example.com", "ftp://me:hunter2@manager", "https://me:hunter2@manager:port", "https://", "https://a/me:hunter2@b",
		"https://bob:12#hunter2@host", "https://bob:12?hunter2@host", "https://manager?", "https://manager/?token=hunter2"} {
		if _, err := link.ParseAddress(bad); err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "https://name") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
