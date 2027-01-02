package pair

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// A pairing that began before the pause gets nothing either.
func TestPauseCountsForRunningPairings(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c := s.code(t, "cabin")
	from := block(netip.MustParseAddr("192.0.2.1"))
	for range 5 {
		s.door.wrong(from, time.Now())
	}
	w := httptest.NewRecorder()
	body := fmt.Sprintf(`{"code":%q}`, base64.StdEncoding.EncodeToString(c.Secret[:]))
	s.answer(from, newKey(t).Public().(ed25519.PublicKey)).ServeHTTP(w, httptest.NewRequest("POST", "/join", strings.NewReader(body)))
	if w.Code != http.StatusTooManyRequests || len(s.helpers(t)) != 0 {
		t.Errorf("status %d, %d helpers", w.Code, len(s.helpers(t)))
	}
}

func TestBadQuestions(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.code(t, "cabin")
	from := block(netip.MustParseAddr("192.0.2.1"))
	for name, body := range map[string]string{
		"empty": "", "no JSON": "x", "short": `{"code":"AAAA"}`, "huge": `{"code":"` + strings.Repeat("A", 1<<20) + `"}`,
	} {
		w := httptest.NewRecorder()
		s.answer(from, newKey(t).Public().(ed25519.PublicKey)).ServeHTTP(w, httptest.NewRequest("POST", "/join", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	if _, err := s.Join(t.Context(), [16]byte{}, s.key.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), "same key") {
		t.Errorf("the manager's own key: %v", err)
	}
	if _, err := Join(t.Context(), s.url, s.wrong(1), s.key); err == nil || !strings.Contains(err.Error(), "same key") {
		t.Errorf("a helper with the manager's own key: %v", err)
	}
}

// A manager that answers nonsense, or a page of a proxy, gives a clear error.
func TestStrangeAnswers(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	for name, h := range map[string]http.HandlerFunc{
		"no JSON":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) },
		"unknown word": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, `{"refused":"<b>x"}`, http.StatusConflict) },
		"200, endless": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20)) },
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if conn, err := link.AcceptPairing(w, r); err == nil {
				_ = link.ServePairing(r.Context(), conn, s.key, func(ed25519.PublicKey) http.Handler { return h })
			}
		}))
		defer srv.Close()
		if _, err := Join(t.Context(), parse(t, srv.URL), s.wrong(1), newKey(t)); err == nil || !strings.Contains(err.Error(), "same version") || strings.Contains(err.Error(), "<b>") {
			t.Errorf("%s: %v", name, err)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := Join(t.Context(), parse(t, srv.URL), s.wrong(1), newKey(t)); err == nil || !strings.Contains(err.Error(), "no CrowdSec Manager answers") {
		t.Errorf("not a manager: %v", err)
	}
}

// Running pairings end when the server does.
func TestStopEndsPairings(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.code(t, "cabin")
	ctx, stop := context.WithCancel(t.Context())
	m := NewManager(ctx, s.db, s.key, peer, slog.New(slog.DiscardHandler))
	ended := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.ServeHTTP(w, r); close(ended) }))
	defer srv.Close()
	c, err := link.DialPairing(t.Context(), parse(t, srv.URL)) // and then it says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	stop()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the pairing goes on")
	}
}
