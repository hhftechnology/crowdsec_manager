package pair

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// ask sends one question as a helper that is through the handshake, and returns the status.
func (s *site) ask(t *testing.T, body string, key ed25519.PrivateKey) int {
	t.Helper()
	from := block(netip.MustParseAddr("192.0.2.1"))
	w := httptest.NewRecorder()
	s.answer(&place{from: from}, key.Public().(ed25519.PublicKey)).ServeHTTP(w, httptest.NewRequest("POST", "/join", strings.NewReader(body)))
	return w.Code
}

func questionFor(c Code) string {
	return fmt.Sprintf(`{"code":%q}`, base64.StdEncoding.EncodeToString(c.Secret[:]))
}

func TestManyGuessesAtOnce(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.code(t, "cabin")
	var refused, paused atomic.Int32
	var wg sync.WaitGroup
	for n := range byte(40) {
		wg.Go(func() {
			switch s.ask(t, questionFor(s.wrong(n)), newKey(t)) {
			case http.StatusForbidden:
				refused.Add(1)
			case http.StatusTooManyRequests:
				paused.Add(1)
			}
		})
	}
	wg.Wait()
	if refused.Load() != 5 || paused.Load() != 35 {
		t.Errorf("%d were looked at and %d paused, want 5 and 35", refused.Load(), paused.Load())
	}
	if n := strings.Count(s.logs.String(), "level=WARN"); n != 1 {
		t.Errorf("%d warnings for one pause", n)
	}
}

// Who has a used code and another key is as suspicious as who guesses.
func TestUsedCodeCountsAsWrong(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, own := s.code(t, "cabin"), newKey(t)
	if got := s.ask(t, questionFor(c), own); got != http.StatusNoContent {
		t.Fatal(got)
	}
	for n := range 6 {
		want := http.StatusForbidden
		if n == 5 {
			want = http.StatusTooManyRequests
		}
		if got := s.ask(t, questionFor(c), newKey(t)); got != want {
			t.Errorf("try %d: status %d, want %d", n, got, want)
		}
	}
	if got := s.ask(t, questionFor(c), own); got != http.StatusNoContent {
		t.Errorf("the helper itself: status %d", got)
	}
}

func TestPairedAgainIsLogged(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	own := newKey(t)
	for _, name := range []string{"cabin", "barn", ""} {
		if got := s.ask(t, questionFor(s.code(t, name)), own); got != http.StatusNoContent {
			t.Fatal(got)
		}
	}
	lines := strings.Split(strings.TrimSpace(s.logs.String()), "\n")
	for i, want := range []string{`msg="helper paired" helper=cabin`, `msg="helper paired again" helper=barn`, `msg="helper paired again" helper=barn`} {
		if len(lines) != 3 || !strings.Contains(lines[i], want) || strings.Contains(lines[i], "before=cabin") != (i == 1) {
			t.Fatalf("line %d: %s", i, s.logs)
		}
	}
}

// hangsUp says whether the other side ends a silent connection before the time is over.
func hangsUp(c net.Conn, within time.Duration) bool {
	ended := make(chan struct{})
	go func() { defer close(ended); _, _ = c.Read(make([]byte, 1)) }()
	select {
	case <-ended:
		return true
	case <-time.After(within):
		return false
	}
}

// Silent callers take all places. The next one gets in anyway.
func TestSilentCallersGiveWay(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	code := s.code(t, "cabin")
	var calls atomic.Int32
	s.caller = func(*http.Request) netip.Addr {
		return netip.AddrFrom4([4]byte{10, 0, 0, byte((calls.Add(1) - 1) / maxPerAddress)})
	}
	var silent []net.Conn
	for range maxPairings {
		c, err := link.DialPairing(t.Context(), s.url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		silent = append(silent, c)
	}
	if _, err := Join(t.Context(), s.url, code, newKey(t)); err != nil {
		t.Errorf("a real helper: %v", err)
	}
	if !hangsUp(silent[0], 5*time.Second) {
		t.Error("the oldest lost its place, but not its connection")
	}
}

// A connection that says nothing ends by the limit for the whole pairing, on each side alone.
func TestPairingHasALimit(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.code(t, "cabin")
	if s.limit != 15*time.Second {
		t.Errorf("the manager waits %v", s.limit)
	}
	const soon = 50 * time.Millisecond
	long := 5 * time.Second // well below the limit of the handshake alone
	s.limit = soon
	c, err := link.DialPairing(t.Context(), s.url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if !hangsUp(c, long) {
		t.Error("the manager did not hang up")
	}

	held := make(chan net.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := link.AcceptPairing(w, r); err == nil {
			held <- c
		}
	}))
	defer srv.Close()
	start := time.Now()
	if _, err := join(t.Context(), parse(t, srv.URL), s.wrong(1), newKey(t), soon); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > long {
		t.Errorf("the helper ended after %v: %v", time.Since(start), err)
	}
	_ = (<-held).Close()
}

func TestBadQuestions(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.code(t, "cabin")
	right := questionFor(s.code(t, "cabin"))
	for name, body := range map[string]string{
		"empty": "", "no JSON": "x", "short": `{"code":"AAAA"}`, "huge": `{"pad":"` + strings.Repeat("A", maxText) + `",` + right[1:], // it would be right without the limit
	} {
		if got := s.ask(t, body, newKey(t)); got != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, got)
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
		"too long": func(w http.ResponseWriter, _ *http.Request) { // it has a known word, but only after the limit
			http.Error(w, `{"pad":"`+strings.Repeat("A", maxText)+`","refused":"used"}`, http.StatusForbidden)
		},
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
