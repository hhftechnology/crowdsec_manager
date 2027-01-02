package pair

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// journal keeps what is logged, and can act at the moment of a line.
type journal struct {
	mu   sync.Mutex
	text bytes.Buffer
	at   func(line string)
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.at != nil {
		j.at(string(b))
	}
	return j.text.Write(b)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.text.String()
}

// site is a manager with its database and web server.
type site struct {
	*Manager
	db   *store.DB
	url  *url.URL
	logs *journal
}

func peer(r *http.Request) netip.Addr { return netip.MustParseAddrPort(r.RemoteAddr).Addr() }

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newSite(t *testing.T) *site {
	t.Helper()
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	logs := &journal{}
	s := &site{db: db, logs: logs}
	s.Manager = NewManager(t.Context(), db, newKey(t), peer, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	m := http.NewServeMux()
	m.Handle("GET /helper/pair", s.Manager)
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	s.url = parse(t, srv.URL)
	return s
}

func parse(t testing.TB, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (s *site) code(t testing.TB, name string) Code {
	t.Helper()
	c, _, err := s.NewCode(t.Context(), "test", name)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wrong is a code of this manager that it never made.
func (s *site) wrong(n byte) Code { return Code{Secret: [16]byte{n, 1}, Manager: managerID(s.key)} }

func (s *site) helpers(t testing.TB) []store.Helper {
	t.Helper()
	all, err := s.db.Helpers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestPairs(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, own := s.code(t, "cabin"), newKey(t)
	key, err := Join(t.Context(), s.url, c, own)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(s.key.Public()) {
		t.Error("the helper learned another key than the manager's")
	}
	all := s.helpers(t)
	if len(all) != 1 || all[0].Name != "cabin" || !all[0].Key.Equal(own.Public()) {
		t.Errorf("the manager knows %+v", all)
	}
}

func TestCodeWorksOnce(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c := s.code(t, "cabin")
	if _, err := Join(t.Context(), s.url, c, newKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(t.Context(), s.url, c, newKey(t)); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("another helper with the same code: %v", err)
	}
	if n := len(s.helpers(t)); n != 1 {
		t.Errorf("%d helpers", n)
	}
}

func TestCodeExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		m := NewManager(t.Context(), db, newKey(t), peer, slog.New(slog.DiscardHandler))
		late, ends, err := m.NewCode(t.Context(), "test", "late")
		if err != nil || !ends.Equal(time.Now().Add(10*time.Minute)) {
			t.Fatalf("it ends at %v, %v", ends, err)
		}
		inTime, _, err := m.NewCode(t.Context(), "test", "in time")
		if err != nil {
			t.Fatal(err)
		}
		public := func() ed25519.PublicKey { return newKey(t).Public().(ed25519.PublicKey) }
		<-time.After(10*time.Minute - time.Second)
		if _, err := m.Join(t.Context(), inTime.Secret, public()); err != nil {
			t.Errorf("a second before the end: %v", err)
		}
		<-time.After(2 * time.Second)
		if _, err := m.Join(t.Context(), late.Secret, public()); !errors.Is(err, ErrCodeExpired) {
			t.Errorf("a second after the end: %v", err)
		}
	})
}

// Each reason reaches the helper as its own error, with a text that says what to do.
func TestEveryRefusalIsTold(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	expired := s.wrong(7)
	old := time.Now().Add(-time.Hour)
	if _, err := s.db.AddCode(t.Context(), expired.hash(), "test", "late", old, old.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(t.Context(), s.url, expired, newKey(t)); !errors.Is(err, ErrNotWaiting) || !strings.Contains(err.Error(), "helper code") {
		t.Errorf("no code is waiting: %v", err)
	}
	s.code(t, "waiting")
	if _, err := Join(t.Context(), s.url, expired, newKey(t)); !errors.Is(err, ErrCodeExpired) || !strings.Contains(err.Error(), "helper code") {
		t.Errorf("an expired code: %v", err)
	}
	if _, err := Join(t.Context(), s.url, s.wrong(1), newKey(t)); !errors.Is(err, ErrUnknownCode) || !strings.Contains(err.Error(), "helper code") {
		t.Errorf("an unknown code: %v", err)
	}
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(t.Context(), s.url, s.wrong(1), newKey(t)); !errors.Is(err, errFailed) {
		t.Errorf("the database is gone: %v", err)
	}
	if !strings.Contains(s.logs.String(), "database is closed") {
		t.Errorf("the log does not say why: %s", s.logs)
	}
}

// Somebody who answers in the manager's place must not get the secret.
func TestAnotherManagerAnswers(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c := s.code(t, "cabin")
	c.Manager[0]++
	asked := false
	ended := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := link.AcceptPairing(w, r)
		if err != nil {
			ended <- err
			return
		}
		ended <- link.ServePairing(r.Context(), conn, s.key, func(ed25519.PublicKey) http.Handler {
			asked = true
			return http.NotFoundHandler()
		})
	}))
	defer srv.Close()
	if _, err := Join(t.Context(), parse(t, srv.URL), c, newKey(t)); !errors.Is(err, ErrOtherManager) {
		t.Errorf("got %v", err)
	}
	if err := <-ended; err == nil || asked {
		t.Errorf("the other side got through the handshake: %v, asked %t", err, asked)
	}
}

// relay is a plain TCP connection in between that can be cut.
func relay(t *testing.T, to string) (address *url.URL, cut func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var open []net.Conn
	go func() {
		for {
			a, err := l.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", to)
			if err != nil {
				_ = a.Close()
				continue
			}
			mu.Lock()
			open = append(open, a, b)
			mu.Unlock()
			pass := func(from, to net.Conn) {
				buf := make([]byte, 4096)
				for {
					n, err := from.Read(buf)
					if _, werr := to.Write(buf[:n]); err != nil || werr != nil {
						_, _ = from.Close(), to.Close()
						return
					}
				}
			}
			go pass(a, b)
			go pass(b, a)
		}
	}()
	return parse(t, "http://"+l.Addr().String()), func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	}
}

func TestLostAnswer(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, own := s.code(t, "cabin"), newKey(t)
	through, cut := relay(t, s.url.Host)
	lost := false
	s.logs.mu.Lock()
	s.logs.at = func(line string) { // the manager logs this before it answers
		if strings.Contains(line, "helper paired") && !lost {
			lost = true
			cut()
		}
	}
	s.logs.mu.Unlock()
	if _, err := Join(t.Context(), through, c, own); err == nil || !strings.Contains(err.Error(), "same command again") {
		t.Fatalf("the answer arrived, so this test proves nothing: %v", err)
	}
	if n := len(s.helpers(t)); n != 1 {
		t.Fatalf("the manager knows %d helpers", n)
	}
	key, err := Join(t.Context(), through, c, own)
	if err != nil || !key.Equal(s.key.Public()) {
		t.Errorf("the second try: %v", err)
	}
	if n := len(s.helpers(t)); n != 1 {
		t.Errorf("the second try made %d helpers", n)
	}
}

func TestGuessing(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c := s.code(t, "cabin")
	for n := range byte(5) {
		if _, err := Join(t.Context(), s.url, s.wrong(n), newKey(t)); !errors.Is(err, ErrUnknownCode) {
			t.Fatalf("guess %d: %v", n, err)
		}
	}
	if _, err := Join(t.Context(), s.url, c, newKey(t)); !errors.Is(err, ErrPaused) || !strings.Contains(err.Error(), "wait") {
		t.Errorf("the right code during the pause: %v", err)
	}
	if n := len(s.helpers(t)); n != 0 {
		t.Errorf("%d helpers got in", n)
	}
}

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

// Every outcome, and no form of the secret in any log or error of both sides.
func TestCodeIsNeverLogged(t *testing.T) { // not parallel: it takes over the logs of the whole program
	s := newSite(t)
	before, flags := log.Writer(), log.Flags()
	standard := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(s.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer func() { slog.SetDefault(standard); log.SetOutput(before); log.SetFlags(flags) }()

	var codes []Code
	outcome := func(c Code, to *url.URL, want error) {
		t.Helper()
		codes = append(codes, c)
		_, err := Join(t.Context(), to, c, newKey(t))
		if !errors.Is(err, want) {
			t.Errorf("got %v, want %v", err, want)
		}
		slog.Error("pairing failed", "error", err, "code", c)
	}
	good := s.code(t, "cabin")
	outcome(good, s.url, nil)
	outcome(good, s.url, ErrCodeUsed)
	expired := s.wrong(9)
	old := time.Now().Add(-time.Hour)
	if _, err := s.db.AddCode(t.Context(), expired.hash(), "test", "late", old, old); err != nil {
		t.Fatal(err)
	}
	outcome(expired, s.url, ErrCodeExpired)
	other := s.code(t, "boat")
	other.Manager[0]++
	outcome(other, s.url, ErrOtherManager)
	for n := range byte(5) {
		outcome(s.wrong(n), s.url, ErrUnknownCode)
	}
	outcome(s.code(t, "barn"), s.url, ErrPaused)
	s.door = newDoor()
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	outcome(good, s.url, errFailed)
	_, err := s.Join(t.Context(), good.Secret, newKey(t).Public().(ed25519.PublicKey))
	slog.Error("join", "error", err)
	_, err = ParseCode(good.String() + "A")
	slog.Error("parse", "error", err)

	all := strings.ToLower(s.logs.String())
	if !strings.Contains(all, "helper paired") || !strings.Contains(all, "wrong pairing code") {
		t.Fatalf("the logs are not complete, so this test proves nothing: %s", all)
	}
	for i, c := range codes {
		hash := c.hash()
		for _, form := range []string{
			c.String()[4:30], hex.EncodeToString(c.Secret[:]), fmt.Sprint(c.Secret), string(c.Secret[:]), strconv.Quote(string(c.Secret[:])),
			strings.TrimRight(base64.StdEncoding.EncodeToString(c.Secret[:]), "="), hex.EncodeToString(hash[:]),
		} {
			if strings.Contains(all, strings.Trim(strings.ToLower(form), `[]"`)) {
				t.Errorf("code %d is in the logs", i)
			}
		}
	}
}
