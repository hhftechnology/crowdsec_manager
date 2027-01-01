package link_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

type arrived struct {
	name string
	conn net.Conn
}

// manager is a web server that hands over every helper that connects.
func manager(t testing.TB) (*httptest.Server, <-chan arrived) {
	t.Helper()
	in := make(chan arrived, 1)
	m := http.NewServeMux()
	m.HandleFunc("GET /helper/connect", func(w http.ResponseWriter, r *http.Request) {
		name, c, err := link.Accept(w, r)
		if err != nil {
			return
		}
		in <- arrived{name, c}
	})
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv, in
}

func address(t testing.TB, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// pair runs HTTP/2 over the two ends and returns the manager's side.
func pair(t *testing.T, helper, mgr net.Conn, h http.Handler) *http.ClientConn {
	t.Helper()
	mPub, mKey, _ := ed25519.GenerateKey(nil)
	hPub, hKey, _ := ed25519.GenerateKey(nil)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); _ = link.Serve(ctx, helper, hKey, mPub, h) }()
	t.Cleanup(func() { cancel(); <-ended })
	c, err := link.Client(ctx, mgr, mKey, hPub, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dial(t *testing.T, to string) net.Conn {
	t.Helper()
	c, err := link.Dial(t.Context(), address(t, to), "cabin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// wire sits on the TCP connection between a proxy and the manager.
type wire struct {
	net.Conn
	seen func(b []byte) // may change b
}

func (w wire) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	w.seen(b[:n])
	return n, err
}

func (w wire) Write(b []byte) (int, error) {
	b = bytes.Clone(b)
	w.seen(b)
	return w.Conn.Write(b)
}

// proxy is an ordinary reverse proxy in front of the manager that shows every byte to seen.
func proxy(t *testing.T, to string, seen func([]byte)) string {
	t.Helper()
	p := httputil.NewSingleHostReverseProxy(address(t, to))
	p.Transport = &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return wire{c, seen}, err
	}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestThroughAReverseProxy(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	var mu sync.Mutex
	var wire bytes.Buffer
	c := dial(t, proxy(t, srv.URL, func(b []byte) { mu.Lock(); defer mu.Unlock(); wire.Write(b) }))
	a := <-in
	if a.name != "cabin" {
		t.Errorf("the manager heard the name %q", a.name)
	}
	secret := strings.Repeat("ban 192.0.2.1 ", 100)
	r, err := send(t.Context(), t, pair(t, c, a.conn, routes(nil)), "/echo", strings.NewReader(secret))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != secret {
		t.Fatalf("%q, %v", b, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(wire.String(), "/helper/connect") || wire.Len() < 2*len(secret) {
		t.Fatal("the recording is not complete, so this test proves nothing")
	}
	if strings.Contains(wire.String(), "192.0.2.1") {
		t.Error("the proxy can read what was sent")
	}
}

func TestLineChangedOnTheWay(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	var bad atomic.Bool
	c := dial(t, proxy(t, srv.URL, func(b []byte) {
		if len(b) > 200 && bad.CompareAndSwap(true, false) {
			b[len(b)/2] ^= 1
		}
	}))
	cc := pair(t, c, (<-in).conn, routes(nil))
	bad.Store(true)
	sent := strings.Repeat("x", 4096)
	r, err := send(t.Context(), t, cc, "/echo", strings.NewReader(sent))
	if err == nil {
		defer func() { _ = r.Body.Close() }()
		var b []byte
		if b, err = io.ReadAll(r.Body); err == nil {
			t.Fatalf("no error; got %d bytes, equal: %v", len(b), string(b) == sent)
		}
	}
	if bad.Load() {
		t.Fatal("no byte was changed, so this test proves nothing")
	}
	if r, err := send(t.Context(), t, cc, "/echo", nil); err == nil {
		_ = r.Body.Close()
		t.Error("the connection is still used")
	}
}

func TestNotAManager(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html>Welcome to nginx</html>")
	}))
	defer srv.Close()
	u := address(t, srv.URL)
	u.User = url.UserPassword("me", "hunter2")
	c, err := link.Dial(t.Context(), u, "cabin")
	if err == nil {
		_ = c.Close()
		t.Fatal("connected to a web page")
	}
	if !strings.Contains(err.Error(), "no CrowdSec Manager answers at http://"+u.Host) {
		t.Errorf("the error does not help: %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error holds the password: %v", err)
	}
}

// Whatever secret somebody puts into the address, no error repeats it.
func TestNoSecretInErrors(t *testing.T) {
	t.Parallel()
	page := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(page.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	for _, host := range []string{strings.TrimPrefix(page.URL, "http://"), strings.TrimPrefix(gone.URL, "http://")} {
		for _, to := range []string{"me:hunter2@" + host, "http://hunter2@" + host, "http://me:hunter2@" + host, "http://" + host + "/?token=hunter2", "http://" + host + "/#hunter2", "http://localhost:12/hunter2@" + host} {
			_, err := link.Dial(t.Context(), address(t, to), "cabin")
			if err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: %v", to, err)
			}
		}
	}
}

func TestRedirects(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	var calls atomic.Int32
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, r.URL.String(), http.StatusFound)
	}))
	t.Cleanup(loop.Close)
	if _, err := link.Dial(t.Context(), address(t, loop.URL), "cabin"); err == nil || calls.Load() > 4 {
		t.Errorf("%d calls in a circle, %v", calls.Load(), err)
	}
	once := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+r.URL.String(), http.StatusMovedPermanently)
	}))
	t.Cleanup(once.Close)
	dial(t, once.URL)
	if a := <-in; a.name != "cabin" {
		t.Errorf("the manager heard %q", a.name)
	}
}

// Neither side can fill the memory of the other with headers.
func TestHugeHeaders(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("x", 900<<10) // below the 1 MB that Go allows
	m := http.NewServeMux()
	m.Handle("/", routes(nil))
	m.HandleFunc("/header", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Big", huge) })
	m.HandleFunc("/trailer", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hi")
		w.Header().Set(http.TrailerPrefix+"Big", huge)
	})
	for _, path := range []string{"/header", "/trailer", "/echo"} {
		srv, in := manager(t)
		cc := pair(t, dial(t, srv.URL), (<-in).conn, m)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://helper"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if path == "/echo" {
			r.Header.Set("Big", huge)
		}
		a, err := cc.RoundTrip(r)
		if err != nil {
			continue
		}
		_, err = io.Copy(io.Discard, a.Body)
		_ = a.Body.Close()
		if err == nil && a.StatusCode == http.StatusOK {
			t.Errorf("%s: 900 KB of headers came through", path)
		}
	}
}

// A small answer must not unpack itself into a large one.
func TestNothingIsUnpacked(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	asked := make(chan string, 1)
	cc := pair(t, dial(t, srv.URL), (<-in).conn, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- r.Header.Get("Accept-Encoding")
	}))
	r, err := send(t.Context(), t, cc, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if a := <-asked; a != "" {
		t.Errorf("asked for %q", a)
	}
}

func TestNobodyThere(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	u := address(t, srv.URL)
	srv.Close()
	u.User = url.UserPassword("me", "hunter2")
	_, err := link.Dial(t.Context(), u, "cabin")
	if err == nil || !strings.Contains(err.Error(), u.Host) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("got %v", err)
	}
}

func TestAddressAndName(t *testing.T) {
	t.Parallel()
	srv, _ := manager(t)
	for _, to := range []string{"ftp://manager.example", "manager.example:8080", "https://"} {
		if _, err := link.Dial(t.Context(), address(t, to), "cabin"); err == nil || !strings.Contains(err.Error(), "http://") {
			t.Errorf("%s: %v", to, err)
		}
	}
	for _, name := range []string{"", "two\nlines", "\xff", strings.Repeat("x", 65), "   ", "\u3164", "\u2800", "a\u202eb"} {
		if _, err := link.Dial(t.Context(), address(t, srv.URL), name); err == nil {
			t.Errorf("the name %q is accepted when calling", name)
		}
		r, err := http.Get(srv.URL + "/helper/connect?name=" + url.QueryEscape(name))
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("the name %q gets %s", name, r.Status)
		}
	}
}

// An address may have a folder, and the name any letters.
func TestBelowAFolder(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	front := httptest.NewServer(http.StripPrefix("/csm", httputil.NewSingleHostReverseProxy(address(t, srv.URL))))
	t.Cleanup(front.Close)
	c, err := link.Dial(t.Context(), address(t, front.URL+"/csm/"), "Hütte & Söhne")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if a := <-in; a.name != "Hütte & Söhne" {
		t.Errorf("the manager heard %q", a.name)
	}
}

// The proxy settings are read once per program, so this test starts itself again.
func TestThroughTheSystemProxy(t *testing.T) {
	if os.Getenv("LINK_TEST_CHILD") != "" {
		dial(t, "http://manager.invalid")
		return
	}
	t.Parallel()
	srv, in := manager(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestThroughTheSystemProxy$")
	cmd.Env = append(os.Environ(), "LINK_TEST_CHILD=1", "HTTP_PROXY="+srv.URL, "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a := <-in; a.name != "cabin" {
		t.Errorf("the manager heard %q", a.name)
	}
}

// raw is somebody who speaks WebSocket but is no helper.
func raw(t testing.TB, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.Dial(t.Context(), srv.URL+"/helper/connect?name=x", nil) //nolint:bodyclose // the library says: never close it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func client(ctx context.Context, c net.Conn) error {
	_, key, _ := ed25519.GenerateKey(nil)
	pub, _, _ := ed25519.GenerateKey(nil)
	_, err := link.Client(ctx, c, key, pub, time.Second)
	return err
}

func TestHugeMessage(t *testing.T) {
	srv, in := manager(t)
	c := raw(t, srv)
	a := <-in
	// A TLS record that never ends up complete keeps the manager reading.
	msg := make([]byte, 10<<20)
	copy(msg, []byte{22, 3, 1, 0x40, 0})
	go func() { _ = c.Write(t.Context(), websocket.MessageBinary, msg) }()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	n, err := io.Copy(io.Discard, struct{ io.Reader }{a.conn})
	runtime.ReadMemStats(&after)
	if err == nil || n > 64<<10+1 { // the library reads one byte more to notice
		t.Errorf("%d bytes of one message came through, %v", n, err)
	}
	if kb := (after.TotalAlloc - before.TotalAlloc) >> 10; kb > 1024 {
		t.Errorf("used %d KB for it", kb)
	}
	if _, err := a.conn.Write([]byte("x")); err == nil {
		t.Error("the connection is still open")
	}
}

// Nothing of ours may be larger than what the other side takes.
func TestLargestMessage(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	c := dial(t, srv.URL)
	a := <-in
	for _, way := range [][2]net.Conn{{c, a.conn}, {a.conn, c}} {
		sent := bytes.Repeat([]byte("0123456789abcdef"), 20<<10) // 320 KB in one call
		go func() {
			if n, err := way[0].Write(sent); n != len(sent) || err != nil {
				t.Errorf("wrote %d of %d, %v", n, len(sent), err)
			}
		}()
		got := make([]byte, len(sent))
		if _, err := io.ReadFull(way[1], got); err != nil || !bytes.Equal(sent, got) {
			t.Fatal("arrived different:", err)
		}
	}
}

func TestSilentLineEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		go func() { _, _ = io.Copy(io.Discard, b) }()
		start := time.Now()
		if err := client(t.Context(), a); err == nil {
			t.Fatal("agreed with nobody")
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("waited %v", d)
		}
	})
}

// A closed connection must end at once, also when the other side is dead.
func TestCloseDoesNotWait(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	_ = raw(t, srv) // never reads, so it never answers a goodbye
	a := <-in
	start := time.Now()
	_ = a.conn.Close()
	if d := time.Since(start); d > time.Second {
		t.Errorf("closing took %v", d)
	}
}

// The connection outlives the call that made it.
func TestContextOnlyForConnecting(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	ctx, cancel := context.WithCancel(t.Context())
	c, err := link.Dial(ctx, address(t, srv.URL), "cabin")
	if err != nil {
		t.Fatal(err)
	}
	a := <-in
	cancel()
	r, err := send(t.Context(), t, pair(t, c, a.conn, routes(nil)), "/echo", strings.NewReader("hi"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
}

// Uploads that the helper does not read yet must not stop other requests.
func TestSlowHandlersBlockNobody(t *testing.T) {
	t.Parallel()
	srv, in := manager(t)
	m := http.NewServeMux()
	m.Handle("/", routes(nil))
	m.HandleFunc("/stuck", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	c := dial(t, srv.URL)
	cc := pair(t, c, (<-in).conn, m)
	for range 31 {
		r, err := send(t.Context(), t, cc, "/stuck", bytes.NewReader(make([]byte, 4<<20)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
	}
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	r, err := send(ctx, t, cc, "/echo", strings.NewReader("hi"))
	if err != nil {
		t.Fatal("stuck uploads block others:", err)
	}
	defer func() { _ = r.Body.Close() }()
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "hi" {
		t.Fatal(string(b), err)
	}
}

func FuzzAccept(f *testing.F) {
	srv, in := manager(f)
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{22, 3, 3, 0, 1, 2})
	hello, _ := base64.StdEncoding.DecodeString("FgMBAAUBAAABAw==")
	f.Add(hello)
	f.Fuzz(func(t *testing.T, b []byte) {
		c := raw(t, srv)
		a := <-in
		go func() {
			_ = c.Write(t.Context(), websocket.MessageBinary, b)
			_ = c.CloseNow()
		}()
		start := time.Now()
		if err := client(t.Context(), a.conn); err == nil {
			t.Error("agreed on encryption with random bytes")
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("took %v", d)
		}
	})
}
