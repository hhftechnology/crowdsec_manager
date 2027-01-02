package link_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// line can go dead: bytes vanish, nothing is closed.
type line struct {
	net.Conn
	dead *atomic.Bool
}

func (l line) Write(b []byte) (int, error) {
	if l.dead.Load() {
		return len(b), nil
	}
	return l.Conn.Write(b)
}

type setup struct {
	dead   atomic.Bool
	ended  chan error
	stop   context.CancelFunc
	client *http.ClientConn
	err    error
}

// connect runs both sides over a real WebSocket, as in the product. wrong makes the manager expect another key.
func connect(t *testing.T, h http.Handler, wrong bool) *setup {
	t.Helper()
	mPub, mKey, _ := ed25519.GenerateKey(nil)
	hPub, hKey, _ := ed25519.GenerateKey(nil)
	if wrong {
		hPub, _, _ = ed25519.GenerateKey(nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &setup{ended: make(chan error, 1), stop: cancel}
	srv, in := manager(t)
	c, err := link.Dial(ctx, address(t, srv.URL), "cabin")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		s.ended <- link.Serve(ctx, line{c, &s.dead}, hKey, mPub, h)
	}()
	s.client, s.err = link.Client(ctx, (<-in).conn, mKey, hPub, time.Second)
	return s
}

func send(ctx context.Context, t *testing.T, c *http.ClientConn, path string, body io.Reader) (*http.Response, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://helper"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	return c.RoundTrip(r)
}

func routes(stopped chan struct{}) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "Exit")
		_, _ = io.Copy(w, r.Body)
		w.Header().Set("Exit", "3")
	})
	m.HandleFunc("/wait", func(_ http.ResponseWriter, r *http.Request) {
		stopped <- struct{}{} // started
		<-r.Context().Done()
		stopped <- struct{}{}
	})
	m.HandleFunc("/endless", func(w http.ResponseWriter, _ *http.Request) {
		b := make([]byte, 32<<10)
		for {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})
	return m
}

func TestManyRequestsAtOnce(t *testing.T) {
	t.Parallel()
	s := connect(t, routes(nil), false)
	if s.err != nil {
		t.Fatal(s.err)
	}
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			in := bytes.Repeat([]byte{byte(i)}, 1<<20)
			r, err := send(t.Context(), t, s.client, "/echo", bytes.NewReader(in))
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = r.Body.Close() }()
			out, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(in, out) || r.Trailer.Get("Exit") != "3" {
				t.Errorf("request %d: %d bytes back, exit %q, %v", i, len(out), r.Trailer.Get("Exit"), err)
			}
		})
	}
	wg.Wait()
}

func TestCancelReachesTheHelper(t *testing.T) {
	t.Parallel()
	stopped := make(chan struct{}, 1)
	s := connect(t, routes(stopped), false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { <-stopped; cancel() }() // only once the helper has started
	if r, err := send(ctx, t, s.client, "/wait", nil); err == nil {
		_ = r.Body.Close()
		t.Fatal("no error after cancelling")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the helper keeps working for nobody")
	}
}

func TestAtMost32AtOnce(t *testing.T) {
	t.Parallel()
	started, release := make(chan struct{}, 40), make(chan struct{})
	s := connect(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { started <- struct{}{}; <-release }), false)
	var wg sync.WaitGroup
	// The limit arrives with the first answer. Requests sent before that are refused and have to be sent again.
	go func() { <-started; release <- struct{}{} }()
	if r, err := send(t.Context(), t, s.client, "/", nil); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
	}
	for range 40 {
		wg.Go(func() {
			r, err := send(t.Context(), t, s.client, "/", nil)
			if err != nil {
				t.Error(err)
				return
			}
			_ = r.Body.Close()
		})
	}
	for range 32 {
		<-started
	}
	select {
	case <-started:
		t.Error("the helper works on a 33rd request")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	wg.Wait()
}

func TestSlowReadersCostLittleAndBlockNobody(t *testing.T) {
	s := connect(t, routes(nil), false)
	before := heap()
	for range 31 {
		r, err := send(t.Context(), t, s.client, "/endless", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }() // nobody reads
	}
	time.Sleep(300 * time.Millisecond)
	if mb := (heap() - before) >> 20; mb > 20 {
		t.Errorf("both ends use %d MB for 31 waiting answers, at most 20 expected", mb)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	r, err := send(ctx, t, s.client, "/echo", strings.NewReader("hi"))
	if err != nil {
		t.Fatal("slow readers block others:", err)
	}
	defer func() { _ = r.Body.Close() }()
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "hi" {
		t.Fatal(string(b), err)
	}
}

func heap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func TestDeadLineIsNoticed(t *testing.T) {
	t.Parallel()
	s := connect(t, routes(nil), false)
	s.dead.Store(true)
	start := time.Now()
	r, err := send(t.Context(), t, s.client, "/echo", strings.NewReader("hi"))
	if err == nil {
		_ = r.Body.Close()
		t.Fatal("an answer over a dead line")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("noticed only after %v", d)
	}
}

// forward passes bytes on. On a dead line they vanish, and nobody hears that the other end closed.
func forward(from, to net.Conn, dead *atomic.Bool) {
	b := make([]byte, 64<<10)
	for {
		n, err := from.Read(b)
		if err != nil {
			if !dead.Load() {
				_ = to.Close()
			}
			return
		}
		if !dead.Load() {
			_, _ = to.Write(b[:n])
		}
	}
}

// Each side notices by itself: a ping after 15 s of silence, 10 s to answer.
func TestBothSidesNoticeADeadLine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		mPub, mKey, _ := ed25519.GenerateKey(nil)
		hPub, hKey, _ := ed25519.GenerateKey(nil)
		var dead atomic.Bool
		a, x := net.Pipe()
		y, b := net.Pipe()
		go forward(x, y, &dead)
		go forward(y, x, &dead)
		helper := make(chan time.Time, 1)
		go func() {
			_ = link.Serve(t.Context(), a, hKey, mPub, routes(nil))
			helper <- time.Now()
		}()
		c, err := link.Client(t.Context(), b, mKey, hPub, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		r, err := send(t.Context(), t, c, "/echo", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		synctest.Wait()
		dead.Store(true)
		start := time.Now()
		if r, err := send(t.Context(), t, c, "/echo", nil); err == nil {
			_ = r.Body.Close()
			t.Error("an answer over a dead line")
		}
		if d := time.Since(start); d < 15*time.Second || d > 26*time.Second {
			t.Errorf("the manager noticed after %v", d)
		}
		if d := (<-helper).Sub(start); d < 15*time.Second || d > 26*time.Second {
			t.Errorf("the helper noticed after %v", d)
		}
	})
}

func TestWrongKeyIsRefused(t *testing.T) {
	t.Parallel()
	s := connect(t, routes(nil), true)
	if !errors.Is(s.err, link.ErrWrongKey) {
		t.Fatalf("got %v", s.err)
	}
	if err := <-s.ended; err == nil {
		t.Error("the helper served a manager that refused it")
	}
}

func TestStopEndsIt(t *testing.T) {
	t.Parallel()
	s := connect(t, routes(nil), false)
	s.stop()
	select {
	case err := <-s.ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still running after stop")
	}
}
