package helper_test

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

// wire can be cut, and can go silent: bytes vanish, nothing is closed.
type wire struct {
	net.Conn
	silent atomic.Bool
}

func (w *wire) Write(b []byte) (int, error) {
	if w.silent.Load() {
		return len(b), nil
	}
	return w.Conn.Write(b)
}

// connect runs h as the helper, over a real WebSocket as in the product.
func connect(t *testing.T, h http.Handler) (*http.ClientConn, *wire) {
	t.Helper()
	in := make(chan net.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, c, err := link.Accept(w, r); err == nil {
			in <- c
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := link.Dial(t.Context(), u, "cabin")
	if err != nil {
		t.Fatal(err)
	}
	return pair(t, c, <-in, h)
}

// pair runs the link over the two ends of any connection.
func pair(t *testing.T, helper, manager net.Conn, h http.Handler) (*http.ClientConn, *wire) {
	t.Helper()
	mPub, mKey, _ := ed25519.GenerateKey(nil)
	hPub, hKey, _ := ed25519.GenerateKey(nil)
	ctx, cancel := context.WithCancel(context.Background())
	w, ended := &wire{Conn: helper}, make(chan struct{})
	go func() { defer close(ended); _ = link.Serve(ctx, w, hKey, mPub, h) }()
	t.Cleanup(func() { cancel(); <-ended })
	c, err := link.Client(ctx, manager, mKey, hPub, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c, w
}

// within fails the test when something takes longer than a person would wait.
func within[T any](t *testing.T, limit time.Duration, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(limit):
		t.Fatalf("still waiting after %v: %s", limit, what)
		panic("not reached")
	}
}
