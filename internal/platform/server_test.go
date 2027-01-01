package platform

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestServeFinishesARunningRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	var finished atomic.Bool
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-time.After(time.Second) // the work that shutdown has to wait for
		if err := r.Context().Err(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		finished.Store(true)
	})
	address := make(chan net.Addr, 1)
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, "127.0.0.1:0", slow, func(a net.Addr) { address <- a }) }()

	status := make(chan int, 1)
	url := "http://" + (<-address).String()
	go func() {
		res, err := http.Get(url)
		if err != nil {
			t.Error(err)
			status <- 0
			return
		}
		_ = res.Body.Close()
		status <- res.StatusCode
	}()
	<-started
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if !finished.Load() {
		t.Fatal("Serve returned while the request was still running")
	}
	if got := <-status; got != http.StatusOK {
		t.Fatalf("status = %d", got)
	}
}

func TestServeWithoutReady(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Serve(ctx, "127.0.0.1:0", http.NotFoundHandler(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestServeNamesTheAddressItCannotUse(t *testing.T) {
	err := Serve(context.Background(), "127.0.0.1:70000", http.NotFoundHandler(), nil)
	var cause *net.OpError
	var addr *net.AddrError
	if err == nil || !strings.Contains(err.Error(), "listen on 127.0.0.1:70000") {
		t.Fatalf("err = %v", err)
	}
	if !errors.As(err, &cause) && !errors.As(err, &addr) {
		t.Fatalf("cause lost: %v", err)
	}
}

// pipes is a listener without sockets, so synctest can run the 10 s wait on its own clock.
type pipes struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	broken error
	stuck  error // what Close answers
}

func newPipes() *pipes {
	return &pipes{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (p *pipes) Accept() (net.Conn, error) {
	if p.broken != nil {
		return nil, p.broken
	}
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipes) Close() error {
	p.once.Do(func() { close(p.closed) })
	return p.stuck
}

func (p *pipes) Addr() net.Addr { return &net.TCPAddr{} }

func TestServeClosesARequestThatTakesTooLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		l := newPipes()
		stuck := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done() // ends only when the connection is closed
		})
		served := make(chan error, 1)
		go func() { served <- serve(ctx, l, stuck) }()

		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		l.conns <- server
		if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		start := time.Now()
		cancel()
		synctest.Wait()
		select {
		case <-l.closed:
		default:
			t.Fatal("still accepting after ctx ended")
		}
		err := <-served
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "still running after 10s") {
			t.Fatalf("err = %v", err)
		}
		if waited := time.Since(start); waited != 10*time.Second {
			t.Fatalf("waited %s", waited)
		}
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("connection not closed: %v", err)
		}
	})
}

func TestServeReportsAFailingListener(t *testing.T) {
	l := newPipes()
	l.broken = errors.New("network gone")
	err := serve(context.Background(), l, http.NotFoundHandler())
	if !errors.Is(err, l.broken) {
		t.Fatalf("err = %v", err)
	}
}

func TestServeDoesNotBlameRequestsForAFailingClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		l := newPipes()
		l.stuck = errors.New("cannot close")
		served := make(chan error, 1)
		go func() { served <- serve(ctx, l, http.NotFoundHandler()) }()
		synctest.Wait()
		cancel()
		err := <-served
		if !errors.Is(err, l.stuck) || strings.Contains(err.Error(), "still running") {
			t.Fatalf("err = %v", err)
		}
	})
}
