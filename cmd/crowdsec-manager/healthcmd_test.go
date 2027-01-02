package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthCommandAnswersWhenTheServerIsUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(health))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"health"}, []string{"CSM_ADDR=:" + port}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, stderr %q", code, stderr.String())
	}
}

func TestHealthCommandFailsWhenTheServerIsDown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there any more
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"health"}, []string{"CSM_ADDR=" + addr}, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), addr) {
		t.Fatalf("stderr %q does not name %s", stderr.String(), addr)
	}
}

func TestHealthCommandFailsOnAnAnswerOtherThanOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"health"}, []string{"CSM_ADDR=" + srv.Listener.Addr().String()}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "500") {
		t.Fatalf("code = %d, stderr %q", code, stderr.String())
	}
}

func TestHealthCommandRefusesBadSettings(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"health"}, []string{"CSM_ADDR=nonsense"}, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}

func TestHealthAddress(t *testing.T) {
	for addr, want := range map[string]string{
		":8080":            "127.0.0.1:8080",
		"0.0.0.0:9000":     "127.0.0.1:9000",
		"[::]:8080":        "[::1]:8080",
		"127.0.0.1:8080":   "127.0.0.1:8080",
		"192.0.2.10:8080":  "192.0.2.10:8080",
		"manager.lan:8080": "manager.lan:8080",
	} {
		if got, err := healthAddress(addr); err != nil || got != want {
			t.Errorf("healthAddress(%q) = %q, %v; want %q", addr, got, err, want)
		}
	}
}
