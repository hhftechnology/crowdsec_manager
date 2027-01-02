package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The address of the manager is https://, its certificate is fine today, and our clock is wrong.
func TestWrongClock(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]time.Duration{"right": 0, "ten years ahead": 87600 * time.Hour, "ten years behind": -87600 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u, roots := httpsManager(t, net.IPv4(127, 0, 0, 1), nil)
			c, err := dial(t.Context(), u, "cabin", &tls.Config{RootCAs: roots, Time: clock(off)})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
		})
	}
}

// Forgiving the date must not forgive anything else.
func TestWrongClockStillChecksTheCertificate(t *testing.T) {
	t.Parallel()
	u, roots := httpsManager(t, net.IPv4(192, 0, 2, 1), nil) // made for another address
	_, others := httpsManager(t, net.IPv4(127, 0, 0, 1), nil)
	for name, r := range map[string]*x509.CertPool{"other address": roots, "unknown issuer": others} {
		for _, off := range []time.Duration{0, 87600 * time.Hour} {
			if c, err := dial(t.Context(), u, "cabin", &tls.Config{RootCAs: r, Time: clock(off)}); err == nil {
				_ = c.Close()
				t.Errorf("%s, clock off by %v: connected", name, off)
			}
		}
	}
}

// An expired certificate may be a stolen one, so it gets no password.
func TestExpiredCertificateGetsNoPassword(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]time.Duration{"expired": 87600 * time.Hour, "not valid yet": -87600 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u, roots := httpsManager(t, net.IPv4(127, 0, 0, 1), nil)
			u.User = url.UserPassword("me", "hunter2")
			c, err := dial(t.Context(), u, "cabin", &tls.Config{RootCAs: roots, Time: clock(off)})
			if err == nil {
				_ = c.Close()
			}
			if off < 0 && err != nil {
				t.Error(err)
			}
			if off > 0 && (err == nil || !strings.Contains(err.Error(), "clock") || strings.Contains(err.Error(), "hunter2")) {
				t.Errorf("got %v", err)
			}
		})
	}
}

// The same for the password of a system proxy, also when only a redirect leads to it.
// Proxy settings are read once per program, so this starts itself again.
func TestExpiredProxyGetsNoPassword(t *testing.T) {
	if p := os.Getenv("LINK_TEST_ROOT"); p != "" {
		pemRoot, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pemRoot)
		redirect := httptest.NewServer(http.RedirectHandler("http://other.invalid/", http.StatusFound))
		defer redirect.Close()
		for _, to := range []string{"https://manager.invalid", redirect.URL} { // no proxy is used for 127.0.0.1
			u, err := url.Parse(to)
			if err != nil {
				t.Fatal(err)
			}
			_, err = dial(t.Context(), u, "cabin", &tls.Config{RootCAs: roots, Time: clock(87600 * time.Hour)})
			if err == nil || !strings.Contains(err.Error(), "clock") || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: %v", to, err)
			}
		}
		return
	}
	t.Parallel()
	var calls atomic.Int32
	u, roots := httpsManager(t, net.IPv4(127, 0, 0, 1), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	conn, err := (&tls.Dialer{Config: &tls.Config{RootCAs: roots}}).DialContext(t.Context(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[len(certs)-1].Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestExpiredProxyGetsNoPassword$")
	u.User = url.UserPassword("me", "hunter2")
	cmd.Env = append(os.Environ(), "LINK_TEST_ROOT="+root, "HTTPS_PROXY="+u.String(), "HTTP_PROXY="+u.String(), "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if calls.Load() > 0 {
		t.Error("the proxy with the expired certificate was asked, with the password")
	}
}

func TestNoWayBackToHTTP(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(plain.Close)
	u, roots := httpsManager(t, net.IPv4(127, 0, 0, 1), http.RedirectHandler(plain.URL, http.StatusFound))
	if _, err := dial(t.Context(), u, "cabin", &tls.Config{RootCAs: roots}); err == nil || calls.Load() > 0 {
		t.Errorf("%d calls without encryption, %v", calls.Load(), err)
	}
}

// The other side agrees on encryption and then stops reading.
func TestClientKeepsToItsContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		aPub, aKey, _ := ed25519.GenerateKey(nil)
		bPub, bKey, _ := ed25519.GenerateKey(nil)
		x, y := net.Pipe()
		defer func() { _ = y.Close() }()
		cfg, err := config(bKey, aPub)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = tls.Server(y, cfg).HandshakeContext(t.Context()) }()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		start := time.Now()
		if _, err := Client(ctx, x, aKey, bPub, time.Minute); err == nil {
			t.Error("connected to somebody who does not read")
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("returned after %v", d)
		}
	})
}

// A stop in the moment between agreeing on encryption and serving must not leave the connection open.
func TestStopBeforeServing(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 5000 {
		a, b := net.Pipe()
		if err := serve(ctx, a, http.NotFoundHandler()); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.Copy(io.Discard, b); err != nil {
			t.Fatal("the connection is still open:", err)
		}
	}
}

func TestSameKeyOnBothEnds(t *testing.T) {
	t.Parallel()
	pub, key, _ := ed25519.GenerateKey(nil)
	for name, start := range map[string]func(net.Conn) error{
		"helper":  func(c net.Conn) error { return Serve(t.Context(), c, key, pub, http.NotFoundHandler()) },
		"manager": func(c net.Conn) error { _, err := Client(t.Context(), c, key, pub, time.Minute); return err },
	} {
		a, b := net.Pipe()
		if err := start(a); err == nil || !strings.Contains(err.Error(), "same key") {
			t.Errorf("%s: a copied key is not noticed: %v", name, err)
		}
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("%s: the connection is still open: %v", name, err)
		}
	}
}

// Inside the connection dates play no part at all.
func TestWrongClockInside(t *testing.T) {
	t.Parallel()
	aPub, aKey, _ := ed25519.GenerateKey(nil)
	bPub, bKey, _ := ed25519.GenerateKey(nil)
	a, err := config(aKey, bPub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := config(bKey, aPub)
	if err != nil {
		t.Fatal(err)
	}
	a.Time = clock(87600 * time.Hour)
	x, y := net.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- handshake(t.Context(), tls.Server(x, b)) }()
	if err := handshake(t.Context(), tls.Client(y, a)); err != nil {
		t.Error(err)
	}
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func clock(off time.Duration) func() time.Time {
	return func() time.Time { return time.Now().Add(off) }
}

// httpsManager has a certificate for ip that is valid for 90 days, from its own issuer.
func httpsManager(t *testing.T, ip net.IP, h http.Handler) (*url.URL, *x509.CertPool) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.AddDate(-5, 0, 0), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if ca, err = x509.ParseCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 90), IPAddresses: []net.IP{ip}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if h == nil {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, c, err := Accept(w, r); err == nil {
				go func() { <-ctx.Done(); _ = c.Close() }()
			}
		})
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, caDER}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return u, roots
}
