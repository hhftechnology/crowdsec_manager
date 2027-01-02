package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/platform"
)

// healthWait is how long the health command waits for an answer. Docker's own check gives it 5 seconds.
const healthWait = 3 * time.Second

// healthCheck asks the running server's /health, so that an image without a shell or curl can be
// checked by Docker. It returns 0 when the server answers 200 OK.
func healthCheck(ctx context.Context, environ []string, stderr io.Writer) int {
	cfg, err := platform.LoadConfig(environ)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bad settings:", err)
		return 1
	}
	addr, err := healthAddress(cfg.Addr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bad settings:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, healthWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/health", http.NoBody)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	// No proxy, also when the environment names one: the server is on this machine.
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "no answer from %s: %v\n", addr, err)
		return 1
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "%s answered %s\n", addr, res.Status)
		return 1
	}
	return 0
}

// healthAddress is where the server can be reached from its own machine. An address that names no host,
// or every host, is reached on the loopback address of the same family.
func healthAddress(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if host == "" {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		if ip.Is4() {
			return net.JoinHostPort("127.0.0.1", port), nil
		}
		return net.JoinHostPort("::1", port), nil
	}
	return net.JoinHostPort(host, port), nil
}
