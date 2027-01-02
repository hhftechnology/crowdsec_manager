package platform

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestCaller(t *testing.T) {
	cfg := Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}}
	for _, tt := range []struct {
		name, peer string
		forwarded  []string
		want       string
	}{
		{"no proxy", "192.0.2.1:5000", nil, "192.0.2.1"},
		{"a header from a stranger", "192.0.2.1:5000", []string{"198.51.100.7"}, "192.0.2.1"},
		{"through a proxy", "10.0.0.1:5000", []string{"198.51.100.7"}, "198.51.100.7"},
		{"the caller wrote more in front", "10.0.0.1:5000", []string{"203.0.113.9, 198.51.100.7"}, "198.51.100.7"},
		{"through two proxies", "10.0.0.1:5000", []string{"203.0.113.9, 198.51.100.7, 10.0.0.2"}, "198.51.100.7"},
		{"several headers", "10.0.0.1:5000", []string{"203.0.113.9", "198.51.100.7,10.0.0.2"}, "198.51.100.7"},
		{"IPv6 and mapped", "[2001:db8::1]:5000", []string{"2600::1", "::ffff:10.0.0.2"}, "2600::1"},
		{"a mapped proxy", "[::ffff:10.0.0.1]:5000", []string{"198.51.100.7"}, "198.51.100.7"},
		{"with a port", "10.0.0.1:5000", []string{"198.51.100.7:1234"}, "198.51.100.7"},
		{"IPv6 with a port", "10.0.0.1:5000", []string{"[2600::1]:1234"}, "2600::1"},
		{"no header from the proxy", "10.0.0.1:5000", nil, "10.0.0.1"},
		{"nonsense from the proxy", "10.0.0.1:5000", []string{"198.51.100.7, unknown"}, "10.0.0.1"},
		{"nonsense after a proxy", "10.0.0.1:5000", []string{"198.51.100.7, , 10.0.0.2"}, "10.0.0.2"},
		{"only proxies", "10.0.0.1:5000", []string{"10.0.0.3, 10.0.0.2"}, "10.0.0.3"},
		{"with a zone", "[fe80::1%eth0]:5000", nil, "fe80::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{RemoteAddr: tt.peer, Header: http.Header{"X-Forwarded-For": tt.forwarded}}
			if got := cfg.Caller(r); got != netip.MustParseAddr(tt.want) {
				t.Errorf("got %v, want %s", got, tt.want)
			}
		})
	}
	if got := cfg.Caller(&http.Request{RemoteAddr: "@"}); got.IsValid() {
		t.Errorf("no address at all: got %v", got)
	}
}

// A proxy that we were not told about hides who calls. That is worth one line, not one for each request.
func TestUnknownProxyIsLoggedOnce(t *testing.T) {
	cfg := Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	var logs bytes.Buffer
	caller := cfg.Callers(slog.New(slog.NewTextHandler(&logs, nil)))
	ask := func(peer, forwarded, want string) {
		t.Helper()
		r := &http.Request{RemoteAddr: peer, Header: http.Header{}}
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		if got := caller(r); got != netip.MustParseAddr(want) {
			t.Errorf("got %v, want %s", got, want)
		}
	}
	ask("10.0.0.1:1", "198.51.100.7", "198.51.100.7")
	ask("192.0.2.1:1", "", "192.0.2.1")
	if logs.Len() != 0 {
		t.Errorf("nothing was wrong: %s", logs.String())
	}
	for range 3 {
		ask("192.0.2.1:1", "198.51.100.7", "192.0.2.1")
	}
	if all := logs.String(); strings.Count(all, "\n") != 1 || !strings.Contains(all, "CSM_TRUSTED_PROXIES") || !strings.Contains(all, "192.0.2.1") {
		t.Errorf("log: %s", all)
	}
}
