package auth

import (
	"crypto/tls"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func proxies() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::/64")}
}

func TestForgedForwardedFor(t *testing.T) {
	for name, tc := range map[string]struct {
		peer    string
		forward []string
		want    string
	}{
		"no proxy":                         {"203.0.113.5:4000", nil, "203.0.113.5"},
		"peer not trusted, header ignored": {"203.0.113.5:4000", []string{"1.1.1.1"}, "203.0.113.5"},
		"trusted peer":                     {"10.0.0.2:80", []string{"1.1.1.1, 203.0.113.9"}, "203.0.113.9"},
		"two trusted proxies":              {"10.0.0.2:80", []string{"1.1.1.1, 203.0.113.9, 10.0.0.3"}, "203.0.113.9"},
		"header in two lines":              {"10.0.0.2:80", []string{"1.1.1.1", "203.0.113.9"}, "203.0.113.9"},
		"trusted peer, no header":          {"10.0.0.2:80", nil, "10.0.0.2"},
		"only trusted hops":                {"10.0.0.2:80", []string{"10.0.0.7, 10.0.0.3"}, "10.0.0.7"},
		"garbage from the visitor":         {"10.0.0.2:80", []string{"nonsense, 203.0.113.9"}, "203.0.113.9"},
		"garbage next to a proxy":          {"10.0.0.2:80", []string{"203.0.113.9, nonsense"}, "10.0.0.2"},
		"a hop with a port":                {"10.0.0.2:80", []string{"203.0.113.9:5555"}, "203.0.113.9"},
		"IPv6 hop with a port":             {"[fd00::1]:80", []string{"[2001:db8::7]:5555"}, "2001:db8::7"},
		"IPv4 written as IPv6":             {"[::ffff:10.0.0.2]:80", []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
		"IPv6 proxy":                       {"[fd00::1]:80", []string{"2001:db8::7"}, "2001:db8::7"},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			for _, f := range tc.forward {
				r.Header.Add("X-Forwarded-For", f)
			}
			if got := VisitorAddress(r, proxies()); got != netip.MustParseAddr(tc.want) {
				t.Errorf("got %v, want %s", got, tc.want)
			}
		})
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "not an address"
	if got := VisitorAddress(r, proxies()); got.IsValid() {
		t.Errorf("an address from nothing: %v", got)
	}
}

func TestSecureCookie(t *testing.T) {
	for name, tc := range map[string]struct {
		peer, forward, proto string
		tls                  bool
		want                 bool
	}{
		"plain HTTP at home":                  {peer: "192.168.1.20:5000", want: false},
		"plain HTTP on the same machine":      {peer: "127.0.0.1:5000", want: false},
		"plain HTTP from the internet":        {peer: "203.0.113.5:5000", want: true},
		"plain HTTP over Tailscale":           {peer: "100.101.102.103:5000", want: false},
		"TLS at home":                         {peer: "192.168.1.20:5000", tls: true, want: true},
		"proxy says HTTPS":                    {peer: "10.0.0.2:80", forward: "192.168.1.20", proto: "https", want: true},
		"proxy says HTTP, visitor at home":    {peer: "10.0.0.2:80", forward: "192.168.1.20", proto: "http", want: false},
		"proxy, visitor from the internet":    {peer: "10.0.0.2:80", forward: "203.0.113.9", proto: "http", want: true},
		"untrusted peer pretends HTTP inside": {peer: "203.0.113.5:80", forward: "192.168.1.20", proto: "http", want: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			if tc.forward != "" {
				r.Header.Set("X-Forwarded-For", tc.forward)
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := secure(r, proxies()); got != tc.want {
				t.Errorf("Secure %t, want %t", got, tc.want)
			}
		})
	}
}
