package platform

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Caller says which address a request came from. What a header claims counts only if one of our own proxies
// sent it: each proxy adds the address it was called from at the end, and all before that can be invented.
func (c Config) Caller(r *http.Request) netip.Addr {
	peer, _ := parseCaller(r.RemoteAddr) // what the web server writes there is an address, except on a Unix socket
	if !c.trusts(peer) {
		return peer
	}
	for _, header := range slices.Backward(r.Header.Values("X-Forwarded-For")) {
		for more := true; more; {
			last := header
			if at := strings.LastIndexByte(header, ','); at >= 0 {
				header, last = header[:at], header[at+1:]
			} else {
				more = false
			}
			a, ok := parseCaller(strings.TrimSpace(last))
			if !ok {
				return peer // who wrote that is not known, so the last one that is known answers for it
			}
			if peer = a; !c.trusts(a) {
				return a
			}
		}
	}
	return peer
}

func (c Config) trusts(a netip.Addr) bool {
	return slices.ContainsFunc(c.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

// parseCaller reads an address with or without a port. Each address comes out in one spelling only.
func parseCaller(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		p, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = p.Addr()
	}
	return a.Unmap().WithZone(""), true
}
