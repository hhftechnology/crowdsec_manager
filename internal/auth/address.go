package auth

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// VisitorAddress returns the address of whoever sent r. X-Forwarded-For counts only when the peer is a
// trusted proxy: it is read from the right, and every trusted proxy in it is skipped. The first hop
// that is not trusted is the visitor. A hop that can't be read stops the walk at the last good one,
// because anything to its left may be made up.
func VisitorAddress(r *http.Request, trusted []netip.Prefix) netip.Addr {
	at := peer(r)
	if !at.IsValid() || !isTrusted(at, trusted) {
		return at
	}
	hops := hopsOf(r.Header.Values("X-Forwarded-For"))
	for _, h := range slices.Backward(hops) {
		next, ok := parseHop(h)
		if !ok {
			return at
		}
		at = next
		if !isTrusted(at, trusted) {
			return at
		}
	}
	return at
}

// secure tells whether the session cookie must be Secure. It is, unless the request came over
// plain HTTP from a private address: at home, without TLS, a browser would drop a Secure cookie.
func secure(r *http.Request, trusted []netip.Prefix) bool {
	if r.TLS != nil {
		return true
	}
	if isTrusted(peer(r), trusted) {
		if protos := hopsOf(r.Header.Values("X-Forwarded-Proto")); len(protos) > 0 && strings.EqualFold(protos[len(protos)-1], "https") {
			return true
		}
	}
	v := VisitorAddress(r, trusted)
	return !v.IsPrivate() && !v.IsLoopback() && !v.IsLinkLocalUnicast() && !sharedRange().Contains(v)
}

// sharedRange is 100.64.0.0/10, where Tailscale and carriers' shared NAT give out addresses.
func sharedRange() netip.Prefix { return netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10) }

func peer(r *http.Request) netip.Addr {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	a, err := netip.ParseAddr(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func hopsOf(lines []string) []string {
	var hops []string
	for _, line := range lines {
		for h := range strings.SplitSeq(line, ",") {
			hops = append(hops, strings.TrimSpace(h))
		}
	}
	return hops
}

func parseHop(h string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(h); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}
