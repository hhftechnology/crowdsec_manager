package host

import "net/netip"

// Private reports whether ip can only be on this machine or in a network of its owner. Where CrowdSec's
// or Docker's own address is asked for, no other is used.
func Private(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	switch ip.String() {
	case "100.100.100.200", "fd00:ec2::254", "fd20:ce::254":
		return false // here clouds give their machines keys; the fourth, 169.254.169.254, is link-local
	}
	// 100.64.0.0/10 is what providers and Tailscale use inside their networks. It is not public.
	shared := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), 10)
	return ip.IsLoopback() || ip.IsPrivate() || shared.Contains(ip)
}
