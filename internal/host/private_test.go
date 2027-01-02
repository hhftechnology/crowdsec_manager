package host_test

import (
	"net/netip"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestPrivate(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.1.2.3": true, "172.17.0.2": true, "192.168.1.1": true, "fd00::1": true, "fd00::1%eth0": true,
		"100.64.0.1": true, "::ffff:10.0.0.1": true,
		"8.8.8.8": false, "::ffff:8.8.8.8": false, "2001:db8::1": false, "0.0.0.0": false, "::": false, "169.254.169.254": false, "fe80::1": false,
		"100.100.100.200": false, "fd00:ec2::254": false, "fd00:ec2::254%eth0": false, "fd20:ce::254": false, "172.32.0.1": false,
	} {
		if got := host.Private(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	if host.Private(netip.Addr{}) {
		t.Error("no address is private")
	}
}
