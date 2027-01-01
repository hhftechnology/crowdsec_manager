package store

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func noon() time.Time { return time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC) }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func ipBan(id int64, a string) Ban {
	return Ban{ID: id, Scope: "ip", First: addr(a), Last: addr(a), Action: "ban", Reason: "crowdsecurity/http-probing", Origin: "crowdsec", Ends: noon().Add(time.Hour)}
}

func rangeBan(id int64, cidr string) Ban {
	p := netip.MustParsePrefix(cidr).Masked()
	end := p.Addr().AsSlice()
	for i := p.Bits(); i < len(end)*8; i++ {
		end[i/8] |= 0x80 >> (i % 8)
	}
	b := ipBan(id, p.Addr().String())
	b.Scope = "range"
	b.Last, _ = netip.AddrFromSlice(end)
	return b
}

// at returns the numbers of the bans that hit an address at noon.
func at(t testing.TB, db *DB, site int64, a string) []int64 {
	t.Helper()
	bans, err := db.BansAt(t.Context(), site, addr(a), noon())
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, b := range bans {
		got = append(got, b.ID)
	}
	return got
}

func TestRangeContainsAddress(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, true, rangeBan(1, "192.0.2.0/29"), rangeBan(2, "2001:db8:1::/48"), ipBan(3, "::ffff:198.51.100.1"))
	for a, want := range map[string][]int64{
		"192.0.2.0":             {1},
		"192.0.2.7":             {1},
		"192.0.2.8":             nil,
		"::ffff:192.0.2.7":      {1},
		"::ffff:192.0.2.7%eth0": {1},
		"2001:db8::1":           nil,
		"2001:db8:1::9":         {2},
		"2001:db8:1::9%eth0":    {2},
		"198.51.100.1":          {3},
		"c000:207::":            nil, // starts with the same bytes as 192.0.2.7
	} {
		if got := at(t, db, site, a); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", a, got, want)
		}
	}
}

// The quick question must give the same answer as looking at every ban.
func TestBansAtFindsWhatACompleteSearchFinds(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	r := rand.New(rand.NewPCG(1, 2))
	some := func(six bool) netip.Addr { // few different bits, so that many hit
		if six {
			return netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(r.IntN(4)), 15: byte(r.IntN(256))})
		}
		return netip.AddrFrom4([4]byte{192, 0, byte(r.IntN(4)), byte(r.IntN(256))})
	}
	var bans []Ban
	var nets []netip.Prefix
	for id := range int64(600) {
		a := some(id%2 == 0)
		p := netip.PrefixFrom(a, r.IntN(a.BitLen()+1)).Masked()
		nets = append(nets, p)
		bans = append(bans, rangeBan(id+1, p.String()))
	}
	put(t, db, site, true, bans...)
	for i := range 300 {
		a := some(i%2 == 0)
		var want []int64
		for n, p := range nets {
			if p.Contains(a) {
				want = append(want, int64(n+1))
			}
		}
		if got := at(t, db, site, a.String()); !slices.Equal(got, want) {
			t.Fatalf("%s: got %v, want %v", a, got, want)
		}
	}
}

func TestBanComesBackComplete(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	want := rangeBan(7, "198.51.100.0/28")
	in := want
	in.Scope, in.Ends = "Range", want.Ends.Add(300*time.Millisecond) // as CrowdSec writes it
	put(t, db, site, true, in)
	got, err := db.BansAt(t.Context(), site, addr("198.51.100.3"), noon())
	if err != nil || !slices.Equal(got, []Ban{want}) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, want)
	}
}

func TestCountryAndNetworkOwner(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, false,
		Ban{ID: 1, Scope: "Country", Value: "XX", Action: "ban", Ends: noon()},
		Ban{ID: 2, Scope: "AS", Value: "64500", Action: "ban", Ends: noon()},
		ipBan(3, "192.0.2.1"))
	if n := number(t, db.read, "SELECT count(*) FROM decision WHERE first IS NULL AND last IS NULL AND (scope, value) IN (VALUES (3,'XX'), (4,'64500'))"); n != 2 {
		t.Errorf("%d rows as expected, want 2", n)
	}
	if n := number(t, db.read, "SELECT count(*) FROM decision WHERE value IS NULL"); n != 1 {
		t.Errorf("%d rows without a value, want 1", n)
	}
}

func TestSameNumberOnTwoSites(t *testing.T) {
	db := open(t, t.TempDir())
	harbor, cabin := addSite(t, db, "harbor"), addSite(t, db, "cabin")
	put(t, db, harbor, true, ipBan(1, "192.0.2.1"))
	put(t, db, cabin, true, ipBan(1, "192.0.2.1"))
	w := writer(t, db, harbor, false)
	if err := errors.Join(w.Delete(t.Context(), 1), w.Commit(t.Context())); err != nil {
		t.Fatal(err)
	}
	if got := at(t, db, harbor, "192.0.2.1"); got != nil {
		t.Errorf("harbor still has %v", got)
	}
	if got := at(t, db, cabin, "192.0.2.1"); !slices.Equal(got, []int64{1}) {
		t.Errorf("cabin has %v", got)
	}
	put(t, db, harbor, true) // an empty full answer empties only its own site
	if got := at(t, db, cabin, "192.0.2.1"); !slices.Equal(got, []int64{1}) {
		t.Errorf("cabin has %v", got)
	}
}

func TestExpiredBanIsHidden(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	gone, now, left := ipBan(1, "192.0.2.1"), ipBan(2, "192.0.2.1"), ipBan(3, "192.0.2.1")
	gone.Ends, now.Ends, left.Ends = noon().Add(-time.Second), noon(), noon().Add(time.Second)
	put(t, db, site, true, gone, now, left)
	if got := at(t, db, site, "192.0.2.1"); !slices.Equal(got, []int64{3}) {
		t.Errorf("found %v, want only 3", got)
	}
	if n := number(t, db.read, "SELECT count(*) FROM decision"); n != 3 {
		t.Errorf("%d rows, want 3", n)
	}
}

func TestBansAtProblemsAndLimit(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	if _, err := db.BansAt(t.Context(), 42, addr("192.0.2.1"), noon()); !errors.Is(err, ErrNoSite) {
		t.Errorf("no such site: %v", err)
	}
	if _, err := db.BansAt(t.Context(), site, netip.Addr{}, noon()); err == nil {
		t.Error("no address: no error")
	}
	var bans []Ban
	for id := range int64(maxBansAt + 5) {
		bans = append(bans, ipBan(maxBansAt+5-id, "192.0.2.1"))
	}
	put(t, db, site, true, bans...)
	got := at(t, db, site, "192.0.2.1")
	if len(got) != maxBansAt || got[0] != 1 || !slices.IsSorted(got) {
		t.Errorf("%d bans; want the %d lowest numbers in order", len(got), maxBansAt)
	}
}

// A ban that cannot be stored is left out by name. The others of the same answer still get in.
func TestBadBanIsLeftOut(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	for name, tc := range map[string]struct {
		change func(*Ban)
		field  string
	}{
		"no number":       {func(b *Ban) { b.ID = 0 }, "ID"},
		"no first":        {func(b *Ban) { b.First = netip.Addr{} }, "First"},
		"no last":         {func(b *Ban) { b.Last = netip.Addr{} }, "Last"},
		"two families":    {func(b *Ban) { b.Last = addr("2001:db8::1") }, "Last"},
		"wrong order":     {func(b *Ban) { b.First = addr("192.0.2.9") }, "Last"},
		"not one network": {func(b *Ban) { b.Last = addr("192.0.2.6") }, "Last"},
		"starts halfway":  {func(b *Ban) { b.First = addr("192.0.2.1") }, "Last"},
		"odd ip":          {func(b *Ban) { b.Scope, b.Last = "Ip", addr("192.0.2.6") }, "Last"},
		"no country":      {func(b *Ban) { b.Scope = "Country" }, "Value"},
		"no AS":           {func(b *Ban) { b.Scope = "AS" }, "Value"},
		"no end":          {func(b *Ban) { b.Ends = time.Time{} }, "Ends"},
		"own scope":       {func(b *Ban) { b.Scope, b.Value = "Username", "mallory" }, `Scope "Username"`},
	} {
		for _, full := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, full %v", name, full), func(t *testing.T) {
				bad := rangeBan(5, "192.0.2.0/29")
				tc.change(&bad)
				w := writer(t, db, site, full)
				if err := w.Put(t.Context(), ipBan(1, "192.0.2.1")); err != nil {
					t.Fatal(err)
				}
				err := w.Put(t.Context(), bad)
				if !errors.Is(err, ErrBadBan) || !strings.Contains(err.Error(), fmt.Sprintf("ban %d: %s", bad.ID, tc.field)) {
					t.Errorf("got %v, want ErrBadBan about %s", err, tc.field)
				}
				if err := errors.Join(w.Put(t.Context(), ipBan(2, "192.0.2.1")), w.Commit(t.Context())); err != nil {
					t.Fatalf("one bad ban stopped the answer: %v", err)
				}
				if got := stored(t, db, site); !slices.Equal(got, []int64{1, 2}) {
					t.Errorf("stored %v, want 1, 2", got)
				}
			})
		}
	}
}

// `cscli decisions add --value 192.0.2.0/24` and imports give a network the scope Ip.
func TestIPWithANetworkIsARange(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	want := rangeBan(1, "192.0.2.0/24")
	in := want
	in.Scope = "Ip"
	put(t, db, site, true, in)
	if got, err := db.BansAt(t.Context(), site, addr("192.0.2.77"), noon()); err != nil || !slices.Equal(got, []Ban{want}) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, want)
	}
}

// The last address of ::/80 looks like IPv4 inside IPv6, the first does not.
func TestRangeAroundIPv4InsideIPv6(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	mapped := rangeBan(2, "192.0.2.0/24")
	mapped.First, mapped.Last = addr("::ffff:192.0.2.0"), addr("::ffff:192.0.2.255")
	put(t, db, site, true, rangeBan(1, "::/80"), mapped)
	for a, want := range map[string][]int64{"::1:2:3": {1}, "::1:0:0:0": nil, "192.0.2.9": {2}} {
		if got := at(t, db, site, a); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", a, got, want)
		}
	}
}
