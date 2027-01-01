package store

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// spread is a ban on an address that depends on its number. Neighbours are far apart, as in real
// life, so each one lands on another page of the index. No two numbers up to 2^32 share an address.
func spread(id int64) Ban {
	b := ipBan(id, "0.0.0.0")
	n := uint32(id) * 2654435761 // wrapping around is the point
	b.First = netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	b.Last = b.First
	return b
}

// peak returns the most memory this process used since the last reset, in MB.
// SQLite's own memory is not in Go's numbers.
func peak(b *testing.B) float64 {
	b.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		b.Skip("needs Linux: ", err)
	}
	for line := range strings.Lines(string(status)) {
		var kb float64
		if _, err := fmt.Sscanf(line, "VmHWM: %f kB", &kb); err == nil {
			return kb / 1024
		}
	}
	b.Fatal("no VmHWM")
	return 0
}

func resetPeak() { _ = os.WriteFile("/proc/self/clear_refs", []byte("5"), 0) }

// benchmarkPut writes n bans to a new database. again: the same bans are already there.
func benchmarkPut(b *testing.B, full, again bool, n int) {
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		db := open(b, b.TempDir())
		site := addSite(b, db, "harbor")
		if again {
			write(b, db, site, true, n)
		}
		resetPeak()
		b.StartTimer()
		write(b, db, site, full, n)
		b.StopTimer()
		if err := db.Close(); err != nil { // its memory must not count for the next round
			b.Fatal(err)
		}
		b.StartTimer()
	}
	b.ReportMetric(peak(b), "peak-MB")
}

// write makes each ban when it is needed, so the list itself does not count as memory.
func write(b *testing.B, db *DB, site int64, full bool, n int) {
	b.Helper()
	w := writer(b, db, site, full)
	for id := range int64(n) {
		if err := w.Put(b.Context(), spread(id+1)); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Commit(b.Context()); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkPut100k(b *testing.B)        { benchmarkPut(b, true, false, 100_000) }
func BenchmarkPut100kAgain(b *testing.B)   { benchmarkPut(b, true, true, 100_000) }
func BenchmarkLargestChanges(b *testing.B) { benchmarkPut(b, false, false, maxChanges) }

// BenchmarkMillion is one site with a million bans, from empty to empty. It takes about a minute.
func BenchmarkMillion(b *testing.B) {
	if testing.Short() {
		b.Skip("takes long")
	}
	const n = 1_000_000
	for b.Loop() {
		db := open(b, b.TempDir())
		site := addSite(b, db, "harbor")
		for _, step := range []struct {
			name string
			bans int
		}{{"new", n}, {"again", n}, {"remove", 0}} {
			resetPeak()
			begin := time.Now()
			write(b, db, site, true, step.bans)
			b.ReportMetric(time.Since(begin).Seconds(), step.name+"-s")
			b.ReportMetric(peak(b), step.name+"-peak-MB")
		}
	}
}

func BenchmarkBansAt100k(b *testing.B) {
	db := open(b, b.TempDir())
	site := addSite(b, db, "harbor")
	var bans []Ban
	for id := range int64(100_000) {
		bans = append(bans, spread(id+1))
	}
	for i := range int64(5000) { // ranges next to the single addresses, half of them IPv6
		cidr := fmt.Sprintf("172.%d.%d.0/24", 16+i/256, i%256)
		if i%2 == 0 {
			cidr = fmt.Sprintf("2001:db8:%x::/48", i)
		}
		bans = append(bans, rangeBan(200_000+i, cidr))
	}
	put(b, db, site, true, bans...)
	for _, tc := range []struct{ name, addr string }{{"ip", spread(50_000).First.String()}, {"range", "172.20.1.9"}, {"none", "192.0.2.1"}, {"ipv6", "2001:db8:10::1"}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := db.BansAt(b.Context(), site, addr(tc.addr), noon()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
