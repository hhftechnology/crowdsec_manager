package store

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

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
		_ = os.WriteFile("/proc/self/clear_refs", []byte("5"), 0) // resets the peak
		b.StartTimer()
		write(b, db, site, full, n)
	}
	b.ReportMetric(peak(b), "peak-MB")
}

// write makes each ban when it is needed, so the list itself does not count as memory.
func write(b *testing.B, db *DB, site int64, full bool, n int) {
	b.Helper()
	w := writer(b, db, site, full)
	for id := range int64(n) {
		if err := w.Put(b.Context(), many(id+1, 1)[0]); err != nil {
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

func BenchmarkBansAt100k(b *testing.B) {
	db := open(b, b.TempDir())
	site := addSite(b, db, "harbor")
	bans := many(1, 100_000)
	for i := range int64(5000) { // ranges next to the single addresses, half of them IPv6
		cidr := fmt.Sprintf("172.%d.%d.0/24", 16+i/256, i%256)
		if i%2 == 0 {
			cidr = fmt.Sprintf("2001:db8:%x::/48", i)
		}
		bans = append(bans, rangeBan(200_000+i, cidr))
	}
	put(b, db, site, true, bans...)
	for _, tc := range []struct{ name, addr string }{{"ip", "10.1.0.0"}, {"range", "172.20.1.9"}, {"none", "192.0.2.1"}, {"ipv6", "2001:db8:10::1"}} {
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
