package store

import (
	"errors"
	"testing"
	"time"
)

func TestBansInForce(t *testing.T) {
	db := open(t, t.TempDir())
	harbor, cabin := addSite(t, db, "harbor"), addSite(t, db, "cabin")
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	w := writer(t, db, harbor, true)
	for id, left := range map[int64]time.Duration{1: -time.Second, 2: 0, 3: time.Second, 4: time.Hour} {
		b := ipBan(id, "192.0.2.1")
		b.Ends = now.Add(left)
		if id == 4 {
			b.Scope, b.Value = "country", "FR"
		}
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for site, want := range map[int64]int{harbor: 2, cabin: 0} {
		if n, err := db.BansInForce(t.Context(), site, now); n != want || err != nil {
			t.Errorf("site %d: %d, %v; want %d", site, n, err, want)
		}
	}
	if _, err := db.BansInForce(t.Context(), 99, now); !errors.Is(err, ErrNoSite) {
		t.Errorf("unknown site: %v", err)
	}
}

func BenchmarkBansInForce1M(b *testing.B) {
	db := open(b, b.TempDir())
	site := addSite(b, db, "harbor")
	write(b, db, site, true, 1_000_000)
	for b.Loop() {
		if n, err := db.BansInForce(b.Context(), site, time.Unix(0, 0)); n != 1_000_000 || err != nil {
			b.Fatal(n, err)
		}
	}
}
