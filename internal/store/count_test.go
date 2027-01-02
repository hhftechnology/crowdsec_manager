package store

import (
	"context"
	"errors"
	"strconv"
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

func TestTargetsInForce(t *testing.T) {
	db := open(t, t.TempDir())
	harbor, cabin := addSite(t, db, "harbor"), addSite(t, db, "cabin")
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	france := Ban{Scope: "country", Value: "FR", Action: "ban", Reason: "manual", Origin: "cscli"}
	spain, captcha := france, ipBan(1, "192.0.2.1")
	spain.Value, captcha.Action = "ES", "captcha"
	w := writer(t, db, harbor, true)
	for i, b := range []Ban{ipBan(1, "192.0.2.1"), ipBan(1, "192.0.2.1"), captcha, ipBan(1, "192.0.2.2"), france, france, spain, ipBan(1, "192.0.2.9")} {
		b.ID, b.Ends = int64(i+1), now.Add(time.Hour)
		if i == 7 {
			b.Ends = now
		}
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for site, want := range map[int64]int{harbor: 5, cabin: 0} {
		if n, err := db.TargetsInForce(t.Context(), site, now); n != want || err != nil {
			t.Errorf("site %d: %d, %v; want %d", site, n, err, want)
		}
	}
	if _, err := db.TargetsInForce(t.Context(), 99, now); !errors.Is(err, ErrNoSite) {
		t.Errorf("unknown site: %v", err)
	}
}

// There is no index for bans without an address, so comparing each with all others would take minutes.
func TestTargetsInForceWithoutAddress(t *testing.T) {
	db := open(t, t.TempDir())
	site, now := addSite(t, db, "harbor"), time.Now()
	w := writer(t, db, site, true)
	for i := range int64(20_000) {
		b := Ban{ID: i + 1, Scope: "as", Value: strconv.FormatInt(i/2, 10), Action: "ban", Reason: "manual", Origin: "cscli", Ends: now.Add(time.Hour)}
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if n, err := db.TargetsInForce(ctx, site, now); n != 10_000 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
}

func BenchmarkTargetsInForce1M(b *testing.B) {
	db := open(b, b.TempDir())
	site := addSite(b, db, "harbor")
	write(b, db, site, true, 1_000_000)
	for b.Loop() {
		if _, err := db.TargetsInForce(b.Context(), site, time.Unix(0, 0)); err != nil {
			b.Fatal(err)
		}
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
