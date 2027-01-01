package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWaitingWritersBlockNobody(t *testing.T) {
	db := open(t, t.TempDir())
	cabin := addSite(t, db, "cabin")
	for i := range 10 { // none of these is ever finished
		w := writer(t, db, addSite(t, db, fmt.Sprintf("slow-%d", i)), i%2 == 0)
		for _, b := range many(1, rowsPerTransaction+1) {
			if err := w.Put(t.Context(), b); err != nil {
				t.Fatal(err)
			}
		}
		if n := db.write.Stats().InUse; n != 0 {
			t.Fatal("a waiting writer holds the only writing connection")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	w, err := db.WriteBans(ctx, cabin, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.Put(ctx, ipBan(1, "192.0.2.1")), w.Commit(ctx)); err != nil {
		t.Error(err)
	}
}

func TestManySitesAtOnce(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	var all sync.WaitGroup
	for n := range 4 {
		site := addSite(t, db, fmt.Sprintf("site-%d", n))
		all.Go(func() {
			for range 3 {
				w, err := db.WriteBans(t.Context(), site, true)
				if err != nil {
					t.Error(err)
					return
				}
				for _, b := range many(1, rowsPerTransaction+10) {
					err = errors.Join(err, w.Put(t.Context(), b))
				}
				_, looked := db.BansAt(t.Context(), site, addr("10.0.0.1"), noon())
				if err := errors.Join(err, looked, w.Commit(t.Context())); err != nil {
					t.Error(err)
				}
			}
		})
	}
	all.Go(func() {
		if err := db.Backup(t.Context(), filepath.Join(dir, "copy.db")); err != nil {
			t.Error(err)
		}
	})
	all.Wait()
	if n := number(t, db.read, "SELECT count(*) FROM decision"); n != 4*(rowsPerTransaction+10) {
		t.Errorf("%d bans", n)
	}
}

// The transaction that failed also took back the new words. Their numbers must not be used again.
func TestWordsOfAFailedTransaction(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	if _, err := db.write.ExecContext(t.Context(), "CREATE TEMP TRIGGER fail BEFORE INSERT ON main.decision WHEN NEW.id = 1000 BEGIN SELECT RAISE(ABORT, 'made to fail'); END"); err != nil {
		t.Fatal(err)
	}
	bans := many(1, rowsPerTransaction)
	w := writer(t, db, site, true)
	var failed error
	for _, b := range bans {
		failed = w.Put(t.Context(), b)
	}
	if failed == nil || !strings.Contains(failed.Error(), "made to fail") {
		t.Fatalf("got %v", failed)
	}
	if err := w.Commit(t.Context()); err == nil {
		t.Error("Commit reports success after a failed Put")
	}
	if n := number(t, db.read, "SELECT count(*) FROM word"); n != 0 {
		t.Errorf("%d words stayed", n)
	}
	if _, err := db.write.ExecContext(t.Context(), "DROP TRIGGER fail"); err != nil {
		t.Fatal(err)
	}
	bans[0].Reason = "other first word"
	put(t, db, site, true, bans...)
	got, err := db.BansAt(t.Context(), site, bans[1].First, noon())
	if err != nil || len(got) != 1 || got[0] != bans[1] {
		t.Errorf("got %+v, %v, want %+v", got, err, bans[1])
	}
}

func TestDiskFull(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 1500)...)
	pages := number(t, db.write, "PRAGMA page_count")
	number(t, db.write, fmt.Sprintf("PRAGMA max_page_count = %d", pages))
	w := writer(t, db, site, true)
	var err error
	for _, b := range many(100_000, 20*rowsPerTransaction) {
		if err = w.Put(t.Context(), b); err != nil {
			break
		}
	}
	if err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "manager.db")) || !strings.Contains(err.Error(), "full") {
		t.Errorf("got %v, want an error that says the disk is full and names the file", err)
	}
	if err := w.Commit(t.Context()); err == nil {
		t.Error("Commit reports success on a full disk")
	}
	if got := stored(t, db, site); len(got) < 1500 || got[0] != 1 || got[1499] != 1500 {
		t.Errorf("only %d bans are left", len(got))
	}
}
