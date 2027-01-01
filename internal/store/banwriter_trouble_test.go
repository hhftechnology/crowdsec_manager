package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// A commit can reach the disk and still report an error. Here the failed write is followed by what such a
// commit would have left: a ban with a higher number. The next full answer must count on from there.
func TestHighestNumberIsLookedUpAfterAFailure(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 2)...)
	w := writer(t, db, site, true)
	if _, err := db.write.ExecContext(t.Context(), "CREATE TEMP TRIGGER fail BEFORE INSERT ON main.decision BEGIN SELECT RAISE(ABORT, 'made to fail'); END"); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.Put(t.Context(), ipBan(3, "192.0.2.3")), w.Commit(t.Context())); err == nil {
		t.Fatal("the write did not fail")
	}
	if _, err := db.write.ExecContext(t.Context(), "DROP TRIGGER fail; UPDATE decision SET sync = 9 WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	put(t, db, site, true, ipBan(2, "192.0.2.2"))
	if got := stored(t, db, site); !slices.Equal(got, []int64{2}) {
		t.Errorf("stored %v, want only 2", got)
	}
}

func TestSiteDeletedMeanwhile(t *testing.T) {
	db := open(t, t.TempDir())
	for name, bans := range map[string][]Ban{"no bans": nil, "bans": many(1, 2)} {
		t.Run(name, func(t *testing.T) {
			site := addSite(t, db, "harbor")
			w := writer(t, db, site, true)
			for _, b := range bans {
				if err := w.Put(t.Context(), b); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.write.ExecContext(t.Context(), "DELETE FROM site WHERE id = ?", site); err != nil {
				t.Fatal(err)
			}
			if next := addSite(t, db, "harbor"); next == site {
				t.Errorf("a new site got the number of the old one, %d", site)
			}
			if err := w.Commit(t.Context()); !errors.Is(err, ErrNoSite) {
				t.Errorf("got %v, want ErrNoSite", err)
			}
			if _, err := db.write.ExecContext(t.Context(), "DELETE FROM site"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// One large transaction must not leave its size on the disk for good.
func TestLogFileShrinks(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	size := func() int64 {
		info, err := os.Stat(filepath.Join(dir, "manager.db-wal"))
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	if _, err := db.write.ExecContext(t.Context(), "INSERT INTO word (text) VALUES (hex(zeroblob(?)))", maxLogFile); err != nil {
		t.Fatal(err)
	}
	if n := size(); n <= maxLogFile {
		t.Fatalf("the log file has only %d bytes, the test needs more", n)
	}
	addSite(t, db, "harbor")
	if n := size(); n > maxLogFile {
		t.Errorf("the log file still has %d bytes, want at most %d", n, maxLogFile)
	}
}

// When a context ends, the transaction is taken back at a moment nobody chooses, and a statement may then
// say only that the transaction or the statement is gone. The caller must still see why.
func TestCancelledWriteSaysSo(t *testing.T) {
	db := open(t, t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	err := db.inTx(ctx, "test", func(tx *sql.Tx) error {
		cancel()
		for { // until the transaction is taken back
			if _, err := tx.ExecContext(context.WithoutCancel(ctx), "SELECT 1"); err != nil {
				return err
			}
			runtime.Gosched()
		}
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, sql.ErrTxDone) {
		t.Errorf("got %v, want both the cancellation and what it caused", err)
	}
}

// cancellingContext cancels itself the nth time it is asked, so every step of a write gets its turn.
type cancellingContext struct {
	context.Context
	cancel context.CancelFunc
	left   atomic.Int64
}

func (c *cancellingContext) Err() error {
	if c.left.Add(-1) == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestWriteCancelledAtAnyMoment(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	cancelled := 0
	for n := range int64(200) {
		w := writer(t, db, site, true)
		for _, b := range many(1, 150) {
			if err := w.Put(t.Context(), b); err != nil {
				t.Fatal(err)
			}
		}
		inner, cancel := context.WithCancel(t.Context())
		ctx := &cancellingContext{Context: inner, cancel: cancel}
		ctx.left.Store(n + 1)
		if err := w.Commit(ctx); errors.Is(err, context.Canceled) {
			cancelled++
		} else if err != nil {
			t.Errorf("cancelled at step %d: got %v, want context.Canceled", n, err)
		}
		cancel()
	}
	if cancelled < 150 {
		t.Errorf("only %d of 200 writes were cancelled, the test needs more", cancelled)
	}
}

// endingContext ends after it was asked a number of times, so that a test can stop in the middle of a transaction.
type endingContext struct {
	context.Context
	left atomic.Int64
}

func (c *endingContext) Err() error {
	if c.left.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func TestCancelledHalfwayThroughAWrite(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	w := writer(t, db, site, false)
	for _, b := range many(1, 500) {
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	ctx := &endingContext{Context: t.Context()}
	ctx.left.Store(100)
	if err := w.Commit(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if got := stored(t, db, site); got != nil {
		t.Errorf("%d bans of a cancelled list were stored", len(got))
	}
}
