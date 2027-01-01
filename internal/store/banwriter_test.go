package store

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func writer(t testing.TB, db *DB, site int64, full bool) *BanWriter {
	t.Helper()
	w, err := db.WriteBans(t.Context(), site, full)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// put writes one whole answer.
func put(t testing.TB, db *DB, site int64, full bool, bans ...Ban) {
	t.Helper()
	w := writer(t, db, site, full)
	for _, b := range bans {
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// many makes n bans on single addresses, numbered from first.
func many(first int64, n int) []Ban {
	bans := make([]Ban, n)
	for i := range bans {
		id := first + int64(i)
		bans[i] = ipBan(id, "10.0.0.0")
		a := netip.AddrFrom4([4]byte{10, byte(id >> 16), byte(id >> 8), byte(id)})
		bans[i].First, bans[i].Last = a, a
	}
	return bans
}

func stored(t testing.TB, db *DB, site int64) []int64 {
	t.Helper()
	rows, err := db.read.QueryContext(t.Context(), "SELECT id FROM decision WHERE site = ? ORDER BY id", site)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestFullAnswerCutOff(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	old := many(1, 3000)
	put(t, db, site, true, old...)
	w := writer(t, db, site, true)
	for _, b := range old[:1500] {
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rollback(); err != nil {
		t.Fatal(err)
	}
	for _, b := range old {
		if got := at(t, db, site, b.First.String()); !slices.Equal(got, []int64{b.ID}) {
			t.Fatalf("%v: found %v, want %d", b.First, got, b.ID)
		}
	}
}

func TestFullAnswerRemovesMissing(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 3)...)
	put(t, db, site, true, many(2, 3)...)
	if got := stored(t, db, site); !slices.Equal(got, []int64{2, 3, 4}) {
		t.Errorf("stored %v, want 2, 3, 4", got)
	}
}

// A full answer that stopped left rows with its number. Later answers must still agree with CrowdSec.
func TestAnswersAfterACutOffOne(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			dir := t.TempDir()
			db := open(t, dir)
			site := addSite(t, db, "harbor")
			put(t, db, site, true, many(1, 3)...)
			w := writer(t, db, site, true)
			for _, b := range many(10, rowsPerTransaction) {
				if err := w.Put(t.Context(), b); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Rollback(); err != nil {
				t.Fatal(err)
			}
			if n := len(stored(t, db, site)); n != 3+rowsPerTransaction {
				t.Fatalf("%d rows after the cut, want the old and the first part", n)
			}
			if restart {
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				db = open(t, dir)
			}
			put(t, db, site, false, ipBan(5000, "192.0.2.1"))
			if got := number(t, db.read, "SELECT sync FROM decision WHERE id = 5000"); got != 2 {
				t.Errorf("the change has number %d, want the highest, 2", got)
			}
			put(t, db, site, true, many(2, 2)...)
			if got := stored(t, db, site); !slices.Equal(got, []int64{2, 3}) {
				t.Errorf("stored %v, want exactly the last full answer", got)
			}
		})
	}
}

func TestDeleteTwice(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 2)...)
	w := writer(t, db, site, false)
	for range 2 {
		if err := w.Delete(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, db, site); !slices.Equal(got, []int64{2}) {
		t.Errorf("stored %v, want 2", got)
	}
}

func TestOrderOfChangesIsKept(t *testing.T) {
	for _, full := range []bool{false, true} {
		db := open(t, t.TempDir())
		site := addSite(t, db, "harbor")
		w := writer(t, db, site, full)
		err := errors.Join(
			w.Delete(t.Context(), 1), w.Put(t.Context(), ipBan(1, "192.0.2.1")),
			w.Put(t.Context(), ipBan(2, "192.0.2.2")), w.Delete(t.Context(), 2),
			w.Put(t.Context(), ipBan(3, "192.0.2.3")), w.Put(t.Context(), ipBan(3, "192.0.2.4")),
			w.Commit(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		if got := stored(t, db, site); !slices.Equal(got, []int64{1, 3}) {
			t.Errorf("full %v: stored %v, want 1, 3", full, got)
		}
		if got := at(t, db, site, "192.0.2.4"); !slices.Equal(got, []int64{3}) {
			t.Errorf("full %v: the later address has %v", full, got)
		}
	}
}

func TestChangeListIsAllOrNothing(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 1)...)
	w := writer(t, db, site, false)
	if err := w.Delete(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	for _, b := range many(10, 2*rowsPerTransaction) {
		if err := w.Put(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if got := stored(t, db, site); !slices.Equal(got, []int64{1}) {
		t.Errorf("%d rows are visible before Commit", len(got))
	}
	if err := w.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, db, site); !slices.Equal(got, []int64{1}) {
		t.Errorf("%d rows after Rollback, want the old one", len(got))
	}
}

func TestTooManyChanges(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	w := writer(t, db, site, false)
	for id := range int64(maxChanges) {
		if err := w.Delete(t.Context(), id+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Put(t.Context(), ipBan(1, "192.0.2.1")); !errors.Is(err, ErrTooManyChanges) {
		t.Errorf("got %v, want ErrTooManyChanges", err)
	}
	if err := w.Commit(t.Context()); !errors.Is(err, ErrTooManyChanges) {
		t.Errorf("Commit: got %v, want ErrTooManyChanges", err)
	}

	w = writer(t, db, site, false)
	long := ipBan(1, "192.0.2.1")
	long.Reason = strings.Repeat("x", maxChangeText/2)
	var err error
	for range 3 {
		err = errors.Join(err, w.Put(t.Context(), long))
	}
	if !errors.Is(err, ErrTooManyChanges) {
		t.Errorf("long texts: got %v, want ErrTooManyChanges", err)
	}
}

func TestNewWriterReplacesTheOld(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	old := writer(t, db, site, true)
	if err := old.Put(t.Context(), ipBan(1, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	put(t, db, site, false, ipBan(2, "192.0.2.2"))
	if err := old.Commit(t.Context()); !errors.Is(err, errReplaced) {
		t.Errorf("got %v, want errReplaced", err)
	}
	if got := stored(t, db, site); !slices.Equal(got, []int64{2}) {
		t.Errorf("stored %v, want only what the newer writer wrote", got)
	}
}

func TestFinishedWriter(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	w := writer(t, db, site, false)
	if err := errors.Join(w.Put(t.Context(), ipBan(1, "192.0.2.1")), w.Commit(t.Context()), w.Rollback(), w.Rollback()); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, db, site); !slices.Equal(got, []int64{1}) {
		t.Errorf("stored %v: Rollback after Commit must do nothing", got)
	}
	if w.Put(t.Context(), ipBan(2, "192.0.2.1")) == nil || w.Delete(t.Context(), 1) == nil || w.Commit(t.Context()) == nil {
		t.Error("a finished writer still takes changes")
	}
	w = writer(t, db, site, true)
	if err := w.Rollback(); err != nil {
		t.Fatal(err)
	}
	if w.Commit(t.Context()) == nil {
		t.Error("Commit reports success after Rollback")
	}
	if _, err := db.WriteBans(t.Context(), 42, false); !errors.Is(err, ErrNoSite) || !strings.Contains(err.Error(), "42") {
		t.Errorf("no such site: %v", err)
	}
}

func TestManyWords(t *testing.T) {
	db := open(t, t.TempDir())
	site := addSite(t, db, "harbor")
	bans := many(1, maxWords+500)
	for i := range bans {
		bans[i].Reason = fmt.Sprintf("reason %d", i)
	}
	put(t, db, site, false, bans...)
	for _, b := range []Ban{bans[0], bans[len(bans)-1]} {
		if got, err := db.BansAt(t.Context(), site, b.First, noon()); err != nil || !slices.Equal(got, []Ban{b}) {
			t.Errorf("got %+v, %v, want %+v", got, err, b)
		}
	}
}
