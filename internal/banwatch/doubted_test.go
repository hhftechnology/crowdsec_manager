package banwatch

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// Only removals wait for a short list to be believed. Its bans are in force and protect at once.
func TestBansOfAShortListAreStoredAtOnce(t *testing.T) {
	const held = 9000
	for _, n := range []int{1, 999, 1000, 1001, 2500, 3999} { // the database stores them in blocks
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := sick(20*time.Second, 9*time.Minute, bans(t, many(held+1, n)), bans(t, many(1, held)))
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(40 * time.Second)
				if c := f.last(); c.State != StateFull || c.Problem != problemShort {
					t.Errorf("told %+v", c)
				}
				if all, err := f.db.BansInForce(t.Context(), f.w.Site.ID, time.Now()); err != nil || all != held+n {
					t.Errorf("%d bans in force, want %d and %d; error %v", all, held, n, err)
				}
				f.sleep(5 * time.Minute) // the list is asked for again and again
				if told := told(f); !slices.Equal(told, []int{n}) {
					t.Errorf("told about %d bans, want %d once", told, n)
				}
			})
		})
	}
}

// told gives the numbers of bans that came other than with everything.
func told(f *fixture) []int {
	var all []int
	for _, c := range f.changes {
		if !c.Everything && c.Added > 0 {
			all = append(all, c.Added)
		}
	}
	return all
}

// A ban that takes the place of another is news, and so is the same list when doubt begins anew.
func TestNewBansOfAShortListAreTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			d := time.Since(start)
			switch full := r.URL.Query().Get("startup") == "true"; {
			case n == 1, full && d > 5*time.Minute && d < 7*time.Minute:
				return answer(bans(t, many(1, 10))), nil
			case !full:
				return status(500), nil
			case d < 3*time.Minute:
				return answer(bans(t, many(11, 2))), nil
			}
			return answer(bans(t, many(12, 2))), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(12 * time.Minute)
		if told := told(f); !slices.Equal(told, []int{2, 2, 2}) {
			t.Errorf("told %d", told)
		}
	})
}

// The database takes only 8 MB of text in one list of changes.
func TestShortListWithLongTexts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		long := strings.ReplaceAll(bans(t, many(5001, 2000)), `"manual"`, `"`+strings.Repeat("x", 20_000)+`"`)
		f := newFixture(t, openStore(t), "harbor", sick(20*time.Second, time.Hour, long, bans(t, many(1, 5000))))
		f.start()
		f.sleep(40 * time.Second)
		f.banned(true, "198.18.0.1", "198.18.19.137", "198.18.27.88")
		if c := f.last(); c.Problem != problemShort {
			t.Errorf("told %+v", c)
		}
	})
}

// A full disk is another trouble than a short list, and people can do something about it.
func TestShortListThatCannotBeStored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		db, err := store.Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		f := newFixture(t, db, "harbor", sick(20*time.Second, time.Hour, bans(t, many(11, 1)), bans(t, many(1, 10))))
		f.start()
		defer f.end()
		f.sleep(10 * time.Second)
		unblock := block(t, dir)
		f.sleep(30 * time.Second)
		if c := f.last(); c.State != StateFull || !strings.Contains(c.Problem, "could not be stored") {
			t.Errorf("told %+v", c)
		}
		unblock()
		f.sleep(2 * time.Minute)
		f.banned(true, "198.18.0.1", "198.18.0.11")
	})
}

// What was removed or has ended stays away while a list is doubted.
func TestShortListBringsNothingBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			switch d := time.Since(start); {
			case n == 1:
				return answer(bans(t, many(1, 10))), nil
			case n == 2:
				return answer(bans(t, nil, 3)), nil
			case r.URL.Query().Get("startup") != "true":
				return status(500), nil
			case d < 90*time.Second:
				return answer(bans(t, []string{"11 198.18.0.11 30s"})), nil
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(70 * time.Second)
		f.banned(true, "198.18.0.1", "198.18.0.11")
		f.banned(false, "198.18.0.3")
		f.sleep(3 * time.Minute)
		f.banned(true, "198.18.0.1")
		f.banned(false, "198.18.0.3", "198.18.0.11")
	})
}

// Of several bans for one address and action, cscli lists only the newest.
func TestListsOfCscliHideBans(t *testing.T) {
	newest := []crowdsec.Decision{ban(3, "198.18.0.1"), ban(6, "198.18.0.2"), ban(9, "198.18.0.3"), ban(10, "198.18.0.4")}
	for _, tt := range []struct {
		name    string
		list    []crowdsec.Decision
		doubted bool
	}{{"all addresses", newest, false}, {"half of them", newest[:2], false}, {"one of four", newest[:1], true}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, l := fallenBack(t, 100*time.Hour, func(ctx context.Context, s crowdsec.Sink) error { return cscli(ctx, s, true, tt.list...) })
				inner := l.answer
				l.answer = func(n int, r *http.Request) (*http.Response, error) {
					if n > 1 {
						return inner(n, r)
					}
					var all []string
					for i := range 10 {
						all = append(all, fmt.Sprintf("%d 198.18.0.%d 72h", i+1, i/3+1))
					}
					return answer(bans(t, all)), nil
				}
				f.start()
				f.sleep(2*time.Hour + 9*time.Minute)
				if doubted := strings.Contains(f.logs.String(), "far fewer"); doubted != tt.doubted || !doubted && f.full != 1 {
					t.Errorf("doubted: %v, %d full lists; log: %s", doubted, f.full, f.logs.String())
				}
			})
		})
	}
}
