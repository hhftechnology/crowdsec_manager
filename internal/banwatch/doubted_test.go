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
				if !slices.ContainsFunc(f.changes, func(c Change) bool { return !c.Everything && c.Added == n }) {
					t.Errorf("nobody was told about %d bans: %+v", n, f.changes)
				}
			})
		})
	}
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
