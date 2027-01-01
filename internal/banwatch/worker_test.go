package banwatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

func TestFollowsEvery30Seconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: always(idle)}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(10 * time.Minute)
		if n := len(l.asked); n != 20 && n != 21 {
			t.Errorf("%d pulls in 10 minutes", n)
		}
		if l.asked[0] != "full" || slices.Contains(l.asked[1:], "full") {
			t.Errorf("asked for %v", l.asked)
		}
		if f.full != 0 || len(f.recent) != 0 {
			t.Errorf("cscli was called: %d full, %v", f.full, f.recent)
		}
		f.wantStates(StateFull, StateFollowing)
		if n := len(f.changes); n != 2 {
			t.Errorf("%d changes told, and nothing happened: %+v", n, f.changes)
		}
	})
}

func TestWatchingIsFaster(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: always(idle)}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(20 * time.Second) // in the middle of a pause of 30 s
		pulls := func(d time.Duration) int {
			before := len(l.asked)
			f.sleep(d)
			return len(l.asked) - before
		}
		done := f.w.Watch()
		if n := pulls(0); n != 1 {
			t.Errorf("%d pulls at once, want 1", n)
		}
		if n := pulls(time.Minute); n != 12 && n != 13 {
			t.Errorf("%d pulls in a watched minute", n)
		}
		other := f.w.Watch()
		done()
		done() // must not count for the other one
		if n := pulls(time.Minute); n != 12 && n != 13 {
			t.Errorf("%d pulls in a minute with one left", n)
		}
		other()
		pulls(5 * time.Second)
		if n := pulls(5 * time.Minute); n != 10 {
			t.Errorf("%d pulls in 5 minutes with nobody watching", n)
		}
	})
}

// Opening and closing the page again and again must not ask CrowdSec each time.
func TestManyVisitorsAskNoMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: always(idle)}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(0)
		for range 60 {
			f.w.Watch()()
			f.sleep(time.Second)
		}
		f.sleep(0)
		if n := len(l.asked); n > 13 {
			t.Errorf("%d pulls in a minute", n)
		}
	})
}

func TestChangesAreTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			return answer([]string{bans(t, []string{"1 192.0.2.1 4h", "2 192.0.2.2 4h"}, 77), bans(t, []string{"3 192.0.2.3 1h"}, 1)}[n-1]), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(40 * time.Second)
		want := []Change{
			{Site: "harbor", State: StateFull},
			{Site: "harbor", State: StateFollowing, Everything: true, Added: 2},
			{Site: "harbor", State: StateFollowing, Added: 1, Removed: 1},
		}
		if !slices.Equal(f.changes, want) {
			t.Errorf("told %+v\nwant %+v", f.changes, want)
		}
		f.banned(false, "192.0.2.1")
		f.banned(true, "192.0.2.2", "192.0.2.3")
	})
}

func TestLostAnswerAsksForEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := bans(t, []string{"1 192.0.2.1 4h", "2 192.0.2.2 4h"})
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			switch n {
			case 1:
				return answer(first), nil
			case 2: // adds one, and breaks off before it says so much as that 1 was removed
				return stream(io.LimitReader(strings.NewReader(bans(t, []string{"3 192.0.2.3 4h"}, 1)), 150)), nil
			}
			return answer(bans(t, []string{"2 192.0.2.2 4h", "3 192.0.2.3 4h"})), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(30*time.Second + 500*time.Millisecond)
		f.banned(true, "192.0.2.1", "192.0.2.2")
		f.banned(false, "192.0.2.3") // nothing of a broken list of changes
		if c := f.last(); c.State != StateFull || c.Problem == "" {
			t.Errorf("told %+v", c)
		}
		f.sleep(time.Second)
		if want := []string{"full", "changes", "full"}; !slices.Equal(l.asked, want) {
			t.Errorf("asked for %v, want %v", l.asked, want)
		}
		f.banned(false, "192.0.2.1")
		f.banned(true, "192.0.2.2", "192.0.2.3")
		if c := f.last(); c.State != StateFollowing || c.Problem != "" {
			t.Errorf("told %+v", c)
		}
	})
}

func TestRefusedKeyStops(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{}
				l.answer = func(n int, _ *http.Request) (*http.Response, error) {
					if n == 1 {
						return answer(bans(t, []string{"1 192.0.2.1 48h"})), nil
					}
					return status(code), nil
				}
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(time.Minute)
				defer f.w.Watch()() // someone looks, which changes nothing
				f.sleep(24 * time.Hour)
				if len(l.asked) != 2 || f.full+len(f.recent) != 0 {
					t.Errorf("asked %v, cscli %d %v", l.asked, f.full, f.recent)
				}
				f.wantStates(StateFull, StateFollowing, StateStopped)
				if p := f.last().Problem; !strings.Contains(p, "restart this CrowdSec Manager") {
					t.Errorf("problem = %q", p)
				}
				f.banned(true, "192.0.2.1") // what we knew stays
			})
		})
	}
}

// Nobody can reach the API, but cscli works.
func TestFallsBackAndReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		down := false
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			switch {
			case down:
				return nil, refusedConnection()
			case n == 1:
				return answer(bans(t, []string{"1 192.0.2.1 9h", "2 192.0.2.2 9h"})), nil
			case r.URL.Query().Get("startup") == "true":
				return answer(bans(t, []string{"2 192.0.2.2 9h", "5 192.0.2.5 9h"})), nil
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Recent = func(ctx context.Context, since time.Duration, s crowdsec.Sink) error {
			f.recent = append(f.recent, since)
			return cscli(ctx, s, false, ban(3, "192.0.2.3"))
		}
		f.w.Full = func(ctx context.Context, s crowdsec.Sink) error {
			f.full++
			return cscli(ctx, s, true, ban(2, "192.0.2.2"), ban(4, "192.0.2.4"))
		}
		f.start()
		f.sleep(10 * time.Second)
		down = true
		f.sleep(20*time.Second + 2500*time.Millisecond) // tries at 30 s, 31 s and 33 s
		f.wantStates(StateFull, StateFollowing, StateFull)
		f.sleep(time.Second)
		f.wantStates(StateFull, StateFollowing, StateFull, StateFallback)
		if p := f.last().Problem; !strings.Contains(p, "cscli") {
			t.Errorf("problem = %q", p)
		}
		f.banned(true, "192.0.2.1", "192.0.2.2", "192.0.2.3")
		if len(f.recent) != 1 || f.recent[0] != overlap+33*time.Second { // the last good answer was at 0 s
			t.Errorf("recent bans of the last %v", f.recent)
		}

		f.sleep(20 * time.Minute)
		if n := len(f.recent); n != 5 || f.full != 0 {
			t.Errorf("%d lists of recent bans in 20 minutes, %d full", n, f.full)
		}
		if n := len(l.asked); n != 4+4 {
			t.Errorf("the stream was tried %d times", n)
		}
		done := f.w.Watch()
		before := len(f.recent)
		f.sleep(2 * time.Minute)
		if n := len(f.recent) - before; n < 4 || n > 5 {
			t.Errorf("%d lists in 2 watched minutes", n)
		}
		done()

		f.sleep(2 * time.Hour)
		if f.full != 1 {
			t.Errorf("%d full lists after 2 hours", f.full)
		}
		f.banned(false, "192.0.2.1") // only now we know that it was removed
		f.banned(true, "192.0.2.2", "192.0.2.4")

		down = false
		before = len(l.asked)
		f.sleep(5 * time.Minute)
		if got := l.asked[before]; got != "full" {
			t.Errorf("the stream came back with %s: removals were missed", got)
		}
		f.banned(false, "192.0.2.4")
		f.banned(true, "192.0.2.2", "192.0.2.5")
		if c := f.last(); c.State != StateFollowing || c.Problem != "" {
			t.Errorf("told %+v", c)
		}
	})
}

// A restart of CrowdSec takes both ways away for a while.
func TestRestartOfCrowdSecIsNoticedSoon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		down := func() bool { d := time.Since(start); return d > 10*time.Second && d < 50*time.Second }
		l := &lapi{}
		l.answer = func(int, *http.Request) (*http.Response, error) {
			if down() {
				return nil, refusedConnection()
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error {
			if down() {
				return errors.New("the container is not running")
			}
			return cscli(ctx, s, false)
		}
		f.start()
		f.sleep(100 * time.Second)
		f.wantStates(StateFull, StateFollowing, StateFull, StateFallback, StateFollowing)
	})
}

// Without a first full list, changes would be all we have.
func TestFallbackStartsWithEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: func(int, *http.Request) (*http.Response, error) { return nil, refusedConnection() }}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Full = func(ctx context.Context, s crowdsec.Sink) error {
			f.full++
			return cscli(ctx, s, true, ban(2, "192.0.2.2"))
		}
		f.w.Recent = func(ctx context.Context, since time.Duration, s crowdsec.Sink) error {
			f.recent = append(f.recent, since)
			if len(f.recent) == 1 { // more than one list of changes can hold
				return fmt.Errorf("read it: %w", s.Begin(ctx, false))
			}
			return cscli(ctx, s, false)
		}
		f.start()
		f.sleep(4 * time.Second)
		f.banned(true, "192.0.2.2")
		if f.full != 1 || len(f.recent) != 0 {
			t.Errorf("%d full, recent %v", f.full, f.recent)
		}
	})
}

func TestOneSlowSiteDoesNotDelayAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := openStore(t)
		hanging := &lapi{}
		ended := make(chan time.Duration, 100)
		hanging.answer = func(_ int, r *http.Request) (*http.Response, error) {
			start := time.Now()
			context.AfterFunc(r.Context(), func() { ended <- time.Since(start) })
			return stream(&slowly{ctx: r.Context(), parts: []string{`{"new":[`}, hang: true}), nil
		}
		good := &lapi{answer: always(idle)}
		harbor, cabin := newFixture(t, db, "harbor", hanging), newFixture(t, db, "cabin", good)
		harbor.start()
		cabin.start()
		start := time.Now()
		harbor.sleep(5*time.Minute + time.Second)
		if len(good.at) != 11 {
			t.Errorf("cabin was asked %d times", len(good.at))
		}
		for i, at := range good.at {
			if late := at.Sub(start) - time.Duration(i)*30*time.Second; late != 0 {
				t.Errorf("pull %d of cabin was %v late", i, late)
			}
		}
		if d := <-ended; d != 60*time.Second {
			t.Errorf("harbor's first pull ended after %v", d)
		}
		if s := harbor.states(); s[len(s)-1] != StateFallback {
			t.Errorf("harbor: %v", s)
		}
	})
}

func TestOtherClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			if n > 1 {
				return answer(idle), nil
			}
			// CrowdSec's clock is an hour ahead. All it sends about time is what is left.
			r := answer(bans(t, []string{"1 192.0.2.1 10m"}))
			r.Header = http.Header{"Date": {time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}}
			return r, nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(9*time.Minute + 59*time.Second)
		f.banned(true, "192.0.2.1")
		f.sleep(time.Second)
		f.banned(false, "192.0.2.1")
	})
}

func TestStopsQuickly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			if n == 1 {
				return answer(bans(t, []string{"1 192.0.2.1 4h"})), nil
			}
			text := bans(t, []string{"2 192.0.2.2 4h", "3 192.0.2.3 4h"}, 1)
			return stream(&slowly{ctx: r.Context(), parts: []string{text[:len(text)-5]}, hang: true}), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(40 * time.Second) // the second answer has come, except for its end
		told, start := len(f.changes), time.Now()
		f.end()
		if d := time.Since(start); d != 0 {
			t.Errorf("stopping took %v", d)
		}
		f.banned(true, "192.0.2.1")
		f.banned(false, "192.0.2.2", "192.0.2.3")
		if len(f.changes) != told {
			t.Errorf("stopping was told as a change: %+v", f.last())
		}
	})
}

func TestSlowListMayFinish(t *testing.T) {
	for _, tt := range []struct {
		name    string
		minutes int
		want    bool
	}{{"5 minutes", 5, true}, {"11 minutes", 11, false}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var all []string
				for i := range tt.minutes * 2 {
					all = append(all, fmt.Sprintf("%d 192.0.2.%d 4h", i+1, i+1))
				}
				text := strings.SplitAfter(strings.TrimSuffix(bans(t, all), "}"), "}") // one ban every 30 s
				text[len(text)-1] += "}"
				l := &lapi{}
				l.answer = func(n int, r *http.Request) (*http.Response, error) {
					if n > 1 {
						return nil, refusedConnection()
					}
					return stream(&slowly{ctx: r.Context(), parts: text, pause: 30 * time.Second}), nil
				}
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(10*time.Minute + 500*time.Millisecond)
				if got := slices.ContainsFunc(f.changes, func(c Change) bool { return c.State == StateFollowing }); got != tt.want {
					t.Errorf("finished = %v, want %v: %+v", got, tt.want, f.changes)
				}
				if c := f.changes[1]; !tt.want && !strings.Contains(c.Problem, "10 minutes") {
					t.Errorf("problem = %q", c.Problem)
				}
			})
		})
	}
}

func TestCrowdSecNotThereYet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: always(bans(t, []string{"1 192.0.2.1 4h"}))}
		f := newFixture(t, openStore(t), "harbor", l)
		pull, start := f.w.Pull, time.Now()
		var tries []time.Duration
		f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error {
			if d := time.Since(start); d < 5*time.Minute {
				tries = append(tries, d.Round(time.Second))
				return errors.New("make a key: container crowdsec: not found")
			}
			return pull(ctx, s)
		}
		f.start()
		f.sleep(4 * time.Minute)
		var want []time.Duration
		for _, s := range []int{0, 1, 3, 7, 15, 31, 63, 123, 183} {
			want = append(want, time.Duration(s)*time.Second)
		}
		if !slices.Equal(tries, want) {
			t.Errorf("tried after %v, want %v", tries, want)
		}
		if c := f.last(); c.State != StateFull || !strings.Contains(c.Problem, "not found") || len(f.changes) != 2 {
			t.Errorf("told %+v", f.changes)
		}
		f.sleep(2 * time.Minute)
		f.banned(true, "192.0.2.1")
		f.wantStates(StateFull, StateFollowing)
	})
}
