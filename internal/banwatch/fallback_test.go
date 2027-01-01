package banwatch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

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
		// Once for the first failure and once for the fallback.
		if n := strings.Count(f.logs.String(), "trouble with a site"); n != 2 {
			t.Errorf("%d lines about the same trouble: %s", n, f.logs.String())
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
		f.start()
		f.sleep(4 * time.Second)
		f.banned(true, "192.0.2.2")
		if f.full != 1 || len(f.recent) != 0 {
			t.Errorf("%d full, recent %v", f.full, f.recent)
		}
	})
}

// CrowdSec was reached, so cscli would only ask the same server again.
func TestBusyCrowdSecIsNoFallback(t *testing.T) {
	for _, code := range []int{429, 500, 503, 404} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{answer: func(int, *http.Request) (*http.Response, error) { return status(code), nil }}
				f := newFixture(t, openStore(t), "harbor", l)
				f.w.random = func() float64 { return 1 } // the longest waits
				f.start()
				f.sleep(4 * time.Minute)
				f.wantStates(StateFull)
				if len(f.changes) != 2 || !strings.Contains(f.last().Problem, fmt.Sprint(code)) {
					t.Errorf("told %+v", f.changes)
				}
				var waits []time.Duration
				for i := range l.at[1:] {
					waits = append(waits, l.at[i+1].Sub(l.at[i]))
				}
				var want []time.Duration
				for _, s := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
					want = append(want, time.Duration(s)*time.Second*6/5)
				}
				if !slices.Equal(waits, want) {
					t.Errorf("waits %v, want %v", waits, want)
				}
			})
		})
	}
}

// Network failures count only in a row.
func TestThreeNetworkFailuresInARow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: func(n int, _ *http.Request) (*http.Response, error) {
			if n%3 == 0 {
				return status(500), nil
			}
			return nil, refusedConnection()
		}}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(time.Hour)
		f.wantStates(StateFull)
	})
}

func TestTooManyRecentBans(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			if n == 1 {
				return answer(idle), nil
			}
			return nil, refusedConnection()
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error {
			if err := s.Begin(ctx, false); err != nil {
				return err
			}
			for i := range int64(20_001) {
				if err := s.Upsert(ctx, ban(i+1, "192.0.2.1")); err != nil {
					return fmt.Errorf("read the list: %w", err)
				}
			}
			return s.Commit(ctx)
		}
		f.w.Full = func(ctx context.Context, s crowdsec.Sink) error {
			f.full++
			return cscli(ctx, s, true, ban(1, "192.0.2.1"))
		}
		f.start()
		f.sleep(40 * time.Second)
		if f.full != 1 || f.last().State != StateFallback {
			t.Errorf("%d full lists, told %+v", f.full, f.last())
		}
		f.banned(true, "192.0.2.1")
	})
}

// A key that can't be made is no failure of the stream: lists need the same way to CrowdSec.
func TestNoKeyIsNoFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, openStore(t), "harbor", &lapi{})
		f.w.Pull = func(context.Context, crowdsec.Sink) error {
			return fmt.Errorf("make a key: %w", &crowdsec.CommandError{Command: "bouncers add", Message: "no Docker", Err: refusedConnection()})
		}
		f.start()
		f.sleep(10 * time.Minute)
		f.wantStates(StateFull)
		if p := f.last().Problem; !strings.Contains(p, "no Docker") || len(f.changes) != 2 {
			t.Errorf("told %+v", f.changes)
		}
	})
}

// While the stream stays broken in its own way, lists go on. Each kind of trouble is told once.
func TestSteadyTroubleIsToldOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: func(n int, _ *http.Request) (*http.Response, error) {
			if n <= 3 {
				return nil, refusedConnection()
			}
			return status(502), nil
		}}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Full = func(ctx context.Context, s crowdsec.Sink) error { return cscli(ctx, s, true, ban(1, "192.0.2.1")) }
		f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error { return cscli(ctx, s, false) }
		f.start()
		f.sleep(24 * time.Hour)
		f.wantStates(StateFull, StateFallback)
		if n := strings.Count(f.logs.String(), "\n"); n != 3 || !strings.Contains(f.last().Problem, "502") {
			t.Errorf("%d lines in a day: %s", n, f.logs.String())
		}
	})
}

// Nothing stops a cscli that hangs in the container, so new ones must not pile up.
func TestHangingListsDoNotPileUp(t *testing.T) {
	for name, pause := range map[string]time.Duration{"silent": 0, "endless": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{answer: func(int, *http.Request) (*http.Response, error) { return nil, refusedConnection() }}
				f := newFixture(t, openStore(t), "harbor", l)
				var at []time.Time
				var ended time.Time
				f.w.Full = func(ctx context.Context, s crowdsec.Sink) error {
					if at = append(at, time.Now()); len(at) == 2 && at[1].Sub(ended) != 5*time.Minute {
						t.Errorf("the next list came after %v", at[1].Sub(ended))
					}
					if err := s.Begin(ctx, true); err != nil {
						return err
					}
					for pause > 0 && ctx.Err() == nil {
						select {
						case <-time.After(pause):
							_ = s.Upsert(ctx, ban(1, "192.0.2.1"))
						case <-ctx.Done():
						}
					}
					<-ctx.Done()
					ended = time.Now()
					return ctx.Err()
				}
				f.start()
				f.sleep(time.Hour)
				if n := len(at); n < 2 || n > 12 {
					t.Errorf("%d lists in an hour", n)
				}
			})
		})
	}
}

// Failures of the network count only in a row, and anew after each fallback.
func TestNetworkFailuresStartAnew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			switch n {
			case 2, 3, 5, 6, 8, 9, 10, 12, 13: // three in a row only from 8 on
				return nil, refusedConnection()
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error { return cscli(ctx, s, false) }
		f.start()
		f.sleep(20 * time.Minute)
		var fallbacks int
		for _, s := range f.states() {
			if s == StateFallback {
				fallbacks++
			}
		}
		if fallbacks != 1 || f.last().State != StateFollowing {
			t.Errorf("states %v", f.states())
		}
	})
}

// When nothing works, the trouble with the lists is what counts.
func TestTroubleWithListsIsNotHidden(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: func(int, *http.Request) (*http.Response, error) { return nil, refusedConnection() }}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Full = func(context.Context, crowdsec.Sink) error { return errors.New("the container is not running") }
		f.start()
		f.sleep(time.Hour)
		if p := f.last().Problem; p != "the container is not running" || len(f.changes) != 4 {
			t.Errorf("told %d times, at last %q", len(f.changes), p)
		}
	})
}
