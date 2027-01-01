package banwatch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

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

// block makes the database refuse every new ban, as a full disk would, until the returned function runs.
func block(t *testing.T, dir string) (unblock func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "manager.db"))
	if err != nil {
		t.Fatal(err)
	}
	do := func(text string) {
		if _, err := db.ExecContext(t.Context(), text); err != nil {
			t.Fatal(err)
		}
	}
	do("CREATE TRIGGER full BEFORE INSERT ON decision BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END")
	return func() {
		do("DROP TRIGGER full")
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestDatabaseTroubleIsNoFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		db, err := store.Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		}()
		unblock := block(t, dir)
		l := &lapi{answer: always(bans(t, []string{"1 192.0.2.1 4h"}))}
		f := newFixture(t, db, "harbor", l)
		f.start()
		defer f.end() // before the database is closed
		f.sleep(5 * time.Minute)
		f.wantStates(StateFull)
		if p := f.last().Problem; !strings.Contains(p, "could not be stored") || !strings.Contains(p, "disk is full") {
			t.Errorf("problem = %q", p)
		}
		unblock()
		f.sleep(time.Minute)
		f.wantStates(StateFull, StateFollowing)
		f.banned(true, "192.0.2.1")
		if i := slices.Index(l.asked, "changes"); i < 5 {
			t.Errorf("asked for changes although the bans were not stored: %v", l.asked)
		}
	})
}

// More changes than the database takes at once: the next answer is a full one.
func TestTooManyChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var many []string
		for i := range 20_001 {
			many = append(many, fmt.Sprintf("%d 198.18.%d.%d 4h", i+1, i/256, i%256))
		}
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			if n == 1 {
				return answer(idle), nil
			}
			return answer(bans(t, many)), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(32 * time.Second)
		if want := []string{"full", "changes", "full"}; !slices.Equal(l.asked, want) {
			t.Errorf("asked for %v, want %v", l.asked, want)
		}
		if c := f.last(); c.State != StateFollowing || !c.Everything || c.Added != 20_001 {
			t.Errorf("told %+v", c)
		}
		f.banned(true, "198.18.0.0", "198.18.78.32")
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

// When CrowdSec can't read its database it ends the list early, but properly and with status 200.
func TestShortAnswerIsNotBelievedAtOnce(t *testing.T) {
	five := []string{"1 192.0.2.1 9h", "2 192.0.2.2 9h", "3 192.0.2.3 9h", "4 192.0.2.4 9h", "5 192.0.2.5 9h"}
	for _, tt := range []struct {
		name    string
		answers []string
		stays   bool // 192.0.2.1 is still banned at the end
	}{
		{"empty once", []string{idle, bans(t, five)}, true},
		{"empty twice", []string{idle, idle, bans(t, five)}, true},
		{"empty three times", []string{idle, idle, idle}, false},
		{"two of five once", []string{bans(t, five[3:]), bans(t, five)}, true},
		{"three of five", []string{bans(t, five[2:])}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{}
				l.answer = func(n int, _ *http.Request) (*http.Response, error) {
					switch {
					case n == 1:
						return answer(bans(t, five)), nil
					case n == 2:
						return status(500), nil // so the next one is a full answer
					case n-3 < len(tt.answers):
						return answer(tt.answers[n-3]), nil
					}
					return answer(idle), nil
				}
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(time.Minute)
				f.banned(tt.stays, "192.0.2.1")
				if s := f.last().State; s != StateFollowing {
					t.Errorf("state = %s", s)
				}
			})
		})
	}
}

// After a restart we don't know how many bans there were, only that we had contact.
func TestEmptyAnswerAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			return answer([]string{idle, bans(t, []string{"1 192.0.2.1 9h"}), idle}[min(n, 3)-1]), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Site.Seen = time.Now().Add(-time.Hour)
		f.start()
		f.sleep(0)
		f.wantStates(StateFull)
		if p := f.last().Problem; !strings.Contains(p, "far fewer") {
			t.Errorf("problem = %q", p)
		}
		f.sleep(time.Second)
		f.banned(true, "192.0.2.1")
		f.wantStates(StateFull, StateFollowing)
	})
}

// A list that started empty and grew by changes is not empty.
func TestEmptyAnswerAfterChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			switch n {
			case 2:
				return answer(bans(t, []string{"1 192.0.2.1 9h"})), nil
			case 3:
				return nil, refusedConnection()
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(62 * time.Second) // the answer after the failure was empty
		f.banned(true, "192.0.2.1")
	})
}

func TestBadBansAreLeftOutWithOneLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{answer: always(idle)}
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error {
			all := []crowdsec.Decision{ban(1, "192.0.2.1")}
			for i := range int64(5000) {
				d := ban(i+2, "someone")
				d.Scope = "username"
				all = append(all, d)
			}
			simulated := ban(6000, "192.0.2.9")
			simulated.Simulate = true
			return cscli(ctx, s, true, append(all, simulated, ban(6001, "192.0.2.2"))...)
		}
		f.start()
		f.sleep(5 * time.Minute)
		f.end()
		f.banned(true, "192.0.2.1", "192.0.2.2")
		f.banned(false, "192.0.2.9")
		if c := f.changes[1]; c.Added != 2 {
			t.Errorf("told %+v", c)
		}
		logs := f.logs.String()
		if n := strings.Count(logs, "bans left out"); n != 1 || !strings.Contains(logs, "count=5000") || !strings.Contains(logs, "username") {
			t.Errorf("%d lines: %s", n, logs)
		}
	})
}

func TestToBan(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct{ scope, value, first, last string }{
		{"ip", "192.0.2.7", "192.0.2.7", "192.0.2.7"},
		{"ip", "2001:db8::7", "2001:db8::7", "2001:db8::7"},
		{"ip", "198.51.100.9/28", "198.51.100.0", "198.51.100.15"},
		{"range", "10.1.2.3/8", "10.0.0.0", "10.255.255.255"},
		{"range", "0.0.0.0/0", "0.0.0.0", "255.255.255.255"},
		{"range", "192.0.2.7/32", "192.0.2.7", "192.0.2.7"},
		{"range", "192.0.2.7", "192.0.2.7", "192.0.2.7"},
		{"range", "2001:db8::/33", "2001:db8::", "2001:db8:7fff:ffff:ffff:ffff:ffff:ffff"},
		{"range", "nonsense/8", "", ""},
		{"ip", "nonsense", "", ""},
		{"country", "CN", "", ""},
	} {
		t.Run(tt.scope+" "+tt.value, func(t *testing.T) {
			d := ban(7, tt.value)
			d.Scope = tt.scope
			b := toBan(d, now)
			var first, last netip.Addr
			if tt.first != "" {
				first, last = netip.MustParseAddr(tt.first), netip.MustParseAddr(tt.last)
			}
			if b.First != first || b.Last != last || b.Value != tt.value || b.ID != 7 || !b.Ends.Equal(now.Add(4*time.Hour)) {
				t.Errorf("got %+v", b)
			}
		})
	}
}

// The time our database takes is not CrowdSec's silence, but it counts for the 10 minutes.
func TestOurOwnWorkIsNotSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, openStore(t), "harbor", &lapi{})
		s := &sink{follower: &follower{Worker: f.w, log: f.w.Log}}
		work := func(d time.Duration) error {
			s = &sink{follower: s.follower}
			return s.receive(t.Context(), func(ctx context.Context, _ crowdsec.Sink) error {
				rest := s.busy()
				select {
				case <-time.After(d):
				case <-ctx.Done():
					return ctx.Err()
				}
				rest()
				s.done = true
				<-time.After(59 * time.Second)
				return ctx.Err()
			})
		}
		if err := work(5 * time.Minute); err != nil {
			t.Errorf("5 minutes of work: %v", err)
		}
		if err := work(11 * time.Minute); !errors.Is(err, errTooLong) {
			t.Errorf("11 minutes of work: %v", err)
		}
	})
}

// What CrowdSec's package could not read is logged once and counts as a ban of the answer.
func TestUnreadableBansAreLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			if n == 2 {
				return status(500), nil
			}
			if n > 3 {
				return answer(idle), nil
			}
			return answer(bans(t, []string{"1 192.0.2.1 9h", "2 nonsense 9h", "3 nonsense 9h"})), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(time.Minute)
		f.banned(true, "192.0.2.1")
		if n := strings.Count(f.logs.String(), "bans left out"); n != 1 || !strings.Contains(f.logs.String(), "nonsense") {
			t.Errorf("%d lines: %s", n, f.logs.String())
		}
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

// Neither nothing nor changes may pass for everything.
func TestUnfinishedAnswers(t *testing.T) {
	for name, pull := range map[string]func(context.Context, crowdsec.Sink) error{
		"no answer":    func(context.Context, crowdsec.Sink) error { return nil },
		"no commit":    func(ctx context.Context, s crowdsec.Sink) error { return s.Begin(ctx, true) },
		"only changes": func(ctx context.Context, s crowdsec.Sink) error { return cscli(ctx, s, false, ban(1, "192.0.2.1")) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t, openStore(t), "harbor", &lapi{})
				f.w.Pull = pull
				f.start()
				f.sleep(5 * time.Minute)
				f.wantStates(StateFull)
				f.banned(false, "192.0.2.1")
			})
		})
	}
}

func TestContactIsNotedOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := openStore(t)
		f := newFixture(t, db, "harbor", &lapi{answer: always(idle)})
		seen := func() time.Time {
			f.sleep(0)
			sites, err := db.Sites(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return sites[0].Seen
		}
		start := time.Now()
		defer f.w.Watch()()
		f.start()
		if got := seen(); !got.Equal(start) {
			t.Errorf("seen %v, want %v", got, start)
		}
		f.sleep(59 * time.Second)
		if got := seen(); !got.Equal(start) {
			t.Errorf("written again at %v", got)
		}
		f.sleep(2 * time.Second)
		if got := seen(); !got.Equal(start.Add(time.Minute)) {
			t.Errorf("seen %v, want %v", got, start.Add(time.Minute))
		}
	})
}

func TestKeyIsNeverTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-Api-Key") != theKey {
				t.Error("the stream does not use the key")
			}
			switch n {
			case 1:
				return nil, refusedConnection()
			case 2:
				return answer("<html>"), nil
			}
			return status(403), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(time.Minute)
		f.end()
		f.wantStates(StateFull, StateStopped)
		if all := f.logs.String() + fmt.Sprintf("%+v", f.changes); strings.Contains(all, theKey) {
			t.Errorf("the key was told: %s", all)
		}
	})
}
