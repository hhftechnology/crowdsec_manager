package banwatch

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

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
		l := always(idle)
		f := newFixture(t, openStore(t), "harbor", l)
		f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error {
			all := []crowdsec.Decision{ban(1, "192.0.2.1")}
			for i := range int64(5000) {
				d := ban(i+2, "someone")
				d.Scope = "username"
				all = append(all, d)
			}
			return cscli(ctx, s, true, append(all, ban(6001, "192.0.2.2"))...)
		}
		f.start()
		f.sleep(5 * time.Minute)
		f.end()
		f.banned(true, "192.0.2.1", "192.0.2.2")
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
