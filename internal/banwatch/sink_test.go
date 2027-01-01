package banwatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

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

// The time our database takes is not CrowdSec's silence, also when more arrives meanwhile. But it
// counts for the 10 minutes.
func TestOurOwnWorkIsNotSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, openStore(t), "harbor", &lapi{})
		work := func(d time.Duration) error {
			s := &sink{follower: &follower{Worker: f.w, log: f.w.Log}}
			return s.receive(t.Context(), func(ctx context.Context, _ crowdsec.Sink) error {
				rest := s.quiet.work()
				heard(ctx)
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

// A command can print much that is no ban. Its complaints are no sign of life.
func TestOutputOfCommandsIsASignOfLife(t *testing.T) {
	for name, tt := range map[string]struct {
		complain bool
		want     error
	}{"output": {false, nil}, "complaints": {true, errSilent}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t, openStore(t), "harbor", &lapi{})
				exec := HearOutput(execFunc(func(ctx context.Context, stdout, stderr io.Writer) error {
					for range 10 {
						select {
						case <-time.After(30 * time.Second):
						case <-ctx.Done():
							return ctx.Err()
						}
						to := stdout
						if tt.complain {
							to = stderr
						}
						_, _ = io.WriteString(to, "x")
					}
					return nil
				}))
				s := &sink{follower: &follower{Worker: f.w, log: f.w.Log}}
				err := s.receive(t.Context(), func(ctx context.Context, _ crowdsec.Sink) error {
					s.done = true
					return exec.Exec(ctx, nil, nil, io.Discard, io.Discard)
				})
				if !errors.Is(err, tt.want) {
					t.Errorf("error %v, want %v", err, tt.want)
				}
			})
		})
	}
}

type execFunc func(ctx context.Context, stdout, stderr io.Writer) error

func (f execFunc) Exec(ctx context.Context, _ []string, _ io.Reader, stdout, stderr io.Writer) error {
	return f(ctx, stdout, stderr)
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
			return answer(bans(t, []string{"1 192.0.2.1 9h", "4 192.0.2.4 9h", "2 nonsense 9h", "3 nonsense 9h"})), nil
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

// CrowdSec sends a lot that never becomes a ban here, such as a long list of old removals.
func TestEveryByteIsASignOfLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(_ int, r *http.Request) (*http.Response, error) {
			parts := []string{`{"new":[],"deleted":[{"id":1}`}
			for i := range 9 {
				parts = append(parts, fmt.Sprintf(`,{"id":%d}`, i+2))
			}
			return stream(&slowly{ctx: r.Context(), parts: append(parts, `]}`), pause: 10 * time.Second}), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(115 * time.Second)
		f.wantStates(StateFull, StateFollowing)
	})
}

// Changes after a failure would hide that some were lost, whoever sends them.
func TestChangesAfterAFailureAreRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, openStore(t), "harbor", &lapi{})
		n := 0
		f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error {
			if n++; n == 2 {
				return errors.New("broken")
			}
			return cscli(ctx, s, n == 1, ban(int64(n), "192.0.2.1"))
		}
		f.start()
		f.sleep(time.Hour)
		f.wantStates(StateFull, StateFollowing, StateFull)
	})
}
