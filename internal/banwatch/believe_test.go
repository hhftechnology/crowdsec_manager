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

// many writes n bans with the numbers from first on. The first address is 198.18.0.1.
func many(first, n int) []string {
	all := make([]string, n)
	for i := range all {
		id := first + i
		all[i] = fmt.Sprintf("%d 198.18.%d.%d 72h", id, id/256, id%256)
	}
	return all
}

// sick plays a CrowdSec that can't read its database from one time to another: it refuses changes and
// ends a full list early, but properly and with status 200.
func sick(from, to time.Duration, short, whole string) *lapi {
	start := time.Now()
	l := &lapi{}
	l.answer = func(_ int, r *http.Request) (*http.Response, error) {
		d, full := time.Since(start), r.URL.Query().Get("startup") == "true"
		switch ill := d > from && d < to; {
		case ill && full:
			return answer(short), nil
		case ill:
			return status(500), nil
		case full:
			return answer(whole), nil
		}
		return answer(idle), nil
	}
	return l
}

func TestShortAnswersAreNotBelievedFor10Minutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := sick(20*time.Second, 9*time.Minute, idle, bans(t, many(1, 1000)))
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(8 * time.Minute)
		f.banned(true, "198.18.0.1")
		if c := f.last(); c.State != StateFull || !strings.Contains(c.Problem, "far fewer bans") || !strings.Contains(c.Problem, "10 minutes") {
			t.Errorf("told %+v", c)
		}
		if n := len(l.asked); n < 8 || n > 12 {
			t.Errorf("asked %d times in 8 minutes", n)
		}
		f.sleep(3 * time.Minute)
		f.banned(true, "198.18.0.1")
		f.wantStates(StateFull, StateFollowing, StateFull, StateFollowing)
	})
}

// All bans are really gone, for example because CrowdSec was set up again.
func TestShortAnswersAreBelievedAfter10Minutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := sick(20*time.Second, 100*time.Hour, idle, bans(t, many(1, 10)))
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(10 * time.Minute) // the first short answer came at 31 s
		f.banned(true, "198.18.0.1")
		f.sleep(2 * time.Minute)
		f.banned(false, "198.18.0.1")
	})
}

// Removing many bans at once must be found in the log later, and so must their return.
func TestBelievedListAndItsRepairAreLogged(t *testing.T) {
	const gone, back = `level=WARN msg="a short list was believed after 10 minutes" site=harbor held=10 left=1`, `level=INFO msg="a full list brought bans back" site=harbor count=9`
	for _, tt := range []struct {
		name string
		well time.Duration // CrowdSec can read its database again
		gone int
		back int
	}{
		{"never believed", 5 * time.Minute, 0, 0},
		{"believed, then whole again", 13 * time.Minute, 1, 1},
		{"stays short", 100 * time.Hour, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := sick(20*time.Second, tt.well, bans(t, many(1, 1)), bans(t, many(1, 10)))
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(50 * time.Hour) // the later checks bring nothing back
				logs := f.logs.String()
				if n := strings.Count(logs, gone); n != tt.gone || strings.Count(logs, "believed") != n {
					t.Errorf("%d warnings, want %d: %s", n, tt.gone, logs)
				}
				if n := strings.Count(logs, back); n != tt.back || strings.Count(logs, "bans back") != n {
					t.Errorf("%d lines about the return, want %d: %s", n, tt.back, logs)
				}
			})
		})
	}
}

// A CrowdSec that fails in other ways in between is not well, so the time starts anew.
func TestOtherTroubleMakesShortAnswersLessCredible(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, _ *http.Request) (*http.Response, error) {
			switch {
			case n == 1:
				return answer(bans(t, many(1, 10))), nil
			case n%5 == 2:
				return status(500), nil
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(time.Hour)
		f.banned(true, "198.18.0.1")
	})
}

// One good answer in between shows that the short ones were wrong.
func TestGoodAnswerEndsTheDoubt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		whole := bans(t, many(1, 10))
		l := &lapi{}
		l.answer = func(_ int, r *http.Request) (*http.Response, error) {
			d := time.Since(start)
			switch {
			case r.URL.Query().Get("startup") != "true":
				return status(500), nil
			case d > 20*time.Second && d < 5*time.Minute, d > 6*time.Minute+30*time.Second:
				return answer(idle), nil
			}
			return answer(whole), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(15 * time.Minute) // less than 10 minutes after the good answer
		f.banned(true, "198.18.0.1")
		f.sleep(4 * time.Minute)
		f.banned(false, "198.18.0.1")
	})
}

func TestListIsComparedWithWhatIsInForce(t *testing.T) {
	for _, tt := range []struct {
		name    string
		answers []string // after the last one everything is idle
		stays   bool
	}{
		// What came since the last full answer counts too.
		{"grown by changes", []string{bans(t, many(1, 2)), bans(t, many(3, 1000)), "", bans(t, many(1, 2)), bans(t, many(1, 1002))}, true},
		// A short first answer after a restart is no news that bans are gone.
		{"half is enough", []string{bans(t, many(1, 10)), "", bans(t, many(6, 5))}, false},
		{"less than half", []string{bans(t, many(1, 10)), "", bans(t, many(7, 4)), bans(t, many(1, 10))}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{}
				l.answer = func(n int, r *http.Request) (*http.Response, error) {
					switch {
					case n > len(tt.answers), n > 3 && r.URL.Query().Get("startup") != "true":
						return answer(idle), nil
					case tt.answers[n-1] == "":
						return status(500), nil // so the next one is a full answer
					}
					return answer(tt.answers[n-1]), nil
				}
				f := newFixture(t, openStore(t), "harbor", l)
				f.start()
				f.sleep(4 * time.Minute)
				f.banned(tt.stays, "198.18.0.4")
				if s := f.last().State; s != StateFollowing {
					t.Errorf("state = %s", s)
				}
			})
		})
	}
}

// Bans that have run out are no reason to doubt a list without them.
func TestEndedBansAreNotMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			switch {
			case n == 1:
				return answer(bans(t, []string{"1 192.0.2.1 5m", "2 192.0.2.2 5m", "3 192.0.2.3 5m", "4 192.0.2.4 9h"})), nil
			case n == 30:
				return status(500), nil
			case r.URL.Query().Get("startup") == "true":
				return answer(bans(t, []string{"4 192.0.2.4 9h"})), nil
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(20 * time.Minute)
		if strings.Contains(f.logs.String(), "far fewer") {
			t.Errorf("log: %s", f.logs.String())
		}
	})
}

// A new worker knows nothing but what is in the database.
func TestShortAnswerAfterRestart(t *testing.T) {
	for name, short := range map[string]string{"empty": idle, "one of a thousand": bans(t, many(1, 1))} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				whole := bans(t, many(1, 1000))
				f := newFixture(t, openStore(t), "harbor", always(whole))
				f.start()
				f.sleep(time.Second)
				f.end()

				l := sick(-time.Second, 5*time.Minute, short, whole)
				l.gate = &f.gate
				again := &Worker{Site: f.w.Site, Store: f.db, Log: f.w.Log}
				l.connect(again)
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				go again.Run(ctx)
				f.sleep(4 * time.Minute)
				f.banned(true, "198.18.0.9")
				f.sleep(10 * time.Minute)
				f.banned(true, "198.18.0.9")
			})
		})
	}
}

// Bans that our database does not take are in neither number.
func TestBansLeftOutAreNotMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, openStore(t), "harbor", &lapi{})
		n := 0
		f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error {
			if n++; n == 1 {
				return cscli(ctx, s, true, ban(1, "192.0.2.1"), ban(2, "192.0.2.2"))
			}
			if n == 2 {
				return fmt.Errorf("broken")
			}
			if err := s.Begin(ctx, true); err != nil {
				return err
			}
			s.Skip(ctx, &crowdsec.DecisionError{ID: 9, Err: fmt.Errorf("own scope")})
			return s.Commit(ctx)
		}
		f.start()
		f.sleep(time.Minute)
		f.banned(true, "192.0.2.1")
		if slices.Contains(f.states()[2:], StateFollowing) {
			t.Errorf("told %+v", f.changes)
		}
	})
}

// After a short list was believed it is checked soon, later less often.
func TestEverythingIsAskedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		l := &lapi{}
		l.answer = func(n int, r *http.Request) (*http.Response, error) {
			switch full := r.URL.Query().Get("startup") == "true"; {
			case n == 1, full && time.Since(start) > 15*time.Minute:
				return answer(bans(t, many(1, 10))), nil
			case n == 2:
				return status(500), nil
			}
			return answer(idle), nil
		}
		f := newFixture(t, openStore(t), "harbor", l)
		f.start()
		f.sleep(12 * time.Minute)
		f.banned(false, "198.18.0.1") // believed at 10:31, and CrowdSec is well again at 15:00
		f.sleep(10 * time.Minute)
		f.banned(true, "198.18.0.1")
		f.sleep(72 * time.Hour)
		var at []time.Duration
		for i, what := range l.asked {
			if d := l.at[i].Sub(start); what == "full" && d > 11*time.Minute {
				at = append(at, d.Truncate(time.Minute))
			}
		}
		want := []time.Duration{20 * time.Minute, 80 * time.Minute, 25*time.Hour + 20*time.Minute, 49*time.Hour + 20*time.Minute}
		for i := range max(len(at), len(want)) {
			if i >= len(at) || i >= len(want) || (at[i]-want[i]).Abs() > 2*time.Minute {
				t.Fatalf("asked for everything after %v, want about %v", at, want)
			}
		}
		if n := strings.Count(f.logs.String(), "site is followed"); n != 2 {
			t.Errorf("checks are no news, %d lines: %s", n, f.logs.String())
		}
	})
}

func TestDoubtEndsWithAnswers(t *testing.T) {
	start := time.Now()
	var d doubt
	for _, tt := range []struct {
		minute, bans int
		believed     bool
		err          error
	}{
		{0, 0, false, errShort},
		{9, 4, false, errShort},
		{9, 5, false, nil}, // half is enough, and starts the time anew
		{11, 0, false, errShort},
		{20, 0, false, errShort},
		{21, 0, true, nil},
		{22, 0, false, errShort}, // believed once, not for ever
	} {
		if believed, err := d.believe(tt.bans, 10, start.Add(time.Duration(tt.minute)*time.Minute)); believed != tt.believed || !errors.Is(err, tt.err) {
			t.Errorf("minute %d: %v, %v", tt.minute, believed, err)
		}
	}
}

// fallenBack is a worker whose stream is gone after the first answer, until back. Nothing was removed meanwhile.
func fallenBack(t *testing.T, back time.Duration, list func(ctx context.Context, s crowdsec.Sink) error) (*fixture, *lapi) {
	start := time.Now()
	l := &lapi{}
	l.answer = func(n int, _ *http.Request) (*http.Response, error) {
		if d := time.Since(start); n > 1 && d < back {
			return nil, refusedConnection()
		} else if n == 1 {
			return answer(bans(t, many(1, 10))), nil
		}
		return answer(idle), nil
	}
	f := newFixture(t, openStore(t), "harbor", l)
	f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error { return cscli(ctx, s, false) }
	f.w.Full = func(ctx context.Context, s crowdsec.Sink) error {
		f.full++
		return list(ctx, s)
	}
	return f, l
}

func TestShortListsOfCscli(t *testing.T) {
	for name, tt := range map[string]struct {
		fails bool // every fourth list fails in another way
		stays bool
	}{"only short": {false, false}, "also broken": {true, true}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := 0
				f, _ := fallenBack(t, 100*time.Hour, func(ctx context.Context, s crowdsec.Sink) error {
					if n++; tt.fails && n%4 == 0 {
						return errors.New("the database is locked")
					}
					return cscli(ctx, s, true)
				})
				f.start()
				f.sleep(2*time.Hour + 8*time.Minute)
				f.banned(true, "198.18.0.1")
				if c := f.last(); f.full == 0 || c.State != StateFallback || !strings.Contains(c.Problem, "far fewer bans") {
					t.Errorf("%d lists, told %+v", f.full, c)
				}
				f.sleep(12 * time.Minute)
				f.banned(tt.stays, "198.18.0.1")
			})
		})
	}
}

// A short list of cscli that was believed is checked soon by the stream, once that is back.
func TestBelievedListIsChecked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		f, l := fallenBack(t, 2*time.Hour+12*time.Minute, func(ctx context.Context, s crowdsec.Sink) error { return cscli(ctx, s, true) })
		f.start()
		f.sleep(2*time.Hour + 30*time.Minute)
		f.banned(false, "198.18.0.1")
		var at []time.Duration // full answers of the stream since it is back
		for i, what := range l.asked {
			if d := l.at[i].Sub(start); what == "full" && d > 2*time.Hour+12*time.Minute {
				at = append(at, d)
			}
		}
		if len(at) != 2 || at[1] < 2*time.Hour+20*time.Minute {
			t.Errorf("asked for everything after %v", at)
		}
	})
}
