package banwatch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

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
		l := always(bans(t, []string{"1 192.0.2.1 4h"}))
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

func TestContactIsNotedOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := openStore(t)
		f := newFixture(t, db, "harbor", always(idle))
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

// A certificate that can't be checked means that nobody can be reached safely. It is never accepted.
func TestBadCertificateFallsBack(t *testing.T) {
	expired := x509.CertificateInvalidError{Reason: x509.Expired, Detail: "changes each time"}
	for name, err := range map[string]error{
		"unknown": x509.UnknownAuthorityError{},
		"wrapped": &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: &x509.Certificate{}, Host: "crowdsec"}},
		"expired": &tls.CertificateVerificationError{Err: expired},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{answer: func(int, *http.Request) (*http.Response, error) { return nil, err }}
				f := newFixture(t, openStore(t), "harbor", l)
				f.w.Full = func(ctx context.Context, s crowdsec.Sink) error { return cscli(ctx, s, true, ban(1, "192.0.2.1")) }
				f.w.Recent = func(ctx context.Context, _ time.Duration, s crowdsec.Sink) error { return cscli(ctx, s, false) }
				f.start()
				f.sleep(time.Hour)
				f.wantStates(StateFull, StateFallback)
				f.banned(true, "192.0.2.1")
				if p := f.last().Problem; !strings.Contains(p, "certificate") || !strings.Contains(p, "cscli") || strings.Contains(p, "changes each time") {
					t.Errorf("problem = %q", p)
				}
			})
		})
	}
}

func TestRefusedKeyNamesEveryCause(t *testing.T) {
	p := explain(&crowdsec.StatusError{Code: http.StatusForbidden})
	for _, want := range []string{"set up again", "second CrowdSec Manager", "its own database", "restart this CrowdSec Manager"} {
		if !strings.Contains(p, want) {
			t.Errorf("%q does not say %q", p, want)
		}
	}
}

// A cut between two bans is no less a cut than one in the middle of a ban.
func TestCutAnswersAreNetworkTrouble(t *testing.T) {
	whole := `{"new":[{"id":1,"duration":"4h","origin":"cscli","scenario":"x","scope":"Ip","type":"ban","value":"192.0.2.1"}],"deleted":[]}`
	for _, tt := range []struct {
		name, text string
		cut        bool
	}{
		{"in a ban", whole[:40], true},
		{"after a ban", whole[:strings.Index(whole, "]")], true},
		{"before the end", whole[:len(whole)-1], true},
		{"nothing", "", true},
		{"something else", "<html>", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t, openStore(t), "harbor", always(tt.text))
				f.start()
				f.sleep(time.Minute)
				if got := f.last().State == StateFallback; got != tt.cut {
					t.Errorf("fallback = %v: %+v", got, f.changes)
				}
			})
		})
	}
}
