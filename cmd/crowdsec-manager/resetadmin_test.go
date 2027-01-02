package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/auth"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

var resetCode = regexp.MustCompile(`[A-Z2-7]{5}(-[A-Z2-7]{5}){3}`)

// adminFolder is a data folder in which maya is the admin and the server runs, with a session of hers.
func adminFolder(t *testing.T) (dir string, db *store.DB, svc *auth.Service, session string) {
	t.Helper()
	dir = t.TempDir()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	hash, _ := auth.Hash("a long enough password")
	if _, err := db.ClaimAdmin(t.Context(), nil, "maya", hash, time.Now()); err != nil {
		t.Fatal(err)
	}
	svc, err = auth.New(db, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	session, err = svc.SignIn(context.Background(), netipAddr(), "maya", "a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	return dir, db, svc, session
}

func TestResetAdminCommand(t *testing.T) {
	dir, db, svc, session := adminFolder(t)
	code, out, bad := command(t, dir, "reset-admin")
	if code != 0 || !strings.Contains(out, `"maya"`) || !resetCode.MatchString(out) || !strings.Contains(out, "one hour") {
		t.Fatalf("%d, %q, %q", code, out, bad)
	}
	if _, ok := svc.Who(withCookie(session)); ok {
		t.Fatal("the old session works after reset-admin")
	}
	setup, err := auth.NewSetup(t.Context(), db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := setup.Use(t.Context(), resetCode.FindString(out), "", "the new password"); err != nil || p.Name != "maya" {
		t.Fatalf("the printed code: %+v %v", p, err)
	}
}

func TestResetAdminCommandAnswers(t *testing.T) {
	dir, _, _, _ := adminFolder(t)
	if code, _, bad := command(t, dir, "reset-admin", "ben"); code != 1 || !strings.Contains(bad, "no admin") {
		t.Errorf("a name that is no admin: %d, %q", code, bad)
	}
	if code, _, bad := command(t, dir, "reset-admin", "--help"); code != 2 || !strings.Contains(bad, "reset-admin") {
		t.Errorf("a flag: %d, %q", code, bad)
	}
	if code, _, _ := command(t, dir, "reset-admin", "a", "b"); code != 2 {
		t.Errorf("two names: %d", code)
	}
	if code, _, bad := command(t, t.TempDir(), "reset-admin"); code != 1 || !strings.Contains(bad, "start the server once") {
		t.Errorf("a folder without a database: %d, %q", code, bad)
	}
	if code, out, _ := command(t, dir, "reset-admin", "MAYA"); code != 0 || !strings.Contains(out, `"maya"`) {
		t.Errorf("the admin by name, in other letters: %d, %q", code, out)
	}
}

func netipAddr() netip.Addr { return netip.MustParseAddr("192.0.2.1") }

func withCookie(session string) *http.Request {
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.AddCookie(&http.Cookie{Name: "csm_session", Value: session})
	return r
}
