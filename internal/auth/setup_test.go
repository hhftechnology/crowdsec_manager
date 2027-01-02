package auth

import (
	"bytes"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

func openDB(t *testing.T, dir string) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

var codeInLog = regexp.MustCompile(`code=([A-Z2-7]{5}(-[A-Z2-7]{5}){3})\b`)

// newSetup starts a setup and returns the code it logged, or "" when it logged none.
func newSetup(t *testing.T, db *store.DB) (*Setup, string) {
	t.Helper()
	var out bytes.Buffer
	s, err := NewSetup(t.Context(), db, slog.New(slog.NewTextHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m := codeInLog.FindStringSubmatch(out.String())
	if m == nil {
		if out.Len() > 0 {
			t.Logf("log without a code: %s", out.String())
		}
		return s, ""
	}
	return s, m[1]
}

const goodPassword = "a long enough password"

func TestSetupCodeWorksOnce(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, code := newSetup(t, db)
	if code == "" {
		t.Fatal("no code in the log")
	}
	if _, err := s.Use(t.Context(), "AAAAA-AAAAA-AAAAA-AAAAA", "maya", goodPassword); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := s.Use(t.Context(), code, "maya", "too short"); !errors.Is(err, ErrShortPassword) {
		t.Fatalf("short password: %v", err)
	}
	if _, err := s.Use(t.Context(), code, "  ", goodPassword); !errors.Is(err, ErrNoName) {
		t.Fatalf("no name: %v", err)
	}
	// Written by hand it may have small letters and no dashes.
	p, err := s.Use(t.Context(), strings.ToLower(strings.ReplaceAll(code, "-", " ")), " maya ", goodPassword)
	if err != nil || p.Name != "maya" || p.Role != Admin {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := s.Use(t.Context(), code, "maya", goodPassword); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second use: %v", err)
	}
	if _, again := newSetup(t, db); again != "" {
		t.Fatal("a code is logged although an admin exists")
	}
}

func TestRestartMakesANewCode(t *testing.T) {
	dir := t.TempDir()
	db := openDB(t, dir)
	_, old := newSetup(t, db)
	s, code := newSetup(t, db) // the server started again
	if code == "" || code == old {
		t.Fatalf("old %q, new %q", old, code)
	}
	if _, err := s.Use(t.Context(), old, "maya", goodPassword); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("old code: %v", err)
	}
	if _, err := s.Use(t.Context(), code, "maya", goodPassword); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

func TestTwoSetupsAtOnce(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, code := newSetup(t, db)
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := map[error]int{}
	for i := range 20 {
		wg.Go(func() {
			_, err := s.Use(t.Context(), code, "person"+string(rune('a'+i)), goodPassword)
			mu.Lock()
			results[err]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if results[nil] != 1 || results[ErrSetupDone] != 19 {
		t.Fatalf("%v", results)
	}
	if has, _ := db.HasAdmin(t.Context()); !has {
		t.Fatal("no admin")
	}
	var admins int
	for i := range 20 {
		if _, _, err := db.PersonByName(t.Context(), "person"+string(rune('a'+i))); err == nil {
			admins++
		}
	}
	if admins != 1 {
		t.Fatalf("%d people were made", admins)
	}
}

func TestResetAdmin(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, first := newSetup(t, db)
	if _, err := s.Use(t.Context(), first, "maya", goodPassword); err != nil {
		t.Fatal(err)
	}
	svc := newService(t, db)
	old := signIn(t, svc, "maya", goodPassword)
	ben, _ := Hash("ben's own password")
	if _, err := db.AddPerson(t.Context(), store.Person{Name: "ben", Role: int(Operator), Made: t0()}, ben); err != nil {
		t.Fatal(err)
	}

	code, admin, err := ResetAdmin(t.Context(), db, "")
	if err != nil || admin.Name != "maya" || !regexp.MustCompile(`^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$`).MatchString(code) {
		t.Fatalf("%q %+v %v", code, admin, err)
	}
	if _, ok := svc.Who(withSession(old)); ok {
		t.Fatal("the old session still works")
	}
	if _, err := svc.SignIn(t.Context(), visitor(), "maya", goodPassword); !errors.Is(err, ErrSignInFailed) {
		t.Fatalf("the old password: %v", err)
	}
	// The running server did not see the code being made, and takes it anyway.
	if _, err := s.Use(t.Context(), first, "maya", "the new password"); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("the first code again: %v", err)
	}
	if _, err := s.Use(t.Context(), code, "maya", "the new password"); err != nil {
		t.Fatalf("the reset code: %v", err)
	}
	signIn(t, svc, "maya", "the new password")
	signIn(t, svc, "ben", "ben's own password")
	if _, err := s.Use(t.Context(), code, "maya", "the new password"); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("reset code twice: %v", err)
	}
	if _, _, err := ResetAdmin(t.Context(), db, "ben"); !errors.Is(err, store.ErrNoPerson) {
		t.Fatalf("ben is not an admin: %v", err)
	}
}

func TestSetupRefusesLongValues(t *testing.T) {
	s, code := newSetup(t, openDB(t, t.TempDir()))
	if _, err := s.Use(t.Context(), code, strings.Repeat("n", 101), goodPassword); !errors.Is(err, ErrLongName) {
		t.Fatalf("long name: %v", err)
	}
	if _, err := s.Use(t.Context(), code, "maya", strings.Repeat("p", 4097)); !errors.Is(err, ErrLongPassword) {
		t.Fatalf("long password: %v", err)
	}
}

func TestNoSessionAfterAResetInBetween(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, code := newSetup(t, db)
	svc := newService(t, db)
	p, err := s.Use(t.Context(), code, "maya", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResetAdmin(t.Context(), db, ""); err != nil {
		t.Fatal(err)
	}
	if id, err := svc.Start(t.Context(), p); err == nil {
		if _, ok := svc.Who(withSession(id)); ok {
			t.Fatal("a session was made for the password that reset-admin took")
		}
		t.Fatal("a session was stored for the password that reset-admin took")
	}
	if _, err := svc.Start(t.Context(), Person{ID: p.ID, Name: "maya", Role: Admin}); err == nil {
		t.Fatal("a session was started for someone who proved nothing")
	}
}

func TestSetupIsNeeded(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, code := newSetup(t, db)
	if needed, err := s.Needed(t.Context()); err != nil || !needed {
		t.Fatalf("before the first admin: %t %v", needed, err)
	}
	if _, err := s.Use(t.Context(), code, "maya", goodPassword); err != nil {
		t.Fatal(err)
	}
	if needed, _ := s.Needed(t.Context()); needed {
		t.Fatal("needed after the admin was made")
	}
	if _, _, err := ResetAdmin(t.Context(), db, ""); err != nil {
		t.Fatal(err)
	}
	if needed, _ := s.Needed(t.Context()); !needed {
		t.Fatal("not needed while a reset code waits")
	}
}

func TestResetKeepsTheAdminsName(t *testing.T) {
	db := openDB(t, t.TempDir())
	s, code := newSetup(t, db)
	if _, err := s.Use(t.Context(), code, "maya", goodPassword); err != nil {
		t.Fatal(err)
	}
	withPerson(t, db, "ben", Viewer)
	reset, _, _ := ResetAdmin(t.Context(), db, "")
	p, err := s.Use(t.Context(), reset, "ben", "the new password")
	if err != nil || p.Name != "maya" || p.Role != Admin {
		t.Fatalf("a reset renamed the admin, or took ben's name: %+v %v", p, err)
	}
	again, _, _ := ResetAdmin(t.Context(), db, "")
	if p, err := s.Use(t.Context(), again, "", "the new password"); err != nil || p.Name != "maya" {
		t.Fatalf("a reset without a name: %+v %v", p, err)
	}
}
