package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func sum(s string) []byte { b := sha256.Sum256([]byte(s)); return b[:] }

// start is a moment in the tests.
const startUnix = 1798884000

func startTime() time.Time { return time.Unix(startUnix, 0).UTC() }

func TestFirstAdminOnce(t *testing.T) {
	db := open(t, t.TempDir())
	if has, err := db.HasAdmin(t.Context()); err != nil || has {
		t.Fatalf("a new database has an admin: %v %v", has, err)
	}
	p, err := db.ClaimAdmin(t.Context(), nil, "Maya", "hash-1", startTime())
	if err != nil || p.ID == 0 || p.Name != "Maya" || p.Role != 3 || !p.Made.Equal(startTime()) {
		t.Fatalf("%+v %v", p, err)
	}
	if has, _ := db.HasAdmin(t.Context()); !has {
		t.Fatal("the admin is not there")
	}
	if _, err := db.ClaimAdmin(t.Context(), nil, "Ben", "hash-2", startTime()); !errors.Is(err, ErrAdminExists) {
		t.Fatalf("second admin: %v", err)
	}
	got, hash, err := db.PersonByName(t.Context(), "MAYA")
	if err != nil || got.ID != p.ID || hash != "hash-1" {
		t.Fatalf("by name, in other letters: %+v %q %v", got, hash, err)
	}
	if _, _, err := db.PersonByName(t.Context(), "nobody"); !errors.Is(err, ErrNoPerson) {
		t.Fatalf("unknown name: %v", err)
	}
}

func TestOnlyOneOfManyClaimsWins(t *testing.T) {
	db := open(t, t.TempDir())
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 20 {
		wg.Go(func() {
			if _, err := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime()); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			} else if !errors.Is(err, ErrAdminExists) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won != 1 || number(t, db.read, "SELECT count(*) FROM person") != 1 {
		t.Fatalf("%d won", won)
	}
}

func TestPeopleNamesAreUnique(t *testing.T) {
	db := open(t, t.TempDir())
	if _, err := db.AddPerson(t.Context(), Person{Name: "ben", Role: 1, Made: startTime()}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddPerson(t.Context(), Person{Name: "Ben", Role: 2, Made: startTime()}, ""); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("same name: %v", err)
	}
	if _, err := db.ClaimAdmin(t.Context(), nil, "BEN", "h", startTime()); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("admin with a taken name: %v", err)
	}
	if _, err := db.AddPerson(t.Context(), Person{Name: "zoe", Role: 4, Made: startTime()}, ""); err == nil {
		t.Fatal("a role that doesn't exist was stored")
	}
	if err := db.SetRole(t.Context(), 99, 1); !errors.Is(err, ErrNoPerson) {
		t.Fatalf("role of nobody: %v", err)
	}
}

func TestSessionsLastAndEnd(t *testing.T) {
	db := open(t, t.TempDir())
	p, _ := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime())
	id := sum("session one")
	if err := db.AddSession(t.Context(), id, p.ID, "h", startTime()); err != nil {
		t.Fatal(err)
	}
	week, month := 7*24*time.Hour, 30*24*time.Hour
	look := func(now time.Time) (Person, error) {
		return db.SessionOf(t.Context(), id, now, now.Add(-week), now.Add(-month))
	}
	if got, err := look(startTime().Add(time.Hour)); err != nil || got.ID != p.ID || got.Role != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	if err := db.SetRole(t.Context(), p.ID, 1); err != nil {
		t.Fatal(err)
	}
	if got, _ := look(startTime().Add(2 * time.Hour)); got.Role != 1 {
		t.Fatalf("the old role is still used: %+v", got)
	}
	// Used every six days, it ends after 30 days in all.
	for day := 6; day < 30; day += 6 {
		if _, err := look(startTime().Add(time.Duration(day) * 24 * time.Hour)); err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
	}
	if _, err := look(startTime().Add(month + time.Second)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after 30 days: %v", err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("an ended session stays: %d", n)
	}
}

func TestUnusedSessionEnds(t *testing.T) {
	db := open(t, t.TempDir())
	p, _ := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime())
	a, b := sum("a"), sum("b")
	_ = db.AddSession(t.Context(), a, p.ID, "h", startTime())
	_ = db.AddSession(t.Context(), b, p.ID, "h", startTime())
	now := startTime().Add(8 * 24 * time.Hour)
	if _, err := db.SessionOf(t.Context(), a, now, now.Add(-7*24*time.Hour), now.Add(-30*24*time.Hour)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("unused for 8 days: %v", err)
	}
	if err := db.DeleteOldSessions(t.Context(), now.Add(-7*24*time.Hour), now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("%d old sessions stay", n)
	}
	if err := db.DeleteSession(t.Context(), a); err != nil {
		t.Fatalf("a session that is already gone: %v", err)
	}
}

func TestTokens(t *testing.T) {
	db := open(t, t.TempDir())
	maya, _ := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime())
	var ids []int64
	for i, name := range []string{"phone", "backup", "grafana"} {
		tok, err := db.AddToken(t.Context(), sum(name), Token{Name: name, Role: 1 + i, ByID: maya.ID, Made: startTime()})
		if err != nil || tok.ID == 0 || !tok.Used.IsZero() || tok.By != "maya" {
			t.Fatalf("%+v %v", tok, err)
		}
		ids = append(ids, tok.ID)
	}
	if _, err := db.AddToken(t.Context(), sum("phone"), Token{Name: "again", Role: 1, ByID: maya.ID, Made: startTime()}); err == nil {
		t.Fatal("the same secret was stored twice")
	}
	first, err := db.Tokens(t.Context(), 0, 2)
	if err != nil || len(first) != 2 || first[0].Name != "phone" || first[1].Name != "backup" {
		t.Fatalf("%+v %v", first, err)
	}
	rest, _ := db.Tokens(t.Context(), first[1].ID, 2)
	if len(rest) != 1 || rest[0].Name != "grafana" || rest[0].Role != 3 || rest[0].By != "maya" {
		t.Fatalf("%+v", rest)
	}
	used, err := db.TokenOf(t.Context(), sum("backup"), startTime().Add(time.Hour))
	if err != nil || used.ID != ids[1] || used.Role != 2 {
		t.Fatalf("%+v %v", used, err)
	}
	again, _ := db.Tokens(t.Context(), ids[0], 1)
	if !again[0].Used.Equal(startTime().Add(time.Hour)) {
		t.Fatalf("use not noted: %+v", again[0])
	}
	if err := db.DeleteToken(t.Context(), ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TokenOf(t.Context(), sum("backup"), startTime()); !errors.Is(err, ErrNoToken) {
		t.Fatalf("deleted token: %v", err)
	}
	if err := db.DeleteToken(t.Context(), ids[1]); !errors.Is(err, ErrNoToken) {
		t.Fatalf("deleted twice: %v", err)
	}
	if _, err := db.AddToken(t.Context(), sum("orphan"), Token{Name: "orphan", Role: 1, ByID: 99, Made: startTime()}); err == nil {
		t.Fatal("a token of nobody was stored")
	}
	// It never has more than its maker, and goes with them.
	_ = db.SetRole(t.Context(), maya.ID, 1)
	if tok, _ := db.TokenOf(t.Context(), sum("grafana"), startTime()); tok.Role != 1 {
		t.Fatalf("the token has role %d, its maker 1", tok.Role)
	}
	if _, err := db.write.ExecContext(t.Context(), "DELETE FROM person WHERE id = ?", maya.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TokenOf(t.Context(), sum("grafana"), startTime()); !errors.Is(err, ErrNoToken) {
		t.Fatalf("the token of someone who is gone: %v", err)
	}
}

func TestResetAdminKeepsOthers(t *testing.T) {
	db := open(t, t.TempDir())
	admin, _ := db.ClaimAdmin(t.Context(), nil, "maya", "old", startTime())
	ben, _ := db.AddPerson(t.Context(), Person{Name: "ben", Role: 2, Made: startTime()}, "bens")
	_ = db.AddSession(t.Context(), sum("maya's"), admin.ID, "old", startTime())
	_ = db.AddSession(t.Context(), sum("ben's"), ben.ID, "bens", startTime())

	_ = db.AddDevice(t.Context(), sum("maya's browser"), admin.ID, startTime())
	_ = db.AddDevice(t.Context(), sum("ben's browser"), ben.ID, startTime())
	got, err := db.ResetAdmin(t.Context(), "", sum("code"), startTime().Add(time.Hour))
	if _, err := db.DeviceOf(t.Context(), sum("maya's browser"), startTime()); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("the reset admin's browser still counts: %v", err)
	}
	if _, err := db.DeviceOf(t.Context(), sum("ben's browser"), startTime()); err != nil {
		t.Fatalf("ben's browser went with the reset: %v", err)
	}
	if err != nil || got.ID != admin.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("%d sessions stay", n)
	}
	if _, hash, _ := db.PersonByName(t.Context(), "maya"); hash != "" {
		t.Fatal("the old password still works")
	}
	if has, _ := db.HasAdmin(t.Context()); has {
		t.Fatal("an admin who can't sign in counts as one")
	}
	if _, err := db.ClaimAdmin(t.Context(), sum("wrong"), "maya", "new", startTime()); !errors.Is(err, ErrNoAdminCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := db.ClaimAdmin(t.Context(), sum("code"), "maya", "new", startTime().Add(2*time.Hour)); !errors.Is(err, ErrNoAdminCode) {
		t.Fatalf("code too old: %v", err)
	}
	// A new code replaces the old one. The admin keeps their name, whatever name the setup sends.
	_, _ = db.ResetAdmin(t.Context(), "MAYA", sum("code 2"), startTime().Add(3*time.Hour))
	again, err := db.ClaimAdmin(t.Context(), sum("code 2"), "ben", "new", startTime().Add(2*time.Hour))
	if err != nil || again.ID != admin.ID || again.Name != "maya" || again.Role != 3 {
		t.Fatalf("%+v %v", again, err)
	}
	if _, hash, _ := db.PersonByName(t.Context(), "ben"); hash != "bens" {
		t.Fatal("ben changed")
	}
	if _, err := db.ClaimAdmin(t.Context(), sum("code 2"), "maya", "x", startTime()); !errors.Is(err, ErrNoAdminCode) {
		t.Fatalf("code used twice: %v", err)
	}
	if _, err := db.ResetAdmin(t.Context(), "ben", sum("code 3"), startTime()); !errors.Is(err, ErrNoPerson) {
		t.Fatalf("reset of someone who is not an admin: %v", err)
	}
}

func TestResetWithoutAnyAdmin(t *testing.T) {
	db := open(t, t.TempDir())
	got, err := db.ResetAdmin(t.Context(), "", sum("code"), startTime().Add(time.Hour))
	if err != nil || got.ID != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	p, err := db.ClaimAdmin(t.Context(), sum("code"), "maya", "h", startTime())
	if err != nil || p.Role != 3 {
		t.Fatalf("%+v %v", p, err)
	}
	if waiting, err := db.AdminCodeWaits(t.Context(), nil, startTime()); err != nil || waiting {
		t.Fatalf("a used code still waits: %v %v", waiting, err)
	}
	_, _ = db.ResetAdmin(t.Context(), "", sum("code 2"), startTime().Add(time.Hour))
	if waiting, _ := db.AdminCodeWaits(t.Context(), nil, startTime()); !waiting {
		t.Fatal("the new code is not seen")
	}
	if waiting, _ := db.AdminCodeWaits(t.Context(), sum("code 2"), startTime()); !waiting {
		t.Fatal("the new code is not found by its hash")
	}
	if waiting, _ := db.AdminCodeWaits(t.Context(), sum("code"), startTime()); waiting {
		t.Fatal("a replaced code still waits")
	}
	if waiting, _ := db.AdminCodeWaits(t.Context(), nil, startTime().Add(2*time.Hour)); waiting {
		t.Fatal("an ended code still waits")
	}
}

func TestNoSessionForAPasswordThatChanged(t *testing.T) {
	db := open(t, t.TempDir())
	p, _ := db.ClaimAdmin(t.Context(), nil, "maya", "checked", startTime())
	if _, err := db.ResetAdmin(t.Context(), "", sum("code"), startTime().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A sign-in that checked the old password before the reset comes to store its session now.
	if err := db.AddSession(t.Context(), sum("late"), p.ID, "checked", startTime()); !errors.Is(err, ErrPasswordChanged) {
		t.Fatalf("a session for a password that is gone: %v", err)
	}
	if err := db.AddSession(t.Context(), sum("none"), p.ID, "", startTime()); !errors.Is(err, ErrPasswordChanged) {
		t.Fatalf("a session without a password: %v", err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("%d sessions", n)
	}
}

func TestAFirstAdminNeedsAName(t *testing.T) {
	db := open(t, t.TempDir())
	if _, err := db.ClaimAdmin(t.Context(), nil, "", "h", startTime()); !errors.Is(err, ErrNeedName) {
		t.Fatalf("a first admin without a name: %v", err)
	}
	p, _ := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime())
	_, _ = db.ResetAdmin(t.Context(), "", sum("code"), startTime().Add(time.Hour))
	again, err := db.ClaimAdmin(t.Context(), sum("code"), "", "new", startTime())
	if err != nil || again.ID != p.ID || again.Name != "maya" {
		t.Fatalf("an admin set up again without a name: %+v %v", again, err)
	}
}

func TestDevices(t *testing.T) {
	db := open(t, t.TempDir())
	maya, _ := db.ClaimAdmin(t.Context(), nil, "maya", "h", startTime())
	for i := range 25 {
		if err := db.AddDevice(t.Context(), sum(fmt.Sprint("device", i)), maya.ID, startTime().Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if n := number(t, db.read, "SELECT count(*) FROM device"); n != 20 {
		t.Fatalf("%d devices kept, want the newest 20", n)
	}
	if _, err := db.DeviceOf(t.Context(), sum("device0"), startTime()); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("the oldest device is still known: %v", err)
	}
	if who, err := db.DeviceOf(t.Context(), sum("device24"), startTime()); err != nil || who != maya.ID {
		t.Fatalf("%d %v", who, err)
	}
	if err := db.DeleteDevice(t.Context(), sum("device24")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeviceOf(t.Context(), sum("device24"), startTime()); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("a deleted device: %v", err)
	}
	if _, err := db.DeviceOf(t.Context(), sum("device24"), startTime().Add(time.Hour)); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("a device older than allowed: %v", err)
	}
	if _, err := db.write.ExecContext(t.Context(), "DELETE FROM person WHERE id = ?", maya.ID); err != nil {
		t.Fatal(err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM device"); n != 0 {
		t.Fatalf("%d devices of someone who is gone", n)
	}
}
