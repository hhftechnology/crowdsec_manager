package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func helperKey(t testing.TB) ed25519.PublicKey {
	t.Helper()
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// addCode stores a code that starts at noon and lasts ten minutes.
func addCode(t testing.TB, db *DB, secret, name string) ([32]byte, string) {
	t.Helper()
	hash := sha256.Sum256([]byte(secret))
	name, err := db.AddCode(t.Context(), hash, "test", name, noon(), noon().Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return hash, name
}

func use(t testing.TB, db *DB, hash [32]byte, key ed25519.PublicKey, at time.Time) Helper {
	t.Helper()
	h, err := db.UseCode(t.Context(), hash, key, at)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUseCode(t *testing.T) {
	db := open(t, t.TempDir())
	hash, _ := addCode(t, db, "a", "cabin")
	key := helperKey(t)
	h := use(t, db, hash, key, noon().Add(time.Minute))
	if h.ID != 1 || h.Name != "cabin" || !h.Key.Equal(key) || !h.Made.Equal(noon().Add(time.Minute)) || !h.Seen.IsZero() {
		t.Errorf("got %+v", h)
	}
	if again := use(t, db, hash, key, noon().Add(48*time.Hour)); again.ID != h.ID {
		t.Errorf("the same key got %+v", again)
	}
	if got, err := db.UseCode(t.Context(), hash, helperKey(t), noon()); !errors.Is(err, ErrCodeUsed) || got.ID != 0 {
		t.Errorf("another key: %+v, %v", got, err)
	}
	if _, err := db.UseCode(t.Context(), sha256.Sum256([]byte("b")), key, noon()); !errors.Is(err, ErrNoCode) {
		t.Errorf("unknown code: %v", err)
	}
}

func TestCodeEndsOnTime(t *testing.T) {
	db := open(t, t.TempDir())
	hash, _ := addCode(t, db, "a", "cabin")
	if _, err := db.UseCode(t.Context(), hash, helperKey(t), noon().Add(10*time.Minute)); !errors.Is(err, ErrCodeExpired) {
		t.Errorf("after ten minutes: %v", err)
	}
	use(t, db, hash, helperKey(t), noon().Add(10*time.Minute-time.Second))
}

func TestOldCodesAreCleanedUp(t *testing.T) {
	db := open(t, t.TempDir())
	old, _ := addCode(t, db, "old", "cabin")
	used, _ := addCode(t, db, "used", "boat")
	key := helperKey(t)
	use(t, db, used, key, noon())
	later := noon().Add(25 * time.Hour)
	if _, err := db.AddCode(t.Context(), sha256.Sum256([]byte("new")), "test", "barn", later, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UseCode(t.Context(), old, helperKey(t), later); !errors.Is(err, ErrNoCode) {
		t.Errorf("the old code: %v", err)
	}
	use(t, db, used, key, later)
}

func TestNamesOfCodes(t *testing.T) {
	db := open(t, t.TempDir())
	first, _ := addCode(t, db, "1", "cabin")
	second, _ := addCode(t, db, "2", "cabin") // asked again: the first is lost
	if _, err := db.UseCode(t.Context(), first, helperKey(t), noon()); !errors.Is(err, ErrNoCode) {
		t.Errorf("a replaced code: %v", err)
	}
	use(t, db, second, helperKey(t), noon())
	if _, err := db.AddCode(t.Context(), first, "test", "cabin", noon(), noon().Add(time.Minute)); !errors.Is(err, ErrHelperNameTaken) {
		t.Errorf("the name of a helper: %v", err)
	}
	third, name := addCode(t, db, "3", "")
	use(t, db, third, helperKey(t), noon())
	if _, next := addCode(t, db, "4", ""); name != "helper-1" || next != "helper-2" {
		t.Errorf("made the names %q and %q", name, next)
	}
	if _, next := addCode(t, db, "5", ""); next != "helper-3" {
		t.Errorf("made the name %q while helper-2 is waiting", next)
	}
}

// A helper that pairs again with a new code stays the same helper.
func TestPairingAgainKeepsTheNumber(t *testing.T) {
	db := open(t, t.TempDir())
	key := helperKey(t)
	one, _ := addCode(t, db, "1", "cabin")
	h := use(t, db, one, key, noon())
	two, _ := addCode(t, db, "2", "barn")
	if again := use(t, db, two, key, noon()); again.ID != h.ID || again.Name != "barn" {
		t.Errorf("got %+v", again)
	}
	all, err := db.Helpers(t.Context())
	if err != nil || len(all) != 1 {
		t.Errorf("%d helpers, %v", len(all), err)
	}
}

func TestRemoveHelper(t *testing.T) {
	db := open(t, t.TempDir())
	var helpers []Helper
	var codes [][32]byte
	for _, name := range []string{"cabin", "boat"} {
		hash, _ := addCode(t, db, name, name)
		codes = append(codes, hash)
		helpers = append(helpers, use(t, db, hash, helperKey(t), noon()))
	}
	for i, ref := range []string{"cabin", "2"} {
		if h, err := db.RemoveHelper(t.Context(), ref); err != nil || h.ID != helpers[i].ID {
			t.Fatalf("remove %s: %+v, %v", ref, h, err)
		}
		if _, err := db.UseCode(t.Context(), codes[i], helpers[i].Key, noon()); !errors.Is(err, ErrNoCode) {
			t.Errorf("the code of a removed helper: %v", err)
		}
	}
	if _, err := db.RemoveHelper(t.Context(), "cabin"); !errors.Is(err, ErrNoHelper) {
		t.Errorf("remove it twice: %v", err)
	}
	hash, _ := addCode(t, db, "3", "cabin")
	if h := use(t, db, hash, helpers[0].Key, noon()); h.ID != 3 {
		t.Errorf("the number %d was used before", h.ID)
	}
}

func TestHelperByID(t *testing.T) {
	db := open(t, t.TempDir())
	hash, _ := addCode(t, db, "1", "cabin")
	h := use(t, db, hash, helperKey(t), noon())
	id := HelperID(h.Key)
	if !regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(id) {
		t.Errorf("the ID is %q", id)
	}
	if got, err := db.HelperByID(t.Context(), id); err != nil || got.Name != "cabin" {
		t.Errorf("got %+v, %v", got, err)
	}
	if _, err := db.HelperByID(t.Context(), "cabin"); !errors.Is(err, ErrNoHelper) {
		t.Errorf("by its name: %v", err)
	}
}

func TestCodeWaiting(t *testing.T) {
	db := open(t, t.TempDir())
	check := func(what string, at time.Time, want bool) {
		t.Helper()
		if got, err := db.CodeWaiting(t.Context(), at); err != nil || got != want {
			t.Errorf("%s: %t, %v", what, got, err)
		}
	}
	check("no code", noon(), false)
	hash, _ := addCode(t, db, "1", "cabin")
	check("a fresh code", noon(), true)
	check("an expired code", noon().Add(10*time.Minute), false)
	h := use(t, db, hash, helperKey(t), noon())
	check("used, and maybe the answer was lost", noon().Add(time.Hour), true)
	check("used long ago", noon().Add(25*time.Hour), false)
	if _, err := db.write.ExecContext(t.Context(), "UPDATE helper SET seen = 1 WHERE id = ?", h.ID); err != nil {
		t.Fatal(err)
	}
	check("the helper has connected since", noon(), false)
}

func TestHelperErrorsNameTheFile(t *testing.T) {
	db, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for what, do := range map[string]func(context.Context) error{
		"list":    func(ctx context.Context) error { _, err := db.Helpers(ctx); return err },
		"by ID":   func(ctx context.Context) error { _, err := db.HelperByID(ctx, "x"); return err },
		"remove":  func(ctx context.Context) error { _, err := db.RemoveHelper(ctx, "x"); return err },
		"waiting": func(ctx context.Context) error { _, err := db.CodeWaiting(ctx, noon()); return err },
		"add": func(ctx context.Context) error {
			_, err := db.AddCode(ctx, [32]byte{}, "", "", noon(), noon())
			return err
		},
		"use": func(ctx context.Context) error { _, err := db.UseCode(ctx, [32]byte{}, nil, noon()); return err },
	} {
		if err := do(t.Context()); err == nil || !strings.Contains(err.Error(), "manager.db") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestOpenExistingCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	for _, folder := range []string{dir, filepath.Join(dir, "missing")} {
		if _, err := OpenExisting(t.Context(), folder); !errors.Is(err, ErrNoDatabase) || !strings.Contains(err.Error(), folder) {
			t.Errorf("%s: %v", folder, err)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("it left %v, %v", left, err)
	}
}

// The server may be running with the old version, so a command never migrates.
func TestOpenExistingNeverMigrates(t *testing.T) {
	dir := t.TempDir()
	if err := openFirst(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	before := picture(t, dir)
	if _, err := OpenExisting(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "start the server once") {
		t.Errorf("an older database: %v", err)
	}
	if after := picture(t, dir); after != before {
		t.Error("it changed the folder")
	}
	later := t.TempDir()
	db, err := openWith(t.Context(), later, newer(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(t.Context(), later); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("a newer database: %v", err)
	}
}

// A second program adds codes and removes helpers while this one stores bans. It starts itself again,
// because the locks of SQLite work differently inside one program.
func TestSecondProgramAtTheSameTime(t *testing.T) {
	const rounds = 30
	if dir := os.Getenv("STORE_TEST_DIR"); dir != "" {
		for i := range rounds {
			db, err := OpenExisting(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			hash, name := addCode(t, db, fmt.Sprint("second ", i), "")
			if h := use(t, db, hash, helperKey(t), noon()); h.Name != name {
				t.Errorf("got %+v, want the name %s", h, name)
			}
			if i%2 == 0 {
				if _, err := db.RemoveHelper(t.Context(), name); err != nil {
					t.Error(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	dir := t.TempDir()
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	second := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSecondProgramAtTheSameTime$")
	second.Env = append(os.Environ(), "STORE_TEST_DIR="+dir)
	ended := make(chan error, 1)
	go func() {
		out, err := second.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, out)
		}
		ended <- err
	}()
	stored := int64(0)
	for running := true; running; {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatalf("the second program: %v", err)
			}
			running = false
		default:
			stored++
			put(t, db, site, false, ipBan(stored, "192.0.2.1"))
		}
	}
	if got := number(t, db.read, "SELECT count(*) FROM decision"); got != stored {
		t.Errorf("%d bans, stored %d", got, stored)
	}
	helpers, err := db.Helpers(t.Context())
	if err != nil || len(helpers) != rounds/2 {
		t.Errorf("%d helpers, want %d, %v", len(helpers), rounds/2, err)
	}
	var fine string
	if err := db.write.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&fine); err != nil || fine != "ok" {
		t.Errorf("the file is %q, %v", fine, err)
	}
}
