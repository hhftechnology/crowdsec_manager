package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A copy put in the place of the open database would destroy it, whatever the path looks like.
func TestBackupOverTheDatabaseIsRefused(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "data")
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	put(t, db, site, true, many(1, 100)...)
	link := func(to, name string) string {
		t.Helper()
		from := filepath.Join(top, name)
		if err := os.Symlink(to, from); err != nil {
			t.Fatal(err)
		}
		return from
	}
	folder := link(dir, "folder")
	link(filepath.Join(dir, "manager.db"), "half.part")
	t.Chdir(top)

	paths := []string{
		link(filepath.Join(dir, "manager.db"), "file"),
		link(filepath.Join(dir, "manager.db-wal"), "log"),
		filepath.Join(top, "half"), // its .part is the database
	}
	for _, end := range []string{"", "-wal", "-shm", "-journal"} {
		name := "manager.db" + end
		paths = append(paths, filepath.Join(dir, name), filepath.Join("data", name), filepath.Join(folder, name), dir+"/../folder/./"+name)
	}
	before := picture(t, dir)
	for _, path := range paths {
		if err := db.Backup(t.Context(), path); err == nil || !strings.Contains(err.Error(), "belongs to the open database") {
			t.Errorf("%s: got %v, want a refusal", path, err)
		}
		if after := picture(t, dir); after != before {
			t.Fatalf("%s: the data folder changed", path)
		}
	}
	put(t, db, site, true, many(51, 100)...)
	if got := stored(t, db, site); len(got) != 100 || got[0] != 51 {
		t.Errorf("%d bans after writing again, want 51 to 150", len(got))
	}
	var health string
	if err := db.write.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&health); err != nil || health != "ok" {
		t.Errorf("integrity_check: %q, %v", health, err)
	}
	if err := db.Backup(t.Context(), filepath.Join(folder, "other.db")); err != nil {
		t.Errorf("another file in the same folder: %v", err)
	}
}

// The database file itself can be a link. SQLite then keeps its other files next to the real one.
func TestBackupOverALinkedDatabaseIsRefused(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, "real.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "real.db"), filepath.Join(dir, "manager.db")); err != nil {
		t.Fatal(err)
	}
	db := open(t, dir)
	for _, name := range []string{"real.db", "real.db-wal", "real.db-journal"} {
		if err := db.Backup(t.Context(), filepath.Join(elsewhere, name)); err == nil || !strings.Contains(err.Error(), "belongs to the open database") {
			t.Errorf("%s: got %v, want a refusal", name, err)
		}
	}
	names, err := filepath.Glob(filepath.Join(elsewhere, "*"))
	if err != nil || slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, ".part") }) {
		t.Errorf("a refused backup left something: %v, %v", names, err)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "real.db-journal")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused backup was written: %v", err)
	}
}

// Read as text, lnk/../manager.db is beside lnk. The system follows lnk first and ends up in the data folder.
// The checked path and the written path must be the same one: here the file beside lnk.
func TestBackupThroughALinkAndBack(t *testing.T) {
	for _, name := range []string{"manager.db", "manager.db-wal"} {
		for _, absolute := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, absolute %v", name, absolute), func(t *testing.T) {
				top := t.TempDir()
				dir := filepath.Join(top, "data")
				db := open(t, dir)
				site := addSite(t, db, "harbor")
				put(t, db, site, true, many(1, 100)...)
				if err := os.Mkdir(filepath.Join(dir, "inner"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, "inner"), filepath.Join(top, "lnk")); err != nil {
					t.Fatal(err)
				}
				t.Chdir(top)
				path := "lnk/../" + name // not filepath.Join, which would clean it
				if absolute {
					path = top + "/" + path
				}
				live, err := os.Stat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Backup(t.Context(), path); err != nil {
					t.Fatal(err)
				}
				if now, err := os.Stat(filepath.Join(dir, name)); err != nil || !os.SameFile(live, now) {
					t.Fatalf("the live %s was replaced: %v", name, err)
				}
				if info, err := os.Stat(filepath.Join(top, name)); err != nil || info.Size() == 0 {
					t.Errorf("no backup beside the link: %v", err)
				}

				put(t, db, site, true, many(51, 2000)...)
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				db = open(t, dir)
				if got := stored(t, db, site); len(got) != 2000 || got[0] != 51 {
					t.Errorf("%d bans after reopening, want 2000", len(got))
				}
				var health string
				if err := db.write.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&health); err != nil || health != "ok" {
					t.Errorf("integrity_check: %q, %v", health, err)
				}
			})
		}
	}
}
