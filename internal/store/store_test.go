package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func open(t testing.TB, dir string) *DB {
	t.Helper()
	db, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return db
}

func addSite(t testing.TB, db *DB, slug string) int64 {
	t.Helper()
	s, err := db.AddSite(t.Context(), Site{Slug: slug, Name: slug, Setup: "standalone", Reach: "docker"})
	if err != nil {
		t.Fatal(err)
	}
	return s.ID
}

// number runs a query that answers with one number.
func number(t testing.TB, db *sql.DB, query string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func modeOf(t testing.TB, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// picture lists every file with its mode and content, and the folder's own mode.
func picture(t testing.TB, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %v", path, modeOf(t, path))
		if !e.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %x", data)
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// withMore is the first migration plus extra ones, by file name.
func withMore(t testing.TB, more map[string]string) fs.FS {
	t.Helper()
	first, err := os.ReadFile("migrations/0001_start.sql")
	if err != nil {
		t.Fatal(err)
	}
	set := fstest.MapFS{"0001_start.sql": {Data: first}}
	for name, text := range more {
		set[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return set
}

func TestV2FolderIsRefused(t *testing.T) {
	for _, name := range []string{"settings.db", "history.db"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), []byte("version 2"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			before := picture(t, dir)
			db, err := Open(t.Context(), dir)
			if !errors.Is(err, ErrV2Data) || db != nil {
				t.Errorf("got %v, %v; want ErrV2Data", db, err)
			}
			if err != nil && !strings.Contains(err.Error(), dir) {
				t.Errorf("%v does not name the folder", err)
			}
			if after := picture(t, dir); after != before {
				t.Errorf("the folder changed\nbefore %s\nafter %s", before, after)
			}
		})
	}
}

// checkVersion1 checks that a database file is as the first migration and one ban left it.
func checkVersion1(t *testing.T, file string) {
	t.Helper()
	raw, err := sql.Open("sqlite3", file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if v := number(t, raw, "PRAGMA user_version"); v != 1 {
		t.Errorf("%s: user_version %d, want 1", file, v)
	}
	if n := number(t, raw, "SELECT count(*) FROM decision"); n != 1 {
		t.Errorf("%s: %d bans, want 1", file, n)
	}
	if n := number(t, raw, "SELECT count(*) FROM sqlite_schema WHERE name = 'extra'"); n != 0 {
		t.Errorf("%s: half a migration stayed", file)
	}
}

func TestBrokenMigrationLeavesOldData(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	put(t, db, site, true, ipBan(1, "192.0.2.1"))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	broken := withMore(t, map[string]string{"0002_more.sql": "CREATE TABLE extra (id INTEGER); DELETE FROM decision; INSERT INTO nowhere VALUES (1);"})
	backup := filepath.Join(dir, "backups", "before-2.db")
	for try := range 2 { // the second try finds the backup of the first
		if _, err := openWith(t.Context(), dir, broken); err == nil || !strings.Contains(err.Error(), "0002_more.sql") || !strings.Contains(err.Error(), "nowhere") {
			t.Fatalf("try %d: got %v, want an error that names the migration and its reason", try, err)
		}
		checkVersion1(t, filepath.Join(dir, "manager.db"))
		checkVersion1(t, backup)
	}
	if m := modeOf(t, backup); m != 0o600 {
		t.Errorf("backup has mode %v", m)
	}
	if m := modeOf(t, filepath.Dir(backup)); m != 0o700 {
		t.Errorf("backup folder has mode %v", m)
	}

	good := withMore(t, map[string]string{
		"0002_more.sql": "CREATE TABLE extra (id INTEGER);",
		"0003_last.sql": "INSERT INTO extra VALUES (7);",
	})
	db, err := openWith(t.Context(), dir, good)
	if err != nil {
		t.Fatalf("a repaired migration: %v", err)
	}
	defer func() { _ = db.Close() }()
	if v := number(t, db.read, "PRAGMA user_version"); v != 3 {
		t.Errorf("user_version %d, want 3", v)
	}
	if found := at(t, db, site, "192.0.2.1"); !slices.Equal(found, []int64{1}) {
		t.Errorf("found %v after migrating", found)
	}
	if _, err := os.Stat(filepath.Join(dir, "backups", "before-3.db")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("one start makes one backup: %v", err)
	}
}

func TestNewFolderNeedsNoBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deeper", "data")
	open(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "backups")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a new database was backed up: %v", err)
	}
}

func TestNewerDatabaseIsRefused(t *testing.T) {
	dir := t.TempDir()
	db, err := openWith(t.Context(), dir, withMore(t, map[string]string{"0002_more.sql": "CREATE TABLE extra (id INTEGER);"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	before := picture(t, dir)
	_, err = Open(t.Context(), dir)
	if err == nil || !strings.Contains(err.Error(), "newer version") || !strings.Contains(err.Error(), "backup") {
		t.Errorf("got %v, want a refusal that says what to do", err)
	}
	if after := picture(t, dir); after != before {
		t.Error("the newer database was changed")
	}
}

// After a crash the version can still be in the -wal file only.
func TestNewerDatabaseIsRefusedAfterACrash(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	db, err := openWith(t.Context(), from, withMore(t, map[string]string{"0002_more.sql": "CREATE TABLE extra (id INTEGER);"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manager.db", "manager.db-wal"} { // copied while open, as a crash leaves them
		data, err := os.ReadFile(filepath.Join(from, name))
		if err != nil || (name == "manager.db-wal" && len(data) == 0) {
			t.Fatalf("%s: %d bytes, %v", name, len(data), err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "manager.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("got %v, want a refusal", err)
	}
	if after, err := os.ReadFile(filepath.Join(dir, "manager.db")); err != nil || !slices.Equal(after, before) {
		t.Errorf("the newer database was changed: %v", err)
	}
}

func TestMigrationNumbers(t *testing.T) {
	for name, extra := range map[string]string{"gap": "0003_x.sql", "twice": "0001_x.sql", "no number": "x.sql"} {
		t.Run(name, func(t *testing.T) {
			if _, err := openWith(t.Context(), t.TempDir(), withMore(t, map[string]string{extra: "SELECT 1;"})); err == nil || !strings.Contains(err.Error(), extra) {
				t.Errorf("got %v, want an error that names %s", err, extra)
			}
		})
	}
}

func TestOnlyTheOwnerCanRead(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "manager.db")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db := open(t, dir)
	addSite(t, db, "harbor")
	if m := modeOf(t, dir); m != 0o700 {
		t.Errorf("folder has mode %v", m)
	}
	for _, end := range []string{"", "-wal", "-shm"} {
		if m := modeOf(t, file+end); m != 0o600 {
			t.Errorf("manager.db%s has mode %v", end, m)
		}
	}
}

func TestConnectionSettings(t *testing.T) {
	db := open(t, t.TempDir())
	var mode string
	if err := db.write.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode %q, %v", mode, err)
	}
	for name, conn := range map[string]*sql.DB{"write": db.write, "read": db.read} {
		for pragma, want := range map[string]int64{"foreign_keys": 1, "busy_timeout": 5000, "cache_size": -8192} {
			if got := number(t, conn, "PRAGMA "+pragma); got != want {
				t.Errorf("%s: %s is %d, want %d", name, pragma, got, want)
			}
		}
	}
	if _, err := db.read.ExecContext(t.Context(), "DELETE FROM site"); err == nil {
		t.Error("a reading connection could write")
	}
	if w, r := db.write.Stats().MaxOpenConnections, db.read.Stats().MaxOpenConnections; w != 1 || r != 4 {
		t.Errorf("%d writing and %d reading connections, want 1 and 4", w, r)
	}
}

func TestOddFolderNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my data?mode=ro#1 %20 100%")
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	put(t, db, site, true, ipBan(1, "192.0.2.1"))
	if found := at(t, db, site, "192.0.2.1"); !slices.Equal(found, []int64{1}) {
		t.Errorf("found %v", found)
	}
	if _, err := os.Stat(filepath.Join(dir, "manager.db")); err != nil {
		t.Error(err)
	}
	backup := filepath.Join(dir, "it's a?copy#1%20.db")
	if err := db.Backup(t.Context(), backup); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(backup); err != nil || info.Size() == 0 {
		t.Errorf("backup: %v, %v", info, err)
	}
}

func TestFailedBackupKeepsTheOldOne(t *testing.T) {
	dir := t.TempDir()
	db := open(t, filepath.Join(dir, "data"))
	path := filepath.Join(dir, "kept.db")
	if err := db.Backup(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, path); m != 0o600 {
		t.Errorf("backup has mode %v", m)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	addSite(t, db, "harbor")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := db.Backup(ctx, path); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if after, err := os.ReadFile(path); err != nil || !slices.Equal(after, before) {
		t.Errorf("the good backup was lost: %v", err)
	}
	// Half a file from a program that was killed must not be in the way.
	if err := os.WriteFile(path+".part", []byte("half"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := db.Backup(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, path); m != 0o600 {
		t.Errorf("backup has mode %v", m)
	}
	if _, err := os.Stat(path + ".part"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("half a backup was left: %v", err)
	}
	if err := db.Backup(t.Context(), filepath.Join(dir, "missing", "x.db")); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("got %v, want an error that names the file", err)
	}
}

func TestSites(t *testing.T) {
	db := open(t, t.TempDir())
	harbor, err := db.AddSite(t.Context(), Site{Slug: "harbor", Name: "Harbor", Setup: "pangolin", Reach: "local"})
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Date(2027, 1, 1, 12, 0, 0, 900, time.UTC)
	cabin, err := db.AddSite(t.Context(), Site{Slug: "cabin", Name: "Cabin", Setup: "standalone", Reach: "helper", Seen: seen})
	if err != nil {
		t.Fatal(err)
	}
	if n := number(t, db.read, "SELECT count(*) FROM site WHERE seen IS NULL"); n != 1 {
		t.Errorf("%d sites were never seen, want 1", n)
	}
	want := []Site{
		{ID: 1, Slug: "harbor", Name: "Harbor", Setup: "pangolin", Reach: "local"},
		{ID: 2, Slug: "cabin", Name: "Cabin", Setup: "standalone", Reach: "helper", Seen: seen.Truncate(time.Second)},
	}
	if got, err := db.Sites(t.Context()); err != nil || !slices.Equal(got, want) || !slices.Equal([]Site{harbor, cabin}, want) {
		t.Errorf("got %v, %v and %v, %v", got, err, harbor, cabin)
	}

	if err := db.SawSite(t.Context(), harbor.ID, seen); err != nil {
		t.Fatal(err)
	}
	if err := db.SawSite(t.Context(), cabin.ID, time.Time{}); err != nil {
		t.Fatal(err)
	}
	want[0].Seen, want[1].Seen = want[1].Seen, time.Time{}
	if got, err := db.Sites(t.Context()); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestSiteProblems(t *testing.T) {
	db := open(t, t.TempDir())
	addSite(t, db, "harbor")
	_, err := db.AddSite(t.Context(), Site{Slug: "harbor", Name: "x", Setup: "standalone", Reach: "docker"})
	if !errors.Is(err, ErrSlugTaken) || !strings.Contains(err.Error(), `"harbor"`) {
		t.Errorf("same slug: %v", err)
	}
	_, err = db.AddSite(t.Context(), Site{Slug: "cabin", Name: "x", Setup: "boat", Reach: "docker"})
	if err == nil || errors.Is(err, ErrSlugTaken) || !strings.Contains(err.Error(), "setup") {
		t.Errorf("wrong setup: %v", err)
	}
	if err := db.SawSite(t.Context(), 42, time.Now()); !errors.Is(err, ErrNoSite) || !strings.Contains(err.Error(), "42") {
		t.Errorf("no such site: %v", err)
	}
}

func TestCancelledCalls(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	site := addSite(t, db, "harbor")
	w := writer(t, db, site, false)
	if err := w.Put(t.Context(), ipBan(1, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, call := range map[string]func() error{
		"Open":      func() error { _, err := Open(ctx, filepath.Join(dir, "other")); return err },
		"AddSite":   func() error { _, err := db.AddSite(ctx, Site{Slug: "x"}); return err },
		"Sites":     func() error { _, err := db.Sites(ctx); return err },
		"SawSite":   func() error { return db.SawSite(ctx, site, time.Now()) },
		"WriteBans": func() error { _, err := db.WriteBans(ctx, site, true); return err },
		"Commit":    func() error { return w.Commit(ctx) },
		"BansAt":    func() error { _, err := db.BansAt(ctx, site, addr("192.0.2.1"), time.Now()); return err },
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", name, err)
		}
	}
	if n := db.write.Stats().InUse + db.read.Stats().InUse; n != 0 {
		t.Errorf("%d connections are still in use", n)
	}
}

func TestOpenProblems(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), file); err == nil || !strings.Contains(err.Error(), file) {
		t.Errorf("a file instead of a folder: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manager.db"), []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "manager.db") {
		t.Errorf("a file that is no database: %v", err)
	}
}
