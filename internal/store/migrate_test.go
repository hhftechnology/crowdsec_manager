package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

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

// openFirst opens a database that only the first migration made.
func openFirst(t testing.TB, dir string) *DB {
	t.Helper()
	db, err := openWith(t.Context(), dir, withMore(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// newer is every migration that this program has, plus one of a later version.
func newer(t testing.TB) fs.FS {
	t.Helper()
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	set := fstest.MapFS{fmt.Sprintf("%04d_more.sql", len(names)+1): {Data: []byte("CREATE TABLE extra (id INTEGER);")}}
	for _, name := range names {
		text, err := migrations.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		set[filepath.Base(name)] = &fstest.MapFile{Data: text}
	}
	return set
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
	db := openFirst(t, dir)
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
	db, err := openWith(t.Context(), dir, newer(t))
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
	db, err := openWith(t.Context(), from, newer(t))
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

// The way SQLite describes for changing a table: a new one, copy, drop, rename.
const rebuildSite = `
CREATE TABLE site_new (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  setup TEXT NOT NULL, reach TEXT NOT NULL, seen INTEGER) STRICT;
INSERT INTO site_new SELECT id, slug, name, setup, reach, seen FROM site;
DELETE FROM sqlite_sequence WHERE name = 'site_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'site_new', seq FROM sqlite_sequence WHERE name = 'site';
DROP TABLE site;
ALTER TABLE site_new RENAME TO site;
`

func TestRebuildingATableKeepsWhatBelongsToIt(t *testing.T) {
	dir := t.TempDir()
	db := openFirst(t, dir)
	site := addSite(t, db, "harbor")
	put(t, db, site, true, ipBan(1, "192.0.2.1"))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dangling := rebuildSite + "DELETE FROM site;"
	_, err := openWith(t.Context(), dir, withMore(t, map[string]string{"0002_site.sql": dangling}))
	if err == nil || !strings.Contains(err.Error(), "0002_site.sql") || !strings.Contains(err.Error(), "decision") {
		t.Fatalf("got %v, want an error that names the migration and the table", err)
	}
	checkVersion1(t, filepath.Join(dir, "manager.db"))

	db, err = openWith(t.Context(), dir, withMore(t, map[string]string{"0002_site.sql": rebuildSite}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if got := at(t, db, site, "192.0.2.1"); !slices.Equal(got, []int64{1}) {
		t.Errorf("found %v: rebuilding site deleted its bans", got)
	}
	if got := number(t, db.write, "PRAGMA foreign_keys"); got != 1 {
		t.Error("foreign keys stayed off after the migration")
	}
}

// SQLite keeps the highest number ever used outside the table, so rebuilding has to carry it over.
func TestRebuildingSiteKeepsTheHighestNumber(t *testing.T) {
	dir := t.TempDir()
	db := openFirst(t, dir)
	addSite(t, db, "harbor")
	gone := addSite(t, db, "cabin")
	if _, err := db.write.ExecContext(t.Context(), "DELETE FROM site WHERE id = ?", gone); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openWith(t.Context(), dir, withMore(t, map[string]string{"0002_site.sql": rebuildSite}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if next := addSite(t, db, "boat"); next != gone+1 {
		t.Errorf("the next site got number %d, want %d", next, gone+1)
	}
}

// A later migration can only replace a CHECK that has a name.
func TestEveryCheckHasAName(t *testing.T) {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	checks := 0
	for _, name := range names {
		text, err := migrations.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		table := ""
		for line := range strings.Lines(string(text)) {
			if rest, ok := strings.CutPrefix(line, "CREATE TABLE "); ok {
				table, _, _ = strings.Cut(rest, " ")
			}
			if !strings.Contains(line, "CHECK (") {
				continue
			}
			checks++
			if want := "CONSTRAINT " + table + "_" + strings.Fields(line)[0] + " CHECK ("; !strings.Contains(line, want) {
				t.Errorf("%s: want %q in: %s", name, want, line)
			}
		}
	}
	if checks != 19 {
		t.Errorf("found %d checks, want 19", checks)
	}
}

// transactionWord returns the first statement word that would end or nest the transaction of a migration.
func transactionWord(text string) string {
	text = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'|"[^"]*"`).ReplaceAllString(text, " ")
	inTrigger := false // its body has statements of its own, up to an END
	for statement := range strings.SplitSeq(text, ";") {
		words := strings.Fields(strings.ToUpper(statement))
		if len(words) == 0 {
			continue
		}
		if inTrigger {
			inTrigger = words[0] != "END"
			continue
		}
		if slices.Contains([]string{"BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT"}, words[0]) {
			return words[0]
		}
		inTrigger = words[0] == "CREATE" && slices.Contains(words[1:min(3, len(words))], "TRIGGER")
	}
	return ""
}

func TestMigrationsLeaveTheTransactionAlone(t *testing.T) {
	for text, want := range map[string]string{
		"CREATE TABLE a (b); commit;":  "COMMIT",
		"/* x */ BEGIN IMMEDIATE;":     "BEGIN",
		"-- COMMIT;\nSELECT 'a; END;'": "",
		"CREATE TEMP TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM b; SELECT CASE 1 WHEN 1 THEN 2 END; END; SAVEPOINT x;": "SAVEPOINT",
		"CREATE TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM b; END;":                                                    "",
	} {
		if got := transactionWord(text); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("no migrations: %v", err)
	}
	for _, name := range names {
		text, err := migrations.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if word := transactionWord(string(text)); word != "" {
			t.Errorf("%s holds %s; each migration already runs in a transaction", name, word)
		}
	}
}
