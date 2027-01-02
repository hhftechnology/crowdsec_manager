package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type migration struct{ name, text string }

// readMigrations returns the files in order. The first is number 1 and no number is left out,
// so a place in the list plus one is the migration's number.
func readMigrations(from fs.FS) ([]migration, error) {
	names, err := fs.Glob(from, "*.sql") // sorted
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	steps := make([]migration, 0, len(names))
	for i, name := range names {
		number, _, _ := strings.Cut(name, "_")
		if n, err := strconv.Atoi(number); err != nil || n != i+1 {
			return nil, fmt.Errorf("migration %s: its name must start with number %04d", name, i+1)
		}
		text, err := fs.ReadFile(from, name)
		if err != nil {
			return nil, fmt.Errorf("read migration: %w", err)
		}
		steps = append(steps, migration{name, string(text)})
	}
	return steps, nil
}

// refuseNewer keeps an older program away from a database that it does not understand.
// It returns the version of the database, or -1 if there is none.
// It uses a connection of its own that cannot write. After a clean stop it leaves no file behind;
// after a crash SQLite may create the -shm file again to read the -wal file.
func (db *DB) refuseNewer(ctx context.Context, newest int) (reached int, err error) {
	if _, err := os.Stat(db.path); errors.Is(err, fs.ErrNotExist) {
		return -1, nil
	}
	settings := url.Values{"mode": {"ro"}, "_busy_timeout": {"5000"}}
	if _, err := os.Stat(db.path + "-wal"); errors.Is(err, fs.ErrNotExist) {
		settings.Set("immutable", "1") // closed properly: all is in this file, and SQLite makes no others to read it
	}
	conn, err := connect(db.path, settings, 1)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	reached, err = version(ctx, conn)
	if err != nil {
		return 0, fmt.Errorf("read the version of %s: %w", db.path, err)
	}
	if reached > newest {
		return 0, fmt.Errorf("%s was written by a newer version of this program (database version %d, this program knows %d): use that version, or restore the backup made before the update", db.path, reached, newest)
	}
	return reached, nil
}

func version(ctx context.Context, from asker) (int, error) {
	var n int
	err := from.QueryRowContext(ctx, "PRAGMA user_version").Scan(&n)
	return n, err
}

// migrate runs what is missing, each step in its own transaction. Data that exists is backed up
// once, before the first step.
//
// Foreign keys are off meanwhile, as SQLite advises for rebuilding a table: otherwise dropping the
// old one deletes all that belongs to it. Inside a transaction the setting would have no effect.
// A step that rebuilds site must also carry over its row in sqlite_sequence, or the numbers of deleted
// sites are given out again.
func (db *DB) migrate(ctx context.Context, steps []migration) (err error) {
	reached, err := version(ctx, db.write)
	if err != nil {
		return fmt.Errorf("read the version of %s: %w", db.path, err)
	}
	if reached > 0 && reached < len(steps) {
		if err := db.backupBefore(ctx, reached+1); err != nil {
			return err
		}
	}
	if reached == len(steps) {
		return nil
	}
	defer func() { err = errors.Join(err, db.foreignKeys(context.WithoutCancel(ctx), true)) }()
	if err := db.foreignKeys(ctx, false); err != nil {
		return err
	}
	for n := reached + 1; n <= len(steps); n++ {
		step := steps[n-1]
		err := db.inTx(ctx, "run migration "+step.name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, step.text); err != nil {
				return err
			}
			if err := checkReferences(ctx, tx); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", n)) // takes no parameters
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// foreignKeys switches the setting on the writing connection and makes sure that it took.
func (db *DB) foreignKeys(ctx context.Context, on bool) error {
	_, err := db.write.ExecContext(ctx, fmt.Sprintf("PRAGMA foreign_keys = %t", on))
	var got bool
	if err == nil {
		err = db.write.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&got)
	}
	if err == nil && got != on {
		err = errors.New("SQLite ignored it")
	}
	if err != nil {
		return fmt.Errorf("set foreign keys to %t in %s: %w", on, db.path, err)
	}
	return nil
}

// checkReferences returns an error for the first row that belongs to something that is not there.
func checkReferences(ctx context.Context, tx *sql.Tx) error {
	var table, parent string
	err := tx.QueryRowContext(ctx, `SELECT "table", parent FROM pragma_foreign_key_check`).Scan(&table, &parent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		err = fmt.Errorf("a row in %s belongs to a row in %s that is not there", table, parent)
	}
	return err
}

// backupBefore may find the backup of an earlier try. Replacing it is right: that try changed
// nothing, or the next number would be another one.
func (db *DB) backupBefore(ctx context.Context, number int) error {
	dir := filepath.Join(db.dir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make the backup folder: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a folder needs x to be opened
		return fmt.Errorf("protect the backup folder: %w", err)
	}
	return db.Backup(ctx, filepath.Join(dir, fmt.Sprintf("before-%d.db", number)))
}
