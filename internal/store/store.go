// Package store keeps everything the manager remembers in one SQLite file, manager.db.
// One server at a time uses a data folder, with Open: numbers of full answers are remembered in memory.
// Short commands may use it meanwhile, with OpenExisting, as long as they store no bans.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"
)

var (
	// ErrV2Data means the folder belongs to version 2. Nothing in it was touched.
	ErrV2Data = errors.New("this folder holds data of version 2; give version 3 its own empty folder")
	// ErrNoDatabase means the folder holds no database yet. Nothing was created.
	ErrNoDatabase = errors.New("there is no database here yet; start the server once, and check CSM_DATA")
	// ErrNoSite means there is no site with this number.
	ErrNoSite = errors.New("no such site")
	// ErrSlugTaken means another site already has this slug.
	ErrSlugTaken = errors.New("another site already uses this slug")
)

// maxLogFile is how large the -wal file may stay after a large transaction, in bytes. Storing a million
// bans, 1,000 at a time, needed 8 MB. With twice that, usual writes reuse the file, and only what a
// rare large one added is given back.
const maxLogFile = 16 << 20

//go:embed migrations/*.sql
var migrations embed.FS

// DB is the open database. It is safe for concurrent use.
type DB struct {
	dir, path string
	write     *sql.DB // one connection, so writers wait in Go and not in SQLite
	read      *sql.DB

	mu      sync.Mutex
	writers map[int64]writerState // by site; a few bytes for each site used since the start
}

// Open opens manager.db in dir, creates it when it is missing, and brings it up to date.
// Only the owner can read the folder and the files afterwards.
func Open(ctx context.Context, dir string) (*DB, error) {
	released, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	return openWith(ctx, dir, released)
}

func openWith(ctx context.Context, dir string, from fs.FS) (_ *DB, err error) {
	db, steps, _, err := look(ctx, dir, from)
	if err != nil {
		return nil, err
	}
	if err := db.prepareFiles(); err != nil {
		return nil, fmt.Errorf("prepare the data folder: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, db.Close())
		}
	}()
	if err := db.connect(ctx); err != nil {
		return nil, err
	}
	if err := db.migrate(ctx, steps); err != nil {
		return nil, err
	}
	return db, nil
}

// OpenExisting opens the database for a short command, also while the server uses it. It creates nothing,
// changes no access rights and runs no migration: the running server may not understand what came out.
func OpenExisting(ctx context.Context, dir string) (*DB, error) {
	released, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	db, steps, reached, err := look(ctx, dir, released)
	if err != nil {
		return nil, err
	}
	if reached < 0 {
		return nil, fmt.Errorf("%s: %w", db.dir, ErrNoDatabase)
	}
	if reached < len(steps) {
		return nil, fmt.Errorf("%s is from an older version of this program: start the server once with this version, and it brings it up to date", db.path)
	}
	if err := db.connect(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// look finds out what is in the folder and refuses what this program must not touch. It creates and changes
// nothing. reached is the version of the database, or -1 if there is none.
func look(ctx context.Context, dir string, from fs.FS) (db *DB, steps []migration, reached int, err error) {
	if steps, err = readMigrations(from); err != nil {
		return nil, nil, 0, err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, nil, 0, fmt.Errorf("find the data folder: %w", err)
	}
	if err = refuseV2(dir); err != nil {
		return nil, nil, 0, err
	}
	db = &DB{dir: dir, path: filepath.Join(dir, "manager.db"), writers: map[int64]writerState{}}
	reached, err = db.refuseNewer(ctx, len(steps))
	return db, steps, reached, err
}

// connect opens the connections for reading and for writing. After an error, Close closes those that are open.
func (db *DB) connect(ctx context.Context) (err error) {
	settings := url.Values{"_foreign_keys": {"1"}, "_busy_timeout": {"5000"}, "_cache_size": {"-8192"}}
	settings.Set("mode", "ro")
	if db.read, err = connect(db.path, settings, 4); err != nil {
		return err
	}
	db.read.SetConnMaxIdleTime(time.Minute) // each connection can hold 8 MB of cache
	settings.Set("mode", "rw")
	settings.Set("_journal_mode", "WAL")
	settings.Set("_txlock", "immediate")
	if db.write, err = connect(db.path, settings, 1); err != nil {
		return err
	}
	// The driver has no setting for this. It stays, because the only writing connection is never replaced.
	if _, err := db.write.ExecContext(ctx, fmt.Sprintf("PRAGMA journal_size_limit = %d", maxLogFile)); err != nil {
		return fmt.Errorf("open %s: %w", db.path, err)
	}
	return nil
}

// connect prepares connections to a file. The path is escaped, because SQLite reads it as an address.
func connect(path string, settings url.Values, most int) (*sql.DB, error) {
	file := url.URL{Scheme: "file", Path: path, RawQuery: settings.Encode()}
	db, err := sql.Open("sqlite3", file.String())
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	db.SetMaxOpenConns(most)
	db.SetMaxIdleConns(most)
	return db, nil
}

func refuseV2(dir string) error {
	for _, name := range []string{"settings.db", "history.db"} {
		_, err := os.Lstat(filepath.Join(dir, name)) //nolint:gosec // G703: whoever starts the program names its data folder
		if err == nil {
			return fmt.Errorf("%s: %w", dir, ErrV2Data)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("look for data of version 2: %w", err)
		}
	}
	return nil
}

// prepareFiles creates what is missing and takes away other people's access.
// SQLite gives its -wal and -shm files the mode of the database, but older ones may have another.
func (db *DB) prepareFiles() error {
	if err := os.MkdirAll(db.dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(db.dir, 0o700); err != nil { //nolint:gosec // G302: a folder needs x to be opened
		return err
	}
	file, err := os.OpenFile(db.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	for _, end := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(db.path+end, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Close closes all connections. Unfinished ban writers need no closing of their own.
func (db *DB) Close() error {
	var errs []error
	// The writing connection goes last: only it can tidy up the -wal file.
	for _, conns := range []*sql.DB{db.read, db.write} {
		if conns != nil {
			errs = append(errs, conns.Close())
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("close %s: %w", db.path, err)
	}
	return nil
}

// inTx runs do in one short transaction on the only writing connection.
// do must not wait for anything but the database. Errors name the file, because
// "disk is full" helps only when you know which disk.
func (db *DB) inTx(ctx context.Context, what string, do func(*sql.Tx) error) error {
	tx, err := db.write.BeginTx(ctx, nil)
	if err == nil {
		defer func() { _ = tx.Rollback() }() // does nothing after a commit
		if err = do(tx); err == nil {
			err = tx.Commit()
		}
	}
	// When ctx ends, the transaction is taken back at once, and a statement may only say that it is gone.
	if ended := ctx.Err(); err != nil && ended != nil && !errors.Is(err, ended) {
		err = errors.Join(ended, err)
	}
	if err != nil {
		return fmt.Errorf("%s in %s: %w", what, db.path, err)
	}
	return nil
}

// Site is one CrowdSec with its proxies. Setup and Reach take the values that the schema lists.
type Site struct {
	ID                       int64
	Slug, Name, Setup, Reach string
	Seen                     time.Time // last contact in whole seconds; zero means never
}

// AddSite stores a new site and returns it with its number. An ID in s is ignored.
func (db *DB) AddSite(ctx context.Context, s Site) (Site, error) {
	seen := seconds(s.Seen)
	err := db.write.QueryRowContext(ctx, "INSERT INTO site (slug, name, setup, reach, seen) VALUES (?, ?, ?, ?, ?) RETURNING id",
		s.Slug, s.Name, s.Setup, s.Reach, seen).Scan(&s.ID)
	if e, ok := errors.AsType[sqlite3.Error](err); ok && e.ExtendedCode == sqlite3.ErrConstraintUnique {
		err = ErrSlugTaken // the slug is the only unique column
	}
	if err != nil {
		return Site{}, fmt.Errorf("add site %q to %s: %w", s.Slug, db.path, err)
	}
	s.Seen = moment(seen)
	return s, nil
}

// Sites returns all sites in the order they were added. People add sites by hand, so the list stays short.
func (db *DB) Sites(ctx context.Context) ([]Site, error) {
	sites, err := db.sites(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sites from %s: %w", db.path, err)
	}
	return sites, nil
}

func (db *DB) sites(ctx context.Context) ([]Site, error) {
	rows, err := db.read.QueryContext(ctx, "SELECT id, slug, name, setup, reach, seen FROM site ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var sites []Site
	for rows.Next() {
		var s Site
		var seen sql.NullInt64
		if err := rows.Scan(&s.ID, &s.Slug, &s.Name, &s.Setup, &s.Reach, &seen); err != nil {
			return nil, err
		}
		s.Seen = moment(seen)
		sites = append(sites, s)
	}
	return sites, rows.Err()
}

// SawSite notes the last contact with a site. A zero time means never.
func (db *DB) SawSite(ctx context.Context, id int64, at time.Time) error {
	res, err := db.write.ExecContext(ctx, "UPDATE site SET seen = ? WHERE id = ?", seconds(at), id)
	if err == nil {
		var n int64
		if n, err = res.RowsAffected(); err == nil && n == 0 {
			err = ErrNoSite
		}
	}
	if err != nil {
		return fmt.Errorf("note contact with site %d in %s: %w", id, db.path, err)
	}
	return nil
}

// asker is a connection pool or a transaction.
type asker interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// checkSite returns ErrNoSite when there is no such site.
func checkSite(ctx context.Context, from asker, id int64) error {
	var found int
	err := from.QueryRowContext(ctx, "SELECT 1 FROM site WHERE id = ?", id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoSite
	}
	return err
}

func seconds(t time.Time) sql.NullInt64 { return sql.NullInt64{Int64: t.Unix(), Valid: !t.IsZero()} }

func moment(s sql.NullInt64) time.Time {
	if !s.Valid {
		return time.Time{}
	}
	return time.Unix(s.Int64, 0).UTC()
}
