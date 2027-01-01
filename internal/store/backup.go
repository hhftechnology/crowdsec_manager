package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Backup writes a complete copy of the database to path, while others keep reading and writing.
// The folder must exist. A file that is already there is replaced only when the copy is complete.
// The database and the files that SQLite keeps next to it are refused as a target.
// Two backups to the same path must not run at the same time.
func (db *DB) Backup(ctx context.Context, path string) error {
	if err := db.backup(ctx, path); err != nil {
		return fmt.Errorf("back up %s to %s: %w", db.path, path, err)
	}
	return nil
}

func (db *DB) backup(ctx context.Context, path string) (err error) {
	// Once, for the checks and for writing: this takes lnk/.. as text, but the system would follow lnk.
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	part := path + ".part" // a fixed name, so a program that is killed again and again leaves one file
	for _, target := range []string{path, part} {
		if err := db.refuseOwnFile(target); err != nil {
			return err
		}
	}
	if err := os.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// SQLite accepts an empty file, and this way nobody else can read it at any moment.
	file, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(part))
		}
	}()
	// A reading connection is enough, so writers do not wait for a long backup.
	if _, err := db.read.ExecContext(ctx, "VACUUM INTO ?", part); err != nil {
		return err
	}
	// SQLite does not wait for the disk here, and the rename must not reach it before the content.
	if err := syncPath(part); err != nil {
		return err
	}
	if err := os.Rename(part, path); err != nil {
		return err
	}
	// The backup is complete now. Some network disks cannot do this last step, and that is no reason to fail.
	_ = syncPath(filepath.Dir(path))
	return nil
}

// refuseOwnFile keeps a backup from replacing the open database: SQLite would go on writing to the
// old file and mix it with the new one. Names are compared after following links, because some of
// these files come and go, and the files themselves, because one file can have several names.
// path must be absolute and clean, and the same one that is written later.
func (db *DB) refuseOwnFile(path string) error {
	folder, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return err
	}
	ownFolder, err := filepath.EvalSymlinks(db.dir)
	if err != nil {
		return err
	}
	file, err := filepath.EvalSymlinks(db.path) // SQLite follows a link and puts its other files there
	if err != nil {
		return err
	}
	resolved := filepath.Join(folder, filepath.Base(path))
	there, statErr := os.Stat(path)
	for _, base := range []string{filepath.Join(ownFolder, filepath.Base(db.path)), file} {
		for _, end := range []string{"", "-wal", "-shm", "-journal"} {
			same := resolved == base+end
			if own, err := os.Stat(base + end); err == nil && statErr == nil {
				same = same || os.SameFile(there, own)
			}
			if same {
				return fmt.Errorf("%s belongs to the open database", path)
			}
		}
	}
	return nil
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
