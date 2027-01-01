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
// Two backups to the same path must not run at the same time.
func (db *DB) Backup(ctx context.Context, path string) error {
	if err := db.backup(ctx, path); err != nil {
		return fmt.Errorf("back up %s to %s: %w", db.path, path, err)
	}
	return nil
}

func (db *DB) backup(ctx context.Context, path string) (err error) {
	part := path + ".part" // a fixed name, so a program that is killed again and again leaves one file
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

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
