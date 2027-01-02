package configfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"time"
)

const (
	keepNewest = 20  // backups per file
	nameLength = 100 // of the file's own name in that of its backup; a file system allows 255 in all
	timeFormat = "20060102T150405.000000000Z"
)

// backUp keeps data as a backup of f and removes the oldest ones of that file.
func (e *Editor) backUp(f File, data []byte) (string, error) {
	made, err := e.keep(f, data)
	if err != nil {
		return "", err
	}
	all, err := e.backupsOf(f)
	if err != nil {
		return "", err
	}
	for _, name := range all[:max(0, len(all)-keepNewest)] {
		err = errors.Join(err, os.Remove(filepath.Join(e.folder, name)))
	}
	return made, err
}

// keep returns a backup of f that holds data and is its newest. If the newest one holds data already,
// that is it: else a few changes that fail would push all older texts out.
func (e *Editor) keep(f File, data []byte) (string, error) {
	// Settings can hold keys, so nobody else may look in, also if the folder was there before.
	if err := errors.Join(os.MkdirAll(e.folder, 0o700), os.Chmod(e.folder, 0o700)); err != nil { //nolint:gosec // a folder needs the x to be opened
		return "", err
	}
	all, err := e.backupsOf(f)
	if err != nil {
		return "", err
	}
	at := time.Now().UTC()
	if len(all) > 0 {
		newest := all[len(all)-1]
		// One that can't be read is no reason to have none.
		if held, err := os.ReadFile(filepath.Join(e.folder, newest)); err == nil && bytes.Equal(held, data) {
			return filepath.Join(e.folder, newest), nil
		}
		// The clock can have been set back, and the new one must still be the newest.
		if last, err := madeAt(newest); err == nil && !at.After(last) {
			at = last.Add(1)
		}
	}
	name := filepath.Join(e.folder, at.Format(timeFormat)+suffix(f))
	return name, e.create(name, data)
}

func (e *Editor) create(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	// The folders can be new too, so their names must survive a power cut as well.
	all := filepath.Dir(e.folder)
	err = errors.Join(err, f.Sync(), f.Close(), syncFolder(e.folder), syncFolder(all), syncFolder(filepath.Dir(all)))
	if err != nil {
		return errors.Join(err, os.Remove(name))
	}
	return nil
}

// backupsOf returns the names of the backups of f, the oldest first.
func (e *Editor) backupsOf(f File) ([]string, error) {
	entries, err := os.ReadDir(e.folder) // sorted by name, so by time
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if _, err := madeAt(name); err == nil && name[len(timeFormat):] == suffix(f) {
			names = append(names, name)
		}
	}
	return names, nil
}

func madeAt(name string) (time.Time, error) {
	return time.Parse(timeFormat, name[:min(len(name), len(timeFormat))])
}

// suffix is the part of a backup's name after the time. The sum tells files with the same name in
// other folders and containers apart. Paths are those of the site's machine, so always with /.
func suffix(f File) string {
	sum := sha256.Sum256([]byte(f.Target + "\x00" + f.Path))
	name := path.Base(f.Path)
	return fmt.Sprintf("-%s-%s", hex.EncodeToString(sum[:8]), name[:min(len(name), nameLength)])
}

func syncFolder(name string) error {
	dir, err := os.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
