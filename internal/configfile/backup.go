package configfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"
)

const (
	keepNewest = 20 // backups per file
	timeFormat = "20060102T150405.000000000Z"
)

// backUp keeps data as a backup of the file at p and removes the oldest ones of that file.
func (e *Editor) backUp(p string, data []byte) (string, error) {
	made, err := e.keep(p, data)
	if err != nil {
		return "", err
	}
	return made, e.prune(p, made)
}

// keep writes data to a new private file, because settings can hold keys.
func (e *Editor) keep(p string, data []byte) (string, error) {
	if err := os.MkdirAll(e.folder, 0o700); err != nil {
		return "", err
	}
	// Two backups can fall on the same moment where the clock is coarse.
	var f *os.File
	var name string
	for at, err := time.Now().UTC(), fs.ErrExist; errors.Is(err, fs.ErrExist); at = at.Add(1) {
		name = filepath.Join(e.folder, at.Format(timeFormat)+suffix(p))
		if f, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	_, err := f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close(), syncFolder(e.folder)); err != nil {
		return "", errors.Join(err, os.Remove(name))
	}
	return name, nil
}

// prune never removes made: after the clock was set back it is the oldest by name.
func (e *Editor) prune(p, made string) error {
	entries, err := os.ReadDir(e.folder) // sorted by name, so by time
	if err != nil {
		return err
	}
	var others []string
	for _, entry := range entries {
		name := entry.Name()
		if len(name) > len(timeFormat) && name[len(timeFormat):] == suffix(p) && name != filepath.Base(made) {
			others = append(others, name)
		}
	}
	for _, name := range others[:max(0, len(others)-(keepNewest-1))] {
		err = errors.Join(err, os.Remove(filepath.Join(e.folder, name)))
	}
	return err
}

// suffix is the part of a backup's name after the time. The sum of the whole path tells files with
// the same name in different folders apart. Paths are those of the site's machine, so always with /.
func suffix(p string) string {
	sum := sha256.Sum256([]byte(p))
	return fmt.Sprintf("-%s-%s", hex.EncodeToString(sum[:4]), path.Base(p))
}

func syncFolder(name string) error {
	dir, err := os.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
