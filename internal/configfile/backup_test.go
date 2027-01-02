package configfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// save writes next over whatever path holds.
func save(t *testing.T, e *Editor, path, next string) {
	t.Helper()
	seen := Version([]byte(read(t, path)))
	if err := e.Write(t.Context(), on(&disk{}, path), seen, []byte(next), (&tool{t: t, path: path}).steps()); err != nil {
		t.Fatal(err)
	}
}

func TestNewestTwentyAreKeptPerFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		// Same name, other folder: its one backup must survive all changes of the busy file.
		quiet := filepath.Join(t.TempDir(), "app.yml")
		put(t, quiet, "quiet")
		save(t, e, quiet, "quiet 2")
		want := []string{"quiet"}
		for i := range 25 {
			save(t, e, path, fmt.Sprint(i))
			if i >= 5 {
				want = append(want, fmt.Sprint(i-1)) // the backup holds the text before the change
			}
		}
		if got := backups(t, folder); !slices.Equal(got, want) {
			t.Errorf("backups = %q\nwant      %q", got, want)
		}
	})
}

// If the clock was set back, the new backups must still count as the newest: we may need them.
func TestClockSetBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the clock in here starts in the year 2000
		e, path, folder := setup(t)
		save(t, e, path, "1")
		names, err := filepath.Glob(filepath.Join(folder, "harbor", "2000*"))
		if err != nil || len(names) != 1 {
			t.Fatal(names, err)
		}
		for i := range 30 {
			later := strings.Replace(names[0], "2000", fmt.Sprint(2001+i), 1)
			if err := os.WriteFile(later, []byte("later"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, next := range []string{"2", "3", "4"} {
			save(t, e, path, next)
		}
		got := backups(t, folder)
		if len(got) != 20 || !slices.Equal(got[16:], []string{"later", "1", "2", "3"}) {
			t.Errorf("%d backups: %q; want 20 that end with the three new ones", len(got), got)
		}
	})
}

// Somebody tries 25 settings that do not pass. The last good text must still be there.
func TestFailedTriesKeepTheHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		save(t, e, path, "current")
		app := &tool{t: t, path: path, fail: func(_, text string) error {
			if text != "current" {
				return errBoom
			}
			return nil
		}}
		for i := range 25 {
			err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("current")), []byte(fmt.Sprint(i)), app.steps())
			if rb := rollback(t, err); !rb.Undone {
				t.Fatal(rb)
			}
		}
		if got := backups(t, folder); !slices.Equal(got, []string{"old", "current"}) {
			t.Errorf("backups = %q", got)
		}
	})
}

// Two containers of one site can have the same path.
func TestSamePathInTwoContainers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		ok := (&tool{t: t, path: path}).steps()
		quiet := File{Files: &disk{}, Target: "other", Path: path}
		if err := e.Write(t.Context(), quiet, Version([]byte("old")), []byte("0"), ok); err != nil {
			t.Fatal(err)
		}
		for i := range 25 {
			save(t, e, path, fmt.Sprint(i+1))
		}
		if got := backups(t, folder); len(got) != 21 || got[0] != "old" {
			t.Errorf("%d backups, the oldest is %q; want 20 and the one of the other container", len(got), got[0])
		}
	})
}

func TestLongName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, folder := setup(t)
		path := filepath.Join(t.TempDir(), strings.Repeat("x", 255))
		put(t, path, "old")
		save(t, e, path, "new")
		if got := backups(t, folder); !slices.Equal(got, []string{"old"}) {
			t.Errorf("backups = %q", got)
		}
	})
}

// A backup that can't be removed is an error, or the disk fills up and nobody knows.
func TestOldBackupStays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		save(t, e, path, "0")
		names, _ := filepath.Glob(filepath.Join(folder, "harbor", "2000*"))
		stuck := strings.Replace(names[0], "2000", "1999", 1)
		if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range 18 {
			save(t, e, path, fmt.Sprint(i+1))
		}
		err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("18")), []byte("19"), (&tool{t: t, path: path}).steps())
		if err == nil || read(t, path) != "18" {
			t.Errorf("err = %v, file = %q; want an error and no change", err, read(t, path))
		}
	})
}

func TestBackupsArePrivate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		for _, dir := range []string{folder, filepath.Join(folder, "harbor")} {
			if err := errors.Join(os.MkdirAll(dir, 0o700), os.Chmod(dir, 0o777)); err != nil { // somebody was generous
				t.Fatal(err)
			}
		}
		save(t, e, path, "new")
		for pattern, want := range map[string]os.FileMode{"harbor": 0o700, "harbor/*": 0o600} {
			names, _ := filepath.Glob(filepath.Join(folder, pattern))
			if len(names) != 1 {
				t.Fatalf("%s: %q", pattern, names)
			}
			if info, err := os.Stat(names[0]); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s has mode %v, want %v", names[0], info.Mode().Perm(), want)
			}
		}
	})
}

func TestNoBackupNoChange(t *testing.T) {
	_, path, _ := setup(t)
	blocked := filepath.Join(t.TempDir(), "files")
	put(t, blocked, "a file where the folder should be")
	app, d := &tool{t: t, path: path}, &disk{}
	err := site(t, NewEditors(blocked), "harbor").Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
	if err == nil || d.writes != 0 || read(t, path) != "old" {
		t.Errorf("err = %v, %d writes, file = %q", err, d.writes, read(t, path))
	}
	app.did()
}
