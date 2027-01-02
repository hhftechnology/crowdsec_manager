package configfile

import (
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
	if err := e.Write(t.Context(), &disk{}, path, seen, []byte(next), (&tool{t: t, path: path}).steps()); err != nil {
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

// If the clock was set back, the new backup is the oldest by name. It is the one we may need.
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
		save(t, e, path, "2")
		got := backups(t, folder)
		if len(got) != 20 || got[0] != "1" {
			t.Errorf("%d backups, the oldest is %q; want 20 with the new one among them", len(got), got[0])
		}
	})
}

func TestBackupsArePrivate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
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
	err := site(t, NewEditors(blocked), "harbor").Write(t.Context(), d, path, Version([]byte("old")), []byte("new"), app.steps())
	if err == nil || d.writes != 0 || read(t, path) != "old" {
		t.Errorf("err = %v, %d writes, file = %q", err, d.writes, read(t, path))
	}
	app.did()
}
