package configfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

func TestWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		fail   string // this step fails while the new file is in place
		calls  []string
		undone bool
	}{
		"works": {calls: []string{"check new", "reload new", "health new", "health new", "health new"}},
		"check": {fail: "check", undone: true, calls: []string{"check new"}},
		"reload": {fail: "reload", undone: true,
			calls: []string{"check new", "reload new", "reload old", "health old", "health old", "health old"}},
		"health": {fail: "health", undone: true,
			calls: []string{"check new", "reload new", "health new", "reload old", "health old", "health old", "health old"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, folder := setup(t)
				app := &tool{t: t, path: path, fail: func(step, text string) error {
					if step == tc.fail && text == "new" {
						return errBoom
					}
					return nil
				}}
				err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
				app.did(tc.calls...)
				want := "new"
				if tc.undone {
					want = "old"
					if rb := rollback(t, err); !rb.Undone || !strings.HasPrefix(rb.Step, tc.fail) || !errors.Is(err, errBoom) {
						t.Errorf("err = %#v", rb)
					}
				} else if err != nil {
					t.Error(err)
				}
				if got := read(t, path); got != want {
					t.Errorf("file = %q, want %q", got, want)
				}
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
					t.Errorf("mode = %v, %v; want the old one, 640", info.Mode(), err)
				}
				if got := backups(t, folder); !slices.Equal(got, []string{"old"}) {
					t.Errorf("backups = %q", got)
				}
			})
		})
	}
}

func TestChangedBySomeoneElse(t *testing.T) {
	e, path, folder := setup(t)
	app, d := &tool{t: t, path: path}, &disk{}
	err := e.Write(t.Context(), on(d, path), Version([]byte("what I saw")), []byte("new"), app.steps())
	if !errors.Is(err, ErrChanged) {
		t.Errorf("err = %v, want ErrChanged", err)
	}
	app.did()
	if got := backups(t, folder); read(t, path) != "old" || d.writes != 0 || len(got) != 0 {
		t.Errorf("file %q, %d writes, backups %q; want nothing to happen", read(t, path), d.writes, got)
	}
}

func TestVersion(t *testing.T) {
	// The first 8 bytes of SHA-256, as sha256sum prints them.
	for text, want := range map[string]string{"": "e3b0c44298fc1c14", "abc": "ba7816bf8f01cfea"} {
		if got := Version([]byte(text)); got != want {
			t.Errorf("Version(%q) = %s, want %s", text, got, want)
		}
	}
}

// CrowdSec accepts the file, answers once, and dies a second later.
func TestDiesAfterReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		var reloaded time.Time
		app := &tool{t: t, path: path}
		app.fail = func(step, text string) error {
			if step == "reload" {
				reloaded = time.Now()
			}
			if step == "health" && text == "new" && time.Since(reloaded) >= time.Second {
				return errBoom
			}
			return nil
		}
		err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); !rb.Undone || !errors.Is(err, errBoom) {
			t.Errorf("err = %v", err)
		}
		if got := read(t, path); got != "old" {
			t.Errorf("file = %q", got)
		}
		app.did("check new", "reload new", "health new", "health new", "reload old", "health old", "health old", "health old")
	})
}

func TestHealthIsWatchedForFourSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		var at []time.Duration
		start := time.Now()
		app := &tool{t: t, path: path, fail: func(step, _ string) error {
			if step == "health" {
				at = append(at, time.Since(start))
			}
			return nil
		}}
		if err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps()); err != nil {
			t.Fatal(err)
		}
		if want := []time.Duration{0, 2 * time.Second, 4 * time.Second}; !slices.Equal(at, want) {
			t.Errorf("health was asked at %v, want %v", at, want)
		}
	})
}

func TestPageClosedDuringUndo(t *testing.T) {
	for name, closes := range map[string]string{
		"at the reload of the new file": "reload new",
		"while its health is watched":   "health new",
		"at the reload of the old file": "reload old",
		"while the old one is watched":  "health old",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, _ := setup(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				app := &tool{t: t, path: path, fail: func(step, text string) error {
					if step+" "+text == closes {
						cancel()
					}
					if step == "health" && text == "new" && ctx.Err() == nil {
						return errBoom
					}
					return nil
				}}
				err := e.Write(ctx, on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
				if rb := rollback(t, err); !rb.Undone {
					t.Errorf("err = %v, want a finished undo", err)
				}
				if got := read(t, path); got != "old" {
					t.Errorf("file = %q", got)
				}
				if last := app.calls[len(app.calls)-1]; last != "health old" {
					t.Errorf("the last step was %q, want the old file to be watched to the end", last)
				}
			})
		})
	}
}

// A tool that never answers must not keep the site locked for ever.
func TestUndoEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		st := (&tool{t: t, path: path}).steps()
		st.Reload = func(ctx context.Context) error {
			if read(t, path) == "new" {
				return errBoom
			}
			<-ctx.Done()
			return ctx.Err()
		}
		start := time.Now()
		rb := rollback(t, e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), st))
		if rb.Undone || !errors.Is(rb, context.DeadlineExceeded) || time.Since(start) != 5*time.Minute {
			t.Errorf("after %v: %v", time.Since(start), rb)
		}
	})
}

func TestUndoFailsToo(t *testing.T) {
	gone := errors.New("the machine is gone")
	for name, tc := range map[string]struct {
		write, reload, health error // of the undo
		want                  string
	}{
		"old file not written": {write: gone, want: "new"},
		"old file not loaded":  {reload: gone, want: "old"},
		"still not healthy":    {health: gone, want: "old"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, folder := setup(t)
				d := &disk{beforeWrite: func(_ int, data string) error {
					if data == "old" {
						return tc.write
					}
					return nil
				}}
				app := &tool{t: t, path: path, fail: func(step, text string) error {
					switch {
					case text == "new" && step == "health":
						return errBoom
					case text == "old" && step == "reload":
						return tc.reload
					case text == "old" && step == "health":
						return tc.health
					}
					return nil
				}}
				err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
				rb := rollback(t, err)
				if rb.Undone || !errors.Is(err, errBoom) || !errors.Is(err, gone) {
					t.Errorf("err = %#v, want both causes and Undone false", rb)
				}
				if got := read(t, path); got != tc.want {
					t.Errorf("file = %q, want %q", got, tc.want)
				}
				if !strings.HasPrefix(rb.Backup, folder) || read(t, rb.Backup) != "old" || !strings.Contains(err.Error(), rb.Backup) {
					t.Errorf("%q must name the backup, which is %q", err, rb.Backup)
				}
			})
		})
	}
}

// A host can lose the answer of a write that happened, for example when a line breaks.
func TestWriteFails(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after error
		meanwhile     string // somebody else writes this
		rollback      bool
		want          string
	}{
		"nothing happened":       {before: errBoom, want: "old"},
		"it happened anyway":     {after: errBoom, rollback: true, want: "old"},
		"someone else was first": {before: errBoom, meanwhile: "theirs", want: "theirs"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, _ := setup(t)
				d := &disk{
					beforeWrite: func(n int, _ string) error {
						if n > 1 {
							return nil
						}
						if tc.meanwhile != "" {
							put(t, path, tc.meanwhile)
						}
						return tc.before
					},
					afterWrite: func(n int) error {
						if n > 1 {
							return nil
						}
						return tc.after
					},
				}
				app := &tool{t: t, path: path}
				err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
				rb, isRollback := errors.AsType[*RollbackError](err)
				if !errors.Is(err, errBoom) || isRollback != tc.rollback {
					t.Errorf("err = %#v", err)
				}
				if isRollback && (!rb.Undone || rb.Step != "write") {
					t.Errorf("err = %#v", rb)
				}
				if got := read(t, path); got != tc.want {
					t.Errorf("file = %q, want %q", got, tc.want)
				}
				app.did() // no step ran, so the tool never loaded the new file
			})
		})
	}
}

// Somebody saves the file between our look at it and our write. The host sees that.
func TestChangedJustBeforeTheWrite(t *testing.T) {
	e, path, _ := setup(t)
	d := &disk{beforeWrite: func(int, string) error { put(t, path, "theirs"); return nil }}
	app := &tool{t: t, path: path}
	err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
	if _, isRollback := errors.AsType[*RollbackError](err); !errors.Is(err, ErrChanged) || isRollback {
		t.Errorf("err = %v, want only ErrChanged", err)
	}
	if got := read(t, path); got != "theirs" || d.writes != 1 {
		t.Errorf("file = %q after %d writes, want theirs", got, d.writes)
	}
	app.did()
}

// The same during the undo: once it is kept and replaced, for ever it is given up.
func TestChangedJustBeforeTheUndo(t *testing.T) {
	for name, times := range map[string]int{"once": 1, "again and again": 100} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, folder := setup(t)
				d := &disk{beforeWrite: func(n int, data string) error {
					if data == "old" && n-1 <= times {
						put(t, path, fmt.Sprintf("theirs %d", n-1))
					}
					return nil
				}}
				app := &tool{t: t, path: path, fail: func(step, _ string) error {
					if step == "check" {
						return errBoom
					}
					return nil
				}}
				rb := rollback(t, e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps()))
				want, kept := "old", []string{"old", "theirs 1"}
				if times > 1 {
					want, kept = "theirs 3", []string{"old", "theirs 1", "theirs 2"}
				}
				if got := read(t, path); got != want || rb.Undone != (times == 1) {
					t.Errorf("file = %q, want %q; err = %v", got, want, rb)
				}
				if got := backups(t, folder); !slices.Equal(got, kept) {
					t.Errorf("backups = %q, want %q", got, kept)
				}
			})
		})
	}
}

// The line breaks during the write, so nobody can say which file is there.
func TestMachineIsGoneAfterTheWrite(t *testing.T) {
	synctest.Test(t, machineIsGone)
}

func machineIsGone(t *testing.T) {
	e, path, _ := setup(t)
	d := &disk{
		beforeRead: func(n int) error {
			if n > 1 {
				return errBoom
			}
			return nil
		},
		beforeWrite: func(int, string) error { return errBoom },
	}
	err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), (&tool{t: t, path: path}).steps())
	if rb := rollback(t, err); rb.Undone || rb.Step != "write" || read(t, rb.Backup) != "old" {
		t.Errorf("err = %#v", rb)
	}
}

// A file system that can't promise to survive a power cut is no reason to refuse or undo a change.
func TestNotDurable(t *testing.T) {
	for _, healthy := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			e, path, _ := setup(t)
			d := &disk{afterWrite: func(int) error { return host.ErrNotDurable }}
			app := &tool{t: t, path: path, fail: func(step, text string) error {
				if !healthy && step == "health" && text == "new" {
					return errBoom
				}
				return nil
			}}
			err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
			rb, isRollback := errors.AsType[*RollbackError](err)
			if !errors.Is(err, host.ErrNotDurable) || isRollback == healthy || (isRollback && !rb.Undone) {
				t.Errorf("healthy %v: err = %v", healthy, err)
			}
			if got, want := read(t, path), map[bool]string{true: "new", false: "old"}[healthy]; got != want {
				t.Errorf("healthy %v: file = %q, want %q", healthy, got, want)
			}
		})
	}
}

// While we watch the health, somebody saves the file by hand. The undo must not lose that text.
func TestUndoKeepsTheTextOfSomeoneElse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		app := &tool{t: t, path: path}
		app.fail = func(step, text string) error {
			if step == "health" && text == "new" {
				put(t, path, "theirs")
				return errBoom
			}
			return nil
		}
		err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); !rb.Undone || read(t, rb.Backup) != "old" {
			t.Errorf("err = %#v", rb)
		}
		if got := backups(t, folder); read(t, path) != "old" || !slices.Equal(got, []string{"old", "theirs"}) {
			t.Errorf("file %q, backups %q", read(t, path), got)
		}
		if !strings.Contains(err.Error(), filepath.Join(folder, "harbor")) {
			t.Errorf("%q does not say where the other text is", err)
		}
	})
}

func TestUnreadable(t *testing.T) {
	e, path, _ := setup(t)
	d := &disk{beforeRead: func(int) error { return host.ErrNotFound }}
	err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), (&tool{t: t, path: path}).steps())
	if !errors.Is(err, host.ErrNotFound) || d.writes != 0 {
		t.Errorf("err = %v, %d writes", err, d.writes)
	}
}

// The new file is there by the time we look, but the old one is back before the undo writes.
func TestSomeoneElseUndidItFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, folder := setup(t)
		d := &disk{}
		app := &tool{t: t, path: path}
		app.fail = func(step, text string) error {
			if step == "reload" && text == "new" {
				put(t, path, "old")
				return errBoom
			}
			return nil
		}
		err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); !rb.Undone || d.writes != 1 {
			t.Errorf("err = %v, %d writes", err, d.writes)
		}
		if got := backups(t, folder); !slices.Equal(got, []string{"old"}) {
			t.Errorf("backups = %q", got)
		}
		app.did("check new", "reload new", "reload old", "health old", "health old", "health old")
	})
}

// A text that can't be kept is not written over.
func TestNoRoomForTheTextOfSomeoneElse(t *testing.T) {
	synctest.Test(t, noRoom)
}

func noRoom(t *testing.T) {
	e, path, folder := setup(t)
	app := &tool{t: t, path: path, fail: func(string, string) error {
		put(t, path, "theirs")
		// The folder of the backups is gone, and a file is in its place.
		if err := errors.Join(os.Rename(filepath.Join(folder, "harbor"), filepath.Join(folder, "moved")),
			os.WriteFile(filepath.Join(folder, "harbor"), nil, 0o600)); err != nil {
			t.Error(err)
		}
		return errBoom
	}}
	err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
	if rb := rollback(t, err); rb.Undone || read(t, path) != "theirs" {
		t.Errorf("err = %v, file = %q", err, read(t, path))
	}
}

// The same through a real host instead of the one of these tests.
func TestThisMachine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "app.yml")
		put(t, path, "old")
		h, err := local.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		machine := host.Target{Host: h, Name: "app.service"}
		e := site(t, NewEditors(filepath.Join(t.TempDir(), "files")), "harbor")
		app := &tool{t: t, path: path}
		if err := e.Write(t.Context(), on(machine, path), Version([]byte("old")), []byte("new"), app.steps()); err != nil {
			t.Fatal(err)
		}
		app.fail = func(step, text string) error {
			if step == "check" && text == "worse" {
				return errBoom
			}
			return nil
		}
		err = e.Write(t.Context(), on(machine, path), Version([]byte("new")), []byte("worse"), app.steps())
		if rb := rollback(t, err); !rb.Undone {
			t.Error(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o640 || read(t, path) != "new" {
			t.Errorf("file = %q with mode %v, %v; want new with 640", read(t, path), info.Mode(), err)
		}
	})
}

// The undo worked, but while its health is watched somebody saves another text.
func TestChangedAfterTheUndo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		app := &tool{t: t, path: path, fail: func(step, text string) error {
			if step == "health" && text == "new" {
				return errBoom
			}
			if step == "health" && text == "old" {
				put(t, path, "theirs")
			}
			return nil
		}}
		err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); rb.Undone || !errors.Is(err, ErrReplaced) || read(t, path) != "theirs" {
			t.Errorf("err = %v, file = %q; the old file is not in place", err, read(t, path))
		}
	})
}

// All steps went well, but with the text of somebody else. That is no success, and no reason to undo.
func TestReplacedBeforeTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		app := &tool{t: t, path: path, fail: func(step, _ string) error {
			if step == "check" {
				put(t, path, "theirs")
			}
			return nil
		}}
		err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
		_, isRollback := errors.AsType[*RollbackError](err)
		if !errors.Is(err, ErrReplaced) || isRollback || read(t, path) != "theirs" {
			t.Errorf("err = %v, file = %q", err, read(t, path))
		}
	})
}

// A short break in the line must not leave a site with the broken file.
func TestUndoTriesAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		read, before, after int // the call that fails
		writes              int
	}{
		"look fails":             {read: 2, writes: 2},
		"write fails":            {before: 2, writes: 3},
		"answer of it is lost":   {after: 2, writes: 2},
		"last look at the start": {read: 5, writes: 2},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, path, _ := setup(t)
				failAt := func(at int) func(int) error {
					return func(n int) error {
						if n == at {
							return host.ErrNotAllowed
						}
						return nil
					}
				}
				before := failAt(tc.before)
				d := &disk{beforeRead: failAt(tc.read), afterWrite: failAt(tc.after),
					beforeWrite: func(n int, _ string) error { return before(n) }}
				app := &tool{t: t, path: path, fail: func(step, text string) error {
					if step == "health" && text == "new" {
						return errBoom
					}
					return nil
				}}
				err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), app.steps())
				if rb := rollback(t, err); !rb.Undone || read(t, path) != "old" || d.writes != tc.writes {
					t.Errorf("err = %v, file = %q, %d writes", err, read(t, path), d.writes)
				}
				app.did("check new", "reload new", "health new", "reload old", "health old", "health old", "health old")
			})
		})
	}
}

func TestPageClosedDuringTheWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		ctx, cancel := context.WithCancel(t.Context())
		d := &disk{afterWrite: func(n int) error {
			if n == 1 {
				cancel()
				return ctx.Err()
			}
			return nil
		}}
		app := &tool{t: t, path: path}
		err := e.Write(ctx, on(d, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); !rb.Undone || read(t, path) != "old" {
			t.Errorf("err = %v, file = %q", err, read(t, path))
		}
	})
}

func TestPageClosedBetweenTwoLooksAtTheHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		app := &tool{t: t, path: path}
		err := e.Write(ctx, on(&disk{}, path), Version([]byte("old")), []byte("new"), app.steps())
		if rb := rollback(t, err); !rb.Undone || rb.Step != "health check" || read(t, path) != "old" {
			t.Errorf("err = %v, file = %q", err, read(t, path))
		}
		app.did("check new", "reload new", "health new", "reload old", "health old", "health old", "health old")
	})
}

// Somebody else saved exactly our text. It is theirs, so it stays.
func TestSameTextFromSomeoneElse(t *testing.T) {
	e, path, _ := setup(t)
	d := &disk{beforeWrite: func(int, string) error { put(t, path, "new"); return nil }}
	err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), (&tool{t: t, path: path}).steps())
	if _, isRollback := errors.AsType[*RollbackError](err); !errors.Is(err, ErrChanged) || isRollback || read(t, path) != "new" {
		t.Errorf("err = %v, file = %q", err, read(t, path))
	}
}

func TestDeletedJustBeforeTheWrite(t *testing.T) {
	e, path, _ := setup(t)
	d := &disk{beforeWrite: func(int, string) error { return os.Remove(path) }}
	err := e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("new"), (&tool{t: t, path: path}).steps())
	if _, isRollback := errors.AsType[*RollbackError](err); !errors.Is(err, ErrChanged) || isRollback {
		t.Errorf("err = %v, want only ErrChanged", err)
	}
}

// A tool or a machine that never answers must not keep the site locked for ever.
func TestStepHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		st := (&tool{t: t, path: path}).steps()
		st.Check = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		start := time.Now()
		rb := rollback(t, e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), st))
		if !rb.Undone || rb.Step != "check" || time.Since(start) != 10*time.Minute {
			t.Errorf("after %v: %v", time.Since(start), rb)
		}
	})
}

func TestStepMissing(t *testing.T) {
	ok := func(context.Context) error { return nil }
	for _, st := range []Steps{{Reload: ok, Health: ok}, {Check: ok, Health: ok}, {Check: ok, Reload: ok}} {
		e, path, _ := setup(t)
		if err := e.Write(t.Context(), on(&disk{}, path), Version([]byte("old")), []byte("new"), st); err == nil || read(t, path) != "old" {
			t.Errorf("err = %v, file = %q; want it refused before the write", err, read(t, path))
		}
	}
}
