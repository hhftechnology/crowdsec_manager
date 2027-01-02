package configfile

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

var errBoom = errors.New("boom")

// disk is a machine whose files lie in the test's own folder. It gives the errors that host.Host promises.
type disk struct {
	beforeWrite func(n int, data string) error // nil is no trouble; n counts from 1
	afterWrite  func(n int) error
	beforeRead  func(n int) error
	writes      int
	reads       int
}

func (d *disk) ReadFile(ctx context.Context, path string) ([]byte, error) {
	d.reads++
	if d.beforeRead != nil {
		if err := d.beforeRead(d.reads); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		err = host.ErrNotFound
	}
	return b, err
}

func (d *disk) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	d.writes++
	if d.beforeWrite != nil {
		if err := d.beforeWrite(d.writes, string(data)); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if now, err := os.ReadFile(path); err != nil || seen == nil || *seen != sha256.Sum256(now) {
		return errors.Join(host.ErrChanged, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if mode == 0 {
		mode = info.Mode().Perm()
	}
	if err := errors.Join(os.WriteFile(path, data, mode), os.Chmod(path, mode)); err != nil {
		return err
	}
	if d.afterWrite != nil {
		return d.afterWrite(d.writes)
	}
	return nil
}

// tool is a program that reads the file at path. What it does when it is asked depends on the text
// it finds, like a real one.
type tool struct {
	t     *testing.T
	path  string
	calls []string // "check new", "reload old"
	fail  func(step, text string) error
}

func (o *tool) steps() Steps {
	step := func(name string) func(context.Context) error {
		return func(ctx context.Context) error {
			text := read(o.t, o.path)
			o.calls = append(o.calls, name+" "+text)
			if o.fail != nil {
				if err := o.fail(name, text); err != nil {
					return err
				}
			}
			return ctx.Err()
		}
	}
	return Steps{Check: step("check"), Reload: step("reload"), Health: step("health")}
}

func (o *tool) did(want ...string) {
	o.t.Helper()
	if got := strings.Join(o.calls, ", "); got != strings.Join(want, ", ") {
		o.t.Errorf("the tool was asked: %s\nwant: %s", got, strings.Join(want, ", "))
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

// setup makes a file with the text "old" and the editor of one site.
func setup(t *testing.T) (e *Editor, path, folder string) {
	t.Helper()
	path, folder = filepath.Join(t.TempDir(), "app.yml"), filepath.Join(t.TempDir(), "files")
	put(t, path, "old")
	return site(t, NewEditors(folder), "harbor"), path, folder
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
}

func site(t *testing.T, all *Editors, slug string) *Editor {
	t.Helper()
	e, err := all.Site(slug)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// on is the file at path on d.
func on(d Files, path string) File { return File{Files: d, Target: "app", Path: path} }

// backups returns the texts kept for harbor, oldest first.
func backups(t *testing.T, folder string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(folder, "harbor", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, n := range names {
		texts = append(texts, read(t, n))
	}
	return texts
}

func rollback(t *testing.T, err error) *RollbackError {
	t.Helper()
	rb, ok := errors.AsType[*RollbackError](err)
	if !ok {
		t.Fatalf("err = %v, want a *RollbackError", err)
	}
	return rb
}
