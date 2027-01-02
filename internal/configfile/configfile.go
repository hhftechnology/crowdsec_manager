// Package configfile changes a configuration file so that it can always be undone: check that nobody
// changed it, back up, write, let the tool test it, reload, watch its health. If a step fails, the old
// file comes back.
package configfile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	healthTries = 3
	healthPause = 2 * time.Second
	undoTime    = 5 * time.Minute // more than the longest restart; then the site is free again
	undoTries   = 3
	lookTime    = 30 * time.Second
	keepMode    = fs.FileMode(0)
)

// ErrChanged means somebody else changed the file after the person opened it. Nothing was written.
var ErrChanged = host.ErrChanged

// Files reads and writes on one machine. The methods do what those of host.Host promise.
type Files interface {
	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode, seen *host.Sum) error
}

// Steps are the parts that differ per tool. All three are needed. An error must not hold a secret,
// because it ends up in the log.
type Steps struct {
	Check  func(ctx context.Context) error // the tool's own test of the file in its place, such as `nginx -t`
	Reload func(ctx context.Context) error
	// Health says whether the tool really works. It is asked right after Reload and twice more, with
	// 2 seconds between, and must be good each time. So it waits itself for a tool that is slow to start.
	Health func(ctx context.Context) error
}

// RollbackError means a step failed after the new file was written, or may have been.
type RollbackError struct {
	Step   string // "write", "check", "reload" or "health check"
	Undone bool   // the old file is in its place, and the tool runs with it
	Backup string // where the old content is kept
	Err    error
}

func (e *RollbackError) Error() string {
	if e.Undone {
		return fmt.Sprintf("%s failed, so the old file is active again: %v", e.Step, e.Err)
	}
	return fmt.Sprintf("%s failed, and going back to the old file failed too; its content is kept in %s: %v", e.Step, e.Backup, e.Err)
}

func (e *RollbackError) Unwrap() error { return e.Err }

// Version names the content of a file. The API sends it with the file and expects it back on save.
func Version(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Write replaces the file at path with next, if it still has the version seen. It waits while
// another change of the same site runs. Owner and mode stay. The file must exist.
//
// After ErrChanged, and after any error that is neither a *RollbackError nor host.ErrNotDurable, the
// file is as it was. After host.ErrNotDurable without a *RollbackError the new file is active, but a
// power cut may undo it. When ctx ends after the file was written, the change is undone, and that
// goes on without ctx.
func (e *Editor) Write(ctx context.Context, f Files, path, seen string, next []byte, st Steps) error {
	if err := e.lock.take(ctx); err != nil {
		return fmt.Errorf("wait for another change of this site: %w", err)
	}
	defer e.lock.give()

	old, err := f.ReadFile(ctx, path)
	if err != nil {
		return err
	}
	if Version(old) != seen {
		return ErrChanged
	}
	backup, err := e.backUp(path, old)
	if err != nil {
		return fmt.Errorf("back up before writing: %w", err)
	}
	c := &change{editor: e, files: f, path: path, old: old, next: next, backup: backup, steps: st}
	return c.run(ctx)
}

// change is one Write that has its backup.
type change struct {
	editor    *Editor
	files     Files
	path      string
	old, next []byte
	backup    string
	steps     Steps
}

func (c *change) run(ctx context.Context) error {
	sum := host.Sum(sha256.Sum256(c.old))
	written := c.files.WriteFile(ctx, c.path, c.next, keepMode, &sum)
	if written != nil && !errors.Is(written, host.ErrNotDurable) {
		if errors.Is(written, ErrChanged) || !c.mayBeWritten(ctx) {
			return written
		}
		return c.undo(ctx, "write", written)
	}
	if err := c.steps.Check(ctx); err != nil {
		return c.undo(ctx, "check", err)
	}
	if err := c.steps.Reload(ctx); err != nil {
		return c.undo(ctx, "reload", err)
	}
	if err := c.steps.healthy(ctx); err != nil {
		return c.undo(ctx, "health check", err)
	}
	return written
}

// mayBeWritten looks after a failed write: the answer can have been lost on the way, not the write.
func (c *change) mayBeWritten(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookTime)
	defer cancel()
	now, err := c.files.ReadFile(ctx, c.path)
	return err != nil || bytes.Equal(now, c.next)
}

// undo brings the old file back. It must finish even when the person closed the page, so it drops the
// cancellation and has its own limit.
func (c *change) undo(ctx context.Context, step string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTime)
	defer cancel()
	note, err := c.restore(ctx)
	// Before the reload the tool never took the new file.
	if err == nil && (step == "reload" || step == "health check") {
		if err = c.steps.Reload(ctx); err == nil {
			err = c.steps.healthy(ctx)
		}
	}
	return &RollbackError{Step: step, Undone: err == nil, Backup: c.backup, Err: errors.Join(cause, note, err)}
}

// restore puts the old content in place. The note is what the person should know although it worked.
func (c *change) restore(ctx context.Context) (note, err error) {
	for range undoTries {
		now, err := c.files.ReadFile(ctx, c.path)
		if err != nil {
			return note, fmt.Errorf("look at the file: %w", err)
		}
		if bytes.Equal(now, c.old) {
			return note, nil
		}
		if !bytes.Equal(now, c.next) {
			// Somebody saved the file in between. Their text may not run, but it must not be lost.
			kept, err := c.editor.keep(c.path, now)
			if err != nil {
				return note, fmt.Errorf("keep what somebody else wrote meanwhile: %w", err)
			}
			note = errors.Join(note, fmt.Errorf("somebody else changed the file meanwhile, their text is kept in %s", kept))
		}
		sum := host.Sum(sha256.Sum256(now))
		err = c.files.WriteFile(ctx, c.path, c.old, keepMode, &sum)
		if errors.Is(err, host.ErrNotDurable) {
			return errors.Join(note, err), nil
		}
		if !errors.Is(err, ErrChanged) {
			return note, err
		}
	}
	return note, errors.New("somebody else keeps changing the file")
}

// healthy asks more than once, because a tool can accept a file and die a second later.
func (s Steps) healthy(ctx context.Context) error {
	for try := range healthTries {
		if try > 0 {
			select {
			case <-time.After(healthPause):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := s.Health(ctx); err != nil {
			return err
		}
	}
	return nil
}
