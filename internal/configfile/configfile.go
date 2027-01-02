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
	changeTime  = 10 * time.Minute // for the way forward
	undoTime    = 5 * time.Minute  // and for the way back; then the site is free again
	undoTries   = 3
	undoPause   = 2 * time.Second
	lookTime    = 30 * time.Second
	keepMode    = fs.FileMode(0)
)

// ErrChanged means somebody else changed the file after the person opened it. Nothing was written.
var ErrChanged = host.ErrChanged

// ErrReplaced means somebody else changed the file after we wrote it. Their text is in place, and the
// tool was healthy, but nobody can say with which text.
var ErrReplaced = errors.New("somebody else changed the file right after it was written")

// Files reads and writes on one machine. The methods do what those of host.Host promise.
type Files interface {
	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode, seen *host.Sum) error
}

// File is one file of a site.
type File struct {
	Files  Files
	Target string // the container or unit it belongs to; two of them can have the same path
	Path   string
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
	Step   string // "write", "check", "reload", "health check" or "last look"
	Undone bool   // the old file is in its place, and the tool runs with it
	Backup string // where the old content is kept
	Err    error
}

func (e *RollbackError) Error() string {
	if e.Undone {
		return fmt.Sprintf("%s failed, so the old file is active again: %v", e.Step, e.Err)
	}
	return fmt.Sprintf("%s failed, and going back to the old file failed too; its content is kept in %q: %v", e.Step, e.Backup, e.Err)
}

func (e *RollbackError) Unwrap() error { return e.Err }

// Version names the content of a file. The API sends it with the file and expects it back on save.
func Version(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Write replaces the file with next, if it still has the version seen. It waits while another change
// of the same site runs. Owner and mode stay. The file must exist.
//
//   - nil: the new file is active.
//   - host.ErrNotDurable without a *RollbackError: the same, but a power cut may undo it.
//   - *RollbackError: a step failed, or ctx ended before the last one was done. Undone says how the
//     way back went. It goes on without ctx.
//   - ErrReplaced without a *RollbackError: somebody else was quicker than the end of this change.
//   - Any other error, such as ErrChanged: nothing was changed. One thing is left: if the host could
//     not say whether it wrote, and it does so only after we looked, the new file is there untested.
func (e *Editor) Write(ctx context.Context, f File, seen string, next []byte, st Steps) error {
	if st.Check == nil || st.Reload == nil || st.Health == nil {
		return errors.New("a step is missing, so the change could not be tested")
	}
	if err := e.lock.take(ctx); err != nil {
		return fmt.Errorf("wait for another change of this site: %w", err)
	}
	defer e.lock.give()
	ctx, cancel := context.WithTimeout(ctx, changeTime)
	defer cancel()

	old, err := f.Files.ReadFile(ctx, f.Path)
	if err != nil {
		return err
	}
	if Version(old) != seen {
		return ErrChanged
	}
	backup, err := e.backUp(f, old)
	if err != nil {
		return fmt.Errorf("back up before writing: %w", err)
	}
	c := &change{editor: e, file: f, old: old, next: next, backup: backup, steps: st}
	return c.run(ctx)
}

// change is one Write that has its backup.
type change struct {
	editor    *Editor
	file      File
	old, next []byte
	backup    string
	steps     Steps
}

func (c *change) run(ctx context.Context) error {
	written := c.write(ctx, c.next, c.old)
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
	if err := c.stillHolds(ctx, c.next); errors.Is(err, ErrReplaced) {
		return err
	} else if err != nil {
		return c.undo(ctx, "last look", err)
	}
	return written
}

// write replaces seen with data.
func (c *change) write(ctx context.Context, data, seen []byte) error {
	sum := host.Sum(sha256.Sum256(seen))
	return c.file.Files.WriteFile(ctx, c.file.Path, data, keepMode, &sum)
}

// stillHolds makes sure that the steps before it were about data and not about the text of somebody else.
func (c *change) stillHolds(ctx context.Context, data []byte) error {
	now, err := c.file.Files.ReadFile(ctx, c.file.Path)
	if err == nil && !bytes.Equal(now, data) {
		err = ErrReplaced
	}
	return err
}

// mayBeWritten looks after a failed write: the answer can have been lost on the way, not the write.
func (c *change) mayBeWritten(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookTime)
	defer cancel()
	now, err := c.file.Files.ReadFile(ctx, c.file.Path)
	return err != nil || bytes.Equal(now, c.next)
}

// undo brings the old file back. It must finish even when the person closed the page, so it drops the
// cancellation and has its own limit.
func (c *change) undo(ctx context.Context, step string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTime)
	defer cancel()
	note, err := c.restore(ctx)
	// Before the reload the tool never took the new file.
	if err == nil && step != "write" && step != "check" {
		err = c.loadOld(ctx)
	}
	return &RollbackError{Step: step, Undone: err == nil, Backup: c.backup, Err: errors.Join(cause, note, err)}
}

func (c *change) loadOld(ctx context.Context) error {
	if err := c.steps.Reload(ctx); err != nil {
		return err
	}
	if err := c.steps.healthy(ctx); err != nil {
		return err
	}
	return c.stillHolds(ctx, c.old)
}

// restore puts the old content in place. It tries more than once, because a short break in the line
// must not leave the broken file there. The note is what the person should know although it worked.
func (c *change) restore(ctx context.Context) (note, err error) {
	for try := range undoTries {
		if try > 0 && !pause(ctx, undoPause) {
			break
		}
		var more error
		more, err = c.restoreOnce(ctx)
		note = errors.Join(note, more)
		if err == nil {
			break
		}
	}
	return note, err
}

func (c *change) restoreOnce(ctx context.Context) (note, err error) {
	now, err := c.file.Files.ReadFile(ctx, c.file.Path)
	if err != nil {
		return nil, fmt.Errorf("look at the file: %w", err)
	}
	if bytes.Equal(now, c.old) {
		return nil, nil
	}
	if !bytes.Equal(now, c.next) {
		// Somebody saved the file in between. Their text may not run, but it must not be lost.
		kept, err := c.editor.keep(c.file, now)
		if err != nil {
			return nil, fmt.Errorf("keep what somebody else wrote meanwhile: %w", err)
		}
		note = fmt.Errorf("somebody else changed the file meanwhile, their text is kept in %q", kept)
	}
	err = c.write(ctx, c.old, now)
	if errors.Is(err, host.ErrNotDurable) {
		return errors.Join(note, err), nil
	}
	return note, err
}

// healthy asks more than once, because a tool can accept a file and die a second later.
func (s Steps) healthy(ctx context.Context) error {
	for try := range healthTries {
		if try > 0 && !pause(ctx, healthPause) {
			return ctx.Err()
		}
		if err := s.Health(ctx); err != nil {
			return err
		}
	}
	return nil
}

// pause says whether ctx lasted that long.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}
