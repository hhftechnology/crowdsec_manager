// Package host describes one way to reach a machine: through Docker, directly or through a helper.
package host

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// Host runs commands and reads and writes files on one machine.
// What target names depends on the host: a container, or a systemd unit. It comes from the configured
// services, never from the text of a request. hosttest.Run holds every host to the same behaviour.
//
// A missing target is ErrNotFound where the host needs it and can tell: commands and files of this
// machine belong to no unit, and the log of an unknown unit is empty. When ctx ends before a method is
// done, it returns the error of ctx.
type Host interface {
	// Exec runs argv without a shell. A nil stdin is empty input; output for a nil writer is dropped.
	// A code other than 0 is an *ExitError, unless stdin or a writer failed: then it is their error.
	//
	// When ctx ends, Exec stops the command if it can. Docker has no way to do that, so there it may
	// go on after Exec returned.
	//
	// Exec is done with stdin and the writers when it returns, and waits for a call that is still
	// running. Only a Read that hangs is left behind after a few seconds, so give it a reader that ends
	// with ctx. A Write that hangs holds Exec, also after ctx ended.
	Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
	// ReadFile reads a file of at most 4 MB. A larger one is ErrTooLarge, a missing one ErrNotFound and
	// one the host may not touch ErrNotAllowed.
	ReadFile(ctx context.Context, target, path string) ([]byte, error)
	// WriteFile replaces the file whole or leaves the old one as it was. The errors are those of
	// ReadFile, where ErrNotFound means the folder. After ErrNotDurable the new file is in place.
	//
	// seen is the SHA-256 of the content the caller last saw there. If the file now holds something
	// else or is gone, or if something that is no file has its name, nothing is written and the error is
	// ErrChanged. The zero Sum says that there was nothing of that name, not even a link that leads
	// nowhere. nil writes without a look. The look comes right before the new file takes its
	// place; each host says what can still happen in between.
	//
	// A mode without permission bits, such as 0, keeps those of the old file; a new file needs some.
	// The bits setuid, setgid and sticky are never set, whether they come with mode or from the old
	// file: they would give the rights of its owner to a text that the owner never saw. The system
	// itself takes them away in the same way when somebody writes to a file.
	WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode, seen *Sum) error
	// Service does a and then says how the target is doing, so a restart that ended badly shows.
	// A name the host does not accept is ErrNotAllowed. Then, and for an unknown action, nothing is run.
	Service(ctx context.Context, target string, a Action) (Status, error)
	// Logs streams what the target logged from since on. The caller closes
	// the stream, also after its Read returned an error.
	Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error)
}

// Sum is the SHA-256 of what a file holds. The zero Sum stands for a file that does not exist.
type Sum [sha256.Size]byte

// Target is one container or unit on one host.
type Target struct {
	Host Host
	Name string
}

// Exec runs argv there. With it a Target is what the crowdsec package needs to run cscli.
func (t Target) Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return t.Host.Exec(ctx, t.Name, argv, stdin, stdout, stderr)
}

// ReadFile reads a file there.
func (t Target) ReadFile(ctx context.Context, path string) ([]byte, error) {
	return t.Host.ReadFile(ctx, t.Name, path)
}

// WriteFile replaces a file there.
func (t Target) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode, seen *Sum) error {
	return t.Host.WriteFile(ctx, t.Name, path, data, mode, seen)
}

// Errors a caller can react to. Read them with errors.Is.
var (
	ErrNotFound   = errors.New("not found")
	ErrTooLarge   = errors.New("file is larger than 4 MB")
	ErrNotAllowed = errors.New("not allowed")
	// ErrChanged comes from WriteFile when the file is not as the caller last saw it. Nothing was written.
	ErrChanged = errors.New("the file was changed meanwhile")
	// ErrNotDurable comes from WriteFile when the new file is in place but may not survive a power cut.
	ErrNotDurable = errors.New("written, but a power cut may undo it")
)

// ExitError is a command that ran and ended with a code other than 0.
type ExitError struct {
	Code   int
	Stderr string // the last 4 KB; can hold secrets, so Error leaves it out
}

func (e *ExitError) Error() string { return fmt.Sprintf("command ended with code %d", e.Code) }

// Action is what Service can do with a container or unit.
type Action string

// The actions of Service.
const (
	ActionStatus  Action = "status"
	ActionReload  Action = "reload"
	ActionRestart Action = "restart"
)

// Status says whether a container or unit runs, and since when.
type Status struct {
	Running bool
	Since   time.Time
}
