// Package host describes one way to reach a machine: through Docker, directly or through a helper.
package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// Host runs commands and reads and writes files on one machine.
// What target names depends on the host: a container, or a systemd unit.
// hosttest.Run holds every host to the same behaviour.
type Host interface {
	// Exec runs argv without a shell. A nil stdin is empty input; output for a nil writer is dropped.
	// A code other than 0 is an *ExitError.
	Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
	// ReadFile reads a file of at most 4 MB; a larger one is ErrTooLarge.
	ReadFile(ctx context.Context, target, path string) ([]byte, error)
	// WriteFile replaces the file whole or leaves the old one as it was.
	WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode) error
	// Service does a and then says how the target is doing, so a restart that ended badly shows.
	Service(ctx context.Context, target string, a Action) (Status, error)
	// Logs streams what the target logged from since on. The caller closes it, also after an error.
	Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error)
}

// Target is one container or unit on one host.
type Target struct {
	Host Host
	Name string
}

// Exec runs argv there. With it a Target is what the crowdsec package needs to run cscli.
func (t Target) Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return t.Host.Exec(ctx, t.Name, argv, stdin, stdout, stderr)
}

// Errors a caller can react to. Read them with errors.Is.
var (
	ErrNotFound   = errors.New("not found")
	ErrTooLarge   = errors.New("file is larger than 4 MB")
	ErrNotAllowed = errors.New("not allowed")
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
