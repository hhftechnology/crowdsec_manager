// Package host describes one way to reach a machine: through Docker, directly or through a helper.
package host

import (
	"errors"
	"fmt"
	"time"
)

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
