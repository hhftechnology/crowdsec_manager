package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Execer starts a program where CrowdSec runs: in its container, on this machine or through a helper.
// Arguments are a list and never pass through a shell. host.Target is one.
type Execer interface {
	Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
}

// Cscli runs one command at a time per site, so the manager never piles load on CrowdSec.
type Cscli struct {
	Host    Execer
	Timeout time.Duration // ends every command; for a shorter limit, give ctx one
	busy    chan struct{}
}

// NewCscli returns a runner for one site.
func NewCscli(h Execer, timeout time.Duration) *Cscli {
	return &Cscli{Host: h, Timeout: timeout, busy: make(chan struct{}, 1)}
}

// CommandError explains a failed command. Message is safe to show to an admin.
type CommandError struct {
	Command string
	Message string
	Err     error
}

func (e *CommandError) Error() string { return fmt.Sprintf("cscli %s: %s", e.Command, e.Message) }
func (e *CommandError) Unwrap() error { return e.Err }

// Run executes cscli and hands its output to read while the command is still running.
// If read returns early, the command is stopped.
func (c *Cscli) Run(ctx context.Context, stdin io.Reader, read func(io.Reader) error, args ...string) error {
	select {
	case c.busy <- struct{}{}:
		defer func() { <-c.busy }()
	case <-ctx.Done():
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	pr, pw := io.Pipe()
	errText := &tail{max: 4 << 10}
	done := make(chan error, 1)
	go func() {
		err := c.Host.Exec(ctx, append([]string{"cscli"}, args...), stdin, pw, errText)
		_ = pw.CloseWithError(err) // always nil; a nil err becomes io.EOF
		done <- err
	}()
	readErr := read(pr)
	if readErr == nil {
		_, readErr = io.Copy(io.Discard, pr) // let the command finish
	}
	if readErr != nil {
		cancel()
		_ = pr.CloseWithError(readErr) // always nil
	}
	err := <-done
	if err == nil {
		return readErr
	}
	command := strings.Join(args[:min(2, len(args))], " ")
	if exit, ok := errors.AsType[*host.ExitError](err); ok && !errors.Is(readErr, err) {
		// It failed by itself. That says more than read, which stumbled over what it printed.
		return &CommandError{Command: command, Message: reason(command, errText.String(), exit), Err: errors.Join(err, readErr)}
	}
	if readErr == nil || errors.Is(readErr, err) {
		return &CommandError{Command: command, Message: reason(command, errText.String(), err), Err: err}
	}
	return readErr
}

// reason finds the line that tells an admin what went wrong: "Error: cscli allowlists add: allowlist 'x' not found".
// Lines of the log can stand before it. Without any text it is the error itself.
func reason(command, stderr string, err error) string {
	if exit, ok := errors.AsType[*host.ExitError](err); ok && strings.TrimSpace(stderr) == "" {
		stderr = exit.Stderr
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for _, line := range slices.Backward(lines) {
		if text, ok := strings.CutPrefix(line, "Error: "); ok {
			return strings.TrimSpace(strings.TrimPrefix(text, "cscli "+command+": "))
		}
	}
	if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
		return last
	}
	return err.Error()
}

// tail keeps the last max bytes, so a chatty command cannot use up memory.
type tail struct {
	bytes.Buffer
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	n := len(p)
	t.Buffer.Write(p)
	if extra := t.Len() - t.max; extra > 0 {
		t.Next(extra)
	}
	return n, nil
}
