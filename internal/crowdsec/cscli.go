package crowdsec

import (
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
// When read returns an error, the command is stopped. What read leaves without an error is thrown away.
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
	failed := &CommandError{Command: command, Message: reason(command, string(errText.kept), err), Err: err}
	if readErr != nil && !errors.Is(readErr, err) {
		// read failed with an error of its own. When the command failed by itself too, that says more.
		if _, ended := errors.AsType[*host.ExitError](err); !ended {
			return readErr
		}
		failed.Err = errors.Join(err, readErr)
	}
	return failed
}

// reason finds the text that tells an admin what went wrong: "Error: cscli allowlists add: allowlist 'x' not found".
// Lines of the log can stand before it. Without any text it is the error itself.
func reason(command, stderr string, err error) string {
	if exit, ok := errors.AsType[*host.ExitError](err); ok && strings.TrimSpace(stderr) == "" {
		stderr = exit.Stderr
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	isLog := func(line string) bool { return strings.HasPrefix(line, "level=") }
	if i := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, "Error: ") }); i >= 0 {
		// A name in the text can have a line break, so it goes on until the log does.
		text := lines[i:]
		if end := slices.IndexFunc(text, isLog); end > 0 {
			text = text[:end]
		}
		said := strings.TrimPrefix(strings.Join(text, "\n"), "Error: ")
		return strings.TrimSpace(strings.TrimPrefix(said, "cscli "+command+": "))
	}
	if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
		return last
	}
	return err.Error()
}

// tail keeps the last max bytes, so a chatty command cannot use up memory.
type tail struct {
	kept []byte
	max  int
}

func (t *tail) Write(p []byte) (int, error) {
	t.kept = append(t.kept, p[max(0, len(p)-t.max):]...)
	t.kept = append(t.kept[:0], t.kept[max(0, len(t.kept)-t.max):]...)
	return len(p), nil
}
