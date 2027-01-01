package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	// waitDelay is how long output may stay open after a command ended, for example because
	// something it left in the background still holds it.
	waitDelay = 2 * time.Second
	maxStderr = 4 << 10
)

// command makes a command that is killed with everything it started when ctx ends.
func command(ctx context.Context, argv ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // running the caller's argument list is the job; there is no shell
	cmd.WaitDelay = waitDelay
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd
}

func run(ctx context.Context, cmd *exec.Cmd, stdin io.Reader, stdout, stderr io.Writer) error {
	var mu sync.Mutex
	end := &tail{}
	cmd.Stderr = end
	if stdout != nil {
		cmd.Stdout = &locked{&mu, stdout}
	}
	if stderr != nil {
		cmd.Stderr = io.MultiWriter(end, &locked{&mu, stderr})
	}
	// os/exec would wait for its own copy of stdin, also when the command is long gone.
	var in io.WriteCloser
	if stdin != nil {
		var err error
		if in, err = cmd.StdinPipe(); err != nil {
			return fmt.Errorf("run a command: %w", err)
		}
	}
	if err := cmd.Start(); err != nil {
		return notStarted(err)
	}
	broken := make(chan error, 1)
	if stdin != nil {
		go feed(in, stdin, broken)
	}
	err := cmd.Wait()
	select {
	case readErr := <-broken:
		if ctx.Err() == nil {
			return fmt.Errorf("read the input of a command: %w", readErr)
		}
	default:
	}
	return failure(ctx, err, end)
}

// feed copies stdin and then closes in. An error of stdin is reported before the command can see the
// end of its input, so half an input is never taken for all of it. That a command stops reading is fine.
func feed(in io.WriteCloser, stdin io.Reader, broken chan<- error) {
	src := &source{Reader: stdin}
	_, _ = io.Copy(in, src)
	if src.err != nil {
		broken <- src.err
	}
	_ = in.Close()
}

// source remembers why reading failed, to tell it from a failure to write.
type source struct {
	io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

func notStarted(err error) error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("run a command: the program is %w", host.ErrNotFound)
	}
	return fmt.Errorf("run a command: %w", err)
}

// failure turns how a command ended into the ones of package host.
func failure(ctx context.Context, err error, stderr *tail) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("run a command: %w", ctx.Err())
	}
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return fmt.Errorf("run a command: %w", err)
	}
	code := exit.ExitCode()
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		code = 128 + int(status.Signal()) // what Docker and shells say
	}
	return &host.ExitError{Code: code, Stderr: string(stderr.last)}
}

// locked lets one writer take both outputs, which arrive at the same time.
type locked struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *locked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// tail keeps the last 4 KB written to it.
type tail struct{ last []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.last = append(t.last, p...)
	if over := len(t.last) - maxStderr; over > 0 {
		t.last = append(t.last[:0], t.last[over:]...)
	}
	return len(p), nil
}
