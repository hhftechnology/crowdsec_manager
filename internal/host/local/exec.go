package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	// waitDelay is how long we wait after a command ended: for output that something it left in the
	// background still holds open, and for a Read of its input that is still running.
	waitDelay = 2 * time.Second
	maxStderr = 4 << 10
)

// command makes a command whose process group is killed when ctx ends.
func command(ctx context.Context, argv ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // running the caller's argument list is the job; there is no shell
	cmd.Env = environment()
	cmd.WaitDelay = waitDelay
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd
}

// environment leaves out what a command has no business knowing, such as our own secrets.
func environment() []string {
	env := []string{} // nil would mean all of it
	for _, pair := range os.Environ() {
		name, _, _ := strings.Cut(pair, "=")
		switch strings.ToUpper(name) {
		case "PATH", "HOME", "LANG", "TZ", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			env = append(env, pair)
		default:
			if strings.HasPrefix(name, "LC_") {
				env = append(env, pair)
			}
		}
	}
	return env
}

// wait waits for cmd and kills what it left behind, if that is in the way or no longer wanted.
// If nothing is left of the group, the system may give its number to another one in the up to 2
// seconds before the kill. We accept that, because it is very unlikely.
func wait(ctx context.Context, cmd *exec.Cmd) error {
	err := cmd.Wait()
	if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // mostly there is nobody left
	}
	return err
}

func run(ctx context.Context, cmd *exec.Cmd, stdin io.Reader, stdout, stderr io.Writer) error {
	var out outputs
	end := &tail{}
	cmd.Stderr = end
	if stdout != nil {
		cmd.Stdout = &output{&out, stdout}
	}
	if stderr != nil {
		cmd.Stderr = io.MultiWriter(end, &output{&out, stderr})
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
	fed := make(chan error, 1)
	if stdin != nil {
		go func() { fed <- feed(in, stdin) }()
	} else {
		fed <- nil
	}
	err := wait(ctx, cmd)
	var readErr error
	select {
	case readErr = <-fed:
	case <-time.After(waitDelay): // the Read hangs, and nothing can stop it
	}
	switch {
	case ctx.Err() != nil && (err != nil || readErr != nil || out.err != nil):
		return fmt.Errorf("run a command: %w", ctx.Err())
	case out.err != nil:
		return fmt.Errorf("pass on the output of a command: %w", out.err)
	case readErr != nil:
		return fmt.Errorf("read the input of a command: %w", readErr)
	}
	return failure(ctx, err, end)
}

// feed copies stdin and then closes in. It returns only an error of stdin: the command got half of its
// input then. That a command stops reading is fine.
func feed(in io.WriteCloser, stdin io.Reader) error {
	src := &source{Reader: stdin}
	_, _ = io.Copy(in, src)
	_ = in.Close()
	return src.err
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

// outputs lets one writer take both outputs, which arrive at the same time. It remembers the first
// error of a writer, because the command then ends with an error of its own.
type outputs struct {
	mu  sync.Mutex
	err error
}

type output struct {
	*outputs
	w io.Writer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n, err := o.w.Write(p)
	if err != nil && o.err == nil {
		o.err = err
	}
	return n, err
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
