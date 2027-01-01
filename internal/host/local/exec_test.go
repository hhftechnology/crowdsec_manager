package local_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestExecWithoutAProgram(t *testing.T) {
	h := newHost(t)
	for _, program := range []string{"csm-no-such-program", "/no/such/program"} {
		if err := h.Exec(t.Context(), "", []string{program}, nil, nil, nil); !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrNotFound", program, err)
		}
	}
	if err := h.Exec(t.Context(), "", nil, nil, nil, nil); err == nil {
		t.Error("an empty command was accepted")
	}
}

func TestExecKilledBySignal(t *testing.T) {
	err := newHost(t).Exec(t.Context(), "", []string{"sh", "-c", "kill -9 $$"}, nil, nil, nil)
	if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Code != 137 {
		t.Errorf("err = %v, want code 137, as Docker says it", err)
	}
}

// The command and what it started must both be gone, and input that never comes must not hold us.
func TestExecCancelStopsEverything(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stdin, never := io.Pipe()
	defer func() { _ = never.Close() }()
	out, in := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := newHost(t).Exec(ctx, "", []string{"sh", "-c", "sleep 300 & echo $! $$; wait"}, stdin, in, nil)
		_ = in.CloseWithError(err) // so a command that never ran does not leave us reading
		done <- err
	}()
	child, parent := readPIDs(t, out)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Exec waits for input that never comes")
	}
	waitGone(t, parent)
	waitGone(t, child)
}

func TestExecBrokenInput(t *testing.T) {
	broken := io.MultiReader(strings.NewReader("half"), errReader{os.ErrClosed})
	err := newHost(t).Exec(t.Context(), "", []string{"cat"}, broken, nil, nil)
	if !errors.Is(err, os.ErrClosed) {
		t.Errorf("err = %v, want the error of the input: the command got only half of it", err)
	}
}

// The error of a full or closed writer is not about the program.
func TestExecBrokenOutput(t *testing.T) {
	err := newHost(t).Exec(t.Context(), "", []string{"printf", "x"}, nil, errWriter{os.ErrNotExist}, nil)
	if !errors.Is(err, os.ErrNotExist) || errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want only the error of the writer", err)
	}
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// Something left in the background can keep the output open for ever.
func TestExecLeavesBackgroundOutput(t *testing.T) {
	var out bytes.Buffer
	err := newHost(t).Exec(t.Context(), "", []string{"sh", "-c", "sleep 300 & echo $!"}, nil, &out, nil)
	if !errors.Is(err, exec.ErrWaitDelay) {
		t.Errorf("err = %v, want ErrWaitDelay", err)
	}
	child, _ := readPIDs(t, strings.NewReader(out.String()+" 0\n"))
	waitGone(t, child)
}

// The first process is gone and only its background work holds the output when the context ends.
func TestExecCancelStopsBackground(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out, in := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := newHost(t).Exec(ctx, "", []string{"sh", "-c", "sleep 300 & echo $! $$"}, nil, in, nil)
		_ = in.CloseWithError(err)
		done <- err
	}()
	child, parent := readPIDs(t, out)
	waitReaped(t, parent)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	waitGone(t, child)
}

// The command took its four bytes and ended well, and then the rest of the input breaks with the
// context. It got only half of the input, so nil would be a lie.
func TestExecCancelledInput(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out, in := io.Pipe()
	pids := make(chan int, 1)
	go func() {
		_, pid := readPIDs(t, out)
		pids <- pid
		_, _ = io.Copy(io.Discard, out)
	}()
	stdin := io.MultiReader(strings.NewReader("half"), readFunc(func() error {
		waitReaped(t, <-pids)
		cancel()
		return errors.New("page closed")
	}))
	err := newHost(t).Exec(ctx, "", []string{"sh", "-c", "echo 1 $$; exec head -c 4"}, stdin, in, nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

type readFunc func() error

func (f readFunc) Read([]byte) (int, error) { return 0, f() }

func TestExecEnvironment(t *testing.T) {
	for name, value := range map[string]string{
		"CSM_SECRET": "x", "AWS_SECRET_ACCESS_KEY": "x", "HOME": "/home/x", "LC_TIME": "C", "https_proxy": "http://192.0.2.1", "NO_PROXY": "a=b",
	} {
		t.Setenv(name, value)
	}
	var out bytes.Buffer
	if err := newHost(t).Exec(t.Context(), "", []string{"env"}, nil, &out, nil); err != nil {
		t.Fatal(err)
	}
	got := "\n" + out.String()
	for _, want := range []string{"PATH=" + os.Getenv("PATH"), "HOME=/home/x", "LC_TIME=C", "https_proxy=http://192.0.2.1", "NO_PROXY=a=b"} {
		if !strings.Contains(got, "\n"+want+"\n") {
			t.Errorf("the command does not get %s", want)
		}
	}
	for _, secret := range []string{"CSM_SECRET", "AWS_SECRET_ACCESS_KEY"} {
		if strings.Contains(got, secret) {
			t.Errorf("the command gets %s", secret)
		}
	}
}
