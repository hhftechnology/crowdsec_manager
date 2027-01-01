package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// A container or this machine, as the other packages reach it, can run cscli.
var _ Execer = host.Target{}

func TestCscliReportsTheReason(t *testing.T) {
	c := NewCscli(execFunc(func(_ context.Context, _ []string, _ io.Reader, _, e io.Writer) error {
		_, _ = io.WriteString(e, strings.Repeat("noise\n", 5000)+"Error: unknown allowlist\n")
		return errors.New("exit status 1")
	}), time.Second)
	err := c.Run(t.Context(), nil, func(r io.Reader) error { _, err := io.ReadAll(r); return err }, "allowlists", "add", "x")
	if ce, ok := errors.AsType[*CommandError](err); !ok || ce.Message != "unknown allowlist" {
		t.Errorf("error = %v", err)
	}
}

func TestCscliTimesOutAndRunsOneAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		running, most := 0, 0
		c := NewCscli(execFunc(func(ctx context.Context, _ []string, _ io.Reader, _, _ io.Writer) error {
			running++
			most = max(most, running)
			defer func() { running-- }()
			<-ctx.Done()
			return ctx.Err()
		}), 10*time.Second)
		start := time.Now()
		errs := make(chan error)
		for range 3 {
			go func() { errs <- c.Run(t.Context(), nil, func(io.Reader) error { return nil }, "metrics") }()
		}
		for range 3 {
			if err := <-errs; !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error = %v, want a timeout", err)
			}
		}
		if most != 1 || time.Since(start) != 30*time.Second {
			t.Errorf("%d at once, took %v", most, time.Since(start))
		}
	})
}

// cscli answers as a command that prints this and ends with this error.
func cscli(stdout, stderr string, end error) *Cscli {
	return NewCscli(execFunc(func(_ context.Context, _ []string, _ io.Reader, out, e io.Writer) error {
		_, _ = io.WriteString(e, stderr)
		if _, err := io.WriteString(out, stdout); err != nil && end == nil {
			return err
		}
		return end
	}), time.Second)
}

func TestCscliReason(t *testing.T) {
	failed := &host.ExitError{Code: 1}
	const logged = "level=error msg=\"4 retries left\"\n"
	for name, tc := range map[string]struct {
		stderr string
		err    error
		want   string
	}{
		"its own line":        {logged + "Error: cscli decisions list: no connection\n", failed, "no connection"},
		"something follows":   {"Error: cscli decisions list: no connection\n" + logged, failed, "no connection"},
		"only a log":          {logged, failed, `level=error msg="4 retries left"`},
		"nothing":             {"", failed, "command ended with code 1"},
		"only the host knows": {"", &host.ExitError{Code: 1, Stderr: "Error: cscli decisions list: no connection\n"}, "no connection"},
		"not started":         {"", host.ErrNotFound, "not found"},
		"over two lines":      {logged + "Error: cscli decisions list: allowlist 'a\nb' not found\n" + logged, failed, "allowlist 'a\nb' not found"},
	} {
		t.Run(name, func(t *testing.T) {
			err := cscli("", tc.stderr, tc.err).Run(t.Context(), nil, discard, "decisions", "list", "-o", "raw")
			ce, ok := errors.AsType[*CommandError](err)
			if !ok || ce.Message != tc.want || ce.Error() != "cscli decisions list: "+tc.want || !errors.Is(ce.Err, tc.err) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// A failed command often prints its help where the list should be. What it says itself is the better reason.
func TestCscliReasonBeforeUnreadableOutput(t *testing.T) {
	strange := errors.New("this is no list")
	err := cscli("Usage:\n", "Error: unknown flag\n", &host.ExitError{Code: 1}).Run(t.Context(), nil,
		func(io.Reader) error { return strange }, "decisions", "list")
	if ce, ok := errors.AsType[*CommandError](err); !ok || ce.Message != "unknown flag" || !errors.Is(err, strange) {
		t.Errorf("error = %v", err)
	}
	if err := cscli("Usage:\n", "", nil).Run(t.Context(), nil, func(io.Reader) error { return strange }, "x"); !errors.Is(err, strange) {
		t.Errorf("error = %v, want that of read", err)
	}
}

// Without the reason the connection to the host ended with, read has only half an answer to complain about.
func TestCscliReasonIsTheHost(t *testing.T) {
	read := func(r io.Reader) error {
		_, err := io.ReadAll(r)
		return fmt.Errorf("read list: %w", err)
	}
	err := cscli("half", "", io.ErrUnexpectedEOF).Run(t.Context(), nil, read, "decisions", "list")
	if ce, ok := errors.AsType[*CommandError](err); !ok || !errors.Is(ce.Err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %#v, want a CommandError", err)
	}
}

// When read gives up, a command that would go on for long is stopped and not waited for.
func TestCscliStopsWhenReadFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCscli(execFunc(func(ctx context.Context, _ []string, _ io.Reader, _, _ io.Writer) error {
			<-ctx.Done()
			return ctx.Err()
		}), time.Minute)
		start := time.Now()
		err := c.Run(t.Context(), nil, func(io.Reader) error { return errDisk }, "decisions", "list")
		if !errors.Is(err, errDisk) || time.Since(start) != 0 {
			t.Errorf("error = %v after %v, want that of read at once", err, time.Since(start))
		}
	})
}

// The error output can be endless, and can arrive in any way that a writer allows.
func TestCscliKeepsOnlyTheEndOfTheErrorOutput(t *testing.T) {
	for name, send := range map[string]func(io.Writer, string){
		"written": func(w io.Writer, s string) { _, _ = w.Write([]byte(s)) },
		"copied":  func(w io.Writer, s string) { _, _ = io.Copy(w, io.LimitReader(strings.NewReader(s), int64(len(s)))) },
	} {
		c := NewCscli(execFunc(func(_ context.Context, _ []string, _ io.Reader, _, e io.Writer) error {
			send(e, strings.Repeat("x", 100_000)+"end")
			return &host.ExitError{Code: 1}
		}), time.Second)
		err := c.Run(t.Context(), nil, discard, "version")
		if ce, ok := errors.AsType[*CommandError](err); !ok || len(ce.Message) != 4<<10 || !strings.HasSuffix(ce.Message, "xend") {
			t.Errorf("%s: kept %d bytes, want 4096", name, len(ce.Message))
		}
	}
}

func TestCscliWaitsNoLongerThanTheCaller(t *testing.T) {
	c := cscli("", "", nil)
	c.busy <- struct{}{} // another command runs
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Run(ctx, nil, discard, "version"); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
}
