package helper_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// shell is a helper on this machine with the commands of hosttest.
func shell(t *testing.T) (*http.ClientConn, *wire) {
	t.Helper()
	return connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{{Name: "edge", In: agent.InSystem, Commands: tools()}}}, nil, machine(t)))
}

// gone reports whether a process has ended. A zombie counts: who collects it is the system's business.
func gone(pid int) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err != nil || errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || strings.Contains(string(stat), ") Z ")
}

func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	end := time.After(limit)
	for !ok() {
		select {
		case <-tick.C:
		case <-end:
			t.Fatalf("still waiting after %v: %s", limit, what)
		}
	}
}

// running starts a command with a child, both endless, and returns them with the error that comes at the end.
func running(ctx context.Context, t *testing.T, h host.Host) (parent, child int, ended <-chan error) {
	t.Helper()
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := h.Exec(ctx, "edge", []string{"sh", "-c", "sleep 600 & echo $$ $!; wait"}, nil, w, nil)
		_ = w.Close()
		done <- err
	}()
	if _, err := fmt.Fscan(bufio.NewReader(r), &parent, &child); err != nil {
		t.Fatalf("read process numbers: %v, %v", err, <-done)
	}
	return parent, child, done
}

func TestCancelKillsTheCommand(t *testing.T) {
	c, _ := shell(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	parent, child, ended := running(ctx, t, helper.NewHost(c))
	if gone(parent) || gone(child) {
		t.Fatal("the command does not run")
	}
	cancel()
	if err := within(t, time.Second, "Exec returns", ended); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	eventually(t, time.Second, "both processes end", func() bool { return gone(parent) && gone(child) })
}

// A line that breaks ends everything with an error, and leaves nothing running there.
func TestBrokenLine(t *testing.T) {
	c, w := shell(t)
	h := helper.NewHost(c)
	parent, child, ended := running(t.Context(), t, h)
	_ = w.Close()
	if err := within(t, 5*time.Second, "Exec returns", ended); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want that the line broke", err)
	}
	eventually(t, 5*time.Second, "both processes end", func() bool { return gone(parent) && gone(child) })
	for method, err := range each(t.Context(), h, "edge") {
		if err == nil || errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s over a broken line: %v", method, err)
		}
	}
}

// A line that goes silent is noticed by the link. Here it only has to end as an error.
func TestSilentLine(t *testing.T) {
	c, w := shell(t)
	_, _, ended := running(t.Context(), t, helper.NewHost(c))
	w.silent.Store(true)
	if err := within(t, 10*time.Second, "Exec returns", ended); err == nil {
		t.Error("no error")
	}
}

// Half an input is not a whole one: the command must not go on with it as if that were all.
func TestBrokenInput(t *testing.T) {
	c, _ := shell(t)
	broken := errors.New("disk gone")
	var out strings.Builder
	in := io.MultiReader(strings.NewReader("half"), errorReader{broken})
	err := helper.NewHost(c).Exec(t.Context(), "edge", []string{"cat"}, in, &out, nil)
	if !errors.Is(err, broken) {
		t.Errorf("err = %v, want that of the input", err)
	}
}

type errorReader struct{ err error }

func (e errorReader) Read([]byte) (int, error) { return 0, e.err }

// A Read that hangs is left behind, whether the command ended or the caller left.
func TestInputThatHangs(t *testing.T) {
	c, _ := shell(t)
	h := helper.NewHost(c)
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	done := make(chan error, 1)
	go func() { done <- h.Exec(t.Context(), "edge", []string{"true"}, r, nil, nil) }()
	if err := within(t, 5*time.Second, "Exec returns", done); err != nil {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	out := make(chan struct{}, 1)
	go func() {
		done <- h.Exec(ctx, "edge", []string{"sh", "-c", "echo begun; cat"}, r, signal(out), nil)
	}()
	within(t, 5*time.Second, "the command begins", out)
	cancel()
	if err := within(t, time.Second, "Exec returns", done); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

type signal chan struct{}

func (s signal) Write(p []byte) (int, error) { s <- struct{}{}; return len(p), nil }

type lazyWriter struct{}

func (lazyWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriterThatTakesLess(t *testing.T) {
	c, _ := shell(t)
	err := helper.NewHost(c).Exec(t.Context(), "edge", []string{"printf", "text"}, nil, lazyWriter{}, nil)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("err = %v", err)
	}
}

func TestFollowedLog(t *testing.T) {
	r, w := io.Pipe()
	c, _ := connect(t, agent.Handler("v3", boxed(), &logHost{log: r}, nil))
	h := helper.NewHost(c)
	log, err := h.Logs(t.Context(), "edge", time.Time{}, true)
	if err != nil {
		t.Fatal(err) // it must begin although there is no line yet
	}
	if n, err := log.Read(nil); n != 0 || err != nil {
		t.Errorf("an empty read: %d, %v", n, err)
	}
	for _, line := range []string{"first", "second"} {
		go func() { _, _ = io.WriteString(w, line) }()
		got := make([]byte, 3) // smaller than a line
		if _, err := io.ReadFull(log, got); err != nil || string(got) != line[:3] {
			t.Errorf("got %q, %v", got, err)
		}
		if _, err := io.ReadFull(log, make([]byte, len(line)-3)); err != nil {
			t.Error(err)
		}
	}
	done := make(chan error, 1)
	go func() { _, err := log.Read(make([]byte, 1)); done <- err }()
	if err := log.Close(); err != nil {
		t.Error(err)
	}
	if err := within(t, 5*time.Second, "the Read ends", done); !errors.Is(err, os.ErrClosed) {
		t.Errorf("a Read while closing: %v", err)
	}
	// The helper closes its side too: nobody takes what the service writes now.
	wrote := make(chan error, 1)
	go func() {
		for {
			if _, err := io.WriteString(w, "x"); err != nil {
				wrote <- err
				return
			}
		}
	}()
	if err := within(t, 5*time.Second, "the helper closes the log", wrote); err == nil {
		t.Error("no error")
	}
}

// logHost has one log, and ends it with ctx as a host does.
type logHost struct {
	fakeHost
	log *io.PipeReader
}

func (l *logHost) Logs(ctx context.Context, _ string, _ time.Time, _ bool) (io.ReadCloser, error) {
	context.AfterFunc(ctx, func() { _ = l.log.CloseWithError(ctx.Err()) })
	return l.log, nil
}

// A log whose line broke must not look finished.
func TestBrokenLog(t *testing.T) {
	r, w := io.Pipe()
	c, line := connect(t, agent.Handler("v3", boxed(), &logHost{log: r}, nil))
	log, err := helper.NewHost(c).Logs(t.Context(), "edge", time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if _, err := io.WriteString(w, "a line"); err != nil {
		t.Fatal(err)
	}
	_ = line.Close()
	if got, err := io.ReadAll(log); err == nil {
		t.Errorf("the log ended well with %q", got)
	}
}

func heap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// 1 GB of output that nobody takes. It must wait in the command, not in the memory of the helper.
func TestHugeOutput(t *testing.T) {
	c, _ := shell(t)
	h := helper.NewHost(c)
	if err := h.Exec(t.Context(), "edge", []string{"true"}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	before := heap()
	packed, err := link.PackArgs([]string{"head", "-c", "1000000000", "/dev/zero"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://helper/exec/edge", strings.NewReader(string(packed)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = res.Body.Close() }()

	var most int64
	for range 20 {
		<-time.After(50 * time.Millisecond) // it gets every chance to pile up
		most = max(most, heap()-before)
		var out strings.Builder
		began := time.Now()
		if err := h.Exec(t.Context(), "edge", []string{"printf", "hi"}, nil, &out, nil); err != nil || out.String() != "hi" {
			t.Fatalf("another request: %q, %v", out.String(), err)
		}
		if d := time.Since(began); d > time.Second {
			t.Errorf("another request took %v", d)
		}
	}
	t.Logf("both ends together use at most %.1f MB more", float64(most)/(1<<20))
	if most > 15<<20 {
		t.Errorf("%d MB in use", most>>20)
	}
}
