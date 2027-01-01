package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// inMemory gives a client whose network lives inside a synctest bubble.
func inMemory(t *testing.T, h http.Handler) *Client {
	t.Helper()
	c, err := New("unix:///in-memory")
	if err != nil {
		t.Fatal(err)
	}
	tr := httptest.NewTestServer(t, h).Client().Transport.(*http.Transport)
	tr.DisableKeepAlives = true
	c.http.Transport = tr
	return c
}

func TestExecSplitsOutput(t *testing.T) {
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int {
		all := append(append(p.frame(1, "a"), p.frame(2, "x")...), p.frame(1, "b")...)
		for len(all) > 0 { // chunks that end inside headers and texts
			n := min(5, len(all))
			_, _ = p.conn.Write(all[:n])
			all = all[n:]
		}
		return 0
	})
	c := serve(t, e)
	var out, errOut strings.Builder
	if err := c.Exec(t.Context(), "crowdsec", []string{"x"}, nil, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if out.String() != "ab" || errOut.String() != "x" {
		t.Fatalf("stdout %q, stderr %q", out.String(), errOut.String())
	}
	if err := c.Exec(t.Context(), "crowdsec", []string{"x"}, nil, nil, nil); err != nil {
		t.Fatalf("without readers and writers: %v", err)
	}
}

func TestExecArguments(t *testing.T) {
	e := newEngine(t)
	var got proc
	e.add("crowdsec", "1", func(p *proc) int { got = *p; return 0 })
	argv := []string{"echo", "two words", `"quoted"`, "$(id)", ""}
	if err := serve(t, e).Exec(t.Context(), "crowdsec", argv, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Cmd, "|") != strings.Join(argv, "|") || got.User != "" || got.AttachStdin {
		t.Fatalf("Docker was asked for %+v", got)
	}
}

func TestExecWithoutCommand(t *testing.T) {
	if err := serve(t, newEngine(t)).Exec(t.Context(), "crowdsec", nil, nil, nil, nil); err == nil {
		t.Fatal("no command, no error")
	}
}

func TestExecExitCode(t *testing.T) {
	e := newEngine(t)
	long := strings.Repeat("a", 3000) + strings.Repeat("b", 3000) + "the end"
	e.add("crowdsec", "1", func(p *proc) int {
		p.out(2, long[:100])
		p.out(2, long[100:])
		return 3
	})
	var errOut strings.Builder
	err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"cscli", "secret-argument"}, nil, nil, &errOut)
	exit, ok := errors.AsType[*host.ExitError](err)
	if !ok || exit.Code != 3 {
		t.Fatalf("got %v", err)
	}
	if exit.Stderr != long[len(long)-4096:] {
		t.Errorf("kept %d bytes of stderr, ending %q", len(exit.Stderr), exit.Stderr[max(0, len(exit.Stderr)-10):])
	}
	if errOut.String() != long {
		t.Error("the writer did not get all of stderr")
	}
	if strings.Contains(err.Error(), "secret-argument") || strings.Contains(err.Error(), "the end") {
		t.Errorf("the error text tells too much: %v", err)
	}
}

func TestExecStdin(t *testing.T) {
	e := newEngine(t)
	var got []byte
	e.add("crowdsec", "1", func(p *proc) int {
		got, _ = io.ReadAll(p.in) // ends only when the client closes its half
		p.out(1, "done")
		return 0
	})
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	var out strings.Builder
	if err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"cat"}, bytes.NewReader(want), &out, nil); err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "stdin", got, want)
	if out.String() != "done" {
		t.Fatalf("output after the end of input: %q", out.String())
	}
}

// The command leaves with most of its input unread, which resets the connection.
func TestExecStdinNotRead(t *testing.T) {
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int {
		_, _ = io.ReadFull(p.in, make([]byte, 10))
		p.out(1, "enough")
		return 0
	})
	var out strings.Builder
	err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"head"}, bytes.NewReader(make([]byte, 8<<20)), &out, nil)
	if err != nil || out.String() != "enough" {
		t.Fatalf("%q, %v", out.String(), err)
	}
}

// Exec waits a little for a Read that is still running, unless the caller has left.
func TestExecStdinBlocks(t *testing.T) {
	for name, c := range map[string]struct {
		cancel    bool
		from, to  time.Duration
		wantError error
	}{
		"command ended": {false, time.Second, 3 * time.Second, nil},
		"cancelled":     {true, 0, 100 * time.Millisecond, context.Canceled},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e := newEngine(t)
			e.add("crowdsec", "1", func(p *proc) int {
				if c.cancel {
					cancel()
					_, _ = io.Copy(io.Discard, p.in)
				}
				return 0
			})
			r, w := io.Pipe()
			start := time.Now()
			if err := inMemory(t, e).Exec(ctx, "crowdsec", []string{"true"}, r, nil, nil); !errors.Is(err, c.wantError) {
				t.Errorf("%s: %v", name, err)
			}
			if d := time.Since(start); d < c.from || d > c.to {
				t.Errorf("%s: returned after %v", name, d)
			}
			// The goroutine in Read ends as soon as Read does; synctest fails if it stays.
			_ = w.Close()
		})
	}
}

// lateError fails a second after it was asked, when the command has long ended well.
type lateError struct{}

func (lateError) Read([]byte) (int, error) {
	<-time.After(time.Second)
	return 0, errors.New("disk gone")
}

func TestExecStdinFailsLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		e.add("crowdsec", "1", func(*proc) int { return 0 })
		err := inMemory(t, e).Exec(t.Context(), "crowdsec", []string{"true"}, lateError{}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "disk gone") {
			t.Errorf("half the input counted as all of it: %v", err)
		}
	})
}

// Over tcp a reset throws away output that was on its way, so it can't count as the end.
func TestExecResetOverTCP(t *testing.T) {
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int {
		p.out(1, "first")
		p.out(1, "second")
		_ = p.conn.(*net.TCPConn).SetLinger(0) // closing now resets, as it does with input left unread
		return 0
	})
	err := serveTCP(t, e).Exec(t.Context(), "crowdsec", []string{"head"}, strings.NewReader("input"), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("got %v", err)
	}
}

// slowWriter gives the reset time to arrive while output is still on its way.
type slowWriter struct{ strings.Builder }

func (w *slowWriter) Write(p []byte) (int, error) {
	<-time.After(time.Millisecond)
	return w.Builder.Write(p)
}

// The system reports a reset once. If the writing side gets it, the reading side sees a plain end.
func TestExecUnreadInputOverTCP(t *testing.T) {
	const frames = 20
	part := strings.Repeat("x", 100)
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int {
		_, _ = io.ReadFull(p.in, make([]byte, 10))
		for range frames {
			p.out(1, part)
		}
		return 0
	})
	c := serveTCP(t, e)
	for range 20 {
		var out slowWriter
		err := c.Exec(t.Context(), "crowdsec", []string{"head"}, bytes.NewReader(make([]byte, 8<<20)), &out, nil)
		if err == nil && out.Len() != frames*len(part) {
			t.Fatalf("no error, but only %d of %d bytes", out.Len(), frames*len(part))
		}
		if err != nil && !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("got %v", err)
		}
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("disk gone") }

func TestExecStdinFails(t *testing.T) {
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int { _, _ = io.Copy(io.Discard, p.in); return 0 })
	err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"cat"}, brokenReader{}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Fatalf("half the input counted as all of it: %v", err)
	}
}

func TestExecStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		e.add("crowdsec", "1", func(p *proc) int { _, _ = io.Copy(io.Discard, p.in); return 0 })
		c := inMemory(t, e)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error)
		go func() { done <- c.Exec(ctx, "crowdsec", []string{"sleep", "1000"}, nil, nil, nil) }()
		synctest.Wait()
		cancelled := time.Now()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		if d := time.Since(cancelled); d > 100*time.Millisecond {
			t.Errorf("returned after %v", d)
		}
	})
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("page closed") }

func TestExecBadStream(t *testing.T) {
	huge := binary.BigEndian.AppendUint32([]byte{1, 0, 0, 0}, 1<<31)
	for name, raw := range map[string][]byte{
		"cut in a header": {1, 0, 0},
		"cut in a text":   {1, 0, 0, 0, 0, 0, 0, 9, 'a'},
		"unknown stream":  {7, 0, 0, 0, 0, 0, 0, 1, 'a'},
		"not a frame":     []byte("OCI runtime"),
		"Docker's error":  {3, 0, 0, 0, 0, 0, 0, 1, 'a'},
		"huge frame":      huge,
	} {
		e := newEngine(t)
		e.add("crowdsec", "1", func(p *proc) int { _, _ = p.conn.Write(raw); return 0 })
		if err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"x"}, nil, nil, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	e := newEngine(t)
	e.add("crowdsec", "1", func(p *proc) int { p.out(1, "text"); return 0 })
	err := serve(t, e).Exec(t.Context(), "crowdsec", []string{"x"}, nil, brokenWriter{}, nil)
	if err == nil || !strings.Contains(err.Error(), "page closed") {
		t.Errorf("a writer that fails: %v", err)
	}
}

// A command can close its output and go on, so the end of the output is not its end.
func TestExecOutputEndsFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		ended := make(chan struct{}, 2)
		e.add("crowdsec", "1", func(p *proc) int {
			_ = p.conn.Close()
			<-time.After(5 * time.Second) // fake time
			ended <- struct{}{}
			return 4
		})
		c := inMemory(t, e)
		err := c.Exec(t.Context(), "crowdsec", []string{"daemon"}, nil, nil, nil)
		if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Code != 4 {
			t.Errorf("got %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		err = c.Exec(ctx, "crowdsec", []string{"daemon"}, nil, nil, nil)
		if d := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || d > 1100*time.Millisecond {
			t.Errorf("cancelled: %v after %v", err, d)
		}
		<-ended
		<-ended // the second command runs on after we left
	})
}
