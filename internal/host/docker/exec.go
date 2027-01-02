package docker

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"syscall"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	keepStderr = 4 << 10
	maxFrame   = 16 << 20              // Docker sends at most some tens of KB at once
	stdinGrace = 2 * time.Second       // how long Exec waits for a Read that is still running
	leaveGrace = 50 * time.Millisecond // the same when the caller has left
	firstPoll  = 5 * time.Millisecond
	slowPoll   = time.Second
)

// Exec runs a command in a container as the container's own user and waits for its end.
//
// Docker has no call to stop a command. When ctx ends, Exec closes the connection and
// returns; the command gets the end of its input and runs on until it ends by itself.
//
// Nothing can interrupt a Read of stdin. If one still runs when the command has ended, Exec waits
// for it about 2 seconds, or only a moment when ctx ended, and then returns without it. That one
// goroutine ends when the Read does, and sends its data nowhere.
//
// A Write of the caller's stdout or stderr that blocks for ever holds Exec, also after ctx ended.
//
// When a command leaves input unread, Docker resets the connection. Over tcp that can lose output
// that was on its way, so there a reset is an error, even if the command itself did well.
func (c *Client) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	b, err := c.find(ctx, target)
	if err == nil {
		err = c.exec(ctx, b, "", argv, stdin, stdout, stderr)
	}
	if _, ended := errors.AsType[*host.ExitError](err); err == nil || ended {
		return err
	}
	return fmt.Errorf("run command in %s: %w", target, err)
}

// exec is Exec as a given user; an empty user is the container's own.
func (c *Client) exec(ctx context.Context, b found, user string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("no command")
	}
	id, err := c.createExec(ctx, b, user, argv, stdin != nil)
	if err != nil {
		return fmt.Errorf("prepare it: %w", err)
	}
	last := &tail{}
	if stderr == nil {
		stderr = io.Discard
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if err := c.attach(ctx, id, stdin, stdout, io.MultiWriter(last, stderr)); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err() // "closed connection" is only how we stopped
		}
		return err
	}
	code, err := c.exitCode(ctx, id)
	if err != nil {
		return fmt.Errorf("read how it ended: %w", err)
	}
	if code != 0 {
		return &host.ExitError{Code: code, Stderr: string(last.kept)}
	}
	return nil
}

func (c *Client) createExec(ctx context.Context, b found, user string, argv []string, stdin bool) (string, error) {
	body, err := json.Marshal(struct {
		Cmd                                     []string
		User                                    string
		AttachStdin, AttachStdout, AttachStderr bool
	}{argv, user, stdin, true, true})
	if err != nil {
		return "", fmt.Errorf("describe command: %w", err)
	}
	var made struct{ ID string }
	err = c.call(ctx, request{method: http.MethodPost, path: b.call("/exec"), body: body, contentType: "application/json"}, &made)
	return made.ID, err
}

// attach starts the command and carries its input and output until the output ends.
func (c *Client) attach(ctx context.Context, id string, stdin io.Reader, stdout, stderr io.Writer) error {
	res, err := c.send(ctx, request{
		method: http.MethodPost, path: "/exec/" + url.PathEscape(id) + "/start",
		body: []byte(`{"Detach":false,"Tty":false}`), contentType: "application/json", upgrade: true,
	})
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	conn, ok := res.Body.(duplex)
	if !ok {
		return errors.New("docker gave no connection to write to")
	}
	// From here on net/http has handed over the connection and no longer watches ctx.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if stdin == nil {
		return split(&frames{r: bufio.NewReader(conn)}, stdout, stderr)
	}
	fed := make(chan error, 1)
	go func() { fed <- feed(conn, stdin) }()
	out := &frames{r: bufio.NewReader(conn), resetIsEnd: c.network == "unix"}
	outErr := split(out, stdout, stderr)
	_ = conn.Close() // ends a Write that waits for a command that no longer reads
	switch err := await(ctx, fed); {
	case errors.Is(err, errUnread):
		// The system reports a reset only once. The writing side got it, so the end that the
		// reading side saw is no proof that the output is whole.
		if outErr == nil && !out.resetIsEnd {
			return fmt.Errorf("read output: it may be incomplete: %w", err)
		}
	case err != nil:
		return err // the command got half its input, however well it ended
	}
	return outErr
}

// errUnread says that the other side reset the connection while there was still input to send.
var errUnread = errors.New("the command did not read all its input")

// await returns the error of stdin, or nil when a Read hangs.
func await(ctx context.Context, fed <-chan error) error {
	slow := time.NewTimer(stdinGrace)
	defer slow.Stop()
	select {
	case err := <-fed:
		return err
	case <-slow.C:
		return nil
	case <-ctx.Done():
	}
	quick := time.NewTimer(leaveGrace)
	defer quick.Stop()
	select {
	case err := <-fed:
		return err
	case <-quick.C:
		return nil
	}
}

// duplex is the body of an answer that switched to a raw connection.
type duplex interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// feed copies stdin and then closes our half, which is the command's end of input.
// It returns the error of stdin, or errUnread.
func feed(conn duplex, stdin io.Reader) error {
	src := &source{r: stdin}
	_, err := io.Copy(conn, src)
	if src.err != nil {
		_ = conn.Close() // what was sent is not all of it, so it must not count as success
		return fmt.Errorf("read input for the command: %w", src.err)
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return errUnread
	}
	if err == nil {
		_ = conn.CloseWrite() // fails only when the command is already gone
	}
	return nil
}

// source remembers why reading failed, to tell it from a failed write.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// exitCode asks until the command has ended: its output can end earlier than it does.
func (c *Client) exitCode(ctx context.Context, id string) (int, error) {
	for wait := firstPoll; ; wait = min(2*wait, slowPoll) {
		var state struct {
			Running  bool
			ExitCode *int
		}
		if err := c.call(ctx, request{method: http.MethodGet, path: "/exec/" + url.PathEscape(id) + "/json"}, &state); err != nil {
			return 0, err
		}
		if !state.Running {
			if state.ExitCode == nil {
				return 0, errors.New("docker knows no exit code")
			}
			return *state.ExitCode, nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		}
	}
}

// tail keeps the last part of what is written to it.
type tail struct{ kept []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.kept = append(t.kept, p[max(0, len(p)-keepStderr):]...)
	t.kept = t.kept[max(0, len(t.kept)-keepStderr):]
	return len(p), nil
}

// frames reads Docker's way to send two streams over one connection:
// one byte for the stream, three empty ones, four for the length, then the text.
type frames struct {
	r io.Reader
	// A command that leaves input unread makes Docker reset the connection instead of ending it. On a
	// unix socket everything sent before still arrives; over tcp it may not.
	resetIsEnd bool
}

// next reads one header. It returns io.EOF only between frames.
func (f *frames) next() (stream byte, size int64, err error) {
	var head [8]byte
	n, err := io.ReadFull(f.r, head[:])
	if n == 0 && errors.Is(err, syscall.ECONNRESET) {
		if f.resetIsEnd {
			return 0, 0, io.EOF
		}
		return 0, 0, fmt.Errorf("it may be incomplete: %w", err)
	}
	if err != nil {
		return 0, 0, err
	}
	size = int64(binary.BigEndian.Uint32(head[4:]))
	switch {
	case head[0] > 3 || head[1]|head[2]|head[3] != 0 || size > maxFrame:
		return 0, 0, errors.New("docker sent something that is not a frame")
	case head[0] == 3:
		return 0, 0, errors.New("docker reported an error in the middle of the stream")
	}
	return head[0], size, nil
}

func split(f *frames, stdout, stderr io.Writer) error {
	for {
		stream, size, err := f.next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read output: %w", err)
		}
		to := stdout
		if stream == 2 {
			to = stderr
		}
		if n, err := io.CopyN(to, f.r, size); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("copy output, %d of %d bytes: %w", n, size, err)
		}
	}
}
