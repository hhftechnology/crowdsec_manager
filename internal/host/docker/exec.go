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
	stdinGrace = 50 * time.Millisecond // how long Exec waits for a reader that still blocks
	firstPoll  = 5 * time.Millisecond
	slowPoll   = time.Second
)

// Exec runs a command in a container as the container's own user and waits for its end.
//
// Docker has no call to stop a command. When ctx ends, Exec closes the connection and
// returns; the command gets the end of its input and runs on until it ends by itself.
//
// Nothing can interrupt a Read of stdin. If the command ends while one still blocks, Exec
// returns without it. That one goroutine ends when the Read does, and sends its data nowhere.
func (c *Client) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return c.exec(ctx, target, "", argv, stdin, stdout, stderr)
}

// exec is Exec as a given user; an empty user is the container's own.
func (c *Client) exec(ctx context.Context, target, user string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("run in container: no command")
	}
	id, err := c.createExec(ctx, target, user, argv, stdin != nil)
	if err != nil {
		return fmt.Errorf("prepare command in %s: %w", target, err)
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
		return fmt.Errorf("run command in %s: %w", target, err)
	}
	code, err := c.exitCode(ctx, id)
	if err != nil {
		return fmt.Errorf("read how the command in %s ended: %w", target, err)
	}
	if code != 0 {
		return &host.ExitError{Code: code, Stderr: string(last.kept)}
	}
	return nil
}

func (c *Client) createExec(ctx context.Context, target, user string, argv []string, stdin bool) (string, error) {
	p, err := containerPath(target, "/exec")
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(struct {
		Cmd                                     []string
		User                                    string
		AttachStdin, AttachStdout, AttachStderr bool
	}{argv, user, stdin, true, true})
	if err != nil {
		return "", fmt.Errorf("describe command: %w", err)
	}
	var made struct{ ID string }
	err = c.call(ctx, request{method: http.MethodPost, path: p, body: body, contentType: "application/json"}, &made)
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
	outErr := split(&frames{r: bufio.NewReader(conn), resetIsEnd: true}, stdout, stderr)
	_ = conn.Close() // ends a Write that waits for a command that no longer reads
	grace := time.NewTimer(stdinGrace)
	defer grace.Stop()
	select {
	case err := <-fed:
		if err != nil && outErr != nil {
			return err // the reason why the connection ended
		}
	case <-grace.C:
	}
	return outErr
}

// duplex is the body of an answer that switched to a raw connection.
type duplex interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// feed copies stdin and then closes our half, which is the command's end of input.
// It returns an error only when stdin itself failed.
func feed(conn duplex, stdin io.Reader) error {
	src := &source{r: stdin}
	_, err := io.Copy(conn, src)
	if src.err != nil {
		_ = conn.Close() // what was sent is not all of it, so it must not count as success
		return fmt.Errorf("read input for the command: %w", src.err)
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
	// A command that leaves input unread makes Docker reset the connection instead of ending it.
	resetIsEnd bool
}

// next reads one header. It returns io.EOF only between frames.
func (f *frames) next() (stream byte, size int64, err error) {
	var head [8]byte
	n, err := io.ReadFull(f.r, head[:])
	if n == 0 && f.resetIsEnd && errors.Is(err, syscall.ECONNRESET) {
		return 0, 0, io.EOF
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
