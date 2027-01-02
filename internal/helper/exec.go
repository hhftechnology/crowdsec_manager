package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	keepStderr = 4 << 10
	stdinGrace = 2 * time.Second       // how long Exec waits for a Read that is still running
	leaveGrace = 50 * time.Millisecond // the same when the caller has left
)

// split hands out both outputs until the command ends. took is the error of a writer.
func (a *answer) split(stdout, stderr io.Writer) (took, err error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	var last []byte
	for {
		c, err := a.next()
		if err != nil {
			return nil, err
		}
		to := stdout
		switch c.Kind {
		case link.Output:
		case link.Errors:
			to = stderr
			last = append(last, c.Text...)
			last = last[max(0, len(last)-keepStderr):]
		case link.Ends:
			err := c.Result.Err()
			if exit, ok := errors.AsType[*host.ExitError](err); ok {
				exit.Stderr = string(last)
			} else if err != nil {
				err = fmt.Errorf("through the helper: %w", err)
			}
			return nil, err
		default:
			return nil, errors.New("the helper began twice")
		}
		if n, err := to.Write(c.Text); err != nil {
			return err, nil
		} else if n != len(c.Text) {
			return io.ErrShortWrite, nil
		}
	}
}

// input carries the caller's stdin. A Read that hangs can't be stopped, so it runs on its own.
type input struct {
	pipe *io.PipeReader
	done chan error
}

func feed(stdin io.Reader) *input {
	r, w := io.Pipe()
	in := &input{pipe: r, done: make(chan error, 1)}
	go func() {
		src := &source{r: stdin}
		_, _ = io.Copy(w, src)
		// The error reaches the helper as a broken request. So half an input never looks like a whole one.
		_ = w.CloseWithError(src.err)
		in.done <- src.err
	}()
	return in
}

// stop returns the error of stdin, or nil when a Read hangs.
func (in *input) stop(ctx context.Context) error {
	_ = in.pipe.Close()
	slow := time.NewTimer(stdinGrace)
	defer slow.Stop()
	select {
	case err := <-in.done:
		return err
	case <-slow.C:
		return nil
	case <-ctx.Done():
	}
	quick := time.NewTimer(leaveGrace)
	defer quick.Stop()
	select {
	case err := <-in.done:
		return err
	case <-quick.C:
		return nil
	}
}

// source remembers why reading failed, to tell it from a pipe that was closed.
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
