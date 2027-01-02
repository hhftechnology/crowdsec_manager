package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// question is one request to the helper.
type question struct {
	method, path string
	query        url.Values
	key          string // of a bouncer
	body         io.Reader
	size         int64
	limit        time.Duration // the helper's own; we wait a little longer
}

// answer is what comes back. Reading it gives the output alone. Close must be called.
type answer struct {
	*link.Reader
	ctx    context.Context // of the caller
	own    context.Context // of the request; its cause says why we ended it
	cancel context.CancelCauseFunc
	timer  *time.Timer
	body   io.Closer
	rest   []byte // output that was not read yet
	err    error  // how it ended
	closed atomic.Bool
}

var errClosed = errors.New("closed")

// ask sends a request about target and returns when the helper begins to answer.
func (h *remote) ask(ctx context.Context, target string, q question) (*answer, error) {
	if target == "" || target == "." || target == ".." || len(target) > 255 {
		return nil, fmt.Errorf("service %.255q: %w", target, host.ErrNotAllowed) // it would change the address
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	own, cancel := context.WithCancelCause(ctx)
	a := &answer{ctx: ctx, own: own, cancel: cancel}
	limit := q.limit + patience
	a.timer = time.AfterFunc(limit, func() {
		a.cancel(fmt.Errorf("no end after %v: %w", limit, context.DeadlineExceeded))
	})
	r, err := http.NewRequestWithContext(own, q.method, "https://helper"+q.path+"?"+q.query.Encode(), q.body)
	if err != nil {
		a.end(nil)
		return nil, fmt.Errorf("make a request: %w", err)
	}
	r.ContentLength = q.size
	if q.key != "" {
		r.Header.Set("X-Api-Key", q.key)
	}
	res, err := h.line.RoundTrip(r) //nolint:bodyclose // answer.Close does it
	if err != nil {
		err = a.reason(err)
		a.end(nil)
		return nil, err
	}
	a.Reader, a.body = link.NewReader(res.Body), res.Body
	if res.StatusCode != http.StatusOK {
		_ = a.Close()
		return nil, fmt.Errorf("the helper does not know this request, it answers %d", res.StatusCode)
	}
	return a, nil
}

// reason replaces err by why we ended the request, if we did.
func (a *answer) reason(err error) error {
	if gone := a.ctx.Err(); gone != nil {
		return gone
	}
	if a.own.Err() != nil {
		return context.Cause(a.own)
	}
	return err
}

func (a *answer) next() (link.Chunk, error) {
	c, err := a.Next()
	if err != nil {
		return c, a.reason(err)
	}
	return c, nil
}

// begin waits for the helper to say that it works. refused is what CrowdSec said instead of giving bans.
// Without a begin, the answer is closed.
func (a *answer) begin() (refused int, err error) {
	c, err := a.next()
	switch {
	case err != nil:
	case c.Kind == link.Begins:
		return 0, nil
	case c.Kind != link.Ends:
		err = errors.New("the helper sent a text before it began")
	case c.Result.Err() == nil:
		err = errors.New("the helper ended before it began")
	default:
		refused, err = c.Result.Refused, c.Result.Err()
	}
	_ = a.Close()
	return refused, err
}

// Read gives the output. It returns io.EOF only when the helper said that this is all.
func (a *answer) Read(p []byte) (int, error) {
	for len(a.rest) == 0 && a.err == nil && len(p) > 0 {
		c, err := a.next()
		switch {
		case err != nil:
			a.err = err
		case c.Kind == link.Output:
			a.rest = c.Text
		case c.Kind != link.Ends:
			a.err = errors.New("the helper sent something that is not output")
		case c.Result.Err() != nil:
			a.err = c.Result.Err()
		default:
			a.err = io.EOF
		}
	}
	if a.closed.Load() {
		return 0, os.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	n := copy(p, a.rest)
	a.rest = a.rest[n:]
	if n == 0 {
		return 0, a.err
	}
	return n, nil
}

// noLimit lets the answer go on until the caller has enough.
func (a *answer) noLimit() { a.timer.Stop() }

// Close ends the request, on the helper too. It may be called while a Read waits.
func (a *answer) Close() error {
	a.closed.Store(true)
	a.end(errClosed)
	_ = a.body.Close() // it was told to stop, so how it ended says nothing
	return nil
}

func (a *answer) end(why error) {
	a.timer.Stop()
	a.cancel(why)
}

// text collects the output, which may have at most limit bytes.
func (h *remote) text(ctx context.Context, target string, q question, limit int) ([]byte, error) {
	a, err := h.ask(ctx, target, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = a.Close() }()
	data, err := io.ReadAll(io.LimitReader(a, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("the helper sends more than %d bytes: %w", limit, host.ErrTooLarge)
	}
	return data, nil
}
