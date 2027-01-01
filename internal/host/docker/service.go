package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Service asks for, reloads or restarts a container and returns its state afterwards.
func (c *Client) Service(ctx context.Context, target string, a host.Action) (host.Status, error) {
	status, err := c.service(ctx, target, a)
	if err != nil {
		return host.Status{}, fmt.Errorf("%s of container %s: %w", a, target, err)
	}
	return status, nil
}

func (c *Client) service(ctx context.Context, target string, a host.Action) (host.Status, error) {
	r := request{method: http.MethodPost}
	var call string
	switch a {
	case host.ActionStatus:
	case host.ActionReload:
		call, r.query = "/kill", url.Values{"signal": {"SIGHUP"}}
	case host.ActionRestart:
		call = "/restart"
	default:
		return host.Status{}, errors.New("unknown action")
	}
	b, err := c.find(ctx, target)
	if err != nil {
		return host.Status{}, err
	}
	if call != "" {
		r.path = b.call(call)
		if err := c.call(ctx, r, nil); err != nil {
			return host.Status{}, err
		}
		if b, err = c.inspect(ctx, b.ID); err != nil {
			return host.Status{}, err
		}
	}
	return host.Status{Running: b.State.Running, Since: b.State.StartedAt}, nil
}

// Logs returns what a container wrote, stdout and stderr in the order Docker has them.
// A zero since means everything. With follow it goes on until Close or the end of ctx.
func (c *Client) Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error) {
	b, err := c.find(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("read logs of %s: %w", target, err)
	}
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}}
	if follow {
		q.Set("follow", "1")
	}
	if !since.IsZero() {
		q.Set("since", fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond()))
	}
	res, err := c.send(ctx, request{method: http.MethodGet, path: b.call("/logs"), query: q})
	if err != nil {
		return nil, fmt.Errorf("read logs of %s: %w", target, err)
	}
	// A container with a terminal has one stream, and Docker sends it as it is.
	if res.Header.Get("Content-Type") == "application/vnd.docker.raw-stream" {
		return res.Body, nil
	}
	return &logs{frames: frames{r: res.Body}, body: res.Body}, nil
}

// logs takes the texts out of the frames. It reads only when it is read, so it needs no goroutine.
type logs struct {
	frames frames
	body   io.Closer
	left   int64 // of the current frame
}

func (l *logs) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for l.left == 0 {
		_, size, err := l.frames.next()
		if err != nil {
			return 0, err // io.EOF stays as it is
		}
		l.left = size
	}
	n, err := l.frames.r.Read(p[:min(int64(len(p)), l.left)])
	l.left -= int64(n)
	if errors.Is(err, io.EOF) {
		err = nil
		if l.left > 0 {
			err = io.ErrUnexpectedEOF
		}
	}
	return n, err
}

func (l *logs) Close() error { return l.body.Close() }
