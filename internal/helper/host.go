// Package helper is the manager's side of the helpers on other machines.
package helper

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	maxFile  = 4 << 20
	maxPath  = 4 << 10
	maxHello = 1 << 20
	// patience is how much longer than the helper we wait, so that we hear its own reason first.
	patience = 15 * time.Second
	// beginTime is the limit for a followed log to begin. After that it has none.
	beginTime = time.Minute
)

// remote is the machine at the other end of one connection.
type remote struct{ line *http.ClientConn }

// NewHost reaches the services that the helper behind c allows. A target is the name of a service there.
// What the helper does not allow is host.ErrNotAllowed, also a name that it does not know.
//
// Each call but a followed log has a time limit of its own, see agent.ExecTime and the others. Past it the
// error is context.DeadlineExceeded. When ctx ends, the helper hears it and stops a command as its own host
// can. If that happens during WriteFile, Service or Exec, or if the line breaks, the change can still have
// been made: read the real state before saying anything about it.
func NewHost(c *http.ClientConn) host.Host { return &remote{line: c} }

// Ask says hello. Only when a helper has answered it, the connection works in both directions. What it
// says about itself is its own claim: show it as text, and trust nothing because of it.
func Ask(ctx context.Context, c *http.ClientConn) (agent.Hello, error) {
	h := &remote{line: c}
	text, err := h.text(ctx, "hello", question{method: http.MethodGet, path: "/hello", limit: agent.HelloTime}, maxHello)
	var hello agent.Hello
	if err == nil {
		err = json.Unmarshal(text, &hello)
	}
	if err == nil && (hello.Version == "" || len(hello.Version) > 100) {
		err = errors.New("it does not say its version")
	}
	if err != nil {
		return agent.Hello{}, fmt.Errorf("say hello to the helper: %w", err)
	}
	return hello, nil
}

func (h *remote) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	packed, err := link.PackArgs(argv)
	if err != nil {
		return fmt.Errorf("run a command: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("run a command: %w", err) // before anything is read
	}
	q := question{method: http.MethodPost, path: "/exec/" + url.PathEscape(target), limit: agent.ExecTime, body: bytes.NewReader(packed), size: int64(len(packed))}
	var in *input
	if stdin != nil {
		in = feed(stdin)
		// Without this, HTTP/2 hears of the end of ctx only when the next piece of input comes.
		stop := context.AfterFunc(ctx, func() { _ = in.pipe.CloseWithError(ctx.Err()) })
		defer stop()
		q.body, q.size, q.query = io.MultiReader(q.body, in.pipe), -1, url.Values{"input": {"true"}}
	}
	a, err := h.ask(ctx, target, q)
	var took error // what a writer of the caller said
	if err == nil {
		took, err = a.split(stdout, stderr)
		_ = a.Close()
	}
	var gave error // what stdin said
	if in != nil {
		gave = in.stop(ctx)
	}
	switch {
	case ctx.Err() != nil && (err != nil || took != nil || gave != nil):
		return fmt.Errorf("run a command through the helper: %w", ctx.Err())
	case took != nil:
		return fmt.Errorf("pass on the output of a command: %w", took)
	case gave != nil:
		return fmt.Errorf("read the input of a command: %w", gave)
	}
	return err
}

func (h *remote) ReadFile(ctx context.Context, target, path string) ([]byte, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	data, err := h.text(ctx, target, question{
		method: http.MethodGet, path: "/file/" + url.PathEscape(target), query: url.Values{"path": {path}}, limit: agent.FileTime,
	}, maxFile)
	if err != nil {
		return nil, fmt.Errorf("through the helper: %w", err)
	}
	return data, nil
}

func (h *remote) WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	if len(data) > maxFile {
		return fmt.Errorf("write %s: %w", path, host.ErrTooLarge)
	}
	if err := checkPath(path); err != nil {
		return err
	}
	query := url.Values{"path": {path}, "mode": {strconv.FormatUint(uint64(mode.Perm()), 8)}}
	if seen != nil {
		query.Set("seen", hex.EncodeToString(seen[:]))
	}
	_, err := h.text(ctx, target, question{
		method: http.MethodPut, path: "/file/" + url.PathEscape(target), limit: agent.FileTime,
		query: query, body: bytes.NewReader(data), size: int64(len(data)),
	}, 0)
	if err != nil {
		return fmt.Errorf("through the helper: %w", err)
	}
	return nil
}

// checkPath keeps the address of a request, which has a limit for the whole connection, short. No system
// takes a longer path.
func checkPath(path string) error {
	if len(path) > maxPath {
		return fmt.Errorf("a path of %d bytes: %w", len(path), host.ErrNotAllowed)
	}
	return nil
}

func (h *remote) Service(ctx context.Context, target string, a host.Action) (host.Status, error) {
	switch a {
	case host.ActionStatus, host.ActionReload, host.ActionRestart:
	default:
		return host.Status{}, fmt.Errorf("unknown service action %q", a)
	}
	path := "/service/" + url.PathEscape(target) + "/" + string(a)
	r, err := h.ask(ctx, target, question{method: http.MethodPost, path: path, limit: agent.ServiceTime})
	if err != nil {
		return host.Status{}, fmt.Errorf("through the helper: %w", err)
	}
	defer func() { _ = r.Close() }()
	c, err := r.next()
	switch {
	case err != nil:
	case c.Kind != link.Ends:
		err = errors.New("the helper sent a text instead of a state")
	case c.Result.Err() != nil:
		err = c.Result.Err()
	case c.Result.Status == nil:
		err = errors.New("the helper says nothing about the state")
	}
	if err != nil {
		return host.Status{}, fmt.Errorf("%s of %s through the helper: %w", a, target, err)
	}
	return *c.Result.Status, nil
}

// Logs returns what the service logged. After a broken line, Read returns an error, never io.EOF.
func (h *remote) Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error) {
	query := url.Values{}
	if !since.IsZero() {
		query.Set("since", since.UTC().Format(time.RFC3339Nano))
	}
	limit := agent.StreamTime
	if follow {
		query.Set("follow", "true")
		limit = beginTime
	}
	a, err := h.ask(ctx, target, question{method: http.MethodGet, path: "/logs/" + url.PathEscape(target), query: query, limit: limit})
	if err == nil {
		_, err = a.begin()
	}
	if err != nil {
		return nil, fmt.Errorf("read the log of %s through the helper: %w", target, err)
	}
	if follow {
		a.noLimit()
	}
	return a, nil
}
