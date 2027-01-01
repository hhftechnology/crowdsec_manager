package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	maxFile   = 4 << 20
	newSuffix = ".csm-new"
	// finishTime is for what must still happen after the caller is gone.
	finishTime = 5 * time.Second
)

// entry is what stands at a path, after following a link.
type entry struct {
	path string
	head *tar.Header
	data io.Reader
	body io.Closer
}

// open asks for a path. Docker sends a link as a link and says where it leads, so a link
// takes a second call. When nothing is there, the error wraps host.ErrNotFound and the
// entry still has the path where a new file belongs.
func (c *Client) open(ctx context.Context, target, p string) (entry, error) {
	if !path.IsAbs(p) {
		return entry{}, fmt.Errorf("path %q does not start with /", p)
	}
	call, err := containerPath(target, "/archive")
	if err != nil {
		return entry{}, err
	}
	p = path.Clean(p)
	for range 2 {
		res, err := c.send(ctx, request{method: http.MethodGet, path: call, query: url.Values{"path": {p}}})
		if err != nil {
			return entry{path: p}, err
		}
		tr := tar.NewReader(res.Body)
		head, err := tr.Next()
		if err != nil {
			_ = res.Body.Close()
			return entry{}, fmt.Errorf("read Docker's archive: %w", err)
		}
		if head.Typeflag != tar.TypeSymlink {
			return entry{path: p, head: head, data: tr, body: res.Body}, nil
		}
		_ = res.Body.Close()
		if p, err = linkTarget(res.Header); err != nil {
			return entry{}, err
		}
	}
	return entry{}, errors.New("the link leads to another link")
}

// linkTarget is the end of a chain of links, as Docker worked it out inside the container.
func linkTarget(h http.Header) (string, error) {
	var stat struct{ LinkTarget string }
	raw, err := base64.StdEncoding.DecodeString(h.Get("X-Docker-Container-Path-Stat"))
	if err == nil {
		err = json.Unmarshal(raw, &stat)
	}
	if err != nil {
		return "", fmt.Errorf("read where the link leads: %w", err)
	}
	if !path.IsAbs(stat.LinkTarget) {
		return "", errors.New("docker did not say where the link leads")
	}
	return path.Clean(stat.LinkTarget), nil
}

// ReadFile reads a file of up to 4 MB. A larger one is refused before its text is read.
func (c *Client) ReadFile(ctx context.Context, target, path string) ([]byte, error) {
	data, err := c.readFile(ctx, target, path)
	if err != nil {
		return nil, fmt.Errorf("read %s in %s: %w", path, target, err)
	}
	return data, nil
}

func (c *Client) readFile(ctx context.Context, target, path string) ([]byte, error) {
	f, err := c.open(ctx, target, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.body.Close() }()
	if f.head.Typeflag != tar.TypeReg {
		return nil, errors.New("not a file")
	}
	if f.head.Size > maxFile {
		return nil, host.ErrTooLarge
	}
	data := make([]byte, f.head.Size)
	if _, err := io.ReadFull(f.data, data); err != nil {
		return nil, err
	}
	return data, nil
}

// WriteFile replaces a file whole, or changes nothing and returns an error. The owner of an
// existing file stays; a new file belongs to root. Only the permission bits of mode are used.
//
// The new text goes beside the file first and is then moved over it. The container needs
// rm and mv, and must run.
func (c *Client) WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode) error {
	if err := c.writeFile(ctx, target, path, data, mode); err != nil {
		return fmt.Errorf("write %s in %s: %w", path, target, err)
	}
	return nil
}

func (c *Client) writeFile(ctx context.Context, target, p string, data []byte, mode fs.FileMode) error {
	// Two writes to one file would share the name of the new file.
	select {
	case c.writing <- struct{}{}:
		defer func() { <-c.writing }()
	case <-ctx.Done():
		return ctx.Err()
	}
	old, err := c.open(ctx, target, p)
	head := &tar.Header{Typeflag: tar.TypeReg, Mode: int64(mode.Perm()), Size: int64(len(data)), ModTime: time.Now()}
	switch {
	case err == nil:
		_ = old.body.Close()
		if old.head.Typeflag != tar.TypeReg {
			return errors.New("not a file")
		}
		head.Uid, head.Gid = old.head.Uid, old.head.Gid
	case !errors.Is(err, host.ErrNotFound) || old.path == "":
		return err
	}
	fresh := old.path + newSuffix
	head.Name = path.Base(fresh)

	// Before anything is written, this shows that we can clean up: the container runs and has
	// the command. It also fails when a folder has the name, which Docker would not report.
	if err := c.remove(ctx, target, fresh); err != nil {
		return err
	}
	if err := c.replace(ctx, target, head, data, fresh, old.path); err != nil {
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
		defer cancel()
		return errors.Join(err, c.remove(late, target, fresh))
	}
	return nil
}

// replace puts the new file beside the old one and moves it over.
func (c *Client) replace(ctx context.Context, target string, head *tar.Header, data []byte, fresh, old string) error {
	// Docker may still write a file after we hang up, and then after our cleanup. So an
	// upload that has begun gets a moment to end, also when ctx is cancelled.
	upload, cancel := withGrace(ctx, finishTime)
	defer cancel()
	if err := c.upload(upload, target, path.Dir(fresh), head, data); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// The move can't be stopped once asked for. We wait for it, to know which file is there.
	move, cancelMove := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
	defer cancelMove()
	if err := c.exec(move, target, "0", []string{"mv", "--", fresh, old}, nil, nil, nil); err != nil {
		return fmt.Errorf("move the new file into place: %w", err)
	}
	return nil
}

func (c *Client) upload(ctx context.Context, target, dir string, head *tar.Header, data []byte) error {
	call, err := containerPath(target, "/archive")
	if err != nil {
		return err
	}
	var packed bytes.Buffer
	tw := tar.NewWriter(&packed)
	if err := tw.WriteHeader(head); err != nil {
		return fmt.Errorf("pack the new file: %w", err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("pack the new file: %w", err)
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("pack the new file: %w", err)
	}
	return c.call(ctx, request{
		method: http.MethodPut, path: call, query: url.Values{"path": {dir}},
		body: packed.Bytes(), contentType: "application/x-tar",
	}, nil)
}

func (c *Client) remove(ctx context.Context, target, p string) error {
	if err := c.exec(ctx, target, "0", []string{"rm", "-f", "--", p}, nil, nil, nil); err != nil {
		return fmt.Errorf("remove %s: %w", p, err)
	}
	return nil
}

// withGrace returns a context that ends some time after ctx does.
func withGrace(ctx context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	late, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-late.Done():
		}
	})
	return late, func() { stop(); cancel() }
}
