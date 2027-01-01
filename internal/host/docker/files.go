package docker

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const maxFile = 4 << 20

// entry is what stands at a path, after following a link.
type entry struct {
	path      string
	head      *tar.Header
	data      io.Reader
	body      io.Closer
	link      bool // a link led here
	linkOwner int
}

// open asks for a path. Docker sends a link as a link and says where it leads, so a link
// takes a second call. When nothing is there, the error wraps host.ErrNotFound and the
// entry still has the path where a new file belongs.
func (c *Client) open(ctx context.Context, b found, p string) (entry, error) {
	if !path.IsAbs(p) {
		return entry{}, fmt.Errorf("path %q does not start with /", p)
	}
	// Docker drops ".." before it follows links: after a link it means another file than in the container.
	if slices.Contains(strings.Split(p, "/"), "..") {
		return entry{}, fmt.Errorf("a path with ..: %w", host.ErrNotAllowed)
	}
	e := entry{path: path.Clean(p)}
	for range 2 {
		res, err := c.send(ctx, request{method: http.MethodGet, path: b.call("/archive"), query: url.Values{"path": {e.path}}})
		if err != nil {
			return e, err
		}
		tr := tar.NewReader(res.Body)
		head, err := tr.Next()
		if err != nil {
			_ = res.Body.Close()
			return entry{}, fmt.Errorf("read Docker's archive: %w", err)
		}
		if head.Typeflag != tar.TypeSymlink {
			e.head, e.data, e.body = head, tr, res.Body
			return e, nil
		}
		_ = res.Body.Close()
		e.link, e.linkOwner = true, head.Uid
		if e.path, err = linkTarget(res.Header); err != nil {
			return entry{}, err
		}
	}
	return entry{}, errors.New("the link leads to another link")
}

// sees says whether Docker's file calls find a path. They miss what is on a tmpfs.
func (c *Client) sees(ctx context.Context, b found, p string) (bool, error) {
	err := c.call(ctx, request{method: http.MethodHead, path: b.call("/archive"), query: url.Values{"path": {p}}}, nil)
	if errors.Is(err, host.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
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

// ReadFile reads a file of up to 4 MB. A larger one is refused before its text is read. Docker
// can't look into a tmpfs of a container: a file there is host.ErrNotFound although it exists.
func (c *Client) ReadFile(ctx context.Context, target, path string) ([]byte, error) {
	data, err := c.readFile(ctx, target, path)
	if err != nil {
		return nil, fmt.Errorf("read %s in %s: %w", path, target, err)
	}
	return data, nil
}

func (c *Client) readFile(ctx context.Context, target, path string) ([]byte, error) {
	b, err := c.find(ctx, target)
	if err != nil {
		return nil, err
	}
	f, err := c.open(ctx, b, path)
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
