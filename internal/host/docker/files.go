package docker

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const maxFile = 4 << 20

// get asks for the file at a path without links. The caller closes the body.
func (c *Client) get(ctx context.Context, b found, p string) (*tar.Header, io.Reader, io.Closer, error) {
	res, err := c.send(ctx, request{method: http.MethodGet, path: b.call("/archive"), query: url.Values{"path": {p}}})
	if err != nil {
		return nil, nil, nil, err
	}
	tr := tar.NewReader(res.Body)
	head, err := tr.Next()
	if err != nil {
		_ = res.Body.Close()
		return nil, nil, nil, fmt.Errorf("read Docker's archive: %w", err)
	}
	return head, tr, res.Body, nil
}

// ReadFile reads a file of up to 4 MB. A larger one is refused before its text is read. Docker
// can't look into a tmpfs of a container: a file there is host.ErrNotFound although it exists.
// A link on the way must belong to root or to the owner of the file, else it is host.ErrNotAllowed.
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
	to, err := c.follow(ctx, b, path)
	if err != nil {
		return nil, err
	}
	head, text, body, err := c.get(ctx, b, to.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	if head.Typeflag != tar.TypeReg {
		return nil, errors.New("not a file")
	}
	if err := to.allowed(head.Uid); err != nil {
		return nil, err
	}
	if head.Size > maxFile {
		return nil, host.ErrTooLarge
	}
	data := make([]byte, head.Size)
	if _, err := io.ReadFull(text, data); err != nil {
		return nil, err
	}
	return data, nil
}
