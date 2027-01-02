package docker

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const maxLinks = 10

// place is where a path leads.
type place struct {
	path   string // without any link
	owners []int  // of the links on the way
	link   bool   // the name asked for is itself a link
}

// allowed checks the links against the owner of the file. Who owns a link can point it anywhere, so
// it must not choose somebody else's file for us. Root may.
func (p place) allowed(owner int) error {
	for _, uid := range p.owners {
		if uid != 0 && uid != owner {
			return fmt.Errorf("a link of user %d leads to a file that is not theirs: %w", uid, host.ErrNotAllowed)
		}
	}
	return nil
}

// Within returns the same engine, but only files inside folders can be read and written there, also through
// links. Everything else stays as it is. A folder must be named by its real path: one that is a link, or
// behind one, is refused. Without folders no file can be touched. Who can change a folder in the container
// can still swap it while we write, see WriteFile.
func (c *Client) Within(folders ...string) host.Host {
	few := *c
	few.limited, few.folders = true, nil
	for _, f := range folders {
		few.folders = append(few.folders, path.Clean(f))
	}
	return &few
}

// inside reports whether p is below one of the folders. On the way to a file, the folders above ours count too.
func (c *Client) inside(p string, onTheWay bool) bool {
	return !c.limited || slices.ContainsFunc(c.folders, func(f string) bool {
		return strings.HasPrefix(p, f+"/") || onTheWay && (p == f || strings.HasPrefix(f, p+"/"))
	})
}

func outside(p string) error {
	return fmt.Errorf("%s is outside the allowed folders: %w", p, host.ErrNotAllowed)
}

// follow finds out where a path leads. When only the last name is missing, the error wraps
// host.ErrNotFound and the place is where a new file belongs. When
// more is missing, the place has no path.
func (c *Client) follow(ctx context.Context, b found, p string) (place, error) {
	to, err := c.walk(ctx, b, p)
	if to.path != "" && !c.inside(to.path, false) {
		return place{}, outside(to.path)
	}
	return to, err
}

// walk goes down a path step by step, as the system does, and notes who owns each link. Docker
// could follow links by itself, but does not say through whose.
func (c *Client) walk(ctx context.Context, b found, p string) (place, error) {
	if !path.IsAbs(p) {
		return place{}, fmt.Errorf("path %q does not start with /", p)
	}
	todo := strings.Split(p, "/")
	// A caller has no need for it, and no host takes it. In a link it is common.
	if slices.Contains(todo, "..") {
		return place{}, fmt.Errorf("a path with ..: %w", host.ErrNotAllowed)
	}
	at := place{path: "/"}
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		next := path.Join(at.path, name) // at.path has no links, so this is right for ".." too
		if next == at.path || name == ".." {
			at.path = next
			continue
		}
		link, err := c.isLink(ctx, b, next)
		if errors.Is(err, host.ErrNotFound) {
			err = fmt.Errorf("%s: %w", next, host.ErrNotFound) // Docker does not say what is missing
		}
		if errors.Is(err, host.ErrNotFound) && len(todo) == 0 {
			return place{next, at.owners, at.link}, err
		}
		if err != nil {
			return place{link: at.link}, err
		}
		if !link {
			at.path = next
			continue
		}
		if len(at.owners) == maxLinks {
			return place{}, errors.New("too many links")
		}
		head, err := c.readLink(ctx, b, next)
		if err != nil {
			return place{}, err
		}
		at.owners = append(at.owners, head.Uid)
		at.link = at.link || len(todo) == 0
		if path.IsAbs(head.Linkname) {
			at.path = "/"
		}
		todo = append(strings.Split(head.Linkname, "/"), todo...)
	}
	return at, nil
}

func (c *Client) readLink(ctx context.Context, b found, p string) (*tar.Header, error) {
	head, _, body, err := c.get(ctx, b, p)
	if err != nil {
		return nil, err
	}
	_ = body.Close()
	if head.Linkname == "" {
		return nil, errors.New("a link changed while we followed it")
	}
	return head, nil
}

// isLink asks Docker what stands at a path. What is on a tmpfs Docker does not see.
func (c *Client) isLink(ctx context.Context, b found, p string) (bool, error) {
	if !c.inside(p, true) {
		return false, outside(p) // before we ask, or the answer would tell whether it exists
	}
	res, err := c.send(ctx, request{method: http.MethodHead, path: b.call("/archive"), query: url.Values{"path": {p}}})
	if err != nil {
		return false, err
	}
	_ = res.Body.Close()
	var stat struct{ Mode fs.FileMode }
	raw, err := base64.StdEncoding.DecodeString(res.Header.Get("X-Docker-Container-Path-Stat"))
	if err == nil {
		err = json.Unmarshal(raw, &stat)
	}
	if err != nil {
		return false, fmt.Errorf("read what Docker says about a path: %w", err)
	}
	return stat.Mode&fs.ModeSymlink != 0, nil
}
