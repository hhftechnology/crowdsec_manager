package docker

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// limitedBox has two folders that may be used, /etc/mine and /srv/deep/conf, and links that lead out of them.
func limitedBox(t *testing.T) (*engine, *Client) {
	t.Helper()
	e := newEngine(t)
	b := e.add("web", "1", nil)
	for _, dir := range []string{"/etc/mine", "/etc/mine/sub", "/etc/mine-not", "/srv", "/srv/deep", "/srv/deep/conf"} {
		b.files[dir] = &file{dir: true, mode: 0o755}
	}
	for _, name := range []string{"/etc/mine/f", "/etc/mine/sub/f", "/etc/mine-not/f", "/etc/passwd", "/srv/f", "/srv/deep/conf/f"} {
		b.files[name] = &file{data: []byte(name), mode: 0o644}
	}
	for name, to := range map[string]string{
		"/etc/mine/inside": "/etc/mine/sub/f", "/etc/mine/other": "/srv/deep/conf/f", "/etc/mine/up": "sub/../f",
		"/etc/mine/out": "/etc/passwd", "/etc/mine/dots": "../passwd", "/etc/mine/folder": "/etc/mine-not",
		"/etc/mine/new": "/etc/mine-not/new", "/etc/mine/chain": "out", "/etc/mine/above": "/srv/deep", "/etc/mine/absent": "/root/absent",
	} {
		b.files[name] = &file{link: to}
	}
	return e, serve(t, e)
}

func TestWithin(t *testing.T) {
	_, all := limitedBox(t)
	c := all.Within("/etc/mine/", "/srv/deep/conf")
	for name, want := range map[string]string{
		"/etc/mine/f": "/etc/mine/f", "/etc/mine/./sub//f": "/etc/mine/sub/f", "/etc/mine/inside": "/etc/mine/sub/f",
		"/etc/mine/other": "/srv/deep/conf/f", "/etc/mine/up": "/etc/mine/f", "/srv/deep/conf/f": "/srv/deep/conf/f",
	} {
		if got, err := c.ReadFile(t.Context(), "web", name); err != nil || string(got) != want {
			t.Errorf("read %s = %q, %v", name, got, err)
		}
	}
	if err := c.WriteFile(t.Context(), "web", "/etc/mine/fresh", []byte("x"), 0o600, nil); err != nil {
		t.Errorf("a new file inside: %v", err)
	}
	// The client it came from keeps its rights.
	if _, err := all.ReadFile(t.Context(), "web", "/etc/passwd"); err != nil {
		t.Errorf("without a limit: %v", err)
	}
}

func TestOutsideOfWithin(t *testing.T) {
	e, all := limitedBox(t)
	outside := []string{
		"/etc/passwd", "/etc/mine-not/f", "/etc/mine-not/new", "/srv/f", "/srv/deep", "/srv/deep/new", "/etc/mine", "/", "/etc/mine/../passwd",
		"/etc/mine/out", "/etc/mine/dots", "/etc/mine/folder/f", "/etc/mine/new", "/etc/mine/chain", "/etc/mine/above", "/etc/mine/absent",
		"/root/absent",
	}
	for name, c := range map[string]host.Host{"two folders": all.Within("/etc/mine", "/srv/deep/conf"), "none": all.Within()} {
		for _, p := range outside {
			if got, err := c.ReadFile(t.Context(), "web", p); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("%s: read %s = %q, %v, want ErrNotAllowed", name, p, got, err)
			}
			if err := c.WriteFile(t.Context(), "web", p, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("%s: write %s: %v, want ErrNotAllowed", name, p, err)
			}
			// Not ErrChanged, which would say something about what is there.
			if err := c.WriteFile(t.Context(), "web", p, []byte("x"), 0o600, new(host.Sum)); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("%s: write %s as a new file: %v, want ErrNotAllowed", name, p, err)
			}
		}
	}
	// Not even whether a file exists may be learned.
	for _, r := range e.seen() {
		for _, name := range []string{"passwd", "mine-not", "root", "srv%2Ff"} {
			if strings.Contains(r, name) {
				t.Errorf("Docker was asked: %s", r)
			}
		}
	}
	if puts := slices.DeleteFunc(e.seen(), func(r string) bool { return !strings.HasPrefix(r, "PUT") }); len(puts) != 0 {
		t.Errorf("something was written: %q", puts)
	}
}
