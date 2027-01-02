package docker

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func sumOf(text string) *host.Sum {
	sum := host.Sum(sha256.Sum256([]byte(text)))
	return &sum
}

// at is an engine where something happens in the container right before a command is run.
func at(t *testing.T, owner int, command string, do func(files map[string]*file)) (*engine, *box) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/data"] = &file{dir: true, mode: 0o755, uid: owner, gid: owner}
	b.files["/data/f"] = &file{data: []byte("old"), uid: owner, gid: owner}
	b.run = func(p *proc) int {
		if p.Cmd[0] == command {
			e.mu.Lock()
			do(b.files)
			e.mu.Unlock()
		}
		return e.coreutils(p)
	}
	return e, b
}

// The new text is ready beside the file when somebody else changes it.
func TestWriteFileChangedLate(t *testing.T) {
	theirs := func(f *file) func(map[string]*file) {
		return func(files map[string]*file) { files["/data/f"] = f }
	}
	gone := func(files map[string]*file) { delete(files, "/data/f") }
	for name, c := range map[string]struct {
		do   func(map[string]*file)
		left map[string]string
	}{
		"other text": {theirs(&file{data: []byte("theirs")}), map[string]string{"/data/f": "theirs"}},
		"gone":       {gone, nil},
		"a folder":   {theirs(&file{dir: true}), nil},
		"a link":     {theirs(&file{link: "/etc/f"}), nil},
	} {
		for _, owner := range []int{0, 1000} {
			e, b := at(t, owner, "sync", c.do)
			err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0o600, sumOf("old"))
			if !errors.Is(err, host.ErrChanged) {
				t.Errorf("%s, owner %d: %v", name, owner, err)
			}
			b.only(t, c.left)
		}
	}
}

func TestWriteFileChangedBefore(t *testing.T) {
	e, b := at(t, 0, "", nil)
	c := serve(t, e)
	for p, seen := range map[string]*host.Sum{"/data/f": sumOf("older"), "/data//f": new(host.Sum), "/data/absent": sumOf("")} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("new"), 0o600, seen); !errors.Is(err, host.ErrChanged) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if users := usersOf(e); users != nil || uploads(e) {
		t.Errorf("something was tried, as %q", users)
	}
	b.only(t, map[string]string{"/data/f": "old"})
}

// The file goes away between our first two looks.
func TestWriteFileGoneEarly(t *testing.T) {
	e, b := at(t, 0, "", nil)
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/archive") {
			e.mu.Lock()
			delete(b.files, "/data/f")
			e.mu.Unlock()
		}
		e.ServeHTTP(w, r)
	}))
	err := c.WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0, sumOf("old"))
	if !errors.Is(err, host.ErrChanged) {
		t.Errorf("got %v", err)
	}
	b.only(t, nil)
}

// Somebody makes the file in the last moment, where hard links work and where they don't.
func TestWriteFileAppears(t *testing.T) {
	for name, links := range map[string]bool{"links": true, "no links": false} {
		for _, appears := range []bool{true, false} {
			e := newEngine(t)
			b := e.add("crowdsec", "1", nil)
			b.run = func(p *proc) int {
				if p.Cmd[0] == "ln" && appears {
					e.mu.Lock()
					b.files["/etc/f"] = &file{data: []byte("theirs")}
					e.mu.Unlock()
				}
				if p.Cmd[0] == "ln" && !links {
					return 1
				}
				return e.coreutils(p)
			}
			err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, new(host.Sum))
			want := "new"
			if appears {
				want = "theirs"
			}
			if appears != errors.Is(err, host.ErrChanged) || !appears && err != nil {
				t.Errorf("%s, appears %v: %v", name, appears, err)
			}
			b.only(t, map[string]string{"/etc/f": want})
		}
	}
}

// We do not know if a link that hangs was made, so the error must not promise that nothing was written.
func TestWriteFileLinkHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.run = func(p *proc) int {
			code := e.coreutils(p)
			if p.Cmd[0] == "ln" {
				_, _ = io.Copy(io.Discard, p.in)
			}
			return code
		}
		err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, new(host.Sum))
		if err == nil || errors.Is(err, host.ErrChanged) || !strings.Contains(err.Error(), "ln did not end in time") {
			t.Errorf("got %v", err)
		}
		b.only(t, map[string]string{"/etc/f": "new"})
	})
}

// The new file is in place, but the name beside it can't be removed any more.
func TestWriteFileNameBesideStays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.run = func(p *proc) int {
			if p.Cmd[0] == "rm" {
				return 1
			}
			return e.coreutils(p)
		}
		err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, new(host.Sum))
		if !errors.Is(err, host.ErrNotDurable) {
			t.Errorf("got %v", err)
		}
		if f := b.files["/etc/f"]; f == nil || string(f.data) != "new" {
			t.Error("the new file is not there")
		}
	})
}

// Cancelled at the very last moment, a write still ends as cancelled and not as changed.
func TestWriteFileCancelledBeforeMove(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e, b := at(t, 0, "sync", func(files map[string]*file) {
		files["/data/f"] = &file{data: []byte("theirs")}
		cancel()
	})
	err := serve(t, e).WriteFile(ctx, "crowdsec", "/data/f", []byte("new"), 0o600, sumOf("old"))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	b.only(t, map[string]string{"/data/f": "theirs"})
}
