package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// only fails when the container holds other files than these; /etc is always there.
func (b *box) only(t *testing.T, want map[string]string) {
	t.Helper()
	for p, f := range b.files {
		if f.dir || f.link != "" {
			continue
		}
		if text, ok := want[p]; !ok || text != string(f.data) {
			t.Errorf("unexpected file %s: %.40q", p, f.data)
		}
	}
	for p := range want {
		if b.files[p] == nil {
			t.Errorf("%s is missing", p)
		}
	}
}

func TestReadFile(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	full := bytes.Repeat([]byte("x"), 4<<20)
	b.files["/etc/full"] = &file{data: full}
	b.files["/etc/empty"] = &file{}
	b.files["/etc/link"] = &file{link: "/etc/full"}
	b.files["/etc/broken"] = &file{link: "/etc/nothing"}
	b.files["/etc/loop"] = &file{link: "/etc/loop"}
	c := serve(t, e)
	for p, want := range map[string][]byte{"/etc/full": full, "/etc/link": full, "/etc/empty": {}} {
		got, err := c.ReadFile(t.Context(), "crowdsec", p)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, p, got, want)
	}
	for _, p := range []string{"/etc/nothing", "/etc/broken"} {
		if _, err := c.ReadFile(t.Context(), "crowdsec", p); !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/etc", "/etc/loop", "etc/full", ""} {
		if _, err := c.ReadFile(t.Context(), "crowdsec", p); err == nil {
			t.Errorf("%q: no error", p)
		}
	}
}

func TestReadFileTooLarge(t *testing.T) {
	sent := make(chan int64, 1)
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		const size = 5 << 20
		tw := tar.NewWriter(w)
		_ = tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: size})
		n, _ := io.Copy(tw, io.LimitReader(zeros{}, size))
		sent <- n
	}))
	if _, err := c.ReadFile(t.Context(), "crowdsec", "/big"); !errors.Is(err, host.ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if n := <-sent; n > 4<<20 {
		t.Fatalf("%d bytes were read", n)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestReadFileCutOff(t *testing.T) {
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tw := tar.NewWriter(w)
		_ = tw.WriteHeader(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Size: 100})
		_, _ = io.WriteString(tw, "half")
	}))
	if got, err := c.ReadFile(t.Context(), "crowdsec", "/f"); err == nil {
		t.Fatalf("half a file was returned: %q", got)
	}
}

func TestWriteFile(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/old"] = &file{data: []byte("old"), mode: 0o644, uid: 1000, gid: 1001}
	b.files["/etc/link"] = &file{link: "/etc/old"}
	b.files["/etc/new.csm-new"] = &file{data: []byte("left by a crash")}
	c := serve(t, e)
	for _, p := range []string{"/etc/link", "/etc/new"} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("fresh"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	b.only(t, map[string]string{"/etc/old": "fresh", "/etc/new": "fresh"})
	if f := b.files["/etc/old"]; f.uid != 1000 || f.gid != 1001 || f.mode != 0o640 {
		t.Errorf("old file: owner %d:%d, mode %o", f.uid, f.gid, f.mode)
	}
	if f := b.files["/etc/new"]; f.uid != 0 || f.gid != 0 || f.mode != 0o640 {
		t.Errorf("new file: owner %d:%d, mode %o", f.uid, f.gid, f.mode)
	}
	if b.files["/etc/link"].link == "" {
		t.Error("the link was replaced")
	}
}

func TestWriteFileRefused(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/dirlink"] = &file{link: "/etc"}
	b.files["/etc/blocked.csm-new"] = &file{dir: true}
	c := serve(t, e)
	for _, p := range []string{"/etc", "/etc/dirlink", "/etc/blocked", "relative", "/nowhere/file"} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("x"), 0o600); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
	b.only(t, nil)
}

// The move fails: for example a file that is itself a mount can't be replaced.
func TestWriteFileMoveFails(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/f"] = &file{data: []byte("old")}
	b.run = func(p *proc) int {
		if p.Cmd[0] == "mv" {
			return 1
		}
		return e.coreutils(p)
	}
	err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600)
	if _, ok := errors.AsType[*host.ExitError](err); !ok {
		t.Fatalf("got %v", err)
	}
	b.only(t, map[string]string{"/etc/f": "old"})
}

// Cancelled while Docker unpacks: the old file stays and the new one is cleaned up.
func TestWriteFileCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.files["/etc/f"] = &file{data: []byte("old")}
		ctx, cancel := context.WithCancel(t.Context())
		c := inMemory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				cancel()
				<-time.After(time.Second) // fake time: Docker finishes what it began
			}
			e.ServeHTTP(w, r)
		}))
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		b.only(t, map[string]string{"/etc/f": "old"})
	})
}

// Docker hangs: a cancelled write still returns.
func TestWriteFileHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		e.add("crowdsec", "1", nil)
		ctx, cancel := context.WithCancel(t.Context())
		c := inMemory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				_, _ = io.Copy(io.Discard, r.Body)
				cancel()
				<-r.Context().Done()
				return
			}
			e.ServeHTTP(w, r)
		}))
		start := time.Now()
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600); err == nil {
			t.Error("no error")
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("returned after %v", d)
		}
	})
}

// Two writes share the name of the new file, so they must not overlap.
func TestWriteFileOneAtATime(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	c := serve(t, e)
	done := make(chan error)
	texts := []string{strings.Repeat("a", 100_000), strings.Repeat("b", 100_000)}
	for _, text := range texts {
		go func() { done <- c.WriteFile(t.Context(), "crowdsec", "/etc/f", []byte(text), 0o600) }()
	}
	for range texts {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if got := string(b.files["/etc/f"].data); got != texts[0] && got != texts[1] {
		t.Error("the two texts are mixed")
	}
}
