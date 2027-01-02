package local_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/hosttest"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

func newHost(t *testing.T, roots ...string) *local.Host {
	t.Helper()
	h, err := local.New(roots...)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, to, path string) {
	t.Helper()
	if err := os.Symlink(to, path); err != nil {
		t.Fatal(err)
	}
}

func TestLocalBehavesLikeEveryHost(t *testing.T) {
	dir := t.TempDir()
	hosttest.Run(t, newHost(t, dir), "any.service", dir)
}

func TestNewRefusesRelativeRoots(t *testing.T) {
	for _, root := range []string{"", "etc", "../etc"} {
		if _, err := local.New("/etc/crowdsec", root); err == nil {
			t.Errorf("root %q was accepted", root)
		}
	}
}

func TestPathOutsideRoot(t *testing.T) {
	top := t.TempDir()
	root, outside := filepath.Join(top, "root"), filepath.Join(top, "root-of-another")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret")
	put(t, secret, "secret")
	link(t, secret, filepath.Join(root, "absolute"))
	link(t, "../root-of-another/secret", filepath.Join(root, "relative"))
	link(t, outside, filepath.Join(root, "folder"))
	link(t, "absolute", filepath.Join(root, "chain"))
	link(t, filepath.Join(outside, "new"), filepath.Join(root, "dangling"))

	h := newHost(t, root)
	for name, path := range map[string]string{
		"dots":                 root + "/../root-of-another/secret",
		"dots to etc":          root + "/../../../../../../../../etc/passwd",
		"absolute":             secret,
		"relative path":        "../etc/passwd",
		"empty path":           "",
		"absolute link":        root + "/absolute",
		"relative link":        root + "/relative",
		"linked folder":        root + "/folder/secret",
		"new in linked folder": root + "/folder/new",
		"link to a link":       root + "/chain",
		"link to nothing":      root + "/dangling",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := h.ReadFile(t.Context(), "", path); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("read = %q, %v, want ErrNotAllowed", got, err)
			}
			if err := h.WriteFile(t.Context(), "", path, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("write: err = %v, want ErrNotAllowed", err)
			}
		})
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != "secret" {
		t.Errorf("the file outside now holds %q, %v", got, err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Errorf("the folder outside now holds %v, %v", entries, err)
	}
}

// Nginx keeps its sites this way: enabled sites are links into another folder.
func TestLinkIntoAnotherRoot(t *testing.T) {
	top := t.TempDir()
	enabled, available := filepath.Join(top, "enabled"), filepath.Join(top, "available")
	for _, dir := range []string{enabled, available} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, available+"/site", "old")
	link(t, available+"/site", enabled+"/absolute")
	link(t, "../available/site", enabled+"/relative")
	link(t, "../available/later", enabled+"/dangling")

	// A root that is itself a link must work by both of its names.
	alias := filepath.Join(top, "alias")
	link(t, enabled, alias)
	h := newHost(t, alias, available)
	for _, path := range []string{alias + "/absolute", alias + "/relative", enabled + "/relative"} {
		if err := h.WriteFile(t.Context(), "", path, []byte(path), 0o600, nil); err != nil {
			t.Fatal(err)
		}
		if got, err := h.ReadFile(t.Context(), "", available+"/site"); err != nil || string(got) != path {
			t.Errorf("after writing %s: %q, %v", path, got, err)
		}
	}
	if err := h.WriteFile(t.Context(), "", alias+"/dangling", []byte("x"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(available + "/later"); err != nil || string(got) != "x" {
		t.Errorf("the target of the dangling link holds %q, %v", got, err)
	}
}

func TestLinksInACircle(t *testing.T) {
	dir := t.TempDir()
	link(t, "b", dir+"/a")
	link(t, "a", dir+"/b")
	if _, err := newHost(t, dir).ReadFile(t.Context(), "", dir+"/a"); err == nil {
		t.Error("want an error")
	}
}

func TestRootThatComesLater(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "crowdsec")
	h := newHost(t, dir)
	if _, err := h.ReadFile(t.Context(), "", dir+"/file"); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("read: err = %v, want ErrNotFound", err)
	}
	if err := h.WriteFile(t.Context(), "", dir+"/file", nil, 0o600, nil); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("write: err = %v, want ErrNotFound", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile(t.Context(), "", dir+"/file", []byte("x"), 0o600, nil); err != nil {
		t.Errorf("after the package was installed: %v", err)
	}
}

func TestPathThroughAFile(t *testing.T) {
	dir := t.TempDir()
	put(t, dir+"/file", "x")
	if _, err := newHost(t, dir).ReadFile(t.Context(), "", dir+"/file/below"); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(dir+"/fifo", 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHost(t, dir, "/dev")
	for _, path := range []string{dir + "/fifo", "/dev/zero"} {
		if _, err := h.ReadFile(t.Context(), "", path); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("read %s: err = %v, want ErrNotAllowed", path, err)
		}
		if err := h.WriteFile(t.Context(), "", path, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("write %s: err = %v, want ErrNotAllowed", path, err)
		}
	}
}

func TestReadCancelled(t *testing.T) {
	dir := t.TempDir()
	put(t, dir+"/file", "x")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := newHost(t, dir).ReadFile(ctx, "", dir+"/file"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}
