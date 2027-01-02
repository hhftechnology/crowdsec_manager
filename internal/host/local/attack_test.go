package local_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// folders makes two folders with a config.yaml each, as an unprivileged user and the administrator
// have them in one root.
func folders(t *testing.T) (root, open, protected string) {
	t.Helper()
	root = t.TempDir()
	open, protected = filepath.Join(root, "open"), filepath.Join(root, "protected")
	for _, dir := range []string{open, protected} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		put(t, dir+"/config.yaml", "old")
	}
	return root, open, protected
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// onLook calls do when the host looks at its context for the given time. The second look of WriteFile
// comes when the temporary file is there and nothing is written to it yet.
type onLook struct {
	context.Context
	look int
	do   func()
}

func (c *onLook) Err() error {
	if c.look--; c.look == 0 {
		c.do()
	}
	return c.Context.Err()
}

func TestFolderSwappedDuringWrite(t *testing.T) {
	root, open, protected := folders(t)
	ctx := &onLook{t.Context(), 2, func() {
		if err := os.Rename(open, root+"/moved"); err != nil {
			t.Error(err)
		}
		link(t, "protected", open)
	}}
	if err := newHost(t, root).WriteFile(ctx, "", open+"/config.yaml", []byte("new"), 0o600, nil); err != nil {
		t.Errorf("err = %v, want the write to end in the folder it began in", err)
	}
	if got := content(t, root+"/moved/config.yaml"); got != "new" {
		t.Errorf("the folder it began in holds %q", got)
	}
	if got := content(t, protected+"/config.yaml"); got != "old" {
		t.Errorf("the protected file holds %q", got)
	}
	for _, dir := range []string{root + "/moved", protected} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Errorf("%s holds %v, %v", dir, entries, err)
		}
	}
}

// attack swaps what is at path with other, again and again, while the host works for a second.
// work must come back: a swapped-in pipe once held it for ever.
func attack(t *testing.T, path, other string, work func()) {
	t.Helper()
	stop, stopped, worked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				if err := exchange(path, other); err != nil {
					t.Errorf("exchange: %v", err)
					return
				}
			}
		}
	}()
	go func() {
		defer close(worked)
		for end := time.Now().Add(time.Second); time.Now().Before(end); {
			work()
		}
	}()
	select {
	case <-worked:
	case <-time.After(10 * time.Second):
		t.Error("the host hangs")
	}
	close(stop)
	<-stopped
}

// exchange swaps two paths in one step, so the host never finds nothing. Any user can do this in a
// folder of their own. Package syscall has no name for it.
func exchange(a, b string) error {
	renameat2 := map[string]uintptr{"amd64": 316, "arm64": 276}[runtime.GOARCH]
	from, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	to, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	const here, swap = -100, 2 // AT_FDCWD, RENAME_EXCHANGE
	cwd := here
	_, _, errno := syscall.Syscall6(renameat2, uintptr(cwd), uintptr(unsafe.Pointer(from)), uintptr(cwd), uintptr(unsafe.Pointer(to)), swap, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// Without root both files are ours and cannot be told apart by owner; the test above needs no root.
func TestFolderSwapGivesNoFileAway(t *testing.T) {
	root, open, protected := folders(t)
	if err := os.Chown(open+"/config.yaml", 1234, 1234); err != nil {
		t.Logf("not root: %v", err)
	}
	link(t, "protected", root+"/link")
	before := owner(t, protected+"/config.yaml")
	h := newHost(t, root)
	attack(t, open, root+"/link", func() {
		_ = h.WriteFile(t.Context(), "", open+"/config.yaml", []byte("new"), 0o600, nil)
	})
	if after := owner(t, protected+"/config.yaml"); after != before {
		t.Errorf("the protected file now belongs to %d, it was %d", after, before)
	}
}

func owner(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Uid
}

func TestPipeInPlaceOfFolder(t *testing.T) {
	root, open, _ := folders(t)
	if err := syscall.Mkfifo(root+"/fifo", 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHost(t, root)
	attack(t, open, root+"/fifo", func() {
		_ = h.WriteFile(t.Context(), "", open+"/config.yaml", []byte("new"), 0o600, nil)
		_, _ = h.ReadFile(t.Context(), "", open+"/config.yaml")
	})
}

// Someone removed our temporary file. That is no reason to hide why the write stopped.
func TestTemporaryFileIsGone(t *testing.T) {
	root, open, _ := folders(t)
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &onLook{parent, 2, func() {
		temps, err := filepath.Glob(open + "/.csm-*")
		if err != nil || len(temps) != 1 {
			t.Fatalf("temporary files = %v, %v", temps, err)
		}
		if err := os.Remove(temps[0]); err != nil {
			t.Error(err)
		}
		cancel()
	}}
	err := newHost(t, root).WriteFile(ctx, "", open+"/config.yaml", []byte("new"), 0o600, nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// To the system alias/../file is next to what alias points at, and as text it is next to alias.
func TestDotsAfterALink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/real/sub", 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, root+"/file", "by text")
	put(t, root+"/real/file", "by the system")
	link(t, "real/sub", root+"/alias")
	link(t, "alias/../file", root+"/relative")
	link(t, root+"/alias/../file", root+"/absolute")

	h := newHost(t, root)
	for _, path := range []string{root + "/relative", root + "/absolute", root + "/alias/../file"} {
		if got, err := h.ReadFile(t.Context(), "", path); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("read %s = %q, %v, want ErrNotAllowed", path, got, err)
		}
		if err := h.WriteFile(t.Context(), "", path, []byte("new"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("write %s: err = %v, want ErrNotAllowed", path, err)
		}
	}
	if a, b := content(t, root+"/file"), content(t, root+"/real/file"); a != "by text" || b != "by the system" {
		t.Errorf("the files now hold %q and %q", a, b)
	}
}

// Who can write in the outer root can put a link where the inner root was.
func TestNestedRoots(t *testing.T) {
	top, outside := t.TempDir(), t.TempDir()
	put(t, outside+"/secret", "secret")
	inner := top + "/inner"
	link(t, outside, inner)
	detour := filepath.Dir(top) + "/z/../" + filepath.Base(top) // top again, but as text it sorts after inner
	for _, roots := range [][]string{{top, inner}, {inner, top}, {inner, top, top + "/", inner}, {inner, detour}} {
		h := newHost(t, roots...)
		if got, err := h.ReadFile(t.Context(), "", inner+"/secret"); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("roots %q: read = %q, %v, want ErrNotAllowed", roots, got, err)
		}
		if err := h.WriteFile(t.Context(), "", top+"/file", nil, 0o600, nil); err != nil {
			t.Errorf("roots %q: the outer root: %v", roots, err)
		}
	}
}
