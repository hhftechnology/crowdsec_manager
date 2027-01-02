package local

import (
	"errors"
	"os"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// A folder that cannot be synced is hard to come by, so a closed one stands in for it.
func TestFolderNotSynced(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := syncFolder(dir); err != nil {
		t.Errorf("err = %v", err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syncFolder(dir); !errors.Is(err, host.ErrNotDurable) || !errors.Is(err, os.ErrClosed) {
		t.Errorf("err = %v, want ErrNotDurable and its cause", err)
	}
}

// A folder can't have a second name, just like a file on a file system without hard links.
func TestPlaceWithoutLinks(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"/new", "/late"} {
		if err := os.Mkdir(dir+name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if linked, err := intoPlace(root, "new", "name", new(host.Sum)); linked || err != nil {
		t.Errorf("free name: linked %v, err = %v", linked, err)
	}
	if _, err := intoPlace(root, "late", "name", new(host.Sum)); !errors.Is(err, host.ErrChanged) {
		t.Errorf("taken name: err = %v, want ErrChanged", err)
	}
}

// The new file has its name, but the one it had before stays: here because a full folder took it.
func TestNameStaysAfterLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/temp/full", 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := dropName(root, "temp"); !errors.Is(err, host.ErrNotDurable) {
		t.Errorf("err = %v, want ErrNotDurable", err)
	}
	if err := dropName(root, "gone"); err != nil {
		t.Errorf("already gone: err = %v", err)
	}
}
