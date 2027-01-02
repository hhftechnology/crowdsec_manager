package hosttest

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const maxFile = 4 << 20

func (k kit) write(t *testing.T, file, data string, mode fs.FileMode) {
	t.Helper()
	if err := k.host.WriteFile(t.Context(), k.target, file, []byte(data), mode, nil); err != nil {
		t.Fatalf("write %s: %v", file, err)
	}
}

// holds fails unless file has exactly this content and mode ("640"), and nothing but it is in its folder.
func (k kit) holds(t *testing.T, file, data, mode string) {
	t.Helper()
	got, err := k.host.ReadFile(t.Context(), k.target, file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	if string(got) != data {
		t.Errorf("%s holds %d bytes, want the %d expected ones", file, len(got), len(data))
	}
	if got := strings.TrimSpace(k.must(t, "stat", "-c", "%a", file)); got != mode {
		t.Errorf("mode = %s, want %s", got, mode)
	}
	if got := k.must(t, "ls", "-A", path.Dir(file)); got != path.Base(file)+"\n" {
		t.Errorf("the folder holds %q, want only %s", got, path.Base(file))
	}
}

func writeRead(t *testing.T, k kit) {
	for name, c := range map[string]struct {
		data string
		mode fs.FileMode
		want string
	}{
		"every byte":  {strings.Repeat(everyByte(), 1<<10), 0o640, "640"},
		"empty":       {"", 0o600, "600"},
		"open to all": {"x", 0o666, "666"}, // what a umask would change
		"program":     {"x", 0o755, "755"},
		"no setuid":   {"x", 0o755 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky, "755"},
		"--odd $(id)": {"x", 0o644, "644"},
	} {
		file := path.Join(k.folder(t, "new "+name), name)
		k.write(t, file, c.data, c.mode)
		k.holds(t, file, c.data, c.want)
	}
}

func overwrite(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "overwrite"), "file")
	k.write(t, file, "a long first text", 0o644)
	k.write(t, file, "short", 0o600)
	k.holds(t, file, "short", "600")
}

func keepsOwner(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "owner"), "file")
	k.write(t, file, "old", 0o640)
	// Only root may give a file away. Without root the file keeps the owner it has, which is checked too.
	if _, _, err := k.run(t, nil, "chown", "1234:2345", file); err != nil {
		t.Logf("not root, so the owner stays our own: %v", err)
	}
	before := k.must(t, "stat", "-c", "%u:%g", file)
	k.write(t, file, "new", 0o640)
	if after := k.must(t, "stat", "-c", "%u:%g", file); after != before {
		t.Errorf("owner = %s, want %s", after, before)
	}
	k.holds(t, file, "new", "640")
}

// A file that is replaced gets a new inode. One that is emptied and filled again keeps it, and a
// program that reads at that moment, or a power cut, finds half a file.
func replacesFile(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "replace"), "file")
	k.write(t, file, "old", 0o600)
	before := k.must(t, "stat", "-c", "%i", file)
	k.write(t, file, "new", 0o600)
	if after := k.must(t, "stat", "-c", "%i", file); after == before {
		t.Error("the file was changed in place")
	}
}

func linksStay(t *testing.T, k kit) {
	for name, absolute := range map[string]bool{"relative": false, "absolute": true} {
		dir, links := k.folder(t, name+"-real"), k.folder(t, name+"-links")
		file, link := path.Join(dir, "file"), path.Join(links, "link")
		to := path.Join("..", name+"-real", "file")
		if absolute {
			to = file
		}
		k.write(t, file, "old", 0o600)
		k.must(t, "ln", "-s", to, link)
		k.write(t, link, "new", 0o600)
		k.must(t, "test", "-L", link)
		k.holds(t, file, "new", "600")
		if got, err := k.host.ReadFile(t.Context(), k.target, link); err != nil || string(got) != "new" {
			t.Errorf("read through the %s link = %q, %v", name, got, err)
		}
		if got := k.must(t, "ls", "-A", links); got != "link\n" {
			t.Errorf("the folder of the link holds %q", got)
		}
	}
}

func folderIsNoFile(t *testing.T, k kit) {
	dir := k.folder(t, "folder")
	if err := k.host.WriteFile(t.Context(), k.target, dir, []byte("x"), 0o600, nil); err == nil {
		t.Error("writing to a folder worked")
	}
	if _, err := k.host.ReadFile(t.Context(), k.target, dir); err == nil {
		t.Error("reading a folder worked")
	}
	if got := k.must(t, "ls", "-A", dir); got != "" {
		t.Errorf("the folder now holds %q", got)
	}
}

func missingFile(t *testing.T, k kit) {
	_, err := k.host.ReadFile(t.Context(), k.target, path.Join(k.dir, "absent"))
	if !errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func missingFolder(t *testing.T, k kit) {
	err := k.host.WriteFile(t.Context(), k.target, path.Join(k.dir, "absent", "file"), []byte("x"), 0o600, nil)
	if !errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func sizeLimit(t *testing.T, k kit) {
	dir := k.folder(t, "size")
	// dd puts one byte at the end of an empty file, which makes it exactly this long.
	k.must(t, "dd", "if=/dev/zero", "of="+dir+"/largest", "bs=1", "count=1", "seek=4194303")
	k.must(t, "dd", "if=/dev/zero", "of="+dir+"/larger", "bs=1", "count=1", "seek=4194304")

	if got, err := k.host.ReadFile(t.Context(), k.target, dir+"/largest"); err != nil || len(got) != maxFile {
		t.Errorf("4 MB: %d bytes, %v", len(got), err)
	}
	if _, err := k.host.ReadFile(t.Context(), k.target, dir+"/larger"); !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("4 MB and one byte: err = %v, want ErrTooLarge", err)
	}

	// What could not be read back is not written either.
	file := path.Join(k.folder(t, "size of a write"), "file")
	k.write(t, file, strings.Repeat("x", maxFile), 0o600)
	err := k.host.WriteFile(t.Context(), k.target, file, make([]byte, maxFile+1), 0o600, nil)
	if !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("write 4 MB and one byte: err = %v, want ErrTooLarge", err)
	}
	k.holds(t, file, strings.Repeat("x", maxFile), "600")
}
