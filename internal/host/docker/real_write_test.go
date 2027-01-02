//go:build integration

package docker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// asRoot runs a command in a container with the docker program, so a test does not rest on the client.
func asRoot(t *testing.T, box string, argv ...string) string {
	t.Helper()
	args := append([]string{"exec", "--privileged", "-u", "0", box}, argv...)
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%q: %v: %s", argv, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestRealWrite(t *testing.T) {
	for name, args := range map[string][]string{"root": nil, "user 1000": {"--user", "1000:1000"}} {
		t.Run(name, func(t *testing.T) {
			c := realClient(t)
			box := start(t, append(args, "alpine", "sleep", "300")...)
			write := func(p, text string, mode os.FileMode) {
				t.Helper()
				if err := c.WriteFile(t.Context(), box, p, []byte(text), mode, nil); err != nil {
					t.Fatal(err)
				}
			}
			const odd = "/srv/a b'$(id).yaml"
			write(odd, "first", 0o640)
			write(odd, "second", 0o604)
			if got, err := c.ReadFile(t.Context(), box, odd); err != nil || string(got) != "second" {
				t.Errorf("read %q, %v", got, err)
			}
			if got := asRoot(t, box, "stat", "-c", "%a %u:%g", odd); got != "604 0:0" {
				t.Errorf("mode and owner %q", got)
			}
			// Root's file in a folder of somebody else stays root's, and an owner's stays the owner's.
			asRoot(t, box, "chown", "1234:4321", "/srv")
			write(odd, "third", 0o600)
			asRoot(t, box, "chown", "1234:4321", odd)
			write(odd, "fourth", 0o640)
			if got := asRoot(t, box, "stat", "-c", "%a %u:%g", odd); got != "640 1234:4321" {
				t.Errorf("mode and owner %q", got)
			}
			asRoot(t, box, "chown", "0:0", "/srv") // a folder only root can change: root may do the work
			write(odd, "fifth", 0o640)
			if got := asRoot(t, box, "stat", "-c", "%a %u:%g", odd); got != "640 1234:4321" {
				t.Errorf("mode and owner in root's folder %q", got)
			}
			asRoot(t, box, "chown", "1234:4321", "/srv")
			asRoot(t, box, "chown", "99:99", odd)
			if err := c.WriteFile(t.Context(), box, odd, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("a file in the folder of another user: %v", err)
			}
			if got := asRoot(t, box, "ls", "-A", "/srv"); "/srv/"+got != odd {
				t.Errorf("files left behind: %q", got)
			}
			if got := asRoot(t, box, "cat", odd); got != "fifth" {
				t.Errorf("the file is now %q", got)
			}
		})
	}
}

// Root without its special rights can't change the folder of user 1000. Docker itself could, and
// the text would stay there.
func TestRealWriteWithoutRights(t *testing.T) {
	c := realClient(t)
	box := start(t, "--cap-drop", "ALL", "alpine", "sleep", "300")
	asRoot(t, box, "chown", "1000:1000", "/srv")
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o600, nil); err == nil {
		t.Error("no error")
	}
	if got := asRoot(t, box, "ls", "-A", "/srv"); got != "" {
		t.Errorf("files left behind: %q", got)
	}

	// Such a root can't even open the file of somebody else, but its owner can bring it to the disk.
	asRoot(t, box, "chown", "0:0", "/srv")
	asRoot(t, box, "touch", "/srv/f")
	asRoot(t, box, "chown", "1000:1000", "/srv/f")
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o600, nil); err != nil {
		t.Errorf("a file of user 1000 in root's folder: %v", err)
	}
	if got := asRoot(t, box, "stat", "-c", "%a %u:%g", "/srv/f"); got != "600 1000:1000" {
		t.Errorf("mode and owner %q", got)
	}
}

// Nor can such a root look into folders that are private to user 1000, but that user can.
func TestRealPrivateFolders(t *testing.T) {
	c := realClient(t)
	box := start(t, "--cap-drop", "ALL", "alpine", "sleep", "300")
	asRoot(t, box, "mkdir", "-p", "/srv/a/b")
	asRoot(t, box, "touch", "/srv/a/b/f")
	asRoot(t, box, "chmod", "700", "/srv/a", "/srv/a/b")
	asRoot(t, box, "chown", "-R", "1000:1000", "/srv/a")
	if err := c.WriteFile(t.Context(), box, "/srv/a/b/f", []byte("new"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if got := asRoot(t, box, "stat", "-c", "%a %u:%g", "/srv/a/b/f"); got != "600 1000:1000" {
		t.Errorf("mode and owner %q", got)
	}
	if got := asRoot(t, box, "cat", "/srv/a/b/f"); got != "new" {
		t.Errorf("the file is now %q", got)
	}
}

// Some folders give their own group to every new file. The file must keep the one it had.
func TestRealGroupOfFolder(t *testing.T) {
	c := realClient(t)
	box := start(t, "alpine", "sleep", "300")
	asRoot(t, box, "touch", "/srv/f")
	asRoot(t, box, "chown", "1000:1000", "/srv/f")
	asRoot(t, box, "chown", "1000:2000", "/srv")
	asRoot(t, box, "chmod", "2755", "/srv")
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o640, nil); err != nil {
		t.Fatal(err)
	}
	if got := asRoot(t, box, "stat", "-c", "%a %u:%g", "/srv/f"); got != "640 1000:1000" {
		t.Errorf("mode and owner %q", got)
	}
}

func TestRealTmpfs(t *testing.T) {
	c := realClient(t)
	box := start(t, "--tmpfs", "/t", "alpine", "sleep", "300")
	asRoot(t, box, "cp", "/etc/hostname", "/t/f")
	if _, err := c.ReadFile(t.Context(), box, "/t/f"); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("Docker now sees a tmpfs (%v); update the comment on ReadFile", err)
	}
	for _, p := range []string{"/t/f", "/t/new"} {
		if err := c.WriteFile(t.Context(), box, p, []byte("text"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if got := asRoot(t, box, "ls", "-A", "/t"); got != "f" {
		t.Errorf("files left behind: %q", got)
	}
	if out, err := exec.Command("docker", "diff", box).Output(); err != nil || strings.Contains(string(out), "/t/") {
		t.Errorf("text below the tmpfs: %s %v", out, err)
	}
}

// User 1000 owns /data/conf and swaps the folder, or the file, for a link into a folder of root, at
// the moments when our file shows up there.
func TestRealSwappedForLink(t *testing.T) {
	const (
		folder = `mv /data/conf /data/old; ln -s /etc/crowdsec /data/conf`
		target = `ln -s /etc/crowdsec /data/link; mv -T /data/link /data/conf/config.yaml`
	)
	for name, a := range map[string]struct{ when, do string }{
		"folder, at the empty file": {"-e", folder},
		"folder, at the text":       {"-s", folder},
		"file, at the text":         {"-s", target},
	} {
		t.Run(name, func(t *testing.T) {
			c := realClient(t)
			for range 5 {
				box := start(t, "alpine", "sleep", "300")
				asRoot(t, box, "mkdir", "-p", "/data/conf", "/etc/crowdsec")
				asRoot(t, box, "chmod", "755", "/data", "/data/conf", "/etc/crowdsec") // whatever umask Docker has
				for p, text := range map[string]string{"/data/conf/config.yaml": "mine", "/etc/crowdsec/config.yaml": "root's"} {
					if err := c.WriteFile(t.Context(), box, p, []byte(text), 0o600, nil); err != nil {
						t.Fatal(err)
					}
				}
				asRoot(t, box, "chown", "-R", "1000:1000", "/data")
				attack := `while :; do for f in /data/conf/config.yaml.*; do if [ ` + a.when + ` "$f" ]; then ` + a.do + `; exit; fi; done; done`
				if out, err := exec.Command("docker", "exec", "-d", "-u", "1000:1000", box, "sh", "-c", attack).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				err := c.WriteFile(t.Context(), box, "/data/conf/config.yaml", []byte("from manager"), 0o600, nil)
				t.Logf("write: %v; /data: %q", err, asRoot(t, box, "ls", "-l", "/data"))
				if got := asRoot(t, box, "stat", "-c", "%u", "/etc/crowdsec/config.yaml"); got != "0" {
					t.Errorf("root's file now belongs to %s", got)
				}
				if got := asRoot(t, box, "cat", "/etc/crowdsec/config.yaml"); got != "root's" {
					t.Errorf("root's file is now %q", got)
				}
				if got := asRoot(t, box, "ls", "-A", "/etc/crowdsec"); got != "config.yaml" {
					t.Errorf("root's folder holds %q", got)
				}
			}
		})
	}
}

// A single file mounted from the machine can't be replaced by a move.
func TestRealMountedFile(t *testing.T) {
	onHost := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(onHost, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := realClient(t)
	box := start(t, "-v", onHost+":/srv/f", "alpine", "sleep", "300")
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "mount its folder") {
		t.Errorf("got %v", err)
	}
	if got := asRoot(t, box, "cat", "/srv/f"); got != "old" {
		t.Errorf("the file is now %q", got)
	}
	if got := asRoot(t, box, "ls", "-A", "/srv"); got != "f" {
		t.Errorf("files left behind: %q", got)
	}
}

// hosttest cancels when the host looks at its context; this cancels by the clock, also in the
// middle of what Docker does.
func TestRealWriteCancelled(t *testing.T) {
	c := realClient(t)
	box := start(t, "alpine", "sleep", "300")
	old, fresh := strings.Repeat("o", 1000), strings.Repeat("n", 3<<20)
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte(old), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	for after := time.Duration(0); ; after += 15 * time.Millisecond {
		ctx, cancel := context.WithTimeout(t.Context(), after)
		err := c.WriteFile(ctx, box, "/srv/f", []byte(fresh), 0o600, nil)
		cancel()
		want := old
		if err == nil {
			want = fresh
		}
		got, readErr := c.ReadFile(t.Context(), box, "/srv/f")
		if readErr != nil || string(got) != want {
			t.Errorf("cancelled after %v (%v): %d bytes, %v", after, err, len(got), readErr)
		}
		if files := asRoot(t, box, "ls", "-A", "/srv"); files != "f" {
			t.Errorf("cancelled after %v: files %q", after, files)
		}
		if err == nil || t.Failed() {
			return
		}
	}
}
