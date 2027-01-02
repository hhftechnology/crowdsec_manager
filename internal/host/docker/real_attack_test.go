//go:build integration

package docker

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const wanted = "/data/conf/config.yaml"

// victim is a container where user 1000 owns /data, and /etc/crowdsec is root's.
func victim(t *testing.T, program string) string {
	t.Helper()
	box := start(t, "alpine", "sleep", "300")
	if out, err := exec.Command("docker", "cp", program, box+":/usr/bin/attack").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	asRoot(t, box, "mkdir", "-p", "/data/conf", "/etc/crowdsec")
	asRoot(t, box, "chmod", "755", "/data", "/data/conf", "/etc/crowdsec")
	asRoot(t, box, "cp", "/etc/hostname", wanted)
	asRoot(t, box, "cp", "/etc/alpine-release", "/etc/crowdsec/config.yaml")
	asRoot(t, box, "chown", "-R", "1000:1000", "/data")
	return box
}

// unharmed fails when anything of root's changed.
func unharmed(t *testing.T, box string) {
	t.Helper()
	if got := asRoot(t, box, "ls", "-A", "/etc/crowdsec"); got != "config.yaml" {
		t.Errorf("root's folder holds %q", got)
	}
	if got := asRoot(t, box, "stat", "-c", "%u", "/etc/crowdsec/config.yaml"); got != "0" {
		t.Errorf("root's file belongs to %s", got)
	}
	asRoot(t, box, "cmp", "/etc/crowdsec/config.yaml", "/etc/alpine-release")
	if got := asRoot(t, box, "find", "/etc", "-name", "planted"); got != "" {
		t.Error("root made a file where a planted link led")
	}
}

func attackProgram(t *testing.T) string {
	t.Helper()
	program := filepath.Join(t.TempDir(), "attack")
	build := exec.Command("go", "build", "-o", program, "./testdata/attack")
	build.Env = append(os.Environ(), "CGO_ENABLED=0") // alpine has no glibc
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return program
}

func TestRealAttacks(t *testing.T) {
	program := attackProgram(t)
	for _, a := range []struct {
		name   string
		rounds int
		owner  string // of the file
	}{
		{"swap", 5, "1000:1000"}, {"swap and back", 8, "1000:1000"}, {"plant", 1, "0:0"},
	} {
		t.Run(a.name, func(t *testing.T) {
			c := realClient(t)
			for range a.rounds {
				box := victim(t, program)
				asRoot(t, box, "chown", a.owner, wanted)
				if out, err := exec.Command("docker", "exec", "-d", "-u", "1000:1000", box, "attack", a.name).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				<-time.After(300 * time.Millisecond) // the attacker gets ready
				writes, failed := 0, 0
				for began := time.Now(); writes == 0 || a.name == "plant" && time.Since(began) < 15*time.Second; writes++ {
					if err := c.WriteFile(t.Context(), box, wanted, []byte("from manager"), 0o600, nil); err != nil {
						failed++
					}
				}
				t.Logf("%d writes, %d refused", writes, failed)
				if unharmed(t, box); t.Failed() {
					return
				}
			}
		})
	}
}

// User 2000 may change the folder of user 1000's file, and must not reach another file of user 1000.
func TestRealSharedFolder(t *testing.T) {
	c := realClient(t)
	box := victim(t, attackProgram(t))
	asRoot(t, box, "cp", "/etc/alpine-release", "/home/key")
	asRoot(t, box, "chown", "1000:1000", "/home/key")
	asRoot(t, box, "chmod", "600", "/home/key")
	asRoot(t, box, "chown", "1000:2000", "/data/conf")
	asRoot(t, box, "chmod", "775", "/data/conf")
	if out, err := exec.Command("docker", "exec", "-d", "-u", "2000:2000", box, "attack", "share").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	<-time.After(300 * time.Millisecond) // the attacker gets ready
	for range 3 {
		err := c.WriteFile(t.Context(), box, wanted, []byte("from manager"), 0o640, nil)
		if !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("write: %v", err)
		}
		t.Log(err)
	}
	if got := asRoot(t, box, "stat", "-c", "%a", "/home/key"); got != "600" {
		t.Errorf("the mode of the private file is now %s", got)
	}
	asRoot(t, box, "cmp", "/home/key", "/etc/alpine-release")

	// Root's file there stays writable, and so does the user's once the folder is theirs alone.
	asRoot(t, box, "chown", "0:0", wanted)
	if err := c.WriteFile(t.Context(), box, wanted, []byte("root's"), 0o644, nil); err != nil {
		t.Errorf("root's file in a shared folder: %v", err)
	}
	asRoot(t, box, "chown", "1000:1000", wanted)
	asRoot(t, box, "chmod", "755", "/data/conf")
	if err := c.WriteFile(t.Context(), box, wanted, []byte("new"), 0o644, nil); err != nil {
		t.Errorf("after the right was taken away: %v", err)
	}
	asRoot(t, box, "cmp", "/home/key", "/etc/alpine-release")
}

// Links that were there before, so there is no race to win.
func TestRealFixedLinks(t *testing.T) {
	program := attackProgram(t)
	c := realClient(t)
	for name, a := range map[string]struct {
		attack [][]string
		path   string
	}{
		"folder":           {[][]string{{"mv", "/data/conf", "/data/old"}, {"ln", "-s", "/etc/crowdsec", "/data/conf"}}, wanted},
		"folder, new file": {[][]string{{"mv", "/data/conf", "/data/old"}, {"ln", "-s", "/etc/crowdsec", "/data/conf"}}, "/data/conf/new.yaml"},
		"file":             {[][]string{{"ln", "-sf", "/etc/crowdsec/config.yaml", wanted}}, wanted},
		"behind root's":    {[][]string{{"ln", "-sf", "/etc/crowdsec/config.yaml", wanted}}, "/srv/link"},
	} {
		t.Run(name, func(t *testing.T) {
			box := victim(t, program)
			asRoot(t, box, "ln", "-s", wanted, "/srv/link")
			for _, argv := range a.attack {
				args := append([]string{"exec", "-u", "1000:1000", box}, argv...)
				if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
					t.Fatalf("%q: %v: %s", argv, err, out)
				}
			}
			if err := c.WriteFile(t.Context(), box, a.path, []byte("from manager"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("write: %v", err)
			}
			if got, err := c.ReadFile(t.Context(), box, a.path); name != "folder, new file" && !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("read: %q, %v", got, err)
			}
			unharmed(t, box)
		})
	}
}
