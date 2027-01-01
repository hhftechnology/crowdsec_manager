//go:build integration

package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/hosttest"
)

func realClient(t *testing.T) *Client {
	t.Helper()
	c, err := New("unix:///var/run/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// start runs alpine with a name of its own and removes it afterwards.
func start(t *testing.T, args ...string) string {
	t.Helper()
	name := "csm-test-" + strings.ToLower(rand.Text()[:10])
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	args = append([]string{"run", "-d", "--init", "--name", name}, args...)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	return name
}

func output(t *testing.T, c *Client, target string, argv ...string) string {
	t.Helper()
	var out strings.Builder
	if err := c.Exec(t.Context(), target, argv, nil, &out, nil); err != nil {
		t.Fatalf("%q: %v", argv, err)
	}
	return strings.TrimSpace(out.String())
}

// plainFolders makes folders that only their owner can change. With a Docker that was started with
// umask 0, mkdir leaves them open to everyone, and WriteFile rightly refuses a user's file there.
type plainFolders struct{ *Client }

func (p plainFolders) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if argv[0] == "mkdir" {
		argv = append([]string{"mkdir", "-m", "755"}, argv[1:]...)
	}
	return p.Client.Exec(ctx, target, argv, stdin, stdout, stderr)
}

// Every host must behave the same; root owns the folder here.
func TestRealHost(t *testing.T) {
	c := realClient(t)
	box := start(t, "alpine", "sleep", "600")
	output(t, c, box, "mkdir", "-m", "755", "/srv/host")
	hosttest.Run(t, plainFolders{c}, box, "/srv/host")
}

func TestRealExec(t *testing.T) {
	c := realClient(t)
	box := start(t, "--user", "1000", "alpine", "sleep", "300")
	if got := output(t, c, box, "id", "-u"); got != "1000" {
		t.Errorf("ran as user %s", got)
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	var out bytes.Buffer
	if err := c.Exec(t.Context(), box, []string{"cat"}, bytes.NewReader(big), &out, nil); err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "cat", out.Bytes(), big)

	out.Reset()
	if err := c.Exec(t.Context(), box, []string{"head", "-c", "3"}, bytes.NewReader(big), &out, nil); err != nil || out.String() != "012" {
		t.Errorf("a command that reads little: %q, %v", out.String(), err)
	}
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	if err := c.Exec(t.Context(), box, []string{"true"}, r, nil, nil); err != nil {
		t.Errorf("input that blocks: %v", err)
	}
	if err := c.Exec(t.Context(), box, []string{"cat"}, brokenReader{}, nil, nil); err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Errorf("input that fails: %v", err)
	}
	for code, argv := range map[int][]string{1: {"ls", "/nowhere"}, 127: {"no-such-command"}} {
		err := c.Exec(t.Context(), box, argv, nil, nil, nil)
		if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Code != code {
			t.Errorf("%q: %v", argv, err)
		}
	}

	id, err := exec.Command("docker", "inspect", "-f", "{{.Id}}", box).Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Exec(t.Context(), string(id[:12]), []string{"true"}, nil, nil, nil); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("the start of an id: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := c.Exec(ctx, box, []string{"sleep", "3"}, nil, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("cancelled: %v", err)
	}
	if d := time.Since(began); d > time.Second {
		t.Errorf("returned after %v", d)
	}
	// What the comment on Exec says: the command itself runs on.
	if got := output(t, c, box, "pgrep", "-f", "sleep 3$"); got == "" {
		t.Error("Docker now stops a command when we hang up; update the comment on Exec")
	}
}

func TestRealServiceAndLogs(t *testing.T) {
	c := realClient(t)
	for name, tty := range map[string]bool{"frames": false, "terminal": true} {
		t.Run(name, func(t *testing.T) {
			args := []string{"alpine", "sh", "-c", "echo out; echo err >&2; exec sleep 300"}
			if tty {
				args = append([]string{"-t"}, args...)
			}
			box := start(t, args...)
			before, err := c.Service(t.Context(), box, host.ActionStatus)
			if err != nil || !before.Running || time.Since(before.Since) > time.Minute {
				t.Fatalf("status %+v, %v", before, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			r, err := c.Logs(ctx, box, time.Time{}, true)
			if err != nil {
				t.Fatal(err)
			}
			readUntil(t, r, "err")
			// What the container writes now must arrive while we follow.
			if err := c.Exec(t.Context(), box, []string{"tee", "/proc/1/fd/1"}, strings.NewReader("later\n"), nil, nil); err != nil {
				t.Fatal(err)
			}
			readUntil(t, r, "later")
			_ = r.Close()

			// Docker's own record shows the signal. A trap in the container would not do: when
			// Docker was started with SIGHUP ignored, some containers inherit that.
			if _, err := c.Service(t.Context(), box, host.ActionReload); err != nil {
				t.Error(err)
			}
			if got := signals(t, box); got != "1" {
				t.Errorf("reload sent signals %q, want 1", got)
			}

			after, err := c.Service(t.Context(), box, host.ActionRestart)
			if err != nil || !after.Running || !after.Since.After(before.Since) {
				t.Errorf("restart: %+v, %v", after, err)
			}
			r, err = c.Logs(t.Context(), box, time.Now().Add(time.Hour), false)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(r); err != nil || len(got) != 0 {
				t.Errorf("logs of the future: %q, %v", got, err)
			}
			_ = r.Close()
		})
	}
}

// signals lists the signals Docker sent to a container so far.
func signals(t *testing.T, box string) string {
	t.Helper()
	now := time.Now() // to the nanosecond: "0s" would leave out the current second
	until := fmt.Sprintf("%d.%09d", now.Unix(), now.Nanosecond())
	out, err := exec.Command("docker", "events", "--since", "10m", "--until", until,
		"--filter", "container="+box, "--filter", "event=kill", "--format", "{{.Actor.Attributes.signal}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func readUntil(t *testing.T, r io.Reader, want string) {
	t.Helper()
	var got []byte
	buf := make([]byte, 512)
	for !bytes.Contains(got, []byte(want)) {
		n, err := r.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("logs ended with %v before %q: %q", err, want, got)
		}
	}
}

func TestRealList(t *testing.T) {
	c := realClient(t)
	box := start(t, "--label", "csm=test", "-v", t.TempDir()+":/data:ro", "alpine", "sleep", "300")
	list, err := c.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(f Container) bool { return f.Name == box })
	if i < 0 {
		t.Fatalf("%s is not in %+v", box, list)
	}
	if got := list[i]; got.State != "running" || got.Image != "alpine" || got.Labels["csm"] != "test" ||
		len(got.Mounts) != 1 || got.Mounts[0].Destination != "/data" || got.Mounts[0].RW {
		t.Errorf("got %+v", got)
	}
}
