//go:build integration

package helper_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/docker"
	"github.com/hhftechnology/crowdsec-manager/internal/host/hosttest"
)

func realDocker(t *testing.T) *docker.Client {
	t.Helper()
	c, err := docker.New("unix:///var/run/docker.sock")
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

// inBox runs a command in the container without the helper.
func inBox(t *testing.T, box string, argv ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"exec", box}, argv...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%q: %v: %s", argv, err, out)
	}
	return strings.TrimSpace(string(out))
}

// plainFolders makes folders that only their owner can change, whatever umask Docker was started with.
type plainFolders struct{ host.Host }

func (p plainFolders) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if argv[0] == "mkdir" {
		argv = append([]string{"mkdir", "-m", "755"}, argv[1:]...)
	}
	return p.Host.Exec(ctx, target, argv, stdin, stdout, stderr)
}

func TestRealDockerBehavesLikeEveryHost(t *testing.T) {
	box := start(t, "alpine", "sleep", "600")
	inBox(t, box, "mkdir", "-m", "755", "/srv/host")
	c, _ := connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{
		{Name: "edge", In: agent.InDocker, Target: box, Commands: tools(), Folders: []string{"/srv/host"}, Programs: true},
	}}, realDocker(t), nil))
	hosttest.Run(t, plainFolders{helper.NewHost(c)}, "edge", "/srv/host")
}

// Two services in one container, each with a folder of its own, and links that lead out.
func TestRealFolders(t *testing.T) {
	box := start(t, "alpine", "sleep", "300")
	for _, argv := range [][]string{
		{"mkdir", "-m", "755", "/srv/a", "/srv/b", "/srv/a/sub"},
		{"cp", "/etc/hostname", "/srv/b/f"}, {"cp", "/etc/hostname", "/srv/a/f"},
		{"ln", "-s", "/etc/passwd", "/srv/a/out"}, {"ln", "-s", "../b", "/srv/a/folder"}, {"ln", "-s", "/srv/b/new", "/srv/a/new"},
		{"ln", "-s", "../f", "/srv/a/sub/in"},
	} {
		inBox(t, box, argv...)
	}
	before := inBox(t, box, "md5sum", "/etc/passwd", "/srv/b/f")
	c, _ := connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{
		{Name: "a", In: agent.InDocker, Target: box, Folders: []string{"/srv/a"}},
		{Name: "b", In: agent.InDocker, Target: box, Folders: []string{"/srv/b"}},
	}}, realDocker(t), nil))
	h := helper.NewHost(c)
	for _, path := range []string{"/srv/a/f", "/srv/a/sub/in"} {
		if err := h.WriteFile(t.Context(), "a", path, []byte(path), 0o600, nil); err != nil {
			t.Errorf("write %s: %v", path, err)
		}
		if got, err := h.ReadFile(t.Context(), "a", "/srv/a/f"); err != nil || string(got) != path {
			t.Errorf("read %s: %q, %v", path, got, err)
		}
	}
	for _, path := range []string{"/srv/b/f", "/etc/passwd", "/srv/a/out", "/srv/a/folder/f", "/srv/a/folder/new", "/srv/a/new", "/srv/a/../b/f", "/srv/a"} {
		if got, err := h.ReadFile(t.Context(), "a", path); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("read %s: %q, %v", path, got, err)
		}
		if err := h.WriteFile(t.Context(), "a", path, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("write %s: %v", path, err)
		}
	}
	if after := inBox(t, box, "md5sum", "/etc/passwd", "/srv/b/f"); after != before || inBox(t, box, "ls", "-A", "/srv/b") != "f" {
		t.Errorf("something outside changed: %s", after)
	}
}

func TestRealServiceAndLogs(t *testing.T) {
	box := start(t, "alpine", "sh", "-c", "echo begun; exec sleep 300")
	c, _ := connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{
		{Name: "edge", In: agent.InDocker, Target: box, Restart: true}, {Name: "gone", In: agent.InDocker},
	}}, realDocker(t), nil))
	h := helper.NewHost(c)
	before, err := h.Service(t.Context(), "edge", host.ActionStatus)
	if err != nil || !before.Running {
		t.Fatalf("status %+v, %v", before, err)
	}
	after, err := h.Service(t.Context(), "edge", host.ActionRestart)
	if err != nil || !after.Running || !after.Since.After(before.Since) {
		t.Errorf("restart: %+v, %v", after, err)
	}
	log, err := h.Logs(t.Context(), "edge", time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("begun\nbegun\n"))
	if _, err := io.ReadFull(log, got); err != nil || string(got) != "begun\nbegun\n" {
		t.Errorf("log = %q, %v", got, err)
	}
	_ = log.Close()
	for method, err := range map[string]error{
		"status": second(h.Service(t.Context(), "gone", host.ActionStatus)), "logs": second(h.Logs(t.Context(), "gone", time.Time{}, false)),
	} {
		if !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s of a missing container: %v", method, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

func TestRealFindPolicy(t *testing.T) {
	box := start(t, "--entrypoint", "sleep", "crowdsecurity/crowdsec", "300")
	p, err := agent.FindPolicy(t.Context(), realDocker(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Services {
		if s.Name != box {
			continue
		}
		c, _ := connect(t, agent.Handler("v3", p, realDocker(t), nil))
		var out strings.Builder
		if err := helper.NewHost(c).Exec(t.Context(), box, []string{"cscli", "version"}, nil, &out, &out); err != nil || !strings.Contains(out.String(), "version") {
			t.Errorf("cscli version: %q, %v", out.String(), err)
		}
		return
	}
	t.Errorf("CrowdSec is not in %+v", p)
}
