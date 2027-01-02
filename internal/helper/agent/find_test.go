package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/docker"
)

type fakeDocker struct {
	list []docker.Container
	err  error
}

func (f fakeDocker) List(context.Context) ([]docker.Container, error) { return f.list, f.err }

// units is a machine with these systemd units. It fails a test that does more than look.
type units struct {
	host.Host
	t     *testing.T
	names []string
	err   error
}

func (u units) Service(_ context.Context, name string, a host.Action) (host.Status, error) {
	if a != host.ActionStatus {
		u.t.Errorf("%s of %s while looking", a, name)
	}
	if slices.Contains(u.names, name) {
		return host.Status{}, nil
	}
	return host.Status{}, u.err
}

func TestFindPolicy(t *testing.T) {
	boxes := fakeDocker{list: []docker.Container{
		{Name: "web", Image: "traefik:v3.5"},
		{Name: "crowdsec", Image: "ghcr.io:443/crowdsecurity/crowdsec:v1.7.3@sha256:00"},
		{Name: "second", Image: "crowdsecurity/crowdsec", State: "exited"},
		{Name: "npm", Image: "docker.io/jc21/nginx-proxy-manager:latest"},
		{Name: "database", Image: "postgres:18"},
		{Name: "fake", Image: "someone/crowdsec"},
		{Name: "bouncer", Image: "fbonalair/traefik-crowdsec-bouncer"},
	}}
	got, err := FindPolicy(t.Context(), boxes, units{t: t, names: []string{"crowdsec", "nginx"}, err: host.ErrNotFound})
	if err != nil {
		t.Fatal(err)
	}
	cs := Service{In: InDocker, Commands: []string{"cscli", "crowdsec"}, Folders: []string{"/etc/crowdsec"}, Restart: true}
	first, second, unit := cs, cs, cs
	first.Name, first.API = "crowdsec", "http://crowdsec:8080"
	second.Name, second.API = "second", "http://second:8080"
	unit.In, unit.Name, unit.Target, unit.API = InSystem, "crowdsec-system", "crowdsec", "http://127.0.0.1:8080"
	want := Policy{Services: []Service{
		first, {Name: "npm", In: InDocker}, second, {Name: "web", In: InDocker}, unit, {Name: "nginx", In: InSystem},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	// What was found is a file that we read again.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "helper.json")
	if err := WritePolicy(t.Context(), file, got); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if again, err := LoadPolicy(file); err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("read again: %+v, %v", again, err)
	}
	// It belongs to a person now.
	if err := WritePolicy(t.Context(), file, Policy{}); err == nil {
		t.Error("an existing file was replaced")
	}
	if again, err := LoadPolicy(file); err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("after the second write: %+v, %v", again, err)
	}
}

// A problem with one place does not hide what is in the other.
func TestFindPolicyWithTrouble(t *testing.T) {
	denied, broken := errors.New("socket denied"), errors.New("bus broken")
	got, err := FindPolicy(t.Context(), fakeDocker{err: denied}, units{t: t, names: []string{"caddy"}, err: broken})
	if !errors.Is(err, denied) || !errors.Is(err, broken) || len(got.Services) != 1 || got.Services[0].Name != "caddy" {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := FindPolicy(t.Context(), nil, nil); err != nil || len(got.Services) != 0 {
		t.Errorf("no Docker, no systemd: %+v, %v", got, err)
	}
}

func TestWritePolicyThatIsWrong(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "helper.json")
	for name, p := range map[string]Policy{
		"shell":    {Services: []Service{{Name: "a", In: InDocker, Commands: []string{"sh"}}}},
		"programs": {Services: []Service{{Name: "a", In: InDocker, Programs: true}}},
	} {
		if err := WritePolicy(t.Context(), file, p); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if err := WritePolicy(t.Context(), filepath.Join(dir, "absent", "helper.json"), Policy{}); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("missing folder: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}
