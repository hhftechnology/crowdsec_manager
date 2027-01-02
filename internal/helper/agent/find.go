package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/docker"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

// containers is what FindPolicy needs of Docker.
type containers interface {
	List(ctx context.Context) ([]docker.Container, error)
}

// FindPolicy looks for CrowdSec and known proxies on this machine, and gives each the smallest rights with
// which it is of use. CrowdSec gets its commands, its own folder and a restart. A proxy only shows its
// state and its log: whoever wants more writes it into the file. Either place may be nil.
//
// With an error, the policy still holds what was found elsewhere.
func FindPolicy(ctx context.Context, boxes containers, system host.Host) (Policy, error) {
	found := []Service{}
	var problems error
	if boxes != nil {
		list, err := boxes.List(ctx)
		problems = err
		slices.SortFunc(list, func(a, b docker.Container) int { return cmp.Compare(a.Name, b.Name) })
		for _, c := range list {
			switch image := imageName(c.Image); {
			case image == "crowdsecurity/crowdsec" || strings.HasSuffix(image, "/crowdsecurity/crowdsec"):
				found = append(found, crowdSec(c.Name, InDocker, "http://"+c.Name+":8080"))
			case slices.Contains(proxyImages(), path.Base(image)):
				found = append(found, Service{Name: c.Name, In: InDocker})
			}
		}
	}
	if system != nil {
		for _, unit := range []string{"crowdsec", "caddy", "nginx", "traefik"} {
			_, err := system.Service(ctx, unit, host.ActionStatus)
			if errors.Is(err, host.ErrNotFound) {
				continue // also when this machine has no systemd
			}
			if err != nil {
				problems = errors.Join(problems, err)
				continue
			}
			s := Service{Name: unit, In: InSystem}
			if unit == "crowdsec" {
				s = crowdSec(unit, InSystem, "http://127.0.0.1:8080")
			}
			for slices.ContainsFunc(found, func(other Service) bool { return other.Name == s.Name }) {
				s.Name, s.Target = s.Name+"-system", unit
			}
			found = append(found, s)
		}
	}
	if problems != nil {
		problems = fmt.Errorf("look for CrowdSec and proxies: %w", problems)
	}
	return Policy{Services: found}, problems
}

func crowdSec(name, in, api string) Service {
	return Service{Name: name, In: in, Commands: commands(), Folders: []string{"/etc/crowdsec"}, Restart: true, API: api}
}

func proxyImages() []string {
	return []string{"traefik", "nginx", "nginx-proxy-manager", "npmplus", "nginx-ui", "caddy", "caddyui"}
}

// imageName leaves out the version: "ghcr.io:443/a/b:1@sha256:..." is "ghcr.io:443/a/b".
func imageName(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		image = image[:i]
	}
	return image
}

// WritePolicy writes a new policy file, whole or not at all. It never replaces one: that belongs to the
// person who looks after this machine. After host.ErrNotDurable the file is there.
func WritePolicy(ctx context.Context, file string, p Policy) error {
	if err := writePolicy(ctx, file, p); err != nil {
		return fmt.Errorf("write what this helper may do, to %s: %w", file, err)
	}
	return nil
}

func writePolicy(ctx context.Context, file string, p Policy) error {
	file, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(errors.New("it is there already"), err)
	}
	if slices.ContainsFunc(p.Services, func(s Service) bool { return s.Programs }) {
		return errors.New("a file can't allow programs to be written")
	}
	if err := p.check(filepath.Dir(file)); err != nil {
		return err
	}
	text, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	machine, err := local.New(filepath.Dir(file))
	if err != nil {
		return err
	}
	return machine.WriteFile(ctx, "", file, append(text, '\n'), 0o600, new(host.Sum))
}
