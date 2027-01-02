// Package agent is the part of a helper that runs on the other machine.
//
// The manager can only ask for a few fixed operations, and only for what the file on that machine allows.
// Nothing the manager sends can change that file.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Where a service runs.
const (
	InDocker = "docker"
	InSystem = "system"
)

const maxPolicy = 1 << 20

// Policy is what a helper may do. It holds no secrets.
type Policy struct {
	Services []Service `json:"services"`
	Terminal bool      `json:"terminal"`
}

// Service is one container or systemd unit. The manager may always see its state and its log.
type Service struct {
	Name     string   `json:"name"`             // what the manager calls it
	In       string   `json:"in"`               // InDocker or InSystem
	Target   string   `json:"target,omitempty"` // name of the container or unit, if that is another one
	Commands []string `json:"commands,omitempty"`
	Folders  []string `json:"folders,omitempty"` // where files may be read and written
	Restart  bool     `json:"restart,omitempty"` // or reload
	API      string   `json:"api,omitempty"`     // CrowdSec's own address, such as http://127.0.0.1:8080, for its bans

	// Programs lets files be written that can be run. cscli can be told to start one, so together that
	// would be a free command. No policy file can set it.
	Programs bool `json:"-"`
}

func (s Service) target() string {
	if s.Target != "" {
		return s.Target
	}
	return s.Name
}

// commands lists all that a policy file may allow. It is short on purpose. A list of what is forbidden would
// have to know every program that can start another one, and each image brings its own. A new command belongs
// here only after somebody checked what its arguments can do.
func commands() []string { return []string{"cscli", "crowdsec"} }

// LoadPolicy reads what this helper may do. It refuses a file that somebody else can change, and one in
// which anything is unknown or unclear, because a typing error must not give more rights than was meant.
func LoadPolicy(path string) (Policy, error) {
	p, err := loadPolicy(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read what this helper may do, in %s: %w", path, err)
	}
	return p, nil
}

func loadPolicy(path string) (Policy, error) {
	if err := onlyOurs(os.Stat(filepath.Dir(path))); err != nil {
		return Policy{}, fmt.Errorf("its folder: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a pipe would hold us
	if err != nil {
		return Policy{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err := onlyOurs(info, err); err != nil {
		return Policy{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPolicy {
		return Policy{}, errors.New("not a file, or larger than 1 MB")
	}
	var p *Policy
	dec := json.NewDecoder(io.LimitReader(f, maxPolicy))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("something follows after its end")
	}
	if p == nil {
		return Policy{}, errors.New("it is empty")
	}
	if err := p.check(filepath.Dir(path)); err != nil {
		return Policy{}, err
	}
	return *p, nil
}

// onlyOurs refuses what others than its owner can change. In a sticky folder they can't replace the file.
func onlyOurs(info fs.FileInfo, err error) error {
	if err != nil {
		return err
	}
	sticky := info.IsDir() && info.Mode()&fs.ModeSticky != 0
	if info.Mode()&0o022 != 0 && !sticky {
		return fmt.Errorf("others than its owner can change it; take that away with chmod go-w: %w", host.ErrNotAllowed)
	}
	return nil
}

// check also puts folders into their shortest form. own is the folder of the policy file.
func (p *Policy) check(own string) error {
	seen := map[string]bool{}
	for i := range p.Services {
		s := &p.Services[i]
		if !matches(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$`, s.Name) {
			return fmt.Errorf("service %d: %q is not a name; use letters, digits and _.@:-", i+1, s.Name)
		}
		if seen[s.Name] {
			return fmt.Errorf("service %q is there twice", s.Name)
		}
		seen[s.Name] = true
		if err := s.check(own); err != nil {
			return fmt.Errorf("service %q: %w", s.Name, err)
		}
	}
	return nil
}

func (s *Service) check(own string) error {
	if s.In != InDocker && s.In != InSystem {
		return fmt.Errorf(`"in" is %q, but must be %q or %q`, s.In, InDocker, InSystem)
	}
	if !matches(`^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]{0,254}$`, s.target()) {
		return fmt.Errorf("%q is not the name of a container or unit", s.Target)
	}
	for _, c := range s.Commands {
		if !slices.Contains(commands(), c) {
			return fmt.Errorf("command %q is not possible, only %s are", c, strings.Join(commands(), " and "))
		}
	}
	for i, f := range s.Folders {
		clean := filepath.Clean(f)
		if !filepath.IsAbs(f) || clean == "/" || slices.Contains(strings.Split(f, "/"), "..") {
			return fmt.Errorf("folder %q must begin with /, and be neither / itself nor have .. in it", f)
		}
		if s.In == InSystem && holds(clean, own) {
			return fmt.Errorf("folder %q holds what this helper may do, so who can write there could allow everything", f)
		}
		s.Folders[i] = clean
	}
	if s.API == "" {
		return nil
	}
	_, err := apiAddress(s.API)
	return err
}

func matches(pattern, s string) bool {
	ok, err := regexp.MatchString(pattern, s)
	return ok && err == nil
}

// holds reports whether inner is outer or below it, whatever links lead there.
func holds(outer, inner string) bool {
	for _, p := range []*string{&outer, &inner} {
		if abs, err := filepath.Abs(*p); err == nil {
			*p = abs
		}
		if target, err := filepath.EvalSymlinks(*p); err == nil {
			*p = target
		}
	}
	name, err := filepath.Rel(outer, inner)
	return err == nil && filepath.IsLocal(name)
}

// apiAddress accepts the address of a service on this machine or in a private network. What a name leads to
// is checked again at each call. Errors leave the address out, because it could hold a login.
func apiAddress(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" ||
		strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New(`"api" must look like http://127.0.0.1:8080, with nothing in front or behind`)
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if !host.Private(ip) {
			return nil, fmt.Errorf(`"api": %s is not a private address`, ip)
		}
	} else if !matches(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`, u.Hostname()) {
		return nil, errors.New(`"api" must name a container or an address`)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}
