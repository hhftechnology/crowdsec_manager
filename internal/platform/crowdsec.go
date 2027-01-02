package platform

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// loadCrowdSec reads where CrowdSec and Docker are. Settings are checked also when no container is set,
// so a mistake does not wait for the day it is.
func (c *Config) loadCrowdSec(env map[string]string) error {
	if v := env["CSM_DOCKER"]; v != "" {
		if strings.Contains(v, "@") {
			return noLogin("CSM_DOCKER")
		}
		if !dockerAddress(v) {
			return fmt.Errorf(`CSM_DOCKER: %q is not an address such as "unix:///var/run/docker.sock" or "tcp://docker-proxy:2375"`, v)
		}
		c.Docker = v
	}
	if v := env["CSM_CROWDSEC_CONTAINER"]; v != "" {
		if !containerName(v) {
			return fmt.Errorf(`CSM_CROWDSEC_CONTAINER: %q is not the name of a container, such as "crowdsec"`, v)
		}
		c.CrowdSecContainer = v
		c.CrowdSecURL = &url.URL{Scheme: "http", Host: v + ":8080"}
	}
	if v := env["CSM_CROWDSEC_URL"]; v != "" {
		if strings.Contains(v, "@") {
			return noLogin("CSM_CROWDSEC_URL")
		}
		u, ok := webAddress(v)
		if !ok {
			return fmt.Errorf(`CSM_CROWDSEC_URL: %q is not an address such as "http://crowdsec:8080"`, v)
		}
		if c.CrowdSecContainer != "" {
			c.CrowdSecURL = u
		}
	}
	return nil
}

// noLogin does not repeat the value, because it holds a password.
func noLogin(setting string) error {
	return fmt.Errorf("%s: a user name or password in the address is not supported, leave out everything up to the @", setting)
}

// dockerAddress accepts what the Docker client does, so that a mistake can name the setting.
func dockerAddress(v string) bool {
	if sock, ok := strings.CutPrefix(v, "unix://"); ok {
		return path.IsAbs(sock)
	}
	hostPort, ok := strings.CutPrefix(v, "tcp://")
	if !ok {
		return false
	}
	name, port, err := net.SplitHostPort(hostPort)
	return err == nil && name != "" && validPort(port)
}

func webAddress(v string) (*url.URL, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return nil, false
	}
	plain := u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
	return u, plain && (u.Port() == "" && !strings.HasSuffix(u.Host, ":") || validPort(u.Port()))
}

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}

// containerName follows Docker's own rule.
func containerName(s string) bool {
	for i, r := range s {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !letter && (i == 0 || !strings.ContainsRune("_.-", r)) {
			return false
		}
	}
	return len(s) >= 2
}
