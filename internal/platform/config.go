// Package platform holds what the program needs around its features:
// its settings, and starting and stopping the web server.
package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Config is what the program was told to do.
type Config struct {
	Addr           string         // CSM_ADDR, default ":8080"
	DataDir        string         // CSM_DATA, default "/data"
	TrustedProxies []netip.Prefix // CSM_TRUSTED_PROXIES, comma separated, default none
	Docker         string         // CSM_DOCKER, default "unix:///var/run/docker.sock"
	// CrowdSecContainer is CSM_CROWDSEC_CONTAINER, the name of CrowdSec's container. Empty means that no
	// CrowdSec is followed.
	CrowdSecContainer string
	CrowdSecURL       *url.URL // CSM_CROWDSEC_URL, default "http://<container>:8080"; nil without a container
}

// LoadConfig reads the settings from "NAME=value" pairs. An empty value counts as not set.
func LoadConfig(environ []string) (Config, error) {
	env := variables(environ)
	cfg := Config{Addr: ":8080", DataDir: "/data", Docker: "unix:///var/run/docker.sock"}
	if v := env["CSM_ADDR"]; v != "" {
		if err := checkAddr(v); err != nil {
			return Config{}, fmt.Errorf("CSM_ADDR: %q is not an address to listen on, such as \":8080\": %w", v, err)
		}
		cfg.Addr = v
	}
	if v := env["CSM_DATA"]; v != "" {
		cfg.DataDir = v
	}
	for item := range strings.SplitSeq(env["CSM_TRUSTED_PROXIES"], ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		prefix, err := parsePrefix(item)
		if err != nil {
			return Config{}, fmt.Errorf("CSM_TRUSTED_PROXIES: %q is not an address or a range: %w", item, err)
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
	}
	if err := cfg.loadCrowdSec(env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// OldSettings names the v2 settings that are set, so that people learn they do nothing now.
func OldSettings(environ []string) []string {
	env := variables(environ)
	var set []string
	for _, name := range v2Names() {
		if env[name] != "" {
			set = append(set, name)
		}
	}
	return set
}

// v2Names lists every name that internal/config/config.go of v2 read, in its order.
func v2Names() []string {
	return strings.Fields(`
		PORT
		ENVIRONMENT
		LOG_LEVEL
		LOG_FILE
		DOCKER_HOST
		DOCKER_HOSTS
		COMPOSE_FILE
		PANGOLIN_DIR
		CONFIG_DIR
		DATABASE_PATH
		HISTORY_DATABASE_PATH
		TRAEFIK_DYNAMIC_CONFIG
		TRAEFIK_STATIC_CONFIG
		TRAEFIK_ACCESS_LOG
		TRAEFIK_ERROR_LOG
		CROWDSEC_ACQUIS_FILE
		GEOIP_DB_PATH
		CROWDSEC_WHITELIST_PATH
		CROWDSEC_PROFILES_PATH
		CROWDSEC_NOTIFICATIONS_DIR
		CROWDSEC_SCENARIOS_DIR
		CROWDSEC_METRICS_URL
		CROWDSEC_CONSOLE_URL
		CROWDSEC_CTI_URL_PATTERN
		TRAEFIK_CAPTCHA_HTML_PATH
		TRAEFIK_CAPTCHA_ENV_PATH
		CAPTCHA_GRACE_PERIOD
		BACKUP_DIR
		RETENTION_DAYS
		CROWDSEC_CONTAINER_NAME
		PANGOLIN_CONTAINER_NAME
		GERBIL_CONTAINER_NAME
		TRAEFIK_CONTAINER_NAME
		INCLUDE_CROWDSEC
		INCLUDE_PANGOLIN
		INCLUDE_GERBIL
		DECISION_LIST_LIMIT
		ALERT_LIST_LIMIT
		NATS_URL
		NATS_TOKEN
		NATS_ENABLED
		ENABLE_PROFILING
		PROFILING_ALLOW_REMOTE
		CACHE_MAX_ENTRIES
		SHUTDOWN_TIMEOUT
		READ_TIMEOUT
		WRITE_TIMEOUT
	`)
}

func variables(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, pair := range environ {
		name, value, _ := strings.Cut(pair, "=")
		env[name] = value
	}
	return env
}

// checkAddr finds a bad address here, where the message can name the setting.
func checkAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	_, err = strconv.ParseUint(port, 10, 16)
	return err
}

// parsePrefix accepts a range or a single address. An IPv4 address written as
// IPv6 (::ffff:192.0.2.1) becomes IPv4, or it would never match a caller.
func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("a zone such as %%%s is not allowed", addr.Zone())
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	const mapped = 96 // bits in front of the IPv4 part of ::ffff:0:0/96
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < mapped {
			return netip.Prefix{}, errors.New("write an IPv4 range without ::ffff:, such as 10.0.0.0/8")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-mapped)
	}
	return prefix.Masked(), nil
}
