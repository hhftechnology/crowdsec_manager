package platform

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	got, err := LoadConfig([]string{"CSM_ADDR=", "CSM_DATA=", "CSM_TRUSTED_PROXIES=", "PATH"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != ":8080" || got.DataDir != "/data" || got.TrustedProxies != nil {
		t.Fatalf("got %+v", got)
	}
}

func TestSettings(t *testing.T) {
	got, err := LoadConfig([]string{
		"CSM_ADDR=[::1]:9000",
		"CSM_DATA=/srv/csm",
		"CSM_TRUSTED_PROXIES=10.0.0.5/8 , 192.0.2.1,2001:db8::1, ::ffff:198.51.100.7,::ffff:203.0.113.0/120,",
	})
	if err != nil {
		t.Fatal(err)
	}
	var want []netip.Prefix
	for _, s := range []string{"10.0.0.0/8", "192.0.2.1/32", "2001:db8::1/128", "198.51.100.7/32", "203.0.113.0/24"} {
		want = append(want, netip.MustParsePrefix(s))
	}
	if got.Addr != "[::1]:9000" || got.DataDir != "/srv/csm" || !slices.Equal(got.TrustedProxies, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestBadAddressInSettings(t *testing.T) {
	tests := []struct{ name, value string }{
		{"CSM_TRUSTED_PROXIES", "abc"},
		{"CSM_TRUSTED_PROXIES", "10.0.0.0/33"},
		{"CSM_TRUSTED_PROXIES", "fe80::1%eth0"},
		{"CSM_ADDR", "8080"},
		{"CSM_ADDR", ":http-ish"},
		{"CSM_ADDR", ":70000"},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			_, err := LoadConfig([]string{tt.name + "=" + tt.value})
			if err == nil || !strings.Contains(err.Error(), tt.name) || !strings.Contains(err.Error(), tt.value) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// A range shorter than /96 would cover far more than the IPv4 addresses that were meant.
func TestMappedRangeTooShort(t *testing.T) {
	for _, value := range []string{"::ffff:10.0.0.0/8", "::ffff:192.0.2.1/95", "::ffff:0.0.0.0/0"} {
		t.Run(value, func(t *testing.T) {
			got, err := LoadConfig([]string{"CSM_TRUSTED_PROXIES=" + value})
			if err == nil {
				t.Fatalf("accepted as %v", got.TrustedProxies)
			}
			for _, want := range []string{"CSM_TRUSTED_PROXIES", value, "without ::ffff:"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestOldSettingsAreNamed(t *testing.T) {
	got := OldSettings([]string{"INCLUDE_PANGOLIN=true", "CSM_ADDR=:1"})
	if !slices.Equal(got, []string{"INCLUDE_PANGOLIN"}) {
		t.Fatalf("got %q", got)
	}
}

// Every name that internal/config/config.go on main reads, in the order it reads them.
func TestEveryOldSettingIsKnown(t *testing.T) {
	names := strings.Fields(`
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
	var environ []string
	for _, name := range slices.Backward(names) {
		environ = append(environ, name+"=1")
	}
	if got := OldSettings(environ); !slices.Equal(got, names) {
		t.Fatalf("got %q\nwant %q", got, names)
	}
	if got := OldSettings([]string{"PORT=", "HOME=/root"}); len(got) != 0 {
		t.Fatalf("empty or unrelated settings named: %q", got)
	}
}
