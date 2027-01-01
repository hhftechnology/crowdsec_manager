package platform

import (
	"strings"
	"testing"
)

func TestCrowdSecSettings(t *testing.T) {
	tests := []struct {
		name, container, url, docker string
		wantURL, wantDocker          string
	}{
		{"nothing set", "", "", "", "", "unix:///var/run/docker.sock"},
		{"only the container", "my_crowdsec.1", "", "", "http://my_crowdsec.1:8080", "unix:///var/run/docker.sock"},
		{"all", "crowdsec", "https://10.0.0.5:8443/base", "tcp://docker-proxy:2375", "https://10.0.0.5:8443/base", "tcp://docker-proxy:2375"},
		{"IPv6 and no port", "crowdsec", "http://[fd00::5]", "tcp://[fd00::6]:2375", "http://[fd00::5]", "tcp://[fd00::6]:2375"},
		{"address without a container", "", "http://crowdsec:8080", "", "", "unix:///var/run/docker.sock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadConfig([]string{"CSM_CROWDSEC_CONTAINER=" + tt.container, "CSM_CROWDSEC_URL=" + tt.url, "CSM_DOCKER=" + tt.docker})
			if err != nil {
				t.Fatal(err)
			}
			address := ""
			if got.CrowdSecURL != nil {
				address = got.CrowdSecURL.String()
			}
			if got.CrowdSecContainer != tt.container || address != tt.wantURL || got.Docker != tt.wantDocker {
				t.Errorf("got %q %q %q", got.CrowdSecContainer, address, got.Docker)
			}
		})
	}
}

func TestBadCrowdSecSettings(t *testing.T) {
	for name, values := range map[string][]string{
		"CSM_CROWDSEC_CONTAINER": {"c", "-crowdsec", "/crowdsec", "crowd sec", "crowdsec:8080", "a/../b", "crowdséc"},
		"CSM_CROWDSEC_URL": {"crowdsec:8080", "ftp://crowdsec", "http://", "http://:8080", "http://crowdsec:", "http://crowdsec:0",
			"http://crowdsec:70000", "http://crowdsec:x", "http://crowdsec/?a=b", "http://crowdsec/?", "http://crowdsec/#a", "http://crowd sec"},
		"CSM_DOCKER": {"/var/run/docker.sock", "unix://docker.sock", "tcp://docker", "tcp://:2375", "tcp://docker:0", "http://docker:2375"},
	} {
		for _, value := range values {
			t.Run(name+" "+value, func(t *testing.T) {
				_, err := LoadConfig([]string{name + "=" + value})
				if err == nil || !strings.HasPrefix(err.Error(), name+": ") || !strings.Contains(err.Error(), value) {
					t.Fatalf("err = %v", err)
				}
			})
		}
	}
}

func TestPasswordInAnAddressIsNotRepeated(t *testing.T) {
	for _, setting := range []string{
		"CSM_CROWDSEC_URL=http://admin:hunter2@crowdsec:8080",
		"CSM_CROWDSEC_URL=http://admin:hunter2/x@crowdsec:8080",
		"CSM_DOCKER=tcp://admin:hunter2@docker:2375",
	} {
		name, _, _ := strings.Cut(setting, "=")
		_, err := LoadConfig([]string{"CSM_CROWDSEC_CONTAINER=crowdsec", setting})
		if err == nil || !strings.HasPrefix(err.Error(), name+": ") || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "admin") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
