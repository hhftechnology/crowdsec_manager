package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTags(t *testing.T) {
	for _, c := range []struct {
		name    string
		changed []string
		want    string
	}{
		{"nothing", nil, ""},
		{"other code", []string{"internal/crowdsec/client.go", "ui/src/App.tsx", "README.md"}, ""},
		{"one module", []string{"internal/proxy/traefik/traefik.go"}, "proxy_traefik"},
		{"its container test", []string{"test/containers/proxy_caddy_test.go"}, "proxy_caddy"},
		{"two modules once each", []string{"internal/proxy/caddy/a.go", "internal/proxy/traefik/b.go", "internal/proxy/caddy/c.go"}, "proxy_caddy,proxy_traefik"},
		{"the lab", []string{"internal/proxy/caddy/a.go", "test/containers/proxylab/lab.go"}, "proxies"},
		{"an image", []string{"test/containers/images/images.txt"}, "proxies"},
		{"the lab's packages", []string{"test/containers/go.sum"}, "proxies"},
		{"the frame", []string{"internal/proxy/proxy.go"}, "proxies"},
		{"a shared package", []string{"internal/proxy/nginxconf/write.go"}, "proxies"},
		{"a name that is no Go tag", []string{"internal/proxy/bad-name/x.go"}, "proxies"},
		{"the job", []string{".github/workflows/check.yml"}, "proxies"},
		{"the target", []string{"checks.mk"}, "proxies"},
		{"not a container test", []string{"test/containers/crowdsec_test.go", "test/containers/proxy_notes.md"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := tags(c.changed); got != c.want {
				t.Fatalf("tags(%v) = %q, want %q", c.changed, got, c.want)
			}
		})
	}
}

func TestReadsOneFileALine(t *testing.T) {
	got, err := read(strings.NewReader("internal/proxy/caddy/a.go\r\n\n  internal/proxy/traefik/b.go  \n"))
	if err != nil || strings.Join(got, "|") != "internal/proxy/caddy/a.go|internal/proxy/traefik/b.go" {
		t.Fatalf("read = %q, %v", got, err)
	}
}

func TestAProxyTestStartsWithItsTag(t *testing.T) {
	if err := checkFile("test/containers/proxy_caddy_test.go", "//go:build proxy_caddy || proxies\n\npackage containers\n"); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"package containers\n", "//go:build proxies\n", "//go:build proxy_traefik || proxies\n"} {
		if err := checkFile("test/containers/proxy_caddy_test.go", content); err == nil {
			t.Errorf("%q is taken as the start of the Caddy test", content)
		}
	}
	if err := checkFile("test/containers/crowdsec_test.go", "package containers\n"); err != nil {
		t.Errorf("a test of no proxy: %v", err)
	}
}

// Every proxy test there is now would run when its module changes.
func TestEveryProxyTestHasItsTag(t *testing.T) {
	files, err := filepath.Glob("../../proxy_*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkFile("test/containers/"+filepath.Base(f), string(b)); err != nil {
			t.Error(err)
		}
	}
}
