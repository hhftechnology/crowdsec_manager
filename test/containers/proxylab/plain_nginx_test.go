//go:build proxies

package proxylab

import (
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// plainNginx is an Nginx with no bouncer: it sends every visitor on.
func plainNginx(t *testing.T) Proxy {
	return Proxy{
		Name:  "plain Nginx",
		Image: ref(t, "nginx"),
		Port:  80,
		Options: func(*Lab) []testcontainers.ContainerCustomizer {
			conf := "server { listen 80; location / { proxy_pass " + BackendURL + "; } }\n"
			return []testcontainers.ContainerCustomizer{
				testcontainers.WithFiles(testcontainers.ContainerFile{
					Reader: strings.NewReader(conf), ContainerFilePath: "/etc/nginx/conf.d/default.conf", FileMode: 0o644,
				}),
				testcontainers.WithWaitStrategyAndDeadline(time.Minute, wait.ForExec([]string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"})),
			}
		},
	}
}
