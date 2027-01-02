//go:build proxies

package proxylab

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Where the fake bouncer looks for its key, as in fakebouncer.
const fakeKeyFile = "/tmp/bouncer-key"

// fakeBouncer is the command in fakebouncer, run in the Nginx image: a proxy
// whose bouncer starts once connect gives it the key.
func fakeBouncer(t *testing.T) Proxy {
	binary := buildFakeBouncer(t)
	return Proxy{
		Name:         "fake bouncer",
		Image:        ref(t, "nginx"),
		Port:         8000,
		PullInterval: 2 * time.Second,
		Options: func(*Lab) []testcontainers.ContainerCustomizer {
			return []testcontainers.ContainerCustomizer{
				testcontainers.WithFiles(testcontainers.ContainerFile{HostFilePath: binary, ContainerFilePath: "/fakebouncer", FileMode: 0o755}),
				testcontainers.WithEntrypoint("/fakebouncer"),
				testcontainers.WithWaitStrategyAndDeadline(time.Minute, wait.ForLog("listening")),
			}
		},
	}
}

// connectFakeBouncer is what a module does: give the proxy its key.
func connectFakeBouncer(t *testing.T) func(*Lab) {
	return func(l *Lab) {
		if err := l.Proxy.CopyToContainer(t.Context(), []byte(l.BouncerKey), fakeKeyFile, 0o600); err != nil {
			t.Fatalf("give the fake bouncer its key: %v", err)
		}
	}
}

// buildFakeBouncer builds the command for Linux on this machine's processor,
// which is where Docker runs it. Go's build cache makes the second build quick.
func buildFakeBouncer(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fakebouncer")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", path, "./fakebouncer")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the fake bouncer: %v\n%s", err, out)
	}
	return path
}
