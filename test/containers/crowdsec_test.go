// Package containers tests against real programs in containers. It needs
// Docker and has its own go.mod, so the product does not carry its packages.
package containers

import (
	"bytes"
	"context"
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// The newest release of CrowdSec and the newest of the minor version before it.
// Docker ignores the tag when a digest is given, so the test also asks the
// running CrowdSec for its version: a tag that does not exist fails.
func TestCrowdSecBansAndUnbans(t *testing.T) {
	for _, image := range []struct{ version, digest string }{
		{"v1.8.999", "sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42"},
		{"v1.7.8", "sha256:2f527c9bb8b367120eb08b82890aa912ce96bfa1ada93dda0721700e4b4e0dde"},
	} {
		t.Run(image.version, func(t *testing.T) {
			crowdsec := startCrowdSec(t, "crowdsecurity/crowdsec:"+image.version+"@"+image.digest)

			// Printed as "version: v1.8.3-8a7a1774".
			if got := cscli(t, crowdsec, "version"); !strings.HasPrefix(got, "version: "+image.version+"-") {
				t.Fatalf("this is not CrowdSec %s:\n%s", image.version, got)
			}

			const unbanned, stays = "Ip:203.0.113.48", "Ip:192.0.2.71"
			wantBanned(t, crowdsec)

			cscli(t, crowdsec, "decisions", "add", "--ip=203.0.113.48", "--duration=1h", "--reason=nightly")
			wantBanned(t, crowdsec, unbanned)
			cscli(t, crowdsec, "decisions", "add", "--ip=192.0.2.71", "--duration=1h", "--reason=nightly")
			wantBanned(t, crowdsec, stays, unbanned)

			cscli(t, crowdsec, "decisions", "delete", "--ip=203.0.113.48")
			wantBanned(t, crowdsec, stays)
			// Removing it again is harmless.
			cscli(t, crowdsec, "decisions", "delete", "--ip=203.0.113.48")
			wantBanned(t, crowdsec, stays)
		})
	}
}

// startCrowdSec returns when CrowdSec answers a signed-in request. It needs no
// internet: no log reading, so no hub, and no Central API.
func startCrowdSec(t *testing.T, image string) *testcontainers.DockerContainer {
	t.Helper()
	// The library's cleaning container is not pinned by digest. We clean up ourselves.
	t.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute) // mostly for the download
	defer cancel()
	c, err := testcontainers.Run(ctx, image,
		testcontainers.WithEnv(map[string]string{"DISABLE_ONLINE_API": "true", "DISABLE_AGENT": "true"}),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/crowdsec/data": ""}), // it refuses to start without a mount
		testcontainers.WithWaitStrategyAndDeadline(time.Minute, wait.ForExec([]string{"cscli", "lapi", "status"})),
	)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start %s: %v", image, err)
	}
	return c
}

// cscli runs one command and returns what it printed as its answer.
func cscli(t *testing.T, c *testcontainers.DockerContainer, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	code, output, err := c.Exec(ctx, append([]string{"cscli"}, args...))
	if err != nil {
		t.Fatalf("cscli %v: %v", args, err)
	}
	var answer, messages bytes.Buffer
	if _, err := stdcopy.StdCopy(&answer, &messages, output); err != nil {
		t.Fatalf("cscli %v: read output: %v", args, err)
	}
	if code != 0 {
		t.Fatalf("cscli %v: exit code %d\n%s%s", args, code, &answer, &messages)
	}
	return answer.String()
}

// wantBanned checks that exactly these addresses are banned, in sorted order.
func wantBanned(t *testing.T, c *testcontainers.DockerContainer, want ...string) {
	t.Helper()
	list := cscli(t, c, "decisions", "list", "--output=raw")
	rows, err := csv.NewReader(strings.NewReader(list)).ReadAll()
	if err != nil || len(rows) == 0 {
		t.Fatalf("decisions list is not CSV with a header: %v\n%s", err, list)
	}
	address, action := slices.Index(rows[0], "ip"), slices.Index(rows[0], "action")
	if address < 0 || action < 0 {
		t.Fatalf("decisions list has no column ip or action: %v", rows[0])
	}
	var got []string
	for _, row := range rows[1:] {
		if row[action] != "ban" {
			t.Errorf("action of %s = %q, want ban", row[address], row[action])
		}
		got = append(got, row[address])
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("banned = %v, want %v\n%s", got, want, list)
	}
}
