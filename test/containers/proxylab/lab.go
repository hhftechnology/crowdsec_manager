// Package proxylab runs a real proxy between a visitor and a website, with a
// real CrowdSec, all in containers on a network of their own. A module's
// container test starts the lab with its proxy, connects the proxy to CrowdSec
// the way the module does, and calls Conformance: ban, refused, unban, allowed.
// Each proxy's case is its own file, added by the task of that proxy.
package proxylab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/hhftechnology/crowdsec-manager/test/containers/images"
)

// Names on the lab's network. A proxy's files point to these.
const (
	CrowdSecURL = "http://crowdsec:8080" // the local API, for the bouncer
	BackendURL  = "http://backend:80"    // the website behind the proxy
	ProxyHost   = "proxy"                // the proxy, as the visitor reaches it
)

// Label is set on every container and on the network of a lab, with the lab's
// ID as value, so a test can find what a lab left behind.
const Label = "crowdsec-manager.proxylab"

// Proxy is one proxy's case.
type Proxy struct {
	Name  string
	Image string // image:tag@sha256:digest, from images.txt
	Port  int    // where the visitor reaches it
	// PullInterval is how often its bouncer asks CrowdSec for new bans. A ban
	// and an unban must show within it plus 5 seconds.
	PullInterval time.Duration
	// Options set the rest of the proxy's container: files, command, wait.
	// CrowdSec and the backend already run, and the lab's key is known.
	Options func(l *Lab) []testcontainers.ContainerCustomizer
}

// Lab is one running lab.
type Lab struct {
	CrowdSec, Proxy, Backend, Client testcontainers.Container

	ID         string // the value of Label
	BouncerKey string // a bouncer key CrowdSec knows, for the proxy
	ClientIP   string // the visitor's address: the only one the lab bans

	proxy   Proxy
	network string
}

// settle is how much longer than a proxy's pull interval a ban may take to show.
const settle = 5 * time.Second

// Start runs CrowdSec from the image crowdsec, the backend, the visitor and
// the proxy. Everything is removed when the test ends, also when it fails; a
// test killed by go test's -timeout leaves its containers behind, labelled.
// A test that starts a lab can't run in parallel with other tests: the lab
// turns off the library's own cleaning container for the whole test binary.
func Start(t *testing.T, p Proxy, crowdsec string) *Lab {
	t.Helper()
	// The library's cleaning container is not pinned by digest. We clean up ourselves.
	t.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute) // mostly for the downloads
	defer cancel()

	l := &Lab{ID: random(t), BouncerKey: random(t), proxy: p}
	labels := map[string]string{Label: l.ID}

	nw, err := network.New(ctx, network.WithLabels(labels))
	if nw != nil {
		testcontainers.CleanupNetwork(t, nw) // after the containers: cleanups run last first
	}
	if err != nil {
		t.Fatalf("lab network: %v", err)
	}
	l.network = nw.Name
	on := func(alias string) []testcontainers.ContainerCustomizer {
		return []testcontainers.ContainerCustomizer{network.WithNetwork([]string{alias}, nw), testcontainers.WithLabels(labels)}
	}

	l.run(ctx, t, &l.CrowdSec, "CrowdSec", crowdsec, append(on("crowdsec"),
		testcontainers.WithEnv(map[string]string{
			"DISABLE_ONLINE_API":   "true",
			"DISABLE_AGENT":        "true",
			"BOUNCER_KEY_proxylab": l.BouncerKey,
		}),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/crowdsec/data": ""}), // it refuses to start without a mount
		testcontainers.WithWaitStrategyAndDeadline(time.Minute, wait.ForExec([]string{"cscli", "lapi", "status"})),
	)...)
	// Docker ignores the tag when a digest is given. Printed as "version: v1.8.3-8a7a1774".
	if got, err := l.cscli(ctx, "version"); err != nil || !strings.HasPrefix(got, "version: "+images.Tag(crowdsec)+"-") {
		t.Fatalf("this is not CrowdSec %s: %v\n%s", images.Tag(crowdsec), err, got)
	}

	nginx := ref(t, "nginx")
	l.run(ctx, t, &l.Backend, "backend", nginx, append(on("backend"),
		testcontainers.WithWaitStrategyAndDeadline(time.Minute, wait.ForExec([]string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"})),
	)...)

	l.run(ctx, t, &l.Client, "visitor", ref(t, "curl"), append(on("client"),
		testcontainers.WithEntrypoint("sleep", "infinity"),
	)...)
	l.ClientIP = address(ctx, t, l.Client, l.network)

	var options []testcontainers.ContainerCustomizer
	if p.Options != nil {
		options = p.Options(l)
	}
	l.run(ctx, t, &l.Proxy, p.Name, p.Image, append(on(ProxyHost), options...)...)

	// Registered after the containers, so it runs before they are removed.
	t.Cleanup(func() {
		if t.Failed() {
			l.printLogs(context.Background(), t)
		}
	})
	return l
}

// Conformance connects the proxy with connect, then proves that a ban of the
// visitor is refused and an unban lets the visitor through again, each within
// the proxy's pull interval plus 5 seconds.
func (l *Lab) Conformance(t *testing.T, connect func(*Lab)) {
	t.Helper()
	if err := l.conformance(t.Context(), connect); err != nil {
		t.Fatal(err)
	}
}

func (l *Lab) conformance(ctx context.Context, connect func(*Lab)) error {
	if connect != nil {
		connect(l)
	}
	within := l.proxy.PullInterval + settle
	if err := l.await(ctx, http.StatusOK, within); err != nil {
		return fmt.Errorf("%s before any ban: %w", l.proxy.Name, err)
	}
	if _, err := l.cscli(ctx, "decisions", "add", "--ip="+l.ClientIP, "--duration=10m", "--reason=proxylab"); err != nil {
		return err
	}
	if err := l.await(ctx, http.StatusForbidden, within); err != nil {
		// Put it back, so the test that asked can go on with no ban.
		if _, undo := l.cscli(ctx, "decisions", "delete", "--ip="+l.ClientIP); undo != nil {
			return fmt.Errorf("%s: the ban is not refused: %w; and %w", l.proxy.Name, err, undo)
		}
		return fmt.Errorf("%s: the ban is not refused: %w", l.proxy.Name, err)
	}
	if _, err := l.cscli(ctx, "decisions", "delete", "--ip="+l.ClientIP); err != nil {
		return err
	}
	if err := l.await(ctx, http.StatusOK, within); err != nil {
		return fmt.Errorf("%s: the visitor is still refused after the unban: %w", l.proxy.Name, err)
	}
	return nil
}

// await asks until the answer is want, for at most within.
func (l *Lab) await(ctx context.Context, want int, within time.Duration) error {
	deadline := time.Now().Add(within)
	var got int
	var err error
	for {
		got, err = l.request(ctx, "", "/", nil)
		if err == nil && got == want {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	if err != nil {
		return fmt.Errorf("after %s: %w", within, err)
	}
	return fmt.Errorf("after %s the answer is %d, want %d", within, got, want)
}

// Request sends a GET from the visitor to the proxy and returns the status.
// host sets the Host header when it is not empty. 0 means no answer.
func (l *Lab) Request(t *testing.T, host, path string, header http.Header) int {
	t.Helper()
	code, err := l.request(t.Context(), host, path, header)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (l *Lab) request(ctx context.Context, host, path string, header http.Header) (int, error) {
	if !strings.HasPrefix(path, "/") {
		return 0, fmt.Errorf("path %q does not start with /", path)
	}
	args := []string{"curl", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "5"}
	if host != "" {
		args = append(args, "--header", "Host: "+host)
	}
	for name, values := range header {
		for _, v := range values {
			args = append(args, "--header", name+": "+v)
		}
	}
	args = append(args, "http://"+ProxyHost+":"+strconv.Itoa(l.proxy.Port)+path)
	out, _, err := execute(ctx, l.Client, args...)
	if err != nil {
		return 0, err
	}
	// curl writes 000 and fails when nothing answered.
	code, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, fmt.Errorf("curl wrote %q, not a status", out)
	}
	return code, nil
}

// Cscli runs a cscli command in the lab's CrowdSec and returns its answer.
func (l *Lab) Cscli(t *testing.T, args ...string) string {
	t.Helper()
	out, err := l.cscli(t.Context(), args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (l *Lab) cscli(ctx context.Context, args ...string) (string, error) {
	out, code, err := execute(ctx, l.CrowdSec, append([]string{"cscli"}, args...)...)
	if err == nil && code != 0 {
		err = fmt.Errorf("cscli %v: exit code %d\n%s", args, code, out)
	}
	return out, err
}

// execute runs a command in c and returns its output, both streams together.
func execute(ctx context.Context, c testcontainers.Container, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	code, reader, err := c.Exec(ctx, args)
	if err != nil {
		return "", 0, fmt.Errorf("%v: %w", args, err)
	}
	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, reader); err != nil {
		return "", 0, fmt.Errorf("%v: read output: %w", args, err)
	}
	return out.String(), code, nil
}

// run starts one container into *c. When it doesn't start or doesn't get
// ready, the test stops with the last lines of the proxy and of CrowdSec.
func (l *Lab) run(ctx context.Context, t *testing.T, c *testcontainers.Container, what, image string, options ...testcontainers.ContainerCustomizer) {
	t.Helper()
	started, err := testcontainers.Run(ctx, image, options...)
	testcontainers.CleanupContainer(t, started)
	if started != nil {
		*c = started
	}
	if err != nil {
		l.printLogs(ctx, t)
		t.Fatalf("start %s (%s): %v", what, image, err)
	}
}

func address(ctx context.Context, t *testing.T, c testcontainers.Container, network string) string {
	t.Helper()
	info, err := c.Inspect(ctx)
	if err != nil {
		t.Fatalf("inspect the visitor: %v", err)
	}
	n, ok := info.NetworkSettings.Networks[network]
	if !ok || !n.IPAddress.IsValid() {
		t.Fatalf("the visitor has no address on the lab's network")
	}
	return n.IPAddress.String()
}

func ref(t *testing.T, name string) string {
	t.Helper()
	r, err := images.Ref(name)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func random(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// printLogs shows the end of what the proxy and CrowdSec wrote, for a failed
// test. The bouncer key in them, if any, was made for this lab alone.
func (l *Lab) printLogs(ctx context.Context, t *testing.T) {
	t.Log(l.lastLines(ctx))
}

// lastLines returns the last 40 lines of the proxy and of CrowdSec.
func (l *Lab) lastLines(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var out strings.Builder
	for _, c := range []struct {
		what string
		c    testcontainers.Container
	}{{l.proxy.Name, l.Proxy}, {"CrowdSec", l.CrowdSec}} {
		if c.c == nil {
			continue
		}
		r, err := c.c.Logs(ctx)
		if err != nil {
			fmt.Fprintf(&out, "logs of %s: %v\n", c.what, err)
			continue
		}
		lines, err := tail(r, 40)
		_ = r.Close()
		fmt.Fprintf(&out, "last lines of %s:\n%s\n", c.what, strings.Join(lines, "\n"))
		if err != nil {
			fmt.Fprintf(&out, "(read: %v)\n", err)
		}
	}
	return out.String()
}

// tail keeps the last n lines of r, holding no more than n at a time.
func tail(r io.Reader, n int) ([]string, error) {
	ring := make([]string, 0, n)
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		if len(ring) == n {
			ring = append(ring[:0], ring[1:]...)
		}
		ring = append(ring, s.Text())
	}
	return ring, s.Err()
}
