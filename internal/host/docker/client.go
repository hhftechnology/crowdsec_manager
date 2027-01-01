// Package docker reaches containers through the Docker engine, over its socket or a private address.
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	apiPrefix   = "/v1.44"
	dialTimeout = 10 * time.Second
	maxJSON     = 8 << 20 // thousands of containers fit
	maxError    = 64 << 10
)

// Client talks to one Docker engine. It is safe for use by several goroutines.
type Client struct {
	http          *http.Client
	dialer        net.Dialer
	network, addr string
	writing       chan struct{} // holds a token while WriteFile runs
}

// New checks the address and connects later, with each call.
// It takes "unix:///var/run/docker.sock" or "tcp://host:port".
func New(addr string) (*Client, error) {
	c := &Client{dialer: net.Dialer{Timeout: dialTimeout}, writing: make(chan struct{}, 1)}
	if sock, ok := strings.CutPrefix(addr, "unix://"); ok && path.IsAbs(sock) {
		c.network, c.addr = "unix", sock
	} else if hostPort, ok := strings.CutPrefix(addr, "tcp://"); ok && validHostPort(hostPort) {
		c.network, c.addr = "tcp", hostPort
		c.dialer.Control = onlyPrivate
	} else {
		return nil, fmt.Errorf("docker address %q: want unix:///path or tcp://host:port", addr)
	}
	c.http = &http.Client{
		// No Timeout here: logs and commands run long, and every call has its context.
		Transport: &http.Transport{
			DialContext: c.dial,
			// A connection to a socket costs nothing, and a stale one would fail calls that can't be repeated.
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

func validHostPort(s string) bool {
	name, port, err := net.SplitHostPort(s)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && portErr == nil && name != "" && n > 0
}

// onlyPrivate runs after names are resolved, so a name can't point us to a public address.
func onlyPrivate(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("check Docker address: %w", err)
	}
	if ip := ap.Addr().Unmap(); !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%s is a public address, Docker is only used on private ones: %w", ip, host.ErrNotAllowed)
	}
	return nil
}

func (c *Client) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, c.network, c.addr)
	if c.network == "unix" && errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("may not open %s, give the user of CrowdSec Manager the socket's group: %w", c.addr, err)
	}
	return conn, err
}

// containerPath is the address of one container. The name is looked up by Docker on
// every call, so a container that was made again under the same name keeps working.
func containerPath(target, call string) (string, error) {
	// No container has such a name, and "." or ".." would change the address.
	if strings.Trim(target, ".") == "" {
		return "", fmt.Errorf("container %q: %w", target, host.ErrNotFound)
	}
	return "/containers/" + url.PathEscape(target) + call, nil
}

// request is one call to Docker.
type request struct {
	method, path string
	query        url.Values
	body         []byte
	contentType  string
	upgrade      bool // ask for the raw connection
}

// send returns only good answers; the caller closes the body.
func (c *Client) send(ctx context.Context, r request) (*http.Response, error) {
	u := "http://docker" + apiPrefix + r.path
	if len(r.query) > 0 {
		u += "?" + r.query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, bytes.NewReader(r.body))
	if err != nil {
		return nil, fmt.Errorf("make Docker request: %w", err)
	}
	if r.contentType != "" {
		req.Header.Set("Content-Type", r.contentType)
	}
	want := 2
	if r.upgrade {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "tcp")
		want = 1
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask Docker: %w", err)
	}
	if res.StatusCode/100 != want {
		defer func() { _ = res.Body.Close() }()
		return nil, answerError(res)
	}
	return res, nil
}

func answerError(res *http.Response) error {
	var answer struct{ Message string }
	// A proxy in front of Docker may answer with something else than JSON; the code says enough then.
	if json.NewDecoder(io.LimitReader(res.Body, maxError)).Decode(&answer) != nil || answer.Message == "" {
		answer.Message = http.StatusText(res.StatusCode)
	}
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("docker: %s: %w", answer.Message, host.ErrNotFound)
	}
	return fmt.Errorf("docker answered %d: %s", res.StatusCode, answer.Message)
}

// call sends a request and reads a JSON answer into out, or ignores the answer when out is nil.
func (c *Client) call(ctx context.Context, r request, out any) error {
	res, err := c.send(ctx, r)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if out == nil {
		return nil
	}
	limited := &io.LimitedReader{R: res.Body, N: maxJSON}
	if err := json.NewDecoder(limited).Decode(out); err != nil {
		if limited.N <= 0 {
			return errors.New("docker's answer is too large")
		}
		return fmt.Errorf("read Docker's answer: %w", err)
	}
	return nil
}

// Container is one container, running or not.
type Container struct {
	ID, Name, Image, State string
	Labels                 map[string]string
	Mounts                 []Mount
}

// Mount is a folder or file of the machine, or a volume, inside a container.
type Mount struct {
	Type, Source, Destination string
	RW                        bool
}

// List returns all containers, also stopped ones.
func (c *Client) List(ctx context.Context) ([]Container, error) {
	var found []struct {
		Container
		Names []string
	}
	err := c.call(ctx, request{method: http.MethodGet, path: "/containers/json", query: url.Values{"all": {"1"}}}, &found)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	list := make([]Container, 0, len(found))
	for _, f := range found {
		for _, n := range f.Names {
			// "/web/db" is what a link from web calls it, not its own name.
			if n = strings.TrimPrefix(n, "/"); !strings.Contains(n, "/") {
				f.Name = n
			}
		}
		list = append(list, f.Container)
	}
	return list, nil
}
