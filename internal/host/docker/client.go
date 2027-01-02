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
	"unicode"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	apiPrefix   = "/v1.44"
	dialTimeout = 10 * time.Second
	maxJSON     = 8 << 20 // thousands of containers fit
	maxError    = 64 << 10
	maxMessage  = 500
)

// Client talks to one Docker engine. It is safe for use by several goroutines.
type Client struct {
	http          *http.Client
	dialer        net.Dialer
	network, addr string
}

// New checks the address and connects later, with each call.
// It takes "unix:///var/run/docker.sock" or "tcp://host:port".
func New(addr string) (*Client, error) {
	c := &Client{dialer: net.Dialer{Timeout: dialTimeout}}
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
	if ip := ap.Addr().Unmap().WithZone(""); !private(ip) {
		return fmt.Errorf("%s is not a private address, Docker is only used on those: %w", ip, host.ErrNotAllowed)
	}
	return nil
}

func private(ip netip.Addr) bool {
	switch ip.String() {
	case "100.100.100.200", "fd00:ec2::254", "fd20:ce::254":
		return false // here clouds give their machines keys; the fourth, 169.254.169.254, is link-local
	}
	// 100.64.0.0/10 is what providers and Tailscale use inside their networks. It is not public.
	shared := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), 10)
	return ip.IsLoopback() || ip.IsPrivate() || shared.Contains(ip)
}

func (c *Client) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, c.network, c.addr)
	if c.network == "unix" && errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("may not open %s, give the user of CrowdSec Manager the socket's group: %w", c.addr, err)
	}
	return conn, err
}

// found is what Docker says about one container.
type found struct {
	ID, Name string
	Mounts   []Mount
	State    struct {
		Running, Paused bool
		StartedAt       time.Time
	}
}

// call is the address of a call for this container.
func (b found) call(name string) string { return "/containers/" + url.PathEscape(b.ID) + name }

// find looks a container up by its name. Every operation starts here and then uses the id, so all
// its steps reach the same container. The id is not kept, so one made again under the name works.
func (c *Client) find(ctx context.Context, target string) (found, error) {
	// No container has such a name, and "." or ".." would change the address.
	if strings.Trim(target, ".") == "" {
		return found{}, fmt.Errorf("container %q: %w", target, host.ErrNotFound)
	}
	b, err := c.inspect(ctx, target)
	if err != nil {
		return found{}, err
	}
	// Docker also takes an id or the start of one, and would give us some other container.
	if b.ID == "" || strings.TrimPrefix(b.Name, "/") != target {
		return found{}, fmt.Errorf("container %q: %w", target, host.ErrNotFound)
	}
	return b, nil
}

func (c *Client) inspect(ctx context.Context, nameOrID string) (found, error) {
	var b found
	err := c.call(ctx, request{method: http.MethodGet, path: found{ID: nameOrID}.call("/json")}, &b)
	return b, err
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
	message := printable(answer.Message)
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("docker: %s: %w", message, host.ErrNotFound)
	}
	return fmt.Errorf("docker answered %d: %s", res.StatusCode, message)
}

// printable makes a text safe for one line of a log, and short.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.ToValidUTF8(s[:min(len(s), maxMessage)], "")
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
	var all []struct {
		Container
		Names []string
	}
	err := c.call(ctx, request{method: http.MethodGet, path: "/containers/json", query: url.Values{"all": {"1"}}}, &all)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	list := make([]Container, 0, len(all))
	for _, f := range all {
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
