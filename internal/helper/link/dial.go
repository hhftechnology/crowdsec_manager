package link

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	path         = "helper/connect" // below the manager's address
	dialTimeout  = 30 * time.Second
	maxRedirects = 3
)

// Dial calls the manager and says which helper this is. name is not a secret and proves nothing; the keys do.
// ctx counts for calling only. The connection lasts until it is closed.
func Dial(ctx context.Context, manager *url.URL, name string) (net.Conn, error) {
	return dial(ctx, manager, name, &tls.Config{MinVersion: tls.VersionTLS12})
}

func dial(ctx context.Context, manager *url.URL, name string, cfg *tls.Config) (net.Conn, error) {
	if (manager.Scheme != "http" && manager.Scheme != "https") || manager.Hostname() == "" || strings.Contains(manager.Path, "@") {
		// Without the address: a password in a mistyped one can be anywhere, also in what looks like a folder.
		return nil, errors.New("the address of the manager must look like https://name or http://name:8080")
	}
	if err := checkName(name); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := call(ctx, manager, name, cfg, http.ProxyFromEnvironment)
	bad, ok := errors.AsType[x509.CertificateInvalidError](err)
	if !ok || bad.Reason != x509.Expired || bad.Cert == nil {
		return c, err
	}
	// Our clock may be wrong by years. Then look at the certificate as of its first day; everything else about it
	// must still be right. What goes through the connection is safe without it, because of the keys inside.
	// A login for a web server or proxy on the way is not. An expired certificate may be a stolen one, so it gets none.
	// Only if our clock is behind, a stolen one can pass as not valid yet. Boards that start in 1970 need that.
	proxy := http.ProxyFromEnvironment
	now := time.Now
	if cfg.Time != nil {
		now = cfg.Time
	}
	if now().After(bad.Cert.NotAfter) {
		clock := "is the clock of this machine right? It says " + now().Format(time.DateOnly)
		if manager.User != nil {
			return nil, fmt.Errorf("%w; %s", err, clock)
		}
		proxy = func(r *http.Request) (*url.URL, error) { // asked again after each redirect
			p, err := http.ProxyFromEnvironment(r)
			if err == nil && p != nil && p.User != nil {
				return nil, fmt.Errorf("the certificate of the system proxy or the manager has expired; %s", clock)
			}
			return p, err
		}
	}
	cfg = cfg.Clone()
	cfg.Time = func() time.Time { return bad.Cert.NotBefore }
	return call(ctx, manager, name, cfg, proxy)
}

func call(ctx context.Context, manager *url.URL, name string, cfg *tls.Config, proxy func(*http.Request) (*url.URL, error)) (net.Conn, error) {
	u := manager.JoinPath(path)
	u.RawQuery = url.Values{"name": {name}}.Encode()
	var p http.Protocols
	p.SetHTTP1(true) // WebSocket needs it
	h := &http.Client{
		Transport:     &http.Transport{Proxy: proxy, TLSClientConfig: cfg, Protocols: &p, DisableKeepAlives: true},
		CheckRedirect: checkRedirect,
	}
	c, answer, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{HTTPClient: h}) //nolint:bodyclose // the library says: never close it
	if err == nil {
		return newSocket(ctx, c), nil
	}
	shown := (&url.URL{Scheme: manager.Scheme, Host: manager.Host, Path: manager.Path}).String() // no login, no token
	if answer != nil {
		return nil, fmt.Errorf("no CrowdSec Manager answers at %s, only something that says %q", shown, answer.Status)
	}
	if e, ok := errors.AsType[*url.Error](err); ok {
		err = e.Err // without the address, which may hold a login
	}
	return nil, fmt.Errorf("call the manager at %s: %w", shown, err)
}

func checkRedirect(r *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.New("it sends us in circles")
	}
	if via[len(via)-1].URL.Scheme == "https" && r.URL.Scheme != "https" {
		return errors.New("it sends us from https:// to http://")
	}
	return nil
}
