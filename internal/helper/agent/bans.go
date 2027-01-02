package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// crowdsecClient reaches only private addresses, whatever a name leads to, and only the one it was given:
// the key must not go anywhere else.
func crowdsecClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !host.Private(ap.Addr()) {
			return fmt.Errorf("%s is not a private address: %w", address, host.ErrNotAllowed)
		}
		return nil
	}}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: dialer.DialContext, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 2 * time.Minute,
			MaxResponseHeaderBytes: 64 << 10, DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// bans passes on CrowdSec's list of changes as it comes. The manager's key goes through and is kept nowhere.
func (s *server) bans(ctx context.Context, r *http.Request, a *link.Answer, p *place) (link.Result, error) {
	if p.api == nil {
		return link.Result{}, fmt.Errorf("bans of service %q, which has no address of CrowdSec: %w", p.Name, host.ErrNotAllowed)
	}
	query := url.Values{}
	for name, values := range r.URL.Query() {
		switch name {
		case "startup", "dedup", "scopes":
			query[name] = values
		default:
			return link.Result{}, fmt.Errorf("bans with %q: %w", name, host.ErrNotAllowed)
		}
	}
	u := p.api.JoinPath("v1/decisions/stream")
	u.RawQuery = query.Encode()
	ask, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return link.Result{}, errors.New("ask CrowdSec for bans: its address can't be used")
	}
	ask.Header.Set("X-Api-Key", r.Header.Get("X-Api-Key"))
	ask.Header.Set("User-Agent", "crowdsec-manager/v3")
	res, err := s.crowdsec.Do(ask)
	if err != nil {
		if sent, ok := errors.AsType[*url.Error](err); ok {
			err = sent.Err
		}
		return link.Result{}, fmt.Errorf("ask CrowdSec at %s for bans: %w", u.Host, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return link.Result{Refused: res.StatusCode}, nil
	}
	if err := a.Begin(); err != nil {
		return link.Result{}, err
	}
	if _, err := io.Copy(a.Output(), res.Body); err != nil {
		return link.Result{}, fmt.Errorf("pass on CrowdSec's bans: %w", err)
	}
	return link.Result{}, nil
}
