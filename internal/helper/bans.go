package helper

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
)

const maxKey = 1 << 10

// Bans is the transport for a crowdsec.Stream whose CrowdSec is a service behind the helper. The Base of
// that Stream is not used, because the helper knows the address. Nothing but the stream of bans can be
// asked for. What CrowdSec sends arrives at once, so a silence here is one there.
func Bans(c *http.ClientConn, service string) http.RoundTripper {
	return &bans{remote: remote{line: c}, service: service}
}

type bans struct {
	remote
	service string
}

// RoundTrip turns what the helper says back into CrowdSec's answer. An answer that CrowdSec did not give,
// such as a refusal of the helper, is an error and not a code: 403 would mean that the key is wrong.
func (b *bans) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/v1/decisions/stream") {
		return nil, errors.New("only the stream of bans goes through the helper")
	}
	key := r.Header.Get("X-Api-Key")
	if len(key) > maxKey {
		return nil, errors.New("the key for CrowdSec is too long")
	}
	a, err := b.ask(r.Context(), b.service, question{
		method: http.MethodGet, path: "/bans/" + url.PathEscape(b.service), query: r.URL.Query(), key: key, limit: agent.StreamTime,
	})
	if err != nil {
		return nil, fmt.Errorf("through the helper: %w", err)
	}
	refused, err := a.begin()
	if err != nil && refused == 0 {
		return nil, fmt.Errorf("through the helper: %w", err)
	}
	res := &http.Response{
		StatusCode: http.StatusOK, Proto: "HTTP/2.0", ProtoMajor: 2, Header: http.Header{}, Body: a, ContentLength: -1, Request: r,
	}
	if refused != 0 {
		res.StatusCode, res.Body = refused, io.NopCloser(strings.NewReader(""))
	}
	res.Status = fmt.Sprintf("%d %s", res.StatusCode, http.StatusText(res.StatusCode))
	return res, nil
}
