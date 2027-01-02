package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// withAPI is a helper whose service "edge" has its CrowdSec at address.
func withAPI(address string) http.Handler {
	p := edge()
	p.Services[0].API = address
	return Handler("v3", p, &fakeHost{}, nil)
}

func TestBans(t *testing.T) {
	var asked *http.Request
	answer := func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"new":[],"deleted":[]}`) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked = r; answer(w) }))
	defer srv.Close()
	h := withAPI(srv.URL)

	got := ask(t, h, "GET", "/bans/edge?startup=true&dedup=false&scopes=ip,range", "")
	if !got.began || got.out != `{"new":[],"deleted":[]}` || got.result.Err() != nil {
		t.Errorf("got %+v", got)
	}
	q := asked.URL.Query()
	if asked.URL.Path != "/v1/decisions/stream" || len(q) != 3 || q.Get("startup") != "true" || q.Get("dedup") != "false" || q.Get("scopes") != "ip,range" {
		t.Errorf("asked CrowdSec for %s", asked.URL)
	}
	if asked.Header.Get("X-Api-Key") != "secret-key" || asked.UserAgent() != "crowdsec-manager/v3" {
		t.Errorf("headers = %v", asked.Header)
	}

	for _, code := range []int{http.StatusForbidden, http.StatusTemporaryRedirect, http.StatusNoContent} {
		answer = func(w http.ResponseWriter) { w.Header().Set("Location", "/elsewhere"); w.WriteHeader(code) }
		if got := ask(t, h, "GET", "/bans/edge", ""); got.result.Refused != code || got.began || asked.URL.Path == "/elsewhere" {
			t.Errorf("code %d: %+v, asked for %s", code, got, asked.URL)
		}
	}

	// A list that CrowdSec did not finish is not a whole one.
	answer = func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"new":[`)
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	if got := ask(t, h, "GET", "/bans/edge", ""); got.out != `{"new":[` || got.result.Err() == nil {
		t.Errorf("cut off: %+v", got)
	}

	asked = nil
	for _, query := range []string{"origins=x", "startup=true&limit=1", "scopes=ip&Scopes=ip"} {
		if got := ask(t, h, "GET", "/bans/edge?"+query, ""); !errors.Is(got.result.Err(), host.ErrNotAllowed) || asked != nil {
			t.Errorf("%s: %+v", query, got)
		}
	}
}

func TestBansOnlyFromPrivateAddresses(t *testing.T) {
	// What a name leads to shows only when it is called, so this looks at that moment.
	dial := crowdsecClient().Transport.(*http.Transport).DialContext
	for _, address := range []string{"8.8.8.8:80", "169.254.169.254:80", "0.0.0.0:80"} {
		if c, err := dial(t.Context(), "tcp", address); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v, %v", address, c, err)
		}
	}
	if got := ask(t, withAPI("http://127.0.0.1:1"), "GET", "/bans/edge", ""); got.result.Err() == nil || strings.Contains(got.result.Error, "secret") {
		t.Errorf("nobody there: %+v", got)
	}
	if got := ask(t, withAPI("http://8.8.8.8"), "GET", "/bans/edge", ""); !errors.Is(got.result.Err(), host.ErrNotAllowed) {
		t.Errorf("an address that no policy file can have: %+v", got)
	}
}

// Neither the key nor the address of CrowdSec may be handed to a proxy.
func TestBansUseNoSystemProxy(t *testing.T) {
	if crowdsecClient().Transport.(*http.Transport).Proxy != nil {
		t.Error("a proxy of the system is used")
	}
}

// When the manager has gone, no answer can be written, and nothing goes on.
func TestManagerThatHasGone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
	defer srv.Close()
	box := &fakeHost{exec: func(_ context.Context, _ io.Reader, out, _ io.Writer) error {
		_, err := io.WriteString(out, "text")
		if err == nil {
			t.Error("the command could write")
		}
		return err
	}}
	p := edge()
	p.Services[0].API = srv.URL
	h := Handler("v3", p, box, nil)
	for _, path := range []string{"GET /logs/edge", "GET /bans/edge", "GET /file/edge?path=/etc/crowdsec/f", "POST /exec/edge", "GET /hello"} {
		method, path, _ := strings.Cut(path, " ")
		h.ServeHTTP(gone{stream{httptest.NewRecorder()}}, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(command(t, "cscli"))))
	}
}

type gone struct{ stream }

func (gone) Write([]byte) (int, error) { return 0, errors.New("nobody there") }
