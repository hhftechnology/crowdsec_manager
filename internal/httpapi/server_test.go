package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// These tests go through a real server and a real client, as a browser or a script would: headers,
// redirects and bodies pass through net/http on both sides.

// realServer serves the API with a Who that counts its calls. A request signs in with the cookie
// csm_session=<role> or the header X-Test-Role.
func realServer(t *testing.T, newServer func(http.Handler) *httptest.Server) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	h, err := New(&Server{System: twoSites()}, func(r *http.Request) (Person, bool) {
		asked.Add(1)
		if c, err := r.Cookie("csm_session"); err == nil {
			r.Header.Set("X-Test-Role", c.Value)
		}
		return testWho(r)
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(Prefix+"/", h)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	s := newServer(mux)
	t.Cleanup(s.Close)
	return s, &asked
}

func do(t *testing.T, c *http.Client, method, url string, body io.Reader, headers map[string]string) (int, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Body.Close() }()
	b, err := io.ReadAll(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	return w.StatusCode, string(b)
}

func TestEveryRouteOverTheNetwork(t *testing.T) {
	s, _ := realServer(t, httptest.NewServer)
	c := s.Client()
	for _, op := range described(t) {
		need := roleNames[op.role]
		path := strings.NewReplacer("{site}", "harbor", "{list}", "family").Replace(op.path)
		t.Run(op.id, func(t *testing.T) {
			for _, role := range []string{"", "viewer", "operator", "admin"} {
				var body io.Reader
				if op.method != http.MethodGet {
					body = strings.NewReader("{}")
				}
				h := map[string]string{"Content-Type": "application/json", "Idempotency-Key": "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11"}
				if role != "" {
					h["X-Test-Role"] = role
				}
				code, got := do(t, c, op.method, s.URL+Prefix+path, body, h)
				have := roleNames[role]
				switch {
				case need == roleNone:
					if code == 401 || code == 403 {
						t.Errorf("%s: open route refused: %d %s", role, code, got)
					}
				case role == "":
					if code != 401 {
						t.Errorf("not signed in: %d %s", code, got)
					}
				case have < need:
					if code != 403 || !strings.Contains(got, `"role"`) {
						t.Errorf("%s below %s: %d %s", role, op.role, code, got)
					}
				case code == 401 || code == 403:
					t.Errorf("%s at or above %s: %d %s", role, op.role, code, got)
				}
			}
		})
	}
}

func TestUncleanPathsStillPassTheGate(t *testing.T) {
	s, _ := realServer(t, httptest.NewServer)
	c := s.Client() // follows redirects, as a browser does
	for _, path := range []string{"/api/v1/./system/capabilities", "/api/v1//system/capabilities", "/api/v1/x/../system/capabilities"} {
		if code, got := do(t, c, "GET", s.URL+path, nil, nil); code != 401 {
			t.Errorf("%s not signed in: %d %s", path, code, got)
		}
		if code, got := do(t, c, "GET", s.URL+path, nil, map[string]string{"X-Test-Role": "viewer"}); code != 200 || !strings.Contains(got, `"harbor"`) {
			t.Errorf("%s as a viewer: %d %s", path, code, got)
		}
	}
	// A viewer can't reach a change by way of a path that cleans to it.
	code, got := do(t, c, "POST", s.URL+"/api/v1/system/../bans", strings.NewReader("{}"),
		map[string]string{"X-Test-Role": "viewer", "Content-Type": "application/json", "Idempotency-Key": "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11"})
	if code != 403 || !strings.Contains(got, `"role"`) {
		t.Errorf("viewer reached a change: %d %s", code, got)
	}
}

func TestBrowsersOverTheNetwork(t *testing.T) {
	plain, asked := realServer(t, httptest.NewServer)
	secure, askedTLS := realServer(t, httptest.NewTLSServer)
	host := func(s *httptest.Server) string {
		return strings.TrimPrefix(strings.TrimPrefix(s.URL, "http://"), "https://")
	}
	for name, tc := range map[string]struct {
		s       *httptest.Server
		headers map[string]string
		refused bool
	}{
		"our page, plain http, no Sec-Fetch-Site":   {plain, map[string]string{"Origin": "http://" + host(plain)}, false},
		"our page, plain http, with Sec-Fetch-Site": {plain, map[string]string{"Origin": "http://" + host(plain), "Sec-Fetch-Site": "same-origin"}, false},
		"another site, plain http":                  {plain, map[string]string{"Origin": "http://evil.example"}, true},
		"another site says same-site":               {plain, map[string]string{"Origin": "http://" + host(plain), "Sec-Fetch-Site": "same-site"}, true},
		"http page, a proxy says https":             {plain, map[string]string{"Origin": "http://" + host(plain), "X-Forwarded-Proto": "https"}, true},
		"no origin with the cookie":                 {plain, nil, true},
		"our page over our own TLS":                 {secure, map[string]string{"Origin": "https://" + host(secure)}, false},
		"http page, our own TLS":                    {secure, map[string]string{"Origin": "http://" + host(secure)}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), "POST", tc.s.URL+"/api/v1/session", strings.NewReader(`{"name":"maya","password":"x"}`))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: "csm_session", Value: "viewer"})
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			asked.Store(0)
			askedTLS.Store(0)
			w, err := tc.s.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(w.Body)
			_ = w.Body.Close()
			got := w.StatusCode == 403 && strings.Contains(string(b), `"wrong_origin"`)
			if got != tc.refused {
				t.Errorf("%d %s", w.StatusCode, b)
			}
			if tc.refused && asked.Load()+askedTLS.Load() != 0 {
				t.Error("a refused request was looked up")
			}
			if w.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control %q", w.Header.Get("Cache-Control"))
			}
		})
	}
}

func TestBodiesOverTheNetwork(t *testing.T) {
	s, _ := realServer(t, httptest.NewServer)
	c := s.Client()
	h := map[string]string{"X-Test-Role": "operator", "Content-Type": "application/json", "Idempotency-Key": "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11"}
	big := `{"value":"` + strings.Repeat("a", 1<<20) + `"}`
	if code, got := do(t, c, "POST", s.URL+"/api/v1/bans", strings.NewReader(big), h); code != 413 || !strings.Contains(got, `"too_large"`) {
		t.Errorf("over 1 MB: %d %.200s", code, got)
	}
	// Without a length, as a chunked upload.
	if code, got := do(t, c, "POST", s.URL+"/api/v1/bans", io.MultiReader(strings.NewReader(big)), h); code != 413 {
		t.Errorf("over 1 MB, chunked: %d %.200s", code, got)
	}
	h["Content-Type"] = "text/plain"
	if code, got := do(t, c, "POST", s.URL+"/api/v1/bans", strings.NewReader("{}"), h); code != 415 || !strings.Contains(got, `"not_json"`) {
		t.Errorf("text/plain: %d %s", code, got)
	}
}

func TestAnswersOverTheNetwork(t *testing.T) {
	s, _ := realServer(t, httptest.NewServer)
	c := s.Client()
	code, got := do(t, c, "GET", s.URL+"/api/v1/system/capabilities", nil, map[string]string{"X-Test-Role": "viewer"})
	var caps struct {
		Sites []struct {
			ID     string `json:"id"`
			Online bool   `json:"online"`
		} `json:"sites"`
	}
	if err := json.Unmarshal([]byte(got), &caps); code != 200 || err != nil || len(caps.Sites) != 2 || !caps.Sites[0].Online || caps.Sites[1].Online {
		t.Errorf("capabilities: %d %s", code, got)
	}
	if code, got := do(t, c, "GET", s.URL+"/api/v1/setup", nil, nil); code != 501 || !strings.Contains(got, `"not_built"`) {
		t.Errorf("setup before it is built: %d %s", code, got)
	}
	if code, got := do(t, c, "GET", s.URL+"/health", nil, nil); code != 200 || got != "ok" {
		t.Errorf("what is beside the API: %d %s", code, got)
	}
	if code, got := do(t, c, "GET", s.URL+"/api/v1/nothing", nil, map[string]string{"X-Test-Role": "viewer"}); code != 404 || !strings.Contains(got, `"no_such_route"`) {
		t.Errorf("unknown address: %d %s", code, got)
	}
}

func TestInnerErrorsStayInsideOverTheNetwork(t *testing.T) {
	var log bytes.Buffer
	h, err := New(failing{&Server{System: twoSites()}, context.DeadlineExceeded}, testWho, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	code, got := do(t, s.Client(), "GET", s.URL+"/api/v1/system/version", nil, map[string]string{"X-Test-Role": "viewer"})
	if code != 502 || strings.Contains(got, "deadline") || !strings.Contains(log.String(), "deadline") {
		t.Errorf("%d %s / %s", code, got, log.String())
	}
}
