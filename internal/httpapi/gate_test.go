package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/api"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
)

func TestEveryRouteWithEveryRole(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	order := []string{"viewer", "operator", "admin"}
	for _, op := range described(t) {
		need := roleNames[op.role]
		if need == 0 {
			t.Fatalf("%s has the role %q", op.id, op.role)
		}
		t.Run(op.id, func(t *testing.T) {
			// Without the required headers too: the gate answers before anything reads the request.
			if w := send(h, request(t, op, "", false)); need != roleNone && (w.Code != 401 || !strings.Contains(w.Body.String(), `"sign_in"`)) {
				t.Errorf("not signed in: %d %s", w.Code, w.Body)
			}
			for _, name := range order {
				w := send(h, request(t, op, name, roleNames[name] >= need))
				switch below := roleNames[name] < need; {
				case below && (w.Code != 403 || !strings.Contains(w.Body.String(), `"role"`)):
					t.Errorf("%s, below %s: %d %s", name, op.role, w.Code, w.Body)
				case !below && (w.Code == 401 || w.Code == 403):
					t.Errorf("%s, at or above %s: %d %s", name, op.role, w.Code, w.Body)
				}
				var p Problem
				if w.Code >= 400 && (json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Code == "" || p.Message == "") {
					t.Errorf("%s: %d is not a problem: %s", name, w.Code, w.Body)
				}
			}
		})
	}
}

// withRole replaces the x-role of one operation in the description. An empty role renames the key, so
// the operation has none.
func withRole(t *testing.T, id, role string) []byte {
	t.Helper()
	d := string(api.Description)
	at := strings.Index(d, "operationId: "+id+"\n")
	if at < 0 {
		t.Fatalf("no operation %s", id)
	}
	line := strings.Index(d[at:], "x-role: ")
	end := strings.IndexByte(d[at+line:], '\n')
	old := d[at+line : at+line+end+1]
	next := "x-something-else: viewer\n"
	if role != "" {
		next = "x-role: " + role + "\n"
	}
	return []byte(d[:at+line] + strings.Replace(d[at+line:], old, next, 1))
}

func TestRouteWithoutRole(t *testing.T) {
	for role, want := range map[string]string{
		"":     "getVersion (GET /system/version) has no x-role",
		"boss": `getVersion (GET /system/version) has the x-role "boss"`,
		"none": "getVersion (GET /system/version) may not answer before sign-in",
	} {
		_, err := newWith(withRole(t, "getVersion", role), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("role %q: %v", role, err)
		}
	}
	// The name of an open operation on another path opens nothing.
	d := strings.Replace(string(withRole(t, "getVersion", "none")), "operationId: getVersion\n", "operationId: signIn\n", 1)
	if _, err := newWith([]byte(d), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "signIn (GET /system/version) may not answer") {
		t.Errorf("an open name on another path: %v", err)
	}
	// One changed word must not open a change to everyone.
	if _, err := newWith(withRole(t, "createBan", "none"), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("createBan opened to everyone")
	}
}

func TestPathsThatCantBeServed(t *testing.T) {
	d := strings.Replace(string(api.Description), "  /overview:\n", "  /sites/{id}/decisions:\n    get: { operationId: twice, x-role: viewer, responses: { default: { description: x } } }\n  /overview:\n", 1)
	if _, err := newWith([]byte(d), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "can't be served") {
		t.Errorf("%v", err)
	}
}

func TestRouteThatNeedsNoSignIn(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for _, path := range []string{"/api/v1/session", "/api/v1/setup"} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(`{"name":"maya","password":"correct horse battery"}`))
		r.Header.Set("Content-Type", "application/json")
		if w := send(h, r); w.Code != 501 {
			t.Errorf("%s did not reach its handler: %d %s", path, w.Code, w.Body)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/setup", nil)
	if w := send(h, r); w.Code != 501 {
		t.Errorf("asking whether setup is needed did not reach its handler: %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequestWithContext(t.Context(), "DELETE", "/api/v1/session", nil)
	if w := send(h, r); w.Code != 401 {
		t.Errorf("signing out without a session: %d", w.Code)
	}
}

func TestForeignOrigin(t *testing.T) {
	asked := 0
	h, err := New(&Server{System: twoSites()}, func(r *http.Request) (Person, bool) {
		asked++
		if c, err := r.Cookie("csm_session"); err == nil && c.Value == "good" {
			return Person{ID: 1, Name: "maya", Role: Admin}, true
		}
		return testWho(r)
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		method, path, host, cookie, token, site string
		tls                                     bool   // the manager ends TLS itself; in most installs a proxy does
		proxy                                   string // what a proxy that ends TLS says in X-Forwarded-Proto
		forwarded                               string // or in Forwarded
		origins                                 []string
		refused                                 bool
	}{
		"cookie from another site":               {cookie: "good", origins: []string{"https://evil.example"}, refused: true},
		"cookie and no origin":                   {cookie: "good", refused: true},
		"cookie and origin null":                 {cookie: "good", origins: []string{"null"}, refused: true},
		"cookie, same host other port":           {cookie: "good", tls: true, origins: []string{"https://csm.example:8443"}, refused: true},
		"cookie, origin with a name in it":       {cookie: "good", tls: true, origins: []string{"https://evil@csm.example"}, refused: true},
		"cookie, origin with a query":            {cookie: "good", tls: true, origins: []string{"https://csm.example?x"}, refused: true},
		"cookie, two origins":                    {cookie: "good", tls: true, origins: []string{"https://csm.example", "https://evil.example"}, refused: true},
		"old browser, our own TLS":               {cookie: "good", tls: true, origins: []string{"https://csm.example"}},
		"old browser, our own TLS, any case":     {cookie: "good", tls: true, origins: []string{"https://CSM.example"}},
		"old browser, our own TLS, port named":   {cookie: "good", tls: true, host: "csm.example:443", origins: []string{"https://csm.example"}},
		"old browser, our own TLS, IPv6":         {cookie: "good", tls: true, host: "[2001:db8::1]", origins: []string{"https://[2001:db8::1]"}},
		"old browser, our own TLS, IPv6 port":    {cookie: "good", tls: true, host: "[::1]:8443", origins: []string{"https://[::1]:8443"}},
		"old browser, our own TLS, other IPv6":   {cookie: "good", tls: true, host: "[::1]:8443", origins: []string{"https://[::2]:8443"}, refused: true},
		"old browser, our own TLS, http page":    {cookie: "good", tls: true, origins: []string{"http://csm.example"}, refused: true},
		"old browser behind a proxy, https page": {cookie: "good", proxy: "https", origins: []string{"https://csm.example"}},
		"old browser behind a proxy, other port": {cookie: "good", proxy: "https", origins: []string{"https://csm.example:8443"}, refused: true},
		"old browser behind a proxy, http page":  {cookie: "good", proxy: "https", origins: []string{"http://csm.example"}, refused: true},
		"proxy says Forwarded https, http page":  {cookie: "good", forwarded: `for=192.0.2.1;proto="https";host=csm.example`, origins: []string{"http://csm.example"}, refused: true},
		"proxy says Forwarded http, http page":   {cookie: "good", forwarded: "for=192.0.2.1;proto=http", origins: []string{"http://csm.example"}},
		"proxy says two things, http page":       {cookie: "good", proxy: "http, https", origins: []string{"http://csm.example"}, refused: true},
		"proxy says HTTP, http page":             {cookie: "good", proxy: "HTTP", origins: []string{"http://csm.example"}},
		"plain http on a LAN address":            {cookie: "good", host: "192.168.1.5:8080", origins: []string{"http://192.168.1.5:8080"}},
		"plain http, another LAN address":        {cookie: "good", host: "192.168.1.5:8080", origins: []string{"http://192.168.1.6:8080"}, refused: true},
		"plain http, IPv6 with a port":           {cookie: "good", host: "[::1]:8080", origins: []string{"http://[::1]:8080"}},
		"plain http, IPv6, other address":        {cookie: "good", host: "[::1]:8080", origins: []string{"http://[::2]:8080"}, refused: true},
		"plain http, port 80 named":              {cookie: "good", host: "csm.example:80", origins: []string{"http://csm.example"}},
		"proxy https, port 80 named, http page":  {cookie: "good", proxy: "https", host: "csm.example:80", origins: []string{"http://csm.example"}, refused: true},
		"proxy https, http page, empty signout":  {method: "DELETE", path: "/api/v1/session", cookie: "good", proxy: "https", origins: []string{"http://csm.example"}, refused: true},
		"proxy https, http page, signing in":     {path: "/api/v1/session", proxy: "https", origins: []string{"http://csm.example"}, refused: true},
		"plain http, signing in":                 {path: "/api/v1/session", origins: []string{"http://csm.example"}},
		"browser: same origin":                   {cookie: "good", site: "same-origin", origins: []string{"https://csm.example"}},
		"browser: same origin, plain http":       {cookie: "good", site: "same-origin", origins: []string{"http://csm.example"}},
		"browser: IPv6, same origin":             {cookie: "good", site: "same-origin", host: "[::1]:8080", origins: []string{"http://[::1]:8080"}},
		"browser: http page of the same host":    {cookie: "good", site: "same-site", origins: []string{"http://csm.example"}, refused: true},
		"browser: another site":                  {cookie: "good", site: "cross-site", origins: []string{"https://csm.example"}, refused: true},
		"browser: typed by hand":                 {cookie: "good", site: "none", refused: true},
		"browser, no cookie: another site":       {site: "cross-site", path: "/api/v1/session", refused: true},
		"cookie, reading":                        {method: "GET", cookie: "good", origins: []string{"https://evil.example"}},
		"token and no origin":                    {token: "admin"},
		"token and a foreign origin":             {token: "admin", origins: []string{"https://evil.example"}, refused: true},
		"signing in from another site":           {path: "/api/v1/session", origins: []string{"https://evil.example"}, refused: true},
		"signing in from a program":              {path: "/api/v1/session"},
		"bad cookie from another site":           {cookie: "stolen", origins: []string{"https://evil.example"}, refused: true},
		"unknown address from another site":      {path: "/api/v1/nothing", cookie: "good", origins: []string{"https://evil.example"}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			method, path, host := tc.method, tc.path, tc.host
			if method == "" {
				method = "POST"
			}
			if path == "" {
				path = "/api/v1/bans"
			}
			if method == "GET" {
				path = "/api/v1/system/version"
			}
			if host == "" {
				host = "csm.example"
			}
			scheme := "http://"
			if tc.tls {
				scheme = "https://"
			}
			r := httptest.NewRequestWithContext(t.Context(), method, scheme+host+path,
				strings.NewReader(`{"value":"203.0.113.48","duration":"4h","sites":["harbor"],"name":"maya","password":"x"}`))
			r.Header.Set("Idempotency-Key", "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11")
			r.Header.Set("Content-Type", "application/json")
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "csm_session", Value: tc.cookie})
			}
			if tc.token != "" {
				r.Header.Set("X-Test-Role", tc.token)
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.proxy != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proxy)
			}
			if tc.forwarded != "" {
				r.Header.Set("Forwarded", tc.forwarded)
			}
			for _, o := range tc.origins {
				r.Header.Add("Origin", o)
			}
			asked = 0
			w := send(h, r)
			got := w.Code == 403 && strings.Contains(w.Body.String(), `"wrong_origin"`)
			if got != tc.refused {
				t.Errorf("%d %s", w.Code, w.Body)
			}
			if tc.refused && asked != 0 {
				t.Error("a refused request was looked up, and could keep a session alive")
			}
		})
	}
}

func TestFormsOfOtherPages(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", ""} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/bans", strings.NewReader(`{"value":"203.0.113.48"}`))
		r.Header.Set("X-Test-Role", "operator")
		r.Header.Set("Idempotency-Key", "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11")
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		if w := send(h, r); w.Code != 415 || !strings.Contains(w.Body.String(), `"not_json"`) {
			t.Errorf("%q: %d %s", ct, w.Code, w.Body)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), "DELETE", "/api/v1/session", nil)
	r.Header.Set("X-Test-Role", "viewer")
	if w := send(h, r); w.Code == 415 {
		t.Error("a change without a body needs no type")
	}
}

func TestAnswersAreNotKept(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for _, role := range []string{"", "viewer"} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
		r.Header.Set("X-Test-Role", role)
		w := send(h, r)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%d: %v", w.Code, w.Header())
		}
	}
}

func TestUnknownRoute(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/nothing"},
		{"GET", "/api/v1/bans"}, // only POST is described
		{"DELETE", "/api/v1/system/version"},
		{"GET", "/api/v1/sites/harbor/decisions/extra"},
		{"GET", "/api/v1/"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		if w := send(h, r); w.Code != 401 || !strings.Contains(w.Body.String(), `"sign_in"`) {
			t.Errorf("%s %s before sign-in: %d %s", tc.method, tc.path, w.Code, w.Body)
		}
		r.Header.Set("X-Test-Role", "viewer")
		if w := send(h, r); w.Code != 404 || !strings.Contains(w.Body.String(), `"no_such_route"`) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body)
		}
	}
	// What is not the API is not ours to answer: the program serves it elsewhere.
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/health", nil)
	if w := send(h, r); w.Code == 401 || strings.Contains(w.Body.String(), "no_such_route") {
		t.Errorf("/health: %d %s", w.Code, w.Body)
	}
}

// failing is a server whose version can't be read, for the reason in err.
type failing struct {
	*Server
	err error
}

func (f failing) GetVersion(context.Context, v1.GetVersionRequestObject) (v1.GetVersionResponseObject, error) {
	return nil, f.err
}

func TestInnerErrorsStayInside(t *testing.T) {
	var log bytes.Buffer
	h := newTest(t, failing{&Server{System: twoSites()}, errors.New("dial unix /secret-path/docker.sock: refused")},
		slog.New(slog.NewTextHandler(&log, nil)))
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	if w.Code != 502 || !strings.Contains(w.Body.String(), `"crowdsec_failed"`) || strings.Contains(w.Body.String(), "secret-path") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(log.String(), "secret-path") || !strings.Contains(log.String(), "/system/version") {
		t.Errorf("the log does not say what failed where: %s", log.String())
	}
}

func TestFailReachesTheCaller(t *testing.T) {
	h := newTest(t, failing{&Server{System: twoSites()}, Fail(409, Problem{Code: "changed", Message: "Somebody changed it.", Fix: "Open it again."})}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	var p Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != 409 || p != (Problem{"changed", "Somebody changed it.", "Open it again."}) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestRequestsThatCantBeRead(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for name, tc := range map[string]struct {
		body, key string
		status    int
		code      string
	}{
		"too large":      {`{"value":"` + strings.Repeat("a", 1<<20) + `"}`, "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11", 413, "too_large"},
		"not JSON":       {`value=1`, "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11", 400, "body"},
		"no key":         {`{}`, "", 400, "invalid"},
		"key not a uuid": {`{}`, "not-a-uuid", 400, "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/bans", strings.NewReader(tc.body))
			r.Header.Set("X-Test-Role", "operator")
			r.Header.Set("Content-Type", "application/json")
			if tc.key != "" {
				r.Header.Set("Idempotency-Key", tc.key)
			}
			w := send(h, r)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), `"`+tc.code+`"`) {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
}

func TestUnbuiltRoutesSaySo(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/overview", nil)
	r.Header.Set("X-Test-Role", "viewer")
	if w := send(h, r); w.Code != 501 || !strings.Contains(w.Body.String(), `"not_built"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestHandlersKnowWhoAsks(t *testing.T) {
	var got Person
	s := asking{&Server{System: twoSites()}, &got}
	h := newTest(t, s, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "operator")
	send(h, r)
	if got != (Person{ID: 7, Name: "maya", Role: Operator}) {
		t.Errorf("%+v", got)
	}
	if _, ok := PersonFrom(t.Context()); ok {
		t.Error("a context that never passed the gate has a person")
	}
}

type asking struct {
	*Server
	got *Person
}

func (a asking) GetVersion(ctx context.Context, r v1.GetVersionRequestObject) (v1.GetVersionResponseObject, error) {
	*a.got, _ = PersonFrom(ctx)
	return a.Server.GetVersion(ctx, r)
}
