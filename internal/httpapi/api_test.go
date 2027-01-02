package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/api"
	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
	"go.yaml.in/yaml/v4"
)

// A fixed moment, so that "seen 10 seconds ago" means the same in every run.
var now = time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC) //nolint:gochecknoglobals // a test constant of a type Go has no constants for

type fakeSites struct {
	sites []store.Site
	err   error
}

func (f fakeSites) Sites(context.Context) ([]store.Site, error) { return f.sites, f.err }

// twoSites is harbor, which answers, and office, whose CrowdSec went away an hour ago.
func twoSites() *System {
	states := map[string]banwatch.State{"harbor": banwatch.StateFollowing, "office": banwatch.StateFull}
	return &System{
		Build: Build{Version: "3.0.0", Commit: "abc123", BuiltAt: now.Add(-time.Hour)},
		Sites: fakeSites{sites: []store.Site{
			{ID: 1, Slug: "harbor", Name: "Harbor", Setup: "pangolin", Reach: "docker", Seen: now.Add(-10 * time.Second)},
			{ID: 2, Slug: "office", Name: "Office", Setup: "standalone", Reach: "helper", Seen: now.Add(-time.Hour)},
		}},
		State: func(slug string) (banwatch.State, bool) { s, ok := states[slug]; return s, ok },
		Now:   func() time.Time { return now },
	}
}

// testWho signs in by the header X-Test-Role, as a program with a token would.
func testWho(r *http.Request) (Person, bool) {
	role, ok := roleNames[r.Header.Get("X-Test-Role")]
	return Person{ID: 7, Name: "maya", Role: role}, ok && role != roleNone
}

func newTest(t *testing.T, s v1.StrictServerInterface, log *slog.Logger) http.Handler {
	t.Helper()
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	h, err := New(s, testWho, log)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func send(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type describedOp struct{ method, path, id, role string }

// described reads the operations from the description the way a reader of the file would.
func described(t *testing.T) []describedOp {
	t.Helper()
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.Description, &doc); err != nil {
		t.Fatal(err)
	}
	var ops []describedOp
	for path, item := range doc.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue
			}
			var op struct {
				ID   string `yaml:"operationId"`
				Role string `yaml:"x-role"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			ops = append(ops, describedOp{strings.ToUpper(method), path, op.ID, op.Role})
		}
	}
	if len(ops) < 7 {
		t.Fatalf("found only %d operations in the description", len(ops))
	}
	return ops
}

// request builds a request for op with every path value filled in. withHeaders adds the headers an
// operation requires, so that only the gate can stop it.
func request(t *testing.T, op describedOp, role string, withHeaders bool) *http.Request {
	t.Helper()
	path := strings.NewReplacer("{site}", "harbor", "{list}", "family").Replace(op.path)
	var body io.Reader
	if op.method != http.MethodGet {
		body = strings.NewReader("{}")
	}
	r := httptest.NewRequestWithContext(t.Context(), op.method, "/api/v1"+path, body)
	r.Header.Set("Content-Type", "application/json")
	if role != "" {
		r.Header.Set("X-Test-Role", role)
	}
	if withHeaders {
		r.Header.Set("Idempotency-Key", "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11")
	}
	return r
}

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
	for role, want := range map[string]string{"": "getVersion has no x-role", "boss": `getVersion has the x-role "boss"`} {
		_, err := newWith(withRole(t, "getVersion", role), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("role %q: %v", role, err)
		}
	}
}

func TestRouteThatNeedsNoSignIn(t *testing.T) {
	h, err := newWith(withRole(t, "getVersion", "none"), &Server{System: twoSites()}, testWho, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	if w := send(h, r); w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"3.0.0"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	r = httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/capabilities", nil)
	if w := send(h, r); w.Code != 401 {
		t.Errorf("another route answered without sign-in: %d", w.Code)
	}
}

func TestForeignOrigin(t *testing.T) {
	// cookieWho signs in with the browser's session cookie.
	cookieWho := func(r *http.Request) (Person, bool) {
		c, err := r.Cookie("csm_session")
		return Person{ID: 1, Name: "maya", Role: Admin}, err == nil && c.Value == "good"
	}
	h, err := New(&Server{System: twoSites()}, func(r *http.Request) (Person, bool) {
		if p, ok := cookieWho(r); ok {
			return p, true
		}
		return testWho(r)
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		method, cookie, token, origin string
		refused                       bool
	}{
		"cookie from another site":     {"POST", "good", "", "https://evil.example", true},
		"cookie and no origin":         {"POST", "good", "", "", true},
		"cookie and origin null":       {"POST", "good", "", "null", true},
		"cookie, same host other port": {"POST", "good", "", "https://csm.example:8443", true},
		"cookie from this site":        {"POST", "good", "", "https://csm.example", false},
		"cookie, this site, any case":  {"POST", "good", "", "https://CSM.example", false},
		"cookie, reading":              {"GET", "good", "", "https://evil.example", false},
		"token and no origin":          {"POST", "", "admin", "", false},
		"token and a foreign origin":   {"POST", "", "admin", "https://evil.example", false},
		"bad cookie from another site": {"POST", "stolen", "", "https://evil.example", true},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/api/v1/bans"
			if tc.method == "GET" {
				path = "/api/v1/system/version"
			}
			r := httptest.NewRequestWithContext(t.Context(), tc.method, "http://csm.example"+path,
				strings.NewReader(`{"value":"203.0.113.48","duration":"4h","sites":["harbor"]}`))
			r.Header.Set("Idempotency-Key", "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11")
			r.Header.Set("Content-Type", "application/json")
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "csm_session", Value: tc.cookie})
			}
			if tc.token != "" {
				r.Header.Set("X-Test-Role", tc.token)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := send(h, r)
			got := w.Code == 403 && strings.Contains(w.Body.String(), `"wrong_origin"`)
			if got != tc.refused {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
}

func TestUnknownRoute(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/nothing"},
		{"GET", "/api/v1/bans"}, // only POST is described
		{"DELETE", "/api/v1/system/version"},
		{"GET", "/api/v1/sites/harbor/decisions/extra"},
		{"GET", "/api/v2/system/version"},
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

func getCapabilities(t *testing.T, s *System) (int, v1.Capabilities, string) {
	t.Helper()
	h := newTest(t, &Server{System: s}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/capabilities", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	var c v1.Capabilities
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, c, w.Body.String()
}

func TestCapabilitiesNameOfflineSite(t *testing.T) {
	code, c, body := getCapabilities(t, twoSites())
	want := []v1.SiteCapabilities{
		{Id: "harbor", Name: "Harbor", Online: true, Setup: "pangolin", ReachedBy: "docker", Proxies: []v1.ProxyCapabilities{}},
		{Id: "office", Name: "Office", Online: false, Setup: "standalone", ReachedBy: "helper", Proxies: []v1.ProxyCapabilities{}},
	}
	if code != 200 || len(c.Sites) != 2 {
		t.Fatalf("%d %s", code, body)
	}
	for i := range want {
		g, w := c.Sites[i], want[i]
		if g.Id != w.Id || g.Name != w.Name || g.Online != w.Online || g.Setup != w.Setup || g.ReachedBy != w.ReachedBy || g.Proxies == nil {
			t.Errorf("site %d: %+v, want %+v", i, g, w)
		}
	}
	if !strings.Contains(body, `"proxies":[]`) {
		t.Errorf("an empty list is not []: %s", body)
	}
}

func TestWhenASiteIsOnline(t *testing.T) {
	for name, tc := range map[string]struct {
		state  banwatch.State
		known  bool
		seen   time.Duration // ago; 0 means never
		online bool
	}{
		"following, just seen":         {banwatch.StateFollowing, true, 10 * time.Second, true},
		"fallback, lists every 5 min":  {banwatch.StateFallback, true, 9 * time.Minute, true},
		"one failure after a contact":  {banwatch.StateFull, true, 40 * time.Second, true},
		"nothing for 11 minutes":       {banwatch.StateFallback, true, 11*time.Minute + time.Second, false},
		"CrowdSec refuses our key":     {banwatch.StateStopped, true, 10 * time.Second, false},
		"no worker told anything yet":  {"", false, 10 * time.Second, false},
		"never reached":                {banwatch.StateFull, true, 0, false},
		"seen in the future, by clock": {banwatch.StateFollowing, true, -time.Minute, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := twoSites()
			site := store.Site{ID: 1, Slug: "harbor", Name: "Harbor", Setup: "pangolin", Reach: "docker"}
			if tc.seen != 0 {
				site.Seen = now.Add(-tc.seen)
			}
			s.Sites = fakeSites{sites: []store.Site{site}}
			s.State = func(string) (banwatch.State, bool) { return tc.state, tc.known }
			if _, c, body := getCapabilities(t, s); len(c.Sites) != 1 || c.Sites[0].Online != tc.online {
				t.Errorf("%s", body)
			}
		})
	}
}

func TestCapabilitiesWithoutSites(t *testing.T) {
	s := twoSites()
	s.Sites = fakeSites{}
	if code, _, body := getCapabilities(t, s); code != 200 || body != `{"sites":[]}`+"\n" {
		t.Errorf("%d %s", code, body)
	}
}

func TestCapabilitiesWhenTheDatabaseFails(t *testing.T) {
	s := twoSites()
	s.Sites = fakeSites{err: errors.New("disk I/O error in /data/csm.db")}
	if code, _, body := getCapabilities(t, s); code != 500 || !strings.Contains(body, `"database_failed"`) || strings.Contains(body, "/data") {
		t.Errorf("%d %s", code, body)
	}
}

func TestVersion(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	if w.Code != 200 || w.Body.String() != `{"built_at":"2027-01-02T08:00:00Z","commit":"abc123","version":"3.0.0"}`+"\n" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
