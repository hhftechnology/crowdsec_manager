package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/hhftechnology/crowdsec-manager/api"
	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	"github.com/hhftechnology/crowdsec-manager/internal/httpapi"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// openOperations need no sign-in, so today they reach code that is not built.
//
//nolint:gochecknoglobals // a fixed table
var openOperations = map[string]bool{"getSetup": true, "setUp": true, "signIn": true}

type operation struct{ method, path, id string }

// operations reads the operations from the description, as a reader of the file would.
func operations(t *testing.T) []operation {
	t.Helper()
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.Description, &doc); err != nil {
		t.Fatal(err)
	}
	var ops []operation
	for path, item := range doc.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue // for all of the path's operations
			}
			var op struct {
				ID string `yaml:"operationId"`
			}
			if err := node.Decode(&op); err != nil || op.ID == "" {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			ops = append(ops, operation{strings.ToUpper(method), path, op.ID})
		}
	}
	if len(ops) < 12 {
		t.Fatalf("found only %d operations", len(ops))
	}
	return ops
}

// ask sends one request and returns the status and the body. headers go in pairs: name, value.
func ask(t *testing.T, method, url, body string, headers ...string) (int, http.Header, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, string(got)
}

// The program answers every described route, and nobody is signed in before accounts exist.
func TestServeAnswersEveryRoute(t *testing.T) {
	base := serveAPI(t, nil, "msg=listening", "CSM_DATA="+t.TempDir(), "CSM_CROWDSEC_CONTAINER=")
	for _, op := range operations(t) {
		path := strings.NewReplacer("{site}", "crowdsec", "{list}", "family").Replace(op.path)
		body := ""
		if op.method != http.MethodGet {
			body = "{}"
		}
		code, h, got := ask(t, op.method, base+httpapi.Prefix+path, body, "Content-Type", "application/json", "Idempotency-Key", "3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11")
		want, wantCode := http.StatusUnauthorized, `"code":"sign_in"`
		if openOperations[op.id] {
			want, wantCode = http.StatusNotImplemented, `"code":"not_built"`
		}
		if code != want || !strings.Contains(got, wantCode) || h.Get("Cache-Control") != "no-store" || h.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s: %d %v %s, want %d %s", op.method, path, code, h, got, want, wantCode)
		}
	}
	// Nobody learns which routes exist before signing in.
	if code, _, got := ask(t, "GET", base+httpapi.Prefix+"/nothing/here", ""); code != http.StatusUnauthorized || !strings.Contains(got, `"code":"sign_in"`) {
		t.Errorf("a route that is not described: %d %s", code, got)
	}
	// A page of another site can't use the browser's cookie.
	code, _, got := ask(t, "DELETE", base+httpapi.Prefix+"/session", "", "Cookie", "csm_session=abc", "Origin", "https://elsewhere.example", "Sec-Fetch-Site", "cross-site")
	if code != http.StatusForbidden || !strings.Contains(got, `"code":"wrong_origin"`) {
		t.Errorf("from another site: %d %s", code, got)
	}
	if code, _, got := ask(t, "GET", base+"/health", ""); code != http.StatusOK || got != `{"status":"ok"}` {
		t.Errorf("health: %d %s", code, got)
	}
}

// aViewer is signed in as a viewer on every request, for tests of what a signed-in person sees.
func aViewer(*http.Request) (httpapi.Person, bool) {
	return httpapi.Person{ID: 1, Name: "ada", Role: httpapi.Viewer}, true
}

type siteAnswer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Setup     string `json:"setup"`
	ReachedBy string `json:"reached_by"`
	Online    bool   `json:"online"`
}

// capabilities asks the program what each site can do, by the site's id.
func capabilities(t *testing.T, base string) map[string]siteAnswer {
	t.Helper()
	code, _, got := ask(t, "GET", base+httpapi.Prefix+"/system/capabilities", "")
	if code != http.StatusOK {
		t.Fatalf("capabilities: %d %s", code, got)
	}
	var out struct{ Sites []siteAnswer }
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatal(err)
	}
	sites := map[string]siteAnswer{}
	for _, s := range out.Sites {
		sites[s.ID] = s
	}
	return sites
}

// addSites puts sites in the database before the program starts. A non-zero seen is their last contact.
func addSites(t *testing.T, dir string, sites map[store.Site]time.Time) {
	t.Helper()
	sitesIn(t, dir, func(db *store.DB, _ []store.Site) {
		for s, seen := range sites {
			added, err := db.AddSite(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			if !seen.IsZero() {
				if err := db.SawSite(t.Context(), added.ID, seen); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

// Several sites: one that is followed, one behind a helper, and one last seen by an earlier run.
func TestCapabilitiesOfEverySite(t *testing.T) {
	dir := t.TempDir()
	addSites(t, dir, map[store.Site]time.Time{
		{Slug: "cabin", Name: "Cabin", Setup: "pangolin", Reach: "helper"}:   {},
		{Slug: "attic", Name: "Attic", Setup: "standalone", Reach: "docker"}: time.Now().Add(-2 * time.Hour),
	})
	engine := newFakeDocker(t)
	address := fakeLAPI(t, `{"new":[],"deleted":[]}`)
	base := serveAPI(t, aViewer, "site is followed", "CSM_DATA="+dir, "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_CROWDSEC_URL="+address, "CSM_DOCKER=unix://"+engine.socket)

	// The worker notes the contact just after it has told that the site is followed.
	var sites map[string]siteAnswer
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if sites = capabilities(t, base); sites["crowdsec"].Online {
			break
		}
	}
	want := map[string]siteAnswer{
		"crowdsec": {ID: "crowdsec", Name: "crowdsec", Setup: "standalone", ReachedBy: "docker", Online: true},
		"cabin":    {ID: "cabin", Name: "Cabin", Setup: "pangolin", ReachedBy: "helper"},
		"attic":    {ID: "attic", Name: "Attic", Setup: "standalone", ReachedBy: "docker"},
	}
	if len(sites) != len(want) {
		t.Fatalf("sites: %+v", sites)
	}
	for id, w := range want {
		if sites[id] != w {
			t.Errorf("%s: %+v, want %+v", id, sites[id], w)
		}
	}

	if code, _, got := ask(t, "GET", base+httpapi.Prefix+"/nothing/here", ""); code != http.StatusNotFound || !strings.Contains(got, `"code":"no_such_route"`) {
		t.Errorf("a route that is not described: %d %s", code, got)
	}
	info, _ := debug.ReadBuildInfo()
	build := httpapi.ReadBuild(version, info)
	code, _, got := ask(t, "GET", base+httpapi.Prefix+"/system/version", "")
	if code != http.StatusOK || !strings.Contains(got, `"version":"`+build.Version+`"`) || !strings.Contains(got, `"commit":"`+build.Commit+`"`) {
		t.Errorf("version: %d %s", code, got)
	}
}

// The only site was seen a minute ago, by the run before. Now its Docker is gone, so it is offline.
func TestASiteThatWentOffline(t *testing.T) {
	dir := t.TempDir()
	addSites(t, dir, map[store.Site]time.Time{
		{Slug: "crowdsec", Name: "crowdsec", Setup: "standalone", Reach: "docker"}: time.Now().Add(-time.Minute),
	})
	base := serveAPI(t, aViewer, "trouble with a site", "CSM_DATA="+dir, "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_DOCKER=unix:///nowhere/docker.sock")
	sites := capabilities(t, base)
	if len(sites) != 1 || sites["crowdsec"].Online || sites["crowdsec"].ReachedBy != "docker" {
		t.Errorf("sites: %+v", sites)
	}
}

// serveAPI runs the program until its log holds want, and returns its address. With a nil who it runs
// as it does for everybody; otherwise who is signed in. The program stops when the test ends.
func serveAPI(t *testing.T, who httpapi.Who, want string, environ ...string) string {
	t.Helper()
	cfg, err := platform.LoadConfig(append(environ, "CSM_ADDR=127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	logs, done := make(records, 100), make(chan error, 1)
	go func() {
		if who != nil {
			done <- serveWith(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil)), siteWorkers, who)
			return
		}
		// The whole program, as it runs for everybody.
		if code := run(ctx, []string{"serve"}, append(environ, "CSM_ADDR=127.0.0.1:0"), io.Discard, logs); code != 0 {
			done <- fmt.Errorf("code %d", code)
			return
		}
		done <- nil
	}()
	var seen strings.Builder
	address, found := "", false
	for address == "" || !found {
		select {
		case line := <-logs:
			seen.WriteString(line)
			if _, after, ok := strings.Cut(line, "msg=listening address="); ok {
				address = strings.TrimSpace(after)
			}
			found = found || strings.Contains(line, want)
		case err := <-done:
			cancel()
			t.Fatalf("stopped: %v: %s", err, seen.String())
		case <-time.After(30 * time.Second):
			go func() { _ = drain(logs, done) }() // so that the program can log while it stops; the test fails anyway
			cancel()
			t.Fatalf("no %q after 30 s: %s", want, seen.String())
		}
	}
	var drained sync.WaitGroup
	drained.Go(func() {
		if err := drain(logs, done); err != nil {
			t.Errorf("stopped: %v", err)
		}
	})
	t.Cleanup(func() {
		cancel()
		drained.Wait()
	})
	return "http://" + address
}

// What a worker tells still reaches whoever listened before the API did.
func TestTheAPIPassesChangesOn(t *testing.T) {
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	site, err := db.AddSite(t.Context(), store.Site{Slug: "crowdsec", Name: "crowdsec", Setup: "standalone", Reach: "docker"})
	if err != nil {
		t.Fatal(err)
	}
	var heard []banwatch.Change
	w := &banwatch.Worker{Notify: func(c banwatch.Change) { heard = append(heard, c) }}
	h, err := theAPI(db, []*banwatch.Worker{w}, aViewer, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SawSite(t.Context(), site.ID, time.Now()); err != nil { // a contact after the start
		t.Fatal(err)
	}
	c := banwatch.Change{Site: "crowdsec", State: banwatch.StateFollowing, Added: 3}
	w.Notify(c)
	if len(heard) != 1 || heard[0] != c {
		t.Errorf("heard %+v", heard)
	}
	// The API heard it too.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", httpapi.Prefix+"/system/capabilities", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"online":true`) {
		t.Errorf("capabilities: %d %s", rec.Code, rec.Body.String())
	}
}

// drain reads the log until the program has stopped, and returns how it stopped.
func drain(logs records, done chan error) error {
	for {
		select {
		case <-logs:
		case err := <-done:
			return err
		}
	}
}
