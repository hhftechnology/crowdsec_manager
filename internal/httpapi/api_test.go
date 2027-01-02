package httpapi

import (
	"context"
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
		State:   func(slug string) (banwatch.State, bool) { s, ok := states[slug]; return s, ok },
		Started: now.Add(-24 * time.Hour),
		Now:     func() time.Time { return now },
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
	if len(ops) < 11 {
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
