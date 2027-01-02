package crowdsec

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"testing"
)

// The files in testdata are real output of CrowdSec. commands.txt there says which version and which command.
func golden(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// memSink keeps bans in memory and only shows committed state, like the database does.
type memSink struct {
	live, next map[int64]Decision
	skipped    []string
	begun      []bool // the value of full for each answer
}

func (m *memSink) Begin(_ context.Context, full bool) error {
	m.begun = append(m.begun, full)
	m.next = map[int64]Decision{}
	if !full {
		maps.Copy(m.next, m.live)
	}
	return nil
}
func (m *memSink) Upsert(_ context.Context, d Decision) error { m.next[d.ID] = d; return nil }
func (m *memSink) Delete(_ context.Context, id int64) error   { delete(m.next, id); return nil }
func (m *memSink) Skip(_ context.Context, e *DecisionError)   { m.skipped = append(m.skipped, e.Error()) }
func (m *memSink) Commit(context.Context) error               { m.live = m.next; return nil }
func (m *memSink) ids() []int64                               { return slices.Sorted(maps.Keys(m.live)) }

// text shows what is committed, one line for each ban.
func (m *memSink) text() []string {
	lines := []string{}
	for _, id := range m.ids() {
		d := m.live[id]
		lines = append(lines, fmt.Sprintf("%d %s %s %s %s", d.ID, d.Origin, d.Scope, d.Value, d.Action))
	}
	return lines
}

// fakeLAPI answers the listed bodies in order and records what was asked.
func fakeLAPI(t *testing.T, answers ...func(http.ResponseWriter)) (*Stream, *[]string) {
	t.Helper()
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RequestURI())
		answers[len(asked)-1](w)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &Stream{Base: u, Key: "test", Client: srv.Client()}, &asked
}

func body(b []byte) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = w.Write(b) }
}

// execFunc is a fake host.
type execFunc func(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error

func (f execFunc) Exec(ctx context.Context, a []string, in io.Reader, out, e io.Writer) error {
	return f(ctx, a, in, out, e)
}
