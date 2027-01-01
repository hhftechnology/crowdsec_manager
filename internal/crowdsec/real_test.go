//go:build integration

package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/core/allowlists"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

// Run with: scripts/crowdsec-lab.sh <crowdsec root> run go test -tags integration ./internal/crowdsec
// Missing settings fail the test: a check that quietly does nothing is worse than none.

func env(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s is not set; start this test through scripts/crowdsec-lab.sh", k)
	}
	return v
}

func realCscli(t *testing.T) *Cscli {
	t.Helper()
	bin, conf := env(t, "LAB_CSCLI"), env(t, "LAB_CONFIG")
	machine, err := local.New()
	if err != nil {
		t.Fatal(err)
	}
	return NewCscli(execFunc(func(ctx context.Context, a []string, in io.Reader, out, e io.Writer) error {
		return host.Target{Host: machine}.Exec(ctx, slices.Concat([]string{bin, "-c", conf}, a[1:]), in, out, e)
	}), 2*time.Minute)
}

func realStream(t *testing.T, key string) *Stream {
	t.Helper()
	u, err := url.Parse(env(t, "LAB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	return &Stream{Base: u, Key: key, Client: &http.Client{Timeout: time.Minute}}
}

func run(t *testing.T, c *Cscli, args ...string) {
	t.Helper()
	if err := c.Run(t.Context(), nil, discard, args...); err != nil {
		t.Fatal(err)
	}
}

func realPull(t *testing.T, s *Stream, sink *memSink) {
	t.Helper()
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
}

// emptied removes all bans, those of other tests too, and waits until CrowdSec no longer repeats the removals.
func emptied(t *testing.T, c *Cscli) {
	t.Helper()
	run(t, c, "decisions", "delete", "--all")
	time.Sleep(time.Second)
}

func TestRealVersion(t *testing.T) {
	v, err := realCscli(t).Version(t.Context())
	if err != nil || !strings.HasPrefix(v, "1.") {
		t.Errorf("version %q, error %v", v, err)
	}
	t.Logf("CrowdSec %s", v)
}

func TestRealAllowlists(t *testing.T) {
	c := realCscli(t)
	a := Allowlists{Cscli: c, Now: time.Now}
	if lists, err := a.Lists(t.Context()); err != nil || len(lists) != 0 {
		t.Errorf("at the start: %v, %v", lists, err)
	}
	if err := a.Create(t.Context(), "family", "--not-a-flag"); err != nil {
		t.Fatal(err)
	}
	if err := a.Create(t.Context(), "--empty", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.Create(t.Context(), "family", "again"); !errors.Is(err, allowlists.ErrExists) {
		t.Errorf("second time: error = %v", err)
	}
	end := time.Now().Add(time.Hour)
	if err := a.AddToAllowlist(t.Context(), "family", allowlists.Entry{Value: "192.0.2.200", Note: "--not-a-flag", Expires: &end}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []allowlists.Entry{{Value: "192.0.2.200"}, {Value: "192.0.2.200", Note: "other", Expires: &end}} {
		if err := a.AddToAllowlist(t.Context(), "family", e); !errors.Is(err, allowlists.ErrExists) {
			t.Errorf("listed address: error = %v", err)
		}
	}
	soon := time.Now().Add(400 * time.Millisecond)
	if err := a.AddToAllowlist(t.Context(), "family", allowlists.Entry{Value: "192.0.2.201", Expires: &soon}); err != nil {
		t.Error(err)
	}
	time.Sleep(2 * time.Second) // then it has ended and is no longer listed
	want := []allowlists.List{{Name: "family", About: "--not-a-flag", Entries: 1}, {Name: "--empty"}}
	if lists, err := a.Lists(t.Context()); err != nil || !slices.Equal(lists, want) {
		t.Errorf("lists = %+v, %v; want %+v", lists, err, want)
	}
	if err := a.AddToAllowlist(t.Context(), "nobody", allowlists.Entry{Value: "192.0.2.1"}); !errors.Is(err, allowlists.ErrNotFound) {
		t.Errorf("unknown list: error = %v", err)
	}
	for _, want := range []error{nil, allowlists.ErrExists} {
		if err := a.Create(t.Context(), "two\nlines", ""); !errors.Is(err, want) {
			t.Errorf("name of two lines: error = %v, want %v", err, want)
		}
	}
	if err := a.AddToAllowlist(t.Context(), "no\nlist", allowlists.Entry{Value: "192.0.2.1"}); !errors.Is(err, allowlists.ErrNotFound) {
		t.Errorf("unknown list of two lines: error = %v", err)
	}
	if err := a.RemoveFromAllowlist(t.Context(), "family", "192.0.2.200"); err != nil {
		t.Error(err)
	}
}

func TestRealStreamKey(t *testing.T) {
	c := realCscli(t)
	first, err := c.AddStreamKey(t.Context(), "crowdsec-manager")
	if err != nil {
		t.Fatal(err)
	}
	realPull(t, realStream(t, first), &memSink{})
	second, err := c.AddStreamKey(t.Context(), "crowdsec-manager")
	if err != nil || second == first {
		t.Fatalf("same key again: %v, error %v", second == first, err)
	}
	realPull(t, realStream(t, second), &memSink{})
	err = realStream(t, first).Pull(t.Context(), &memSink{})
	if se, ok := errors.AsType[*StatusError](err); !ok || !se.Permanent() {
		t.Errorf("the old key: error = %v, want a refusal", err)
	}
}

// Both ways must know the same bans, or they would come and go whenever we change from one to the other.
func TestRealStreamAndListAgree(t *testing.T) {
	c := realCscli(t)
	emptied(t, c)
	s, followed := realStream(t, env(t, "LAB_KEY")), &memSink{}
	none := &memSink{}
	realPull(t, s, followed)
	if err := c.Decisions(t.Context(), none); err != nil || len(none.live)+len(followed.live) != 0 {
		t.Fatalf("no bans: error %v, list %q, stream %q", err, none.text(), followed.text())
	}

	for _, add := range [][]string{
		{"-i", "203.0.113.1", "-d", "1h"},
		{"-r", "198.51.100.0/28"},
		{"-i", "2001:db8::17", "-t", "captcha"},
		{"--scope", "ip", "--value", "198.51.100.64/26"}, // stored as "Ip"
		{"--scope", "RANGE", "--value", "203.0.113.10"},
		{"--scope", "country", "--value", "FR"},
		{"--scope", "as", "--value", "64496"},
		{"--scope", "username", "--value", "a:b"}, // in neither
	} {
		run(t, c, append([]string{"decisions", "add"}, add...)...)
	}
	file := filepath.Join(t.TempDir(), "bans.csv")
	if err := os.WriteFile(file, []byte("duration,scope,value\n4h,ip,192.0.2.110\n4h,range,192.0.2.128/28\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, c, "decisions", "import", "-i", file)
	sendAlert(t, "CAPI", "Ip", "192.0.2.101", false)
	sendAlert(t, "lists", "Ip", "192.0.2.102", false)
	sendAlert(t, "crowdsec", "Ip", "192.0.2.103", true)   // simulated: in neither
	run(t, c, "decisions", "delete", "-i", "192.0.2.110") // one of an import: cscli still prints it, as ended
	time.Sleep(time.Second)

	changes, full, listed, recent := followed, &memSink{}, &memSink{}, &memSink{}
	realPull(t, s, changes)
	realPull(t, realStream(t, s.Key), full)
	if err := c.Decisions(t.Context(), listed); err != nil {
		t.Fatal(err)
	}
	if err := c.RecentDecisions(t.Context(), time.Hour, recent); err != nil {
		t.Fatal(err)
	}
	want := full.text()
	if len(want) != 10 || len(full.skipped) > 0 {
		t.Errorf("%d bans, want 10; skipped %q\n%s", len(want), full.skipped, strings.Join(want, "\n"))
	}
	for name, sink := range map[string]*memSink{"changes of the stream": changes, "cscli": listed, "cscli --since": recent} {
		if got := sink.text(); !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// CrowdSec accepts a ban without an action, and one of a country without saying which.
// Alone, they must not block the full answer.
func TestRealBansWithoutActionOrValue(t *testing.T) {
	c := realCscli(t)
	emptied(t, c)
	run(t, c, "decisions", "add", "-i", "192.0.2.9", "-t", "")
	sendAlert(t, "crowdsec", "Country", "", false)
	followed, listed := &memSink{}, &memSink{}
	realPull(t, realStream(t, env(t, "LAB_KEY")), followed)
	if err := c.Decisions(t.Context(), listed); err != nil {
		t.Fatal(err)
	}
	if len(followed.skipped) != 2 || len(listed.skipped) != 2 || len(followed.live)+len(listed.live) != 0 {
		t.Errorf("skipped %q and %q", followed.skipped, listed.skipped)
	}
}

// Two bans of one address. When the longer one is deleted, the shorter one has to stay.
func TestRealTwoBansOfOneAddress(t *testing.T) {
	c := realCscli(t)
	emptied(t, c)
	s, sink, listed := realStream(t, env(t, "LAB_KEY")), &memSink{}, &memSink{}
	realPull(t, s, sink)
	run(t, c, "decisions", "add", "-i", "203.0.113.5", "-d", "4h")
	run(t, c, "decisions", "add", "-i", "203.0.113.5", "-d", "1h")
	realPull(t, s, sink)
	if err := c.Decisions(t.Context(), listed); err != nil {
		t.Fatal(err)
	}
	ids := sink.ids()
	if len(ids) != 2 || !slices.Equal(listed.ids(), ids[1:]) {
		t.Fatalf("stream %v, cscli %v; want two and only the newest", ids, listed.ids())
	}
	full := &memSink{}
	realPull(t, realStream(t, s.Key), full)
	if !slices.Equal(full.ids(), ids) {
		t.Errorf("full answer: %v, want %v", full.ids(), ids)
	}
	run(t, c, "decisions", "delete", "--id", fmt.Sprint(ids[0]))
	realPull(t, s, sink)
	if got := sink.ids(); !slices.Equal(got, ids[1:]) {
		t.Errorf("after deleting %d: %v, want %v", ids[0], got, ids[1:])
	}
}

// Every list costs CrowdSec time, but our memory must not grow with it.
func TestRealHundredThousand(t *testing.T) {
	c := realCscli(t)
	emptied(t, c)
	file, err := os.Create(filepath.Join(t.TempDir(), "bans.csv"))
	if err != nil {
		t.Fatal(err)
	}
	const many = 100_000
	_, _ = fmt.Fprintln(file, "duration,scope,value")
	for i := range many {
		_, _ = fmt.Fprintf(file, "24h,ip,10.%d.%d.%d\n", i>>16, i>>8&255, i&255)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	run(t, c, "decisions", "import", "-i", file.Name(), "--batch", "1000")
	for name, read := range map[string]func(Sink) error{
		"stream": func(s Sink) error { return realStream(t, env(t, "LAB_KEY")).Pull(t.Context(), s) },
		"cscli":  func(s Sink) error { return c.Decisions(t.Context(), s) },
	} {
		runtime.GC()
		sink, start := &peakSink{}, time.Now()
		err := read(sink)
		if err != nil || sink.n != many || sink.peak > 20<<20 {
			t.Errorf("%s: %d bans, %d MB, error %v", name, sink.n, sink.peak>>20, err)
		}
		t.Logf("%s: %d bans in %v, at most %.1f MB in use", name, sink.n, time.Since(start).Round(time.Millisecond), float64(sink.peak)/(1<<20))
	}
	emptied(t, c)
}

// sendAlert makes a ban of another origin, as CrowdSec itself does.
func sendAlert(t *testing.T, origin, scope, value string, simulated bool) {
	t.Helper()
	var login struct{ Token string }
	post(t, "watchers/login", "", map[string]any{"machine_id": "lab", "password": env(t, "LAB_PASSWORD")}, &login)
	now := time.Now().UTC().Format(time.RFC3339)
	post(t, "alerts", login.Token, []any{map[string]any{
		"capacity": 1, "events": []any{}, "events_count": 1, "leakspeed": "1s", "message": "", "scenario": "lab/test",
		"scenario_hash": "", "scenario_version": "", "simulated": simulated, "start_at": now, "stop_at": now,
		"source": map[string]any{"scope": scope, "value": value},
		"decisions": []any{map[string]any{
			"origin": origin, "scope": scope, "value": value, "type": "ban", "duration": "4h", "scenario": "lab/test", "simulated": simulated,
		}},
	}}, new([]string))
}

func post(t *testing.T, path, token string, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, env(t, "LAB_URL")+"/v1/"+path, strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		t.Fatalf("%s: answered %d", path, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}
