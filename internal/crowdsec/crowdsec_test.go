package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func golden(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The files in testdata are real output of CrowdSec v1.8.3, captured by scripts/crowdsec-lab.sh.
func TestDecodeDecisionsCSV(t *testing.T) {
	var got []string
	for d, err := range DecodeDecisionsCSV(bytes.NewReader(golden(t, "decisions.csv"))) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%d %s %s %s %q", d.ID, d.Scope, d.Value, d.Action, d.Reason))
	}
	want := []string{
		`3 ip 2001:db8:4c::17 captcha "bad bot"`,
		`2 range 198.51.100.0/28 ban "Repeated, \"quoted\" reason"`,
		`1 ip 203.0.113.48 ban "crowdsecurity/http-probing"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDecodeDecisionsCSVProblems(t *testing.T) {
	const head = "id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n"
	for name, tc := range map[string]struct{ in, want string }{
		"no bans":        {"", ""},
		"missing column": {"id,source,ip,reason,action\n", `"expiration" is missing`},
		"bad id":         {head + "x,cscli,Ip:1.2.3.4,r,ban,,,1,1h,false,1\n", "decision id"},
		"bad address":    {head + "1,cscli,Ip:1.2.3,r,ban,,,1,1h,false,1\n", "decision 1"},
		"cut off":        {head + "1,cscli,Ip:1.2.3.4,\"r", "parse error"},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			for _, e := range DecodeDecisionsCSV(strings.NewReader(tc.in)) {
				err = e
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func FuzzDecodeDecisionsCSV(f *testing.F) {
	f.Add(golden(f, "decisions.csv"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for d, err := range DecodeDecisionsCSV(bytes.NewReader(b)) {
			if err == nil && d.Validate() != nil {
				t.Errorf("accepted an invalid decision: %+v", d)
			}
		}
	})
}

// memSink keeps bans in memory and only shows committed state, like the database does.
type memSink struct{ live, next map[int64]Decision }

func (m *memSink) Begin(_ context.Context, full bool) error {
	m.next = map[int64]Decision{}
	if !full {
		maps.Copy(m.next, m.live)
	}
	return nil
}
func (m *memSink) Upsert(_ context.Context, d Decision) error { m.next[d.ID] = d; return nil }
func (m *memSink) Delete(_ context.Context, id int64) error   { delete(m.next, id); return nil }
func (m *memSink) Commit(context.Context) error               { m.live = m.next; return nil }
func (m *memSink) ids() []int64                               { return slices.Sorted(maps.Keys(m.live)) }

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

func TestStreamFollowsChanges(t *testing.T) {
	s, asked := fakeLAPI(t, body(golden(t, "stream-startup.json")), body(golden(t, "stream-delta.json")), body(golden(t, "stream-idle.json")))
	sink := &memSink{}
	for i, want := range [][]int64{{1, 2, 3}, {2, 3, 4}, {2, 3, 4}} { // the third answer repeats a deletion
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
		if got := sink.ids(); !slices.Equal(got, want) {
			t.Errorf("after pull %d: bans %v, want %v", i+1, got, want)
		}
	}
	if want := []string{"/v1/decisions/stream?startup=true", "/v1/decisions/stream", "/v1/decisions/stream"}; !slices.Equal(*asked, want) {
		t.Errorf("asked %v", *asked)
	}
}

func TestStreamStartsOverAfterALostAnswer(t *testing.T) {
	full, delta := golden(t, "stream-startup.json"), golden(t, "stream-delta.json")
	s, asked := fakeLAPI(t, body(full), body(delta[:len(delta)/2]), body(full))
	sink := &memSink{}
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	if err := s.Pull(t.Context(), sink); err == nil {
		t.Fatal("half an answer was accepted")
	}
	if got := sink.ids(); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Errorf("a failed pull changed the bans: %v", got)
	}
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	if last := (*asked)[2]; !strings.Contains(last, "startup=true") {
		t.Errorf("after a lost answer asked %s, want everything", last)
	}
}

func TestStreamRefusedKeyIsPermanent(t *testing.T) {
	s, _ := fakeLAPI(t, func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) })
	err := s.Pull(t.Context(), &memSink{})
	if se, ok := errors.AsType[*StatusError](err); !ok || !se.Permanent() {
		t.Errorf("error = %v, want a permanent StatusError", err)
	}
}

// execFunc is a fake host.
type execFunc func(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error

func (f execFunc) Exec(ctx context.Context, a []string, in io.Reader, out, e io.Writer) error {
	return f(ctx, a, in, out, e)
}

func TestCscliStreamsOutput(t *testing.T) {
	c := NewCscli(execFunc(func(_ context.Context, argv []string, _ io.Reader, out, _ io.Writer) error {
		if want := []string{"cscli", "decisions", "list", "-o", "raw"}; !slices.Equal(argv, want) {
			t.Errorf("argv = %q", argv)
		}
		_, err := out.Write(golden(t, "decisions.csv"))
		return err
	}), time.Second)
	n := 0
	err := c.Run(t.Context(), nil, func(r io.Reader) error {
		for _, err := range DecodeDecisionsCSV(r) {
			if err != nil {
				return err
			}
			n++
		}
		return nil
	}, "decisions", "list", "-o", "raw")
	if err != nil || n != 3 {
		t.Errorf("read %d decisions, error %v", n, err)
	}
}

func TestCscliReportsTheReason(t *testing.T) {
	c := NewCscli(execFunc(func(_ context.Context, _ []string, _ io.Reader, _, e io.Writer) error {
		_, _ = io.WriteString(e, strings.Repeat("noise\n", 5000)+"Error: unknown allowlist\n")
		return errors.New("exit status 1")
	}), time.Second)
	err := c.Run(t.Context(), nil, func(r io.Reader) error { _, err := io.ReadAll(r); return err }, "allowlists", "add", "x")
	if ce, ok := errors.AsType[*CommandError](err); !ok || ce.Message != "Error: unknown allowlist" {
		t.Errorf("error = %v", err)
	}
}

func TestCscliTimesOutAndRunsOneAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		running, most := 0, 0
		c := NewCscli(execFunc(func(ctx context.Context, _ []string, _ io.Reader, _, _ io.Writer) error {
			running++
			most = max(most, running)
			defer func() { running-- }()
			<-ctx.Done()
			return ctx.Err()
		}), 10*time.Second)
		start := time.Now()
		errs := make(chan error)
		for range 3 {
			go func() { errs <- c.Run(t.Context(), nil, func(io.Reader) error { return nil }, "metrics") }()
		}
		for range 3 {
			if err := <-errs; !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error = %v, want a timeout", err)
			}
		}
		if most != 1 || time.Since(start) != 30*time.Second {
			t.Errorf("%d at once, took %v", most, time.Since(start))
		}
	})
}

// A full answer with 100,000 bans must not be held in memory.
func TestStreamMemoryStaysFlat(t *testing.T) {
	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, `{"new":[`)
		for i := range 100_000 {
			sep := ","
			if i == 0 {
				sep = ""
			}
			_, _ = fmt.Fprintf(pw, `%s{"duration":"4h0m0s","id":%d,"origin":"CAPI","scenario":"http:scan","scope":"Ip","type":"ban","value":"10.%d.%d.%d"}`, sep, i+1, i>>16, i>>8&255, i&255)
		}
		_, _ = io.WriteString(pw, `],"deleted":null}`)
		_ = pw.Close()
	}()
	s := &peakSink{}
	if err := decodeStream(t.Context(), pr, s); err != nil {
		t.Fatal(err)
	}
	if s.n != 100_000 || s.peak > 20<<20 {
		t.Errorf("read %d bans with %d MB in use", s.n, s.peak>>20)
	}
}

type peakSink struct {
	n    int
	peak uint64
}

func (p *peakSink) Begin(context.Context, bool) error { return nil }
func (p *peakSink) Upsert(context.Context, Decision) error {
	if p.n++; p.n%10_000 == 0 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		p.peak = max(p.peak, m.HeapInuse)
	}
	return nil
}
func (p *peakSink) Delete(context.Context, int64) error { return nil }
func (p *peakSink) Commit(context.Context) error        { return nil }
