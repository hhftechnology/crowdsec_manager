package banwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// lapi plays CrowdSec's API for a real crowdsec.Stream. It runs in the goroutine that asks, so
// synctest's clock decides how long everything takes.
type lapi struct {
	answer func(n int, r *http.Request) (*http.Response, error) // n counts from 1
	asked  []string                                             // "full" or "changes"
	at     []time.Time
	gate   *sync.Mutex
	stream *crowdsec.Stream
}

func (l *lapi) RoundTrip(r *http.Request) (*http.Response, error) {
	pass(l.gate)
	what := "changes"
	if r.URL.Query().Get("startup") == "true" {
		what = "full"
	}
	l.asked, l.at = append(l.asked, what), append(l.at, time.Now())
	return l.answer(len(l.asked), r)
}

// connect gives the worker a new stream.
func (l *lapi) connect(w *Worker) {
	w.Reset = func() {
		l.stream = &crowdsec.Stream{Base: &url.URL{Scheme: "http", Host: "crowdsec:8080"}, Key: theKey, Client: &http.Client{Transport: HearAnswers(l)}}
	}
	w.Reset()
	w.Pull = func(ctx context.Context, s crowdsec.Sink) error { return l.stream.Pull(ctx, s) }
}

// pass tells the race detector that what one goroutine did before is done for the next one to pass.
// synctest.Wait does that only from the worker to the test.
func pass(gate *sync.Mutex) {
	gate.Lock()
	defer gate.Unlock()
}

const theKey = "s3cret-key-of-the-stream"

// always gives the same answer each time.
func always(body string) *lapi {
	return &lapi{answer: func(int, *http.Request) (*http.Response, error) { return answer(body), nil }}
}

func answer(body string) *http.Response { return stream(strings.NewReader(body)) }

func stream(r io.Reader) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(r)}
}

func status(code int) *http.Response {
	return &http.Response{StatusCode: code, Body: http.NoBody}
}

func refusedConnection() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
}

const idle = `{"new":[],"deleted":[]}`

// bans writes an answer of the stream with new bans, such as "1 192.0.2.1 4h", and removed ones.
func bans(t *testing.T, added []string, removed ...int64) string {
	t.Helper()
	type item struct {
		ID       int64  `json:"id"`
		Duration string `json:"duration"`
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
		Scope    string `json:"scope"`
		Type     string `json:"type"`
		Value    string `json:"value"`
	}
	all := map[string][]item{"new": {}, "deleted": {}}
	for _, text := range added {
		it := item{Origin: "cscli", Scenario: "manual", Scope: "Ip", Type: "ban"}
		if _, err := fmt.Sscan(text, &it.ID, &it.Value, &it.Duration); err != nil {
			t.Fatal(err)
		}
		all["new"] = append(all["new"], it)
	}
	for _, id := range removed {
		all["deleted"] = append(all["deleted"], item{ID: id, Duration: "-1s", Scope: "Ip", Type: "ban", Value: "192.0.2.1"})
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// slowly gives the next part after each pause, or stays silent for ever when text has ended and
// hang is set. Like a real connection it ends with the request.
type slowly struct {
	ctx   context.Context
	parts []string
	pause time.Duration
	begun bool // a part that did not fit is read on without a pause
	hang  bool
}

func (s *slowly) Read(p []byte) (int, error) {
	if len(s.parts) == 0 {
		if !s.hang {
			return 0, io.EOF
		}
		<-s.ctx.Done()
		return 0, s.ctx.Err()
	}
	if !s.begun {
		select {
		case <-time.After(s.pause):
		case <-s.ctx.Done():
			return 0, s.ctx.Err()
		}
	}
	n := copy(p, s.parts[0])
	s.parts[0] = s.parts[0][n:]
	if s.begun = s.parts[0] != ""; !s.begun {
		s.parts = s.parts[1:]
	}
	return n, nil
}

// fixture is one worker with a real database. Make it inside synctest.Test: database/sql starts
// goroutines, and they have to end with the test.
type fixture struct {
	t       *testing.T
	gate    sync.Mutex
	db      *store.DB
	w       *Worker
	stop    context.CancelFunc
	stopped chan struct{}
	changes []Change // read them after synctest.Wait
	logs    bytes.Buffer
	full    int // calls of cscli
	recent  []time.Duration
}

func openStore(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func newFixture(t *testing.T, db *store.DB, slug string, l *lapi) *fixture {
	t.Helper()
	site, err := db.AddSite(t.Context(), store.Site{Slug: slug, Name: slug, Setup: "standalone", Reach: "docker"})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: db, stopped: make(chan struct{})}
	f.w = &Worker{
		Site: site,
		Full: func(context.Context, crowdsec.Sink) error {
			f.full++
			return errors.New("cscli is not expected here")
		},
		Recent: func(_ context.Context, since time.Duration, _ crowdsec.Sink) error {
			f.recent = append(f.recent, since)
			return errors.New("cscli is not expected here")
		},
		Store:  db,
		Notify: func(c Change) { f.changes = append(f.changes, c) },
		Log:    slog.New(slog.NewTextHandler(&f.logs, nil)),
		random: func() float64 { return 0 },
	}
	l.gate = &f.gate
	l.connect(f.w)
	return f
}

// sleep lets time pass and waits until the worker rests. Then the test may read what it left.
func (f *fixture) sleep(d time.Duration) {
	pass(&f.gate)
	time.Sleep(d)
	synctest.Wait()
}

func (f *fixture) start() {
	full, recent, pull := f.w.Full, f.w.Recent, f.w.Pull
	f.w.Full = func(ctx context.Context, s crowdsec.Sink) error { pass(&f.gate); return full(ctx, s) }
	f.w.Pull = func(ctx context.Context, s crowdsec.Sink) error { pass(&f.gate); return pull(ctx, s) }
	f.w.Recent = func(ctx context.Context, since time.Duration, s crowdsec.Sink) error {
		pass(&f.gate)
		return recent(ctx, since, s)
	}
	ctx, cancel := context.WithCancel(f.t.Context())
	f.stop = cancel
	go func() {
		defer close(f.stopped)
		f.w.Run(ctx)
	}()
	f.t.Cleanup(f.end)
}

func (f *fixture) end() {
	pass(&f.gate)
	f.stop()
	<-f.stopped
}

func (f *fixture) last() Change {
	f.t.Helper()
	if len(f.changes) == 0 {
		f.t.Fatal("nothing was told")
	}
	return f.changes[len(f.changes)-1]
}

func (f *fixture) states() []State {
	var all []State
	for _, c := range f.changes {
		if len(all) == 0 || all[len(all)-1] != c.State {
			all = append(all, c.State)
		}
	}
	return all
}

// banned checks which of the addresses are banned now.
func (f *fixture) banned(want bool, addrs ...string) {
	f.t.Helper()
	for _, a := range addrs {
		found, err := f.db.BansAt(f.t.Context(), f.w.Site.ID, netip.MustParseAddr(a), time.Now())
		if err != nil {
			f.t.Fatal(err)
		}
		if got := len(found) > 0; got != want {
			f.t.Errorf("%s: %s banned = %v, want %v", time.Now().Format(time.TimeOnly), a, got, want)
		}
	}
}

func (f *fixture) wantStates(want ...State) {
	f.t.Helper()
	if got := f.states(); !slices.Equal(got, want) {
		f.t.Errorf("states %q, want %q", got, want)
	}
}

func ban(id int64, value string) crowdsec.Decision {
	return crowdsec.Decision{ID: id, Origin: "cscli", Scope: "ip", Value: value, Reason: "manual", Action: "ban", Left: 4 * time.Hour}
}

// cscli answers like the lists of cscli do.
func cscli(ctx context.Context, s crowdsec.Sink, full bool, all ...crowdsec.Decision) error {
	if err := s.Begin(ctx, full); err != nil {
		return err
	}
	for _, d := range all {
		if err := s.Upsert(ctx, d); err != nil {
			return err
		}
	}
	return s.Commit(ctx)
}
