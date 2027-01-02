package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const testKey = "abcdefghijklmnopqrstuvwxyz0123456789abcdefg"

// fakeCscli answers the commands that making a key needs.
func fakeCscli(argv []string, version string) string {
	switch strings.Join(argv[:min(len(argv), 3)], " ") {
	case "cscli bouncers delete":
		return ""
	case "cscli bouncers add":
		return testKey + "\n"
	case "cscli bouncers list":
		return "[]"
	case "cscli version":
		return "version: " + version + "\n"
	}
	return "unexpected command"
}

// fakeDocker is an engine with one container, called crowdsec. It records the commands that were run.
type fakeDocker struct {
	socket string
	mu     sync.Mutex
	ran    [][]string
}

func newFakeDocker(t *testing.T) *fakeDocker {
	t.Helper()
	dir, err := os.MkdirTemp("", "csm") // t.TempDir can be too long for the address of a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	d := &fakeDocker{socket: filepath.Join(dir, "docker.sock")}
	l, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1.44/containers/crowdsec/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Id":"c1","Name":"/crowdsec"}`)
	})
	mux.HandleFunc("POST /v1.44/containers/c1/exec", d.create)
	mux.HandleFunc("POST /v1.44/exec/{id}/start", d.start)
	mux.HandleFunc("GET /v1.44/exec/{id}/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Running":false,"ExitCode":0}`)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return d
}

func (d *fakeDocker) create(w http.ResponseWriter, r *http.Request) {
	var body struct{ Cmd []string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ran = append(d.ran, body.Cmd)
	_, _ = fmt.Fprintf(w, `{"Id":"%d"}`, len(d.ran)-1)
}

func (d *fakeDocker) start(w http.ResponseWriter, r *http.Request) {
	var n int
	_, _ = fmt.Sscan(r.PathValue("id"), &n)
	out := fakeCscli(d.commands()[n], "1.8.3")
	_, _ = io.Copy(io.Discard, r.Body)
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(buf, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
	head := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(head[4:], uint32(len(out)))
	_, _ = buf.Write(append(head, out...))
	_ = buf.Flush()
}

func (d *fakeDocker) commands() [][]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.ran)
}

func fakeLAPI(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != testKey {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// serveUntil runs the program until its log contains want, and returns the log.
func serveUntil(t *testing.T, want string, environ ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logs, done := make(records, 100), make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve"}, append(environ, "CSM_ADDR=127.0.0.1:0"), io.Discard, logs)
		close(logs)
	}()
	var all strings.Builder
	for line := range logs {
		all.WriteString(line)
		if strings.Contains(line, want) {
			cancel()
		}
	}
	if code := <-done; code != 0 || !strings.Contains(all.String(), want) {
		t.Fatalf("code %d, log without %q: %s", code, want, all.String())
	}
	return all.String()
}

func sitesIn(t *testing.T, dir string, look func(*store.DB, []store.Site)) {
	t.Helper()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	all, err := db.Sites(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	look(db, all)
}

func TestNoContainerNoSite(t *testing.T) {
	dir := t.TempDir()
	logs := serveUntil(t, "msg=listening", "CSM_DATA="+dir, "CSM_CROWDSEC_CONTAINER=")
	if !strings.Contains(logs, "no CrowdSec is followed") {
		t.Errorf("log: %s", logs)
	}
	sitesIn(t, dir, func(_ *store.DB, all []store.Site) {
		if len(all) != 0 {
			t.Errorf("sites: %+v", all)
		}
	})
}

func TestServeFollowsTheSite(t *testing.T) {
	dir := t.TempDir()
	engine := newFakeDocker(t)
	sitesIn(t, dir, func(db *store.DB, _ []store.Site) { // a site of somebody else, added before
		if _, err := db.AddSite(t.Context(), store.Site{Slug: "cabin", Name: "Cabin", Setup: "pangolin", Reach: "helper"}); err != nil {
			t.Fatal(err)
		}
	})
	address := fakeLAPI(t, `{"new":[{"id":7,"duration":"4h","origin":"cscli","scenario":"manual","scope":"Ip","type":"ban","value":"192.0.2.7"}],"deleted":[]}`)
	for range 2 { // the second start finds the site again
		logs := serveUntil(t, "site is followed", "CSM_DATA="+dir, "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_CROWDSEC_URL="+address, "CSM_DOCKER=unix://"+engine.socket)
		if strings.Contains(logs, testKey) || !strings.Contains(logs, "version=1.8.3") {
			t.Errorf("log: %s", logs)
		}
	}
	sitesIn(t, dir, func(db *store.DB, all []store.Site) {
		if len(all) != 2 || !all[0].Seen.IsZero() || all[0].Name != "Cabin" {
			t.Fatalf("sites: %+v", all)
		}
		s := all[1]
		if s.Slug != "crowdsec" || s.Name != "crowdsec" || s.Setup != "standalone" || s.Reach != "docker" || s.Seen.IsZero() {
			t.Errorf("site: %+v", s)
		}
		bans, err := db.BansAt(t.Context(), s.ID, netip.MustParseAddr("192.0.2.7"), time.Now())
		if err != nil || len(bans) != 1 {
			t.Errorf("bans %+v, error %v", bans, err)
		}
	})
	if n := len(engine.commands()); n != 6 {
		t.Errorf("commands: %q", engine.commands())
	}
}

func TestDockerIsNotThere(t *testing.T) {
	logs := serveUntil(t, "trouble with a site", "CSM_DATA="+t.TempDir(), "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_DOCKER=unix:///nowhere/docker.sock")
	if !strings.Contains(logs, "state=full") || !strings.Contains(logs, "/nowhere/docker.sock") {
		t.Errorf("log: %s", logs)
	}
}

// A second start by mistake must not take the key from the one that runs.
func TestPortInUseLeavesTheKeyAlone(t *testing.T) {
	engine := newFakeDocker(t)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	var stderr bytes.Buffer
	code := run(t.Context(), []string{"serve"}, []string{
		"CSM_ADDR=" + taken.Addr().String(), "CSM_DATA=" + t.TempDir(), "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_DOCKER=unix://" + engine.socket,
	}, io.Discard, &stderr)
	if code != 1 || len(engine.commands()) != 0 {
		t.Errorf("code %d, commands %q: %s", code, engine.commands(), stderr.String())
	}
}

func TestDataOfVersion2(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"serve"}, []string{"CSM_ADDR=127.0.0.1:0", "CSM_DATA=" + dir}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "data of version 2") {
		t.Errorf("code %d: %s", code, stderr.String())
	}
}

type execFunc func(argv []string, stdout io.Writer) error

func (f execFunc) Exec(_ context.Context, argv []string, _ io.Reader, stdout, _ io.Writer) error {
	return f(argv, stdout)
}

// nobody is a sink for which nothing matters.
type nobody struct{}

func (nobody) Begin(context.Context, bool) error               { return nil }
func (nobody) Upsert(context.Context, crowdsec.Decision) error { return nil }
func (nobody) Delete(context.Context, int64) error             { return nil }
func (nobody) Skip(context.Context, *crowdsec.DecisionError)   {}
func (nobody) Commit(context.Context) error                    { return nil }

func TestConnectionMakesOneKey(t *testing.T) {
	address, err := url.Parse(fakeLAPI(t, `{"new":[],"deleted":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ version, want string }{
		{"v1.8.3-abc", "found CrowdSec"},
		{"v1.7.0", "found CrowdSec"},
		{"v1.6.9", "too old, update it to 1.7"},
		{"none", "could not find out the version"},
	} {
		t.Run(tt.version, func(t *testing.T) {
			ready := false
			var keys int
			var logs bytes.Buffer
			exec := execFunc(func(argv []string, stdout io.Writer) error {
				if !ready {
					return host.ErrNotFound
				}
				if argv[1] == "bouncers" && argv[2] == "add" {
					keys++
				}
				_, err := io.WriteString(stdout, fakeCscli(argv, tt.version))
				return err
			})
			c := &connection{cscli: crowdsec.NewCscli(exec, time.Minute), address: address, client: &http.Client{Transport: privateTransport()}, log: slog.New(slog.NewTextHandler(&logs, nil))}
			if err := c.pull(t.Context(), nobody{}); !errors.Is(err, host.ErrNotFound) {
				t.Errorf("without a container: %v", err)
			}
			ready = true
			for range 3 {
				if err := c.pull(t.Context(), nobody{}); err != nil {
					t.Fatal(err)
				}
			}
			if keys != 1 || strings.Count(logs.String(), tt.want) != 1 || strings.Contains(logs.String(), testKey) {
				t.Errorf("%d keys, log: %s", keys, logs.String())
			}
		})
	}
}

type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func TestResetAsksForEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		full := 0
		client := &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
			if r.URL.Query().Get("startup") == "true" {
				full++
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"new":[],"deleted":[]}`))}
		})}
		exec := execFunc(func(argv []string, stdout io.Writer) error {
			_, err := io.WriteString(stdout, fakeCscli(argv, "v1.8.3"))
			return err
		})
		c := &connection{cscli: crowdsec.NewCscli(exec, time.Minute), address: &url.URL{Scheme: "http", Host: "crowdsec:8080"}, client: client, log: slog.New(slog.DiscardHandler)}
		c.reset() // without a stream there is nothing to do
		for i := range 4 {
			if i == 2 {
				c.reset()
			}
			if err := c.pull(t.Context(), nobody{}); err != nil {
				t.Fatal(err)
			}
		}
		if full != 2 {
			t.Errorf("asked for everything %d times, want at the start and after reset", full)
		}
	})
}

func TestTooOld(t *testing.T) {
	for version, want := range map[string]bool{
		"1.8.3": false, "1.7.0": false, "1.10.1": false, "2.0.0": false, "1.6.11": true, "0.9.0": true, "1": true, "x.y.z": true,
	} {
		if got := tooOld(version); got != want {
			t.Errorf("%s: %v", version, got)
		}
	}
}

// A worker that does not stop must not keep the program from ending.
func TestWaitHasAnEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		release := make(chan struct{})
		stuck := &banwatch.Worker{
			Pull:  func(context.Context, crowdsec.Sink) error { <-release; return nil },
			Store: db, Log: slog.New(slog.DiscardHandler),
		}
		ctx, cancel := context.WithCancel(t.Context())
		var c crew
		c.start(ctx, []*banwatch.Worker{stuck})
		synctest.Wait()
		cancel()
		start := time.Now()
		if err := c.wait(); err == nil || time.Since(start) != stopTimeout {
			t.Errorf("error %v after %v", err, time.Since(start))
		}
		close(release)
		if err := c.wait(); err != nil {
			t.Error(err)
		}
	})
}

// The database must be open until the last worker has stopped.
func TestSitesStopBeforeTheDatabaseCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var late error
	finished := false
	makeWorkers := func(_ context.Context, _ platform.Config, db *store.DB, log *slog.Logger) ([]*banwatch.Worker, error) {
		return []*banwatch.Worker{{Store: db, Log: log, Pull: func(ctx context.Context, _ crowdsec.Sink) error {
			cancel()
			<-ctx.Done()
			<-time.After(200 * time.Millisecond) // long enough for the web server to stop
			_, late = db.Sites(context.WithoutCancel(ctx))
			finished = true
			return ctx.Err()
		}}}, nil
	}
	cfg := platform.Config{Addr: "127.0.0.1:0", DataDir: t.TempDir()}
	if err := serveWith(ctx, cfg, slog.New(slog.DiscardHandler), makeWorkers, signedOut); err != nil {
		t.Fatal(err)
	}
	if !finished || late != nil {
		t.Errorf("worker finished: %v, with the database: %v", finished, late)
	}
}
