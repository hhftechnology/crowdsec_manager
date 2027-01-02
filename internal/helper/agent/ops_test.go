package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// fakeHost notes what it was asked to do, and does nothing. Everything in it can be replaced.
type fakeHost struct {
	mu    sync.Mutex
	asked []string
	exec  func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) error
	logs  func(ctx context.Context) (io.ReadCloser, error)
	err   error
}

func (f *fakeHost) note(parts ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, strings.Join(parts, " "))
}

func (f *fakeHost) done() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

func (f *fakeHost) Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	f.note(append([]string{"exec", target}, argv...)...)
	if f.exec != nil {
		return f.exec(ctx, stdin, stdout, stderr)
	}
	return f.err
}

func (f *fakeHost) ReadFile(_ context.Context, target, path string) ([]byte, error) {
	f.note("read", target, path)
	return []byte("text of " + path), f.err
}

func (f *fakeHost) WriteFile(_ context.Context, target, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	f.note("write", target, path, string(data), mode.String(), fmt.Sprint(seen != nil && *seen == host.Sum{1}))
	return f.err
}

func (f *fakeHost) Service(_ context.Context, target string, a host.Action) (host.Status, error) {
	f.note(string(a), target)
	return host.Status{Running: true, Since: time.Unix(1, 0)}, f.err
}

func (f *fakeHost) Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error) {
	f.note("logs", target, since.Format(time.RFC3339Nano), map[bool]string{true: "follow"}[follow])
	if f.logs != nil {
		return f.logs(ctx)
	}
	return io.NopCloser(strings.NewReader("a line")), f.err
}

func (f *fakeHost) Within(folders ...string) host.Host { return within{f, fmt.Sprint(folders)} }

// within notes the folders it was limited to. Only through it a file may be touched.
type within struct {
	*fakeHost
	folders string
}

func (w within) ReadFile(ctx context.Context, target, path string) ([]byte, error) {
	return w.fakeHost.ReadFile(ctx, target, path+" in "+w.folders)
}

func (w within) WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	return w.fakeHost.WriteFile(ctx, target, path+" in "+w.folders, data, mode, seen)
}

// stream is an answer of HTTP/2, which knows time limits.
type stream struct{ *httptest.ResponseRecorder }

func (stream) SetReadDeadline(time.Time) error  { return nil }
func (stream) SetWriteDeadline(time.Time) error { return nil }

type said struct {
	began     bool
	out, errs string
	result    link.Result
}

// ask sends one request to h and reads the whole answer.
func ask(t *testing.T, h http.Handler, method, path, body string) said {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	r.Header.Set("X-Api-Key", "secret-key")
	w := stream{httptest.NewRecorder()}
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	var s said
	in := link.NewReader(w.Body)
	for {
		c, err := in.Next()
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		switch c.Kind {
		case link.Begins:
			s.began = true
		case link.Output:
			s.out += string(c.Text)
		case link.Errors:
			s.errs += string(c.Text)
		case link.Ends:
			s.result = c.Result
			return s
		}
	}
}

func command(t testing.TB, argv ...string) string {
	t.Helper()
	b, err := link.PackArgs(argv)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func edge() Policy {
	return Policy{Services: []Service{
		{Name: "edge", In: InDocker, Target: "crowdsec", Commands: commands(), Folders: []string{"/etc/crowdsec"}, Restart: true},
		{Name: "proxy", In: InDocker},
		{Name: "unit", In: InSystem, Commands: commands(), Folders: []string{"/nowhere/a"}},
	}}
}

func TestOperations(t *testing.T) {
	box := &fakeHost{}
	h := Handler("v3.1", edge(), box, nil)
	for _, c := range []struct{ method, path, body, asked, out string }{
		{"POST", "/exec/edge", command(t, "cscli", "version", "a b") + "ignored", "exec crowdsec cscli version a b", ""},
		{"GET", "/file/edge?path=/etc/crowdsec/a%20b", "", "read crowdsec /etc/crowdsec/a b in [/etc/crowdsec]", "text of /etc/crowdsec/a b in [/etc/crowdsec]"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=640", "new", "write crowdsec /etc/crowdsec/f in [/etc/crowdsec] new -rw-r----- false", ""},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", "", "write crowdsec /etc/crowdsec/f in [/etc/crowdsec]  -rw------- false", ""},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=0&seen=01" + strings.Repeat("00", 31), "", "write crowdsec /etc/crowdsec/f in [/etc/crowdsec]  ---------- true", ""},
		{"POST", "/service/edge/status", "", "status crowdsec", ""},
		{"POST", "/service/edge/reload", "", "reload crowdsec", ""},
		{"POST", "/service/edge/restart", "", "restart crowdsec", ""},
		{"POST", "/service/proxy/status", "", "status proxy", ""},
		{"GET", "/logs/proxy?since=2027-01-02T03:04:05.000000006Z", "", "logs proxy 2027-01-02T03:04:05.000000006Z ", "a line"},
		{"GET", "/logs/proxy?follow=true", "", "logs proxy 0001-01-01T00:00:00Z follow", "a line"},
	} {
		got := ask(t, h, c.method, c.path, c.body)
		if err := got.result.Err(); err != nil || got.out != c.out {
			t.Errorf("%s %s: %+v, %v", c.method, c.path, got, err)
		}
		if all := box.done(); all[len(all)-1] != c.asked {
			t.Errorf("%s %s asked the host for %q, want %q", c.method, c.path, all[len(all)-1], c.asked)
		}
		if state := strings.HasPrefix(c.path, "/service"); state != (got.result.Status != nil) || state && !got.result.Status.Running {
			t.Errorf("%s: state %+v", c.path, got.result.Status)
		}
		if got.began != strings.HasPrefix(c.path, "/logs") {
			t.Errorf("%s: began = %v", c.path, got.began)
		}
	}
	var hello Hello
	if err := json.Unmarshal([]byte(ask(t, h, "GET", "/hello", "").out), &hello); err != nil {
		t.Fatal(err)
	}
	if hello.Version != "v3.1" || !strings.Contains(hello.System, "/") || len(hello.Policy.Services) != 3 {
		t.Errorf("hello = %+v", hello)
	}
}

func TestInputReachesTheCommand(t *testing.T) {
	box := &fakeHost{exec: func(_ context.Context, in io.Reader, out, errs io.Writer) error {
		if in == nil {
			return errors.New("no input")
		}
		_, err := io.Copy(out, in)
		_, _ = io.WriteString(errs, "a warning")
		return errors.Join(err, &host.ExitError{Code: 3})
	}}
	h := Handler("v3", edge(), box, nil)
	got := ask(t, h, "POST", "/exec/edge?input=true", command(t, "cscli")+"the input")
	if exit, ok := errors.AsType[*host.ExitError](got.result.Err()); !ok || exit.Code != 3 || got.out != "the input" || got.errs != "a warning" {
		t.Errorf("got %+v", got)
	}
	if got := ask(t, h, "POST", "/exec/edge", command(t, "cscli")+"the input"); got.result.Error != "no input" {
		t.Errorf("input that was not announced: %+v", got)
	}
}

func TestRefused(t *testing.T) {
	box, system := &fakeHost{}, &fakeHost{}
	p := edge()
	p.Services = append(p.Services, Service{Name: "empty", In: InDocker, Commands: commands()})
	h := Handler("v3", p, box, system)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/exec/other", command(t, "cscli")},
		{"POST", "/exec/crowdsec", command(t, "cscli")}, // the container has another name here
		{"POST", "/exec/edge", command(t, "sh", "-c", "id")},
		{"POST", "/exec/edge", command(t, "")},
		{"POST", "/exec/edge", command(t, "/usr/bin/cscli")},
		{"POST", "/exec/edge", command(t, "cscli ", "x")},
		{"POST", "/exec/edge", command(t, "cscli", "explain", "--crowdsec", "/bin/sh")},
		{"POST", "/exec/edge", command(t, "cscli", "explain", "--crowdsec=/bin/sh")},
		{"POST", "/exec/proxy", command(t, "cscli")},
		{"GET", "/file/other?path=/etc/crowdsec/f", ""},
		{"GET", "/file/proxy?path=/etc/crowdsec/f", ""},
		{"GET", "/file/empty?path=/etc/crowdsec/f", ""},
		{"GET", "/file/unit?path=/etc/passwd", ""},
		{"GET", "/file/unit?path=/nowhere/a/../../etc/passwd", ""},
		{"PUT", "/file/proxy?path=/etc/crowdsec/f&mode=600", "x"},
		{"PUT", "/file/unit?path=/etc/passwd&mode=600", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=755", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=601", "x"},
		{"POST", "/service/other/status", ""},
		{"POST", "/service/proxy/restart", ""},
		{"POST", "/service/proxy/reload", ""},
		{"POST", "/service/unit/restart", ""},
		{"GET", "/logs/other", ""},
		{"GET", "/bans/edge", ""},
	} {
		if got := ask(t, h, c.method, c.path, c.body); !errors.Is(got.result.Err(), host.ErrNotAllowed) || got.out != "" {
			t.Errorf("%s %s %q: %+v, want ErrNotAllowed", c.method, c.path, c.body, got)
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/exec/edge", ""},
		{"POST", "/exec/edge", command(t, "cscli", "version")[:8]},
		{"POST", "/service/edge/stop", ""},
		{"GET", "/logs/edge?since=yesterday", ""},
		{"PUT", "/file/edge?path=/etc/crowdsec/f", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=4644", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=-1", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=rw", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=600&seen=", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=600&seen=0102", "x"},
		{"PUT", "/file/edge?path=/etc/crowdsec/f&mode=600&seen=new", "x"},
	} {
		if got := ask(t, h, c.method, c.path, c.body); got.result.Err() == nil {
			t.Errorf("%s %s %q: accepted", c.method, c.path, c.body)
		}
	}
	if got := ask(t, h, "PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", strings.Repeat("x", maxFile+1)); !errors.Is(got.result.Err(), host.ErrTooLarge) {
		t.Errorf("a large file: %+v", got)
	}
	if all := append(box.done(), system.done()...); len(all) != 0 {
		t.Errorf("the hosts were asked for %q", all)
	}
	for _, path := range []string{"/", "/exec", "/service/edge", "/terminal/edge", "/bans/edge/v1/alerts"} {
		w := stream{httptest.NewRecorder()}
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", path, nil))
		if w.Code == http.StatusOK {
			t.Errorf("%s is answered", path)
		}
	}
}

// A file whose sender stops halfway must not replace a whole one.
func TestHalfAFileIsNotWritten(t *testing.T) {
	box := &fakeHost{}
	h := Handler("v3", edge(), box, nil)
	for name, body := range map[string]io.Reader{
		"short":  strings.NewReader("half"),
		"broken": io.MultiReader(strings.NewReader("half"), iotestErr{}),
	} {
		r := httptest.NewRequestWithContext(t.Context(), "PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", body)
		r.ContentLength = 8
		w := stream{httptest.NewRecorder()}
		h.ServeHTTP(w, r)
		if c, err := link.NewReader(w.Body).Next(); err != nil || c.Result.Err() == nil {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), "PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", strings.NewReader("all of it"))
	r.ContentLength = -1
	w := stream{httptest.NewRecorder()}
	h.ServeHTTP(w, r)
	if c, err := link.NewReader(w.Body).Next(); err != nil || c.Result.Err() == nil {
		t.Errorf("without a length: %+v, %v", c, err)
	}
	if got := box.done(); len(got) != 0 {
		t.Errorf("the host was asked for %q", got)
	}
}

type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, errors.New("line broke") }

// Two services on one machine do not reach each other's folders, also not through a link.
func TestFoldersOfAnotherService(t *testing.T) {
	top := t.TempDir()
	p := Policy{}
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(top, name)
		if err := errors.Join(os.Mkdir(dir, 0o700), os.WriteFile(dir+"/f", []byte(name), 0o600)); err != nil {
			t.Fatal(err)
		}
		p.Services = append(p.Services, Service{Name: name, In: InSystem, Folders: []string{dir}})
	}
	if err := os.Symlink(top+"/b/f", top+"/a/link"); err != nil {
		t.Fatal(err)
	}
	h := Handler("v3", p, nil, &fakeHost{})
	if got := ask(t, h, "GET", "/file/a?path="+top+"/a/f", ""); got.out != "a" || got.result.Err() != nil {
		t.Errorf("its own file: %+v", got)
	}
	for _, path := range []string{"/b/f", "/a/link", "/a/../b/f"} {
		for _, method := range []string{"GET", "PUT"} {
			if got := ask(t, h, method, "/file/a?mode=600&path="+top+path, ""); !errors.Is(got.result.Err(), host.ErrNotAllowed) {
				t.Errorf("%s %s: %+v", method, path, got)
			}
		}
	}
	if text, err := os.ReadFile(top + "/b/f"); err != nil || string(text) != "b" {
		t.Errorf("b/f holds %q, %v", text, err)
	}
}

func TestPlaceThatCanNotBeReached(t *testing.T) {
	h := Handler("v3", edge(), nil, nil)
	for _, path := range []string{"/service/edge/status", "/service/unit/status"} {
		if got := ask(t, h, "POST", path, ""); got.result.Err() == nil || errors.Is(got.result.Err(), host.ErrNotAllowed) {
			t.Errorf("%s: %+v", path, got)
		}
	}
	// A way to Docker that knows no limit for folders gives no files at all.
	plain := struct{ host.Host }{&fakeHost{}}
	if got := ask(t, Handler("v3", edge(), plain, nil), "GET", "/file/edge?path=/etc/crowdsec/f", ""); !errors.Is(got.result.Err(), host.ErrNotAllowed) {
		t.Errorf("without a limit: %+v", got)
	}
	// Without time limits, a manager that stops reading would hold us for ever.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/hello", nil))
	if w.Code == http.StatusOK {
		t.Error("answered on a connection without time limits")
	}
}

func TestTimeLimits(t *testing.T) {
	hangs := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	box := &fakeHost{
		exec: func(ctx context.Context, _ io.Reader, _, _ io.Writer) error { return hangs(ctx) },
		logs: func(ctx context.Context) (io.ReadCloser, error) { return nil, hangs(ctx) },
	}
	h := Handler("v3", edge(), box, nil)
	synctest.Test(t, func(t *testing.T) {
		for path, limit := range map[string]time.Duration{"POST /exec/edge": ExecTime, "GET /logs/edge": StreamTime} {
			start := time.Now()
			method, path, _ := strings.Cut(path, " ")
			got := ask(t, h, method, path, command(t, "cscli"))
			if took := time.Since(start); !errors.Is(got.result.Err(), context.DeadlineExceeded) || took != limit {
				t.Errorf("%s ended after %v: %+v", path, took, got)
			}
		}
	})
}

// Files are held whole, so only some at a time, and the others wait no longer than their own time.
func TestFilesWaitForTheirTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := Handler("v3", edge(), &fakeHost{}, nil)
		release := make(chan struct{})
		var wg sync.WaitGroup
		for range maxFiles {
			wg.Go(func() {
				r := httptest.NewRequestWithContext(t.Context(), "PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", waits{release})
				r.ContentLength = 1
				h.ServeHTTP(stream{httptest.NewRecorder()}, r)
			})
		}
		synctest.Wait()
		start := time.Now()
		if got := ask(t, h, "GET", "/file/edge?path=/etc/crowdsec/f", ""); !errors.Is(got.result.Err(), context.DeadlineExceeded) || time.Since(start) != FileTime {
			t.Errorf("after %v: %+v", time.Since(start), got)
		}
		close(release)
		wg.Wait()
		if got := ask(t, h, "GET", "/file/edge?path=/etc/crowdsec/f", ""); got.result.Err() != nil {
			t.Errorf("when they are done: %+v", got)
		}
	})
}

type waits struct{ c chan struct{} }

func (w waits) Read([]byte) (int, error) { <-w.c; return 0, io.ErrUnexpectedEOF }

func TestEightLogsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var open sync.WaitGroup
		closed := make(chan struct{}, maxLogs)
		box := &fakeHost{logs: func(ctx context.Context) (io.ReadCloser, error) { return &endless{ctx, closed}, nil }}
		h := Handler("v3", edge(), box, nil)
		ctx, leave := context.WithCancel(t.Context())
		for range maxLogs {
			open.Go(func() {
				h.ServeHTTP(stream{httptest.NewRecorder()}, httptest.NewRequestWithContext(ctx, "GET", "/logs/edge?follow=true", nil))
			})
		}
		synctest.Wait()
		<-time.After(24 * time.Hour) // by the clock of this test: a followed log has no time limit
		if len(closed) != 0 {
			t.Error("a log ended by itself")
		}
		if got := ask(t, h, "GET", "/logs/proxy", ""); got.result.Err() == nil || !strings.Contains(got.result.Error, "8 logs") {
			t.Errorf("the ninth log: %+v", got)
		}
		leave()
		open.Wait()
		if len(closed) != maxLogs {
			t.Errorf("%d logs were closed", len(closed))
		}
		box.logs = nil
		if got := ask(t, h, "GET", "/logs/proxy", ""); got.result.Err() != nil {
			t.Errorf("after the others: %+v", got)
		}
	})
}

// endless is a log that only ends with ctx.
type endless struct {
	ctx    context.Context
	closed chan struct{}
}

func (e *endless) Read([]byte) (int, error) { <-e.ctx.Done(); return 0, e.ctx.Err() }
func (e *endless) Close() error             { e.closed <- struct{}{}; return nil }

// Whatever is asked, the hosts hear only of what the policy names.
func FuzzRoutes(f *testing.F) {
	f.Add("POST", "/exec/edge", "", []byte(command(f, "cscli", "version")))
	f.Add("POST", "/exec/edge", "input=true", []byte(command(f, "sh", "-c", "id")))
	f.Add("GET", "/file/edge", "path=/etc/crowdsec/../passwd", []byte{})
	f.Add("PUT", "/file/unit", "path=/nowhere/a/f&mode=777", []byte("x"))
	f.Add("POST", "/service/proxy/restart", "", []byte{})
	f.Add("GET", "/logs/%2e%2e", "since=x&follow=true", []byte{})
	f.Add("GET", "/bans/edge", "startup=true&x=y", []byte{})
	f.Add("GET", "/hello", "", []byte{})
	f.Fuzz(func(t *testing.T, method, path, query string, body []byte) {
		r, err := http.NewRequestWithContext(t.Context(), method, "https://helper/", bytes.NewReader(body))
		if err != nil {
			return
		}
		if r.URL.Path, err = url.PathUnescape(path); err != nil {
			return
		}
		r.URL.RawPath, r.URL.RawQuery = path, query
		box, system := &fakeHost{}, &fakeHost{}
		w := stream{httptest.NewRecorder()}
		Handler("v3", edge(), box, system).ServeHTTP(w, r)
		for _, did := range append(box.done(), system.done()...) {
			word := strings.SplitN(did, " ", 4)
			target := word[1]
			ok := false
			switch word[0] {
			case "exec":
				ok = (target == "crowdsec" || target == "unit") && slices.Contains(commands(), word[2]) && !strings.Contains(did, "--crowdsec")
			case "read", "write": // the limit itself is in Within, see internal/host/docker
				ok = target == "crowdsec" && strings.Contains(did, " in [/etc/crowdsec]") && !strings.HasSuffix(did, "x")
			case "restart", "reload":
				ok = target == "crowdsec"
			case "status", "logs":
				ok = target == "crowdsec" || target == "proxy" || target == "unit"
			}
			if !ok {
				t.Errorf("%s %q?%q did %q", method, path, query, did)
			}
		}
	})
}
