package agent

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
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
