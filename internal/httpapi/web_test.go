package httpapi

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

const csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"

// built is what the UI's build leaves in ui/dist: hashed files under assets/, each with .br and .gz beside it.
func built() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                 {Data: []byte("<!doctype html><title>CrowdSec Manager</title>")},
		"favicon.svg":                {Data: []byte("<svg/>")},
		"assets/index-4f2a9c.js":     {Data: []byte("console.log(1)")},
		"assets/index-4f2a9c.js.br":  {Data: []byte("BROTLI")},
		"assets/index-4f2a9c.js.gz":  {Data: []byte("GZIP")},
		"assets/index-77b1e0.css":    {Data: []byte("body{}")},
		"assets/index-77b1e0.css.gz": {Data: []byte("GZIPCSS")},
	}
}

func get(t *testing.T, h http.Handler, method, path, encodings string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	if encodings != "" {
		r.Header.Set("Accept-Encoding", encodings)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestUnknownAssetIs404(t *testing.T) {
	h := Web(built())
	for _, path := range []string{"/assets/index-000000.js", "/assets/", "/assets/index-4f2a9c.js.br", "/index.html.gz"} {
		if w := get(t, h, "GET", path, ""); w.Code != 404 || strings.Contains(w.Body.String(), "<title>") {
			t.Errorf("%s: %d %q", path, w.Code, w.Body)
		}
	}
	// A page of the app that the server does not know is the app's to show.
	for _, path := range []string{"/", "/s/harbor/bans", "/all/overview", "/index.html", "/setup", "/assets/../../etc/passwd"} {
		w := get(t, h, "GET", path, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>CrowdSec Manager</title>") || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: %d %v %q", path, w.Code, w.Header(), w.Body)
		}
	}
}

func TestCompressedFileIsServed(t *testing.T) {
	h := Web(built())
	for name, tc := range map[string]struct {
		path, accept, body, encoding string
	}{
		"brotli first":         {"/assets/index-4f2a9c.js", "gzip, deflate, br", "BROTLI", "br"},
		"gzip when asked":      {"/assets/index-4f2a9c.js", "gzip", "GZIP", "gzip"},
		"brotli refused":       {"/assets/index-4f2a9c.js", "br;q=0, gzip", "GZIP", "gzip"},
		"nothing asked":        {"/assets/index-4f2a9c.js", "", "console.log(1)", ""},
		"only gzip was made":   {"/assets/index-77b1e0.css", "br, gzip", "GZIPCSS", "gzip"},
		"upper case and space": {"/assets/index-4f2a9c.js", " GZIP ", "GZIP", "gzip"},
	} {
		t.Run(name, func(t *testing.T) {
			w := get(t, h, "GET", tc.path, tc.accept)
			if w.Code != 200 || w.Body.String() != tc.body || w.Header().Get("Content-Encoding") != tc.encoding {
				t.Errorf("%d %v %q", w.Code, w.Header(), w.Body)
			}
			if !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
				t.Errorf("a cache could give the compressed file to a browser that can't read it: %v", w.Header())
			}
			want := map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}[tc.path[strings.LastIndexByte(tc.path, '.'):]]
			if got := w.Header().Get("Content-Type"); got != want {
				t.Errorf("type %q, want %q", got, want)
			}
		})
	}
}

func TestPagesAreNotCached(t *testing.T) {
	h := Web(built())
	for path, want := range map[string]string{
		"/":                       "no-store",
		"/s/harbor/bans":          "no-store",
		"/favicon.svg":            "no-cache",
		"/assets/index-4f2a9c.js": "public, max-age=31536000, immutable",
	} {
		w := get(t, h, "GET", path, "br")
		if got := w.Header().Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control %q, want %q", path, got, want)
		}
		if got := w.Header().Get("Content-Security-Policy"); got != csp {
			t.Errorf("%s: CSP %q", path, got)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %v", path, w.Header())
		}
	}
}

func TestOnlyReading(t *testing.T) {
	h := Web(built())
	if w := get(t, h, "HEAD", "/assets/index-4f2a9c.js", ""); w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "14" {
		t.Errorf("HEAD: %d %v %q", w.Code, w.Header(), w.Body)
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		if w := get(t, h, method, "/", ""); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d %v", method, w.Code, w.Header())
		}
	}
}

func TestAppNotBuilt(t *testing.T) {
	h := Web(fstest.MapFS{})
	if w := get(t, h, "GET", "/", ""); w.Code != 404 || !strings.Contains(w.Body.String(), "not built") {
		t.Errorf("%d %q", w.Code, w.Body)
	}
}

// broken fails to open the files named in bad, as a folder on disk can.
type broken struct {
	fstest.MapFS
	bad map[string]bool
}

func (b broken) Open(name string) (fs.File, error) {
	if b.bad[name] {
		return nil, fs.ErrPermission
	}
	return b.MapFS.Open(name)
}

func TestErrorsAreNeverKept(t *testing.T) {
	h := Web(broken{built(), map[string]bool{"assets/index-77b1e0.css": true, "assets/index-77b1e0.css.gz": true, "assets/index-4f2a9c.js.br": true}})
	w := get(t, h, "GET", "/assets/index-77b1e0.css", "gzip")
	if w.Code != 500 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Encoding") != "" || strings.Contains(w.Body.String(), "permission") {
		t.Errorf("read error: %d %v %q", w.Code, w.Header(), w.Body)
	}
	for _, path := range []string{"/assets/index-000000.js", "/assets/index-4f2a9c.js.br"} {
		if w := get(t, h, "GET", path, ""); w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
	}
	// The brotli copy can't be opened, but the gzip one can: that is what the browser gets.
	if w := get(t, h, "GET", "/assets/index-4f2a9c.js", "br, gzip"); w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || w.Body.String() != "GZIP" {
		t.Errorf("broken brotli copy: %d %v %q", w.Code, w.Header(), w.Body)
	}
}

func TestStrangeEncodingsAreRefused(t *testing.T) {
	h := Web(built())
	for _, accept := range []string{"br;q=abc", "br;q=-1", "br;q=NaN", "br;q=2", "br;q=0.000", "*"} {
		if w := get(t, h, "GET", "/assets/index-4f2a9c.js", accept); w.Header().Get("Content-Encoding") != "" || w.Body.String() != "console.log(1)" {
			t.Errorf("%q: %v %q", accept, w.Header(), w.Body)
		}
	}
	if w := get(t, h, "GET", "/assets/index-4f2a9c.js", "br;q=0.5"); w.Header().Get("Content-Encoding") != "br" {
		t.Errorf("a q of 0.5 takes it: %v", w.Header())
	}
}

func TestTypesDoNotDependOnTheMachine(t *testing.T) {
	files := fstest.MapFS{"index.html": {Data: []byte("x")}}
	want := map[string]string{"assets/a.woff2": "font/woff2", "assets/a.woff": "font/woff", "app.webmanifest": "application/manifest+json",
		"favicon.svg": "image/svg+xml", "assets/a.js.map": "application/json", "favicon.ico": "image/x-icon", "robots.txt": "text/plain; charset=utf-8"}
	for name := range want {
		files[name] = &fstest.MapFile{Data: []byte("x")}
	}
	h := Web(files)
	for name, typ := range want {
		if got := get(t, h, "GET", "/"+name, "").Header().Get("Content-Type"); got != typ {
			t.Errorf("%s: %q, want %q", name, got, typ)
		}
	}
}
