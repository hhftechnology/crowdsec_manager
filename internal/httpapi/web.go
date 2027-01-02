// Package httpapi turns HTTP into calls on the parts of CrowdSec Manager and back, and serves the web app.
// It holds no rules of its own.
package httpapi

import (
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// The web app's files are made once per build, so they can be kept. Only their names change.
const (
	keepForever = "public, max-age=31536000, immutable" // hashed names under assets/
	askAgain    = "no-cache"                            // files with a fixed name, such as the icon
	neverKeep   = "no-store"                            // index.html: it names the newest files
	policy      = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
)

// Web serves the built web app from files, as ui/dist holds it. A file is sent as .br or .gz when the
// browser takes that and the build made it. An address the server does not know is a page of the app,
// so it gets index.html; an unknown file under /assets/ is a 404, so that a missing script is not
// answered with a page.
func Web(files fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "Only GET and HEAD.", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		asset := strings.HasPrefix(name, "assets/") || name == "assets"
		switch {
		case name == "" || name == "index.html":
			name = "index.html"
		case strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz"):
			// Only ever sent in place of the file they were made from.
			notFound(w, r)
			return
		case !exists(files, name) && asset:
			notFound(w, r)
			return
		case !exists(files, name):
			name = "index.html"
		}
		switch {
		case name == "index.html":
			h.Set("Cache-Control", neverKeep)
		case asset:
			h.Set("Cache-Control", keepForever)
		default:
			h.Set("Cache-Control", askAgain)
		}
		serve(w, r, files, name)
	})
}

func exists(files fs.FS, name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	info, err := fs.Stat(files, name)
	return err == nil && info.Mode().IsRegular()
}

// serve sends name, or its compressed copy when the browser takes one. It streams the file, so a large one
// costs no memory.
func serve(w http.ResponseWriter, r *http.Request, files fs.FS, name string) {
	h := w.Header()
	h.Add("Vary", "Accept-Encoding")
	for _, e := range []struct{ token, suffix string }{{"br", ".br"}, {"gzip", ".gz"}, {"", ""}} {
		if e.token != "" && !accepts(r.Header.Get("Accept-Encoding"), e.token) {
			continue
		}
		f, size, err := open(files, name+e.suffix)
		if err != nil && e.token != "" {
			continue // the build made no such copy, or it can't be read: the next one may do
		}
		if err != nil {
			fail(w, name, err)
			return
		}
		defer func() { _ = f.Close() }() // read only
		if e.token != "" {
			h.Set("Content-Encoding", e.token)
		}
		h.Set("Content-Type", contentType(name))
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, f) // the browser has gone away, or the file broke halfway: nobody is left to tell
		}
		return
	}
}

func open(files fs.FS, name string) (fs.File, int64, error) {
	f, err := files.Open(name)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fs.ErrNotExist
	}
	if err != nil {
		_ = f.Close() // read only
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// fail answers a file that can't be sent. Nothing may keep such an answer.
func fail(w http.ResponseWriter, name string, err error) {
	w.Header().Set("Cache-Control", neverKeep)
	if errors.Is(err, fs.ErrNotExist) && name == "index.html" {
		http.Error(w, "The web app is not built into this program. Build ui/ first.", http.StatusNotFound)
		return
	}
	http.Error(w, "The file could not be read.", http.StatusInternalServerError)
}

func notFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", neverKeep)
	http.NotFound(w, r)
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json", ".map":
		return "application/json"
	case ".webmanifest":
		return "application/manifest+json"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".txt":
		return "text/plain; charset=utf-8"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// accepts reports whether an Accept-Encoding header takes token. "br;q=0" refuses it, and so does a q
// that is not a number from 0 to 1.
func accepts(header, token string) bool {
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), token) {
			continue
		}
		for p := range strings.SplitSeq(params, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(k, "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err != nil || !(q > 0 && q <= 1) {
					return false
				}
			}
		}
		return true
	}
	return false
}
