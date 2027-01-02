// Package httpapi turns HTTP into calls on the parts of CrowdSec Manager and back, and serves the web app.
// It holds no rules of its own.
package httpapi

import (
	"bytes"
	"errors"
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
			http.NotFound(w, r)
			return
		case !exists(files, name) && asset:
			http.NotFound(w, r)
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

// serve sends name, or its compressed copy when the browser takes one.
func serve(w http.ResponseWriter, r *http.Request, files fs.FS, name string) {
	h := w.Header()
	h.Add("Vary", "Accept-Encoding")
	sent := name
	for _, e := range []struct{ token, suffix string }{{"br", ".br"}, {"gzip", ".gz"}} {
		if accepts(r.Header.Get("Accept-Encoding"), e.token) && exists(files, name+e.suffix) {
			sent = name + e.suffix
			h.Set("Content-Encoding", e.token)
			break
		}
	}
	b, err := fs.ReadFile(files, sent)
	if errors.Is(err, fs.ErrNotExist) && name == "index.html" {
		h.Set("Cache-Control", neverKeep)
		http.Error(w, "The web app is not built into this program. Build ui/ first.", http.StatusNotFound)
		return
	}
	if err != nil {
		h.Del("Content-Encoding")
		http.Error(w, "The file could not be read.", http.StatusInternalServerError)
		return
	}
	h.Set("Content-Type", contentType(name))
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = bytes.NewReader(b).WriteTo(w) // the browser has gone away; nothing left to tell it
	}
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// accepts reports whether an Accept-Encoding header takes token. "br;q=0" refuses it.
func accepts(header, token string) bool {
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), token) {
			continue
		}
		for p := range strings.SplitSeq(params, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(k, "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
					return false
				}
			}
		}
		return true
	}
	return false
}
