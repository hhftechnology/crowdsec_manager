// Package httpapi turns HTTP into calls on the parts of CrowdSec Manager and back, and serves the web app.
// It holds no rules of its own. The routes and types come from api/openapi.yaml, and one gate checks every
// request.
package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/api"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
	"go.yaml.in/yaml/v4"
)

// Role is ordered: each role can do everything the one before it can.
type Role int

// The three roles.
const (
	Viewer Role = iota + 1
	Operator
	Admin
)

// roleNone marks the few operations that answer before sign-in. Nobody has it.
const roleNone Role = -1

// roleNames are the values of x-role in the description.
//
//nolint:gochecknoglobals // a fixed table
var roleNames = map[string]Role{"none": roleNone, "viewer": Viewer, "operator": Operator, "admin": Admin}

// openOperations are the only ones that may answer before sign-in. A description that opens any other
// one is refused, so that one changed word can't open a route to everyone.
//
//nolint:gochecknoglobals // a fixed table
var openOperations = map[string]string{"getSetup": "GET /setup", "setUp": "POST /setup", "signIn": "POST /session"}

// Person is who is asking. Token is the number of the token a program sent, and 0 for a person.
type Person struct {
	ID    int64
	Name  string
	Role  Role
	Token int64
}

// Who identifies the caller. false means not signed in.
type Who func(*http.Request) (Person, bool)

// Prefix is where the API is served.
const Prefix = "/api/v1"

// sessionCookie is the browser's sign-in, as the description names it. A request that carries it must
// come from our own page when it changes something.
const sessionCookie = "csm_session"

// maxBody is the most a request may send.
const maxBody = 1 << 20

// New serves every operation of the description, at Prefix. It refuses to start when an operation does
// not name its role, because such a route would be open to anyone.
func New(s v1.StrictServerInterface, who Who, log *slog.Logger) (http.Handler, error) {
	return newWith(api.Description, s, who, log)
}

func newWith(description []byte, s v1.StrictServerInterface, who Who, log *slog.Logger) (_ http.Handler, err error) {
	ops, err := operations(description)
	if err != nil {
		return nil, err
	}
	// ServeMux panics on two paths that it can't tell apart, or on one it can't read.
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("the API description has a path that can't be served: %v", p)
		}
	}()
	inner := http.NewServeMux()
	v1.HandlerWithOptions(v1.NewStrictHandlerWithOptions(s, nil, v1.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  badRequest,
		ResponseErrorHandlerFunc: answerError(log),
	}), v1.StdHTTPServerOptions{BaseURL: Prefix, BaseRouter: inner, ErrorHandlerFunc: badRequest})

	g := gate{who: who, next: inner}
	outer := http.NewServeMux()
	for _, op := range ops {
		outer.Handle(op.method+" "+Prefix+op.path, g.allow(op.role))
	}
	outer.HandleFunc(Prefix+"/", g.unknown)
	return guard(outer), nil
}

type operation struct {
	method, path, id string
	role             Role
}

// methods are the keys of a path in the description that are operations.
//
//nolint:gochecknoglobals // a fixed table
var methods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true, "trace": true}

// operations reads each operation's method, path and role from the description.
func operations(description []byte) ([]operation, error) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(description, &doc); err != nil {
		return nil, fmt.Errorf("read the API description: %w", err)
	}
	var ops []operation
	for path, item := range doc.Paths {
		for method, node := range item {
			if !methods[method] {
				continue // such as parameters for all of the path's operations
			}
			var op struct {
				ID   string `yaml:"operationId"`
				Role string `yaml:"x-role"`
			}
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("read %s %s in the API description: %w", method, path, err)
			}
			role, ok := roleNames[op.Role]
			name := fmt.Sprintf("%s (%s %s)", op.ID, strings.ToUpper(method), path)
			switch {
			case op.Role == "":
				return nil, fmt.Errorf("the operation %s has no x-role in the API description", name)
			case !ok:
				return nil, fmt.Errorf("the operation %s has the x-role %q in the API description; it must be none, viewer, operator or admin", name, op.Role)
			case role == roleNone && openOperations[op.ID] != strings.ToUpper(method)+" "+path:
				return nil, fmt.Errorf("the operation %s may not answer before sign-in; only getSetup, setUp and signIn may", name)
			}
			ops = append(ops, operation{method: strings.ToUpper(method), path: path, id: op.ID, role: role})
		}
	}
	if len(ops) == 0 {
		return nil, errors.New("the API description has no operations")
	}
	return ops, nil
}

type gate struct {
	who  Who
	next http.Handler
}

// allow is the single gate for every route, so a new route cannot forget it. It answers before anything
// reads the request.
func (g gate) allow(need Role) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if need != roleNone {
			p, ok := g.who(r)
			if !ok {
				write(w, http.StatusUnauthorized, signIn)
				return
			}
			if p.Role < need {
				write(w, http.StatusForbidden, wrongRole)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), personKey{}, p))
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		// The generated handlers see only a context. Sign-in needs the address and the cookie.
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, exchange{r, w}))
		g.next.ServeHTTP(w, r)
	})
}

// unknown answers an address that is not described. Only a signed-in caller learns that it is unknown.
func (g gate) unknown(w http.ResponseWriter, r *http.Request) {
	if _, ok := g.who(r); !ok {
		write(w, http.StatusUnauthorized, signIn)
		return
	}
	write(w, http.StatusNotFound, noSuchRoute)
}

// guard runs before any route is chosen, for every request: it refuses a change that a page of another
// site made the browser send, and marks every answer as not to be kept or guessed at.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !changes(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		// Before Who, so that such a request does not even keep a session alive.
		if !fromOurPage(r) {
			write(w, http.StatusForbidden, wrongOrigin)
			return
		}
		// A form of another page can send text/plain without asking first. JSON needs our own page.
		if r.ContentLength != 0 && !isJSON(r.Header.Get("Content-Type")) {
			write(w, http.StatusUnsupportedMediaType, notJSON)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func changes(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// fromOurPage reports whether a change may go on. A browser sends Sec-Fetch-Site only to https addresses
// and localhost, and then it also tells http from https. Elsewhere, and in older browsers, there is only
// Origin, which must name the host and port the request was sent to. An https page of that host is ours.
// An http page is ours only when the request did not come by TLS: behind a proxy that ends TLS, a
// plain-http page of the same host would look like ours, so a proxy that says https refuses it. A program
// says neither, and may go on only without the browser's cookie.
func fromOurPage(r *http.Request) bool {
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 0 {
		return len(site) == 1 && site[0] == "same-origin"
	}
	origins := r.Header.Values("Origin")
	switch len(origins) {
	case 0:
		_, err := r.Cookie(sessionCookie)
		return err != nil
	case 1:
		return sameHost(origins[0], r.Host, cameByTLS(r))
	}
	return false
}

// cameByTLS reports whether the browser sent the request by TLS, to us or to a proxy that says so. A
// browser can't set these headers on a request of another page. A value we can't read counts as TLS.
func cameByTLS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	var protos []string
	for _, v := range r.Header.Values("X-Forwarded-Proto") {
		protos = append(protos, strings.Split(v, ",")...)
	}
	for _, v := range r.Header.Values("Forwarded") {
		for part := range strings.FieldsFuncSeq(v, func(c rune) bool { return c == ',' || c == ';' }) {
			if k, val, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.EqualFold(k, "proto") {
				protos = append(protos, strings.Trim(val, `"`))
			}
		}
	}
	for _, p := range protos {
		if !strings.EqualFold(strings.TrimSpace(p), "http") {
			return true
		}
	}
	return false
}

// sameHost reports whether origin is a page at host, the address the request was sent to. A page of plain
// http counts only when the request did not come by TLS.
func sameHost(origin, host string, tls bool) bool {
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" || o.User != nil ||
		o.Opaque != "" || o.Path != "" || o.RawQuery != "" || o.ForceQuery || o.Fragment != "" {
		return false // missing, "null", or not an origin at all
	}
	var port string
	switch {
	case o.Scheme == "https":
		port = "443"
	case o.Scheme == "http" && !tls:
		port = "80"
	default:
		return false // another scheme, or a plain-http page sending to us by TLS
	}
	// The browser leaves out the port its scheme takes by itself; the Host header may name it.
	oh, op := splitHost(o.Host, port)
	hh, hp := splitHost(host, port)
	return oh != "" && strings.EqualFold(oh, hh) && op == hp
}

// splitHost splits "example.com:8080", "[2001:db8::1]" or "example.com" into host and port.
func splitHost(s, port string) (string, string) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), port
}

func isJSON(contentType string) bool {
	t, _, err := mime.ParseMediaType(contentType)
	return err == nil && t == "application/json"
}

type personKey struct{}

type requestKey struct{}

// exchange is the request that the gate let through, and where its answer goes.
type exchange struct {
	r *http.Request
	w http.ResponseWriter
}

// requestFrom is the request that the gate let through.
func requestFrom(ctx context.Context) (*http.Request, bool) {
	e, ok := ctx.Value(requestKey{}).(exchange)
	return e.r, ok
}

// setCookie adds a cookie to the answer. The generated code can set only one Set-Cookie header.
func setCookie(ctx context.Context, c *http.Cookie) bool {
	e, ok := ctx.Value(requestKey{}).(exchange)
	if ok {
		http.SetCookie(e.w, c)
	}
	return ok
}

// PersonFrom is who asked, for the handlers. false on routes that need no sign-in.
func PersonFrom(ctx context.Context) (Person, bool) {
	p, ok := ctx.Value(personKey{}).(Person)
	return p, ok
}
