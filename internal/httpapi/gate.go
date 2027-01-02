// Package httpapi turns HTTP into calls on the parts of CrowdSec Manager and back. It holds no rules of
// its own. The routes and types come from api/openapi.yaml, and one gate checks every request.
package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// Person is who is asking.
type Person struct {
	ID   int64
	Name string
	Role Role
}

// Who identifies the caller. false means not signed in.
type Who func(*http.Request) (Person, bool)

// Prefix is where the API is served.
const Prefix = "/api/v1"

// sessionCookie is the browser's sign-in, as the description names it.
const sessionCookie = "csm_session"

// maxBody is the most a request may send.
const maxBody = 1 << 20

// New serves every operation of the description, at Prefix. It refuses to start when an operation does
// not name its role, because such a route would be open to anyone.
func New(s v1.StrictServerInterface, who Who, log *slog.Logger) (http.Handler, error) {
	return newWith(api.Description, s, who, log)
}

func newWith(description []byte, s v1.StrictServerInterface, who Who, log *slog.Logger) (http.Handler, error) {
	ops, err := operations(description)
	if err != nil {
		return nil, err
	}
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
	outer.HandleFunc("/", g.unknown)
	return outer, nil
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
			switch {
			case op.Role == "":
				return nil, fmt.Errorf("the operation %s has no x-role in the API description", op.ID)
			case !ok:
				return nil, fmt.Errorf("the operation %s has the x-role %q in the API description; it must be none, viewer, operator or admin", op.ID, op.Role)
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
		// A page of another site can make the browser send our cookie, but not our Origin. Checked
		// before Who, so that such a request does not even keep a session alive.
		if changes(r.Method) && hasCookie(r) && !sameOrigin(r) {
			write(w, http.StatusForbidden, wrongOrigin)
			return
		}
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

func changes(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func hasCookie(r *http.Request) bool {
	_, err := r.Cookie(sessionCookie)
	return err == nil
}

// sameOrigin reports whether the request says it comes from a page at the address it was sent to.
func sameOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" || (o.Scheme != "http" && o.Scheme != "https") || o.Path != "" {
		return false // missing, "null", or not an origin at all
	}
	host := o.Host
	if o.Port() == "" && strings.Contains(r.Host, ":") {
		// The browser leaves out the port its scheme takes by itself; the Host header may name it.
		host += map[string]string{"http": ":80", "https": ":443"}[o.Scheme]
	}
	return strings.EqualFold(host, r.Host)
}

type personKey struct{}

// PersonFrom is who asked, for the handlers. false on routes that need no sign-in.
func PersonFrom(ctx context.Context) (Person, bool) {
	p, ok := ctx.Value(personKey{}).(Person)
	return p, ok
}
