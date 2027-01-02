package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

// How long each operation may take on the helper. The manager waits a little longer, so that it hears the reason.
const (
	ExecTime    = 10 * time.Minute
	FileTime    = 5 * time.Minute // 4 MB at 50 KB/s, after waiting for another one
	ServiceTime = 2 * time.Minute
	StreamTime  = 11 * time.Minute // a log that is not followed, and bans; whoever reads those gives up after 10
	HelloTime   = 10 * time.Second
	// grace is for the last words after the time is over, before the stream is cut.
	grace = 5 * time.Second
)

const (
	maxLogs = 8
	maxFile = 4 << 20
	// maxFiles bounds the memory for files, which are held whole. More requests wait for their turn.
	maxFiles = 4
)

// Hello is who answers and what it may do.
type Hello struct {
	Version string `json:"version"`
	System  string `json:"system"` // such as "linux/arm64"
	Policy  Policy `json:"policy"`
}

// place is one service with the hosts that reach it.
type place struct {
	Service
	host, files host.Host // files is limited to the folders
	api         *url.URL
}

type server struct {
	hello       Hello
	places      map[string]*place
	crowdsec    *http.Client
	logs, files chan struct{} // one entry for each that is open
}

// Handler answers the manager's requests, within p. version is that of this program.
//
// docker and local reach the services that are in each. Either may be nil, then its services can't be
// reached. To touch files in containers, docker needs the method Within of docker.Client. Files of this
// machine are always reached through a host of our own for each service, so local needs no folders.
//
// p is taken as it is: LoadPolicy is what refuses a dangerous one.
func Handler(version string, p Policy, docker, local host.Host) http.Handler {
	s := &server{
		hello:    Hello{Version: version, System: runtime.GOOS + "/" + runtime.GOARCH, Policy: p},
		places:   map[string]*place{},
		crowdsec: crowdsecClient(),
		logs:     make(chan struct{}, maxLogs), files: make(chan struct{}, maxFiles),
	}
	for _, service := range p.Services {
		s.places[service.Name] = newPlace(service, docker, local)
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /hello", answer(HelloTime, s.sayHello))
	m.HandleFunc("POST /exec/{service}", answer(ExecTime, s.at(s.exec)))
	m.HandleFunc("GET /file/{service}", answer(FileTime, s.at(s.readFile)))
	m.HandleFunc("PUT /file/{service}", answer(FileTime, s.at(s.writeFile)))
	m.HandleFunc("POST /service/{service}/{action}", answer(ServiceTime, s.at(s.service)))
	m.HandleFunc("GET /logs/{service}", func(w http.ResponseWriter, r *http.Request) {
		limit := StreamTime
		if follows(r) {
			limit = 0 // it ends when the reader goes
		}
		answer(limit, s.at(s.log))(w, r)
	})
	m.HandleFunc("GET /bans/{service}", answer(StreamTime, s.at(s.bans)))
	return m
}

func newPlace(s Service, docker, system host.Host) *place {
	p := &place{Service: s, host: docker}
	if s.In == InSystem {
		p.host = system
		if own, err := local.New(s.Folders...); err == nil {
			p.files = own
		}
	} else if limited, ok := docker.(interface{ Within(...string) host.Host }); ok {
		p.files = limited.Within(s.Folders...)
	}
	if s.API != "" {
		p.api, _ = apiAddress(s.API) // without one, no bans
	}
	return p
}

// operation does one thing and says how it ended. Its output goes to a while it runs.
type operation func(ctx context.Context, r *http.Request, a *link.Answer) (link.Result, error)

// answer runs op for at most limit. All ends, also refusals, are said in the body, see link.Answer.
func answer(limit time.Duration, op operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if limit > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, limit)
			defer cancel()
			// ctx can't interrupt a Read or Write that waits for a manager that has stopped moving.
			c := http.NewResponseController(w)
			end := time.Now().Add(limit + grace)
			if err := errors.Join(c.SetReadDeadline(end), c.SetWriteDeadline(end)); err != nil {
				http.Error(w, "this connection knows no time limit", http.StatusInternalServerError)
				return
			}
		}
		a := link.NewAnswer(w)
		result, err := op(ctx, r, a)
		if err != nil {
			result = link.Failed(err)
		}
		_ = a.End(result) // fails only when the manager has gone
	}
}

// at looks up the service that a request is about.
func (s *server) at(op func(context.Context, *http.Request, *link.Answer, *place) (link.Result, error)) operation {
	return func(ctx context.Context, r *http.Request, a *link.Answer) (link.Result, error) {
		name := r.PathValue("service")
		p := s.places[name]
		if p == nil {
			return link.Result{}, fmt.Errorf("service %q: %w", name, host.ErrNotAllowed)
		}
		if p.host == nil {
			return link.Result{}, fmt.Errorf("service %q is in %q, which this helper can't reach", name, p.In)
		}
		return op(ctx, r, a, p)
	}
}

func (s *server) sayHello(_ context.Context, _ *http.Request, a *link.Answer) (link.Result, error) {
	return link.Result{}, json.NewEncoder(a.Output()).Encode(s.hello)
}

func (s *server) service(ctx context.Context, r *http.Request, _ *link.Answer, p *place) (link.Result, error) {
	action := host.Action(r.PathValue("action"))
	switch action {
	case host.ActionStatus:
	case host.ActionReload, host.ActionRestart:
		if !p.Restart {
			return link.Result{}, fmt.Errorf("%s of service %q: %w", action, p.Name, host.ErrNotAllowed)
		}
	default:
		return link.Result{}, fmt.Errorf("unknown action %q", action)
	}
	status, err := p.host.Service(ctx, p.target(), action)
	return link.Result{Status: &status}, err
}

func follows(r *http.Request) bool { return r.URL.Query().Get("follow") == "true" }

func (s *server) log(ctx context.Context, r *http.Request, a *link.Answer, p *place) (link.Result, error) {
	var since time.Time
	if text := r.URL.Query().Get("since"); text != "" {
		var err error
		if since, err = time.Parse(time.RFC3339Nano, text); err != nil {
			return link.Result{}, errors.New("since when is not a time")
		}
	}
	select {
	case s.logs <- struct{}{}:
		defer func() { <-s.logs }()
	default:
		return link.Result{}, fmt.Errorf("%d logs are open already; close one first", maxLogs)
	}
	log, err := p.host.Logs(ctx, p.target(), since, follows(r))
	if err != nil {
		return link.Result{}, err
	}
	defer func() { _ = log.Close() }()
	if err := a.Begin(); err != nil {
		return link.Result{}, err
	}
	_, err = io.Copy(a.Output(), log)
	return link.Result{}, err
}
