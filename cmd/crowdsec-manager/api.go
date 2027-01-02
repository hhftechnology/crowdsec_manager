package main

import (
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	"github.com/hhftechnology/crowdsec-manager/internal/httpapi"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// signedOut is who asks until accounts are built: nobody is signed in.
func signedOut(*http.Request) (httpapi.Person, bool) { return httpapi.Person{}, false }

// theAPI serves the API about db's sites. Call it before the workers run, because it listens to what
// they tell, and it counts contacts from the moment it is called.
func theAPI(db *store.DB, workers []*banwatch.Worker, who httpapi.Who, log *slog.Logger) (http.Handler, error) {
	states := &siteStates{}
	for _, w := range workers {
		next := w.Notify
		w.Notify = func(c banwatch.Change) {
			states.note(c)
			if next != nil {
				next(c)
			}
		}
	}
	info, _ := debug.ReadBuildInfo()
	system := &httpapi.System{
		Build: httpapi.ReadBuild(version, info),
		Sites: db, State: states.state,
		Started: time.Now(), Now: time.Now,
	}
	return httpapi.New(&httpapi.Server{System: system}, who, log)
}

// siteStates keeps what each site's worker told last.
type siteStates struct {
	mu sync.Mutex
	of map[string]banwatch.State
}

func (s *siteStates) note(c banwatch.Change) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.of == nil {
		s.of = map[string]banwatch.State{}
	}
	s.of[c.Site] = c.State
}

// state is false while the site's worker has told nothing, and for a site without a worker.
func (s *siteStates) state(slug string) (banwatch.State, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.of[slug]
	return state, ok
}
