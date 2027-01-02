package httpapi

import (
	"context"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// offlineAfter is how long a site may go without a noted contact before it counts as offline. A worker that
// can only list with cscli asks 5 minutes after the last answer ended. First it may try the stream, which
// can take 10 minutes to fail, and another 11 when CrowdSec refused our key and a new one is made. Then the
// list may take 10 minutes. A contact is noted at most once a minute, in whole seconds.
const offlineAfter = 38 * time.Minute

// Build says which build this is.
type Build struct {
	Version, Commit string
	BuiltAt         time.Time // when the code was committed; zero if the build does not say
}

// ReadBuild takes the version from override, set by the release build, or else from info. info may be nil.
func ReadBuild(override string, info *debug.BuildInfo) Build {
	b := Build{Version: override, Commit: "unknown"}
	if info != nil {
		if b.Version == "" {
			b.Version = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				b.Commit = s.Value
			case "vcs.time":
				b.BuiltAt, _ = time.Parse(time.RFC3339, s.Value) // a time it can't read stays unknown
			}
		}
	}
	if b.Version == "" {
		b.Version = "(devel)"
	}
	return b
}

// System answers what is about the manager itself and about all sites.
type System struct {
	Build Build
	Sites interface {
		Sites(ctx context.Context) ([]store.Site, error)
	}
	// State is what the ban worker of a site last told. false when it has told nothing yet.
	State func(slug string) (banwatch.State, bool)
	// Started is when the workers started. A contact noted before it is from an earlier run, and says
	// nothing about now.
	Started time.Time
	Now     func() time.Time
}

// GetVersion says which build this is.
func (s *System) GetVersion(context.Context, v1.GetVersionRequestObject) (v1.GetVersionResponseObject, error) {
	out := v1.GetVersion200JSONResponse{Version: s.Build.Version, Commit: s.Build.Commit}
	if !s.Build.BuiltAt.IsZero() {
		out.BuiltAt = &s.Build.BuiltAt
	}
	return out, nil
}

// GetCapabilities lists every site with what it can do. A site that is offline is listed like the others.
func (s *System) GetCapabilities(ctx context.Context, _ v1.GetCapabilitiesRequestObject) (v1.GetCapabilitiesResponseObject, error) {
	sites, err := s.Sites.Sites(ctx)
	if err != nil {
		return nil, failBecause(http.StatusInternalServerError, Problem{
			Code: "database_failed", Message: "CrowdSec Manager could not read its own database.", Fix: "Its log says why.",
		}, err)
	}
	out := v1.GetCapabilities200JSONResponse{Sites: make([]v1.SiteCapabilities, 0, len(sites))}
	for _, site := range sites {
		out.Sites = append(out.Sites, v1.SiteCapabilities{
			Id:        site.Slug,
			Name:      site.Name,
			Online:    s.online(site),
			Setup:     v1.SiteCapabilitiesSetup(site.Setup),
			ReachedBy: v1.SiteCapabilitiesReachedBy(site.Reach),
			Proxies:   []v1.ProxyCapabilities{}, // none is known before the proxies are built
		})
	}
	return out, nil
}

// online: the site answered since the start and lately, and its CrowdSec still takes our key.
func (s *System) online(site store.Site) bool {
	state, known := s.State(site.Slug)
	// Contacts are stored in whole seconds.
	if !known || state == banwatch.StateStopped || site.Seen.IsZero() || site.Seen.Before(s.Started.Truncate(time.Second)) {
		return false
	}
	return s.Now().Sub(site.Seen) <= offlineAfter
}
