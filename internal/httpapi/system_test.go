package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

func getCapabilities(t *testing.T, s *System) (int, v1.Capabilities, string) {
	t.Helper()
	h := newTest(t, &Server{System: s}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/capabilities", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	var c v1.Capabilities
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, c, w.Body.String()
}

func TestCapabilitiesNameOfflineSite(t *testing.T) {
	code, c, body := getCapabilities(t, twoSites())
	want := []v1.SiteCapabilities{
		{Id: "harbor", Name: "Harbor", Online: true, Setup: "pangolin", ReachedBy: "docker", Proxies: []v1.ProxyCapabilities{}},
		{Id: "office", Name: "Office", Online: false, Setup: "standalone", ReachedBy: "helper", Proxies: []v1.ProxyCapabilities{}},
	}
	if code != 200 || len(c.Sites) != 2 {
		t.Fatalf("%d %s", code, body)
	}
	for i := range want {
		g, w := c.Sites[i], want[i]
		if g.Id != w.Id || g.Name != w.Name || g.Online != w.Online || g.Setup != w.Setup || g.ReachedBy != w.ReachedBy || g.Proxies == nil {
			t.Errorf("site %d: %+v, want %+v", i, g, w)
		}
	}
	if !strings.Contains(body, `"proxies":[]`) {
		t.Errorf("an empty list is not []: %s", body)
	}
}

func TestWhenASiteIsOnline(t *testing.T) {
	for name, tc := range map[string]struct {
		state   banwatch.State
		known   bool
		seen    time.Duration // ago; 0 means never
		online  bool
		started time.Duration // ago; 0 means an hour
	}{
		"following, just seen":          {banwatch.StateFollowing, true, 10 * time.Second, true, 0},
		"fallback, lists every 5 min":   {banwatch.StateFallback, true, 9 * time.Minute, true, 0},
		"one failure after a contact":   {banwatch.StateFull, true, 40 * time.Second, true, 0},
		"nothing for 38 minutes":        {banwatch.StateFallback, true, 38*time.Minute + time.Second, false, 0},
		"a stream try and a long list":  {banwatch.StateFallback, true, 27 * time.Minute, true, 0},
		"and a new key on top":          {banwatch.StateFallback, true, 38 * time.Minute, true, 0},
		"CrowdSec refuses our key":      {banwatch.StateStopped, true, 10 * time.Second, false, 0},
		"no worker told anything yet":   {"", false, 10 * time.Second, false, 0},
		"never reached":                 {banwatch.StateFull, true, 0, false, 0},
		"seen in the future, by clock":  {banwatch.StateFollowing, true, -time.Minute, true, 0},
		"seen only before the restart":  {banwatch.StateFull, true, 3 * time.Minute, false, 2 * time.Minute},
		"seen in the second it started": {banwatch.StateFollowing, true, 2 * time.Minute, true, 2*time.Minute - 300*time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			s := twoSites()
			site := store.Site{ID: 1, Slug: "harbor", Name: "Harbor", Setup: "pangolin", Reach: "docker"}
			if tc.seen != 0 {
				site.Seen = now.Add(-tc.seen)
			}
			s.Sites = fakeSites{sites: []store.Site{site}}
			s.State = func(string) (banwatch.State, bool) { return tc.state, tc.known }
			s.Started = now.Add(-time.Hour)
			if tc.started != 0 {
				s.Started = now.Add(-tc.started)
			}
			if _, c, body := getCapabilities(t, s); len(c.Sites) != 1 || c.Sites[0].Online != tc.online {
				t.Errorf("%s", body)
			}
		})
	}
}

func TestCapabilitiesWithoutSites(t *testing.T) {
	s := twoSites()
	s.Sites = fakeSites{}
	if code, _, body := getCapabilities(t, s); code != 200 || body != `{"sites":[]}`+"\n" {
		t.Errorf("%d %s", code, body)
	}
}

func TestCapabilitiesWhenTheDatabaseFails(t *testing.T) {
	s := twoSites()
	s.Sites = fakeSites{err: errors.New("disk I/O error in /data/csm.db")}
	if code, _, body := getCapabilities(t, s); code != 500 || !strings.Contains(body, `"database_failed"`) || strings.Contains(body, "/data") {
		t.Errorf("%d %s", code, body)
	}
}

func TestVersion(t *testing.T) {
	h := newTest(t, &Server{System: twoSites()}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "viewer")
	w := send(h, r)
	if w.Code != 200 || w.Body.String() != `{"built_at":"2027-01-02T08:00:00Z","commit":"abc123","version":"3.0.0"}`+"\n" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestVersionWithoutBuildTime(t *testing.T) {
	s := twoSites()
	s.Build.BuiltAt = time.Time{}
	h := newTest(t, &Server{System: s}, nil)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/system/version", nil)
	r.Header.Set("X-Test-Role", "viewer")
	if w := send(h, r); w.Code != 200 || w.Body.String() != `{"commit":"abc123","version":"3.0.0"}`+"\n" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
