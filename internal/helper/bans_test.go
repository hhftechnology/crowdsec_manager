package helper_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/helper"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// counting counts bans instead of keeping them, and looks at the memory in use.
type counting struct {
	bans, commits int
	full          []bool
	most          int64
	each          func(n int)
}

func (c *counting) Begin(_ context.Context, full bool) error {
	c.bans, c.full = 0, append(c.full, full)
	return nil
}

func (c *counting) Upsert(context.Context, crowdsec.Decision) error {
	if c.bans++; c.bans%10_000 == 0 {
		c.most = max(c.most, heap())
	}
	if c.each != nil {
		c.each(c.bans)
	}
	return nil
}
func (c *counting) Delete(context.Context, int64) error           { return nil }
func (c *counting) Skip(context.Context, *crowdsec.DecisionError) {}
func (c *counting) Commit(context.Context) error                  { c.commits++; return nil }

const manyBans = 100_000

func writeBans(w io.Writer) {
	b := bufio.NewWriter(w)
	_, _ = io.WriteString(b, `{"new":[`)
	for i := range manyBans {
		if i > 0 {
			_ = b.WriteByte(',')
		}
		_, _ = fmt.Fprintf(b, `{"duration":"4h0m0s","id":%d,"origin":"CAPI","scenario":"http:scan","scope":"Ip","type":"ban","value":"10.%d.%d.%d"}`,
			i+1, i>>16, i>>8&255, i&255)
	}
	_, _ = io.WriteString(b, `],"deleted":null}`)
	_ = b.Flush()
}

// banStream is an ordinary Stream whose CrowdSec is h, behind a helper.
func banStream(t *testing.T, h http.HandlerFunc) (*crowdsec.Stream, *wire, *http.ClientConn) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	p := boxed()
	p.Services[0].API = srv.URL
	c, w := connect(t, agent.Handler("v3", p, &fakeHost{}, nil))
	return &crowdsec.Stream{Base: &url.URL{Scheme: "http", Host: "crowdsec"}, Key: "the-key", Client: helper.BanClient(c, "edge")}, w, c
}

func TestBanStreamThroughHelper(t *testing.T) {
	var asked []string
	s, _, _ := banStream(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("X-Api-Key")+" "+r.URL.Query().Get("startup"))
		if len(asked) > 1 {
			_, _ = io.WriteString(w, `{"new":null,"deleted":null}`)
			return
		}
		writeBans(w)
	})
	sink := &counting{}
	before := heap()
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	t.Logf("both ends and CrowdSec together use at most %.1f MB more", float64(sink.most-before)/(1<<20))
	if sink.bans != manyBans || sink.commits != 1 || sink.most-before > 15<<20 {
		t.Errorf("%d bans, %d commits, %d MB", sink.bans, sink.commits, (sink.most-before)>>20)
	}
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != "the-key true" || asked[1] != "the-key " || sink.full[1] {
		t.Errorf("asked %q, full %v", asked, sink.full)
	}
}

// Half a list would take away every ban in the other half.
func TestHalfABanListIsNone(t *testing.T) {
	s, w, _ := banStream(t, func(w http.ResponseWriter, _ *http.Request) { writeBans(w) })
	sink := &counting{each: func(n int) {
		if n == manyBans/4 {
			_ = w.Conn.Close()
		}
	}}
	if err := s.Pull(t.Context(), sink); err == nil || sink.commits != 0 {
		t.Errorf("the line broke after %d bans: %v, %d commits", sink.bans, err, sink.commits)
	}
	// This text looks whole. Only the helper knows that CrowdSec did not end it well.
	s, _, _ = banStream(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"new":[],"deleted":[]}`)
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	})
	if err := s.Pull(t.Context(), sink); err == nil || sink.commits != 0 {
		t.Errorf("CrowdSec broke off: %v, %d commits", err, sink.commits)
	}
}

func TestBanStreamRefused(t *testing.T) {
	s, _, c := banStream(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	if se, ok := errors.AsType[*crowdsec.StatusError](s.Pull(t.Context(), &counting{})); !ok || !se.Permanent() {
		t.Error("CrowdSec's refusal of the key is lost")
	}
	// The helper's own refusal must not look like a wrong key, which would stop the site for good.
	s.Client = helper.BanClient(c, "other")
	err := s.Pull(t.Context(), &counting{})
	if _, ok := errors.AsType[*crowdsec.StatusError](err); ok || !errors.Is(err, host.ErrNotAllowed) || strings.Contains(err.Error(), "the-key") {
		t.Errorf("a service that the helper does not know: %v", err)
	}
	s.Client, s.Key = helper.BanClient(c, "edge"), strings.Repeat("k", 1<<20)
	if err := s.Pull(t.Context(), &counting{}); err == nil {
		t.Error("a key of 1 MB was sent")
	}
	for _, r := range []struct{ method, address string }{{"GET", "http://crowdsec/v1/alerts"}, {"POST", "http://crowdsec/v1/decisions/stream"}} {
		q, err := http.NewRequestWithContext(t.Context(), r.method, r.address, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		if res, err := helper.BanClient(c, "edge").Do(q); err == nil {
			_ = res.Body.Close()
			t.Errorf("%s %s was sent", r.method, r.address)
		}
	}
}
