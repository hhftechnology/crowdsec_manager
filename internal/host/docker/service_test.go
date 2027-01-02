package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestService(t *testing.T) {
	e := newEngine(t)
	started := time.Date(2027, 1, 1, 10, 0, 0, 5, time.UTC)
	running := true
	e.HandleFunc("GET /v1.44/containers/crowdsec/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Id":"crowdsec","Name":"/crowdsec","State":{"Running":%v,"StartedAt":%q}}`, running, started.Format(time.RFC3339Nano))
	})
	e.HandleFunc("POST /v1.44/containers/crowdsec/kill", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	e.HandleFunc("POST /v1.44/containers/crowdsec/restart", func(w http.ResponseWriter, _ *http.Request) {
		started = started.Add(time.Hour)
		w.WriteHeader(204)
	})
	c := serve(t, e)
	for _, tt := range []struct {
		action host.Action
		call   string
	}{
		{host.ActionStatus, ""},
		{host.ActionReload, "POST /v1.44/containers/crowdsec/kill?signal=SIGHUP"},
		{host.ActionRestart, "POST /v1.44/containers/crowdsec/restart"},
	} {
		before := len(e.seen())
		got, err := c.Service(t.Context(), "crowdsec", tt.action)
		if err != nil || !got.Running || !got.Since.Equal(started) {
			t.Errorf("%s: %+v, %v", tt.action, got, err)
		}
		look := "GET /v1.44/containers/crowdsec/json"
		want := []string{look, tt.call, look}
		if tt.call == "" {
			want = want[:1]
		}
		if calls := e.seen()[before:]; !slices.Equal(calls, want) {
			t.Errorf("%s: called %q", tt.action, calls)
		}
	}
	running = false
	if got, err := c.Service(t.Context(), "crowdsec", host.ActionStatus); err != nil || got.Running {
		t.Errorf("stopped: %+v, %v", got, err)
	}
	before := len(e.seen())
	if _, err := c.Service(t.Context(), "crowdsec", "remove"); err == nil || len(e.seen()) != before {
		t.Errorf("unknown action: %v", err)
	}
}

func TestServiceRefused(t *testing.T) {
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/kill") {
			refuse(w, 409, "container is not running")
			return
		}
		if strings.Contains(r.URL.Path, "/gone/") {
			refuse(w, 404, "No such container")
			return
		}
		_, _ = io.WriteString(w, `{"Id":"1","Name":"/x"}`)
	}))
	if _, err := c.Service(t.Context(), "x", host.ActionReload); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Errorf("reload: %v", err)
	}
	if _, err := c.Service(t.Context(), "gone", host.ActionStatus); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("status: %v", err)
	}
}

func logEngine(t *testing.T, contentType string, write func(io.Writer), ask *string) http.Handler {
	e := newEngine(t)
	e.add("crowdsec", "1", nil)
	e.HandleFunc("GET /v1.44/containers/1/logs", func(w http.ResponseWriter, r *http.Request) {
		if ask != nil {
			*ask = r.URL.RawQuery
		}
		w.Header().Set("Content-Type", contentType)
		write(w)
		_ = http.NewResponseController(w).Flush()
		if r.URL.Query().Get("follow") == "1" {
			<-r.Context().Done()
		}
	})
	return e
}

const framed = "application/vnd.docker.multiplexed-stream"

func TestLogs(t *testing.T) {
	var p proc
	both := func(w io.Writer) {
		for _, f := range [][]byte{p.frame(1, "one\n"), p.frame(2, ""), p.frame(2, "two\n"), p.frame(1, "three\n")} {
			_, _ = w.Write(f)
		}
	}
	raw := func(w io.Writer) { _, _ = io.WriteString(w, "one\ntwo\nthree\n") }
	for name, h := range map[string]func(*string) http.Handler{
		"frames": func(ask *string) http.Handler { return logEngine(t, framed, both, ask) },
		"tty":    func(ask *string) http.Handler { return logEngine(t, "application/vnd.docker.raw-stream", raw, ask) },
	} {
		for since, want := range map[time.Time]string{
			{}:                       "stderr=1&stdout=1",
			time.Unix(1700000000, 5): "since=1700000000.000000005&stderr=1&stdout=1",
		} {
			var ask string
			r, err := serve(t, h(&ask)).Logs(t.Context(), "crowdsec", since, false)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || string(got) != "one\ntwo\nthree\n" || ask != want {
				t.Errorf("%s: %q, %v, asked %q", name, got, err, ask)
			}
			_ = r.Close()
		}
	}
}

func TestLogsBroken(t *testing.T) {
	for name, text := range map[string]string{"header": "\x01\x00", "text": "\x01\x00\x00\x00\x00\x00\x00\x09abc", "no frame": "plain text"} {
		h := logEngine(t, framed, func(w io.Writer) { _, _ = io.WriteString(w, text) }, nil)
		r, err := serve(t, h).Logs(t.Context(), "crowdsec", time.Time{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); err == nil {
			t.Errorf("cut in the %s: %q and no error", name, got)
		}
		_ = r.Close()
	}
	if _, err := serve(t, newEngine(t)).Logs(t.Context(), "gone", time.Time{}, false); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("missing container: %v", err)
	}
}

// Following ends with Close or with the context, and synctest sees any goroutine that stays.
func TestLogsFollowEnds(t *testing.T) {
	for _, how := range []string{"close", "cancel"} {
		synctest.Test(t, func(t *testing.T) {
			var p proc
			h := logEngine(t, framed, func(w io.Writer) { _, _ = w.Write(p.frame(1, "line\n")) }, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r, err := inMemory(t, h).Logs(ctx, "crowdsec", time.Time{}, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(r, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			ended := make(chan error)
			go func() { _, err := r.Read(make([]byte, 1)); ended <- err }()
			synctest.Wait()
			if how == "close" {
				_ = r.Close()
			} else {
				cancel()
			}
			if err := <-ended; err == nil {
				t.Errorf("%s: the reader goes on", how)
			}
			_ = r.Close()
		})
	}
}
