package helper_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// says is a helper that answers everything with text.
func says(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) }
}

func chunk(kind link.Kind, text string) string {
	return string([]byte{byte(kind), byte(len(text) >> 8), byte(len(text))}) + text
}

// A helper that was taken over must not be believed, nor bring the manager into trouble.
func TestHostileHelper(t *testing.T) {
	running := chunk(link.Ends, `{"status":{"Running":true,"Since":"2027-01-01T00:00:00Z"}}`)
	for name, h := range map[string]http.Handler{
		"nothing":             says(""),
		"a web page":          says("<html>"),
		"no end":              says(chunk(link.Begins, "") + chunk(link.Output, "text")),
		"impossible length":   says("\x02\xff\xff" + strings.Repeat("x", 1<<16)),
		"unknown kind":        says(chunk(9, "x")),
		"exit code 999":       says(chunk(link.Ends, `{"kind":"exit","code":999}`)),
		"end that is no JSON": says(chunk(link.Ends, `ok`)),
		"ends twice begun":    says(chunk(link.Begins, "") + chunk(link.Begins, "") + running),
		"another code":        http.NotFoundHandler(),
		"gives up":            http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }),
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := connect(t, h)
			for method, err := range each(t.Context(), helper.NewHost(c), "edge") {
				if err == nil {
					t.Errorf("%s was believed", method)
				}
			}
			if got, err := helper.Ask(t.Context(), c); err == nil {
				t.Errorf("hello was believed: %+v", got)
			}
		})
	}

	c, _ := connect(t, says(chunk(link.Ends, `{}`)))
	h := helper.NewHost(c)
	if s, err := h.Service(t.Context(), "edge", host.ActionStatus); err == nil {
		t.Errorf("no state was taken for %+v", s)
	}
	if log, err := h.Logs(t.Context(), "edge", time.Time{}, false); err == nil {
		t.Errorf("a log that never began: %v", log)
	}
	if got, err := helper.Ask(t.Context(), c); err == nil {
		t.Errorf("an empty hello: %+v", got)
	}
	c, _ = connect(t, says(chunk(link.Output, `{"version":"`+strings.Repeat("x", 200)+`"}`)+chunk(link.Ends, `{}`)))
	if got, err := helper.Ask(t.Context(), c); err == nil {
		t.Errorf("a long version: %+v", got)
	}
	if s, err := helper.NewHost(c).Service(t.Context(), "edge", host.ActionStatus); err == nil {
		t.Errorf("a text was taken for the state %+v", s)
	}
	c, _ = connect(t, says(chunk(link.Begins, "")+chunk(link.Errors, "x")+chunk(link.Ends, `{}`)))
	if log, err := helper.NewHost(c).Logs(t.Context(), "edge", time.Time{}, false); err != nil {
		t.Error(err)
	} else if got, err := io.ReadAll(log); err == nil {
		t.Errorf("a log with the wrong kind of text: %q", got)
	}
}

// An answer without an end is cut where its limit is, and the helper hears that.
func TestEndlessAnswer(t *testing.T) {
	stopped := make(chan struct{}, 1)
	c, _ := connect(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer func() { stopped <- struct{}{} }()
		for part := chunk(link.Output, strings.Repeat("x", 32<<10)); ; {
			if _, err := io.WriteString(w, part); err != nil {
				return
			}
		}
	}))
	if got, err := helper.NewHost(c).ReadFile(t.Context(), "edge", "/f"); !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("read %d bytes, %v", len(got), err)
	}
	within(t, 5*time.Second, "the helper stops", stopped)
	if _, err := helper.Ask(t.Context(), c); !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("hello: %v", err)
	}
	within(t, 5*time.Second, "the helper stops", stopped)
	full := errors.New("full")
	if err := helper.NewHost(c).Exec(t.Context(), "edge", []string{"x"}, nil, failing{full}, nil); !errors.Is(err, full) {
		t.Errorf("exec: %v", err)
	}
	within(t, 5*time.Second, "the helper stops", stopped)
}

type failing struct{ err error }

func (f failing) Write([]byte) (int, error) { return 0, f.err }

// A helper that is alive but never answers holds nobody longer than the time for that request.
func TestHelperThatNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		c, _ := pair(t, a, b, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		h := helper.NewHost(c)
		for name, want := range map[string]struct {
			limit time.Duration
			call  func(ctx context.Context) error
		}{
			"exec":    {agent.ExecTime, func(ctx context.Context) error { return h.Exec(ctx, "edge", []string{"x"}, nil, nil, nil) }},
			"read":    {agent.FileTime, func(ctx context.Context) error { _, err := h.ReadFile(ctx, "edge", "/f"); return err }},
			"write":   {agent.FileTime, func(ctx context.Context) error { return h.WriteFile(ctx, "edge", "/f", nil, 0o600, nil) }},
			"service": {agent.ServiceTime, func(ctx context.Context) error { _, err := h.Service(ctx, "edge", host.ActionReload); return err }},
			"log":     {agent.StreamTime, func(ctx context.Context) error { _, err := h.Logs(ctx, "edge", time.Time{}, false); return err }},
			"follow":  {time.Minute, func(ctx context.Context) error { _, err := h.Logs(ctx, "edge", time.Time{}, true); return err }},
			"hello":   {agent.HelloTime, func(ctx context.Context) error { _, err := helper.Ask(ctx, c); return err }},
		} {
			start := time.Now()
			err := want.call(t.Context())
			if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took < want.limit || took > want.limit+time.Minute {
				t.Errorf("%s: after %v: %v", name, took, err)
			}
			// The caller's own limit counts when it is shorter.
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			start = time.Now()
			if err := want.call(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
				t.Errorf("%s with its own limit: after %v: %v", name, time.Since(start), err)
			}
			cancel()
		}
		_ = c.Close()
	})
}

// A followed log goes on once it has begun.
func TestFollowedLogHasNoTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		c, _ := pair(t, a, b, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			out := link.NewAnswer(w)
			_ = out.Begin()
			<-time.After(time.Hour)
			_, _ = io.WriteString(out.Output(), "late")
			_ = out.End(link.Result{})
		}))
		log, err := helper.NewHost(c).Logs(t.Context(), "edge", time.Time{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(log); err != nil || string(got) != "late" {
			t.Errorf("got %q, %v", got, err)
		}
		_ = log.Close()
		_ = c.Close()
	})
}
