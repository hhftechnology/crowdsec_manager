package agent

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTimeLimits(t *testing.T) {
	hangs := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	box := &fakeHost{
		exec: func(ctx context.Context, _ io.Reader, _, _ io.Writer) error { return hangs(ctx) },
		logs: func(ctx context.Context) (io.ReadCloser, error) { return nil, hangs(ctx) },
	}
	h := Handler("v3", edge(), box, nil)
	synctest.Test(t, func(t *testing.T) {
		for path, limit := range map[string]time.Duration{"POST /exec/edge": ExecTime, "GET /logs/edge": StreamTime} {
			start := time.Now()
			method, path, _ := strings.Cut(path, " ")
			got := ask(t, h, method, path, command(t, "cscli"))
			if took := time.Since(start); !errors.Is(got.result.Err(), context.DeadlineExceeded) || took != limit {
				t.Errorf("%s ended after %v: %+v", path, took, got)
			}
		}
	})
}

// Files are held whole, so only some at a time, and the others wait no longer than their own time.
func TestFilesWaitForTheirTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := Handler("v3", edge(), &fakeHost{}, nil)
		release := make(chan struct{})
		var wg sync.WaitGroup
		for range maxFiles {
			wg.Go(func() {
				r := httptest.NewRequestWithContext(t.Context(), "PUT", "/file/edge?path=/etc/crowdsec/f&mode=600", waits{release})
				r.ContentLength = 1
				h.ServeHTTP(stream{httptest.NewRecorder()}, r)
			})
		}
		synctest.Wait()
		start := time.Now()
		if got := ask(t, h, "GET", "/file/edge?path=/etc/crowdsec/f", ""); !errors.Is(got.result.Err(), context.DeadlineExceeded) || time.Since(start) != FileTime {
			t.Errorf("after %v: %+v", time.Since(start), got)
		}
		close(release)
		wg.Wait()
		if got := ask(t, h, "GET", "/file/edge?path=/etc/crowdsec/f", ""); got.result.Err() != nil {
			t.Errorf("when they are done: %+v", got)
		}
	})
}

type waits struct{ c chan struct{} }

func (w waits) Read([]byte) (int, error) { <-w.c; return 0, io.ErrUnexpectedEOF }

func TestEightLogsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var open sync.WaitGroup
		closed := make(chan struct{}, maxLogs)
		box := &fakeHost{logs: func(ctx context.Context) (io.ReadCloser, error) { return &endless{ctx, closed}, nil }}
		h := Handler("v3", edge(), box, nil)
		ctx, leave := context.WithCancel(t.Context())
		for range maxLogs {
			open.Go(func() {
				h.ServeHTTP(stream{httptest.NewRecorder()}, httptest.NewRequestWithContext(ctx, "GET", "/logs/edge?follow=true", nil))
			})
		}
		synctest.Wait()
		<-time.After(24 * time.Hour) // by the clock of this test: a followed log has no time limit
		if len(closed) != 0 {
			t.Error("a log ended by itself")
		}
		if got := ask(t, h, "GET", "/logs/proxy", ""); got.result.Err() == nil || !strings.Contains(got.result.Error, "8 logs") {
			t.Errorf("the ninth log: %+v", got)
		}
		leave()
		open.Wait()
		if len(closed) != maxLogs {
			t.Errorf("%d logs were closed", len(closed))
		}
		box.logs = nil
		if got := ask(t, h, "GET", "/logs/proxy", ""); got.result.Err() != nil {
			t.Errorf("after the others: %+v", got)
		}
	})
}

// endless is a log that only ends with ctx.
type endless struct {
	ctx    context.Context
	closed chan struct{}
}

func (e *endless) Read([]byte) (int, error) { <-e.ctx.Done(); return 0, e.ctx.Err() }
func (e *endless) Close() error             { e.closed <- struct{}{}; return nil }
