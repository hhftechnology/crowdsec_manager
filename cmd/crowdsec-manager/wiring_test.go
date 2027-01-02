package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// CrowdSec was set up again right after it gave us a key.
func TestServeMakesANewKey(t *testing.T) {
	engine := newFakeDocker(t)
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"new":[],"deleted":[]}`)
	}))
	defer srv.Close()
	logs := serveUntil(t, "site is", "CSM_DATA="+t.TempDir(), "CSM_CROWDSEC_CONTAINER=crowdsec", "CSM_CROWDSEC_URL="+srv.URL, "CSM_DOCKER=unix://"+engine.socket)
	if !strings.Contains(logs, "making a new one") || !strings.Contains(logs, "site is followed") {
		t.Errorf("log: %s", logs)
	}
}

// slowParts gives a part every 50 s, which is less than the minute that counts as silence.
type slowParts []string

func (p *slowParts) Read(b []byte) (int, error) {
	if len(*p) == 0 {
		return 0, io.EOF
	}
	time.Sleep(50 * time.Second)
	n := copy(b, (*p)[0])
	*p = (*p)[1:]
	return n, nil
}

// An answer that comes slowly, with no whole ban for minutes, is not silence.
func TestSlowAnswersAreHeard(t *testing.T) {
	api := slowParts{`{"new":[`, `{"id":1,"duration":"4h",`, `"origin":"cscli","scenario":"manual",`, `"scope":"Ip","type":"ban","value":"192.0.2.7"}`, `],"deleted":[]}`}
	list := slowParts{"id,source,ip,reason,action,", "country,as,events_count,", "expiration,simulated,alert_id\n", "1,cscli,Ip:192.0.2.7,manual,", "ban,,,1,3h59m59s,false,1\n"}
	for name, reached := range map[string]bool{"stream": true, "cscli": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				db, err := store.Open(t.Context(), t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				site, err := siteFor(t.Context(), db, "crowdsec")
				if err != nil {
					t.Fatal(err)
				}
				commands := execFunc(func(argv []string, stdout io.Writer) error {
					if argv[1] == "decisions" {
						_, err := io.Copy(stdout, &list)
						return err
					}
					_, err := io.WriteString(stdout, fakeCscli(argv, "v1.8.3"))
					return err
				})
				w := newWorker(site, db, slog.New(slog.DiscardHandler), commands, &url.URL{Scheme: "http", Host: "crowdsec:8080"}, answers(func() (*http.Response, error) {
					if !reached {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(&api)}, nil
				}))
				good, problems := make(chan banwatch.Change, 1), []string(nil)
				w.Notify = func(c banwatch.Change) {
					if c.Added > 0 {
						good <- c
					}
					problems = append(problems, c.Problem)
				}
				ctx, cancel := context.WithCancel(t.Context())
				stopped := make(chan struct{})
				go func() { defer close(stopped); w.Run(ctx) }()
				select {
				case <-good:
				case <-time.After(5 * time.Minute):
					t.Error("no bans after 5 minutes")
				}
				cancel()
				<-stopped
				if all := strings.Join(problems, "\n"); strings.Contains(all, "silent") {
					t.Errorf("problems: %s", all)
				}
			})
		})
	}
}

type answers func() (*http.Response, error)

func (f answers) RoundTrip(*http.Request) (*http.Response, error) { return f() }
