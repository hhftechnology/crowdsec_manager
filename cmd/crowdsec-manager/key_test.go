package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

func TestNewKeyWhenCrowdSecIsSetUpAgain(t *testing.T) {
	for _, tt := range []struct {
		name, list string
		gone       bool
		keys       int
	}{{"gone", "[]", true, 2}, {"still there", `[{"name":"crowdsec-manager"}]`, false, 1}, {"unclear", "", false, 1}} {
		t.Run(tt.name, func(t *testing.T) {
			keys := 0
			exec := execFunc(func(argv []string, stdout io.Writer) error {
				out := fakeCscli(argv, "v1.8.3")
				switch strings.Join(argv[1:min(3, len(argv))], " ") {
				case "bouncers add":
					keys++
				case "bouncers list":
					out = tt.list
				}
				_, err := io.WriteString(stdout, out)
				return err
			})
			address, err := url.Parse(fakeLAPI(t, `{"new":[],"deleted":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			c := &connection{cscli: crowdsec.NewCscli(exec, time.Minute), address: address, client: &http.Client{Transport: privateTransport()}, log: slog.New(slog.DiscardHandler)}
			if err := c.pull(t.Context(), nobody{}); err != nil {
				t.Fatal(err)
			}
			gone, err := c.keyGone(t.Context())
			if gone != tt.gone || (err != nil) != (tt.list == "") {
				t.Errorf("gone %v, error %v", gone, err)
			}
			if err := c.pull(t.Context(), nobody{}); err != nil || keys != tt.keys {
				t.Errorf("%d keys, error %v", keys, err)
			}
		})
	}
}
