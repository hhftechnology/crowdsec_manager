//go:build integration

package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/core/allowlists"
)

// Run with: scripts/crowdsec-lab.sh <crowdsec root> run go test -tags integration ./internal/crowdsec
// Missing settings fail the test: a check that quietly does nothing is worse than none.

func env(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s is not set; start this test through scripts/crowdsec-lab.sh", k)
	}
	return v
}

func realCscli(t *testing.T) *Cscli {
	bin, conf := env(t, "LAB_CSCLI"), env(t, "LAB_CONFIG")
	return NewCscli(execFunc(func(ctx context.Context, a []string, in io.Reader, out, e io.Writer) error {
		return Local{}.Exec(ctx, slices.Concat([]string{bin, "-c", conf}, a[1:]), in, out, e)
	}), 30*time.Second)
}

func TestRealAllowlists(t *testing.T) {
	c := realCscli(t)
	a := Allowlists{Cscli: c, Now: time.Now}
	discard := func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }
	if err := c.Run(t.Context(), nil, discard, "allowlists", "create", "family", "-d", "Home"); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(time.Hour)
	if err := a.AddToAllowlist(t.Context(), "family", allowlists.Entry{Value: "192.0.2.200", Note: "--not-a-flag", Expires: &end}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := c.Run(t.Context(), nil, func(r io.Reader) error { _, err := out.ReadFrom(r); return err }, "allowlists", "inspect", "family", "-o", "json"); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !bytes.Contains(out.Bytes(), []byte("192.0.2.200")) || !bytes.Contains(out.Bytes(), []byte("--not-a-flag")) {
		t.Errorf("allowlist = %s", s)
	}
	if err := a.AddToAllowlist(t.Context(), "nobody", allowlists.Entry{Value: "192.0.2.1"}); !errors.Is(err, allowlists.ErrNotFound) {
		t.Errorf("unknown list: error = %v", err)
	}
}

func TestRealStream(t *testing.T) {
	c := realCscli(t)
	u, err := url.Parse(env(t, "LAB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	s, sink := &Stream{Base: u, Key: env(t, "LAB_KEY"), Client: http.DefaultClient}, &memSink{}
	discard := func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }
	has := func(ip string) bool {
		for _, d := range sink.live {
			if d.Value == ip {
				return true
			}
		}
		return false
	}
	step := func(want bool, args ...string) {
		t.Helper()
		if len(args) > 0 {
			if err := c.Run(t.Context(), nil, discard, args...); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
		if has("203.0.113.99") != want {
			t.Errorf("after %v: banned = %v, want %v", args, !want, want)
		}
	}
	step(false)
	step(true, "decisions", "add", "-i", "203.0.113.99", "-d", "1h")
	step(false, "decisions", "delete", "-i", "203.0.113.99")
}
