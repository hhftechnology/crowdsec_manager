package helper_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/agent"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/hosttest"
	"github.com/hhftechnology/crowdsec-manager/internal/host/local"
)

// tools are the commands of hosttest. A policy file can't allow them, so this one is made here.
func tools() []string {
	return []string{"cat", "chmod", "chown", "dd", "grep", "head", "ln", "ls", "mkdir", "mkfifo", "printf", "stat", "tail", "test", "true", "sh"}
}

func machine(t *testing.T) *local.Host {
	t.Helper()
	m, err := local.New()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestHelperBehavesLikeEveryHost(t *testing.T) {
	dir := t.TempDir()
	c, _ := connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{
		{Name: "edge", In: agent.InSystem, Commands: tools(), Folders: []string{dir}, Programs: true},
	}}, nil, machine(t)))
	hosttest.Run(t, helper.NewHost(c), "edge", dir)
}

// fakeHost fails everything with err, and counts what it was asked to do.
type fakeHost struct {
	err   error
	calls atomic.Int32
}

func (f *fakeHost) Exec(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error {
	f.calls.Add(1)
	return f.err
}

func (f *fakeHost) ReadFile(context.Context, string, string) ([]byte, error) {
	f.calls.Add(1)
	return nil, f.err
}

func (f *fakeHost) WriteFile(context.Context, string, string, []byte, fs.FileMode, *host.Sum) error {
	f.calls.Add(1)
	return f.err
}

func (f *fakeHost) Service(context.Context, string, host.Action) (host.Status, error) {
	f.calls.Add(1)
	return host.Status{Running: true, Since: time.Unix(5, 0)}, f.err
}

func (f *fakeHost) Logs(context.Context, string, time.Time, bool) (io.ReadCloser, error) {
	f.calls.Add(1)
	return io.NopCloser(iotest.ErrReader(io.EOF)), f.err
}

func (f *fakeHost) Within(...string) host.Host { return f }

// each calls every method of h once.
func each(ctx context.Context, h host.Host, target string) map[string]error {
	_, readErr := h.ReadFile(ctx, target, "/etc/crowdsec/f")
	_, statusErr := h.Service(ctx, target, host.ActionRestart)
	log, logErr := h.Logs(ctx, target, time.Time{}, false)
	if logErr == nil {
		_, logErr = io.ReadAll(log)
		_ = log.Close()
	}
	return map[string]error{
		"exec": h.Exec(ctx, target, []string{"cscli"}, nil, nil, nil), "read": readErr, "service": statusErr, "logs": logErr,
		"write": h.WriteFile(ctx, target, "/etc/crowdsec/f", []byte("x"), 0o600, nil),
	}
}

func boxed() agent.Policy {
	return agent.Policy{Services: []agent.Service{
		{Name: "edge", In: agent.InDocker, Commands: []string{"cscli"}, Folders: []string{"/etc/crowdsec"}, Restart: true},
	}}
}

func TestErrorsKeepTheirKind(t *testing.T) {
	fake := &fakeHost{}
	c, _ := connect(t, agent.Handler("v3", boxed(), fake, nil))
	h := helper.NewHost(c)
	kinds := []error{
		host.ErrNotFound, host.ErrTooLarge, host.ErrNotAllowed, host.ErrNotDurable, host.ErrChanged, context.Canceled, context.DeadlineExceeded,
	}
	for i, want := range kinds {
		fake.err = fmt.Errorf("what the host said: %w", want)
		for method, err := range each(t.Context(), h, "edge") {
			for j, kind := range kinds {
				if errors.Is(err, kind) != (i == j) {
					t.Errorf("%s: %v arrives as %v", method, want, err)
				}
			}
			if !strings.Contains(err.Error(), "what the host said") {
				t.Errorf("%s: the reason is lost: %v", method, err)
			}
		}
	}
	fake.err = errors.New("disk gone")
	for method, err := range each(t.Context(), h, "edge") {
		if err == nil || !strings.Contains(err.Error(), "disk gone") {
			t.Errorf("%s: err = %v", method, err)
		}
	}
	fake.err = nil
	for method, err := range each(t.Context(), h, "edge") {
		if err != nil {
			t.Errorf("%s: err = %v", method, err)
		}
	}
	if s, err := h.Service(t.Context(), "edge", host.ActionStatus); err != nil || !s.Running || !s.Since.Equal(time.Unix(5, 0)) {
		t.Errorf("status = %+v, %v", s, err)
	}
}

func TestNotInTheFile(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "mine")
	outside := filepath.Join(top, "secret")
	if err := errors.Join(os.Mkdir(dir, 0o700), os.WriteFile(outside, []byte("secret"), 0o600), os.Symlink(outside, dir+"/link")); err != nil {
		t.Fatal(err)
	}
	fake := &fakeHost{}
	c, _ := connect(t, agent.Handler("v3", agent.Policy{Services: []agent.Service{
		{Name: "edge", In: agent.InSystem, Commands: []string{"cscli"}, Folders: []string{dir}},
	}}, fake, fake))
	h := helper.NewHost(c)
	for _, target := range []string{"other", "", ".", "..", "edge/../edge", "edge?x", "../exec/edge", strings.Repeat("x", 1<<20)} {
		for method, err := range each(t.Context(), h, target) {
			if !errors.Is(err, host.ErrNotAllowed) {
				t.Errorf("service %.20q, %s: err = %v", target, method, err)
			}
		}
	}
	for what, err := range map[string]error{
		"sh":      h.Exec(t.Context(), "edge", []string{"sh", "-c", "id"}, strings.NewReader("x"), nil, nil),
		"program": h.WriteFile(t.Context(), "edge", dir+"/f", nil, 0o755, nil),
	} {
		if !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: err = %v", what, err)
		}
	}
	if _, err := h.Service(t.Context(), "edge", host.ActionRestart); !errors.Is(err, host.ErrNotAllowed) {
		t.Errorf("restart: err = %v", err)
	}
	if _, err := h.Service(t.Context(), "edge", "../status"); err == nil {
		t.Error("an unknown action was accepted")
	}
	for _, path := range []string{outside, dir + "/link", dir + "/../secret", "secret", "", dir + strings.Repeat("/x", 1<<20)} {
		if got, err := h.ReadFile(t.Context(), "edge", path); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("read %.40q = %q, %v", path, got, err)
		}
		if err := h.WriteFile(t.Context(), "edge", path, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("write %.40q: %v", path, err)
		}
	}
	if n := fake.calls.Load(); n != 0 {
		t.Errorf("the host was asked %d times", n)
	}
	if text, err := os.ReadFile(outside); err != nil || string(text) != "secret" {
		t.Errorf("the file outside holds %q, %v", text, err)
	}
	for name, argv := range map[string][]string{"no command": nil, "zero byte": {"cscli", "\x00"}, "too long": {"cscli", strings.Repeat("x", 1<<20)}} {
		if err := h.Exec(t.Context(), "edge", argv, nil, nil, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAsk(t *testing.T) {
	c, _ := connect(t, agent.Handler("v3.2", boxed(), nil, nil))
	got, err := helper.Ask(t.Context(), c)
	if err != nil || got.Version != "v3.2" || got.System == "" || len(got.Policy.Services) != 1 || got.Policy.Services[0].Name != "edge" {
		t.Errorf("hello = %+v, %v", got, err)
	}
}
