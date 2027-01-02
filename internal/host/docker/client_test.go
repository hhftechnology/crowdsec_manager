package docker

import (
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

var _ host.Host = (*Client)(nil)

func TestNewAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"unix:///var/run/docker.sock": true,
		"tcp://192.168.1.5:2375":      true,
		"tcp://docker-proxy:2375":     true,
		"tcp://[fd00::1]:2375":        true,
		"":                            false,
		"unix://":                     false,
		"unix://docker.sock":          false,
		"/var/run/docker.sock":        false,
		"http://192.168.1.5:2375":     false,
		"tcp://192.168.1.5":           false,
		"tcp://:2375":                 false,
		"tcp://192.168.1.5:0":         false,
		"tcp://192.168.1.5:2375/x":    false,
		"ssh://root@192.168.1.5":      false,
	} {
		if _, err := New(addr); (err == nil) != ok {
			t.Errorf("New(%q): error %v, want ok %v", addr, err, ok)
		}
	}
}

// The check runs on the address that is dialled, so a name can't get round it.
func TestOnlyPrivateAddresses(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:2375": true, "[::1]:2375": true, "10.1.2.3:2375": true, "172.16.0.1:2375": true,
		"192.168.1.5:2375": true, "[fd00::1]:2375": true, "100.64.0.1:2375": true, "100.127.255.254:2375": true,
		"[::ffff:10.0.0.1]:2375": true,
		"192.0.2.1:2375":         false, "8.8.8.8:2375": false, "[2001:db8::1]:2375": false,
		"[::ffff:8.8.8.8]:2375": false, "0.0.0.0:2375": false, "172.32.0.1:2375": false,
		"100.63.255.255:2375": false, "100.128.0.0:2375": false,
		// Link-local, and the addresses where clouds give out keys.
		"169.254.1.1:2375": false, "169.254.169.254:80": false, "[fe80::1%eth0]:2375": false,
		"100.100.100.200:80": false, "[::ffff:100.100.100.200]:80": false, "[fd00:ec2::254]:80": false, "[fd20:ce::254]:80": false, "[fd00:ec2::254%lo]:80": false,
	} {
		err := onlyPrivate("tcp", addr, nil)
		if (err == nil) != ok {
			t.Errorf("%s: error %v, want ok %v", addr, err, ok)
		}
		if err != nil && !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v does not wrap ErrNotAllowed", addr, err)
		}
	}
	c, err := New("tcp://192.0.2.1:2375")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(t.Context()); !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "192.0.2.1") {
		t.Fatalf("a public address gave %v", err)
	}
}

func TestListOverTCP(t *testing.T) {
	c := serveTCP(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "[]") }))
	if got, err := c.List(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("List: %v, %v", got, err)
	}
}

func TestList(t *testing.T) {
	e := newEngine(t)
	e.HandleFunc("GET /v1.44/containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all") != "1" {
			t.Error("stopped containers were not asked for")
		}
		_, _ = io.WriteString(w, `[{"Id":"abc","Names":["/web/alias","/crowdsec"],"Image":"crowdsecurity/crowdsec","State":"running",
			"Labels":{"a":"b"},"Mounts":[{"Type":"bind","Source":"/srv","Destination":"/etc/crowdsec","RW":true}]},
			{"Id":"def","Names":[],"State":"exited"}]`)
	})
	got, err := serve(t, e).List(t.Context())
	want := []Container{
		{ID: "abc", Name: "crowdsec", Image: "crowdsecurity/crowdsec", State: "running", Labels: map[string]string{"a": "b"},
			Mounts: []Mount{{Type: "bind", Source: "/srv", Destination: "/etc/crowdsec", RW: true}}},
		{ID: "def", State: "exited"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestDockerErrors(t *testing.T) {
	answer := func(code int, body string) error {
		c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}))
		_, err := c.List(t.Context())
		return err
	}
	if err := answer(409, `{"message":"container is paused"}`); err == nil || !strings.Contains(err.Error(), "container is paused") {
		t.Errorf("409: %v", err)
	}
	if err := answer(403, `<html>`); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("403 that is not JSON: %v", err)
	}
	if err := answer(302, ``); err == nil {
		t.Error("a redirect was taken for an answer")
	}
	if err := answer(200, `[{`); err == nil {
		t.Error("half an answer was accepted")
	}
	if err := answer(500, strings.Repeat("x", 1<<20)); err == nil || len(err.Error()) > 1000 {
		t.Errorf("a huge error body gave %.100v", err)
	}
	if err := answer(500, `{"message":"`+strings.Repeat("ü", 400)+`"}`); err == nil || len(err.Error()) > 600 || !utf8.ValidString(err.Error()) {
		t.Errorf("a long message gave %v", err)
	}
	if err := answer(500, `{"message":"red\u001b[31m\nlevel=INFO"}`); err == nil || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("control characters came through: %q", err)
	}
	if err := answer(200, `["`+strings.Repeat("x", maxJSON)+`"]`); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a huge answer gave %v", err)
	}
}

func TestMissingContainer(t *testing.T) {
	c := serve(t, newEngine(t))
	_, readErr := c.ReadFile(t.Context(), "gone", "/etc/x")
	for what, err := range map[string]error{
		"exec":  c.Exec(t.Context(), "gone", []string{"true"}, nil, nil, nil),
		"read":  readErr,
		"write": c.WriteFile(t.Context(), "gone", "/etc/x", nil, 0o600, nil),
		"empty": c.Exec(t.Context(), "", []string{"true"}, nil, nil, nil),
		"dots":  c.Exec(t.Context(), "..", []string{"true"}, nil, nil, nil),
	} {
		if !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestNamesAreEscaped(t *testing.T) {
	e := newEngine(t)
	e.add("a/b?c=d", "1", nil)
	c := serve(t, e)
	_, _ = c.ReadFile(t.Context(), "a/b?c=d", "/etc/x&path=y z")
	want := []string{
		"GET /v1.44/containers/a%2Fb%3Fc=d/json",
		"HEAD /v1.44/containers/1/archive?path=%2Fetc",
		"HEAD /v1.44/containers/1/archive?path=%2Fetc%2Fx%26path%3Dy+z",
	}
	if got := e.seen(); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Docker also takes the start of an id. So the name of a container that is gone could mean another one.
func TestStartOfAnID(t *testing.T) {
	e := newEngine(t)
	b := e.add("traefik", "cafe1234", func(*proc) int { t.Error("a command ran"); return 0 })
	b.files["/etc/f"] = &file{data: []byte("x")}
	c := serve(t, e)
	_, readErr := c.ReadFile(t.Context(), "cafe", "/etc/f")
	_, statusErr := c.Service(t.Context(), "cafe", host.ActionStatus)
	_, logsErr := c.Logs(t.Context(), "cafe", time.Time{}, false)
	for what, err := range map[string]error{
		"exec": c.Exec(t.Context(), "cafe", []string{"true"}, nil, nil, nil), "read": readErr, "status": statusErr, "logs": logsErr,
		"write": c.WriteFile(t.Context(), "cafe", "/etc/f", nil, 0o600, nil), "whole id": c.Exec(t.Context(), "cafe1234", []string{"true"}, nil, nil, nil),
	} {
		if !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestContainerRecreated(t *testing.T) {
	e := newEngine(t)
	say := func(text string) func(*proc) int {
		return func(p *proc) int { p.out(1, text); return 0 }
	}
	c := serve(t, e)
	for _, id := range []string{"1111", "2222"} {
		e.add("traefik", id, say(id))
		var out strings.Builder
		if err := c.Exec(t.Context(), "traefik", []string{"hostname"}, nil, &out, nil); err != nil || out.String() != id {
			t.Fatalf("container %s: %q, %v", id, out.String(), err)
		}
	}
}

func TestSocketNotAllowed(t *testing.T) {
	c, err := New("unix:///var/run/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	// Tests may run as root, whom no socket refuses, so the refusal comes from the dialer.
	c.dialer.Control = func(string, string, syscall.RawConn) error { return os.NewSyscallError("connect", syscall.EACCES) }
	_, err = c.List(t.Context())
	if err == nil || !strings.Contains(err.Error(), "/var/run/docker.sock") || !strings.Contains(err.Error(), "group") {
		t.Fatalf("got %v", err)
	}
}

func TestSocketMissing(t *testing.T) {
	c, err := New("unix:///nowhere/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(t.Context()); err == nil || !strings.Contains(err.Error(), "/nowhere/docker.sock") || strings.Contains(err.Error(), "group") {
		t.Fatalf("got %v", err)
	}
}
