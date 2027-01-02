package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"version"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, stderr %q", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "crowdsec-manager ") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestDescribeVersion(t *testing.T) {
	built := &debug.BuildInfo{
		Main:     debug.Module{Version: "v3.0.1"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}},
	}
	tests := []struct {
		name, override, commit string
		info                   *debug.BuildInfo
		want                   string
	}{
		{"from the build", "", "", built, "crowdsec-manager v3.0.1 (commit abc123)"},
		{"set by the release", "3.1.0", "", built, "crowdsec-manager 3.1.0 (commit abc123)"},
		{"built without git, as in the image", "3.1.0", "def456", nil, "crowdsec-manager 3.1.0 (commit def456)"},
		{"the build's commit wins over git's", "", "def456", built, "crowdsec-manager v3.0.1 (commit def456)"},
		{"nothing known", "", "", nil, "crowdsec-manager (devel) (commit unknown)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeVersion(tt.override, tt.commit, tt.info); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"srve"}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(stderr.String(), `unknown command "srve"`) {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestWrongUse(t *testing.T) {
	for _, args := range [][]string{nil, {"serve", "now"}, {"version", "-v"}, {"health", "now"}} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, nil, &stdout, &stderr); code != 2 {
			t.Errorf("%q: code = %d", args, code)
		}
		if !strings.Contains(stderr.String(), "usage: crowdsec-manager") || stdout.Len() != 0 {
			t.Errorf("%q: stdout %q, stderr %q", args, stdout.String(), stderr.String())
		}
	}
}

// records hands each log record to the test; slog writes one record per call.
type records chan string

func (r records) Write(p []byte) (int, error) {
	r <- string(p)
	return len(p), nil
}

func TestServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := make(records, 100)
	done := make(chan int, 1)
	environ := []string{"CSM_ADDR=127.0.0.1:0", "CSM_DATA=" + t.TempDir(), "INCLUDE_PANGOLIN=true", "NATS_URL=nats://x", "GERBIL_CONTAINER_NAME="}
	go func() { done <- run(ctx, []string{"serve"}, environ, io.Discard, logs) }()

	var seen []string
	var address string
	for address == "" {
		select {
		case line := <-logs:
			seen = append(seen, line)
			if _, after, found := strings.Cut(line, "msg=listening address="); found {
				address = strings.TrimSpace(after)
			}
		case code := <-done:
			t.Fatalf("stopped with %d: %q", code, seen)
		}
	}

	res, err := http.Get("http://" + address + "/health")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != `{"status":"ok"}` {
		t.Fatalf("got %d %q", res.StatusCode, body)
	}
	if got := res.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type = %q", got)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("code = %d", code)
	}

	all := strings.Join(seen, "")
	for name, want := range map[string]int{"INCLUDE_PANGOLIN": 1, "NATS_URL": 1, "GERBIL_CONTAINER_NAME": 0} {
		line := name + " is a v2 setting and does nothing in v3"
		if got := strings.Count(all, line); got != want {
			t.Errorf("%q logged %d times, want %d: %s", line, got, want, all)
		}
	}
}

func TestServeFails(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	tests := []struct{ name, setting, want string }{
		{"port in use", "CSM_ADDR=" + taken.Addr().String(), "listen on " + taken.Addr().String()},
		{"bad settings", "CSM_ADDR=nonsense", "CSM_ADDR"},
		{"bad container", "CSM_CROWDSEC_CONTAINER=/", "CSM_CROWDSEC_CONTAINER"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"serve"}, []string{tt.setting, "CSM_DATA=" + t.TempDir()}, &stdout, &stderr)
			if code != 1 || !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("code = %d, stderr %q", code, stderr.String())
			}
		})
	}
}
