package main

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets the tests start this program a second time, as a person does who types a command while the
// server runs.
func TestMain(m *testing.M) {
	if os.Getenv("CSM_TEST_PROGRAM") != "" {
		main()
	}
	os.Exit(m.Run())
}

func program(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.CommandContext(t.Context(), os.Args[0], args...)
	c.Env = append(os.Environ(), "CSM_TEST_PROGRAM=1", "CSM_DATA="+dir)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", args[:2], err, out) // without the rest, which can hold a code
	}
	return string(out)
}

// The server, a command beside it, and a helper are three programs, as in real life.
func TestPairingWithTheServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir, there := t.TempDir(), t.TempDir()
	logs := make(records, 100)
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve"}, []string{"CSM_ADDR=127.0.0.1:0", "CSM_DATA=" + dir}, io.Discard, logs)
	}()
	address := ""
	for address == "" {
		select {
		case line := <-logs:
			if _, after, found := strings.Cut(line, "msg=listening address="); found {
				address = strings.TrimSpace(after)
			}
		case code := <-done:
			t.Fatalf("stopped with %d", code)
		}
	}
	code := codeText.FindString(program(t, dir, "helper", "code", "cabin"))
	if said := program(t, there, "helper", "--server", "http://"+address, "--code", code); !strings.Contains(said, "Paired with the manager") {
		t.Errorf("the helper said %q", said)
	}
	if said := program(t, dir, "helper", "list"); !strings.Contains(said, "cabin") {
		t.Errorf("the list is %q", said)
	}
	program(t, dir, "helper", "remove", "cabin")
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("the server stopped with %d", code)
	}
}

func TestServeRefusesAnOpenKeyFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "helper.key")
	if err := os.WriteFile(file, make([]byte, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // a server that starts anyway must not run for ever
	defer cancel()
	var bad bytes.Buffer
	if code := run(ctx, []string{"serve"}, []string{"CSM_ADDR=127.0.0.1:0", "CSM_DATA=" + dir}, io.Discard, &bad); code != 1 || !strings.Contains(bad.String(), "chmod 600 "+file) {
		t.Errorf("%d, %q", code, bad.String())
	}
}

// The server believes X-Forwarded-For from the proxies it was told about, and from no one else.
func TestServeKnowsItsProxies(t *testing.T) {
	for setting, want := range map[string]string{"127.0.0.0/8": "address=198.51.100.7", "": "address=127.0.0.1"} {
		dir := t.TempDir()
		address := make(chan string, 1)
		proxy := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			to := <-address
			address <- to
			r.Out.URL.Scheme, r.Out.URL.Host = "http", to
			r.Out.Header.Set("X-Forwarded-For", "198.51.100.7")
		}})
		defer proxy.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		logs, done := make(records, 100), make(chan int, 1)
		go func() {
			done <- run(ctx, []string{"serve"}, []string{"CSM_ADDR=127.0.0.1:0", "CSM_DATA=" + dir, "CSM_TRUSTED_PROXIES=" + setting}, io.Discard, logs)
			close(logs)
		}()
		var all strings.Builder
		for line := range logs {
			all.WriteString(line)
			if _, after, found := strings.Cut(line, "msg=listening address="); found {
				address <- strings.TrimSpace(after)
				_, text, _ := command(t, dir, "helper", "code", "cabin")
				if code, _, bad := command(t, filepath.Join(t.TempDir(), "data"), "helper", "--server", proxy.URL, "--code", codeText.FindString(text)); code != 0 {
					t.Errorf("trusting %q: %s", setting, bad)
				}
				cancel()
			}
		}
		if code := <-done; code != 0 {
			t.Errorf("the server stopped with %d", code)
		}
		if got := all.String(); !strings.Contains(got, want) || strings.Contains(got, "CSM_TRUSTED_PROXIES") != (setting == "") {
			t.Errorf("trusting %q, want %s: %s", setting, want, got)
		}
	}
}
