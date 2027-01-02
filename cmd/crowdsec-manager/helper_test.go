package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/pair"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// command runs the program with a data folder and returns all it printed.
func command(t *testing.T, dir string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, bad bytes.Buffer
	code = run(context.Background(), args, []string{"CSM_DATA=" + dir}, &out, &bad)
	return code, out.String(), bad.String()
}

// managerFolder is a data folder as the server leaves it, and the address of a server that uses it.
func managerFolder(t *testing.T) (dir, address string) {
	t.Helper()
	dir = t.TempDir()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	key, err := pair.MakeKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := http.NewServeMux()
	m.Handle("GET /helper/pair", pair.NewManager(t.Context(), db, key, platform.Config{}.Caller, slog.New(slog.DiscardHandler)))
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return dir, srv.URL
}

var codeText = regexp.MustCompile(`csm-[A-Z2-7]{52}`)

func TestHelperCommands(t *testing.T) {
	dir, address := managerFolder(t)
	if code, out, bad := command(t, dir, "helper", "list"); code != 0 || !strings.Contains(out, "No helpers yet") {
		t.Errorf("an empty list: %d, %q, %q", code, out, bad)
	}
	code, out, bad := command(t, dir, "helper", "code", "cabin")
	if code != 0 || !strings.Contains(out, "crowdsec-manager helper --server https://") || !strings.Contains(out, " --code csm-") {
		t.Fatalf("a code: %d, %q, %q", code, out, bad)
	}
	secret := codeText.FindString(out)

	there := filepath.Join(t.TempDir(), "data")
	start := []string{"helper", "--server", strings.Replace(address, "http://", "http://me:hunter2@", 1), "--code", secret}
	for _, want := range []string{"Paired with the manager", "Already paired"} { // a container starts again with the same command
		code, out, bad := command(t, there, start...)
		if code != 0 || !strings.Contains(out, want) || strings.Contains(out+bad, "hunter2") || codeText.MatchString(out+bad) {
			t.Errorf("want %q: %d, %q, %q", want, code, out, bad)
		}
	}
	if _, err := os.Stat(filepath.Join(there, "manager.db")); err == nil {
		t.Error("the helper made a database")
	}
	if code, out, bad := command(t, dir, "helper", "list"); code != 0 || !regexp.MustCompile(`(?m)^1 +cabin +[a-z2-7]{8} +\S+ \S+ +never$`).MatchString(out) {
		t.Errorf("the list: %d, %q, %q", code, out, bad)
	}
	if code, _, bad := command(t, dir, "helper", "code", "cabin"); code != 1 || !strings.Contains(bad, "already has this name") {
		t.Errorf("a name that is taken: %d, %q", code, bad)
	}
	if code, out, bad := command(t, dir, "helper", "remove", "cabin"); code != 0 || !strings.Contains(out, `Removed helper 1, "cabin"`) {
		t.Errorf("remove: %d, %q, %q", code, out, bad)
	}
	if code, _, bad := command(t, dir, "helper", "remove", "cabin"); code != 1 || !strings.Contains(bad, "no such helper") {
		t.Errorf("remove it twice: %d, %q", code, bad)
	}
	other := filepath.Join(t.TempDir(), "data")
	if code, _, bad := command(t, other, start...); code != 1 || !strings.Contains(bad, "helper code") || codeText.MatchString(bad) {
		t.Errorf("the code of a removed helper: %d, %q", code, bad)
	}
}

func TestHelperCommandsCreateNothing(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"code"}, {"list"}, {"remove", "1"}} {
		code, out, bad := command(t, dir, append([]string{"helper"}, args...)...)
		if code != 1 || out != "" || !strings.Contains(bad, "start the server once") {
			t.Errorf("%q: %d, %q, %q", args, code, out, bad)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	db, err := store.Open(t.Context(), dir) // a database, but no key yet
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, bad := command(t, dir, "helper", "code"); code != 1 || !strings.Contains(bad, "start the server once") {
		t.Errorf("no key: %d, %q", code, bad)
	}
}

func TestHelperWrongUse(t *testing.T) {
	good := pair.Code{}.String()
	for _, args := range [][]string{
		nil, {"codes"}, {"code", "a", "b"}, {"code", "--help"}, {"list", "a"}, {"remove"}, {"remove", "a", "b"},
		{"--server", "https://a"}, {"--code", good}, {"--server", "https://a", "--code", good, "more"}, {"--sever", good}, {"--code"},
	} {
		dir := t.TempDir()
		code, out, bad := command(t, dir, append([]string{"helper"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(bad, "usage: crowdsec-manager") || strings.Contains(bad, good) {
			t.Errorf("%q: %d, %q, %q", args, code, out, bad)
		}
	}
	for name, args := range map[string][]string{
		"address": {"--server", "https://me:hunter2@manager:port", "--code", good},
		"code":    {"--server", "https://manager", "--code", good + "7"},
	} {
		dir := t.TempDir()
		code, _, bad := command(t, dir, append([]string{"helper"}, args...)...)
		if code != 1 || strings.Contains(bad, "hunter2") || codeText.MatchString(bad) {
			t.Errorf("a bad %s: %d, %q", name, code, bad)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Errorf("a bad %s left %v, %v", name, left, err)
		}
	}
	for _, environ := range [][]string{{"CSM_HELPER_SERVER=https://a"}, {"CSM_HELPER_CODE=" + good}} {
		var out, bad bytes.Buffer
		if code := run(context.Background(), []string{"helper"}, environ, &out, &bad); code != 2 || strings.Contains(bad.String(), good) {
			t.Errorf("only one setting: %d, %q", code, bad.String())
		}
	}
	var out, bad bytes.Buffer
	if code := run(context.Background(), []string{"helper", "list"}, []string{"CSM_ADDR=nonsense"}, &out, &bad); code != 1 || !strings.Contains(bad.String(), "CSM_ADDR") {
		t.Errorf("bad settings: %d, %q", code, bad.String())
	}
}

// Everybody on a machine can read a command line, but not the settings of a program.
func TestHelperFromTheEnvironment(t *testing.T) {
	dir, address := managerFolder(t)
	_, text, _ := command(t, dir, "helper", "code", "cabin")
	secret := codeText.FindString(text)
	environ := []string{"CSM_DATA=" + filepath.Join(t.TempDir(), "data"), "CSM_HELPER_SERVER=http://127.0.0.1:1", "CSM_HELPER_CODE=" + secret}
	for _, step := range []struct {
		args []string
		want string
	}{{[]string{"helper", "--server", address}, "Paired with"}, {[]string{"helper"}, "Already paired"}} { // what is typed counts more
		var out, bad bytes.Buffer
		if code := run(context.Background(), step.args, environ, &out, &bad); code != 0 || !strings.Contains(out.String(), step.want) {
			t.Errorf("%q: %d, %q, %q", step.args, code, out.String(), bad.String())
		}
	}
	if !strings.Contains(usage, "CSM_HELPER_SERVER") || !strings.Contains(usage, "CSM_HELPER_CODE") {
		t.Error("the usage does not name the settings")
	}
}
