// Package install tests the image and the static program as people get them: built by
// `make -f checks.mk image binaries`, started by Docker, looked at from outside. It has its own go.mod,
// so none of it ships. It runs as root, because it gives test folders to other users.
//
//	sudo -E env PATH="$PATH" go test ./...
package install

import (
	"bytes"
	"compress/gzip"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	image  = "crowdsec-manager:check"
	budget = 25 << 20 // compressed image and program, design 7.1
	// Other images, pinned by the digest of their multi-platform index.
	debian = "debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
	alpine = "alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
	// What the manager logs when it refuses a data folder of version 2 (internal/store).
	v2Sentence = "this folder holds data of version 2; give version 3 its own empty folder"
)

//nolint:gochecknoglobals // set once by TestMain, read by every test
var (
	root    string // the repository
	program string // the static program for this machine
	commit  string
)

func TestMain(m *testing.M) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "these tests give folders to other users, so they run as root: sudo -E env PATH=\"$PATH\" go test ./...")
		os.Exit(1)
	}
	var err error
	if root, err = filepath.Abs("../.."); err != nil {
		panic(err)
	}
	program = filepath.Join(root, "dist", "crowdsec-manager-linux-"+runtime.GOARCH)
	out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "git rev-parse:", err)
		os.Exit(1)
	}
	commit = strings.TrimSpace(string(out))
	build := exec.Command("make", "-C", root, "-f", "checks.mk", "image", "binaries", "VERSION=3.0.0-test", "REVISION="+commit)
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "make image binaries:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestImageAnswersHealth(t *testing.T) {
	name := start(t, nil)
	waitLog(t, name, "msg=listening")
	deadline := time.Now().Add(20 * time.Second)
	for inspect(t, name, "{{.State.Health.Status}}") != "healthy" {
		if time.Now().After(deadline) {
			t.Fatalf("not healthy after 20 s: %s", inspect(t, name, "{{json .State.Health}}"))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestImageSaysItsVersion(t *testing.T) {
	out, err := docker("run", "--rm", "--network", "none", image, "version")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if want := "crowdsec-manager 3.0.0-test (commit " + commit + ")"; strings.TrimSpace(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestImageHasNoShell(t *testing.T) {
	name := start(t, nil)
	waitLog(t, name, "msg=listening")
	out, err := docker("exec", name, "sh", "-c", "true")
	if err == nil || !strings.Contains(out, "executable file not found") {
		t.Fatalf("sh ran or failed another way: %v: %s", err, out)
	}
}

func TestImageRunsAsRootWithoutPUIDAndSaysSo(t *testing.T) {
	name := start(t, nil)
	waitLog(t, name, "set PUID and PGID to run as your own user")
	for _, status := range threads(t, name) {
		if !strings.Contains(status, "Uid:\t0\t0\t0\t0") {
			t.Fatalf("a thread is not root:\n%s", status)
		}
	}
}

func TestImageRunsAsPUID(t *testing.T) {
	data := t.TempDir() // new and empty, and root's, as Docker makes a missing folder
	name := start(t, []string{"-e", "PUID=1000", "-e", "PGID=1000", "-v", data + ":/data"})
	waitLog(t, name, "msg=listening")
	for _, status := range threads(t, name) {
		if !strings.Contains(status, "Uid:\t1000\t1000\t1000\t1000") || !strings.Contains(status, "Gid:\t1000\t1000\t1000\t1000") {
			t.Fatalf("a thread does not run as 1000:\n%s", status)
		}
	}
	for _, path := range []string{data, filepath.Join(data, "manager.db")} {
		if got := ownerOf(t, path); got != "1000:1000" {
			t.Errorf("%s belongs to %s, want 1000:1000", path, got)
		}
	}
}

func TestImageUsesTheSocketWithoutRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "docker.sock")
	asked := fakeDocker(t, socket)
	// As on most machines: the socket belongs to root and to a docker group, and nobody else may use it.
	if err := os.Chown(socket, 0, 988); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		t.Fatal(err)
	}
	name := start(t, []string{"-e", "PUID=1000", "-e", "PGID=1000", "-e", "CSM_CROWDSEC_CONTAINER=crowdsec",
		"-v", socket + ":/var/run/docker.sock"})
	waitLog(t, name, "msg=listening")
	for _, status := range threads(t, name) {
		if !strings.Contains(status, "Uid:\t1000\t1000\t1000\t1000") {
			t.Fatalf("a thread is not 1000, so root may have used the socket:\n%s", status)
		}
	}
	select {
	case path := <-asked:
		t.Logf("Docker was asked for %s", path)
	case <-time.After(20 * time.Second):
		out, _ := docker("logs", name)
		t.Fatalf("Docker was never asked:\n%s", out)
	}
}

func TestDataFolderOfSomeoneElse(t *testing.T) {
	data := t.TempDir()
	if err := os.Chown(data, 2000, 2000); err != nil {
		t.Fatal(err)
	}
	out := runToEnd(t, "-e", "PUID=1000", "-e", "PGID=1000", "-v", data+":/data")
	for _, part := range []string{"/data", "2000:2000", "1000:1000"} {
		if !strings.Contains(out, part) {
			t.Errorf("the log does not name %s:\n%s", part, out)
		}
	}
	if entries, _ := os.ReadDir(data); len(entries) != 0 {
		t.Errorf("%d files were written into someone else's folder", len(entries))
	}
	if got := ownerOf(t, data); got != "2000:2000" {
		t.Errorf("the folder now belongs to %s", got)
	}
}

func TestRootsFolderWithDataIsNotGivenAway(t *testing.T) {
	data := t.TempDir() // root's, as the tests run as root
	if err := os.WriteFile(filepath.Join(data, "notes.txt"), []byte("root's"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := runToEnd(t, "-e", "PUID=1000", "-e", "PGID=1000", "-v", data+":/data")
	for _, part := range []string{"/data", "0:0", "1000:1000"} {
		if !strings.Contains(out, part) {
			t.Errorf("the log does not name %s:\n%s", part, out)
		}
	}
	if got := ownerOf(t, data); got != "0:0" {
		t.Errorf("the folder now belongs to %s", got)
	}
	if entries, _ := os.ReadDir(data); len(entries) != 1 {
		t.Errorf("%d files in the folder, want only notes.txt", len(entries))
	}
}

func TestImageRefusesV2Folder(t *testing.T) {
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "settings.db"), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := runToEnd(t, "-v", data+":/data")
	if !strings.Contains(out, v2Sentence) {
		t.Fatalf("the log does not say why:\n%s", out)
	}
	if entries, _ := os.ReadDir(data); len(entries) != 1 {
		t.Fatalf("%d files in the v2 folder, want only settings.db", len(entries))
	}
}

func TestImageIsSmallEnough(t *testing.T) {
	save := exec.Command("docker", "save", image)
	stdout, err := save.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := save.Start(); err != nil {
		t.Fatal(err)
	}
	counter := &counting{}
	zw, _ := gzip.NewWriterLevel(counter, gzip.BestCompression)
	if _, err := io.Copy(zw, stdout); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(zw.Close(), save.Wait()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(program)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("image, compressed: %.1f MB; program: %.1f MB", float64(counter.n)/(1<<20), float64(info.Size())/(1<<20))
	if counter.n > budget || info.Size() > budget {
		t.Fatalf("over the budget of %d MB", budget>>20)
	}
}

func TestStaticProgramRunsAnywhere(t *testing.T) {
	for _, base := range []string{debian, alpine} {
		out, err := docker("run", "--rm", "--network", "none", "-v", program+":/crowdsec-manager:ro", base, "/crowdsec-manager", "version")
		if err != nil || !strings.Contains(out, "crowdsec-manager 3.0.0-test") {
			t.Errorf("%s: %v: %s", base, err, out)
		}
	}
	// No interpreter and no library: the program needs nothing of the machine it runs on.
	f, err := elf.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	libs, err := f.ImportedLibraries()
	if err != nil || len(libs) != 0 || f.Section(".interp") != nil {
		t.Errorf("not static: libraries %v, %v", libs, err)
	}
}

// start runs the image in the background and removes it when the test ends.
func start(t *testing.T, args []string) string {
	t.Helper()
	name := fmt.Sprintf("csm-test-%d", time.Now().UnixNano())
	full := append([]string{"run", "-d", "--name", name}, args...)
	if out, err := docker(append(full, image)...); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker("logs", name)
			t.Logf("log of %s:\n%s", name, out)
		}
		_, _ = docker("rm", "-f", name)
	})
	return name
}

// runToEnd runs the image until it stops by itself, which it must do with code 1, and returns its log.
func runToEnd(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append(append([]string{"run", "--rm"}, args...), image)...)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
		t.Fatalf("want exit code 1, got %v:\n%s", err, out)
	}
	return string(out)
}

func waitLog(t *testing.T, name, want string) {
	const within = 10 * time.Second // the image starts within 10 s
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		out, _ := docker("logs", name)
		if strings.Contains(out, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%q not in the log after %s:\n%s", want, within, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// threads reads the status of every thread of the container's program, from this machine's /proc.
func threads(t *testing.T, name string) []string {
	t.Helper()
	pid := inspect(t, name, "{{.State.Pid}}")
	files, err := filepath.Glob("/proc/" + pid + "/task/*/status")
	if err != nil || len(files) == 0 {
		t.Fatalf("no threads of process %s: %v", pid, err)
	}
	var all []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, string(b))
	}
	return all
}

func inspect(t *testing.T, name, format string) string {
	t.Helper()
	out, err := docker("inspect", "-f", format, name)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(out)
}

func ownerOf(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Uid, st.Gid)
}

// fakeDocker answers on a socket like Docker does, and tells which path it was asked for.
func fakeDocker(t *testing.T, socket string) <-chan string {
	t.Helper()
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan string, 100)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case asked <- r.URL.Path:
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "[]")
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return asked
}

func docker(args ...string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

type counting struct{ n int64 }

func (c *counting) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }
