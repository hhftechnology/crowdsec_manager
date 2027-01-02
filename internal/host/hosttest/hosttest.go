// Package hosttest holds every way to reach a machine to the same behaviour.
package hosttest

import (
	"bytes"
	"errors"
	"io"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// kit is one host under test. It looks at files only through the host, because they can be on
// another machine, and only with commands that busybox and coreutils share.
type kit struct {
	host        host.Host
	target, dir string
}

// Run checks commands and files on h. dir is an existing folder on the target that the test may fill.
// Service and Logs need a real container or unit, so each host tests those itself.
func Run(t *testing.T, h host.Host, target, dir string) {
	k := kit{h, target, dir}
	for _, c := range []struct {
		name  string
		check func(*testing.T, kit)
	}{
		{"output and errors stay apart", outputApart},
		{"one writer for both outputs", oneWriter},
		{"exit code", exitCode},
		{"only the end of a long error is kept", longError},
		{"hostile text arrives unchanged", hostileText},
		{"input arrives whole", wholeInput},
		{"no input and no writers", nothingAttached},
		{"input nobody reads", unreadInput},
		{"output nobody takes", brokenOutput},
		{"cancelled command", cancelledCommand},
		{"target names the machine", targetExec},
		{"write and read back", writeRead},
		{"overwrite", overwrite},
		{"overwrite keeps the owner", keepsOwner},
		{"overwrite replaces the file", replacesFile},
		{"cancelled write", cancelledWrite},
		{"write over what was seen", writeWhatWasSeen},
		{"file changed meanwhile", changedMeanwhile},
		{"file gone meanwhile", goneMeanwhile},
		{"no file any more", noFileAnyMore},
		{"only one makes a new file", onlyOneMakesIt},
		{"mode 0 keeps the mode", keepsMode},
		{"new file needs a mode", modeForNewFile},
		{"links stay links", linksStay},
		{"folder is not a file", folderIsNoFile},
		{"missing file", missingFile},
		{"missing folder", missingFolder},
		{"size limit", sizeLimit},
	} {
		t.Run(c.name, func(t *testing.T) { c.check(t, k) })
	}
}

func (k kit) run(t *testing.T, stdin io.Reader, argv ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errs bytes.Buffer
	err = k.host.Exec(t.Context(), k.target, argv, stdin, &out, &errs)
	return out.String(), errs.String(), err
}

// must returns the output of a command that has to work.
func (k kit) must(t *testing.T, argv ...string) string {
	t.Helper()
	out, errs, err := k.run(t, nil, argv...)
	if err != nil {
		t.Fatalf("%q: %v\n%s", argv, err, errs)
	}
	return out
}

// folder makes an empty folder for one check, so a stray file in it can only come from that check.
func (k kit) folder(t *testing.T, name string) string {
	t.Helper()
	dir := path.Join(k.dir, name)
	k.must(t, "mkdir", dir)
	return dir
}

func outputApart(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "apart"), "file")
	k.write(t, file, "to stdout", 0o600)

	out, errs, err := k.run(t, nil, "cat", file, k.dir+"/secret-name")
	if out != "to stdout" {
		t.Errorf("stdout = %q", out)
	}
	if !strings.Contains(errs, "secret-name") {
		t.Errorf("stderr = %q, want what cat says about the missing file", errs)
	}
	var exit *host.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("err = %v, want an ExitError", err)
	}
	if exit.Code != 1 || exit.Stderr != errs {
		t.Errorf("exit = %d %q, want 1 and %q", exit.Code, exit.Stderr, errs)
	}
	if strings.Contains(err.Error(), "secret-name") {
		t.Errorf("the error text repeats arguments or output: %v", err)
	}
}

func oneWriter(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "onewriter"), "file")
	k.write(t, file, "to stdout", 0o600)

	var both bytes.Buffer
	err := k.host.Exec(t.Context(), k.target, []string{"cat", file, k.dir + "/absent"}, nil, &both, &both)
	if _, ok := errors.AsType[*host.ExitError](err); !ok {
		t.Errorf("err = %v, want an ExitError", err)
	}
	if got := both.String(); !strings.Contains(got, "to stdout") || !strings.Contains(got, "absent") {
		t.Errorf("output = %q, want both streams", got)
	}
}

func exitCode(t *testing.T, k kit) {
	if _, _, err := k.run(t, nil, "test", "a", "=", "a"); err != nil {
		t.Errorf("code 0: %v", err)
	}
	for code, argv := range map[int][]string{
		1: {"test", "a", "=", "b"},
		2: {"grep", "x", k.dir + "/absent"},
	} {
		_, _, err := k.run(t, nil, argv...)
		if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Code != code {
			t.Errorf("%q: err = %v, want code %d", argv, err, code)
		}
	}
}

func longError(t *testing.T, k kit) {
	argv := []string{"cat"}
	for range 100 {
		argv = append(argv, k.dir+"/"+strings.Repeat("absent", 20))
	}
	argv = append(argv, k.dir+"/the-last-one")

	_, errs, err := k.run(t, nil, argv...)
	exit, ok := errors.AsType[*host.ExitError](err)
	if !ok {
		t.Fatalf("err = %v, want an ExitError", err)
	}
	if len(errs) <= 4<<10 || !strings.Contains(errs, "the-last-one") {
		t.Fatalf("the writer got %d bytes, want all of stderr", len(errs))
	}
	if exit.Stderr != errs[len(errs)-4<<10:] {
		t.Errorf("kept %d bytes, want the last 4 KB", len(exit.Stderr))
	}
}

func hostileText(t *testing.T, k kit) {
	args := []string{
		"two  spaces", `"double" and 'single'`, "$(id)", "`id`", "$HOME", "a; id", "a && id | cat > x",
		"*", "~", `back\slash`, "line\nbreak", "tab\t", "-n", "--help", "%s", "", "grüße 日本",
	}
	got := k.must(t, append([]string{"printf", `[%s]`}, args...)...)
	if want := "[" + strings.Join(args, "][") + "]"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func wholeInput(t *testing.T, k kit) {
	// More than any pipe holds, so a host that sends first and reads later gets stuck here.
	want := strings.Repeat(everyByte(), 4<<10)
	got, _, err := k.run(t, strings.NewReader(want), "cat")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("%d bytes came back, want the same %d", len(got), len(want))
	}
}

func nothingAttached(t *testing.T, k kit) {
	if got := k.must(t, "cat"); got != "" {
		t.Errorf("no input gave %q", got)
	}
	err := k.host.Exec(t.Context(), k.target, []string{"cat", k.dir + "/absent"}, nil, nil, nil)
	if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Stderr == "" {
		t.Errorf("err = %v, want an ExitError that holds stderr", err)
	}
}

func unreadInput(t *testing.T, k kit) {
	var in bytes.Buffer
	for range 5 {
		in.WriteString(strings.Repeat("x", 1<<20))
		if _, _, err := k.run(t, &in, "true"); err != nil {
			t.Errorf("a command may ignore its input: %v", err)
		}
		in.Reset() // the race detector can see a host that still reads
	}

	slow := &slowReader{}
	if _, _, err := k.run(t, slow, "true"); err != nil {
		t.Errorf("a command may ignore its input: %v", err)
	}
	if slow.reading.Load() {
		t.Error("the host still reads the input after Exec returned")
	}
}

// slowReader is in the middle of a Read when a short command ends.
type slowReader struct{ reading atomic.Bool }

func (s *slowReader) Read(p []byte) (int, error) {
	s.reading.Store(true)
	defer s.reading.Store(false)
	<-time.After(500 * time.Millisecond)
	return len(p), nil
}

// brokenOutput stops a long output halfway, as a limit or a closed page does. The caller has to get
// its own error back, not the code of a command that could not write any more.
func brokenOutput(t *testing.T, k kit) {
	limit := errors.New("limit")
	argv := []string{"head", "-c", "10000000", "/dev/zero"}
	err := k.host.Exec(t.Context(), k.target, argv, nil, &limited{left: 1 << 20, err: limit}, nil)
	if !errors.Is(err, limit) {
		t.Errorf("err = %v, want the error of the writer", err)
	}
}

type limited struct {
	left int
	err  error
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left -= len(p); l.left < 0 {
		return 0, l.err
	}
	return len(p), nil
}

func targetExec(t *testing.T, k kit) {
	var out bytes.Buffer
	target := host.Target{Host: k.host, Name: k.target}
	if err := target.Exec(t.Context(), []string{"cat"}, strings.NewReader("hello"), &out, nil); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello" {
		t.Errorf("out = %q", out.String())
	}
}

// everyByte is text no encoding survives by accident.
func everyByte() string {
	b := make([]byte, 256)
	for i := range b {
		b[i] = byte(i)
	}
	return string(b)
}
