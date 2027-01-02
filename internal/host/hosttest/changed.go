package hosttest

import (
	"crypto/sha256"
	"errors"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func sumOf(data string) *host.Sum {
	sum := host.Sum(sha256.Sum256([]byte(data)))
	return &sum
}

// unseen is what a caller passes who found no file.
func unseen() *host.Sum { return new(host.Sum) }

// refused fails unless the write ends with ErrChanged.
func (k kit) refused(t *testing.T, file string, seen *host.Sum) {
	t.Helper()
	err := k.host.WriteFile(t.Context(), k.target, file, []byte("ours"), 0o600, seen)
	if !errors.Is(err, host.ErrChanged) {
		t.Errorf("err = %v, want ErrChanged", err)
	}
}

func writeWhatWasSeen(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "seen"), "file")
	target := host.Target{Host: k.host, Name: k.target}
	last := unseen()
	for _, text := range []string{"first", "", "second"} { // an empty file is not a missing one
		if err := target.WriteFile(t.Context(), file, []byte(text), 0o640, last); err != nil {
			t.Fatalf("write %q: %v", text, err)
		}
		k.holds(t, file, text, "640")
		if got, err := target.ReadFile(t.Context(), file); err != nil || string(got) != text {
			t.Errorf("read %q, %v, want %q", got, err, text)
		}
		last = sumOf(text)
	}
}

func changedMeanwhile(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "changed"), "file")
	k.write(t, file, "theirs", 0o640)
	k.refused(t, file, sumOf("what we saw"))
	k.refused(t, file, sumOf("")) // an empty file is not this one either
	k.refused(t, file, unseen())
	k.holds(t, file, "theirs", "640")

	dir := k.folder(t, "changed to a large one")
	k.must(t, "dd", "if=/dev/zero", "of="+dir+"/file", "bs=1", "count=1", "seek=4194304")
	k.refused(t, dir+"/file", sumOf("small"))
	if got := strings.TrimSpace(k.must(t, "stat", "-c", "%s", dir+"/file")); got != strconv.Itoa(maxFile+1) {
		t.Errorf("the large file now has %s bytes", got)
	}
}

func goneMeanwhile(t *testing.T, k kit) {
	dir := k.folder(t, "gone")
	for _, text := range []string{"what we saw", ""} {
		k.refused(t, path.Join(dir, "file"), sumOf(text))
	}
	// Not the error for a new file without a mode: the caller believes that there is a file.
	err := k.host.WriteFile(t.Context(), k.target, path.Join(dir, "file"), []byte("ours"), 0, sumOf("what we saw"))
	if !errors.Is(err, host.ErrChanged) {
		t.Errorf("mode 0: err = %v, want ErrChanged", err)
	}
	if got := k.must(t, "ls", "-A", dir); got != "" {
		t.Errorf("the folder now holds %q", got)
	}
}

// Something else took the name. Who passes what they saw hears of a change, whatever it is now.
func noFileAnyMore(t *testing.T, k kit) {
	for name, argv := range map[string][]string{
		"a folder":                  {"mkdir"},
		"a pipe":                    {"mkfifo"},
		"a link to nothing":         {"ln", "-s", "absent"},
		"a link to a folder":        {"ln", "-s", "."},
		"a link to no folder":       {"ln", "-s", "absent/file"},
		"a link to a link":          {"ln", "-s", "link"},
		"a link to an absolute one": {"ln", "-s", k.dir + "/absent"},
	} {
		dir := k.folder(t, name)
		file := path.Join(dir, "file")
		k.must(t, "ln", "-s", "absent", dir+"/link")
		k.must(t, append(argv, file)...)
		for what, seen := range map[string]*host.Sum{"text": sumOf("x"), "no text": sumOf(""), "no file": unseen()} {
			err := k.host.WriteFile(t.Context(), k.target, file, []byte("ours"), 0o600, seen)
			if !errors.Is(err, host.ErrChanged) {
				t.Errorf("%s, seen %s: err = %v, want ErrChanged", name, what, err)
			}
		}
		if got := k.must(t, "ls", "-A", dir); got != "file\nlink\n" {
			t.Errorf("%s: the folder holds %q", name, got)
		}
	}
	// A folder on the way may be a link; the new file itself does not exist.
	dir := k.folder(t, "real")
	k.must(t, "ln", "-s", dir, k.dir+"/way")
	if err := k.host.WriteFile(t.Context(), k.target, k.dir+"/way/file", []byte("x"), 0o600, unseen()); err != nil {
		t.Errorf("through a linked folder: %v", err)
	}
	k.holds(t, dir+"/file", "x", "600")
}

// Of several who found no file, one may make it. The others must hear that they came late.
func onlyOneMakesIt(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "one"), "file")
	const writers = 8
	type result struct {
		text string
		err  error
	}
	results := make(chan result)
	for i := range writers {
		go func() {
			text := strings.Repeat(strconv.Itoa(i), 1000)
			results <- result{text, k.host.WriteFile(t.Context(), k.target, file, []byte(text), 0o600, unseen())}
		}()
	}
	var won []string
	for range writers {
		switch r := <-results; {
		case r.err == nil:
			won = append(won, r.text)
		case !errors.Is(r.err, host.ErrChanged):
			t.Errorf("err = %v, want ErrChanged", r.err)
		}
	}
	if len(won) != 1 {
		t.Fatalf("%d writers made the file, want one", len(won))
	}
	k.holds(t, file, won[0], "600")
}

func keepsMode(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "mode"), "file")
	k.write(t, file, "old", 0o640)
	for _, mode := range []string{"604", "4755", "3711"} {
		k.must(t, "chmod", mode, file)
		k.write(t, file, "new "+mode, 0)
		k.holds(t, file, "new "+mode, mode[len(mode)-3:])
	}
}

func modeForNewFile(t *testing.T, k kit) {
	dir := k.folder(t, "no mode")
	for name, seen := range map[string]*host.Sum{"no look": nil, "no file": unseen()} {
		if err := k.host.WriteFile(t.Context(), k.target, dir+"/file", []byte("x"), 0, seen); err == nil {
			t.Errorf("%s: a new file without a mode was written", name)
		}
	}
	if got := k.must(t, "ls", "-A", dir); got != "" {
		t.Errorf("the folder now holds %q", got)
	}
}
