package images

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var pinned = regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)

// Docker ignores the tag when a digest is given, so a line without a digest
// would run whatever the tag points to today.
func TestEveryImageHasATagAndADigest(t *testing.T) {
	list, err := parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("images.txt lists no image")
	}
	for _, im := range list {
		if !pinned.MatchString(im.ref) {
			t.Errorf("%s: %q is not image:tag@sha256:digest", im.name, im.ref)
		}
	}
}

func TestEachNameOnce(t *testing.T) {
	_, err := parse("a x:1@sha256:" + strings.Repeat("0", 64) + "\na y:1@sha256:" + strings.Repeat("1", 64) + "\n")
	if err == nil || !strings.Contains(err.Error(), `"a" twice`) {
		t.Fatalf("err = %v, want a name listed twice", err)
	}
}

func TestBrokenLinesAreRefused(t *testing.T) {
	for _, line := range []string{"only-a-name", "a b c", "a nginx:1.31", "a nginx@sha256:" + strings.Repeat("0", 64)} {
		if _, err := parse(line + "\n"); err == nil {
			t.Errorf("parse(%q) has no error", line)
		}
	}
}

func TestCommentsAndEmptyLinesAreSkipped(t *testing.T) {
	list, err := parse("# a note\n\n  \nnginx nginx:1@sha256:" + strings.Repeat("a", 64) + " \n")
	if err != nil || len(list) != 1 || list[0].name != "nginx" {
		t.Fatalf("parse = %v, %v, want one image named nginx", list, err)
	}
}

func TestRefGivesTheLine(t *testing.T) {
	got, err := Ref("nginx")
	if err != nil || !strings.HasPrefix(got, "nginx:") || !strings.Contains(got, "@sha256:") {
		t.Fatalf("Ref(nginx) = %q, %v", got, err)
	}
	if _, err := Ref("no-such-image"); err == nil {
		t.Fatal("Ref of an unknown name has no error")
	}
}

// Both supported versions, newest first, as the design asks (7.1).
func TestCrowdSecNewestFirst(t *testing.T) {
	got := CrowdSec()
	if len(got) != 2 {
		t.Fatalf("CrowdSec() = %v, want the two supported versions", got)
	}
	for _, ref := range got {
		if !strings.HasPrefix(ref, "crowdsecurity/crowdsec:v") {
			t.Errorf("%q is not a CrowdSec image", ref)
		}
	}
	if !newer(t, Tag(got[0]), Tag(got[1])) {
		t.Errorf("CrowdSec() = %v, want newest first", got)
	}
}

func TestTag(t *testing.T) {
	if got := Tag("crowdsecurity/crowdsec:v1.8.3@sha256:" + strings.Repeat("0", 64)); got != "v1.8.3" {
		t.Fatalf("Tag = %q, want v1.8.3", got)
	}
	if got := Tag("localhost:5000/x:2@sha256:" + strings.Repeat("0", 64)); got != "2" {
		t.Fatalf("Tag with a registry port = %q, want 2", got)
	}
}

// newer says whether version a is after b, for tags like v1.10.0.
func newer(t *testing.T, a, b string) bool {
	t.Helper()
	parts := func(v string) [3]int {
		var p [3]int
		if _, err := fmt.Sscanf(v, "v%d.%d.%d", &p[0], &p[1], &p[2]); err != nil {
			t.Fatalf("%q is not vX.Y.Z: %v", v, err)
		}
		return p
	}
	pa, pb := parts(a), parts(b)
	return slices.Compare(pa[:], pb[:]) > 0
}

func TestNewer(t *testing.T) {
	if !newer(t, "v1.10.0", "v1.9.5") || newer(t, "v1.7.8", "v1.8.3") || newer(t, "v1.8.3", "v1.8.3") {
		t.Fatal("newer compares versions wrongly")
	}
}
