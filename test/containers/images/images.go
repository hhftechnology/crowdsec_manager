// Package images lists every image the container tests run, pinned by digest,
// in images.txt.
package images

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed images.txt
var file string

type image struct{ name, ref string }

// Ref returns the image listed under name, as image:tag@sha256:digest.
func Ref(name string) (string, error) {
	list, err := parse(file)
	if err != nil {
		return "", err
	}
	for _, im := range list {
		if im.name == name {
			return im.ref, nil
		}
	}
	return "", fmt.Errorf("images.txt lists no image named %q", name)
}

// CrowdSec returns every supported CrowdSec image, in the order of images.txt:
// newest first.
func CrowdSec() []string {
	list, err := parse(file)
	if err != nil {
		panic(err) // the tests of this package refuse such a file
	}
	var refs []string
	for _, im := range list {
		if strings.HasPrefix(im.name, "crowdsec-") {
			refs = append(refs, im.ref)
		}
	}
	return refs
}

// Tag returns the tag of image:tag@sha256:digest.
func Tag(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[i+1:]
	}
	return ""
}

func parse(text string) ([]image, error) {
	var list []image
	seen := map[string]bool{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("images.txt line %d: want a name and an image, got %q", n+1, line)
		}
		im := image{fields[0], fields[1]}
		if !strings.Contains(im.ref, "@sha256:") || Tag(im.ref) == "" {
			return nil, fmt.Errorf("images.txt line %d: %q needs a tag and a digest", n+1, im.ref)
		}
		if seen[im.name] {
			return nil, fmt.Errorf("images.txt names %q twice", im.name)
		}
		seen[im.name] = true
		list = append(list, im)
	}
	return list, nil
}
