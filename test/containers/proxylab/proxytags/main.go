// Command proxytags reads the changed files, one path a line from the top of
// the repository, and prints the build tags of the proxy container tests to
// run: proxy_<name> for each changed module, proxies for all of them when the
// lab, another part of test/containers or something all modules share
// changed, and nothing when none did. It fails when a changed module has no
// container test.
//
// A proxy's container test is test/containers/proxy_<name>_test.go and starts
// with //go:build proxy_<name> || proxies.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

// It runs in test/containers.
func main() {
	changed, err := read(os.Stdin)
	if err == nil {
		t := tags(changed)
		if err = missing(t, hasTest); err == nil {
			_, err = fmt.Fprintln(os.Stdout, t)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func hasTest(name string) bool {
	_, err := os.Stat("proxy_" + name + "_test.go")
	return err == nil
}

// missing says which changed module has no container test.
func missing(tags string, has func(name string) bool) error {
	for _, tag := range strings.Split(tags, ",") {
		if name, ok := strings.CutPrefix(tag, "proxy_"); ok && !has(name) {
			return fmt.Errorf("internal/proxy/%s changed, but test/containers/proxy_%s_test.go does not exist: every module needs its container test", name, name)
		}
	}
	return nil
}

func read(r io.Reader) ([]string, error) {
	var paths []string
	s := bufio.NewScanner(r)
	for s.Scan() {
		if p := strings.TrimSpace(s.Text()); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, s.Err()
}

// isShared says whether all proxy tests run when path changes.
func isShared(path string) bool {
	switch path {
	case ".github/workflows/check.yml", "checks.mk":
		return true
	}
	// Anything else of the container tests may be shared by the proxies' tests.
	return strings.HasPrefix(path, "test/containers/") && !containerTest.MatchString(path)
}

// Folders of internal/proxy that are not a module: several modules use them.
func isSharedFolder(name string) bool {
	switch name {
	case "formats", "nginxconf", "proxytest", "none":
		return true
	}
	return false
}

const frame = "internal/proxy/"

var (
	module        = regexp.MustCompile(`^internal/proxy/([a-z0-9]+)/`)
	containerTest = regexp.MustCompile(`^test/containers/proxy_([a-z0-9]+)_test\.go$`)
)

func tags(changed []string) string {
	var names []string
	for _, p := range changed {
		if isShared(p) {
			return "proxies"
		}
		if m := containerTest.FindStringSubmatch(p); m != nil {
			names = append(names, m[1])
			continue
		}
		if !strings.HasPrefix(p, frame) {
			continue
		}
		// A module's own folder runs its test. Anything else of the frame,
		// or a folder several modules use, runs them all.
		m := module.FindStringSubmatch(p)
		if m == nil || isSharedFolder(m[1]) {
			return "proxies"
		}
		names = append(names, m[1])
	}
	slices.Sort(names)
	names = slices.Compact(names)
	for i, n := range names {
		names[i] = "proxy_" + n
	}
	return strings.Join(names, ",")
}

// buildLine is the first line a proxy's container test must have.
func buildLine(name string) string { return "//go:build proxy_" + name + " || proxies" }

// checkFile says why a container test file would not run when its module
// changes, or nothing when it would.
func checkFile(path, content string) error {
	m := containerTest.FindStringSubmatch(path)
	if m == nil {
		return nil
	}
	first, _, _ := strings.Cut(content, "\n")
	if want := buildLine(m[1]); strings.TrimSpace(first) != want {
		return fmt.Errorf("%s must start with %q", path, want)
	}
	return nil
}
