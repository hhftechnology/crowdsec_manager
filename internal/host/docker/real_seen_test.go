//go:build integration

package docker

import (
	"errors"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// A sync of our own runs when the new text is ready beside the file, so it can change the file at the
// last moment, every time.
func TestRealChangedLate(t *testing.T) {
	c := realClient(t)
	for name, a := range map[string]struct {
		before, do string
		seen       *host.Sum
		want       string // content of the folder and the file afterwards
	}{
		"other text":             {"printf old > /srv/f", "printf theirs > /srv/f", sumOf("old"), "f\ntheirs"},
		"gone":                   {"printf old > /srv/f", "rm -f /srv/f", sumOf("old"), ""},
		"appears":                {"true", "printf theirs > /srv/f", new(host.Sum), "f\ntheirs"},
		"a link":                 {"true", "ln -sf /etc/nowhere /srv/f", new(host.Sum), "f"},
		"no text, then a link":   {": > /srv/f", "ln -sf /etc/nowhere /srv/f", sumOf(""), "f"},
		"no text, then a folder": {": > /srv/f", "rm -f /srv/f; mkdir -p /srv/f", sumOf(""), "f"},
	} {
		t.Run(name, func(t *testing.T) {
			box := start(t, "alpine", "sleep", "300")
			asRoot(t, box, "sh", "-c", a.before)
			plant(t, box, "sync", a.do+`; exec /bin/sync "$@"`)
			if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o600, a.seen); !errors.Is(err, host.ErrChanged) {
				t.Errorf("got %v", err)
			}
			if got := asRoot(t, box, "sh", "-c", "ls -A /srv; cat /srv/f 2>/dev/null || true"); got != a.want {
				t.Errorf("the folder and the file hold %q, want %q", got, a.want)
			}
			asRoot(t, box, "sh", "-c", "! test -e /etc/nowhere")
		})
	}
}

// As on a file system without hard links.
func TestRealNoLinks(t *testing.T) {
	c := realClient(t)
	box := start(t, "alpine", "sleep", "300")
	plant(t, box, "ln", "touch /tmp/tried; exit 1")
	if err := c.WriteFile(t.Context(), box, "/srv/f", []byte("new"), 0o640, new(host.Sum)); err != nil {
		t.Fatal(err)
	}
	if got := asRoot(t, box, "sh", "-c", "ls -A /srv; cat /srv/f; stat -c ' %a %h' /srv/f; ls /tmp"); got != "f\nnew 640 1\ntried" {
		t.Errorf("got %q", got)
	}
}

// plant puts a script before a command of the container.
func plant(t *testing.T, box, command, script string) {
	t.Helper()
	file := "/usr/local/bin/" + command
	asRoot(t, box, "sh", "-c", `printf '#!/bin/sh\n%s\n' "$1" > "$2"; chmod 755 "$2"`, "sh", script, file)
}
