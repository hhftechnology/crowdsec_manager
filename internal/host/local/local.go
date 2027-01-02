// Package local reaches the machine this server runs on, where CrowdSec and the proxy are systemd units.
package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Host is this machine. A target is the name of a systemd unit. Only Service and Logs use it:
// commands and files belong to the machine, not to a unit. It is "name.service" or a name without a
// type, and comes from the configured units, never from the text of a request.
type Host struct {
	roots []string
}

var _ host.Host = (*Host)(nil)

// New returns this machine. Files can be read and written only inside roots, which are absolute paths.
// A root may be missing: it is opened at each use, so CrowdSec can be installed, or installed again, later.
// That also means the folders above a root must be writable only by users we trust. A root inside another
// one adds nothing and is dropped: who can write in the outer one could put a link in its place.
func New(roots ...string) (*Host, error) {
	var cleaned []string
	for _, root := range roots {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("folder %q is not an absolute path", root)
		}
		cleaned = append(cleaned, filepath.Clean(root))
	}
	// Cleaned and sorted, a folder comes before what is in it.
	slices.Sort(cleaned)
	h := &Host{}
	for _, root := range cleaned {
		if !slices.ContainsFunc(h.roots, func(outer string) bool { _, in := below(outer, root); return in }) {
			h.roots = append(h.roots, root)
		}
	}
	return h, nil
}

// Exec runs argv on this machine; the target plays no part. The command sees only the part of our
// environment that it needs. When ctx ends, or when the command left something behind that keeps its
// output open for 2 seconds, its process group is killed. A process that left the group lives on.
func (h *Host) Exec(ctx context.Context, _ string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("run a command: it is empty")
	}
	return run(ctx, command(ctx, argv...), stdin, stdout, stderr)
}
