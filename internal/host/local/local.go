// Package local reaches the machine this server runs on, where CrowdSec and the proxy are systemd units.
package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Host is this machine. A target is the name of a systemd unit. Only Service and Logs use it:
// commands and files belong to the machine, not to a unit.
type Host struct {
	roots []string
}

var _ host.Host = (*Host)(nil)

// New returns this machine. Files can be read and written only inside roots, which are absolute paths.
// A root may be missing: it is opened at each use, so CrowdSec can be installed, or installed again, later.
func New(roots ...string) (*Host, error) {
	h := &Host{}
	for _, root := range roots {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("folder %q is not an absolute path", root)
		}
		h.roots = append(h.roots, filepath.Clean(root))
	}
	return h, nil
}

// Exec runs argv on this machine; the target plays no part. Cancelling ctx kills the command and all
// it started. Exec then returns even if stdin never ends, and a Read of it that hangs stays behind.
func (h *Host) Exec(ctx context.Context, _ string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("run a command: it is empty")
	}
	return run(ctx, command(ctx, argv...), stdin, stdout, stderr)
}
