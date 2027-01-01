package crowdsec

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/core/allowlists"
)

// Allowlists connects the allowlists feature to cscli.
type Allowlists struct {
	Cscli *Cscli
	Now   func() time.Time
}

// AddToAllowlist implements allowlists.CrowdSec.
func (a Allowlists) AddToAllowlist(ctx context.Context, list string, e allowlists.Entry) error {
	args := []string{"allowlists", "add"}
	if e.Note != "" {
		args = append(args, "--comment="+e.Note)
	}
	if e.Expires != nil {
		args = append(args, "--expiration="+e.Expires.Sub(a.Now()).Round(time.Second).String())
	}
	return a.run(ctx, append(args, "--", list, e.Value)...)
}

// RemoveFromAllowlist implements allowlists.CrowdSec.
func (a Allowlists) RemoveFromAllowlist(ctx context.Context, list, value string) error {
	return a.run(ctx, "allowlists", "remove", "--", list, value)
}

func (a Allowlists) run(ctx context.Context, args ...string) error {
	err := a.Cscli.Run(ctx, nil, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }, args...)
	if err != nil && strings.Contains(err.Error(), "not found") {
		return allowlists.ErrNotFound
	}
	return err
}
