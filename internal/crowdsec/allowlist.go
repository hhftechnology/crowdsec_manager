package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// Lists returns every allowlist with the number of its entries.
func (a Allowlists) Lists(ctx context.Context) ([]allowlists.List, error) {
	var lists []allowlists.List
	err := a.Cscli.Run(ctx, nil, func(r io.Reader) error {
		dec := json.NewDecoder(r)
		if err := eachItem(dec, func() error {
			var it struct {
				Name        string     `json:"name"`
				Description string     `json:"description"`
				Items       []struct{} `json:"items"` // only counted
			}
			if err := dec.Decode(&it); err != nil {
				return err
			}
			lists = append(lists, allowlists.List{Name: it.Name, About: it.Description, Entries: len(it.Items)})
			return nil
		}); err != nil {
			return fmt.Errorf("read allowlists: %w", err)
		}
		return expectEnd(dec)
	}, "allowlists", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	return lists, nil
}

// Create makes an empty allowlist. A taken name is allowlists.ErrExists.
func (a Allowlists) Create(ctx context.Context, name, about string) error {
	return a.run(ctx, "allowlists", "create", "--description="+about, "--", name)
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

// run turns "allowlist 'x' not found" and "allowlist 'x' already exists" into errors of the feature.
// Other things can be missing too, such as the container, so the whole sentence counts.
func (a Allowlists) run(ctx context.Context, args ...string) error {
	err := a.Cscli.Run(ctx, nil, discard, args...)
	if failed, ok := errors.AsType[*CommandError](err); ok && strings.HasPrefix(failed.Message, "allowlist '") {
		switch {
		case strings.HasSuffix(failed.Message, "' not found"):
			return allowlists.ErrNotFound
		case strings.HasSuffix(failed.Message, "' already exists"):
			return allowlists.ErrExists
		}
	}
	return err
}
