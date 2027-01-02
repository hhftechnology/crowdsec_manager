package crowdsec

import (
	"context"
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
	err := a.Cscli.Run(ctx, nil, func(r io.Reader) (err error) {
		lists, err = decodeLists(r)
		return err
	}, "allowlists", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	return lists, nil
}

// decodeLists reads the entries one at a time and only counts them: there can be many.
func decodeLists(r io.Reader) ([]allowlists.List, error) {
	var lists []allowlists.List
	doc := newJSONReader(r)
	err := doc.list(func() error {
		var l allowlists.List
		err := doc.object(func(name string) error {
			switch name {
			case "name":
				return doc.decode(&l.Name)
			case "description":
				return doc.decode(&l.About)
			case "items":
				return doc.list(func() error { l.Entries++; return doc.decode(&struct{}{}) })
			}
			return doc.skip()
		})
		lists = append(lists, l)
		return err
	})
	if err == nil {
		err = doc.end()
	}
	if err != nil {
		return nil, fmt.Errorf("read allowlists: %w", err)
	}
	return lists, nil
}

// Create makes an empty allowlist. A taken name is allowlists.ErrExists.
func (a Allowlists) Create(ctx context.Context, name, about string) error {
	return a.run(ctx, discard, "allowlists", "create", "--description="+about, "--", name)
}

// AddToAllowlist implements allowlists.CrowdSec. An address that is already listed is allowlists.ErrExists,
// because CrowdSec then keeps the old note and end. An entry that has ended counts until CrowdSec cleans up,
// although it no longer shows it.
func (a Allowlists) AddToAllowlist(ctx context.Context, list string, e allowlists.Entry) error {
	args := []string{"allowlists", "add"}
	if e.Note != "" {
		args = append(args, "--comment="+e.Note)
	}
	if e.Expires != nil {
		left := e.Expires.Sub(a.Now())
		if left <= 0 {
			return fmt.Errorf("%w: the end date is in the past", allowlists.ErrInvalid)
		}
		// CrowdSec takes 0 as "never ends".
		args = append(args, "--expiration="+max(left.Round(time.Second), time.Second).String())
	}
	var said []byte
	err := a.run(ctx, func(r io.Reader) (err error) {
		said, err = io.ReadAll(io.LimitReader(r, 4<<10))
		return err
	}, append(args, "--", list, e.Value)...)
	if err == nil && strings.TrimSpace(string(said)) == "no new values for allowlist" {
		return allowlists.ErrExists
	}
	return err
}

// RemoveFromAllowlist implements allowlists.CrowdSec.
func (a Allowlists) RemoveFromAllowlist(ctx context.Context, list, value string) error {
	return a.run(ctx, discard, "allowlists", "remove", "--", list, value)
}

// run turns "allowlist 'x' not found" and "allowlist 'x' already exists" into errors of the feature.
// Other things can be missing too, such as the container, so the whole sentence counts.
func (a Allowlists) run(ctx context.Context, read func(io.Reader) error, args ...string) error {
	err := a.Cscli.Run(ctx, nil, read, args...)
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
