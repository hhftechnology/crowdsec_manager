package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// HasStreamKey reports whether CrowdSec has a bouncer key called name. After an error it is not known:
// a list that stopped early must not look like one without the key.
func (c *Cscli) HasStreamKey(ctx context.Context, name string) (bool, error) {
	found := false
	err := c.Run(ctx, nil, func(r io.Reader) error {
		doc := newJSONReader(r)
		if err := doc.expect('['); err != nil {
			return err
		}
		for doc.more() {
			var it struct {
				Name string `json:"name"`
			}
			if err := doc.decode(&it); err != nil {
				return err
			}
			if it.Name == "" {
				return errors.New("a bouncer without a name")
			}
			found = found || it.Name == name
		}
		if err := doc.expect(']'); err != nil {
			return err
		}
		return doc.end()
	}, "bouncers", "list", "-o", "json")
	if err != nil {
		return false, fmt.Errorf("look for the stream key: %w", err)
	}
	return found, nil
}
