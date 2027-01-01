// Package crowdsec is the only place that talks to CrowdSec.
// Ban changes come from the local API stream; everything else uses cscli.
package crowdsec

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Decision is one ban, captcha or throttle.
type Decision struct {
	ID       int64
	Origin   string // who made it: crowdsec, cscli, CAPI, lists
	Scope    string // ip, range, country, as
	Value    string
	Reason   string
	Action   string // ban, captcha, throttle
	Left     time.Duration
	Simulate bool
}

// Validate checks values that will be stored or shown.
func (d Decision) Validate() error {
	if d.ID <= 0 {
		return fmt.Errorf("decision id %d: must be positive", d.ID)
	}
	switch d.Scope {
	case "ip":
		if _, err := netip.ParseAddr(d.Value); err != nil {
			return fmt.Errorf("decision %d: %w", d.ID, err)
		}
	case "range":
		if _, err := netip.ParsePrefix(d.Value); err != nil {
			return fmt.Errorf("decision %d: %w", d.ID, err)
		}
	case "":
		return fmt.Errorf("decision %d: no scope", d.ID)
	}
	return nil
}

func scope(s string) string { return strings.ToLower(s) }
