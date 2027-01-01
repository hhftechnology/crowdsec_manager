// Package crowdsec is the only place that talks to CrowdSec.
// Ban changes come from the local API stream; everything else uses cscli.
package crowdsec

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Decision is one ban, captcha or throttle.
type Decision struct {
	ID       int64
	Origin   string // who made it: crowdsec, cscli, cscli-import, console, CAPI, lists
	Scope    string // ip, range, country, as, or a name that a profile made up; the first four are lower case
	Value    string // for ip an address, for range a network; written as CrowdSec sent it
	Reason   string
	Action   string        // ban, captcha, throttle
	Left     time.Duration // can be 0 or less in DecodeDecisionsCSV: then it has ended
	Simulate bool          // only recorded, nobody is stopped; a Sink never gets one
}

// DecisionError is one decision that could not be used. The rest of the answer is not affected.
type DecisionError struct {
	ID     int64 // 0 when even that could not be read
	Err    error
	format bool // CrowdSec never writes it like this, so maybe it changed the format
}

// Error is short enough for a log, whatever CrowdSec sent.
func (e *DecisionError) Error() string {
	return fmt.Sprintf("decision %d: %.300s", e.ID, e.Err.Error())
}
func (e *DecisionError) Unwrap() error { return e.Err }

func unknownFormat(id int64, err error) *DecisionError {
	return &DecisionError{ID: id, Err: err, format: true}
}

// newDecision checks what CrowdSec sent and tidies the scope. Every error is a *DecisionError.
//
// CrowdSec stores what it is told: "Ip" can hold a network, and "Range" a single address. A scope can be
// any text, also none. An action can be empty too, and so can the value of a country or AS number; those bans
// can't be used, but the format is the known one.
func newDecision(d Decision, left string) (Decision, error) {
	if d.ID <= 0 {
		return Decision{}, unknownFormat(0, fmt.Errorf("number %d is not positive", d.ID))
	}
	var err error
	if d.Left, err = time.ParseDuration(left); err != nil {
		return Decision{}, unknownFormat(d.ID, err)
	}
	switch s := strings.ToLower(d.Scope); s {
	case "ip", "range":
		if d.Scope, err = addressScope(d.Value); err != nil {
			return Decision{}, unknownFormat(d.ID, err)
		}
	case "country", "as":
		d.Scope = s
		if d.Value == "" {
			return Decision{}, &DecisionError{ID: d.ID, Err: errors.New("no value")}
		}
	}
	if d.Action == "" {
		return Decision{}, &DecisionError{ID: d.ID, Err: errors.New("no action")}
	}
	return d, nil
}

func addressScope(value string) (string, error) {
	if a, err := netip.ParseAddr(value); err == nil && a.Zone() == "" {
		return "ip", nil
	}
	if _, err := netip.ParsePrefix(value); err != nil {
		return "", fmt.Errorf("%q is not an address or a network", value)
	}
	return "range", nil
}
