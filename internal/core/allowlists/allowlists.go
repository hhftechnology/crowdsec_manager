// Package allowlists holds the rules for addresses that are never banned.
// Core packages know nothing about HTTP, Docker or any proxy.
package allowlists

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Errors the API turns into stable codes.
var (
	ErrNotFound = errors.New("allowlist not found")
	ErrInvalid  = errors.New("not valid")
	ErrExists   = errors.New("already exists")
)

// List is one allowlist, without its entries.
type List struct {
	Name, About string
	Entries     int
}

// Entry is one allowed address or range.
type Entry struct {
	Value   string     `json:"value"`
	Note    string     `json:"note,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
}

// CrowdSec is what this feature needs from CrowdSec, and no more.
type CrowdSec interface {
	// AddToAllowlist returns ErrExists when the address is listed already: then nothing changed.
	AddToAllowlist(ctx context.Context, list string, e Entry) error
	RemoveFromAllowlist(ctx context.Context, list, value string) error
}

// Activity records who did what.
type Activity interface {
	Record(ctx context.Context, who, what string) error
}

// Service holds the rules for one site.
type Service struct {
	CrowdSec CrowdSec
	Activity Activity
	Now      func() time.Time
}

// Add allows an address. Removing the returned value undoes it.
// An address that is listed already is ErrExists: it keeps its note and end, and removing it would undo something else.
func (s *Service) Add(ctx context.Context, who, list string, e Entry) (Entry, error) {
	v, err := normalise(e.Value)
	if err != nil {
		return Entry{}, err
	}
	e.Value = v
	if e.Expires != nil && !e.Expires.After(s.Now()) {
		return Entry{}, fmt.Errorf("%w: the end date is in the past", ErrInvalid)
	}
	if err := s.CrowdSec.AddToAllowlist(ctx, list, e); err != nil {
		return Entry{}, err
	}
	return e, s.Activity.Record(ctx, who, "Allowed "+e.Value)
}

func normalise(v string) (string, error) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return "", fmt.Errorf("%w: %q is not an address or range", ErrInvalid, v)
	}
	if p.Bits() == 0 {
		return "", fmt.Errorf("%w: this would allow everyone", ErrInvalid)
	}
	return p.Masked().String(), nil
}
