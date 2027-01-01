package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrBadBan means a ban cannot be stored as it is. The text around it names the field. It is also
// the answer to a scope other than ip, range, country and as: CrowdSec lets people invent scopes.
var ErrBadBan = errors.New("cannot store this ban")

// The numbers that the schema gives to scopes.
const (
	scopeIP = iota + 1
	scopeRange
	scopeCountry
	scopeAS
)

// maxBansAt is the most bans that BansAt returns.
const maxBansAt = 1000

// Ban is one decision of CrowdSec.
type Ban struct {
	ID    int64  // CrowdSec's own number, unique per site only
	Scope string // ip, range, country or as; upper and lower case are the same
	// First and Last are the ends of one network, or the same address twice. CrowdSec also sends
	// networks with the scope ip: those are stored as a range. For a country or an AS the ends are
	// ignored. IPv4 inside IPv6 is stored as IPv4 when both ends are, and a zone is dropped.
	First, Last            netip.Addr
	Value                  string // the country or the AS number; ignored for ip and range
	Action, Reason, Origin string
	Ends                   time.Time // kept in whole seconds
}

// row is a ban that was checked, in the form that is stored.
type row struct {
	id                            int64
	scope                         int
	first, last                   netip.Addr
	value, action, reason, origin string
	ends                          int64
}

// wrong is the error for a field that cannot be stored.
func (b Ban) wrong(field, why string) error {
	return fmt.Errorf("ban %d: %s %s: %w", b.ID, field, why, ErrBadBan)
}

// check returns the ban as it is stored, or an error that names the wrong field.
func (b Ban) check() (row, error) {
	r := row{id: b.ID, action: b.Action, reason: b.Reason, origin: b.Origin, ends: b.Ends.Unix()}
	if b.ID <= 0 {
		return row{}, b.wrong("ID", "must be positive")
	}
	if b.Ends.IsZero() {
		return row{}, b.wrong("Ends", "is missing")
	}
	switch strings.ToLower(b.Scope) {
	case "ip":
		r.scope = scopeIP
	case "range":
		r.scope = scopeRange
	case "country":
		r.scope = scopeCountry
	case "as":
		r.scope = scopeAS
	default:
		return row{}, b.wrong("Scope", fmt.Sprintf("%q is unknown", b.Scope))
	}
	if r.scope == scopeIP || r.scope == scopeRange {
		var err error
		if r.first, r.last, err = b.ends(); r.first != r.last {
			r.scope = scopeRange
		}
		return r, err
	}
	if b.Value == "" {
		return row{}, b.wrong("Value", "is missing")
	}
	r.value = b.Value
	return r, nil
}

// ends returns the first and last address as they are stored.
func (b Ban) ends() (first, last netip.Addr, err error) {
	first, last = b.First.WithZone(""), b.Last.WithZone("")
	if first.Is4In6() && last.Is4In6() { // the last address of ::/80 looks like IPv4 too, but the first does not
		first, last = first.Unmap(), last.Unmap()
	}
	switch {
	case !first.IsValid():
		err = b.wrong("First", "is not an address")
	case !last.IsValid():
		err = b.wrong("Last", "is not an address")
	case first.BitLen() != last.BitLen():
		err = b.wrong("Last", "is of another family than First")
	case last.Less(first):
		err = b.wrong("Last", "is before First")
	case !oneNetwork(first, last):
		err = b.wrong("Last", "does not end the network that starts at First")
	}
	return first, last, err
}

// oneNetwork reports whether the addresses are the ends of one CIDR network. BansAt depends on it.
func oneNetwork(first, last netip.Addr) bool {
	a, b := first.AsSlice(), last.AsSlice()
	host := false // true from the first bit that differs: then first has only 0 and last only 1
	for i := range len(a) * 8 {
		x, y := a[i/8]>>(7-i%8)&1, b[i/8]>>(7-i%8)&1
		host = host || x != y
		if host && (x != 0 || y != 1) {
			return false
		}
	}
	return true
}

// BansAt returns the bans on ranges and addresses that contain a and have not ended at now,
// lowest number first and at most 1,000. Bans on countries and networks (AS) are not part of it.
func (db *DB) BansAt(ctx context.Context, site int64, a netip.Addr, now time.Time) ([]Ban, error) {
	if !a.IsValid() {
		return nil, errors.New("look up bans: no address")
	}
	bans, err := db.bansAt(ctx, site, a.Unmap().WithZone(""), now)
	if err == nil && len(bans) == 0 {
		err = checkSite(ctx, db.read, site) // "not banned" would be a wrong answer for a site that is not there
	}
	if err != nil {
		return nil, fmt.Errorf("look up bans on %v for site %d in %s: %w", a, site, db.path, err)
	}
	return bans, nil
}

// bansAt asks for each network that could contain a, by its first address: 33 for IPv4, 129 for IPv6.
// Comparing with first <= a instead would read half the index. Without statistics SQLite would
// rather read all bans of the site, so the index is named.
func (db *DB) bansAt(ctx context.Context, site int64, a netip.Addr, now time.Time) ([]Ban, error) {
	size := a.BitLen() / 8
	args := make([]any, 0, a.BitLen()+6)
	for bits := range a.BitLen() + 1 {
		args = append(args, netip.PrefixFrom(a, bits).Masked().Addr().AsSlice())
	}
	//nolint:gosec // G202: only question marks are added
	query := `SELECT d.id, d.scope, d.first, d.last, action.text, reason.text, origin.text, d.ends
		FROM decision d INDEXED BY decision_addr
		JOIN word action ON action.id = d.action
		JOIN word reason ON reason.id = d.reason
		JOIN word origin ON origin.id = d.origin
		WHERE d.first IN (?` + strings.Repeat(",?", a.BitLen()) + `)
		AND d.last >= ? AND length(d.first) = ? AND d.site = ? AND d.ends > ?
		ORDER BY d.id LIMIT ?`
	rows, err := db.read.QueryContext(ctx, query, append(args, a.AsSlice(), size, site, now.Unix(), maxBansAt)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var bans []Ban
	for rows.Next() {
		b, err := scanBan(rows)
		if err != nil {
			return nil, err
		}
		bans = append(bans, b)
	}
	return bans, rows.Err()
}

func scanBan(rows *sql.Rows) (Ban, error) {
	var b Ban
	var scope int
	var first, last []byte
	var ends int64
	if err := rows.Scan(&b.ID, &scope, &first, &last, &b.Action, &b.Reason, &b.Origin, &ends); err != nil {
		return Ban{}, err
	}
	b.Scope = "ip"
	if scope == scopeRange {
		b.Scope = "range"
	}
	b.First, _ = netip.AddrFromSlice(first) // the question only matches 4 or 16 bytes
	b.Last, _ = netip.AddrFromSlice(last)
	b.Ends = time.Unix(ends, 0).UTC()
	return b, nil
}
