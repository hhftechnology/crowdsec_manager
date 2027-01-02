package crowdsec

import (
	"context"
	"errors"
	"fmt"
)

// Sink receives changes. Upsert and Delete must be safe to repeat:
// CrowdSec can report the same deletion in two answers in a row.
//
// It gets the decisions about an address, a network, a country or an AS number that are in force.
// Left out without a word are those that only exist in simulation, that have ended, or that cscli
// lists with another scope, because CrowdSec does not stream those. When a full list has nothing but
// other scopes, Skip is called once for all of them.
type Sink interface {
	// Begin is called before each answer. full means: this is everything, drop what is not in it.
	Begin(ctx context.Context, full bool) error
	Upsert(ctx context.Context, d Decision) error
	// Delete is not called in a full answer.
	Delete(ctx context.Context, id int64) error
	// Skip reports one decision that can't be used, for the log. The answer goes on without it.
	Skip(ctx context.Context, problem *DecisionError)
	// Commit ends an answer that was read completely. It is not called if anything failed.
	// Changes become visible here, all at once. The bans of a full answer may be visible earlier,
	// because they are too many to hold back, but only Commit removes those that are not in it.
	Commit(ctx context.Context) error
}

// intake is one answer on its way into a Sink.
type intake struct {
	sink         Sink
	full         bool
	used         int
	unknown      int // in a format that we don't know
	firstUnknown *DecisionError
	other        int // in force, but with a scope that can't be followed
	firstOther   Decision
	lost         bool // a removal could not be read, and is still needed
}

func begin(ctx context.Context, sink Sink, full bool) (*intake, error) {
	return &intake{sink: sink, full: full}, sink.Begin(ctx, full)
}

// add hands on d, or err if that only concerns this one decision.
func (in *intake) add(ctx context.Context, d Decision, err error) error {
	if bad, ok := errors.AsType[*DecisionError](err); ok {
		if bad.format {
			if in.unknown == 0 {
				in.firstUnknown = bad
			}
			in.unknown++
		}
		in.sink.Skip(ctx, bad)
		return nil
	}
	if err != nil {
		return err
	}
	if d.Simulate || d.Left <= 0 {
		return nil
	}
	if !streamed(d.Scope) {
		if in.other == 0 {
			in.firstOther = d
		}
		in.other++
		return nil
	}
	in.used++
	return in.sink.Upsert(ctx, d)
}

// remove takes the decision away. A full answer has nothing to take away from.
func (in *intake) remove(ctx context.Context, id int64) error {
	if in.full {
		return nil
	}
	return in.sink.Delete(ctx, id)
}

// removalUnread reports a removal that could not be read. In a full answer it changes nothing.
func (in *intake) removalUnread(ctx context.Context, problem *DecisionError) {
	in.lost = in.lost || !in.full
	in.sink.Skip(ctx, problem)
}

// commit refuses a full answer of which less than half was understood: it would remove the bans that are in the rest.
func (in *intake) commit(ctx context.Context) error {
	if in.full && in.unknown > in.used {
		return fmt.Errorf("%d decisions could not be read and %d could, maybe this CrowdSec version is not supported; the first: %w", in.unknown, in.used, in.firstUnknown)
	}
	if in.full && in.used == 0 && in.other > 0 {
		// One report for all: it can be as it should, or our scopes have new names.
		in.sink.Skip(ctx, &DecisionError{ID: in.firstOther.ID, Err: fmt.Errorf(
			"none of the %d decisions in force has a scope that we can follow, this one has %q", in.other, in.firstOther.Scope)})
	}
	return in.sink.Commit(ctx)
}

// streamed reports whether CrowdSec's stream has decisions of this scope. It wants a list of names and
// has no word for "all", so scopes that a profile made up can't be followed.
func streamed(scope string) bool {
	switch scope {
	case "ip", "range", "country", "as":
		return true
	}
	return false
}
