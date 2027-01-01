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
// lists with another scope, because CrowdSec does not stream those.
type Sink interface {
	// Begin is called before each answer. full means: this is everything, drop what is not in it.
	Begin(ctx context.Context, full bool) error
	Upsert(ctx context.Context, d Decision) error
	// Delete is not called in a full answer.
	Delete(ctx context.Context, id int64) error
	// Skip reports one decision that can't be used, for the log. The answer goes on without it.
	Skip(ctx context.Context, problem *DecisionError)
	// Commit makes the whole answer visible at once. It is not called if anything failed.
	Commit(ctx context.Context) error
}

// intake is one answer on its way into a Sink.
type intake struct {
	sink    Sink
	full    bool
	used    int
	unknown *DecisionError // the first one in a format that we don't know
	lost    bool           // a removal could not be read
}

func begin(ctx context.Context, sink Sink, full bool) (*intake, error) {
	return &intake{sink: sink, full: full}, sink.Begin(ctx, full)
}

// add hands on d, or err if that only concerns this one decision.
func (in *intake) add(ctx context.Context, d Decision, err error) error {
	if bad, ok := errors.AsType[*DecisionError](err); ok {
		if bad.format && in.unknown == nil {
			in.unknown = bad
		}
		in.sink.Skip(ctx, bad)
		return nil
	}
	if err != nil {
		return err
	}
	if d.Simulate || d.Left <= 0 || !streamed(d.Scope) {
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

// commit refuses a full answer with decisions of which none was understood. Taken as "no bans", it would remove all of them.
func (in *intake) commit(ctx context.Context) error {
	if in.full && in.used == 0 && in.unknown != nil {
		return fmt.Errorf("no decision could be read, maybe this CrowdSec version is not supported: %w", in.unknown)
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
