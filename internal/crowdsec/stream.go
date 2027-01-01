package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Sink receives changes. Both methods must be safe to repeat:
// CrowdSec can report the same deletion in two answers in a row.
type Sink interface {
	// Begin is called before each answer. full means: this is everything, drop what is not in it.
	Begin(ctx context.Context, full bool) error
	Upsert(ctx context.Context, d Decision) error
	Delete(ctx context.Context, id int64) error
	// Commit makes the whole answer visible at once. It is not called if anything failed.
	Commit(ctx context.Context) error
}

// Stream follows CrowdSec's bans with one bouncer key per site.
// It is not safe for concurrent use: one goroutine per site owns it.
type Stream struct {
	Base   *url.URL // private address, never the public proxy
	Key    string
	Client *http.Client
	synced bool
}

// Pull asks for changes since the last Pull, or for everything when that is unknown.
//
// CrowdSec remembers per key what it already sent. If an answer was lost halfway,
// those changes would never come again, so any failure makes the next Pull a full one.
func (s *Stream) Pull(ctx context.Context, sink Sink) (err error) {
	full := !s.synced
	s.synced = false
	u := s.Base.JoinPath("v1/decisions/stream")
	if full {
		u.RawQuery = "startup=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", s.Key)
	req.Header.Set("User-Agent", "crowdsec-manager/v3")
	res, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("ask CrowdSec for changes: %w", err)
	}
	defer func() { err = errors.Join(err, res.Body.Close()) }()
	if res.StatusCode != http.StatusOK {
		return &StatusError{Code: res.StatusCode}
	}
	if err := sink.Begin(ctx, full); err != nil {
		return err
	}
	if err := decodeStream(ctx, res.Body, sink); err != nil {
		return fmt.Errorf("read CrowdSec changes: %w", err)
	}
	if err := sink.Commit(ctx); err != nil {
		return err
	}
	s.synced = true
	return nil
}

// StatusError is an answer other than 200. 401 and 403 must stop the sync, not retry:
// repeated refusals are what CrowdSec itself counts as an attack.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("CrowdSec answered %d", e.Code) }

// Permanent reports that trying again will not help.
func (e *StatusError) Permanent() bool {
	return e.Code == http.StatusUnauthorized || e.Code == http.StatusForbidden
}

type streamItem struct {
	ID       int64  `json:"id"`
	Duration string `json:"duration"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
}

// decodeStream reads {"new":[...],"deleted":[...]} one item at a time, so memory
// does not grow with the number of bans.
func decodeStream(ctx context.Context, r io.Reader, sink Sink) error {
	dec := json.NewDecoder(r)
	if err := expect(dec, json.Delim('{')); err != nil {
		return err
	}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return err
		}
		if name != "new" && name != "deleted" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		open, err := dec.Token()
		if err != nil {
			return err
		}
		if open == nil {
			continue // null means an empty list
		}
		if open != json.Delim('[') {
			return fmt.Errorf("%v: expected a list", name)
		}
		for dec.More() {
			var it streamItem
			if err := dec.Decode(&it); err != nil {
				return err
			}
			if err := apply(ctx, sink, name == "new", it); err != nil {
				return err
			}
		}
		if err := expect(dec, json.Delim(']')); err != nil {
			return err
		}
	}
	return expect(dec, json.Delim('}'))
}

func apply(ctx context.Context, sink Sink, isNew bool, it streamItem) error {
	if !isNew {
		return sink.Delete(ctx, it.ID)
	}
	left, err := time.ParseDuration(it.Duration)
	if err != nil {
		return fmt.Errorf("decision %d: %w", it.ID, err)
	}
	d := Decision{ID: it.ID, Origin: it.Origin, Scope: scope(it.Scope), Value: it.Value, Reason: it.Scenario, Action: it.Type, Left: left}
	if err := d.Validate(); err != nil {
		return err
	}
	return sink.Upsert(ctx, d)
}

func expect(dec *json.Decoder, want json.Delim) error {
	got, err := dec.Token()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("expected %v, got %v", want, got)
	}
	return nil
}
