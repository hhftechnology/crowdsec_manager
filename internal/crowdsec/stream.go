package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Without these two, CrowdSec leaves things out without telling:
//   - scopes: it only sends ip and range.
//   - dedup: of several bans of one address it only sends the longest. When that one is deleted it says
//     nothing, neither about the deletion nor about the ban that is still there.
const streamQuery = "dedup=false&scopes=ip,range,country,as"

// Stream follows CrowdSec's bans with one bouncer key per site.
// It is not safe for concurrent use: one goroutine per site owns it.
type Stream struct {
	Base *url.URL // private address, never the public proxy
	Key  string
	// Client sets the time limits. Pull never follows a redirect, whatever Client says: that would
	// hand the key to another address. Its transport should not use a proxy, for the same reason.
	Client *http.Client
	synced bool
}

// Pull asks for changes since the last Pull, or for everything when that is unknown.
//
// CrowdSec remembers per key what it already sent. If an answer was lost halfway,
// those changes would never come again, so any failure makes the next Pull a full one.
//
// When CrowdSec's own database fails during an answer, it ends the list early but properly. That
// can't be seen here, so ask for everything from time to time with a new Stream.
func (s *Stream) Pull(ctx context.Context, sink Sink) (err error) {
	full := !s.synced
	s.synced = false
	res, err := s.ask(ctx, full)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, res.Body.Close()) }()
	if res.StatusCode != http.StatusOK {
		return &StatusError{Code: res.StatusCode}
	}
	in, err := begin(ctx, sink, full)
	if err != nil {
		return err
	}
	if err := decodeStream(ctx, res.Body, in); err != nil {
		return fmt.Errorf("read CrowdSec changes: %w", err)
	}
	if err := in.commit(ctx); err != nil {
		return err
	}
	s.synced = true
	return nil
}

func (s *Stream) ask(ctx context.Context, full bool) (*http.Response, error) {
	u := s.Base.JoinPath("v1/decisions/stream")
	u.RawQuery = streamQuery
	if full {
		u.RawQuery += "&startup=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("ask CrowdSec for changes: %w", withoutURL(err))
	}
	req.Header.Set("X-Api-Key", s.Key)
	req.Header.Set("User-Agent", "crowdsec-manager/v3")
	client := *s.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask CrowdSec at %s for changes: %w", u.Host, withoutURL(err))
	}
	return res, nil
}

// withoutURL takes the address out of an error, because it can hold a name and a password.
func withoutURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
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
// does not grow with the number of bans. Both lists must be there: an answer of
// something else than CrowdSec must not look like "no bans".
func decodeStream(ctx context.Context, r io.Reader, in *intake) error {
	dec := json.NewDecoder(r)
	if err := expect(dec, json.Delim('{')); err != nil {
		return err
	}
	var hasNew, hasDeleted bool
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return err
		}
		switch name {
		case "new":
			hasNew = true
			err = eachItem(dec, func() error { return readNew(ctx, dec, in) })
		case "deleted":
			hasDeleted = true
			err = eachItem(dec, func() error { return readDeleted(ctx, dec, in) })
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return fmt.Errorf("%v: %w", name, err)
		}
	}
	if err := expect(dec, json.Delim('}')); err != nil {
		return err
	}
	if !hasNew || !hasDeleted {
		return errors.New(`"new" or "deleted" is missing, so this is not CrowdSec's answer`)
	}
	return expectEnd(dec)
}

func readNew(ctx context.Context, dec *json.Decoder, in *intake) error {
	var it streamItem
	if err := decodeItem(dec, &it); err != nil {
		if bad, ok := errors.AsType[*DecisionError](err); ok {
			bad.ID = it.ID
		}
		return in.add(ctx, Decision{}, err)
	}
	d, err := newDecision(Decision{ID: it.ID, Origin: it.Origin, Scope: it.Scope, Value: it.Value, Reason: it.Scenario, Action: it.Type}, it.Duration)
	return in.add(ctx, d, err)
}

// readDeleted needs only the number, so nothing else can stop a removal.
func readDeleted(ctx context.Context, dec *json.Decoder, in *intake) error {
	var it struct {
		ID int64 `json:"id"`
	}
	err := decodeItem(dec, &it)
	if err == nil && it.ID <= 0 {
		err = &DecisionError{Err: errors.New("a removal without a number"), format: true}
	}
	if err != nil {
		return in.add(ctx, Decision{}, err)
	}
	return in.remove(ctx, it.ID)
}

// decodeItem reads one value. A *DecisionError means that it has the wrong shape, but the document goes on.
func decodeItem(dec *json.Decoder, v any) error {
	err := dec.Decode(v)
	if wrong, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		return &DecisionError{Err: wrong, format: true}
	}
	return err
}

// eachItem calls read for each item of a list. null is an empty list.
func eachItem(dec *json.Decoder, read func() error) error {
	open, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	if err != nil || open == nil {
		return err
	}
	if open != json.Delim('[') {
		return fmt.Errorf("expected a list, got %v", open)
	}
	for dec.More() {
		if err := read(); err != nil {
			return err
		}
	}
	return expect(dec, json.Delim(']'))
}

func expect(dec *json.Decoder, want json.Delim) error {
	got, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("expected %v, got %v", want, got)
	}
	return nil
}

func expectEnd(dec *json.Decoder) error {
	_, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		err = errors.New("more text after the end")
	}
	return err
}
