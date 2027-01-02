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
// So does a removal in an answer of changes that could not be read.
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
	s.synced = !in.lost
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
	ID       int64   `json:"id"`
	Duration string  `json:"duration"`
	Origin   string  `json:"origin"`
	Scenario string  `json:"scenario"`
	Scope    string  `json:"scope"`
	Type     *string `json:"type"` // this and the value can be empty, which is not the same as missing
	Value    *string `json:"value"`
}

// decodeStream reads {"new":[...],"deleted":[...]} one item at a time, so memory
// does not grow with the number of bans. Both lists must be there: an answer of
// something else than CrowdSec must not look like "no bans".
func decodeStream(ctx context.Context, r io.Reader, in *intake) error {
	doc := newJSONReader(r)
	var hasNew, hasDeleted bool
	err := doc.object(func(name string) error {
		switch name {
		case "new":
			hasNew = true
			return doc.list(func() error { return readNew(ctx, doc, in) })
		case "deleted":
			hasDeleted = true
			return doc.list(func() error { return readDeleted(ctx, doc, in) })
		}
		return doc.skip()
	})
	if err != nil {
		return err
	}
	if !hasNew || !hasDeleted {
		return errors.New(`"new" or "deleted" is missing, so this is not CrowdSec's answer`)
	}
	return doc.end()
}

func readNew(ctx context.Context, doc *jsonReader, in *intake) error {
	var it streamItem
	if err := decodeItem(doc, &it); err != nil {
		if bad, ok := errors.AsType[*DecisionError](err); ok {
			bad.ID = it.ID
		}
		return in.add(ctx, Decision{}, err)
	}
	if it.Type == nil || it.Value == nil {
		return in.add(ctx, Decision{}, unknownFormat(it.ID, errors.New("type or value is missing")))
	}
	d, err := newDecision(Decision{ID: it.ID, Origin: it.Origin, Scope: it.Scope, Value: *it.Value, Reason: it.Scenario, Action: *it.Type}, it.Duration)
	if err == nil && !streamed(d.Scope) {
		err = unknownFormat(d.ID, fmt.Errorf("scope %q was not asked for", d.Scope))
	}
	return in.add(ctx, d, err)
}

// readDeleted needs only the number, so nothing else can stop a removal.
func readDeleted(ctx context.Context, doc *jsonReader, in *intake) error {
	var it struct {
		ID int64 `json:"id"`
	}
	err := decodeItem(doc, &it)
	if err == nil && it.ID <= 0 {
		err = unknownFormat(0, errors.New("a removal without a number"))
	}
	if bad, ok := errors.AsType[*DecisionError](err); ok {
		in.removalUnread(ctx, bad)
		return nil
	}
	if err != nil {
		return err
	}
	return in.remove(ctx, it.ID)
}

// decodeItem reads one value. A *DecisionError means that it has the wrong shape, but the document goes on.
func decodeItem(doc *jsonReader, v any) error {
	err := doc.decode(v)
	if wrong, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		return unknownFormat(0, wrong)
	}
	return err
}
