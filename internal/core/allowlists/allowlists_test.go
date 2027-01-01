package allowlists

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fake struct{ added, log []string }

func (f *fake) AddToAllowlist(_ context.Context, list string, e Entry) error {
	if list != "family" {
		return ErrNotFound
	}
	if e.Value == "192.0.2.99" {
		return ErrExists
	}
	f.added = append(f.added, e.Value)
	return nil
}
func (f *fake) RemoveFromAllowlist(context.Context, string, string) error { return nil }
func (f *fake) Record(_ context.Context, who, what string) error {
	f.log = append(f.log, who+": "+what)
	return nil
}

func TestAdd(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	for name, tc := range map[string]struct {
		list    string
		entry   Entry
		want    string
		wantErr error
	}{
		"address":               {"family", Entry{Value: " 192.0.2.200 "}, "192.0.2.200", nil},
		"range is tidied":       {"family", Entry{Value: "192.0.2.5/29"}, "192.0.2.0/29", nil},
		"IPv4 written as IPv6":  {"family", Entry{Value: "::ffff:192.0.2.1"}, "192.0.2.1", nil},
		"not an address":        {"family", Entry{Value: "my phone"}, "", ErrInvalid},
		"everyone":              {"family", Entry{Value: "0.0.0.0/0"}, "", ErrInvalid},
		"ends in the past":      {"family", Entry{Value: "192.0.2.1", Expires: &past}, "", ErrInvalid},
		"list does not exist":   {"friends", Entry{Value: "192.0.2.1"}, "", ErrNotFound},
		"already listed":        {"family", Entry{Value: "192.0.2.99"}, "", ErrExists},
		"looks like a cli flag": {"family", Entry{Value: "--config=/tmp/x"}, "", ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{}
			s := Service{CrowdSec: f, Activity: f, Now: func() time.Time { return now }}
			got, err := s.Add(t.Context(), "maya", tc.list, tc.entry)
			if !errors.Is(err, tc.wantErr) || got.Value != tc.want {
				t.Errorf("got %q, %v; want %q, %v", got.Value, err, tc.want, tc.wantErr)
			}
			if changed := len(f.added) > 0; changed != (tc.wantErr == nil) || len(f.log) != len(f.added) {
				t.Errorf("added %v, activity %v", f.added, f.log)
			}
		})
	}
}
