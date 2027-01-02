package crowdsec

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/core/allowlists"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestLists(t *testing.T) {
	got, err := Allowlists{Cscli: cscli(string(golden(t, "allowlists.json")), "", nil)}.Lists(t.Context())
	want := []allowlists.List{{Name: "family", About: "Home and family", Entries: 2}, {Name: "empty"}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %+v, %v; want %+v", got, err, want)
	}
}

func TestListsEmpty(t *testing.T) {
	for _, out := range []string{string(golden(t, "allowlists-none.json")), "[]", "null\n"} {
		if got, err := (Allowlists{Cscli: cscli(out, "", nil)}).Lists(t.Context()); err != nil || len(got) != 0 {
			t.Errorf("%q: got %+v, %v", out, got, err)
		}
	}
}

func TestListsNotReadable(t *testing.T) {
	for _, out := range []string{"", "No allowlists\n", "{}", "[{", `[{"name":1}]`, "[] x", `[1]`, `[{"name":"a","items":{}}]`, `[{"name":"a","items":[`, `[{"name":"a"`} {
		if got, err := (Allowlists{Cscli: cscli(out, "", nil)}).Lists(t.Context()); err == nil || got != nil {
			t.Errorf("%q: got %+v, %v; want an error", out, got, err)
		}
	}
}

func TestCreateExisting(t *testing.T) {
	failed := &host.ExitError{Code: 1}
	a := Allowlists{Cscli: cscli("", string(golden(t, "allowlist-exists.txt")), failed)}
	if err := a.Create(t.Context(), "family", "Home"); !errors.Is(err, allowlists.ErrExists) {
		t.Errorf("error = %v", err)
	}
	a = Allowlists{Cscli: cscli("", string(golden(t, "allowlist-missing.txt")), failed)}
	if err := a.AddToAllowlist(t.Context(), "nobody", allowlists.Entry{Value: "192.0.2.1"}); !errors.Is(err, allowlists.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}

func TestNameWithALineBreak(t *testing.T) {
	a := Allowlists{Cscli: cscli("", "Error: cscli allowlists create: allowlist 'a\nb' already exists\n", &host.ExitError{Code: 1})}
	if err := a.Create(t.Context(), "a\nb", ""); !errors.Is(err, allowlists.ErrExists) {
		t.Errorf("error = %v", err)
	}
}

// Only a sentence about an allowlist says that one is missing.
func TestAnotherMissingThing(t *testing.T) {
	for _, what := range []string{"bouncer 'family' not found", "machine 'family' already exists"} {
		err := Allowlists{Cscli: cscli("", "Error: cscli allowlists remove: "+what+"\n", &host.ExitError{Code: 1})}.RemoveFromAllowlist(t.Context(), "family", "192.0.2.1")
		if _, ok := errors.AsType[*CommandError](err); !ok {
			t.Errorf("%s: error = %v", what, err)
		}
	}
}

// CrowdSec takes "0s" as "never ends", and says that it added an entry with a negative time without doing so.
func TestEndOfAnAllowlistEntry(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for left, want := range map[time.Duration]string{
		-time.Second:            "",
		0:                       "",
		1:                       "1s",
		400 * time.Millisecond:  "1s",
		1400 * time.Millisecond: "1s",
		89*time.Second + 6e8:    "1m30s",
		90 * time.Minute:        "1h30m0s",
	} {
		var argv []string
		a := Allowlists{Now: func() time.Time { return now }, Cscli: NewCscli(execFunc(func(_ context.Context, a []string, _ io.Reader, _, _ io.Writer) error {
			argv = a
			return nil
		}), time.Second)}
		end := now.Add(left)
		err := a.AddToAllowlist(t.Context(), "family", allowlists.Entry{Value: "192.0.2.1", Expires: &end})
		if want == "" && (!errors.Is(err, allowlists.ErrInvalid) || argv != nil) || want != "" && (err != nil || !slices.Contains(argv, "--expiration="+want)) {
			t.Errorf("%v left: ran %q, error %v; want %q", left, argv, err, want)
		}
	}
}

// cscli ends well, but the entry keeps its old note and end.
func TestAddListedAddress(t *testing.T) {
	a := Allowlists{Cscli: cscli(string(golden(t, "allowlist-listed.txt")), "level=warning msg=\"value 192.0.2.0/29 already in allowlist\"\n", nil)}
	if err := a.AddToAllowlist(t.Context(), "family", allowlists.Entry{Value: "192.0.2.0/29"}); !errors.Is(err, allowlists.ErrExists) {
		t.Errorf("error = %v", err)
	}
	a = Allowlists{Cscli: cscli("added 1 values to allowlist x\nno new values for allowlist\n", "", nil)}
	if err := a.AddToAllowlist(t.Context(), "x\nno new values for allowlist", allowlists.Entry{Value: "192.0.2.0/29"}); err != nil {
		t.Errorf("error = %v", err)
	}
}

// Without its container CrowdSec is missing, not the allowlist.
func TestMissingContainerIsNotAMissingList(t *testing.T) {
	err := Allowlists{Cscli: cscli("", "", host.ErrNotFound)}.RemoveFromAllowlist(t.Context(), "family", "192.0.2.1")
	if errors.Is(err, allowlists.ErrNotFound) || !errors.Is(err, host.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}

// Whatever people type stays text and never becomes a flag.
func TestAllowlistCommands(t *testing.T) {
	var argv []string
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	end := now.Add(90 * time.Minute)
	a := Allowlists{Now: func() time.Time { return now }, Cscli: NewCscli(execFunc(func(_ context.Context, a []string, _ io.Reader, _, _ io.Writer) error {
		argv = a[1:]
		return nil
	}), time.Second)}
	for _, tc := range []struct {
		run  func() error
		want []string
	}{
		{func() error { return a.Create(t.Context(), "--name", "-d") }, []string{"allowlists", "create", "--description=-d", "--", "--name"}},
		{func() error {
			return a.AddToAllowlist(t.Context(), "--name", allowlists.Entry{Value: "192.0.2.1", Note: "-c", Expires: &end})
		}, []string{"allowlists", "add", "--comment=-c", "--expiration=1h30m0s", "--", "--name", "192.0.2.1"}},
		{func() error { return a.RemoveFromAllowlist(t.Context(), "--name", "192.0.2.1") }, []string{"allowlists", "remove", "--", "--name", "192.0.2.1"}},
	} {
		if err := tc.run(); err != nil || !slices.Equal(argv, tc.want) {
			t.Errorf("ran %q, error %v; want %q", argv, err, tc.want)
		}
	}
}
