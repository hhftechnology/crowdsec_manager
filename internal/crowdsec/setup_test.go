package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestVersion(t *testing.T) {
	for out, want := range map[string]string{
		string(golden(t, "version.txt")): "1.8.3",
		"version: v1.7.8-63227459\n":     "1.7.8",
		"version: 1.8.0\n":               "1.8.0",
		"":                               "",
		"version: unknown\n":             "",
		"crowdsec 1.8.3\n":               "",
	} {
		got, err := cscli(out, "", nil).Version(t.Context())
		if got != want || (err == nil) != (want != "") {
			t.Errorf("version of %.30q = %q, %v; want %q", out, got, err, want)
		}
	}
	if _, err := cscli("version: v1.8.3\n", "", &host.ExitError{Code: 1}).Version(t.Context()); err == nil {
		t.Error("a failed command gave a version")
	}
}

// Made up, in the form that CrowdSec uses.
const madeUpKey = "not+a/real+key+only+for+this+test0123456789"

// keyHost plays `bouncers delete` and `bouncers add`.
type keyHost struct {
	calls       [][]string
	delErr      error
	out, stderr string
	addErr      error
}

func (k *keyHost) Exec(_ context.Context, argv []string, _ io.Reader, out, stderr io.Writer) error {
	k.calls = append(k.calls, argv)
	if argv[2] == "delete" {
		return k.delErr
	}
	_, _ = io.WriteString(stderr, k.stderr)
	if _, err := io.WriteString(out, k.out); err != nil {
		return err
	}
	return k.addErr
}

func TestAddStreamKeyReplacesOld(t *testing.T) {
	h := &keyHost{out: madeUpKey} // cscli prints no newline after it
	key, err := NewCscli(h, time.Second).AddStreamKey(t.Context(), "--crowdsec-manager")
	if err != nil || key != madeUpKey {
		t.Errorf("key %q, error %v", key, err)
	}
	want := [][]string{
		{"cscli", "bouncers", "delete", "--ignore-missing", "--", "--crowdsec-manager"},
		{"cscli", "bouncers", "add", "-o", "raw", "--", "--crowdsec-manager"},
	}
	if !slices.EqualFunc(h.calls, want, slices.Equal[[]string]) {
		t.Errorf("ran %q", h.calls)
	}
}

func TestAddStreamKeyStopsWhenTheOldStays(t *testing.T) {
	h := &keyHost{delErr: &host.ExitError{Code: 1, Stderr: "Error: cscli bouncers delete: database is locked\n"}, out: madeUpKey}
	_, err := NewCscli(h, time.Second).AddStreamKey(t.Context(), "crowdsec-manager")
	if err == nil || !strings.Contains(err.Error(), "database is locked") || len(h.calls) != 1 {
		t.Errorf("error %v after %q", err, h.calls)
	}
}

func TestKeyIsNeverInAnError(t *testing.T) {
	exit := &host.ExitError{Code: 1, Stderr: "level=fatal msg=" + madeUpKey}
	for name, tc := range map[string]struct {
		h    keyHost
		is   error
		want string
	}{
		"fails after printing it":   {keyHost{out: madeUpKey, addErr: exit}, nil, "code 1"},
		"fails and prints it twice": {keyHost{out: madeUpKey, stderr: "Error: " + madeUpKey, addErr: exit}, nil, "code 1"},
		"host tells it":             {keyHost{addErr: errors.New("could not write " + madeUpKey)}, nil, "left out"},
		"container is gone":         {keyHost{addErr: fmt.Errorf("%s: %w", madeUpKey, host.ErrNotFound)}, host.ErrNotFound, "not found"},
		"too slow":                  {keyHost{out: madeUpKey, addErr: context.DeadlineExceeded}, context.DeadlineExceeded, "deadline"},
		"text around it":            {keyHost{out: "API key for 'x':\n\n   " + madeUpKey + "\n"}, nil, "not a key"},
		"two lines":                 {keyHost{out: madeUpKey + "\n" + madeUpKey + "\n"}, nil, "not a key"},
		"too long":                  {keyHost{out: strings.Repeat(madeUpKey, 100)}, nil, "not a key"},
		"too short":                 {keyHost{out: madeUpKey[:8]}, nil, "not a key"},
		"nothing":                   {keyHost{}, nil, "not a key"},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := NewCscli(&tc.h, time.Second).AddStreamKey(t.Context(), "crowdsec-manager")
			if key != "" || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("key %q, error %v; want %q", key, err, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %v is not %v", err, tc.is)
			}
			for e := err; e != nil; e = errors.Unwrap(e) {
				if strings.Contains(fmt.Sprintf("%v %+v %#v", e, e, e), madeUpKey[:8]) {
					t.Errorf("the key is in %#v", e)
				}
			}
			if ended, ok := errors.AsType[*host.ExitError](err); ok && ended.Stderr != "" {
				t.Errorf("error still has what the command printed")
			}
		})
	}
}
