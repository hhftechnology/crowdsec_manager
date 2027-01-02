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

func TestDecisions(t *testing.T) {
	var argv []string
	c := NewCscli(execFunc(func(_ context.Context, a []string, _ io.Reader, out, _ io.Writer) error {
		argv = a
		_, err := out.Write(golden(t, "decisions-mixed.csv"))
		return err
	}), time.Second)
	sink := &memSink{live: map[int64]Decision{99: {ID: 99}}}
	if err := c.Decisions(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	// The same as the stream sends, except for ban 5: cscli prints only the newest of one address.
	stream, err := pull(t, string(golden(t, "stream-mixed.json")))
	if err != nil {
		t.Fatal(err)
	}
	want := slices.DeleteFunc(stream.text(), func(s string) bool { return strings.HasPrefix(s, "5 ") })
	if got := sink.text(); !slices.Equal(got, want) || len(sink.skipped) > 0 {
		t.Errorf("got\n%s\nwant\n%s\nskipped %q", strings.Join(got, "\n"), strings.Join(want, "\n"), sink.skipped)
	}
	full := []string{"cscli", "decisions", "list", "--all", "--limit=0", "-o", "raw"}
	if !slices.Equal(argv, full) || !slices.Equal(sink.begun, []bool{true}) {
		t.Errorf("ran %q, full %v", argv, sink.begun)
	}

	sink = &memSink{live: map[int64]Decision{99: {ID: 99}}}
	if err := c.RecentDecisions(t.Context(), 90*time.Minute, sink); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(argv, append(full, "--since=1h30m0s")) || !slices.Equal(sink.begun, []bool{false}) || sink.live[99].ID != 99 {
		t.Errorf("ran %q, full %v, bans %v", argv, sink.begun, sink.ids())
	}
	if err := c.RecentDecisions(t.Context(), 0, sink); err == nil {
		t.Error("the last 0 seconds were accepted; CrowdSec takes that as no limit")
	}
}

func TestNoDecisions(t *testing.T) {
	sink := &memSink{live: map[int64]Decision{99: {ID: 99}}}
	err := cscli(string(golden(t, "decisions-none.csv")), "", nil).Decisions(t.Context(), sink)
	if err != nil || len(sink.live) != 0 {
		t.Errorf("error %v, bans %v", err, sink.ids())
	}
}

// Read as "no bans", any of these would remove every ban.
func TestDecisionsNotComplete(t *testing.T) {
	list := string(golden(t, "decisions-mixed.csv"))
	head, _, _ := strings.Cut(list, "\n")
	for name, tc := range map[string]struct {
		out string
		end error
	}{
		"no output":                   {"", nil},
		"text instead of a list":      {"No active decisions\n", nil},
		"cut off":                     {list[:len(list)-1], nil},
		"failed after the list":       {list, &host.ExitError{Code: 1}},
		"failed after the header":     {head + "\n", &host.ExitError{Code: 1}},
		"host lost after some rows":   {list[:300], io.ErrUnexpectedEOF},
		"no values":                   {head + "\n1,cscli,\"Ip:\",r,ban,,,1,1h,false,1\n", nil},
		"more rows unknown than used": {head + "\n1,cscli,Ip:192.0.2.1,r,ban,,,1,1h,false,1\n2,cscli,Ip:x,r,ban,,,1,1h,false,1\n3,cscli,Ip:y,r,ban,,,1,1h,false,1\n", nil},
		"another form of address":     {head + "\n1,cscli,Ip:192.0.2.1:0,r,ban,,,1,1h,false,1\n", nil},
		"every row in another format": {head + "\n1,cscli,Ip:192.0.2.1,r,ban,,,1,tomorrow,false,1\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &memSink{live: map[int64]Decision{99: {ID: 99}}}
			if err := cscli(tc.out, "", tc.end).Decisions(t.Context(), sink); err == nil || sink.live[99].ID != 99 {
				t.Errorf("error %v, bans %v; want an error and the old ban", err, sink.ids())
			}
		})
	}
}

// Ended, simulated, and scopes that a profile made up: nothing of it is a ban for us, and nothing is wrong.
// But a whole list of other scopes could also be a new name for ours, so it is reported, once.
func TestOnlyDecisionsThatDoNotCount(t *testing.T) {
	sink := &memSink{live: map[int64]Decision{99: {ID: 99}}}
	rows := "1,cscli,Ip:192.0.2.1,r,ban,,,1,-1s,false,1\n2,cscli,Ip:192.0.2.1,r,ban,,,1,1h,true,1\n3,cscli,username:fred,r,ban,,,1,1h,false,1\n4,cscli,:x,r,ban,,,1,1h,false,1\n"
	err := cscli(string(golden(t, "decisions-none.csv"))+rows, "", nil).Decisions(t.Context(), sink)
	if err != nil || len(sink.live) != 0 || !slices.Equal(sink.skipped, []string{`decision 3: none of the 2 decisions in force has a scope that we can follow, this one has "username"`}) {
		t.Errorf("error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
}

// The limit of 1 MB is for a row, not for the list.
func TestLongListOfDecisions(t *testing.T) {
	var list strings.Builder
	list.Write(golden(t, "decisions-none.csv"))
	const many = 20_000
	for i := range many {
		_, _ = fmt.Fprintf(&list, "%d,CAPI,Ip:10.0.%d.%d,crowdsecurity/http-probing,ban,,,1,24h0m0s,false,1\n", i+1, i>>8, i&255)
	}
	sink := &memSink{}
	if err := cscli(list.String(), "", nil).Decisions(t.Context(), sink); err != nil || len(sink.live) != many || list.Len() < maxItem {
		t.Errorf("%d bytes: %d bans, error %v", list.Len(), len(sink.live), err)
	}
}

func TestDecisionsSinkFails(t *testing.T) {
	for _, at := range []string{"begin", "upsert", "commit"} {
		if err := cscli(string(golden(t, "decisions.csv")), "", nil).Decisions(t.Context(), &brokenSink{at: at}); !errors.Is(err, errDisk) {
			t.Errorf("%s: error = %v", at, err)
		}
	}
}
