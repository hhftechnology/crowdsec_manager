package crowdsec

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDecodeDecisionsCSV(t *testing.T) {
	var got []string
	for d, err := range DecodeDecisionsCSV(bytes.NewReader(golden(t, "decisions.csv"))) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%d %s %s %s %q", d.ID, d.Scope, d.Value, d.Action, d.Reason))
	}
	want := []string{
		`3 ip 2001:db8:4c::17 captcha "bad bot"`,
		`2 range 198.51.100.0/28 ban "Repeated, \"quoted\" reason"`,
		`1 ip 203.0.113.48 ban "crowdsecurity/http-probing"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDecodeDecisionsCSVProblems(t *testing.T) {
	const head = "id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n"
	for name, tc := range map[string]struct{ in, want string }{
		"no output":      {"", "not even the header"},
		"other text":     {"No active decisions\n", "is missing"},
		"only a header":  {head, ""},
		"number":         {head + "0,cscli,Ip:1.2.3.4,r,ban,,,1,1h,false,1\n", "not positive"},
		"no scope":       {head + "1,cscli,1.2.3.4,r,ban,,,1,1h,false,1\n", "no scope"},
		"no time":        {head + "1,cscli,Ip:1.2.3.4,r,ban,,,1,,false,1\n", "invalid duration"},
		"simulated":      {head + "1,cscli,Ip:1.2.3.4,r,ban,,,1,1h,maybe,1\n", "simulated"},
		"short row":      {head + "1,cscli,Ip:1.2.3.4\n", "wrong number of fields"},
		"broken header":  {"id,\"so", "read header"},
		"no newline":     {head + "1,cscli,Ip:1.2.3.4,r,ban,,,1,1h,false,1", "unexpected EOF"},
		"missing column": {"id,source,ip,reason,action\n", `"expiration" is missing`},
		"bad id":         {head + "x,cscli,Ip:1.2.3.4,r,ban,,,1,1h,false,1\n", "number"},
		"bad address":    {head + "1,cscli,Ip:1.2.3,r,ban,,,1,1h,false,1\n", "decision 1"},
		"cut off":        {head + "1,cscli,Ip:1.2.3.4,\"r", "extraneous or missing"},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			for _, e := range DecodeDecisionsCSV(strings.NewReader(tc.in)) {
				err = e
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDecodeDecisionsCSVGoesOn(t *testing.T) {
	in := "id,source,ip,reason,action,expiration,simulated\n1,cscli,Ip:nonsense,r,ban,1h,false\n2,cscli,Ip:192.0.2.0/24,r,ban,1h,true\n"
	var got []string
	for d, err := range DecodeDecisionsCSV(strings.NewReader(in)) {
		got = append(got, fmt.Sprintf("%d %s %v %v", d.ID, d.Scope, d.Simulate, err != nil))
	}
	if want := []string{"0  false true", "2 range true false"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, err := range DecodeDecisionsCSV(strings.NewReader(in)) {
		if err == nil {
			t.Error("the first row was accepted")
		}
		break // stopping early is fine
	}
}

func FuzzDecodeDecisionsCSV(f *testing.F) {
	f.Add(golden(f, "decisions.csv"))
	f.Add(golden(f, "decisions-mixed.csv"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ended := false
		for d, err := range DecodeDecisionsCSV(bytes.NewReader(b)) {
			if ended {
				t.Fatal("went on after an error of the whole list")
			}
			_, one := errors.AsType[*DecisionError](err)
			ended = err != nil && !one
			if err == nil && !usable(d) {
				t.Errorf("accepted an invalid decision: %+v", d)
			}
		}
	})
}

func FuzzDecodeStream(f *testing.F) {
	f.Add(golden(f, "stream-mixed.json"))
	f.Add(golden(f, "stream-delta.json"))
	f.Fuzz(func(t *testing.T, b []byte) {
		sink := &memSink{next: map[int64]Decision{}}
		if decodeStream(t.Context(), bytes.NewReader(b), &intake{sink: sink, full: true}) != nil {
			return
		}
		for _, d := range sink.next {
			if !usable(d) || d.Left <= 0 {
				t.Errorf("accepted an invalid decision: %+v", d)
			}
		}
	})
}

// usable says the same as newDecision in another way. A scope can be empty: cscli accepts and lists that.
func usable(d Decision) bool {
	_, notAddress := netip.ParseAddr(d.Value)
	_, notNetwork := netip.ParsePrefix(d.Value)
	return d.ID > 0 && d.Action != "" && (d.Value != "" || !streamed(d.Scope)) &&
		(d.Scope != "ip" || notAddress == nil) && (d.Scope != "range" || notNetwork == nil)
}
