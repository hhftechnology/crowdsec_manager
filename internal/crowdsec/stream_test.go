package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestStreamFollowsChanges(t *testing.T) {
	s, asked := fakeLAPI(t, body(golden(t, "stream-startup.json")), body(golden(t, "stream-delta.json")), body(golden(t, "stream-idle.json")))
	sink := &memSink{}
	for i, want := range [][]int64{{1, 2, 3}, {2, 3, 4}, {2, 3, 4}} { // the third answer repeats a deletion
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
		if got := sink.ids(); !slices.Equal(got, want) {
			t.Errorf("after pull %d: bans %v, want %v", i+1, got, want)
		}
	}
	const all = "/v1/decisions/stream?dedup=false&scopes=ip,range,country,as"
	if want := []string{all + "&startup=true", all, all}; !slices.Equal(*asked, want) {
		t.Errorf("asked %v", *asked)
	}
}

func TestStreamStartsOverAfterALostAnswer(t *testing.T) {
	full, delta := golden(t, "stream-startup.json"), golden(t, "stream-delta.json")
	s, asked := fakeLAPI(t, body(full), body(delta[:len(delta)/2]), body(full))
	sink := &memSink{}
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	if err := s.Pull(t.Context(), sink); err == nil {
		t.Fatal("half an answer was accepted")
	}
	if got := sink.ids(); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Errorf("a failed pull changed the bans: %v", got)
	}
	if err := s.Pull(t.Context(), sink); err != nil {
		t.Fatal(err)
	}
	if last := (*asked)[2]; !strings.Contains(last, "startup=true") {
		t.Errorf("after a lost answer asked %s, want everything", last)
	}
}

func TestStreamRefusedKeyIsPermanent(t *testing.T) {
	s, _ := fakeLAPI(t, func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) })
	err := s.Pull(t.Context(), &memSink{})
	if se, ok := errors.AsType[*StatusError](err); !ok || !se.Permanent() {
		t.Errorf("error = %v, want a permanent StatusError", err)
	}
}

// A full answer with 100,000 bans must not be held in memory.
func TestStreamMemoryStaysFlat(t *testing.T) {
	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, `{"new":[`)
		for i := range 100_000 {
			sep := ","
			if i == 0 {
				sep = ""
			}
			_, _ = fmt.Fprintf(pw, `%s{"duration":"4h0m0s","id":%d,"origin":"CAPI","scenario":"http:scan","scope":"Ip","type":"ban","value":"10.%d.%d.%d"}`, sep, i+1, i>>16, i>>8&255, i&255)
		}
		_, _ = io.WriteString(pw, `],"deleted":null}`)
		_ = pw.Close()
	}()
	s := &peakSink{}
	if err := decodeStream(t.Context(), pr, &intake{sink: s, full: true}); err != nil {
		t.Fatal(err)
	}
	t.Logf("at most %.1f MB in use", float64(s.peak)/(1<<20))
	if s.n != 100_000 || s.peak > 20<<20 {
		t.Errorf("read %d bans with %d MB in use", s.n, s.peak>>20)
	}
}

type peakSink struct {
	n    int
	peak uint64
}

func (p *peakSink) Begin(context.Context, bool) error { return nil }
func (p *peakSink) Upsert(context.Context, Decision) error {
	if p.n++; p.n%10_000 == 0 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		p.peak = max(p.peak, m.HeapInuse)
	}
	return nil
}
func (p *peakSink) Skip(context.Context, *DecisionError) {}
func (p *peakSink) Delete(context.Context, int64) error  { return nil }
func (p *peakSink) Commit(context.Context) error         { return nil }

func pull(t *testing.T, answer string) (*memSink, error) {
	t.Helper()
	s, _ := fakeLAPI(t, body([]byte(answer)))
	sink := &memSink{live: map[int64]Decision{7: {ID: 7}}}
	return sink, s.Pull(t.Context(), sink)
}

func TestStreamUnusualDecisions(t *testing.T) {
	sink, err := pull(t, string(golden(t, "stream-mixed.json")))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"2 cscli range 198.51.100.0/28 ban",
		"3 cscli ip 2001:db8:4c::17 captcha",
		"4 cscli ip 192.0.2.71 ban",
		"5 cscli ip 203.0.113.5 ban", // both bans of one address
		"6 cscli ip 203.0.113.5 ban",
		"7 cscli range 198.51.100.64/26 ban", // CrowdSec says "Ip"
		"8 cscli country FR ban",
		"9 cscli as 64496 ban",
		"11 CAPI ip 192.0.2.101 ban",
		"12 lists ip 192.0.2.102 ban",
		"15 cscli-import ip 192.0.2.111 ban",
	}
	if got := sink.text(); !slices.Equal(got, want) || len(sink.skipped) > 0 {
		t.Errorf("got\n%s\nwant\n%s\nskipped %q", strings.Join(got, "\n"), strings.Join(want, "\n"), sink.skipped)
	}
}

func TestStreamKeepsTheShorterBan(t *testing.T) {
	s, _ := fakeLAPI(t, body(golden(t, "stream-mixed.json")), body(golden(t, "stream-one-of-two.json")))
	sink := &memSink{}
	for range 2 {
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
	}
	if _, longer := sink.live[5]; longer {
		t.Error("the deleted ban is still there")
	}
	if _, shorter := sink.live[6]; !shorter {
		t.Error("the other ban of the same address is gone")
	}
}

// One decision that can't be read is left out and reported. All others count.
func TestStreamLeavesOutWhatItCannotRead(t *testing.T) {
	const good = `{"id":1,"duration":"1h","origin":"cscli","scenario":"r","scope":"Ip","type":"ban","value":"192.0.2.1"}`
	for name, tc := range map[string]struct{ item, want string }{
		"not an address": {`{"id":2,"duration":"1h","scope":"Ip","type":"ban","value":"nonsense"}`, `decision 2: "nonsense" is not`},
		"zone":           {`{"id":2,"duration":"1h","scope":"Ip","type":"ban","value":"fe80::1%eth0"}`, "decision 2: "},
		"bad duration":   {`{"id":2,"duration":"soon","scope":"Ip","type":"ban","value":"192.0.2.2"}`, "decision 2: "},
		"wrong type":     {`{"id":2,"duration":3600,"scope":"Ip","type":"ban","value":"192.0.2.2"}`, "decision 2: "},
		"id is text":     {`{"id":"2","duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.2"}`, "decision 0: "},
		"no scope":       {`{"id":2,"duration":"1h","scope":"","type":"ban","value":"192.0.2.2"}`, `decision 2: scope ""`},
		"no value":       {`{"id":2,"duration":"1h","scope":"Country","type":"ban","value":""}`, "decision 2: no value"},
		"no action":      {`{"id":2,"duration":"1h","scope":"Ip","value":"192.0.2.2"}`, "decision 2: type or value is missing"},
		"null":           {`null`, "decision 0: "},
		"a list":         {`[1,2]`, "decision 0: "},
	} {
		t.Run(name, func(t *testing.T) {
			for _, list := range []string{tc.item + "," + good, good + "," + tc.item} {
				sink, err := pull(t, `{"new":[`+list+`],"deleted":[]}`)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(sink.ids(), []int64{1}) || len(sink.skipped) != 1 || !strings.Contains(sink.skipped[0], tc.want) {
					t.Errorf("bans %v, skipped %q, want %q", sink.ids(), sink.skipped, tc.want)
				}
			}
		})
	}
}

func TestStreamRemovalNeedsOnlyTheNumber(t *testing.T) {
	full := `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.1"}],"deleted":null}`
	s, _ := fakeLAPI(t, body([]byte(full)), body([]byte(`{"new":null,"deleted":[{"id":"x"},{"duration":7},{"id":1,"value":[],"duration":5}]}`)))
	sink := &memSink{}
	for range 2 {
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
	}
	if len(sink.live) != 0 || len(sink.skipped) != 2 {
		t.Errorf("bans %v, skipped %q", sink.ids(), sink.skipped)
	}
}

// "cscli decisions add -t ”" is accepted by CrowdSec. When it is the only ban, that is no reason to stop.
func TestBanWithoutActionDoesNotBlock(t *testing.T) {
	sink, err := pull(t, `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"","value":"192.0.2.9"}],"deleted":[]}`)
	if err != nil || len(sink.live) != 0 || len(sink.skipped) != 1 {
		t.Errorf("stream: error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
	sink = &memSink{live: map[int64]Decision{7: {ID: 7}}}
	head := string(golden(t, "decisions-none.csv"))
	err = cscli(head+"1,cscli,Ip:192.0.2.9,manual '' from 'lab',,,,1,4h0m0s,false,1\n", "", nil).Decisions(t.Context(), sink)
	if err != nil || len(sink.live) != 0 || len(sink.skipped) != 1 {
		t.Errorf("cscli: error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
}

// CrowdSec takes a country or AS number without a value from other programs, and sends it like this.
func TestCountryWithoutValueDoesNotBlock(t *testing.T) {
	sink, err := pull(t, `{"new":[{"id":1,"duration":"1h","scope":"Country","type":"ban","value":""},{"id":2,"duration":"1h","scope":"AS","type":"ban","value":""}],"deleted":[]}`)
	if err != nil || len(sink.live) != 0 || len(sink.skipped) != 2 {
		t.Errorf("stream: error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
	sink = &memSink{live: map[int64]Decision{7: {ID: 7}}}
	err = cscli(string(golden(t, "decisions-none.csv"))+"1,x,Country:,r,ban,,,1,4h0m0s,false,1\n", "", nil).Decisions(t.Context(), sink)
	if err != nil || len(sink.live) != 0 || len(sink.skipped) != 1 {
		t.Errorf("cscli: error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
}

// As many usable as unknown is the limit: a few odd ones must not stop a site for ever.
func TestHalfOfTheAnswerIsUsable(t *testing.T) {
	sink, err := pull(t, `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.1"},{"id":2}],"deleted":[]}`)
	if err != nil || !slices.Equal(sink.ids(), []int64{1}) || len(sink.skipped) != 1 {
		t.Errorf("error %v, bans %v, skipped %q", err, sink.ids(), sink.skipped)
	}
}

// A full answer removes nothing, so an unreadable removal in it loses nothing: no reason for another full one,
// nor to refuse the bans.
func TestUnreadableRemovalInAFullAnswer(t *testing.T) {
	s, _ := fakeLAPI(t, body([]byte(`{"new":[],"deleted":[{"id":"1"},{"id":"2"}]}`)), body(golden(t, "stream-idle.json")))
	sink := &memSink{}
	for range 2 {
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(sink.begun, []bool{true, false}) || len(sink.skipped) != 2 {
		t.Errorf("full answers: %v, skipped %q", sink.begun, sink.skipped)
	}
}

// Nobody can say which ban an unreadable removal meant, so the next answer has to be a full one.
func TestStreamAsksForEverythingAfterAnUnreadableRemoval(t *testing.T) {
	full := body(golden(t, "stream-startup.json"))
	s, asked := fakeLAPI(t, full, body([]byte(`{"new":[],"deleted":[{"id":"1"},{"id":2}]}`)), full, body(golden(t, "stream-idle.json")))
	sink := &memSink{}
	for range 4 {
		if err := s.Pull(t.Context(), sink); err != nil {
			t.Fatal(err)
		}
	}
	if want := []bool{true, false, true, false}; !slices.Equal(sink.begun, want) {
		t.Errorf("full answers: %v, want %v; asked %q", sink.begun, want, *asked)
	}
}

func TestFullAnswerRemovesNothing(t *testing.T) {
	s, _ := fakeLAPI(t, body(golden(t, "stream-mixed.json"))) // has a list of removals too
	if err := s.Pull(t.Context(), &brokenSink{at: "delete"}); err != nil {
		t.Errorf("Delete was called: %v", err)
	}
}

// Scopes other than our four are not asked for, so one that comes anyway is reported. Bans that ended stay out.
func TestStreamLeavesOutOtherScopes(t *testing.T) {
	sink, err := pull(t, `{"new":[{"id":1,"duration":"1h","scope":"username","type":"ban","value":"fred"},
		{"id":2,"duration":"1h","scope":"COUNTRY","type":"ban","value":"FR"},
		{"id":3,"duration":"1h","scope":"RANGE","type":"ban","value":"192.0.2.1"},
		{"id":4,"duration":"-1s","scope":"Ip","type":"ban","value":"192.0.2.1"}],"deleted":[]}`)
	if want := []string{"2  country FR ban", "3  ip 192.0.2.1 ban"}; err != nil || !slices.Equal(sink.text(), want) || len(sink.skipped) != 1 {
		t.Errorf("got %q, skipped %q, error %v", sink.text(), sink.skipped, err)
	}
}

// Whatever is not CrowdSec's whole answer changes nothing. Read as "no bans" it would remove all of them.
func TestStreamRefusesOtherAnswers(t *testing.T) {
	mixed := string(golden(t, "stream-mixed.json"))
	for name, answer := range map[string]string{
		"nothing":                 "",
		"a web page":              "<html>",
		"empty object":            "{}",
		"another service":         `{"message":"hello"}`,
		"only new":                `{"new":[]}`,
		"only deleted":            `{"deleted":[]}`,
		"null":                    "null",
		"lists are not lists":     `{"new":{},"deleted":{}}`,
		"text after the end":      `{"new":[],"deleted":[]} {}`,
		"rubbish after the end":   `{"new":[],"deleted":[]}<`,
		"end is missing":          strings.TrimSuffix(mixed, "}"),
		"cut off in an item":      mixed[:len(mixed)/2],
		"cut off before a list":   `{"new":`,
		"broken unknown part":     `{"other":[`,
		"broken name":             `{"new":[],5`,
		"only an unknown format":  `{"new":[{"number":1}],"deleted":[]}`,
		"value has a new name":    `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","address":"192.0.2.1"}],"deleted":[]}`,
		"scope has a new name":    `{"new":[{"id":1,"duration":"1h","kind":"Ip","type":"ban","value":"192.0.2.1"}],"deleted":[]}`,
		"type has a new name":     `{"new":[{"id":1,"duration":"1h","scope":"Ip","action":"ban","value":"192.0.2.1"}],"deleted":[]}`,
		"type is null":            `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":null,"value":"192.0.2.1"}],"deleted":[]}`,
		"scope has a new value":   `{"new":[{"id":1,"duration":"1h","scope":"Address","type":"ban","value":"192.0.2.1"}],"deleted":[]}`,
		"value in a new form":     `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.1:0"}],"deleted":[]}`,
		"country, value renamed":  `{"new":[{"id":1,"duration":"1h","scope":"Country","type":"ban","code":"FR"}],"deleted":[]}`,
		"more unknown than used":  `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.1"},{"id":2},{"id":3}],"deleted":[]}`,
		"one ended, one unknown":  `{"new":[{"id":1,"duration":"0s","scope":"Ip","type":"ban","value":"192.0.2.1"},{"id":2}],"deleted":[]}`,
		"malformed between items": `{"new":[{"id":1} {"id":2}],"deleted":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			sink, err := pull(t, answer)
			if err == nil || !slices.Equal(sink.ids(), []int64{7}) {
				t.Errorf("error %v, bans %v; want an error and the old ban", err, sink.ids())
			}
		})
	}
	if sink, err := pull(t, `{"version":{"a":[1]},"new":null,"deleted":null}`); err != nil || len(sink.live) != 0 {
		t.Errorf("no bans: error %v, bans %v", err, sink.ids())
	}
}

func TestStreamKeepsTheKeyAtHome(t *testing.T) {
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Header.Get("X-Api-Key"))
	}))
	defer other.Close()
	s, _ := fakeLAPI(t, func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	err := s.Pull(t.Context(), &memSink{})
	if se, ok := errors.AsType[*StatusError](err); !ok || se.Code != http.StatusTemporaryRedirect || se.Permanent() {
		t.Errorf("error = %v, want a StatusError with 307", err)
	}
	if len(elsewhere) > 0 {
		t.Errorf("followed the redirect with key %q", elsewhere)
	}
}

func TestStreamErrorsHoldNoSecret(t *testing.T) {
	down := func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") }
	for name, tc := range map[string]struct {
		key    string
		change func(*Stream)
	}{
		"not reachable":   {"secret-key", func(*Stream) {}},
		"key not allowed": {"secret-key\n", func(s *Stream) { s.Client = http.DefaultClient }},
		"bad address":     {"secret-key", func(s *Stream) { s.Base.Host = "a b" }},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := fakeLAPI(t)
			s.Base.User = url.UserPassword("secret-name", "secret-password")
			s.Key, s.Client = tc.key, &http.Client{Transport: roundTrip(down)}
			tc.change(s)
			err := s.Pull(t.Context(), &memSink{})
			if err == nil {
				t.Fatal("no error")
			}
			for e := err; e != nil; e = errors.Unwrap(e) {
				if strings.Contains(fmt.Sprintf("%v %+v %#v", e, e, e), "secret") {
					t.Errorf("error holds a secret: %#v", e)
				}
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStreamBaseWithPath(t *testing.T) {
	for base, want := range map[string]string{"": "/v1/", "/": "/v1/", "/lapi": "/lapi/v1/", "/lapi/": "/lapi/v1/"} {
		s, asked := fakeLAPI(t, body([]byte(`{"new":[],"deleted":[]}`)))
		s.Base.Path = base
		if err := s.Pull(t.Context(), &memSink{}); err != nil || !strings.HasPrefix((*asked)[0], want+"decisions/stream?") {
			t.Errorf("base %q: asked %q, error %v", base, *asked, err)
		}
	}
}

// brokenSink fails at one step, as a full disk does.
type brokenSink struct {
	memSink
	at string
}

var errDisk = errors.New("disk is full")

func (b *brokenSink) fail(at string) error {
	if b.at == at {
		return errDisk
	}
	return nil
}
func (b *brokenSink) Begin(context.Context, bool) error      { return b.fail("begin") }
func (b *brokenSink) Upsert(context.Context, Decision) error { return b.fail("upsert") }
func (b *brokenSink) Delete(context.Context, int64) error    { return b.fail("delete") }
func (b *brokenSink) Commit(context.Context) error           { return b.fail("commit") }

func TestStreamAsksForEverythingAfterTheSinkFailed(t *testing.T) {
	for _, at := range []string{"begin", "upsert", "delete", "commit"} {
		delta := body(golden(t, "stream-delta.json"))
		s, asked := fakeLAPI(t, body(golden(t, "stream-startup.json")), delta, delta)
		if err := s.Pull(t.Context(), &memSink{}); err != nil {
			t.Fatal(err)
		}
		if err := s.Pull(t.Context(), &brokenSink{at: at}); !errors.Is(err, errDisk) {
			t.Errorf("%s: error = %v", at, err)
		}
		_ = s.Pull(t.Context(), &memSink{})
		if last := (*asked)[2]; !strings.HasSuffix(last, "&startup=true") {
			t.Errorf("%s: then asked %s", at, last)
		}
	}
}
