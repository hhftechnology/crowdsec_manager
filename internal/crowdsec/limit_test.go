package crowdsec

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/core/allowlists"
)

// endless gives head, then many bytes of fill, then tail.
func endless(head, fill, tail string) io.Reader {
	return io.MultiReader(strings.NewReader(head), io.LimitReader(repeat(fill), 200<<20), strings.NewReader(tail))
}

type repeat string

func (r repeat) Read(p []byte) (int, error) {
	n := copy(p, strings.Repeat(string(r), len(p)/len(r)+1))
	return n - n%len(r), nil
}

// One enormous item must be refused before it fills our memory, wherever it stands.
func TestEnormousItems(t *testing.T) {
	const csvHead = "id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n"
	stream := func(r io.Reader) error {
		return decodeStream(t.Context(), r, &intake{sink: &peakSink{}, full: true})
	}
	list := func(r io.Reader) error {
		for _, err := range DecodeDecisionsCSV(r) {
			if err != nil {
				return err
			}
		}
		return nil
	}
	lists := func(r io.Reader) error { _, err := decodeLists(r); return err }
	for name, tc := range map[string]struct {
		read func(io.Reader) error
		in   io.Reader
	}{
		"reason in the stream":  {stream, endless(`{"new":[{"id":1,"scenario":"`, "x", `"}],"deleted":[]}`)},
		"removal":               {stream, endless(`{"new":[],"deleted":[{"id":1,"value":"`, "x", `"}]}`)},
		"name of a list":        {stream, endless(`{"`, "x", `":1}`)},
		"text in another part":  {stream, endless(`{"other":"`, "x", `","new":[],"deleted":[]}`)},
		"spaces":                {stream, endless(`{"new":[`, " ", `],"deleted":[]}`)},
		"spaces after the end":  {stream, endless(`{"new":[],"deleted":[]}`, " ", "x")},
		"reason in a row":       {list, endless(csvHead+"1,cscli,Ip:192.0.2.1,", "x", ",ban,,,1,1h,false,1\n")},
		"reason in quotes":      {list, endless(csvHead+`1,cscli,Ip:192.0.2.1,"`, "x\n", "\",ban,,,1,1h,false,1\n")},
		"header":                {list, endless("id,", "x", "\n")},
		"about in an allowlist": {lists, endless(`[{"description":"`, "x", `"}]`)},
		"note in an allowlist":  {lists, endless(`[{"items":[{"description":"`, "x", `"}]}]`)},
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := tc.read(tc.in)
			runtime.ReadMemStats(&after)
			if used := (after.TotalAlloc - before.TotalAlloc) >> 20; err == nil || used > 20 {
				t.Errorf("took %d MB, error %.200v; want an error and at most 20 MB", used, err)
			}
		})
	}
}

// The limit is for one item. Lists may be as long as they like, and what we don't know is passed over.
func TestLongListsOfSmallItems(t *testing.T) {
	items := strings.Repeat(`{"value":"192.0.2.1","description":"Home"},`, 100_000) + `{}`
	got, err := decodeLists(strings.NewReader(`[{"name":"long","items":[` + items + `]},{"name":"none","items":null,"more":[{"a":[1]},2]}]`))
	if want := fmt.Sprint([]allowlists.List{{Name: "long", Entries: 100_001}, {Name: "none"}}); err != nil || fmt.Sprint(got) != want {
		t.Errorf("got %v, %v; want %s", got, err, want)
	}
	sink := &memSink{next: map[int64]Decision{}}
	if err := decodeStream(t.Context(), strings.NewReader(`{"other":[`+items+`],"new":[],"deleted":[]}`), &intake{sink: sink, full: true}); err != nil {
		t.Error(err)
	}
}

// What can't be read goes to the log, but not at any length.
func TestDecisionErrorIsShort(t *testing.T) {
	sink, err := pull(t, `{"new":[{"id":1,"duration":"1h","scope":"Ip","type":"ban","value":"`+strings.Repeat("x", 100_000)+`"},
		{"id":2,"duration":"1h","scope":"Ip","type":"ban","value":"192.0.2.1"}],"deleted":[]}`)
	if err != nil || len(sink.skipped) != 1 || len(sink.skipped[0]) > 500 {
		t.Errorf("error %v, skipped %.600q", err, sink.skipped)
	}
}
