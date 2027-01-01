package crowdsec

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"
	"time"
)

// DecodeDecisionsCSV reads `cscli decisions list -o raw` one row at a time.
// Columns are found by name, so a new or moved column does not break us.
// Iteration stops after the first error.
func DecodeDecisionsCSV(r io.Reader) iter.Seq2[Decision, error] {
	return func(yield func(Decision, error) bool) {
		cr := csv.NewReader(r)
		cr.ReuseRecord = true
		head, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return // cscli prints nothing when there are no bans
		}
		if err != nil {
			yield(Decision{}, fmt.Errorf("read header: %w", err))
			return
		}
		col := make(map[string]int, len(head))
		for i, h := range head {
			col[strings.Clone(h)] = i
		}
		for _, need := range []string{"id", "source", "ip", "reason", "action", "expiration"} {
			if _, ok := col[need]; !ok {
				yield(Decision{}, fmt.Errorf("column %q is missing; unsupported CrowdSec version", need))
				return
			}
		}
		for {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				yield(Decision{}, err)
				return
			}
			d, err := fromRow(rec, col)
			if !yield(d, err) || err != nil {
				return
			}
		}
	}
}

func fromRow(rec []string, col map[string]int) (Decision, error) {
	id, err := strconv.ParseInt(rec[col["id"]], 10, 64)
	if err != nil {
		return Decision{}, fmt.Errorf("decision id: %w", err)
	}
	// The "ip" column holds "Ip:203.0.113.48" or "Range:198.51.100.0/28".
	sc, value, ok := strings.Cut(rec[col["ip"]], ":")
	if !ok {
		return Decision{}, fmt.Errorf("decision %d: value has no scope", id)
	}
	left, err := time.ParseDuration(rec[col["expiration"]])
	if err != nil {
		return Decision{}, fmt.Errorf("decision %d: %w", id, err)
	}
	// Clone: the reader reuses its memory for the next row.
	d := Decision{
		ID: id, Left: left, Scope: scope(sc), Value: strings.Clone(value),
		Origin: strings.Clone(rec[col["source"]]), Reason: strings.Clone(rec[col["reason"]]), Action: strings.Clone(rec[col["action"]]),
	}
	if i, ok := col["simulated"]; ok {
		d.Simulate = rec[i] == "true"
	}
	return d, d.Validate()
}
