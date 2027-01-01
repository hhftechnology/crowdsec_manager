package crowdsec

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"
)

// DecodeDecisionsCSV reads `cscli decisions list -o raw` one row at a time.
// Columns are found by name, so a new or moved column does not break us.
//
// A *DecisionError concerns one row and the next one follows. Any other error is the last thing it
// yields. Without bans cscli still prints the header, so no output at all is an error.
func DecodeDecisionsCSV(r io.Reader) iter.Seq2[Decision, error] {
	return func(yield func(Decision, error) bool) {
		in := &itemReader{r: r}
		cr := csv.NewReader(in)
		cr.ReuseRecord = true
		in.next()
		col, err := readHeader(cr)
		if err != nil {
			yield(Decision{}, err)
			return
		}
		for {
			in.next()
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) && in.last == '\n' {
				return
			}
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF // the last row was cut off, and others may be missing
			}
			if err != nil {
				yield(Decision{}, fmt.Errorf("read decisions: %w", err))
				return
			}
			if !yield(fromRow(rec, col)) {
				return
			}
		}
	}
}

func readHeader(cr *csv.Reader) (map[string]int, error) {
	head, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, errors.New("cscli printed nothing, not even the header")
	}
	if err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	col := make(map[string]int, len(head))
	for i, h := range head {
		col[strings.Clone(h)] = i
	}
	for _, need := range []string{"id", "source", "ip", "reason", "action", "expiration", "simulated"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("column %q is missing; unsupported CrowdSec version", need)
		}
	}
	return col, nil
}

func fromRow(rec []string, col map[string]int) (Decision, error) {
	id, err := strconv.ParseInt(rec[col["id"]], 10, 64)
	if err != nil {
		return Decision{}, unknownFormat(0, fmt.Errorf("number: %w", err))
	}
	// The "ip" column holds "Ip:203.0.113.48" or "Range:198.51.100.0/28".
	scope, value, ok := strings.Cut(rec[col["ip"]], ":")
	if !ok {
		return Decision{}, unknownFormat(id, errors.New("value has no scope"))
	}
	simulated, err := strconv.ParseBool(rec[col["simulated"]])
	if err != nil {
		return Decision{}, unknownFormat(id, fmt.Errorf("simulated: %w", err))
	}
	// Clone: a field is part of its whole row, which would otherwise stay in memory with it.
	return newDecision(Decision{
		ID: id, Scope: strings.Clone(scope), Value: strings.Clone(value), Simulate: simulated,
		Origin: strings.Clone(rec[col["source"]]), Reason: strings.Clone(rec[col["reason"]]), Action: strings.Clone(rec[col["action"]]),
	}, rec[col["expiration"]])
}
