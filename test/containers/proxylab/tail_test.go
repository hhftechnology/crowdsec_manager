package proxylab

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestTailKeepsTheLastLines(t *testing.T) {
	var log strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&log, "line %d\n", i)
	}
	got, err := tail(strings.NewReader(log.String()), 3)
	if err != nil || !slices.Equal(got, []string{"line 997", "line 998", "line 999"}) {
		t.Fatalf("tail = %q, %v", got, err)
	}
	got, err = tail(strings.NewReader("only\n"), 3)
	if err != nil || !slices.Equal(got, []string{"only"}) {
		t.Fatalf("tail of a short log = %q, %v", got, err)
	}
}
