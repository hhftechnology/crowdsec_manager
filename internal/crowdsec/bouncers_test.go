package crowdsec

import (
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestHasStreamKey(t *testing.T) {
	list := string(golden(t, "bouncers.json"))
	for name, tt := range map[string]struct {
		out, name string
		err       error
		want      bool
		fails     string
	}{
		"there":           {list, "manager", nil, true, ""},
		"another":         {list, "crowdsec-manager", nil, false, ""},
		"part of a name":  {list, "manage", nil, false, ""},
		"none at all":     {string(golden(t, "bouncers-none.json")), "manager", nil, false, ""},
		"nothing printed": {"", "manager", nil, false, "unexpected EOF"},
		"null":            {"null", "manager", nil, false, "expected ["},
		"cut off":         {list[:len(list)-3], "crowdsec-manager", nil, false, "unexpected e"},
		"no name":         {`[{"id":1}]`, "manager", nil, false, "without a name"},
		"more text":       {"[] and more", "manager", nil, false, "invalid"},
		"command fails":   {"[]", "manager", &host.ExitError{Code: 1}, false, "code 1"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := cscli(tt.out, "", tt.err).HasStreamKey(t.Context(), tt.name)
			if got != tt.want || (err == nil) != (tt.fails == "") || err != nil && !strings.Contains(err.Error(), tt.fails) {
				t.Errorf("got %v, error %v; want %v, %q", got, err, tt.want, tt.fails)
			}
		})
	}
}
