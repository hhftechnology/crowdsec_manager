package pair

import (
	"regexp"
	"strings"
	"testing"
)

func TestCodeText(t *testing.T) {
	c := Code{Secret: [16]byte{1, 2, 3, 255}, Manager: [16]byte{15: 9}}
	s := c.String()
	if !regexp.MustCompile(`^csm-[A-Z2-7]{52}$`).MatchString(s) {
		t.Fatalf("the code looks like %q", s)
	}
	for name, typed := range map[string]string{
		"as it is": s, "lower case": strings.ToLower(s), "upper case": strings.ToUpper(s),
		"spaces": " " + s[:10] + " " + s[10:30] + "\t" + s[30:] + "\n",
	} {
		if got, err := ParseCode(typed); err != nil || got != c {
			t.Errorf("%s: got another code, %v", name, err)
		}
	}
}

func TestBadCodeText(t *testing.T) {
	s := Code{Secret: [16]byte{1, 2, 3}}.String()
	for name, typed := range map[string]string{
		"empty": "", "only the start": "csm-", "without the start": s[4:], "one letter short": s[:len(s)-1],
		"one letter more": s + "A", "a letter that is never used": s[:9] + "1" + s[10:],
		"another last letter": s[:len(s)-1] + "B", // its last bits belong to nothing
	} {
		_, err := ParseCode(typed)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if len(typed) > 20 && strings.Contains(err.Error(), typed[10:20]) {
			t.Errorf("%s: the error repeats it", name)
		}
	}
}

func FuzzParseCode(f *testing.F) {
	f.Add("csm-" + strings.Repeat("A", 52))
	f.Add("csm-\x00")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseCode(s)
		if err != nil {
			return
		}
		if again, err := ParseCode(c.String()); err != nil || again != c {
			t.Error("a code does not survive printing")
		}
	})
}
