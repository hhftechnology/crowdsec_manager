package local_test

import (
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// The third look at the context comes when the new file is ready beside the old one.
func TestChangedWhileWriting(t *testing.T) {
	old, empty := host.Sum(sha256.Sum256([]byte("old"))), host.Sum(sha256.Sum256(nil))
	folder := func(p string) error { return errors.Join(os.Remove(p), os.Mkdir(p, 0o700)) }
	toNothing := func(p string) error { return errors.Join(os.Remove(p), os.Symlink("nowhere", p)) }
	for name, c := range map[string]struct {
		seen *host.Sum
		do   func(path string) error
		want string // empty: no file
	}{
		"other text":             {&old, func(p string) error { return os.WriteFile(p, []byte("theirs"), 0o600) }, "theirs"},
		"gone":                   {&old, os.Remove, ""},
		"a folder":               {&old, folder, ""},
		"a link":                 {&old, toNothing, ""},
		"no text, then a folder": {&empty, folder, ""},
		"no text, then a link":   {&empty, toNothing, ""},
		"appears":                {&host.Sum{}, func(p string) error { return os.WriteFile(p, []byte("theirs"), 0o600) }, "theirs"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := dir + "/file"
			switch *c.seen {
			case old:
				put(t, path, "old")
			case empty:
				put(t, path, "")
			}
			ctx := &onLook{t.Context(), 3, func() {
				if entries, err := os.ReadDir(dir); err != nil || len(entries) == 0 {
					t.Errorf("the new file is not there yet: %v, %v", entries, err)
				}
				if err := c.do(path); err != nil {
					t.Error(err)
				}
			}}
			err := newHost(t, dir).WriteFile(ctx, "", path, []byte("new"), 0o600, c.seen)
			if !errors.Is(err, host.ErrChanged) {
				t.Errorf("err = %v, want ErrChanged", err)
			}
			if c.want != "" {
				if got := content(t, path); got != c.want {
					t.Errorf("the file holds %q", got)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) > 1 || len(entries) == 1 && entries[0].Name() != "file" {
				t.Errorf("the folder holds %v, %v", entries, err)
			}
		})
	}
}
