package local

import (
	"errors"
	"os"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// A folder that cannot be synced is hard to come by, so a closed one stands in for it.
func TestFolderNotSynced(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := syncFolder(dir); err != nil {
		t.Errorf("err = %v", err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syncFolder(dir); !errors.Is(err, host.ErrNotDurable) || !errors.Is(err, os.ErrClosed) {
		t.Errorf("err = %v, want ErrNotDurable and its cause", err)
	}
}
