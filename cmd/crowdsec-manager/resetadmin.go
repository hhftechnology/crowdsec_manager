package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/auth"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// resetAdmin is for someone who locked themselves out. It works while the server runs: the code it
// prints waits in the database. Everybody's sessions end; other people and their tokens stay.
func resetAdmin(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	name := strings.Join(args, "")
	if len(args) > 1 || strings.HasPrefix(name, "-") {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	err := resetAdminCommand(ctx, name, environ, stdout)
	if errors.Is(err, store.ErrNoPerson) {
		err = errors.New("there is no admin of that name; leave the name out to reset the first admin")
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "crowdsec-manager:", err)
		return 1
	}
	return 0
}

func resetAdminCommand(ctx context.Context, name string, environ []string, stdout io.Writer) error {
	cfg, err := platform.LoadConfig(environ)
	if err != nil {
		return err
	}
	return withStore(ctx, cfg, func(db *store.DB) error {
		code, admin, err := auth.ResetAdmin(ctx, db, name)
		if err != nil {
			return err
		}
		who := "a new admin"
		if admin.ID != 0 {
			who = fmt.Sprintf("the admin %q, with a new password", admin.Name)
		}
		_, err = fmt.Fprintf(stdout, "Everybody is signed out. Open CrowdSec Manager and set up %s with this code, within one hour:\n\n  %s\n\n", who, code)
		return err
	})
}
