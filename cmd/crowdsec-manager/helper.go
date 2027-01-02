package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/helper/pair"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

var errUsage = errors.New("wrong use")

// helper runs the commands about helpers: most on the manager, the one with --server on the other machine.
func helper(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	err := helperCommand(ctx, args, environ, stdout)
	switch {
	case errors.Is(err, errUsage):
		_, _ = io.WriteString(stderr, usage)
		return 2
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "crowdsec-manager:", err)
		return 1
	}
	return 0
}

func helperCommand(ctx context.Context, args, environ []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	cfg, err := platform.LoadConfig(environ)
	if err != nil {
		return err
	}
	command, rest := args[0], args[1:]
	switch {
	case strings.HasPrefix(command, "-"):
		return pairHelper(ctx, cfg, args, stdout)
	case len(rest) > 0 && strings.HasPrefix(rest[0], "-"): // such as --help, which would make a strange name
		return errUsage
	case command == "code" && len(rest) <= 1:
		return withStore(ctx, cfg, func(db *store.DB) error { return helperCode(ctx, cfg, db, strings.Join(rest, ""), stdout) })
	case command == "list" && len(rest) == 0:
		return withStore(ctx, cfg, func(db *store.DB) error { return helperList(ctx, db, stdout) })
	case command == "remove" && len(rest) == 1:
		return withStore(ctx, cfg, func(db *store.DB) error {
			h, err := db.RemoveHelper(ctx, rest[0])
			if err == nil {
				_, err = fmt.Fprintf(stdout, "Removed helper %d, %q.\n", h.ID, h.Name)
			}
			return err
		})
	}
	return errUsage
}

// withStore opens the database that the server may be using right now.
func withStore(ctx context.Context, cfg platform.Config, do func(*store.DB) error) error {
	db, err := store.OpenExisting(ctx, cfg.DataDir)
	if err != nil {
		return err
	}
	return errors.Join(do(db), db.Close())
}

func helperCode(ctx context.Context, cfg platform.Config, db *store.DB, name string, stdout io.Writer) error {
	// Not made here: this command may run as another user, and then the server could not read the key.
	key, err := pair.LoadKey(cfg.DataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("this manager has no key yet; start the server once")
	}
	if err != nil {
		return err
	}
	m := pair.NewManager(ctx, db, key, cfg.Caller, slog.New(slog.DiscardHandler))
	c, ends, err := m.NewCode(ctx, "command line", name)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, `Run this on the other machine, with the address of this manager after --server:

  crowdsec-manager helper --server https://ADDRESS-OF-THIS-MANAGER --code %s

The code works once, until %s.
`, c, ends.UTC().Format("15:04 UTC"))
	return err
}

func helperList(ctx context.Context, db *store.DB, stdout io.Writer) error {
	helpers, err := db.Helpers(ctx)
	if err != nil {
		return err
	}
	if len(helpers) == 0 {
		_, err = fmt.Fprintln(stdout, "No helpers yet. Make a code for one with: crowdsec-manager helper code")
		return err
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NUMBER\tNAME\tPAIRED\tLAST SEEN") // Flush reports what goes wrong
	for _, h := range helpers {
		seen := "never"
		if !h.Seen.IsZero() {
			seen = h.Seen.Format(time.DateTime)
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", h.ID, h.Name, h.Made.Format(time.DateTime), seen)
	}
	return w.Flush()
}

// pairHelper runs on the other machine. It repeats neither the address, which can hold a login, nor the code.
func pairHelper(ctx context.Context, cfg platform.Config, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("helper", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // its errors repeat what was typed
	server, typed := flags.String("server", "", ""), flags.String("code", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || *server == "" || *typed == "" {
		return errUsage
	}
	manager, err := link.ParseAddress(*server)
	if err != nil {
		return err
	}
	c, err := pair.ParseCode(*typed)
	if err != nil {
		return err
	}
	paired, err := pair.Start(ctx, cfg.DataDir, manager, c)
	if err != nil {
		return err
	}
	said := "Already paired with the manager that made this code."
	if paired {
		said = "Paired with the manager."
	}
	_, err = fmt.Fprintln(stdout, said)
	return err
}
