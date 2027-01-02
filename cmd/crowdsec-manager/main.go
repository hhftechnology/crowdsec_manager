// Command crowdsec-manager runs CrowdSec Manager, the server that looks after CrowdSec for people.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/pair"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// version is set by the release build with -ldflags -X main.version.
var version string

const usage = `usage: crowdsec-manager <command>

Commands:
  serve                            run the server
  helper code [name]               make a code that lets a helper on another machine pair with this manager
  helper list                      show the helpers
  helper remove <name or number>   forget a helper
  reset-admin [name]               sign everybody out and print a code that sets a new admin password
  version                          say which build this is

On the other machine:
  helper --server <address> --code <code>   pair this machine with the manager

  Everybody on that machine can read a command line while it runs. To avoid that, set CSM_HELPER_SERVER and
  CSM_HELPER_CODE instead, and run only: helper
`

func main() {
	// What net/http logs by itself goes through slog too.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run is the whole program. It returns 0 for success, 1 for failure and 2 for wrong use.
func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	var command string
	if len(args) > 0 {
		command = args[0]
	}
	switch {
	case command == "serve" && len(args) == 1:
		return serve(ctx, environ, slog.New(slog.NewTextHandler(stderr, nil)))
	case command == "version" && len(args) == 1:
		info, _ := debug.ReadBuildInfo()
		_, _ = fmt.Fprintln(stdout, describeVersion(version, info))
		return 0
	case command == "helper":
		return helper(ctx, args[1:], environ, stdout, stderr)
	case command == "reset-admin":
		return resetAdmin(ctx, args[1:], environ, stdout, stderr)
	case command != "" && command != "serve" && command != "version":
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n", command)
	}
	_, _ = io.WriteString(stderr, usage)
	return 2
}

func serve(ctx context.Context, environ []string, log *slog.Logger) int {
	for _, name := range platform.OldSettings(environ) {
		log.Warn(name + " is a v2 setting and does nothing in v3")
	}
	cfg, err := platform.LoadConfig(environ)
	if err != nil {
		log.Error("bad settings", "error", err)
		return 1
	}
	if err := serveWith(ctx, cfg, log, siteWorkers); err != nil {
		log.Error("server failed", "error", err)
		return 1
	}
	log.Info("stopped")
	return 0
}

// serveWith runs until ctx ends. What needs something else stops before it: first the web server and
// the sites, then the database.
func serveWith(ctx context.Context, cfg platform.Config, log *slog.Logger, makeWorkers workerMaker) (err error) {
	db, err := store.Open(ctx, cfg.DataDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	workers, err := makeWorkers(ctx, cfg, db, log)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	var sites crew
	defer func() {
		stop() // the web server can also end by itself
		err = errors.Join(err, sites.wait())
	}()

	key, err := pair.MakeKey(cfg.DataDir)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", health)
	mux.Handle("GET /helper/pair", pair.NewManager(ctx, db, key, cfg.Callers(log), log))
	return platform.Serve(ctx, cfg.Addr, mux, func(a net.Addr) {
		log.Info("listening", "address", a.String())
		// Not before: each start takes the key from a manager that already runs. One that is started
		// twice by mistake finds its port in use, and then it must not have done that.
		sites.start(ctx, workers)
	})
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// A write fails only when the caller has gone, and then nobody is left to tell.
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

// describeVersion is the line that the version command prints. info may be nil.
func describeVersion(override string, info *debug.BuildInfo) string {
	name, commit := override, "unknown"
	if info != nil {
		if name == "" {
			name = info.Main.Version
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				commit = s.Value
			}
		}
	}
	if name == "" {
		name = "(devel)"
	}
	return fmt.Sprintf("crowdsec-manager %s (commit %s)", name, commit)
}
