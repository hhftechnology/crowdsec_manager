//go:build !linux

package main

import (
	"errors"
	"log/slog"

	"github.com/hhftechnology/crowdsec-manager/internal/platform"
)

// becomeUser: only Linux can check that every thread changed, so elsewhere PUID and PGID are refused.
func becomeUser(_ platform.Config, environ []string, _ *slog.Logger) error {
	for _, name := range []string{"PUID", "PGID"} {
		if contains(environ, name+"=") {
			return errors.New("PUID and PGID work only on Linux")
		}
	}
	return nil
}

func contains(environ []string, prefix string) bool {
	for _, pair := range environ {
		if len(pair) > len(prefix) && pair[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}
