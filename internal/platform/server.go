package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

const (
	shutdownWait = 10 * time.Second
	// A caller that is slow to send its headers, or keeps a connection and says
	// nothing, must not hold it for ever. There is no write timeout on purpose:
	// live updates are answers that stay open.
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
)

// Serve listens on addr and answers with h until ctx ends. Then it stops accepting,
// waits up to 10 s for the requests that are running, and returns nil if they finished.
// ready, if not nil, is told the address once connections are accepted.
func Serve(ctx context.Context, addr string, h http.Handler, ready func(net.Addr)) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	if ready != nil {
		ready(l.Addr())
	}
	return serve(ctx, l, h)
}

// serve is Serve after listening. Requests do not get ctx as their context:
// it ending must not cut off the work that shutdown is waiting for.
func serve(ctx context.Context, l net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: idleTimeout}
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Serve(l) }()
	select {
	case err := <-stopped:
		return fmt.Errorf("serve on %s: %w", l.Addr(), err)
	case <-ctx.Done():
	}

	wait, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownWait)
	defer cancel()
	err := srv.Shutdown(wait)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		err = fmt.Errorf("requests still running after %s, closed them: %w", shutdownWait, errors.Join(err, srv.Close()))
	case err != nil:
		err = fmt.Errorf("stop the server on %s: %w", l.Addr(), err)
	}
	// Anything else means that accepting failed at the moment ctx ended.
	if served := <-stopped; !errors.Is(served, http.ErrServerClosed) {
		err = errors.Join(err, fmt.Errorf("serve on %s: %w", l.Addr(), served))
	}
	return err
}
