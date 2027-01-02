package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/banwatch"
	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
	"github.com/hhftechnology/crowdsec-manager/internal/host/docker"
	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const (
	keyName = "crowdsec-manager" // what `cscli bouncers list` shows

	// The worker ends a list after 10 minutes, so this must not be shorter.
	listTimeout = 11 * time.Minute
	keyTimeout  = 30 * time.Second
	dialTimeout = 10 * time.Second

	// stopTimeout is for workers that do not stop. Usually they have by the time the web server has.
	stopTimeout = 5 * time.Second

	// The oldest CrowdSec that we try each release with is 1.7.
	oldestMajor, oldestMinor = 1, 7
)

// workerMaker prepares the workers of all sites.
type workerMaker func(context.Context, platform.Config, *store.DB, *slog.Logger) ([]*banwatch.Worker, error)

// siteWorkers makes a worker for each site that is followed. Until sites can be added by hand, that is
// the one in the settings. Other rows in the database are left as they are.
func siteWorkers(ctx context.Context, cfg platform.Config, db *store.DB, log *slog.Logger) ([]*banwatch.Worker, error) {
	if cfg.CrowdSecContainer == "" {
		log.Info("no CrowdSec is followed, because CSM_CROWDSEC_CONTAINER is not set")
		return nil, nil
	}
	engine, err := docker.New(cfg.Docker)
	if err != nil {
		return nil, fmt.Errorf("CSM_DOCKER: %w", err)
	}
	site, err := siteFor(ctx, db, cfg.CrowdSecContainer)
	if err != nil {
		return nil, err
	}
	container := host.Target{Host: engine, Name: cfg.CrowdSecContainer}
	return []*banwatch.Worker{newWorker(site, db, log, container, cfg.CrowdSecURL, privateTransport())}, nil
}

// newWorker connects a site's worker to CrowdSec: to its commands, and to its API at address.
func newWorker(site store.Site, db *store.DB, log *slog.Logger, commands crowdsec.Execer, address *url.URL, api http.RoundTripper) *banwatch.Worker {
	cscli := crowdsec.NewCscli(banwatch.HearOutput(commands), listTimeout)
	client := &http.Client{Transport: banwatch.HearAnswers(api)} // without a limit, because the worker sets those
	conn := &connection{cscli: cscli, address: address, client: client, log: log.With("site", site.Slug)}
	return &banwatch.Worker{
		Site: site, Store: db, Log: log,
		Pull: conn.pull, Reset: conn.reset,
		KeyGone: conn.keyGone, // without this line a refused key always stops the site
		Full:    cscli.Decisions, Recent: cscli.RecentDecisions,
	}
}

// siteFor returns the site of a container, and adds it the first time.
func siteFor(ctx context.Context, db *store.DB, container string) (store.Site, error) {
	all, err := db.Sites(ctx)
	if err != nil {
		return store.Site{}, err
	}
	for _, s := range all {
		if s.Slug == container {
			return s, nil
		}
	}
	return db.AddSite(ctx, store.Site{Slug: container, Name: container, Setup: "standalone", Reach: "docker"})
}

// privateTransport uses no proxy, also when the environment names one: CrowdSec is on our own network,
// and a proxy would see the key.
func privateTransport() http.RoundTripper {
	return &http.Transport{
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout: dialTimeout,
		MaxIdleConns:        1,
		IdleConnTimeout:     90 * time.Second,
	}
}

// connection is the stream of one site, with the key it needs. Only the site's worker uses it.
type connection struct {
	cscli   *crowdsec.Cscli
	address *url.URL
	client  *http.Client
	log     *slog.Logger
	stream  *crowdsec.Stream // nil until there is a key
}

// pull makes a key the first time. When that fails the worker waits and tries again, as after any
// other failure. The key is only kept in memory.
func (c *connection) pull(ctx context.Context, s crowdsec.Sink) error {
	if c.stream == nil {
		if err := c.connect(ctx); err != nil {
			return err
		}
	}
	return c.stream.Pull(ctx, s)
}

func (c *connection) connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	key, err := c.cscli.AddStreamKey(ctx, keyName)
	if err != nil {
		return err
	}
	c.follow(key)
	// The version only matters to people, so nothing waits for it.
	switch version, err := c.cscli.Version(ctx); {
	case err != nil:
		c.log.Warn("could not find out the version of CrowdSec", "error", err)
	case tooOld(version):
		c.log.Warn(fmt.Sprintf("this CrowdSec is too old, update it to %d.%d or newer", oldestMajor, oldestMinor), "version", version)
	default:
		c.log.Info("found CrowdSec", "version", version)
	}
	return nil
}

// keyGone reports whether CrowdSec has forgotten our key, as it does when it is set up again. Then
// the next pull makes a new one. A key that is still listed was taken by a second manager: taking it
// back would go on for ever.
func (c *connection) keyGone(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	there, err := c.cscli.HasStreamKey(ctx, keyName)
	if err != nil || there {
		return false, err
	}
	c.stream = nil
	return true, nil
}

// reset makes the next pull ask for everything.
func (c *connection) reset() {
	if c.stream != nil {
		c.follow(c.stream.Key)
	}
}

// follow starts a stream, which asks for everything first.
func (c *connection) follow(key string) {
	c.stream = &crowdsec.Stream{Base: c.address, Key: key, Client: c.client}
}

// tooOld reads a version such as 1.8.3.
func tooOld(version string) bool {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return true
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	return majorErr != nil || minorErr != nil || major < oldestMajor || major == oldestMajor && minor < oldestMinor
}

// crew runs the workers and waits for them.
type crew struct{ running sync.WaitGroup }

func (c *crew) start(ctx context.Context, workers []*banwatch.Worker) {
	for _, w := range workers {
		c.running.Go(func() { w.Run(ctx) })
	}
}

// wait returns when all workers have stopped. Their ctx has to have ended.
func (c *crew) wait() error {
	stopped := make(chan struct{})
	go func() {
		c.running.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
		return nil
	case <-time.After(stopTimeout):
		return errors.New("a site was still busy when the program had to stop")
	}
}
