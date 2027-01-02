// Command fakebouncer is the smallest proxy with a bouncer, for the lab's own
// tests: it asks CrowdSec for bans like a real bouncer, refuses a banned
// address with 403 and sends everyone else to the backend. It waits for its
// key in a file, so the lab's connect step is what turns it on. It takes no
// settings: everything it reaches is a name on the lab's network.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The lab's names, and the fake bouncer's own. The lab's tests use the same.
const (
	listen   = ":8000"
	backend  = "http://backend:80"
	crowdsec = "http://crowdsec:8080"
	keyFile  = "/tmp/bouncer-key"
	every    = 2 * time.Second
)

func main() {
	b := newBans()
	h, err := handler(backend, b)
	if err != nil {
		log.Fatal(err)
	}
	go pull(context.Background(), b)
	log.Print("listening")
	server := &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}

type bans struct {
	mu sync.Mutex
	ip map[string]bool
}

func newBans() *bans { return &bans{ip: map[string]bool{}} }

func (b *bans) has(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ip[ip]
}

func (b *bans) set(ip string, banned bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if banned {
		b.ip[ip] = true
	} else {
		delete(b.ip, ip)
	}
}

type decision struct{ Value, Scope, Type string }

// apply reads one answer of /v1/decisions/stream.
func (b *bans) apply(r io.Reader) error {
	var answer struct{ New, Deleted []decision }
	if err := json.NewDecoder(r).Decode(&answer); err != nil {
		return err
	}
	for _, list := range []struct {
		d      []decision
		banned bool
	}{{answer.New, true}, {answer.Deleted, false}} {
		for _, d := range list.d {
			if strings.EqualFold(d.Scope, "ip") && d.Type == "ban" {
				b.set(d.Value, list.banned)
			}
		}
	}
	return nil
}

func handler(backend string, b *bans) (http.Handler, error) {
	to, err := url.Parse(backend)
	if err != nil || to.Host == "" {
		return nil, fmt.Errorf("backend %q is not an address", backend)
	}
	next := httputil.NewSingleHostReverseProxy(to)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if b.has(ip) {
			http.Error(w, "banned", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

// pull waits for the key, then asks for every ban once and for changes after.
func pull(ctx context.Context, b *bans) {
	var key string
	startup := "true"
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
		if key == "" {
			k, err := os.ReadFile(keyFile)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("key: %v", err)
			}
			key = strings.TrimSpace(string(k))
			continue
		}
		if err := ask(ctx, crowdsec+"/v1/decisions/stream?startup="+startup, key, b); err != nil {
			log.Printf("pull: %v", err)
		} else {
			startup = "false"
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func ask(ctx context.Context, address, key string, b *bans) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", key)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("CrowdSec answered %s", resp.Status)
	}
	return b.apply(resp.Body)
}
