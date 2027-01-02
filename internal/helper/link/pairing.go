package link

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
)

const (
	pairPath = "helper/pair" // below the manager's address
	// Inside a pairing one small request is sent, by someone we don't know yet. HTTP/1.1 is enough for that, and
	// unlike HTTP/2 it holds no buffers for many streams. The name also keeps pairings and connections apart.
	pairProtocol  = "http/1.1"
	refusedHeader = "Crowdsec-Manager-Refused"
)

// RefusedError means that something answered the call, but did not take it.
type RefusedError struct {
	// Why is the word that the manager gave to Refuse, or empty. It came before the keys were checked, so
	// anyone on the way can have written it: compare it with known words, and never show it.
	Why           string
	shown, status string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("no CrowdSec Manager answers at %s, only something that says %q", e.shown, e.status)
}

// Refuse answers a helper's call without taking it. why is one word for RefusedError.
func Refuse(w http.ResponseWriter, status int, why string) {
	w.Header().Set(refusedHeader, why)
	http.Error(w, "refused: "+why, status)
}

// DialPairing calls a manager that does not know this helper yet. Like Dial, ctx counts for calling only.
func DialPairing(ctx context.Context, manager *url.URL) (net.Conn, error) {
	return dialTo(ctx, manager, manager.JoinPath(pairPath), &tls.Config{MinVersion: tls.VersionTLS12})
}

// AcceptPairing takes the call of DialPairing. If it fails, the caller already has the answer.
// The connection outlives r and lasts until it is closed.
func AcceptPairing(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	return accept(w, r)
}

// PairingClient returns the helper's side of c, for one request. check decides about the manager's key before
// this side sends anything but its wish to encrypt: not even its own key, and nothing that is secret.
func PairingClient(ctx context.Context, c net.Conn, own ed25519.PrivateKey, check func(ed25519.PublicKey) error) (*http.ClientConn, error) {
	cfg, err := configWith(own, pairProtocol, check)
	if err != nil {
		return nil, errors.Join(err, c.Close())
	}
	tc := tls.Client(c, cfg)
	if err := handshake(ctx, tc); err != nil {
		return nil, err
	}
	var p http.Protocols
	p.SetHTTP1(true)
	return clientWith(ctx, tc, &http.Transport{Protocols: &p})
}

// ServePairing answers one request on c and closes it. h gets the key that the helper proved to have.
func ServePairing(ctx context.Context, c net.Conn, own ed25519.PrivateKey, h func(helper ed25519.PublicKey) http.Handler) error {
	cfg, err := configWith(own, pairProtocol, func(ed25519.PublicKey) error { return nil })
	if err != nil {
		return errors.Join(err, c.Close())
	}
	tc := tls.Server(c, cfg)
	if err := handshake(ctx, tc); err != nil {
		return err
	}
	var p http.Protocols
	p.SetHTTP1(true)
	s := &http.Server{Handler: h(peerKey(tc.ConnectionState())), Protocols: &p, ReadHeaderTimeout: headerTime}
	s.SetKeepAlivesEnabled(false) // so each guess costs a new connection
	return serveWith(ctx, tc, s)
}
