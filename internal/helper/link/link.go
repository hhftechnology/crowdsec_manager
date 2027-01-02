// Package link carries requests from the manager to a helper over one connection that the helper opened.
//
// The helper dials out, so it works behind NAT and tunnels. Inside that connection both sides speak TLS 1.3
// with their own pinned keys: a proxy or tunnel in between sees only encrypted bytes. On top runs HTTP/2,
// where the helper is the server. Streams, cancelling, flow control and dead-line checks come from the
// standard library.
package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	maxStreams   = 32
	streamBuffer = 256 << 10
	// A header or trailer above this ends the whole connection, so long texts belong in the body.
	maxHeader  = 64 << 10
	headerTime = 10 * time.Second
)

// ErrWrongKey means the other side is not the one we paired with.
var ErrWrongKey = errors.New("the other side has a different key than when it was paired")

var errSameKey = errors.New("both sides have the same key; was a key file copied?")

// Serve answers the manager's requests on c until the connection ends or ctx is done. It closes c.
// The error is nil if both sides had agreed on encryption and the connection ended later by itself.
func Serve(ctx context.Context, c net.Conn, own ed25519.PrivateKey, manager ed25519.PublicKey, h http.Handler) error {
	cfg, err := config(own, manager)
	if err != nil {
		return errors.Join(err, c.Close())
	}
	tc := tls.Server(c, cfg)
	if err := handshake(ctx, tc); err != nil {
		return err
	}
	return serve(ctx, tc, h)
}

func serve(ctx context.Context, c net.Conn, h http.Handler) error {
	var p http.Protocols
	p.SetHTTP2(true)
	return serveWith(ctx, c, &http.Server{Handler: h, Protocols: &p, ReadHeaderTimeout: headerTime, HTTP2: http2(15 * time.Second)})
}

// serveWith lets s answer on c only, and ends when that connection does.
func serveWith(ctx context.Context, c net.Conn, s *http.Server) error {
	l := &single{conn: c, closed: make(chan struct{})}
	s.MaxHeaderBytes = maxHeader
	s.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			_ = l.Close()
		}
	}
	defer func() { _ = c.Close() }() // a stop before s.Serve has taken the connection would leave it open
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	_ = s.Serve(l) // always ends with an error; the connection is over
	return ctx.Err()
}

// Client returns the manager's side of c. idle is how long a silent line may last before it is checked.
// It can succeed although the helper then refuses our key, because TLS 1.3 reports that later: the first request fails.
func Client(ctx context.Context, c net.Conn, own ed25519.PrivateKey, helper ed25519.PublicKey, idle time.Duration) (*http.ClientConn, error) {
	cfg, err := config(own, helper)
	if err != nil {
		return nil, errors.Join(err, c.Close())
	}
	tc := tls.Client(c, cfg)
	if err := handshake(ctx, tc); err != nil {
		return nil, err
	}
	var p http.Protocols
	p.SetHTTP2(true)
	return clientWith(ctx, tc, &http.Transport{Protocols: &p, HTTP2: http2(idle)})
}

// clientWith lets t send its requests on c only.
func clientWith(ctx context.Context, c *tls.Conn, t *http.Transport) (*http.ClientConn, error) {
	t.DialTLSContext = func(context.Context, string, string) (net.Conn, error) { return c, nil }
	t.MaxResponseHeaderBytes = maxHeader
	t.DisableCompression = true                                        // a small answer could unpack into gigabytes
	stop := context.AfterFunc(ctx, func() { _ = c.NetConn().Close() }) // NewClientConn writes without looking at ctx
	cc, err := t.NewClientConn(ctx, "https", "inside:443")
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("start HTTP on the connection: %w", err), c.Close())
	}
	return cc, nil
}

// http2 holds for both ends. After idle without a sign of life, a ping must be answered within ten seconds.
func http2(idle time.Duration) *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams: maxStreams,
		SendPingTimeout:      idle, PingTimeout: min(idle, 10*time.Second),
		MaxReceiveBufferPerStream: streamBuffer,
		// Room for every stream. With less, a few slow readers block all others.
		MaxReceiveBufferPerConnection: maxStreams * streamBuffer,
	}
}

func handshake(ctx context.Context, c *tls.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		return errors.Join(fmt.Errorf("agree on encryption: %w", err), c.Close())
	}
	return nil
}

// config trusts exactly one key.
func config(own ed25519.PrivateKey, peer ed25519.PublicKey) (*tls.Config, error) {
	if peer.Equal(own.Public()) {
		return nil, errSameKey
	}
	return configWith(own, "h2", func(k ed25519.PublicKey) error {
		if !k.Equal(peer) {
			return ErrWrongKey
		}
		return nil
	})
}

// configWith trusts the keys that check accepts, but never our own. Names and dates in certificates play no
// part, so a wrong clock changes nothing. As client, TLS 1.3 asks check before it shows our own key.
func configWith(own ed25519.PrivateKey, proto string, check func(ed25519.PublicKey) error) (*tls.Config, error) {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, own.Public(), own)
	if err != nil {
		return nil, fmt.Errorf("make our certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: own}},
		ClientAuth:             tls.RequireAnyClientCert,
		InsecureSkipVerify:     true, //nolint:gosec // VerifyConnection below checks the key itself
		SessionTicketsDisabled: true,
		NextProtos:             []string{proto},
		VerifyConnection: func(s tls.ConnectionState) error {
			k := peerKey(s)
			if k == nil {
				return ErrWrongKey
			}
			if k.Equal(own.Public()) {
				return errSameKey
			}
			return check(k)
		},
	}, nil
}

// peerKey returns the key that the other side proved to have, or nil.
func peerKey(s tls.ConnectionState) ed25519.PublicKey {
	if len(s.PeerCertificates) == 0 {
		return nil
	}
	k, _ := s.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return k
}

// single is a listener with exactly one connection.
type single struct {
	conn   net.Conn
	given  sync.Once
	ended  sync.Once
	closed chan struct{}
}

func (l *single) Accept() (c net.Conn, err error) {
	l.given.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *single) Close() error   { l.ended.Do(func() { close(l.closed) }); return nil }
func (l *single) Addr() net.Addr { return l.conn.LocalAddr() }
