package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"unicode"
	"unicode/utf8"

	"github.com/coder/websocket"
)

const (
	maxMessage = 64 << 10
	maxName    = 64
)

// Accept takes a helper's call. name is only what the caller says: use it to look up the key for Client.
// If it fails, the caller already has the answer. The connection outlives r and lasts until it is closed.
func Accept(w http.ResponseWriter, r *http.Request) (name string, c net.Conn, err error) {
	name = r.URL.Query().Get("name")
	if err := CheckName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return "", nil, err
	}
	c, err = accept(w, r)
	return name, c, err
}

func accept(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return nil, fmt.Errorf("accept a helper: %w", err)
	}
	return newSocket(r.Context(), ws), nil
}

// CheckName refuses names that look empty or hide something. Whoever prints a name still has to escape it.
func CheckName(name string) error {
	if name == "" || len(name) > maxName || !utf8.ValidString(name) {
		return errors.New("a helper needs a name of 1 to 64 bytes")
	}
	seen := false
	for _, r := range name {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return errors.New("the name of a helper can only have visible characters and spaces")
		}
		seen = seen || unicode.IsLetter(r) || unicode.IsNumber(r)
	}
	if !seen {
		return errors.New("the name of a helper needs a letter or a number")
	}
	return nil
}

// socket is a WebSocket used as a plain connection.
type socket struct {
	net.Conn
	ws   *websocket.Conn
	stop context.CancelFunc
}

func newSocket(ctx context.Context, ws *websocket.Conn) *socket {
	ctx, stop := context.WithCancel(context.WithoutCancel(ctx))
	s := &socket{Conn: websocket.NetConn(ctx, ws, websocket.MessageBinary), ws: ws, stop: stop}
	ws.SetReadLimit(maxMessage) // after NetConn, which takes the limit away
	return s
}

// Write never sends a message that the other side refuses.
func (s *socket) Write(b []byte) (n int, err error) {
	for len(b) > maxMessage {
		m, err := s.Conn.Write(b[:maxMessage])
		n += m
		if err != nil {
			return n, err
		}
		b = b[maxMessage:]
	}
	m, err := s.Conn.Write(b)
	return n + m, err
}

// Close ends the connection at once. A WebSocket goodbye would wait up to ten seconds for a dead line,
// and TLS inside already tells the other side that nothing is missing.
func (s *socket) Close() error {
	s.stop()
	return s.ws.CloseNow()
}
