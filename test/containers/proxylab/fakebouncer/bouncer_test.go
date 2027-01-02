package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBansAddAndDelete(t *testing.T) {
	b := newBans()
	if err := b.apply(strings.NewReader(`{"new":[
		{"value":"203.0.113.48","scope":"Ip","type":"ban"},
		{"value":"192.0.2.71","scope":"Ip","type":"captcha"},
		{"value":"198.51.100.0/28","scope":"Range","type":"ban"}],"deleted":null}`)); err != nil {
		t.Fatal(err)
	}
	if !b.has("203.0.113.48") {
		t.Error("a ban of one address is not kept")
	}
	if b.has("192.0.2.71") || b.has("198.51.100.1") {
		t.Error("only bans of one address are kept: no captcha, no range")
	}
	if err := b.apply(strings.NewReader(`{"new":null,"deleted":[{"value":"203.0.113.48","scope":"Ip","type":"ban"}]}`)); err != nil {
		t.Fatal(err)
	}
	if b.has("203.0.113.48") {
		t.Error("a deleted ban is still kept")
	}
	if err := b.apply(strings.NewReader(`not json`)); err == nil {
		t.Error("a broken answer has no error")
	}
}

func TestBannedVisitorIsRefused(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	defer backend.Close()
	b := newBans()
	h, err := handler(backend.URL, b)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "203.0.113.48:41000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := ask(); got != http.StatusTeapot {
		t.Fatalf("before the ban: %d, want the backend's %d", got, http.StatusTeapot)
	}
	b.set("203.0.113.48", true)
	if got := ask(); got != http.StatusForbidden {
		t.Fatalf("banned: %d, want 403", got)
	}
}
