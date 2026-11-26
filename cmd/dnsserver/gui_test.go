package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type clearCounter struct {
	fixture
	calls int
}

func (c *clearCounter) Clear() { c.calls++ }

func TestGUICacheControls(t *testing.T) {
	const host = "127.0.0.1:53210"
	counter := &clearCounter{}
	s := server{backend: counter}
	handler := s.guiHandler(host)
	for _, test := range []struct {
		method, host, origin string
		wantClear            bool
	}{
		{http.MethodPost, host, "http://" + host, true},
		{http.MethodPost, host, "http://example.test", false},
		{http.MethodPost, host, "", false},
		{http.MethodPost, "example.test", "http://example.test", false},
		{http.MethodGet, host, "", false},
	} {
		before := counter.calls
		req := httptest.NewRequest(test.method, "http://"+test.host+"/api/clear", nil)
		req.Header.Set("Origin", test.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if (counter.calls == before+1) != test.wantClear || (w.Code == http.StatusNoContent) != test.wantClear {
			t.Fatalf("%+v: status %d, clear calls %d", test, w.Code, counter.calls-before)
		}
	}
	for _, name := range []string{"   ", strings.Repeat("a", 300)} {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/query", strings.NewReader(name))
		req.Header.Set("Origin", "http://"+host)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid query returned %d", w.Code)
		}
	}
}
