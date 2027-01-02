package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sessionDashboard() *dashboard {
	return &dashboard{sessions: map[string]session{
		"test":    {account{Username: "rita", Roles: []string{"viewer"}, Version: 1}, time.Now().Add(time.Hour)},
		"expired": {account{Username: "alex", Roles: []string{"analyst"}, Version: 1}, time.Now().Add(-time.Minute)},
	}}
}

func TestSessionBoundary(t *testing.T) {
	d := sessionDashboard()
	handler := d.routes(newAnalyzer("agent", io.Discard), t.TempDir())
	call := func(method, path, body string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v2/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		} else {
			r.Header.Set("X-API-Key", "agent")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d", method, path, w.Code, want)
		}
		return w
	}
	call("GET", "overview", "", nil, 401)
	call("GET", "episodes", "", nil, 401)
	call("GET", "episodes/stream", "", nil, 401)
	call("POST", "session", `{"username":"bad user","password":"agent"}`, nil, 401)
	call("POST", "session", `{"roles":["admin"]}`, nil, 400)
	c := &http.Cookie{Name: sessionName, Value: "test"}
	call("GET", "session", "", c, 200)
	call("GET", "users", "", c, 403)
	call("POST", "episodes/ep/reviews", "{}", c, 403)
	call("POST", "episodes/ep/reviews", "{}", nil, 401)
	call("GET", "episodes", "", &http.Cookie{Name: sessionName, Value: "expired"}, 401)
	call("POST", "traffic", "{}", c, 401)
	call("GET", "stats", "", c, 401)
	call("GET", "overview?period=10m", "", c, 400)
	call("GET", "episodes?status=wrong", "", c, 400)
	call("GET", "episodes?before=-1", "", c, 400)
	call("GET", "episodes/stream?after=abc", "", c, 400)

	r := httptest.NewRequest("DELETE", "/api/v2/session", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(c)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 || !d.valid(r) {
		t.Fatal("cross-origin logout accepted")
	}
	call("DELETE", "session", "", c, 204)
	call("GET", "episodes", "", c, 401)
}

func TestStreamResumesPastLastEventID(t *testing.T) {
	for _, last := range []string{"", "42"} {
		t.Run("last="+last, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := sessionDashboard()
			d.read = func(_ context.Context, cursor int64, forward bool, _ episodeFilter) ([]change, error) {
				if !forward || (last == "" && cursor != 9) || (last != "" && cursor != 42) {
					t.Fatalf("bad stream cursor %d", cursor)
				}
				cancel()
				return []change{{43, json.RawMessage(`{"episode_id":"a","revision":2}`)}}, nil
			}
			r := httptest.NewRequestWithContext(ctx, "GET", "/api/v2/episodes/stream?after=9", nil)
			r.Header.Set("Last-Event-ID", last)
			r.AddCookie(&http.Cookie{Name: sessionName, Value: "test"})
			w := httptest.NewRecorder()
			d.episodes(w, r)
			if !w.Flushed || w.Header().Get("Content-Type") != "text/event-stream" ||
				!strings.Contains(w.Body.String(), "id: 43\ndata: {\"episode_id\":\"a\",\"revision\":2}\n\n") {
				t.Fatal(w.Body)
			}
		})
	}
}

func TestRetryAfterStorageFailure(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	b := example(t, 21)
	var id string
	a.save = func(events []episode) error {
		if len(events) != 1 || len(events[0].Evidence.Ports) != 21 || events[0].Evidence.Ports[20] != 21 ||
			events[0].Evidence.WindowMS != 5000 || events[0].Evidence.Threshold != 20 {
			t.Fatal("missing scan evidence")
		}
		if id == "" {
			id = events[0].ID
			return errors.New("offline")
		}
		if events[0].ID != id {
			t.Fatal("new episode ID on retry")
		}
		return nil
	}
	sendBatch(t, a, b, 503)
	reportRun(t, a, b, "failed", 0)
	if !sendBatch(t, a, b, 202).Duplicate || a.stats.Intervals != 21 || a.stats.WriteFailures != 1 || a.stats.Alerts != 1 || len(a.unsaved) != 0 {
		t.Fatal(a.stats)
	}
}
