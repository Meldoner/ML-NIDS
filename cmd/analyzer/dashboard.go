package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const sessionName = "nids_session"

type dashboard struct {
	password string
	status   func() monitorStatus
	read     func(context.Context, int64, bool) ([]change, error)

	// A single active test analyst until personal accounts are added.
	mu      sync.Mutex
	token   string
	expires time.Time
}

func (d *dashboard) valid(r *http.Request) bool {
	c, err := r.Cookie(sessionName)
	if err != nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.token != "" && time.Now().Before(d.expires) &&
		subtle.ConstantTimeCompare([]byte(c.Value), []byte(d.token)) == 1
}

func (d *dashboard) login(w http.ResponseWriter, r *http.Request) {
	var input struct{ Username, Password string }
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/json" || body.Decode(&input) != nil || body.Decode(new(any)) != io.EOF {
		http.Error(w, "expected JSON credentials", http.StatusBadRequest)
		return
	}
	if input.Username != "analyst" || d.password == "" ||
		subtle.ConstantTimeCompare([]byte(input.Password), []byte(d.password)) != 1 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	const ttl = 8 * time.Hour
	d.mu.Lock()
	defer d.mu.Unlock()
	d.token = rand.Text()
	d.expires = time.Now().Add(ttl)
	http.SetCookie(w, &http.Cookie{Name: sessionName, Value: d.token, Path: "/api/v2/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(ttl.Seconds())})
	w.WriteHeader(http.StatusNoContent)
}

func (d *dashboard) logout(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, err := r.Cookie(sessionName); err == nil && c.Value == d.token {
		d.token = ""
	}
	http.SetCookie(w, &http.Cookie{Name: sessionName, Path: "/api/v2/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (d *dashboard) routes(agent http.Handler, web string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", http.FileServer(http.Dir(web)))
	mux.Handle("GET /assets/", http.FileServer(http.Dir(web)))
	mux.HandleFunc("POST /api/v2/session", d.login)
	mux.HandleFunc("DELETE /api/v2/session", d.logout)
	mux.HandleFunc("GET /api/v2/status", func(w http.ResponseWriter, r *http.Request) {
		if !d.valid(r) {
			http.Error(w, "sign in required", 401)
			return
		}
		respond(w, 200, d.status())
	})
	mux.HandleFunc("GET /api/v2/episodes", d.episodes)
	mux.HandleFunc("GET /api/v2/episodes/stream", d.episodes)
	mux.Handle("/", agent)
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	}))
}

func (d *dashboard) episodes(w http.ResponseWriter, r *http.Request) {
	if !d.valid(r) {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	stream := r.URL.Path == "/api/v2/episodes/stream"
	cursor, raw := int64(math.MaxInt64), r.URL.Query().Get("before")
	if stream {
		cursor, raw = 0, r.Header.Get("Last-Event-ID")
		if raw == "" {
			raw = r.URL.Query().Get("after")
		}
	}
	if raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		cursor = n
	}
	if stream {
		d.stream(w, r, cursor)
		return
	}
	items, err := d.read(r.Context(), cursor, false)
	if err != nil {
		http.Error(w, "history unavailable", http.StatusServiceUnavailable)
		return
	}
	respond(w, 200, map[string]any{"items": items[:min(pageSize, len(items))], "has_more": len(items) > pageSize})
}

func (d *dashboard) stream(w http.ResponseWriter, r *http.Request, cursor int64) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	write := func(format string, args ...any) bool {
		// Renew the ordinary HTTP timeout only for this response.
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err := fmt.Fprintf(w, format, args...)
		return err == nil && rc.Flush() == nil
	}
	timer := time.NewTicker(200 * time.Millisecond)
	defer timer.Stop()
	var heartbeat time.Time
	for d.valid(r) {
		items, err := d.read(r.Context(), cursor, true)
		if err != nil || !d.valid(r) {
			return
		}
		if time.Now().After(heartbeat) {
			if !write("retry: 1000\n: connected\n\n") {
				return
			}
			heartbeat = time.Now().Add(5 * time.Second)
		}
		for _, item := range items {
			if !write("id: %d\ndata: %s\n\n", item.Cursor, item.Episode) {
				return
			}
			cursor = item.Cursor
		}
		if len(items) > pageSize {
			continue
		}
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		}
	}
}
