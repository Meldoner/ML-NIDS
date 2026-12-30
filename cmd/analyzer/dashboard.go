package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type dashboard struct {
	accounts *sql.DB
	agentKey string
	store    *storage
	status   func() monitorStatus
	read     func(context.Context, int64, bool, episodeFilter) ([]change, error)

	actions  sync.Mutex
	mu       sync.Mutex
	sessions map[string]session
	recent   map[string]reviewState
}

func (d *dashboard) routes(agent http.Handler, web string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", http.FileServer(http.Dir(web)))
	mux.Handle("GET /assets/", http.FileServer(http.Dir(web)))
	mux.HandleFunc("POST /api/v2/session", d.login)
	mux.HandleFunc("DELETE /api/v2/session", d.logout)
	mux.HandleFunc("GET /api/v2/session", d.require("", func(w http.ResponseWriter, r *http.Request, a account) {
		respond(w, 200, a)
	}))
	mux.HandleFunc("GET /api/v2/status", d.require("", func(w http.ResponseWriter, r *http.Request, a account) {
		respond(w, 200, d.status())
	}))
	mux.HandleFunc("GET /api/v2/users", d.require("admin", func(w http.ResponseWriter, r *http.Request, a account) {
		listJSON(w, r, d.accounts, "SELECT username,roles,disabled,version FROM accounts ORDER BY username")
	}))
	mux.HandleFunc("POST /api/v2/users", d.require("admin", d.changeAccount))
	mux.HandleFunc("PUT /api/v2/users", d.require("admin", d.changeAccount))
	mux.HandleFunc("GET /api/v2/account-audit", d.require("admin", func(w http.ResponseWriter, r *http.Request, a account) {
		listJSON(w, r, d.accounts, "SELECT id,changed_at,actor,username,previous,current_state,password_changed FROM account_audit ORDER BY id DESC LIMIT 100")
	}))
	mux.HandleFunc("POST /api/v2/episodes/{id}/reviews", d.require("analyst", d.submitReview))
	mux.HandleFunc("GET /api/v2/episodes/{id}/reviews", d.require("", func(w http.ResponseWriter, r *http.Request, a account) {
		listJSON(w, r, d.store.history.db, `SELECT decision_id,episode_id,actor,previous_status,review_status,decided_at
            FROM review_audit WHERE episode_id=$1 ORDER BY decided_at DESC,decision_id DESC LIMIT 100`, r.PathValue("id"))
	}))
	mux.HandleFunc("GET /api/v2/overview", d.require("", d.overview))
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
	filter, err := parseFilter(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	// Subscribe from the global high-water mark, even for an empty search.
	// Read it before the snapshot: overlapping changes are safe to merge by revision.
	var head int64
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if cursor == math.MaxInt64 {
		err = d.store.history.db.QueryRowContext(ctx, "SELECT COALESCE(max(change_id),0) FROM episodes").Scan(&head)
		if err != nil {
			http.Error(w, "history unavailable", 503)
			return
		}
	}
	items, err := d.read(ctx, cursor, false, filter)
	if err != nil {
		http.Error(w, "history unavailable", http.StatusServiceUnavailable)
		return
	}
	d.remember(items)
	respond(w, 200, map[string]any{"items": items[:min(pageSize, len(items))], "has_more": len(items) > pageSize, "head": strconv.FormatInt(head, 10)})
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
		items, err := d.read(r.Context(), cursor, true, episodeFilter{})
		if err != nil || !d.valid(r) {
			return
		}
		d.remember(items)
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
