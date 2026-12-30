package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type reviewState struct {
	ID       string `json:"episode_id"`
	Revision int    `json:"revision"`
	Status   string `json:"review_status"`
}

// Only keep the state needed to recognize a card during a history outage.
// An unknown version is never inferred from the client's request.
func (d *dashboard) remember(items []change) {
	for _, item := range items {
		var state reviewState
		if json.Unmarshal(item.Episode, &state) == nil && state.Revision > 0 {
			d.rememberState(state)
		}
	}
}

func (d *dashboard) rememberState(state reviewState) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.recent == nil {
		d.recent = make(map[string]reviewState)
	}
	if prev := d.recent[state.ID]; prev.Revision >= state.Revision {
		return
	}
	if len(d.recent) >= 256 {
		clear(d.recent)
	}
	d.recent[state.ID] = state
}

func (q *spool) awaitingReview(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, file := range q.files {
		if file.reviewFor == id {
			return true
		}
	}
	return false
}

func (d *dashboard) reviewTarget(ctx context.Context, id string) (reviewState, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	state := reviewState{ID: id}
	err := d.store.history.db.QueryRowContext(ctx, `SELECT (payload->>'revision')::int,payload->>'review_status'
		FROM episodes WHERE payload->>'episode_id'=$1`, id).Scan(&state.Revision, &state.Status)
	if err == nil {
		return state, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		d.mu.Lock()
		cached, ok := d.recent[id]
		d.mu.Unlock()
		if ok {
			return cached, nil
		}
	}
	for _, e := range d.store.queue.status().Alerts {
		if e.ID == id {
			return reviewState{id, e.Revision, e.ReviewStatus}, nil
		}
	}
	return reviewState{}, err
}

// Privileged requests are serialized with logout and role changes by require.
func (d *dashboard) submitReview(w http.ResponseWriter, r *http.Request, a account) {
	var input struct {
		Revision int    `json:"revision"`
		Status   string `json:"status"`
	}
	if !decodeBody(w, r, &input) || input.Revision < 1 || (input.Status != "confirmed" && input.Status != "false_positive") {
		http.Error(w, "invalid review", 422)
		return
	}
	id := r.PathValue("id")
	if d.store.queue.awaitingReview(id) {
		http.Error(w, "review pending", 409)
		return
	}
	state, err := d.reviewTarget(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "unknown episode", 404)
		return
	}
	if err != nil {
		http.Error(w, "cannot verify episode", 503)
		return
	}
	if state.Revision != input.Revision || state.Status == input.Status {
		http.Error(w, "stale or unchanged review", 409)
		return
	}
	if !d.valid(r) {
		http.Error(w, "sign in required", 401)
		return
	}
	change := &decision{ID: rand.Text(), EpisodeID: id, Actor: a.Username, Status: input.Status, Previous: state.Status}
	if err := d.store.queue.enqueue(record{AcceptedAt: time.Now().UTC(), Decision: change}); err != nil {
		http.Error(w, "review not acknowledged", 503)
		return
	}
	// A stale snapshot arriving before SQL delivery must not reopen this version.
	d.rememberState(reviewState{id, state.Revision + 1, input.Status})
	respond(w, 202, map[string]string{"decision_id": change.ID})
}
