package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *analyzer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/metrics" {
		if a.metricsToken == "" {
			http.NotFound(w, r)
		} else if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.metricsToken)) != 1 {
			http.Error(w, "invalid metrics token", http.StatusUnauthorized)
		} else {
			a.metrics(w)
		}
		return
	}
	if r.Method == "GET" && r.URL.Path == "/health" {
		respond(w, 200, map[string]any{"status": "ok", "influx_enabled": false})
		return
	}
	if a.key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Key")), []byte(a.key)) != 1 {
		http.Error(w, "invalid agent key", 401)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/api/v2/heartbeat" {
		a.heartbeat(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/v2/stats" {
		a.mu.Lock()
		stats := a.stats
		a.mu.Unlock()
		respond(w, 200, struct {
			counters
			Pending  int64 `json:"pending"`
			Rejected int64 `json:"rejected_batches"`
		}{stats, a.pending.Load(), a.rejected.Load()})
		return
	}
	if r.Method != "POST" || r.URL.Path != "/api/v2/traffic" {
		http.NotFound(w, r)
		return
	}
	received := time.Now()
	reject := func(status int) {
		a.rejected.Add(1)
		http.Error(w, http.StatusText(status), status)
	}
	// Bound simultaneous bodies before allocating up to 4 MiB per request.
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		reject(http.StatusServiceUnavailable)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, traffic.MaxBatchBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			reject(413)
		} else {
			reject(400)
		}
		return
	}
	var batch traffic.Batch
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&batch) != nil || d.Decode(new(any)) != io.EOF || batch.Validate() != nil {
		reject(422)
		return
	}
	receipt, status := a.accept(batch, received)
	if status != 202 {
		reject(status)
		return
	}
	respond(w, 202, receipt)
}
