package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Meldoner/ML-NIDS/contracts"
)

type runKey struct{ sensor, run string }
type batchKey struct {
	runKey
	id string
}
type receipt struct {
	digest [32]byte
	at     time.Time
}
type run struct {
	scan
	updated time.Time
}

type counters struct {
	Batches       int64 `json:"accepted_batches"`
	Duplicates    int64 `json:"duplicates"`
	Conflicts     int64 `json:"conflicts"`
	Intervals     int64 `json:"intervals"`
	Partial       int64 `json:"partial_intervals"`
	Alerts        int64 `json:"alerts"`
	WriteFailures int64 `json:"write_failures"`
	PeakPending   int64 `json:"peak_pending"`
	MaxWait       int64 `json:"max_wait_us"`
}

type analyzer struct {
	key      string
	output   *json.Encoder
	mu       sync.Mutex
	runs     map[runKey]*run
	seen     map[batchKey]receipt
	sweep    time.Time
	stats    counters
	rejected atomic.Int64
	pending  atomic.Int64
	slots    chan struct{}
}

const retention = 10 * time.Minute

func newAnalyzer(key string, w io.Writer) *analyzer {
	return &analyzer{
		key: key, output: json.NewEncoder(w),
		runs: make(map[runKey]*run), seen: make(map[batchKey]receipt),
		slots: make(chan struct{}, 8),
	}
}

func (a *analyzer) cleanup(now time.Time) {
	if now.Before(a.sweep) {
		return
	}
	a.sweep = now.Add(time.Minute)
	cutoff := now.Add(-retention)
	for k, v := range a.seen {
		if v.at.Before(cutoff) {
			delete(a.seen, k)
		}
	}
	for k, v := range a.runs {
		if v.updated.Before(cutoff) {
			delete(a.runs, k)
		}
	}
}

// One critical section covers duplicate recognition, rule state and publication.
// The first receipt is kept even after the client's connection closes.
func (a *analyzer) accept(b contracts.TrafficBatch, received time.Time) (contracts.Receipt, int) {
	encoded, err := json.Marshal(b)
	if err != nil {
		return contracts.Receipt{}, http.StatusUnprocessableEntity
	}
	digest := sha256.Sum256(encoded)
	start := time.Now()
	waiting := a.pending.Add(1)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending.Add(-1)
	a.stats.PeakPending = max(a.stats.PeakPending, waiting)
	a.stats.MaxWait = max(a.stats.MaxWait, time.Since(start).Microseconds())
	a.cleanup(received)
	key := batchKey{runKey{b.SensorID, b.RunID}, b.BatchID}
	if prior, ok := a.seen[key]; ok {
		if prior.digest != digest {
			a.stats.Conflicts++
			return contracts.Receipt{}, http.StatusConflict
		}
		a.stats.Duplicates++
		return contracts.Receipt{BatchID: b.BatchID, ReceivedAt: prior.at.UnixMicro(), Duplicate: true}, http.StatusAccepted
	}
	state := a.runs[key.runKey]
	if state == nil {
		state = &run{}
	}
	first := b.Intervals[0].FirstSeen
	if first < state.watermark {
		return contracts.Receipt{}, http.StatusUnprocessableEntity
	}
	if len(a.seen) >= 65536 || (a.runs[key.runKey] == nil && len(a.runs) >= 32) {
		return contracts.Receipt{}, http.StatusServiceUnavailable
	}
	// Reject overload before applying any part of the batch.
	remaining := state.active
	for len(remaining) > 0 && remaining[0].at < first-windowUS {
		remaining = remaining[1:]
	}
	if len(remaining)+len(b.Intervals) > 250000 {
		return contracts.Receipt{}, http.StatusServiceUnavailable
	}
	a.runs[key.runKey] = state
	state.updated = received
	for _, i := range b.Intervals {
		a.stats.Intervals++
		if i.Partial {
			a.stats.Partial++
		}
		if n := state.observe(i); n > 0 {
			a.stats.Alerts++
			if err := a.output.Encode(newEpisode(b, i, n, time.Now().UnixMicro())); err != nil {
				a.stats.WriteFailures++
			}
		}
	}
	a.seen[key] = receipt{digest, received}
	a.stats.Batches++
	return contracts.Receipt{BatchID: b.BatchID, ReceivedAt: received.UnixMicro()}, http.StatusAccepted
}

func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *analyzer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/health" {
		respond(w, 200, map[string]any{"status": "ok", "influx_enabled": false})
		return
	}
	if a.key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Key")), []byte(a.key)) != 1 {
		http.Error(w, "invalid agent key", 401)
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
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			reject(413)
		} else {
			reject(400)
		}
		return
	}
	var batch contracts.TrafficBatch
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
