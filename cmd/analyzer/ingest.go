package main

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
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
func (a *analyzer) accept(b traffic.Batch, received time.Time) (traffic.Receipt, int) {
	encoded, err := json.Marshal(b)
	if err != nil {
		return traffic.Receipt{}, http.StatusUnprocessableEntity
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
			return traffic.Receipt{}, http.StatusConflict
		}
		a.stats.Duplicates++
		return traffic.Receipt{BatchID: b.BatchID, ReceivedAt: prior.at.UnixMicro(), Duplicate: true}, http.StatusAccepted
	}
	state := a.runs[key.runKey]
	if state == nil {
		state = &run{}
	}
	first := b.Intervals[0].FirstSeen
	if first < state.watermark {
		return traffic.Receipt{}, http.StatusUnprocessableEntity
	}
	if len(a.seen) >= 65536 || (a.runs[key.runKey] == nil && len(a.runs) >= 32) {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
	// Reject overload before applying any part of the batch.
	remaining := state.active
	for len(remaining) > 0 && remaining[0].at < first-windowUS {
		remaining = remaining[1:]
	}
	if len(remaining)+len(b.Intervals) > 250000 {
		return traffic.Receipt{}, http.StatusServiceUnavailable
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
	return traffic.Receipt{BatchID: b.BatchID, ReceivedAt: received.UnixMicro()}, http.StatusAccepted
}
