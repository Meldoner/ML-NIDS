package main

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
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
	groups map[direction]*signalGroup
	slot   int64
	windows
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
	ml           *mlClient
	key          string
	metricsToken string
	processing   time.Duration
	waiting      time.Duration
	output       *json.Encoder
	onInputs     func(*nids.PredictBatchRequest) // optional in-memory collector, no blocking I/O
	answeredIDs  []string                        // non-nil only for the offline confirmation export
	save         func([]episode) error
	storage      *storage
	sensors      map[string]sensorState
	unsaved      []episode
	mu           sync.Mutex
	runs         map[runKey]*run
	seen         map[batchKey]receipt
	sweep        time.Time
	stats        counters
	rejected     atomic.Int64
	pending      atomic.Int64
	slots        chan struct{}
}

const retention = 10 * time.Minute

func newAnalyzer(key string, w io.Writer) *analyzer {
	return &analyzer{
		key: key, output: json.NewEncoder(w), sensors: make(map[string]sensorState),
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

func (a *analyzer) publish(event *episode) {
	if a.save != nil {
		a.unsaved = append(a.unsaved, *event)
	} else {
		snapshot := *event
		snapshot.Revision = max(1, snapshot.SignalRevision)
		if err := a.output.Encode(snapshot); err != nil {
			a.stats.WriteFailures++
		}
	}
}

// One failed batch and updates from already admitted ML jobs can await disk space.
// Never advance rule windows again until those results have been saved.
func (a *analyzer) flush() error {
	if len(a.unsaved) == 0 {
		return nil
	}
	if a.ml != nil && len(a.unsaved) > 1 {
		// Several intervals of this batch can improve the same snapshot.
		index := make(map[string]int)
		unique := a.unsaved[:0]
		for _, e := range a.unsaved {
			if j, ok := index[e.ID]; ok {
				unique[j] = e
				continue
			}
			index[e.ID] = len(unique)
			unique = append(unique, e)
		}
		a.unsaved = unique
	}
	if err := a.save(a.unsaved); err != nil {
		a.stats.WriteFailures++
		return err
	}
	a.unsaved = nil
	return nil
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
	wait := time.Since(start)
	a.stats.MaxWait = max(a.stats.MaxWait, wait.Microseconds())
	if a.flush() != nil {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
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
	active := len(remaining) + len(b.Intervals)
	for _, other := range a.runs {
		if other != state {
			active += len(other.active)
		}
	}
	if active > maxObservations {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
	a.runs[key.runKey] = state
	state.updated = received
	var jobs []mlJob
	var req *nids.PredictBatchRequest
	if a.onInputs != nil {
		req = &nids.PredictBatchRequest{SensorId: b.SensorID, RunId: b.RunID, BatchId: b.BatchID, FeatureVersion: modelFeatureVersion}
	}
	for _, i := range b.Intervals {
		a.stats.Intervals++
		if i.Partial {
			a.stats.Partial++
		}
		ctx, matches := state.observe(i)
		if req != nil {
			state.appendInput(req, i, ctx)
		}
		var row mlRow
		ready := !i.Partial && i.Start >= state.readyAt
		eligible := a.ml != nil && ready
		if eligible {
			row = mlRow{flow: i, stats: ctx, group: state.group(i, false), scan: state.group(i, true),
				priorSYNsAnswered: state.priorSYNsAnswered(i, ctx)}
		} else if a.answeredIDs != nil && ready && state.priorSYNsAnswered(i, ctx) {
			a.answeredIDs = append(a.answeredIDs, i.ID)
		}
		for _, match := range matches {
			a.stats.Alerts++
			event := newEpisode(b, i, ctx, match, time.Now().UnixMicro())
			if !eligible {
				if a.ml != nil {
					event.MLStatus = "incomplete"
				}
				a.publish(&event)
				continue
			}
			e, fresh := row.target(event.Rule).rule(event)
			row.rules = append(row.rules, e)
			if fresh {
				if len(e.Assessments) == 0 {
					e.MLStatus = "pending"
				}
				a.publish(e)
			}
		}
		if eligible && !a.ml.prepare(&jobs, b, state, row, received) {
			for _, e := range row.rules {
				if e.MLStatus == "pending" {
					e.MLStatus = "unavailable"
					e.SignalRevision++
					a.publish(e)
				}
			}
		}
	}
	a.seen[key] = receipt{digest, received}
	a.stats.Batches++
	a.processing += time.Since(received)
	a.waiting += wait
	a.receivedTraffic(b, received)
	if req != nil && len(req.Intervals) > 0 {
		a.onInputs(req)
	}
	if a.storage != nil {
		a.storage.submitFlow(b, received)
	}
	err = a.flush()
	for _, job := range jobs {
		a.ml.jobs <- job
	}
	if err != nil {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
	return traffic.Receipt{BatchID: b.BatchID, ReceivedAt: received.UnixMicro()}, http.StatusAccepted
}
