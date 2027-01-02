package main

import (
	"context"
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
type runEnd struct {
	watermark int64
	updated   time.Time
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
	retry        chan struct{}
	mu           sync.Mutex
	runs         map[runKey]*run
	ended        map[runKey]runEnd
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
		runs: make(map[runKey]*run), ended: make(map[runKey]runEnd), seen: make(map[batchKey]receipt),
		slots: make(chan struct{}, 8), retry: make(chan struct{}, 1),
	}
}

// Keep ordering and retry protection without retaining windows or signal groups.
// Pending ML jobs hold their own references to the groups they still need.
func (a *analyzer) endRun(key runKey) {
	if state := a.runs[key]; state != nil {
		a.ended[key] = runEnd{state.watermark, state.updated}
		delete(a.runs, key)
	}
}

// A final heartbeat is best effort. Expire idle state even if traffic stops entirely.
func (a *analyzer) expireIdle(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.mu.Lock()
			a.cleanup(now)
			a.mu.Unlock()
		}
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
	for k, v := range a.ended {
		if v.updated.Before(cutoff) {
			delete(a.ended, k)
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

// One worker handles all failed writes. Sleep only after a failure, outside mu.
func (a *analyzer) retryWrites(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.retry:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		a.mu.Lock()
		// Ingestion or another ML response may already have saved the snapshots.
		// A failed flush schedules the next attempt.
		_ = a.flush()
		a.mu.Unlock()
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
	// Several admitted ML jobs can together exceed even the empty spool.
	// Split only in that case, and never retry an already saved prefix.
	for n := len(a.unsaved); n > 0; {
		err := a.save(a.unsaved[:n])
		if err == errOversized && n > 1 {
			n /= 2
			continue
		}
		if err != nil {
			a.stats.WriteFailures++
			select {
			case a.retry <- struct{}{}:
			default:
			}
			return err
		}
		if n < len(a.unsaved) {
			clear(a.unsaved[:n])
		}
		a.unsaved = a.unsaved[n:]
		n = len(a.unsaved)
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
	// Reserve space for jobs already in flight. Still return existing receipts.
	if a.storage != nil && a.storage.queue.mlUsed.Load() != 0 {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
	state, activeRun := a.runs[key.runKey]
	if !activeRun {
		state = &run{}
		state.watermark = a.ended[key.runKey].watermark
	}
	first := b.Intervals[0].FirstSeen
	if first < state.watermark {
		return traffic.Receipt{}, http.StatusUnprocessableEntity
	}
	if len(a.seen) >= 65536 || (!activeRun && len(a.runs) >= 32) {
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
	if !activeRun {
		delete(a.ended, key.runKey)
		a.runs[key.runKey] = state
	}
	state.updated = received
	var jobs []mlJob
	var dropped bool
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
		var job *mlJob
		ready := !i.Partial && i.Start >= state.readyAt
		eligible := a.ml != nil && ready
		if eligible {
			job = a.ml.prepare(&jobs, b, received)
			if job == nil {
				dropped = true
			}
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
			if job != nil {
				row.rules = append(row.rules, e)
				e.pendingML++
			}
			if len(e.Assessments) == 0 && e.pendingML > 0 && e.MLStatus != "pending" {
				e.MLStatus = "pending"
				if !fresh {
					e.SignalRevision++
				}
				fresh = true
			}
			if fresh {
				a.publish(e)
			}
		}
		if job != nil {
			state.appendInput(job.request, i, ctx)
			job.rows = append(job.rows, row)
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
	if len(jobs) > 0 || dropped {
		a.ml.submit(jobs, a.stats.Batches, dropped)
	}
	if err != nil {
		return traffic.Receipt{}, http.StatusServiceUnavailable
	}
	return traffic.Receipt{BatchID: b.BatchID, ReceivedAt: received.UnixMicro()}, http.StatusAccepted
}
