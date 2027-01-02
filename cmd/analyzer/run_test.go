package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func reportRun(t *testing.T, a *analyzer, b traffic.Batch, state string, queued int) {
	t.Helper()
	h := traffic.Heartbeat{SensorID: b.SensorID, RunID: b.RunID, State: state,
		Delivery: traffic.Delivery{QueueDepth: queued, QueueLimit: 16}}
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v2/heartbeat", bytes.NewReader(data))
	req.Header.Set("X-API-Key", "local")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("heartbeat: %d", w.Code)
	}
}

func TestCompletedRunRetainsReceipts(t *testing.T) {
	for _, status := range []string{"finished", "stopped", "failed"} {
		t.Run(status, func(t *testing.T) {
			a := newAnalyzer("local", io.Discard)
			b := example(t, 21)
			first := sendBatch(t, a, b, 202)
			next := example(t, 1)
			next.BatchID = "next"
			next.Intervals[0] = shift(next.Intervals[0], 100_000)
			next.Intervals[0].ID = "22"
			sendBatch(t, a, next, 202)
			reportRun(t, a, b, status, 0)
			reportRun(t, a, b, status, 0)
			if len(a.runs) != 0 || len(a.seen) != 2 || a.sensors[b.SensorID].State != status {
				t.Fatal("terminal heartbeat must release windows but keep receipts and sensor status")
			}
			again := sendBatch(t, a, b, 202)
			if !again.Duplicate || again.ReceivedAt != first.ReceivedAt {
				t.Fatal("lost original receipt")
			}
			b.Intervals[0].Partial = true
			sendBatch(t, a, b, 409)
			b.BatchID = "older"
			sendBatch(t, a, b, 422)
			if len(a.runs) != 0 || a.stats.Intervals != 22 || a.stats.Alerts != 1 ||
				a.stats.Duplicates != 1 || a.stats.Conflicts != 1 {
				t.Fatal(a.stats)
			}
			a.cleanup(time.Now().Add(retention + time.Minute))
			if len(a.seen) != 0 || sendBatch(t, a, b, 202).Duplicate {
				t.Fatal("receipt or timestamp outlived retention")
			}
		})
	}
}

func TestEndReleasesOnlyMatchingDrainedRun(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	b := example(t, 1)
	other := b
	other.SensorID = "other"
	sendBatch(t, a, other, 202)
	old := b
	old.RunID = "old"
	sendBatch(t, a, old, 202)
	sendBatch(t, a, b, 202)
	key := runKey{b.SensorID, b.RunID}
	current := a.runs[key]
	for _, state := range []string{"live", "replay"} {
		reportRun(t, a, b, state, 0)
	}
	reportRun(t, a, b, "stopped", 1)
	if len(a.runs) != 3 || a.runs[key] != current {
		t.Fatal("a live or undrained run lost its windows")
	}
	reportRun(t, a, old, "finished", 0)
	if len(a.runs) != 2 || a.runs[key] != current || a.runs[runKey{other.SensorID, other.RunID}] == nil {
		t.Fatal("released a different sensor or run")
	}
	current.active = make([]observation, maxObservations-1)
	fresh := b
	fresh.RunID = "new"
	sendBatch(t, a, fresh, 503)
	reportRun(t, a, b, "stopped", 0)
	for j := range 40 {
		fresh.RunID = "new-" + strconv.Itoa(j)
		sendBatch(t, a, fresh, 202)
		reportRun(t, a, fresh, "finished", 0)
	}
	if len(a.runs) != 1 || len(a.seen) != 43 || !sendBatch(t, a, b, 202).Duplicate {
		t.Fatal("completed runs must free both observation and run slots")
	}
}

func TestCompletedRunKeepsPendingML(t *testing.T) {
	a, b, saved := testML(t, 1)
	b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
	sendBatch(t, a, b, 202)
	reportRun(t, a, b, "finished", 0)
	if len(a.runs) != 0 || len(*saved) != 1 || (*saved)[0].MLStatus != "pending" {
		t.Fatal("expected one pending rule and no active run")
	}
	job := <-a.ml.jobs
	if !sendBatch(t, a, b, 202).Duplicate || len(a.ml.jobs) != 0 {
		t.Fatal("duplicate submitted to ML")
	}
	a.applyML(job, map[string]*nids.IntervalResult{"1": mlResult("1", false, false)})
	if len(*saved) != 2 || (*saved)[1].ID != (*saved)[0].ID || (*saved)[1].MLStatus != "ready" ||
		len(a.runs) != 0 || a.status().MLStatus != "ready" {
		t.Fatal("completion lost a late assessment or reopened the run")
	}
}

func TestNewDataAfterEndWarmsUpAgain(t *testing.T) {
	a, b, _ := testML(t, 1)
	sendBatch(t, a, b, 202)
	a.applyML(<-a.ml.jobs, nil)
	reportRun(t, a, b, "stopped", 0)
	next := example(t, 1)
	next.BatchID = "after-stop"
	next.Intervals[0] = shift(next.Intervals[0], 100_000)
	next.Intervals[0].ID = "2"
	sendBatch(t, a, next, 202)
	if len(a.ml.jobs) != 0 || len(a.ended) != 0 || len(a.runs) != 1 {
		t.Fatal("resumed analysis without a fresh window")
	}
	if !sendBatch(t, a, b, 202).Duplicate || a.stats.Intervals != 3 {
		t.Fatal("lost receipt when reopening the run")
	}
}

func TestIdleCleanupWithoutTraffic(t *testing.T) {
	b := example(t, 1)
	synctest.Test(t, func(t *testing.T) {
		a := newAnalyzer("local", io.Discard)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.expireIdle(ctx)
		sendBatch(t, a, b, 202)
		other := b
		other.RunID = "done"
		sendBatch(t, a, other, 202)
		reportRun(t, a, other, "finished", 0)
		check := func(runs, ended, receipts int) {
			t.Helper()
			synctest.Wait()
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(a.runs) != runs || len(a.ended) != ended || len(a.seen) != receipts {
				t.Fatalf("idle cleanup: %d active, %d ended, %d receipts", len(a.runs), len(a.ended), len(a.seen))
			}
		}
		time.Sleep(retention - time.Second)
		check(1, 1, 2)
		time.Sleep(time.Minute + time.Second)
		check(0, 0, 0)
	})
}
