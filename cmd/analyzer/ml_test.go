package main

import (
	"context"
	"io"
	"testing"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func mlResult(id string, isolation, light bool) *nids.IntervalResult {
	return &nids.IntervalResult{IntervalId: id,
		IsolationForest: &nids.ModelResult{Status: nids.ModelStatus_MODEL_STATUS_OK, ModelVersion: "if", Score: new(0.7), Triggered: &isolation},
		Lightgbm:        &nids.ModelResult{Status: nids.ModelStatus_MODEL_STATUS_OK, ModelVersion: "gb", Score: new(0.996), Triggered: &light, PredictedClass: new("port_scan")}}
}

func testML(t *testing.T, capacity int) (*analyzer, traffic.Batch, *[]episode) {
	a := newAnalyzer("local", io.Discard)
	a.ml = &mlClient{jobs: make(chan mlJob, capacity), timeout: time.Second}
	var snapshots []episode
	a.save = func(events []episode) error { snapshots = append(snapshots, events...); return nil }
	b := example(t, 1)
	start := b
	start.BatchID = "start"
	start.Intervals = []traffic.Interval{shift(b.Intervals[0], -6*secondUS)}
	start.Intervals[0].ID = "warmup"
	sendBatch(t, a, start, 202)
	if len(a.ml.jobs) != 0 {
		t.Fatal("warm-up submitted to ML")
	}
	return a, b, &snapshots
}

func TestSignalMatrix(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		a, b, saved := testML(t, 1)
		rule, iso, light := mask&4 != 0, mask&2 != 0, mask&1 != 0
		if rule {
			b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
		}
		sendBatch(t, a, b, 202)
		if rule && (len(*saved) != 1 || (*saved)[0].MLStatus != "pending") {
			t.Fatal("rule was not published first")
		}
		job := <-a.ml.jobs
		if !sendBatch(t, a, b, 202).Duplicate || len(a.ml.jobs) != 0 {
			t.Fatal("duplicate sent to ML")
		}
		r := map[string]*nids.IntervalResult{"1": mlResult("1", iso, light)}
		a.applyML(job, r)
		n := len(*saved)
		if mask == 0 && n != 0 || !rule && mask != 0 && n != 1 || rule && n != 2 {
			t.Fatalf("mask %d: %v", mask, *saved)
		}
		if n == 0 {
			continue
		}
		e := (*saved)[n-1]
		if e.MLStatus != "ready" || e.ID != (*saved)[0].ID || (e.Rule != "") != rule ||
			e.Assessments["lightgbm"].Triggered != light || e.Assessments["isolation_forest"].Triggered != iso {
			t.Fatalf("mask %d: %+v", mask, e)
		}
		a.applyML(job, r)
		if len(*saved) != n {
			t.Fatal("identical reply emitted a second revision")
		}
	}
}

func TestReplyIdentityAndOrder(t *testing.T) {
	a, _, saved := testML(t, 1)
	b := example(t, 2)
	sendBatch(t, a, b, 202)
	job := <-a.ml.jobs
	req := job.request
	reply := &nids.PredictBatchResponse{SensorId: b.SensorID, RunId: b.RunID, BatchId: b.BatchID, FeatureVersion: 2,
		Results: []*nids.IntervalResult{mlResult("2", true, false), mlResult("1", false, false)}}
	a.applyML(job, matchReply(req, reply))
	if len(*saved) != 1 || (*saved)[0].IntervalIDs[0] != "2" || *(*saved)[0].DstPort != 2 {
		t.Fatal("paired by position")
	}
	for _, bad := range []func(){
		func() { reply.SensorId = "other" }, func() { reply.RunId = "other" }, func() { reply.BatchId = "other" },
		func() { reply.FeatureVersion = 1 }, func() { reply.Results[0].IntervalId = "1" },
		func() { reply.Results[0].Lightgbm.Score = nil }, func() { reply.Results = nil },
	} {
		original := proto.CloneOf(reply)
		bad()
		if matchReply(req, reply) != nil {
			t.Fatal("accepted foreign or malformed reply")
		}
		reply = original
	}
}

func TestConfirmationByCaptureTick(t *testing.T) {
	var g signalGroup
	moderate := mlResult("1", false, false).Lightgbm
	moderate.NeedsConfirmation = new(true)
	if g.lightSignal(0, moderate, false) || g.lightSignal(0, moderate, false) || !g.lightSignal(100000, moderate, false) ||
		g.lightSignal(1000000, moderate, false) {
		t.Fatal("wrong confirmation boundary")
	}
	moderate.ModelVersion = "other"
	if g.lightSignal(1100000, moderate, false) {
		t.Fatal("mixed model versions")
	}
	strong := mlResult("1", false, true).Lightgbm
	if !g.lightSignal(2000000, strong, false) {
		t.Fatal("strong score blocked")
	}
	moderate.ModelVersion = strong.ModelVersion
	if !g.lightSignal(2100000, moderate, false) {
		t.Fatal("strong score did not qualify as earlier tick")
	}
}

type stalled struct{}

func (stalled) PredictBatch(ctx context.Context, _ *nids.PredictBatchRequest, _ ...grpc.CallOption) (*nids.PredictBatchResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestDeadlineAndFullQueueDoNotBlockRules(t *testing.T) {
	a, b, saved := testML(t, 1)
	a.ml.timeout = time.Millisecond * 10
	b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
	sendBatch(t, a, b, 202)
	b.BatchID = "next"
	b.Intervals[0].ID = "2"
	b.Intervals[0].DstPort = new(uint16(443))
	sendBatch(t, a, b, 202)
	if len(*saved) != 2 || (*saved)[1].MLStatus != "unavailable" || a.ml.dropped.Load() != 1 {
		t.Fatal(*saved)
	}
	close(a.ml.jobs)
	a.runML(stalled{})
	if len(*saved) != 3 || (*saved)[2].MLStatus != "unavailable" || a.ml.failed.Load() != 1 {
		t.Fatal(*saved)
	}
}

func TestJobSizeAndGroupBoundaries(t *testing.T) {
	a, _, _ := testML(t, 2)
	sendBatch(t, a, example(t, 501), 202)
	first, last := <-a.ml.jobs, <-a.ml.jobs
	if len(first.rows) != 500 || len(last.rows) != 1 || last.request.Intervals[0].IntervalId != "501" {
		t.Fatal("split")
	}
	x, y := first.rows[0], last.rows[0]
	if x.group == y.group || x.scan != y.scan {
		t.Fatal("service and scan keys must differ")
	}
	s := run{}
	i := x.flow
	prev := s.group(i, false)
	if s.group(shift(i, windowUS), false) == prev {
		t.Fatal("merged different five-second windows")
	}
	firstCard := prev.card("brute_force", episode{ID: "first"})
	if firstCard == prev.card("dos", episode{ID: "second"}) {
		t.Fatal("combined different events")
	}
}

func TestSplitHTTPBatchStatus(t *testing.T) {
	for _, tc := range []struct {
		first, last, want string
	}{
		{"unavailable", "ready", "unavailable"},
		{"ready", "unavailable", "unavailable"},
		{"partial", "ready", "partial"},
		{"ready", "partial", "partial"},
		{"unavailable", "partial", "unavailable"},
		{"ready", "ready", "ready"},
	} {
		t.Run(tc.first+"-"+tc.last, func(t *testing.T) {
			a, _, _ := testML(t, 2)
			sendBatch(t, a, example(t, 501), 202)
			for j, status := range []string{tc.first, tc.last} {
				job := <-a.ml.jobs
				results := make(map[string]*nids.IntervalResult)
				for _, row := range job.rows {
					if status == "unavailable" {
						continue
					}
					r := mlResult(row.flow.ID, false, false)
					if status == "partial" {
						r.IsolationForest = &nids.ModelResult{Status: nids.ModelStatus_MODEL_STATUS_UNAVAILABLE}
					}
					results[row.flow.ID] = r
				}
				a.applyML(job, results)
				if j == 0 && a.status().MLStatus != "" {
					t.Fatal("published an intermediate RPC status")
				}
			}
			if got := a.status().MLStatus; got != tc.want {
				t.Fatalf("batch status %q, want %q", got, tc.want)
			}
			if a.ml.failed.Load()+a.ml.partial.Load()+a.ml.scored.Load() != 501 {
				t.Fatal("lost intervals")
			}
		})
	}
}

func TestQueueDropsAffectBatchStatus(t *testing.T) {
	a, _, _ := testML(t, 1)
	sendBatch(t, a, example(t, 501), 202)
	job := <-a.ml.jobs
	results := make(map[string]*nids.IntervalResult)
	for _, row := range job.rows {
		results[row.flow.ID] = mlResult(row.flow.ID, false, false)
	}
	a.applyML(job, results)
	if s := a.status(); s.MLStatus != "unavailable" || s.MLDropped != 1 || a.ml.scored.Load() != 500 || a.ml.failed.Load() != 0 {
		t.Fatalf("dropped tail: %+v", s)
	}
	b := example(t, 1)
	b.BatchID = "recovered"
	b.Intervals[0].ID = "ok"
	sendBatch(t, a, b, 202)
	a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{"ok": mlResult("ok", false, false)})
	if a.status().MLStatus != "ready" {
		t.Fatal("failure leaked into the next HTTP batch")
	}
}

func TestPendingRuleSurvivesDroppedOrFailedRepeat(t *testing.T) {
	for _, capacity := range []int{1, 2} {
		a, b, saved := testML(t, capacity)
		b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
		sendBatch(t, a, b, 202)
		b.BatchID = "next"
		b.Intervals[0] = shift(b.Intervals[0], 100_000)
		b.Intervals[0].ID = "2"
		sendBatch(t, a, b, 202)
		first := <-a.ml.jobs
		if capacity == 1 {
			if s := a.status(); s.MLDropped != 1 || s.MLStatus != "unavailable" {
				t.Fatalf("whole batch dropped: %+v", s)
			}
			a.applyML(first, map[string]*nids.IntervalResult{"1": mlResult("1", false, false)})
			if a.status().MLStatus != "unavailable" {
				t.Fatal("older reply hid a later drop")
			}
		} else {
			a.applyML(first, nil)
			if len(*saved) != 1 {
				t.Fatal("second request still pending")
			}
			a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{"2": mlResult("2", false, false)})
		}
		if len(*saved) != 2 || (*saved)[0].MLStatus != "pending" || (*saved)[1].MLStatus != "ready" ||
			(*saved)[0].ID != (*saved)[1].ID || (*saved)[1].SignalRevision != 2 {
			t.Fatalf("capacity %d: %+v", capacity, *saved)
		}
	}
}

func TestPromotionAndLateReply(t *testing.T) {
	a, b, saved := testML(t, 2)
	sendBatch(t, a, b, 202)
	job := <-a.ml.jobs
	r := mlResult("1", false, true)
	r.IsolationForest = &nids.ModelResult{Status: nids.ModelStatus_MODEL_STATUS_UNAVAILABLE}
	a.applyML(job, map[string]*nids.IntervalResult{"1": r})
	if len(*saved) != 1 || (*saved)[0].MLStatus != "partial" {
		t.Fatal(*saved)
	}
	b = example(t, 21)
	b.Intervals = b.Intervals[1:]
	b.BatchID = "rule"
	sendBatch(t, a, b, 202)
	pending := <-a.ml.jobs
	if len(*saved) != 2 || (*saved)[0].ID != (*saved)[1].ID || (*saved)[1].Rule != "port_scan" {
		t.Fatal(*saved)
	}
	a.applyML(pending, nil)
	if len(*saved) != 2 {
		t.Fatal("failed RPC erased a previous signal")
	}
	// With a slower service the rule can arrive before the first score.
	other, first, reverse := testML(t, 2)
	sendBatch(t, other, first, 202)
	sendBatch(t, other, b, 202)
	other.applyML(<-other.ml.jobs, map[string]*nids.IntervalResult{"1": r})
	if len(*reverse) != 2 || (*reverse)[1].ID != (*saved)[1].ID || (*reverse)[1].Rule != "port_scan" {
		t.Fatal(*reverse)
	}
}

func TestModerateScoresOnlyConfirmSameService(t *testing.T) {
	a, b, saved := testML(t, 1)
	base := b.Intervals[0]
	for j, port := range []uint16{443, 80, 443} {
		i := shift(base, int64(j)*100000)
		i.DstPort = &port
		i.ID = []string{"a", "b", "c"}[j]
		b.BatchID = i.ID
		b.Intervals[0] = i
		sendBatch(t, a, b, 202)
		r := mlResult(i.ID, false, false)
		r.Lightgbm.NeedsConfirmation = new(true)
		r.Lightgbm.PredictedClass = new("dos")
		a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{i.ID: r})
	}
	if len(*saved) != 1 || !(*saved)[0].Assessments["lightgbm"].Confirmed || (*saved)[0].IntervalIDs[0] != "c" {
		t.Fatal(*saved)
	}
}

func TestModerateScoresNeedSameClassAndVersion(t *testing.T) {
	var g signalGroup
	for j, want := range []bool{false, false, true, false, false} {
		m := mlResult("i", false, false).Lightgbm
		m.NeedsConfirmation = new(true)
		if j == 1 {
			m.PredictedClass = new("ddos")
		}
		if j == 3 {
			m.ModelVersion = "updated"
		}
		if g.lightSignal(int64(j)*100000, m, false) != want {
			t.Fatal(j)
		}
	}
}

func TestMLTransport(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:50051", "[::1]:50051", "localhost:50051"} {
		if _, err := mlCredentials(addr, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := mlCredentials(addr, t.TempDir()); err == nil {
			t.Fatal("missing certificates must not permit plaintext")
		}
	}
	for _, addr := range []string{"", ":50051", "ml:50051", "192.0.2.1:50051", "localhost:0"} {
		if _, err := mlCredentials(addr, ""); err == nil {
			t.Fatal(addr)
		}
	}
}
