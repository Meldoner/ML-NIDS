package main

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func shift(i traffic.Interval, delta int64) traffic.Interval {
	i.Start += delta
	i.End += delta
	i.FirstSeen += delta
	i.LastSeen += delta
	return i
}

func TestModelExportMatchesHTTP(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	var got []*nids.PredictBatchRequest
	a.onInputs = func(req *nids.PredictBatchRequest) { got = append(got, req) }
	b := example(t, 3)
	first := b
	first.BatchID = "warmup"
	first.Intervals = []traffic.Interval{shift(b.Intervals[0], -6*secondUS)}
	first.Intervals[0].ID = "warm"
	b.Intervals[1].DstIP = "192.0.2.21"
	b.Intervals[2].SrcIP = "192.0.2.11"
	var input, output bytes.Buffer
	for _, batch := range []traffic.Batch{first, b, b} {
		sendBatch(t, a, batch, 202)
		if err := json.NewEncoder(&input).Encode(batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := exportBatches(&input, &output, false, false, false); err != nil {
		t.Fatal(err)
	}
	var exported nids.PredictBatchRequest
	if err := protojson.Unmarshal(output.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !proto.Equal(got[0], &exported) || exported.FeatureVersion != 2 || len(exported.Intervals) != 3 {
		t.Fatalf("HTTP and export differ or include warm-up/duplicates: %v / %v", got, &exported)
	}
	// Three flows with equal timestamps. A later flow must not change earlier inputs.
	for j, want := range [][3]uint64{{1, 1, 3}, {2, 2, 3}, {1, 1, 6}} {
		item := exported.Intervals[j]
		base, err := b.Intervals[j].ModelInput(b.Version)
		if err != nil || !proto.Equal(item.Features, base.Features) {
			t.Fatal("original flow features changed")
		}
		w := item.Window
		if w.ServiceShortTcpPerSec == nil || [3]uint64{uint64(w.GetSourceHosts()), uint64(w.GetSourcePorts()), w.GetTargetPackets()} != want {
			t.Fatalf("interval %d: %v", j, w)
		}
	}
}

func TestHistoryPerRunAndPartial(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	var ids []string
	a.onInputs = func(req *nids.PredictBatchRequest) { ids = append(ids, req.BatchId) }
	b := example(t, 1)
	i := b.Intervals[0]
	put := func(id string, at int64, partial bool) {
		b.BatchID = id
		b.Intervals[0] = shift(i, at)
		b.Intervals[0].Partial = partial
		sendBatch(t, a, b, 202)
	}
	put("start", 0, false)
	put("early", 5_900_000, false)
	put("first", 6_000_000, false)
	put("partial", 6_100_000, true)
	put("early-again", 12_100_000, false)
	put("second", 12_200_000, false)
	b.RunID = "other"
	put("other", 13_000_000, false)
	b.BatchID = "different-width"
	b.Intervals[0] = shift(i, 20_000_000)
	b.Intervals[0].End++
	sendBatch(t, a, b, 202)
	if len(ids) != 2 || ids[0] != "first" || ids[1] != "second" || a.stats.Intervals != 8 {
		t.Fatal(ids, a.stats)
	}
}

func TestShortTCPService(t *testing.T) {
	for _, duration := range []int64{secondUS, secondUS + 1} {
		var w windows
		open := sample("TCP", 0, 1)
		open.SrcPort = new(uint16(40000))
		w.observe(open)
		open.FirstSeen = 500_000 // retransmission must not move the start
		w.observe(open)
		end := sample("TCP", duration, 1)
		end.LastSeen = duration
		end.SrcIP, end.DstIP = open.DstIP, open.SrcIP
		end.SrcPort, end.DstPort = open.DstPort, open.SrcPort
		end.Stats.SynCount, end.Stats.RstCount = new(uint32), new(uint32(1))
		w.observe(end)
		w.observe(end) // repeated termination
		svc := serviceKey{open.DstIP, "TCP", 443}
		want := 0
		if duration == secondUS {
			want = 1
		}
		w.expire(duration + windowUS)
		if w.closed[svc] != want || len(w.opened) != 0 {
			t.Fatal(w.opened, w.closed)
		}
		w.expire(duration + windowUS + 1)
		if len(w.closed) != 0 {
			t.Fatal("stale completions")
		}
	}
}

func TestInvalidFeatureExport(t *testing.T) {
	b := example(t, 1)
	b.Version = 2 // version 2 describes model inputs, not agent measurements
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{raw, []byte("{} {}"), []byte("{")} {
		if exportBatches(bytes.NewReader(data), io.Discard, false, false, false) == nil {
			t.Fatal("accepted invalid agent input")
		}
	}
}

func TestTrainingPairsIncludeWarmup(t *testing.T) {
	b := example(t, 1)
	var input, output bytes.Buffer
	enc := json.NewEncoder(&input)
	b.BatchID = "warm"
	if err := enc.Encode(b); err != nil {
		t.Fatal(err)
	}
	b.BatchID = "ready"
	b.Intervals[0] = shift(b.Intervals[0], 6*secondUS)
	b.Intervals[0].ID = "ready"
	if err := enc.Encode(b); err != nil {
		t.Fatal(err)
	}
	if err := exportBatches(&input, &output, true, false, false); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	var req nids.PredictBatchRequest
	if len(lines) != 4 || string(lines[1]) != "null" || protojson.Unmarshal(lines[3], &req) != nil ||
		req.BatchId != "ready" || len(req.Intervals) != 1 || req.Intervals[0].IntervalId != "ready" {
		t.Fatal("expected a batch and response for each input, including warm-up")
	}
}

func TestTrainingRulesIncludeWarmupAndClearMatches(t *testing.T) {
	b := example(t, 21)
	var input, output bytes.Buffer
	enc := json.NewEncoder(&input)
	for range 2 { // An identical retry must not emit the rule twice.
		if err := enc.Encode(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := exportBatches(&input, &output, true, true, false); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	if len(lines) != 6 || string(lines[1]) != `{"21":["port_scan"]}` || string(lines[2]) != "null" ||
		string(lines[4]) != "{}" || string(lines[5]) != "null" {
		t.Fatal("expected one warm-up match and no duplicate")
	}
}
