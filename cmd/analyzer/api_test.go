package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func example(t *testing.T, n int) traffic.Batch {
	t.Helper()
	data, err := os.ReadFile("../../contracts/examples/traffic-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var b traffic.Batch
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	template := b.Intervals[0]
	template.Stats.SynCount = new(uint32(1))
	template.Stats.AckCount = new(uint32(2))
	b.Intervals = nil
	for j := 1; j <= n; j++ {
		i := template
		i.ID = strconv.Itoa(j)
		i.DstPort = new(uint16(j))
		b.Intervals = append(b.Intervals, i)
	}
	return b
}

func post(a *analyzer, data []byte, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/v2/traffic", bytes.NewReader(data))
	r.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func sendBatch(t *testing.T, a *analyzer, b traffic.Batch, want int) traffic.Receipt {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Error(err)
		return traffic.Receipt{}
	}
	w := post(a, data, "local")
	var r traffic.Receipt
	if w.Code != want {
		t.Errorf("status: %d, want %d", w.Code, want)
	}
	if w.Code == 202 {
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || r.BatchID != b.BatchID || r.ReceivedAt <= 0 {
			t.Errorf("bad receipt %v: %v", r, err)
		}
	}
	return r
}

func TestHealthAndUnsupportedLegacyRoute(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
	var health map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil || w.Code != 200 || health["status"] != "ok" {
		t.Fatalf("health check failed: %d %s", w.Code, w.Body)
	}

	r := httptest.NewRequest("POST", "/api/v1/traffic", nil)
	r.Header.Set("X-API-Key", "local")
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("unexpected legacy route status: %d", w.Code)
	}
}

func TestReplayAndConflict(t *testing.T) {
	var out bytes.Buffer
	a := newAnalyzer("local", &out)
	b := example(t, 21)
	first := sendBatch(t, a, b, 202)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			again := sendBatch(t, a, b, 202)
			if first.Duplicate || !again.Duplicate || again.ReceivedAt != first.ReceivedAt {
				t.Error("wrong duplicate receipt")
			}
		})
	}
	wg.Wait()
	b.Intervals[0].Partial = true
	sendBatch(t, a, b, 409)
	if a.stats.Intervals != 21 || a.stats.Duplicates != 8 || a.stats.Conflicts != 1 || a.stats.Alerts != 1 {
		t.Fatal(a.stats)
	}
	var event episode
	if err := json.Unmarshal(out.Bytes(), &event); err != nil || event.ID == "" || event.PortCount != 21 || event.Rule != "port_scan" || event.SrcIP != b.Intervals[0].SrcIP {
		t.Fatal(err, event)
	}
	a.cleanup(time.Now().Add(retention + time.Minute))
	if len(a.runs) != 0 || len(a.seen) != 0 {
		t.Fatal("idle runs and receipts did not expire")
	}
}

func TestRunIsolationAndLateDelivery(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	b := example(t, 20)
	sendBatch(t, a, b, 202)
	last := example(t, 21)
	last.Intervals = last.Intervals[20:]
	last.RunID = "other"
	sendBatch(t, a, last, 202)
	last.RunID = b.RunID
	last.SensorID = "other"
	sendBatch(t, a, last, 202)
	last.SensorID = b.SensorID
	last.BatchID = "new"
	last.Intervals[0].FirstSeen--
	sendBatch(t, a, last, 422)
	if a.stats.Alerts != 0 {
		t.Fatal("mixed sources or accepted a late batch")
	}
	last.Intervals[0].FirstSeen++
	sendBatch(t, a, last, 202)
	if a.stats.Alerts != 1 {
		t.Fatal(a.stats)
	}
}

func TestRejectWholeMalformedBatch(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	b := example(t, 21)
	data, _ := json.Marshal(b)
	if post(a, data, "").Code != 401 {
		t.Fatal("missing authentication accepted")
	}
	for _, bad := range [][]byte{
		[]byte("{}"), append(bytes.Clone(data), []byte("{}")...),
		bytes.Replace(data, []byte(`"partial":false,`), nil, 1),
		bytes.Replace(data, []byte(`"syn_count":1,`), nil, 1),
		bytes.Replace(data, []byte(`"stats":{`), []byte(`"stats":{"unknown":0,`), 1),
	} {
		if post(a, bad, "local").Code != 422 {
			t.Fatal("accepted invalid JSON or missing field")
		}
	}
	b.SensorID = "dev\x00test"
	sendBatch(t, a, b, 422)
	b = example(t, 21)
	b.Intervals[20].DstPort = nil
	sendBatch(t, a, b, 422)
	b = example(t, 1)
	b.Version = 2
	sendBatch(t, a, b, 422)
	b = example(t, 1)
	b.Intervals[0].Stats = traffic.Stats{}
	sendBatch(t, a, b, 422)
	if len(a.runs) != 0 || len(a.seen) != 0 || a.stats.Intervals != 0 {
		t.Fatal("partially applied batch")
	}
}

func TestCapacityRecovery(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	b := example(t, 1)
	for range cap(a.slots) {
		a.slots <- struct{}{}
	}
	sendBatch(t, a, b, 503)
	<-a.slots
	r := sendBatch(t, a, b, 202)
	if r.Duplicate || a.rejected.Load() != 1 || a.stats.Intervals != 1 {
		t.Fatal(a.stats)
	}
}

func TestTrafficBodyLimit(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	data, err := json.Marshal(example(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, bytes.Repeat([]byte(" "), (4<<20)-len(data))...)
	if got := post(a, data, "local").Code; got != 202 {
		t.Fatalf("4 MiB: %d", got)
	}
	if got := post(a, append(data, ' '), "local").Code; got != 413 {
		t.Fatalf("4 MiB + 1 byte: %d", got)
	}
	if a.stats.Intervals != 1 || a.stats.Duplicates != 0 {
		t.Fatal("oversize body reached ingestion")
	}
}
