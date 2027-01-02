//go:build linux

package main

import (
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func testSpool(t *testing.T, dir string, limit int64) *spool {
	t.Helper()
	q, err := openSpool(dir, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.dir.Close() })
	return q
}

func review(id string) record {
	return record{AcceptedAt: time.Now().UTC(), Decision: &decision{ID: id, EpisodeID: "ep", Actor: "analyst", Status: "confirmed"}}
}

func TestQueueCapacityAndRecovery(t *testing.T) {
	dir := t.TempDir()
	q := testSpool(t, dir, 5*4096)
	if other, err := openSpool(dir, 4096); err == nil {
		other.dir.Close()
		t.Fatal("two writers opened the same queue")
	}
	for i, id := range []string{"a", "b", "c", "d", "e"} {
		if err := q.enqueue(review(id)); err != nil {
			t.Fatal(err)
		}
		if status := q.status(); status.Warning != (i >= 3) || status.Blocked {
			t.Fatal(status)
		}
	}
	if err := q.enqueue(review("f")); !errors.Is(err, errFull) || !q.status().Blocked {
		t.Fatal(err)
	}
	if ok, err := q.drainOne(func(record) error { return errors.New("db down") }); ok || err == nil {
		t.Fatal("removed uncommitted record")
	}
	q.dir.Close()
	// An interrupted write never becomes an acknowledged entry.
	if err := os.WriteFile(filepath.Join(dir, ".nids-writing-123"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	q = testSpool(t, dir, 2*4096)
	if q.status().Records != 5 {
		t.Fatal("shrinking the cap evicted accepted decisions")
	}
	var ids string
	for {
		ok, err := q.drainOne(func(r record) error {
			if r.Decision.Actor != "analyst" || r.Decision.Status != "confirmed" {
				t.Fatal(r)
			}
			ids += r.Decision.ID
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}
	if ids != "abcde" || q.status().Bytes != 0 {
		t.Fatal(ids)
	}
}

func TestFullDisk(t *testing.T) {
	// In Docker this is an isolated 64 KiB tmpfs. Never fill a host volume.
	dir := os.Getenv("TEST_SPOOL_TMPFS")
	if dir == "" {
		t.Skip("requires isolated BuildKit tmpfs")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil || fs.Type != 0x01021994 || fs.Blocks*uint64(fs.Bsize) > 65536 {
		t.Fatal("not an isolated 64 KiB tmpfs")
	}
	q := testSpool(t, dir, defaultLimit)
	if !q.status().Warning {
		t.Fatal("expected low free space warning before ENOSPC")
	}
	if err := q.enqueue(review("keep")); err != nil {
		t.Fatal(err)
	}
	r := review("too-large")
	r.Decision.Actor = strings.Repeat("x", 65536)
	if err := q.enqueue(r); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("expected ENOSPC, got %v", err)
	}
	if !q.status().Blocked || q.status().Records != 1 {
		t.Fatal(q.status())
	}
	q.dir.Close()
	q = testSpool(t, dir, defaultLimit)
	ok, err := q.drainOne(func(r record) error {
		if r.Decision.ID != "keep" {
			t.Fatal("accepted decision lost")
		}
		return nil
	})
	if !ok || err != nil || q.status().Records != 0 {
		t.Fatal(ok, err)
	}
}

func TestRetryAfterDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	q := testSpool(t, dir, 4096)
	a := newAnalyzer("local", io.Discard)
	a.save = (&storage{queue: q}).save
	// File publication by path still works, but Sync on the directory fails.
	if err := q.dir.Close(); err != nil {
		t.Fatal(err)
	}
	b := example(t, 21)
	sendBatch(t, a, b, 503)
	sendBatch(t, a, b, 503)
	var err error
	q.dir, err = os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.lockDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := a.flush(); err != nil {
		t.Fatal(err)
	}
	if !sendBatch(t, a, b, 202).Duplicate || q.status().Records != 1 || q.next != 1 || q.status().Blocked {
		t.Fatal("retried file publication instead of directory sync")
	}
}

func TestRetryBacklogExceedsSpoolQuota(t *testing.T) {
	q := testSpool(t, t.TempDir(), 4096)
	a := newAnalyzer("local", io.Discard)
	a.save = (&storage{queue: q}).save
	for _, id := range []string{"first", "second"} {
		a.publish(&episode{ID: id, DetectedAt: 1, IntervalIDs: []string{"1"}, Rule: strings.Repeat("x", 2200)})
	}
	if err := a.flush(); !errors.Is(err, errFull) || len(a.unsaved) != 1 || a.unsaved[0].ID != "second" {
		t.Fatal("expected only the second snapshot to be waiting", err)
	}
	for _, id := range []string{"first", "second"} {
		ok, err := q.drainOne(func(r record) error {
			if len(r.Alerts) != 1 || r.Alerts[0].ID != id {
				t.Fatal("lost or duplicated an alert")
			}
			return nil
		})
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		if err := a.flush(); err != nil {
			t.Fatal(err)
		}
	}
	if q.status().Records != 0 || q.next != 2 {
		t.Fatal("saved an extra copy")
	}
}

func TestQueuePressureDoesNotAcknowledgeAlert(t *testing.T) {
	q := testSpool(t, t.TempDir(), 4096)
	if err := q.enqueue(review("keep")); err != nil {
		t.Fatal(err)
	}
	a := newAnalyzer("local", io.Discard)
	a.storage = &storage{queue: q, in: make(chan flowWrite, 1)}
	a.save = a.storage.save
	b := example(t, 21)
	sendBatch(t, a, b, 503)
	if s := a.status(); !s.Queue.Blocked || s.UnconfirmedAlerts != 1 || s.Rejected != 1 {
		t.Fatal(s)
	}
	if _, err := q.drainOne(func(r record) error {
		if r.Decision.ID != "keep" {
			t.Fatal("lost prior audit")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !sendBatch(t, a, b, 202).Duplicate || a.stats.Intervals != 21 {
		t.Fatal(a.stats)
	}
	status := a.status()
	if status.Queue.Blocked || len(status.Queue.Alerts) != 1 || status.UnconfirmedAlerts != 0 {
		t.Fatal(status)
	}
}

func TestCaptureAndStorageLossAreDistinct(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	now := time.Now()
	batch := example(t, 2)
	a.receivedTraffic(batch, now)
	legacy := a.sensors[batch.SensorID]
	if legacy.at(now.Add(3*time.Second)).State != "data" || legacy.at(now.Add(5*time.Second)).State != "lost" {
		t.Fatal("traffic without a heartbeat does not prove an idle sensor")
	}
	delete(a.sensors, batch.SensorID)
	h := traffic.Heartbeat{SensorID: "edge", RunID: "a", State: "live", Drops: 4}
	a.note(h, now, false)
	s := a.sensors["edge"]
	if s.at(now).State != "idle" || s.at(now.Add(5*time.Second)).State != "lost" {
		t.Fatal(s)
	}
	h.Packets = 7
	a.note(h, now, false)
	s = a.sensors["edge"]
	if s.at(now).State != "live" || s.at(now.Add(3*time.Second)).State != "idle" {
		t.Fatal(s)
	}
	h.State = "finished"
	a.note(h, now, false)
	if a.sensors["edge"].at(now.Add(time.Hour)).State != "finished" {
		t.Fatal("replay reported as lost")
	}
	a.storage = &storage{queue: testSpool(t, t.TempDir(), 4096)}
	a.storage.submitFlow(example(t, 2), now)
	status := a.status()
	if status.FlowUnconfirmed != 2 || status.Sensors[0].Drops != 4 || status.Rejected != 0 {
		t.Fatal(status)
	}
}

func TestMonitorAccess(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	a.storage = &storage{queue: testSpool(t, t.TempDir(), 4096)}
	d := dashboard{status: a.status}
	handler := d.routes(a, t.TempDir())
	for _, test := range []struct {
		path, body, key string
		want            int
	}{
		{"status", "", "local", 401},
		{"heartbeat", "{}", "", 401},
		{"heartbeat", "{}", "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"lost"}`, "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"live","drops":-1}`, "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"live","queue_depth":2,"queue_limit":1}`, "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"live","kernel_drops":1}`, "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"live","queue_dropped_intervals":2,"unconfirmed_intervals":1}`, "local", 422},
		{"heartbeat", `{"sensor_id":"s","run_id":"r","state":"live","drops":3}`, "local", 204},
	} {
		method := "POST"
		if test.path == "status" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/api/v2/"+test.path, strings.NewReader(test.body))
		r.Header.Set("X-API-Key", test.key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != test.want {
			t.Fatal(test, w.Code)
		}
	}
	if a.sensors["s"].Drops != 3 {
		t.Fatal(a.sensors)
	}
}

func TestModelResultAndInvalidRecords(t *testing.T) {
	q := testSpool(t, t.TempDir(), defaultLimit)
	m := record{AcceptedAt: time.Now(), Assessment: &assessment{ID: "result", SensorID: "s", RunID: "r", IntervalID: "i", Model: "lightgbm", Version: "v1", Score: 0}}
	if err := q.enqueue(m); err != nil {
		t.Fatal(err)
	}
	m.Decision = review("d").Decision
	if q.enqueue(m) == nil {
		t.Fatal("accepted mixed record")
	}
	if err := os.WriteFile(filepath.Join(q.dir.Name(), q.files[0].name), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.drainOne(func(record) error { return nil }); ok || err == nil || q.status().Records != 1 {
		t.Fatal("discarded corrupt record")
	}
}
