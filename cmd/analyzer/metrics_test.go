package main

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func TestMetricsAccessAndLabels(t *testing.T) {
	a := newAnalyzer("agent", io.Discard)
	get := func(token string, code int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.Header.Set("X-API-Key", "agent")
		r.Header.Set("Authorization", "Bearer "+token)
		a.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("status %d expected %d", w.Code, code)
		}
		return w.Body.String()
	}
	get("secret", 404)
	a.metricsToken = "secret"
	get("", 401)
	get("agent", 401)
	a.note(traffic.Heartbeat{SensorID: "sensor\"\\\n", RunID: "private-run", State: "live", Packets: 7},
		time.Now().Add(-6*time.Second), false)
	body := get("secret", 200)
	if !strings.Contains(body, `ml_nids_sensor_state{sensor="sensor\"\\\n"} 7`) ||
		strings.Contains(body, "private-run") || strings.Contains(body, "secret") || strings.Contains(body, "ml_nids_spool") {
		t.Fatal(body)
	}
}

func TestMetricsWithoutReadingAlertContent(t *testing.T) {
	a := newAnalyzer("agent", io.Discard)
	q := testSpool(t, t.TempDir(), 4096)
	a.storage = &storage{queue: q, in: make(chan flowWrite, 1)}
	a.save = a.storage.save
	b := example(t, 21)
	for _, id := range []string{"one", "two"} {
		b.RunID = id
		a.accept(b, time.Now())
	}
	w := httptest.NewRecorder()
	a.metrics(w)
	body := w.Body.String()
	for _, line := range []string{"ml_nids_batches_total 2", "ml_nids_spool_blocked 1", "ml_nids_spool_bytes 4096",
		"ml_nids_flow_queue_dropped_intervals_total 21", "ml_nids_write_failures_total 1", "ml_nids_unconfirmed_alerts 1"} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	if strings.Contains(body, b.Intervals[0].SrcIP) || strings.Contains(body, "episode_id") {
		t.Fatal("private data in metrics")
	}
}
