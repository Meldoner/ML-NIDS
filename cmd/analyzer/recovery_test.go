//go:build linux

package main

import (
	"errors"
	"io"
	"testing"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
)

func TestMLReserveSurvivesRestart(t *testing.T) {
	for _, mode := range []string{"rule", "ml-only", "partial"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			q := testSpool(t, dir, 4096)
			q.mlLimit = 4096
			a, b, _ := testML(t, 1)
			a.storage = &storage{queue: q, in: make(chan flowWrite, 1)}
			a.save = a.storage.save
			if mode == "ml-only" {
				if err := q.enqueue(review("keep")); err != nil {
					t.Fatal(err)
				}
			} else {
				b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
			}
			first := sendBatch(t, a, b, 202)
			result := mlResult("1", false, true)
			wantStatus, scores := "ready", 2
			if mode == "partial" {
				result.IsolationForest = &nids.ModelResult{Status: nids.ModelStatus_MODEL_STATUS_UNAVAILABLE}
				wantStatus, scores = "partial", 1
			}
			a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{"1": result})
			s := q.status()
			if s.Bytes != 4096 || s.MLBytes != 4096 || s.Records != 2 || !s.Warning || s.Blocked ||
				len(a.unsaved) != 0 || len(s.Alerts) != 1 || s.Alerts[0].MLStatus != wantStatus {
				t.Fatal("expected a durable ML update", s)
			}
			if r := sendBatch(t, a, b, 202); !r.Duplicate || r.ReceivedAt != first.ReceivedAt {
				t.Fatal("reserve hid a previously acknowledged batch")
			}
			b.BatchID = "new"
			sendBatch(t, a, b, 503)
			if a.stats.Batches != 2 || len(a.ml.jobs) != 0 {
				t.Fatal("new work admitted while the ML reserve was in use")
			}

			// Discard all process state, including the ML client. Shrinking the
			// reserve must never discard files from a previous configuration.
			q.dir.Close()
			q = testSpool(t, dir, 4096)
			q.mlLimit = 0
			if s := q.status(); s.Bytes != 4096 || s.MLBytes != 4096 || s.Records != 2 {
				t.Fatal("lost queue accounting on restart", s)
			}
			want := s.Alerts[0]
			ok, err := q.drainOne(func(r record) error {
				if mode == "ml-only" {
					if r.Decision == nil || r.Decision.ID != "keep" {
						t.Fatal("displaced the review")
					}
				} else if len(r.Alerts) != 1 || r.Alerts[0].ID != want.ID || r.Alerts[0].MLStatus != "pending" {
					t.Fatal("rule did not arrive first")
				}
				return nil
			})
			if !ok || err != nil || q.status().Bytes != 0 || q.status().MLBytes != 4096 {
				t.Fatal(ok, err)
			}
			if ok, err := q.drainOne(func(record) error { return io.ErrUnexpectedEOF }); ok || err == nil || q.status().Records != 1 {
				t.Fatal("removed scores before SQL commit")
			}
			ok, err = q.drainOne(func(r record) error {
				if len(r.Alerts) != 1 || r.Alerts[0].ID != want.ID || r.Alerts[0].MLStatus != wantStatus ||
					len(r.Alerts[0].Assessments) != scores {
					t.Fatal("wrong ML snapshot after recovery")
				}
				for model, m := range want.Assessments {
					if m.ID == "" || r.Alerts[0].Assessments[model].ID != m.ID {
						t.Fatal("changed result ID")
					}
				}
				return nil
			})
			if !ok || err != nil || q.status().MLBytes != 0 || q.status().Records != 0 {
				t.Fatal(ok, err)
			}
		})
	}
}

func TestMLReserveBounded(t *testing.T) {
	q := testSpool(t, t.TempDir(), 4096)
	q.mlLimit = 4096
	if err := q.enqueue(review("keep")); err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(review("new")); !errors.Is(err, errFull) {
		t.Fatal("review consumed ML reserve", err)
	}
	save := (&storage{queue: q}).save
	e := episode{ID: "one", DetectedAt: 1, IntervalIDs: []string{"1"}}
	if err := save([]episode{e}); !errors.Is(err, errFull) {
		t.Fatal("plain rule consumed ML reserve", err)
	}
	e.Assessments = map[string]assessment{"lightgbm": {ID: "first"}}
	if err := save([]episode{e}); err != nil {
		t.Fatal(err)
	}
	e.ID = "two"
	if err := save([]episode{e}); !errors.Is(err, errFull) {
		t.Fatal("exceeded reserve", err)
	}
	if s := q.status(); !s.Blocked || s.Records != 2 || s.MLBytes != 4096 || s.Alerts[0].ID != "one" {
		t.Fatal("lost previously accepted score", s)
	}
}
