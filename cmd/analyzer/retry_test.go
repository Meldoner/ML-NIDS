package main

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
)

func TestIdleMLRetry(t *testing.T) {
	for _, mode := range []string{"rule", "ml-only", "agent-retried"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b, saved := testML(t, 1)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go a.retryWrites(ctx)
				rule := mode != "ml-only"
				if rule {
					b.Intervals[0].Stats.NullFlagCount = new(uint32(1))
				}
				first := sendBatch(t, a, b, 202)
				reportRun(t, a, b, "finished", 0)
				// Fail twice, including the first background retry. No more model calls.
				save := a.save
				attempts := 0
				a.save = func(events []episode) error {
					attempts++
					if attempts <= 2 {
						return io.ErrShortWrite
					}
					return save(events)
				}
				result := mlResult("1", false, true)
				a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{"1": result})
				check := func(wantAttempts, pending int) {
					t.Helper()
					synctest.Wait()
					a.mu.Lock()
					defer a.mu.Unlock()
					if attempts != wantAttempts || len(a.unsaved) != pending {
						t.Fatalf("attempts=%d, pending=%d", attempts, len(a.unsaved))
					}
				}
				check(1, 1)
				time.Sleep(time.Second)
				check(2, 1)
				if mode == "agent-retried" {
					r := sendBatch(t, a, b, 202)
					if !r.Duplicate || r.ReceivedAt != first.ReceivedAt {
						t.Fatal("retry changed receipt")
					}
				}
				time.Sleep(time.Second)
				check(3, 0)
				time.Sleep(5 * time.Second)
				check(3, 0)
				if a.stats.WriteFailures != 2 || a.ml.scored.Load() != 1 || len(a.ml.jobs) != 0 {
					t.Fatal("saving repeated inference or masked failures")
				}
				if rule {
					if len(*saved) != 2 || (*saved)[0].MLStatus != "pending" || (*saved)[0].ID != (*saved)[1].ID {
						t.Fatal("rule did not retain its ID")
					}
				} else if len(*saved) != 1 {
					t.Fatal("duplicate ML card")
				}
				e := (*saved)[len(*saved)-1]
				if e.MLStatus != "ready" || len(e.Assessments) != 2 || !e.Assessments["lightgbm"].Triggered {
					t.Fatal("lost assessments")
				}
			})
		})
	}
}

func TestIdleMLRetryStopsOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, _ := testML(t, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.retryWrites(ctx)
		sendBatch(t, a, b, 202)
		a.save = func([]episode) error { return io.ErrShortWrite }
		a.applyML(<-a.ml.jobs, map[string]*nids.IntervalResult{"1": mlResult("1", false, true)})
		synctest.Wait()
		cancel()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if a.stats.WriteFailures != 1 || len(a.unsaved) != 1 {
			t.Fatal("shutdown retried or acknowledged an unsaved result")
		}
	})
}
