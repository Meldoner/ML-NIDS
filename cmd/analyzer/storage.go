package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type flowWrite struct {
	batch traffic.Batch
	at    time.Time
}

// History has one ordered writer. Flow summaries have a separate, lossy path.
type storage struct {
	accounts                                 *sql.DB
	queue                                    *spool
	history                                  *history
	flows                                    *sql.DB
	in                                       chan flowWrite
	unwritten                                atomic.Int64
	historyErrors, flowErrors, flowOverflow  atomic.Int64
	historyFailed, flowFailed, cleanupFailed atomic.Bool
	workers                                  sync.WaitGroup
	cancelFlows                              context.CancelFunc
}

func (s *storage) save(events []episode) error {
	return s.queue.enqueue(record{AcceptedAt: time.UnixMicro(events[0].DetectedAt).UTC(), Alerts: events})
}

func (s *storage) submitFlow(b traffic.Batch, received time.Time) {
	select {
	case s.in <- flowWrite{b, received}:
	default:
		s.flowOverflow.Add(int64(len(b.Intervals)))
		s.unwritten.Add(int64(len(b.Intervals)))
	}
}

func (s *storage) writeFlow(ctx context.Context, flow flowWrite) error {
	b := flow.batch
	data, err := json.Marshal(b.Intervals)
	if err != nil {
		return err
	}
	_, err = s.flows.ExecContext(ctx, `INSERT INTO flow_batches(sensor_id, run_id, batch_id, received_at, feature_version, intervals)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT DO NOTHING`,
		b.SensorID, b.RunID, b.BatchID, flow.at, b.Version, string(data))
	return err
}

func (s *storage) start(ctx context.Context) {
	s.in = make(chan flowWrite, 16)
	// Give pending summaries a bounded chance to flush after HTTP shutdown.
	flowCtx, cancelFlows := context.WithCancel(context.Background())
	s.cancelFlows = cancelFlows
	s.workers.Go(func() {
		for flow := range s.in {
			deadline, cancel := context.WithTimeout(flowCtx, time.Second)
			err := s.writeFlow(deadline, flow)
			cancel()
			if err != nil {
				s.flowErrors.Add(1)
				s.unwritten.Add(int64(len(flow.batch.Intervals)))
				if !s.flowFailed.Swap(true) {
					log.Print("flow storage unavailable; counting unconfirmed intervals")
				}
			} else {
				s.flowFailed.Store(false)
			}
		}
	})
	started := time.Now()
	s.workers.Go(func() { s.recover(ctx, started) })
	s.workers.Go(func() { s.cleanup(ctx) })
}

func (s *storage) recover(ctx context.Context, started time.Time) {
	recovered := false
	for ctx.Err() == nil {
		ok, err := s.queue.drainOne(func(r record) error {
			deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			return s.history.apply(deadline, r)
		})
		// In-flight RPCs die with the process. Replay durable responses first,
		// then close only requests left unanswered by the previous process.
		if !recovered && !ok && err == nil {
			deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, err = s.history.db.ExecContext(deadline, `UPDATE episodes
				SET payload=payload || '{"ml_status":"unavailable"}'::jsonb
				WHERE stored_at < $1 AND payload->>'ml_status'='pending'`, started)
			cancel()
			recovered = err == nil
		}
		if err != nil {
			s.historyErrors.Add(1)
			if !s.historyFailed.Swap(true) {
				log.Print("history write failed; retaining queued results")
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		s.historyFailed.Store(false)
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-s.queue.wake:
			}
		}
	}
}

// A failed cleanup in one database never prevents the other from expiring its data.
func (s *storage) cleanup(ctx context.Context) {
	for ctx.Err() == nil {
		now := time.Now().UTC()
		wait := time.Hour
		for _, task := range []struct {
			db    *sql.DB
			query string
		}{
			{s.history.db, "SELECT expire_history($1)"}, {s.flows, "SELECT expire_flows($1)"},
			{s.accounts, "SELECT expire_accounts_audit($1)"},
		} {
			deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
			_, err := task.db.ExecContext(deadline, task.query, now)
			cancel()
			if err != nil {
				wait = time.Minute
			}
		}
		if wait == time.Minute {
			if !s.cleanupFailed.Swap(true) {
				log.Print("retention cleanup failed; check both databases and migrations")
			}
		} else {
			s.cleanupFailed.Store(false)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *storage) close() {
	close(s.in)
	timer := time.AfterFunc(3*time.Second, s.cancelFlows)
	s.workers.Wait()
	timer.Stop()
	s.cancelFlows()
	s.history.db.Close()
	s.flows.Close()
	s.queue.dir.Close()
}
