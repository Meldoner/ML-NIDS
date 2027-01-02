package main

import (
	"fmt"
	"net/http"
	"strings"
)

// Prometheus text 0.0.4. Only sensor identity is a variable label. Never load
// the disk preview, inspect the database or hold locks while writing to HTTP.
func (a *analyzer) metrics(w http.ResponseWriter) {
	m := a.snapshot(false)
	a.mu.Lock()
	stats, processing, waiting := a.stats, a.processing, a.waiting
	a.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	describe := func(name, kind, help string) {
		fmt.Fprintf(w, "# HELP ml_nids_%s %s\n# TYPE ml_nids_%s %s\n", name, help, name, kind)
	}
	write := func(name, kind, help string, value any) {
		describe(name, kind, help)
		fmt.Fprintf(w, "ml_nids_%s %v\n", name, value)
	}
	write("batches_total", "counter", "Unique batches processed by rules.", stats.Batches)
	write("intervals_total", "counter", "Flow intervals processed.", stats.Intervals)
	write("alerts_total", "counter", "Rule matches.", stats.Alerts)
	write("duplicates_total", "counter", "Duplicate requests acknowledged.", stats.Duplicates)
	write("conflicts_total", "counter", "Reused batch IDs with different data.", stats.Conflicts)
	write("rejected_batches_total", "counter", "Rejected traffic requests after authentication.", m.Rejected)
	write("processing_seconds_total", "counter", "Total HTTP ingress to rule completion for unique batches.", processing.Seconds())
	write("wait_seconds_total", "counter", "Time waiting for the rule engine for unique batches.", waiting.Seconds())
	write("pending_batches", "gauge", "Requests waiting for the rule engine.", a.pending.Load())
	write("write_failures_total", "counter", "Failed output or alert queue writes.", stats.WriteFailures)
	write("unconfirmed_alerts", "gauge", "Alerts waiting for durable acceptance.", m.UnconfirmedAlerts)
	if ml := a.ml; ml != nil {
		write("ml_isolation_signals_total", "counter", "Intervals flagged by Isolation Forest.", ml.isolation.Load())
		write("ml_lightgbm_signals_total", "counter", "Intervals flagged by LightGBM.", ml.light.Load())
		write("ml_lightgbm_confirmed_total", "counter", "LightGBM signals confirmed by a previous tick.", ml.confirmed.Load())
		write("ml_queue_batches", "gauge", "ML batches waiting for prediction.", len(ml.jobs))
		write("ml_queue_limit", "gauge", "ML queue capacity in batches.", cap(ml.jobs))
		write("ml_dropped_intervals_total", "counter", "Eligible intervals skipped due to ML queue overflow.", ml.dropped.Load())
		write("ml_failed_intervals_total", "counter", "Intervals with no usable model response.", ml.failed.Load())
		write("ml_partial_intervals_total", "counter", "Intervals scored by one model.", ml.partial.Load())
		write("ml_scored_intervals_total", "counter", "Intervals scored by both models.", ml.scored.Load())
	}
	if s := a.storage; s != nil {
		write("spool_bytes", "gauge", "Allocated result queue bytes.", m.Queue.Bytes)
		write("spool_limit_bytes", "gauge", "Result queue quota.", m.Queue.Limit)
		write("ml_reserve_bytes", "gauge", "Disk space used by queued ML results beyond the primary quota.", m.Queue.MLBytes)
		write("ml_reserve_limit_bytes", "gauge", "Additional disk quota for ML results.", m.Queue.MLLimit)
		write("spool_records", "gauge", "Result files awaiting delivery.", m.Queue.Records)
		write("spool_warning", "gauge", "Low disk space or at least 80 percent quota used.", bit(m.Queue.Warning))
		write("spool_blocked", "gauge", "Most recent result enqueue failed.", bit(m.Queue.Blocked))
		write("flow_queue_batches", "gauge", "Flow batches awaiting database write.", len(s.in))
		write("flow_queue_limit", "gauge", "Flow channel capacity in batches.", cap(s.in))
		write("flow_queue_dropped_intervals_total", "counter", "Intervals rejected by full flow channel.", s.flowOverflow.Load())
		write("flow_unconfirmed_intervals_total", "counter", "Intervals without database confirmation including overflow.", m.FlowUnconfirmed)
		write("flow_errors_total", "counter", "Failed flow database writes.", s.flowErrors.Load())
		write("history_errors_total", "counter", "Failed result delivery attempts.", s.historyErrors.Load())
		write("history_failed", "gauge", "Most recent history delivery failed.", bit(m.HistoryFailed))
		write("flow_failed", "gauge", "Most recent flow database write failed.", bit(m.FlowFailed))
		write("cleanup_failed", "gauge", "Most recent retention cleanup failed.", bit(m.CleanupFailed))
	}
	escape := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	sensor := func(name, kind, help string, value func(sensorState) any) {
		describe(name, kind, help)
		for _, s := range m.Sensors {
			fmt.Fprintf(w, "ml_nids_%s{sensor=\"%s\"} %v\n", name, escape.Replace(s.SensorID), value(s))
		}
	}
	states := map[string]int{"live": 1, "idle": 2, "replay": 3, "finished": 4, "stopped": 5, "failed": 6, "lost": 7, "data": 8}
	sensor("sensor_state", "gauge", "1 live, 2 idle, 3 replay, 4 finished, 5 stopped, 6 failed, 7 lost, 8 data.", func(s sensorState) any { return states[s.State] })
	sensor("sensor_last_seen_seconds", "gauge", "Unix time of latest report or batch.", func(s sensorState) any { return float64(s.LastSeen) / 1e6 })
	sensor("sensor_packets_total", "counter", "IPv4 packets processed by agent.", func(s sensorState) any { return s.Packets })
	sensor("sensor_drops_total", "counter", "Skipped packets including kernel drops.", func(s sensorState) any { return s.Drops })
	sensor("sensor_kernel_drops_total", "counter", "Drops reported by packet socket.", func(s sensorState) any { return s.KernelDrops })
	sensor("sensor_queue_batches", "gauge", "Queued batches excluding active request.", func(s sensorState) any { return s.QueueDepth })
	sensor("sensor_queue_limit", "gauge", "Batch queue capacity. Zero in synchronous mode.", func(s sensorState) any { return s.QueueLimit })
	sensor("sensor_queue_dropped_intervals_total", "counter", "Intervals rejected by full agent queue.", func(s sensorState) any { return s.QueueDrops })
	sensor("sensor_unconfirmed_intervals_total", "counter", "Intervals without acceptance including queue overflow.", func(s sensorState) any { return s.Unconfirmed })
	sensor("sensor_retries_total", "counter", "Extra HTTP delivery attempts.", func(s sensorState) any { return s.Retries })
}

func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}
