package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type sensorState struct {
	traffic.Heartbeat
	LastSeen    int64 `json:"last_seen_us"`
	LastTraffic int64 `json:"last_traffic_us,omitempty"`
}

func (s sensorState) at(now time.Time) sensorState {
	if s.State == "live" || s.State == "replay" || s.State == "data" {
		switch {
		case now.UnixMicro()-s.LastSeen >= 5*secondUS:
			s.State = "lost"
		case s.State == "live" && (s.LastTraffic == 0 || now.UnixMicro()-s.LastTraffic >= 3*secondUS):
			s.State = "idle"
		}
	}
	return s
}

func (a *analyzer) note(h traffic.Heartbeat, now time.Time, trafficArrived bool) {
	if h.QueueDepth == 0 && (h.State == "finished" || h.State == "stopped" || h.State == "failed") {
		a.endRun(runKey{h.SensorID, h.RunID})
	}
	prev, known := a.sensors[h.SensorID]
	if !known && len(a.sensors) >= 32 {
		var oldest string
		for id, s := range a.sensors {
			if oldest == "" || s.LastSeen < a.sensors[oldest].LastSeen {
				oldest = id
			}
		}
		delete(a.sensors, oldest)
	}
	s := sensorState{Heartbeat: h, LastSeen: now.UnixMicro()}
	if prev.RunID == h.RunID {
		s.LastTraffic = prev.LastTraffic
	}
	if trafficArrived || (h.Packets > 0 && (prev.RunID != h.RunID || h.Packets > prev.Packets)) {
		s.LastTraffic = s.LastSeen
	}
	a.sensors[h.SensorID] = s
}

func (a *analyzer) receivedTraffic(b traffic.Batch, now time.Time) {
	h := a.sensors[b.SensorID].Heartbeat
	if h.RunID != b.RunID || h.State != "replay" && h.State != "live" {
		h = traffic.Heartbeat{SensorID: b.SensorID, RunID: b.RunID, State: "data"}
	}
	a.note(h, now, true)
}

func (a *analyzer) heartbeat(w http.ResponseWriter, r *http.Request) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	var h traffic.Heartbeat
	if d.Decode(&h) != nil || d.Decode(new(any)) != io.EOF || !h.Valid() {
		http.Error(w, "invalid heartbeat", 422)
		return
	}
	a.mu.Lock()
	a.note(h, time.Now(), false)
	a.mu.Unlock()
	w.WriteHeader(204)
}

type monitorStatus struct {
	MLStatus          string        `json:"ml_status,omitempty"`
	MLDropped         int64         `json:"ml_dropped_intervals,omitempty"`
	Queue             queueStatus   `json:"queue"`
	HistoryFailed     bool          `json:"history_failed"`
	FlowFailed        bool          `json:"flow_failed"`
	CleanupFailed     bool          `json:"cleanup_failed"`
	FlowUnconfirmed   int64         `json:"flow_unconfirmed"`
	UnconfirmedAlerts int           `json:"unconfirmed_alerts"`
	Rejected          int64         `json:"rejected_batches"`
	Sensors           []sensorState `json:"sensors"`
}

func (a *analyzer) status() monitorStatus { return a.snapshot(true) }

func (a *analyzer) snapshot(preview bool) monitorStatus {
	s := a.storage
	m := monitorStatus{Rejected: a.rejected.Load(), Sensors: []sensorState{}}
	if s != nil {
		m.Queue = s.queue.snapshot(preview)
		m.HistoryFailed, m.FlowFailed = s.historyFailed.Load(), s.flowFailed.Load()
		m.FlowUnconfirmed, m.CleanupFailed = s.unwritten.Load(), s.cleanupFailed.Load()
	}
	a.mu.Lock()
	m.UnconfirmedAlerts = len(a.unsaved)
	if a.ml != nil {
		m.MLStatus = a.ml.lastStatus
		m.MLDropped = a.ml.dropped.Load()
	}
	for _, sensor := range a.sensors {
		m.Sensors = append(m.Sensors, sensor.at(time.Now()))
	}
	a.mu.Unlock()
	sort.Slice(m.Sensors, func(i, j int) bool { return m.Sensors[i].SensorID < m.Sensors[j].SensorID })
	return m
}
