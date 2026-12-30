package main

import (
	"crypto/rand"

	"github.com/Meldoner/ML-NIDS/contracts"
)

const windowUS = 5_000_000

type observation struct {
	at   int64
	src  string
	port uint16
}

type source struct {
	ports     map[uint16]int
	lastAlert int64
}

// One state per (sensor, run). Observation times must be nondecreasing.
type scan struct {
	bySource  map[string]*source
	active    []observation
	watermark int64
}

func (s *scan) expire(now int64) {
	for len(s.active) > 0 && s.active[0].at < now-windowUS {
		old := s.active[0]
		s.active[0] = observation{}
		s.active = s.active[1:]
		src := s.bySource[old.src]
		src.ports[old.port]--
		if src.ports[old.port] == 0 {
			delete(src.ports, old.port)
		}
		if len(src.ports) == 0 {
			delete(s.bySource, old.src)
		}
	}
}

func (s *scan) observe(i contracts.Interval) int {
	now := i.FirstSeen
	s.watermark = now
	s.expire(now)
	if i.DstPort == nil || *i.DstPort == 0 {
		return 0
	}
	if s.bySource == nil {
		s.bySource = make(map[string]*source)
	}
	src := s.bySource[i.SrcIP]
	if src == nil {
		src = &source{ports: make(map[uint16]int), lastAlert: -windowUS}
		s.bySource[i.SrcIP] = src
	}
	s.active = append(s.active, observation{now, i.SrcIP, *i.DstPort})
	src.ports[*i.DstPort]++
	if len(src.ports) <= 20 || now-src.lastAlert < windowUS {
		return 0
	}
	src.lastAlert = now
	return len(src.ports)
}

type episode struct {
	ID           string   `json:"episode_id"`
	SensorID     string   `json:"sensor_id"`
	RunID        string   `json:"run_id"`
	BatchID      string   `json:"batch_id"`
	IntervalIDs  []string `json:"interval_ids"`
	FirstSeen    int64    `json:"first_seen_us"`
	DetectedAt   int64    `json:"detected_at_us"`
	SrcIP        string   `json:"src_ip"`
	DstIP        string   `json:"dst_ip"`
	DstPort      uint16   `json:"dst_port"`
	PortCount    int      `json:"port_count"`
	Rule         string   `json:"rule"`
	Revision     int      `json:"revision"`
	ReviewStatus string   `json:"review_status"`
	MLStatus     string   `json:"ml_status"`
}

func newEpisode(b contracts.TrafficBatch, i contracts.Interval, count int, now int64) episode {
	status := "unavailable"
	if i.Partial {
		status = "incomplete"
	}
	return episode{
		ID: rand.Text(), SensorID: b.SensorID, RunID: b.RunID, BatchID: b.BatchID,
		IntervalIDs: []string{i.ID}, FirstSeen: i.FirstSeen, DetectedAt: now,
		SrcIP: i.SrcIP, DstIP: i.DstIP, DstPort: *i.DstPort, PortCount: count,
		Rule: "port_scan", Revision: 1, ReviewStatus: "unreviewed", MLStatus: status,
	}
}
