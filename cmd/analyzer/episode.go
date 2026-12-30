package main

import (
	"crypto/rand"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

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

func newEpisode(b traffic.Batch, i traffic.Interval, count int, now int64) episode {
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
