package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type evidence struct {
	Value         uint64   `json:"value,omitempty"`
	ACK           *uint64  `json:"ack_count,omitempty"`
	MaxRatio      float64  `json:"max_ack_ratio,omitempty"`
	Null          uint32   `json:"null_flag_count,omitempty"`
	FIN           uint32   `json:"fin_only_count,omitempty"`
	Xmas          uint32   `json:"xmas_flag_count,omitempty"`
	WindowMS      int      `json:"window_ms,omitempty"`
	Threshold     int      `json:"threshold,omitempty"`
	Senders       int      `json:"source_count,omitempty"`
	SenderCap     int      `json:"source_cap,omitempty"`
	MinGapMS      int      `json:"min_gap_ms,omitempty"`
	DelayedResets bool     `json:"delayed_resets,omitempty"`
	MaxBytes      int      `json:"max_payload_bytes,omitempty"`
	Ports         []uint16 `json:"ports,omitempty"`
	Protocol      string   `json:"protocol"`
	Partial       bool     `json:"partial"`
}

type episode struct {
	pendingML      int                   // in-flight rule assessments, never persisted
	SignalRevision int                   `json:"signal_revision,omitempty"`
	Assessments    map[string]assessment `json:"assessments,omitempty"`
	Context        windowStats           `json:"context"`
	Severity       string                `json:"severity"`
	Evidence       evidence              `json:"evidence"`
	ID             string                `json:"episode_id"`
	SensorID       string                `json:"sensor_id"`
	RunID          string                `json:"run_id"`
	BatchID        string                `json:"batch_id"`
	IntervalIDs    []string              `json:"interval_ids"`
	FirstSeen      int64                 `json:"first_seen_us"`
	DetectedAt     int64                 `json:"detected_at_us"`
	SrcIP          string                `json:"src_ip"`
	DstIP          string                `json:"dst_ip"`
	DstPort        *uint16               `json:"dst_port,omitempty"`
	PortCount      int                   `json:"port_count,omitempty"`
	Rule           string                `json:"rule"`
	Revision       int                   `json:"revision"`
	ReviewStatus   string                `json:"review_status"`
	MLStatus       string                `json:"ml_status"`
}

func newEpisode(b traffic.Batch, i traffic.Interval, ctx windowStats, match finding, now int64) episode {
	status := "unavailable"
	if i.Partial {
		status = "incomplete"
	}
	match.proof.Protocol = i.Protocol
	match.proof.Partial = i.Partial
	var portCount int
	if match.rule == "port_scan" {
		portCount = int(match.proof.Value)
	}
	return episode{
		Evidence: match.proof, Context: ctx, Severity: match.severity,
		ID: episodeID(b, i, match.rule), SensorID: b.SensorID, RunID: b.RunID, BatchID: b.BatchID,
		IntervalIDs: []string{i.ID}, FirstSeen: i.FirstSeen, DetectedAt: now,
		SrcIP: i.SrcIP, DstIP: i.DstIP, DstPort: i.DstPort, PortCount: portCount,
		Rule: match.rule, Revision: 1, ReviewStatus: "unreviewed", MLStatus: status,
	}
}

// Keep the same public ID in the offline preview and after replaying a run.
func episodeID(b traffic.Batch, i traffic.Interval, rule string) string {
	return stableID(b.SensorID, b.RunID, rule, i.ID)
}

func stableID(parts ...any) string {
	key, _ := json.Marshal(parts)
	sum := sha256.Sum256(key)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])
}
