// Package traffic projects validated HTTP interval statistics into ML inputs.
package traffic

import (
	"fmt"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"google.golang.org/protobuf/proto"
)

const FeatureVersion = 1 // flow measurements on the agent wire

const MaxBatchBytes = 4 << 20 // JSON body, excluding the NDJSON line separator

// Batch is the v2 HTTP payload. Only the interval statistics go to ML.
type Batch struct {
	SensorID  string     `json:"sensor_id"`
	RunID     string     `json:"run_id"`
	BatchID   string     `json:"batch_id"`
	Version   uint32     `json:"feature_version"`
	Intervals []Interval `json:"intervals"`
}

type Receipt struct {
	BatchID    string `json:"batch_id"`
	ReceivedAt int64  `json:"received_at_us"`
	Duplicate  bool   `json:"duplicate"`
}

type Stats struct {
	*nids.FlowFeatures
	FinOnlyCount *uint32 `json:"fin_only_count"`
}

type Interval struct {
	ID        string  `json:"interval_id"`
	Start     int64   `json:"start_us"`
	End       int64   `json:"end_us"`
	FirstSeen int64   `json:"first_seen_us"`
	LastSeen  int64   `json:"last_seen_us"`
	Partial   bool    `json:"partial"`
	SrcIP     string  `json:"src_ip"`
	DstIP     string  `json:"dst_ip"`
	SrcPort   *uint16 `json:"src_port,omitempty"`
	DstPort   *uint16 `json:"dst_port,omitempty"`
	Protocol  string  `json:"protocol"`
	Stats     Stats   `json:"stats"`
}

// ModelInput returns nil without error for a known incomplete interval.
// It never infers missing counters from a union of TCP flags.
func (i Interval) ModelInput(version uint32) (*nids.IntervalInput, error) {
	if version != FeatureVersion {
		return nil, fmt.Errorf("unsupported feature version %d", version)
	}
	if err := i.validateMeasurements(); err != nil {
		return nil, err
	}
	return i.ValidatedInput(), nil
}

// ValidatedInput projects an interval already checked by Batch.Validate.
func (i Interval) ValidatedInput() *nids.IntervalInput {
	if i.Partial {
		return nil
	}
	f := proto.CloneOf(i.Stats.FlowFeatures)
	seconds := float64(i.End-i.Start) / 1e6
	f.FlowDurationMs = proto.Float64(float64(i.LastSeen-i.FirstSeen) / 1e3)
	f.PacketsPerSec = proto.Float64(float64(f.GetPacketCount()) / seconds)
	f.BytesPerSec = proto.Float64(float64(f.GetPayloadBytes()) / seconds)

	return &nids.IntervalInput{
		IntervalId: i.ID, StartUs: i.Start, EndUs: i.End, Features: f,
	}
}
