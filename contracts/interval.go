// Package contracts projects validated HTTP interval statistics into ML inputs.
package contracts

import (
	"fmt"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"google.golang.org/protobuf/proto"
)

const FeatureVersion = 1

// TrafficBatch is the v2 HTTP payload. Only the interval statistics go to ML.
type TrafficBatch struct {
	SensorID  string     `json:"sensor_id"`
	RunID     string     `json:"run_id"`
	BatchID   string     `json:"batch_id"`
	Version   uint32     `json:"feature_version"`
	Intervals []Interval `json:"intervals"`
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
	if i.Partial {
		return nil, nil
	}
	f := proto.CloneOf(i.Stats.FlowFeatures)
	seconds := float64(i.End-i.Start) / 1e6
	f.FlowDurationMs = proto.Float64(float64(i.LastSeen-i.FirstSeen) / 1e3)
	f.PacketsPerSec = proto.Float64(float64(f.GetPacketCount()) / seconds)
	f.BytesPerSec = proto.Float64(float64(f.GetPayloadBytes()) / seconds)

	return &nids.IntervalInput{
		IntervalId: i.ID, StartUs: i.Start, EndUs: i.End, Features: f,
	}, nil
}

func (i Interval) validateMeasurements() error {
	if i.ID == "" || i.Start < 0 || i.Start > i.FirstSeen || i.FirstSeen > i.LastSeen || i.LastSeen >= i.End {
		return fmt.Errorf("invalid interval %q", i.ID)
	}
	if i.Stats.FlowFeatures.GetPacketCount() == 0 {
		return fmt.Errorf("no packets in interval %q", i.ID)
	}
	msg := i.Stats.FlowFeatures.ProtoReflect()
	fields := msg.Descriptor().Fields()
	for j := 0; j < fields.Len(); j++ {
		field := fields.Get(j)
		switch field.Name() {
		case "flow_duration_ms", "packets_per_sec", "bytes_per_sec":
			if msg.Has(field) {
				return fmt.Errorf("interval includes derived field %s", field.Name())
			}
		default:
			if !msg.Has(field) {
				return fmt.Errorf("missing feature %s", field.Name())
			}
		}
	}
	return nil
}
