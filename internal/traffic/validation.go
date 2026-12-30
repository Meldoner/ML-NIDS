package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Require explicit zeros and false even though these are valid Go defaults.
func (i *Interval) UnmarshalJSON(data []byte) error {
	type wire Interval
	value := struct {
		*wire
		Partial *bool `json:"partial"`
	}{wire: &wire{Start: -1, FirstSeen: -1, LastSeen: -1}}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if value.Partial == nil || value.Start < 0 || value.FirstSeen < 0 || value.LastSeen < 0 {
		return errors.New("missing or invalid partial flag or timestamp")
	}
	*i = Interval(*value.wire)
	i.Partial = *value.Partial
	return nil
}

// PostgreSQL JSONB cannot represent NUL in an episode identifier.
func validID(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.ContainsRune(s, 0) && utf8.RuneCountInString(s) <= 128
}

func (b Batch) Validate() error {
	if !validID(b.SensorID) || !validID(b.RunID) || !validID(b.BatchID) || b.Version != FeatureVersion || len(b.Intervals) == 0 {
		return errors.New("invalid batch identifiers, version or size")
	}
	ids := make(map[string]bool, len(b.Intervals))
	var previous int64
	for j, i := range b.Intervals {
		if !validID(i.ID) || ids[i.ID] || i.FirstSeen < previous {
			return fmt.Errorf("invalid ID or order at interval %d", j)
		}
		previous = i.FirstSeen
		ids[i.ID] = true
		if err := i.validate(); err != nil {
			return fmt.Errorf("interval %d: %w", j, err)
		}
	}
	return nil
}

func (i Interval) validate() error {
	src, _ := netip.ParseAddr(i.SrcIP)
	dst, _ := netip.ParseAddr(i.DstIP)
	if !src.Is4() || !dst.Is4() || i.End > 1<<53-1 {
		return errors.New("invalid IPv4 endpoint or end time")
	}
	switch i.Protocol {
	case "TCP", "UDP":
		if i.SrcPort == nil || i.DstPort == nil {
			return errors.New("missing port")
		}
	case "ICMP", "OTHER":
		if i.SrcPort != nil || i.DstPort != nil {
			return errors.New("unexpected port")
		}
	default:
		return errors.New("unsupported protocol")
	}
	// A partial window still carries a complete set of observed counters.
	if err := i.validateMeasurements(); err != nil {
		return err
	}
	f := i.Stats
	n := f.GetPacketCount()
	if f.FinOnlyCount == nil || *f.FinOnlyCount > f.GetFinCount() ||
		f.GetPayloadStd() < 0 || f.GetIatStdMs() < 0 || f.GetIatMinMs() < 0 ||
		f.GetIatMinMs() > f.GetIatMeanMs() || f.GetIatMeanMs() > f.GetIatMaxMs() ||
		float64(f.GetPayloadMin()) > f.GetPayloadMean() || f.GetPayloadMean() > float64(f.GetPayloadMax()) ||
		uint64(f.GetPayloadBytes()) < uint64(f.GetPayloadMin())*uint64(n) ||
		uint64(f.GetPayloadBytes()) > uint64(f.GetPayloadMax())*uint64(n) {
		return errors.New("inconsistent counters")
	}
	for _, v := range []uint32{f.GetSynCount(), f.GetSynAckCount(), f.GetAckCount(), f.GetFinCount(), f.GetRstCount(),
		f.GetPshCount(), f.GetUrgCount(), f.GetNullFlagCount(), f.GetXmasFlagCount()} {
		if v > n || (i.Protocol != "TCP" && v != 0) {
			return errors.New("invalid TCP counters")
		}
	}
	return nil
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
