package main

import (
	"maps"
	"slices"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type finding struct {
	rule, severity string
	proof          evidence
}

// Each rule has its own cooldown per grouping key. One interval can trigger several rules.
func (s *source) check(o observation, f traffic.Stats) []finding {
	var out []finding
	exceeds := func(rule, severity string, count uint64, threshold int, duration int64, next *int64) bool {
		if count <= uint64(threshold) || o.at < *next {
			return false
		}
		*next = o.at + duration
		out = append(out, finding{rule, severity, evidence{WindowMS: int(duration / 1000), Threshold: threshold, Value: count}})
		return true
	}

	if o.protocol == "TCP" {
		if o.syn > 0 {
			exceeds("syn_flood", "high", s.syn1-s.answered1, 50, secondUS, &s.nextSyn)
		}
		// ACK/SYN <= 0.2, including equality, without rounding.
		if s.syn >= 50 && 5*s.ack <= s.syn && o.at >= s.nextRatio {
			s.nextRatio = o.at + windowUS
			out = append(out, finding{"syn_ack_imbalance", "high", evidence{
				WindowMS: windowUS / 1000, Threshold: 50, Value: s.syn, ACK: new(s.ack), MaxRatio: 0.2}})
		}
	}
	if o.probe {
		if o.port != 0 {
			if exceeds("port_scan", "medium", uint64(len(s.perPort)), 20, windowUS, &s.nextPorts) {
				ports := slices.Sorted(maps.Keys(s.perPort))
				if len(ports) > 64 {
					ports = slices.Clone(ports[:64])
				}
				out[len(out)-1].proof.Ports = ports
			}
			h := s.perPort[o.port]
			exceeds("horizontal_scan", "medium", uint64(len(h.hosts)), 20, windowUS, &h.next)
		}
		exceeds("multi_target_scan", "medium", uint64(len(s.hosts)), 30, windowUS, &s.nextHosts)
	}
	switch o.protocol {
	case "UDP":
		exceeds("udp_flood", "medium", s.udp[o.dst]-s.matched[o.dst], 200, secondUS, &s.nextUDP)
	case "ICMP":
		exceeds("icmp_flood", "medium", s.icmp1, 100, secondUS, &s.nextICMP)
		if f.GetPayloadMax() > 1000 {
			out = append(out, finding{"large_icmp", "low", evidence{Value: uint64(f.GetPayloadMax()), Threshold: 1000}})
		}
	case "TCP":
		// The agent counted each flag combination before aggregating packets.
		null, fin, xmas := f.GetNullFlagCount(), *f.FinOnlyCount, f.GetXmasFlagCount()
		if null != 0 || fin != 0 || xmas != 0 {
			out = append(out, finding{"tcp_flag_anomaly", "medium", evidence{Null: null, FIN: fin, Xmas: xmas}})
		}
	}
	return out
}
