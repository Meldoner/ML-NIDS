package main

import (
	"math"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Welford's online population variance. With no gaps, all IAT fields are zero.
type moments struct {
	count              uint32
	min, max, mean, m2 float64
}

func (m *moments) add(x float64) {
	if m.count == 0 || x < m.min {
		m.min = x
	}
	if x > m.max {
		m.max = x
	}
	m.count++
	delta := x - m.mean
	m.mean += delta / float64(m.count)
	m.m2 += delta * (x - m.mean)
}

func (m moments) std() float64 {
	if m.count < 2 {
		return 0
	}
	return math.Sqrt(m.m2 / float64(m.count))
}

type flow struct {
	flowKey
	first, last                                               int64
	payload, iat                                              moments
	bytes                                                     uint32
	syn, synAck, ack, fin, rst, psh, urg, null, xmas, finOnly uint32
}

func (f *flow) add(p packet) {
	if f.payload.count == 0 {
		f.first = p.at
	} else {
		f.iat.add(float64(p.at-f.last) / 1000)
	}
	f.last = p.at
	f.bytes += p.payload
	f.payload.add(float64(p.payload))
	if p.protocol != "TCP" {
		return
	}

	bits := p.flags
	if bits&syn != 0 {
		if bits&ack != 0 {
			f.synAck++
		} else {
			f.syn++
		}
	}
	if bits&ack != 0 {
		f.ack++
	}
	if bits&fin != 0 {
		f.fin++
	}
	if bits&rst != 0 {
		f.rst++
	}
	if bits&psh != 0 {
		f.psh++
	}
	if bits&urg != 0 {
		f.urg++
	}
	if bits == 0 {
		f.null++
	}
	if bits == fin {
		f.finOnly++
	}
	if bits&(fin|psh|urg|syn|ack|rst) == fin|psh|urg {
		f.xmas++
	}
}

func (f *flow) interval(id string, start, end int64, partial bool) traffic.Interval {
	out := traffic.Interval{
		ID: id, Start: start, End: end, FirstSeen: f.first, LastSeen: f.last, Partial: partial,
		Protocol: f.protocol, SrcIP: f.src.String(), DstIP: f.dst.String(),
		Stats: traffic.Stats{
			FinOnlyCount: &f.finOnly,
			FlowFeatures: &nids.FlowFeatures{
				PacketCount: &f.payload.count, PayloadBytes: &f.bytes,
				PayloadMin: new(uint32(f.payload.min)), PayloadMax: new(uint32(f.payload.max)),
				PayloadMean: &f.payload.mean, PayloadStd: new(f.payload.std()),
				IatMinMs: &f.iat.min, IatMaxMs: &f.iat.max, IatMeanMs: &f.iat.mean, IatStdMs: new(f.iat.std()),
				SynCount: &f.syn, SynAckCount: &f.synAck, AckCount: &f.ack,
				FinCount: &f.fin, RstCount: &f.rst, PshCount: &f.psh, UrgCount: &f.urg,
				NullFlagCount: &f.null, XmasFlagCount: &f.xmas,
			},
		},
	}
	if f.protocol == "TCP" || f.protocol == "UDP" {
		out.SrcPort, out.DstPort = &f.sport, &f.dport
	}
	return out
}
