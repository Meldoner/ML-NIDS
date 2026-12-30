package main

import "github.com/Meldoner/ML-NIDS/internal/traffic"

const (
	windowUS      = 5_000_000
	portThreshold = 20
)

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

func (s *scan) observe(i traffic.Interval) int {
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
	if len(src.ports) <= portThreshold || now-src.lastAlert < windowUS {
		return 0
	}
	src.lastAlert = now
	return len(src.ports)
}
