package main

import "github.com/Meldoner/ML-NIDS/internal/traffic"

const (
	secondUS        = 1_000_000
	windowUS        = 5 * secondUS
	maxObservations = 250_000 // across all sensor runs
)

// Keys shared by the rules and the context available at prediction time.
type serviceKey struct {
	dst, protocol string
	port          uint16
}

type observation struct {
	serviceKey
	at                int64
	src               string
	packets, syn, ack uint32
	srcPort           uint16
	closed            *serviceKey
}

type source struct {
	packets, syn, ack uint64
	syn1, udp1, icmp1 uint64
	hosts             map[string]int
	perPort           map[uint16]*hostScan

	nextSyn, nextUDP, nextICMP      int64
	nextRatio, nextPorts, nextHosts int64
}

type hostScan struct {
	hosts map[string]int
	next  int64
}

type target struct {
	packets uint64
	sources map[string]int
}

type windows struct {
	active    []observation
	short     int // index of first observation still in the one-second window
	watermark int64
	bySource  map[string]*source
	byTarget  map[string]*target
	byService map[serviceKey]*target
	opened    map[tcpPair]int64
	closed    map[serviceKey]int
	readyAt   int64
}

// Snapshot at the current interval. Only selected counts go into the ML input.
type windowStats struct {
	WindowMS       int    `json:"window_ms"`
	SourcePackets  uint64 `json:"source_packets"`
	SourcePorts    int    `json:"source_ports"`
	SourceHosts    int    `json:"source_hosts"`
	TargetPackets  uint64 `json:"target_packets"`
	TargetSources  int    `json:"target_sources"`
	ServicePackets uint64 `json:"service_packets"`
	ServiceSources int    `json:"service_sources"`
}

func decrement[K comparable](counts map[K]int, key K) {
	counts[key]--
	if counts[key] == 0 {
		delete(counts, key)
	}
}

func addTarget[K comparable](index map[K]*target, key K, o observation) *target {
	t := index[key]
	if t == nil {
		t = &target{sources: make(map[string]int)}
		index[key] = t
	}
	t.packets += uint64(o.packets)
	t.sources[o.src]++
	return t
}

func removeTarget[K comparable](index map[K]*target, key K, o observation) {
	t := index[key]
	t.packets -= uint64(o.packets)
	decrement(t.sources, o.src)
	if len(t.sources) == 0 {
		delete(index, key)
	}
}

// Each observation crosses each boundary once. Both left boundaries are inclusive.
func (w *windows) expire(now int64) {
	for w.short < len(w.active) && w.active[w.short].at < now-secondUS {
		o := w.active[w.short]
		s := w.bySource[o.src]
		s.syn1 -= uint64(o.syn)
		if o.syn > 0 {
			key := o.pair()
			if w.opened[key] == o.at {
				delete(w.opened, key)
			}
		}
		switch o.protocol {
		case "UDP":
			s.udp1 -= uint64(o.packets)
		case "ICMP":
			s.icmp1 -= uint64(o.packets)
		}
		w.short++
	}
	for len(w.active) > 0 && w.active[0].at < now-windowUS {
		o := w.active[0]
		w.active[0] = observation{}
		w.active = w.active[1:]
		w.short--
		if o.closed != nil {
			decrement(w.closed, *o.closed)
		}
		removeTarget(w.byTarget, o.dst, o)
		removeTarget(w.byService, o.serviceKey, o)
		s := w.bySource[o.src]
		s.packets -= uint64(o.packets)
		s.syn -= uint64(o.syn)
		s.ack -= uint64(o.ack)
		if o.protocol == "TCP" || o.protocol == "UDP" {
			decrement(s.hosts, o.dst)
			if o.port != 0 {
				h := s.perPort[o.port]
				decrement(h.hosts, o.dst)
				if len(h.hosts) == 0 {
					delete(s.perPort, o.port)
				}
			}
		}
		if s.packets == 0 {
			delete(w.bySource, o.src)
		}
	}
}

func (w *windows) observe(i traffic.Interval) (windowStats, []finding) {
	w.watermark = i.FirstSeen
	w.expire(i.FirstSeen)
	if w.bySource == nil {
		w.bySource = make(map[string]*source)
		w.byTarget = make(map[string]*target)
		w.byService = make(map[serviceKey]*target)
		w.opened = make(map[tcpPair]int64)
		w.closed = make(map[serviceKey]int)
		w.readyAt = i.Start + windowUS + secondUS
	}
	// Five seconds of history, plus one second for a preceding open.
	// Other interval widths still work for rules but are outside the ML contract.
	if i.Partial || i.End-i.Start != modelIntervalUS || i.Start%modelIntervalUS != 0 {
		w.readyAt = max(w.readyAt, i.End+windowUS+secondUS)
	}
	f := i.Stats
	o := observation{serviceKey: serviceKey{dst: i.DstIP, protocol: i.Protocol},
		at: i.FirstSeen, src: i.SrcIP, packets: f.GetPacketCount(), syn: f.GetSynCount(), ack: f.GetAckCount()}
	if i.DstPort != nil {
		o.port = *i.DstPort
	}
	if i.Protocol == "TCP" && i.SrcPort != nil {
		o.srcPort = *i.SrcPort
		o.closed = w.shortConnection(o, i)
	}
	w.active = append(w.active, o)
	s := w.bySource[o.src]
	if s == nil {
		s = &source{hosts: make(map[string]int), perPort: make(map[uint16]*hostScan)}
		w.bySource[o.src] = s
	}
	s.packets += uint64(o.packets)
	s.syn += uint64(o.syn)
	s.ack += uint64(o.ack)
	s.syn1 += uint64(o.syn)
	switch o.protocol {
	case "UDP":
		s.udp1 += uint64(o.packets)
	case "ICMP":
		s.icmp1 += uint64(o.packets)
	}
	if o.protocol == "TCP" || o.protocol == "UDP" {
		s.hosts[o.dst]++
		if o.port != 0 {
			h := s.perPort[o.port]
			if h == nil {
				h = &hostScan{hosts: make(map[string]int)}
				s.perPort[o.port] = h
			}
			h.hosts[o.dst]++
		}
	}
	dst := addTarget(w.byTarget, o.dst, o)
	svc := addTarget(w.byService, o.serviceKey, o)
	stats := windowStats{
		WindowMS: windowUS / 1000, SourcePackets: s.packets, SourcePorts: len(s.perPort), SourceHosts: len(s.hosts),
		TargetPackets: dst.packets, TargetSources: len(dst.sources),
		ServicePackets: svc.packets, ServiceSources: len(svc.sources),
	}
	return stats, s.check(o, f)
}
