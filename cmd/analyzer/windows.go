package main

import "github.com/Meldoner/ML-NIDS/internal/traffic"

const (
	secondUS        = 1_000_000
	windowUS        = 5 * secondUS
	maxObservations = 250_000 // across all sensor runs
	duplexPackets   = 20      // one second, in each direction on one UDP pair
	maxContacts     = 20      // per source over the five-second scan window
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
	probe             bool
	contact           bool
	udpPair           bool
	opening           *synAttempt
	attempt           *tcpAttempt
}

// Retransmissions share one outcome until the tuple is answered or expires.
type tcpAttempt struct {
	count    int
	answered bool
}

// Unlike the five-second host counters, a flood needs evidence from the peer.
type synAttempt struct {
	packets  uint64
	answered bool
}

type source struct {
	packets, syn, ack      uint64
	syn1, answered1, icmp1 uint64
	udp, matched           map[string]uint64
	duplex                 map[uint16]int
	contacts               int
	allHosts               map[string]int
	allPorts               map[uint16]int
	hosts                  map[string]int
	perPort                map[uint16]*hostScan

	nextSyn, nextUDP, nextICMP      int64
	nextRatio, nextPorts, nextHosts int64
}

type hostScan struct {
	hosts map[string]int
	total int // all attempts, including answered ones, for vertical scans
	next  int64
}

type target struct {
	packets    uint64
	sources    map[string]int
	udpCredit  uint64
	udpSenders int
	nextFlood  int64
}

type windows struct {
	active      []observation
	short       int // index of first observation still in the one-second window
	watermark   int64
	bySource    map[string]*source
	byTarget    map[string]*target
	byService   map[serviceKey]*target
	opened      map[socketPair]int64
	pendingTCP  map[socketPair]*tcpAttempt
	pendingSYN  map[socketPair]*synAttempt
	udpRequests map[socketPair]int
	udpVolume   map[socketPair]uint64
	closed      map[serviceKey]int
	readyAt     int64
	slow        slowTracker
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
	subtract(counts, key, 1)
}

func subtract[K comparable](counts map[K]int, key K, n int) {
	counts[key] -= n
	if counts[key] == 0 {
		delete(counts, key)
	}
}

// Only evidence already seen on this socket can discount a normal SYN.
// Neither ACK alone nor a reset demonstrates application traffic.
func (w *windows) trackTCP(o *observation, i traffic.Interval) {
	if i.Protocol != "TCP" || i.Partial || i.SrcPort == nil || i.DstPort == nil {
		return
	}
	f := i.Stats
	if o.syn > 0 && f.GetNullFlagCount() == 0 && f.GetXmasFlagCount() == 0 && *f.FinOnlyCount == 0 {
		key := o.pair()
		if w.pendingTCP[key] == nil {
			w.pendingTCP[key] = &tcpAttempt{}
		}
		o.attempt = w.pendingTCP[key]
		o.attempt.count++
		// An ACK from the peer cannot validate a SYN already reported with a reset.
		if f.GetRstCount() == 0 && key != o.reverse() {
			if w.pendingSYN[key] == nil {
				w.pendingSYN[key] = &synAttempt{}
			}
			o.opening = w.pendingSYN[key]
			o.opening.packets += uint64(o.syn)
		}
	}
	if o.ack == 0 || f.GetPayloadBytes() == 0 {
		return
	}
	// Server data counts even if the same summary contains a later reset.
	if key := o.reverse(); w.pendingSYN[key] != nil {
		a := w.pendingSYN[key]
		w.bySource[key.client].answered1 += a.packets
		a.answered = true
		delete(w.pendingSYN, key)
	}
	if f.GetRstCount() != 0 {
		return
	}
	for _, key := range [...]socketPair{o.pair(), o.reverse()} {
		if a := w.pendingTCP[key]; a != nil {
			s := w.bySource[key.client]
			subtract(s.hosts, key.server, a.count)
			if key.dst != 0 {
				subtract(s.perPort[key.dst].hosts, key.server, a.count)
			}
			a.answered = true
			delete(w.pendingTCP, key)
		}
	}
}

// Only use responses observed before this interval. The current lone SYN
// is already in syn1. Restrict the source-wide counters to a single service.
func (w *windows) priorSYNsAnswered(i traffic.Interval, ctx windowStats) bool {
	f := i.Stats
	if i.Partial || i.Protocol != "TCP" || i.DstPort == nil || *i.DstPort == 0 ||
		ctx.SourceHosts != 1 || ctx.SourcePorts != 1 || f.GetPacketCount() != 1 ||
		f.GetSynCount() != 1 || f.GetPayloadBytes() != 0 || f.GetAckCount() != 0 ||
		f.GetRstCount() != 0 || f.GetFinCount() != 0 || f.GetPshCount() != 0 || f.GetUrgCount() != 0 {
		return false
	}
	s := w.bySource[i.SrcIP]
	return s.answered1 > 0 && s.syn1 == s.answered1+1
}

// A reply can explain at most two datagrams on the very same socket pair.
// Update both directional totals on insertion and expiry, including reply-first traffic.
func (w *windows) updateUDP(o observation, expire bool) {
	s := w.bySource[o.src]
	prev := s.udp[o.dst] - s.matched[o.dst]
	if expire {
		s.udp[o.dst] -= uint64(o.packets)
		if s.udp[o.dst] == 0 {
			delete(s.udp, o.dst)
		}
	} else {
		if s.udp == nil {
			s.udp = make(map[string]uint64)
		}
		s.udp[o.dst] += uint64(o.packets)
	}
	if o.udpPair {
		w.matchUDP(o, expire)
	}
	w.byTarget[o.dst].changeUDP(prev, s.udp[o.dst]-s.matched[o.dst])
}

func (w *windows) matchUDP(o observation, expire bool) {
	key, reverse := o.pair(), o.reverse()
	before, replies := w.udpVolume[key], w.udpVolume[reverse]
	after := before + uint64(o.packets)
	if expire {
		after = before - uint64(o.packets)
	}
	if after == 0 {
		delete(w.udpVolume, key)
	} else {
		w.udpVolume[key] = after
	}
	if replies == 0 {
		return
	}
	// A pair enters/leaves the duplex set once, even if several remote
	// peers are using the same local socket. Expiry updates both ends.
	if replies >= duplexPackets && (before >= duplexPackets) != (after >= duplexPackets) {
		for _, pair := range [...]socketPair{key, reverse} {
			s := w.bySource[pair.client]
			if after >= duplexPackets {
				if s.duplex == nil {
					s.duplex = make(map[uint16]int)
				}
				s.duplex[pair.src]++
			} else {
				decrement(s.duplex, pair.src)
			}
		}
	}
	adjust := func(pair socketPair, old, next uint64) {
		s := w.bySource[pair.client]
		if s.matched == nil {
			s.matched = make(map[string]uint64)
		}
		s.matched[pair.server] = s.matched[pair.server] - old + next
		if s.matched[pair.server] == 0 {
			delete(s.matched, pair.server)
		}
	}
	adjust(key, min(before, 2*replies), min(after, 2*replies))
	peer := w.bySource[o.dst]
	prev := peer.udp[o.src] - peer.matched[o.src]
	adjust(reverse, min(replies, 2*before), min(replies, 2*after))
	if o.src != o.dst { // loopback is already covered by the caller's single delta
		w.byTarget[o.src].changeUDP(prev, peer.udp[o.src]-peer.matched[o.src])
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
	w.slow.expire(now)
	for w.short < len(w.active) && w.active[w.short].at < now-secondUS {
		o := w.active[w.short]
		s := w.bySource[o.src]
		s.syn1 -= uint64(o.syn)
		if a := o.opening; a != nil {
			a.packets -= uint64(o.syn)
			if a.answered {
				s.answered1 -= uint64(o.syn)
			} else if a.packets == 0 {
				delete(w.pendingSYN, o.pair())
			}
		}
		if o.syn > 0 {
			key := o.pair()
			if w.opened[key] == o.at {
				delete(w.opened, key)
			}
		}
		switch o.protocol {
		case "UDP":
			w.updateUDP(o, true)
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
			decrement(s.allHosts, o.dst)
			if o.port != 0 {
				decrement(s.allPorts, o.port)
			}
		}
		if o.protocol == "UDP" && (o.probe || o.contact) {
			decrement(w.udpRequests, o.pair())
		}
		if o.contact {
			s.contacts--
		}
		if o.probe {
			if a := o.attempt; a == nil || !a.answered {
				decrement(s.hosts, o.dst)
				if o.port != 0 {
					decrement(s.perPort[o.port].hosts, o.dst)
				}
				if a != nil {
					a.count--
					if a.count == 0 {
						delete(w.pendingTCP, o.pair())
					}
				}
			}
			if o.port != 0 {
				h := s.perPort[o.port]
				h.total--
				if h.total == 0 {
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
		w.opened = make(map[socketPair]int64)
		w.pendingTCP = make(map[socketPair]*tcpAttempt)
		w.pendingSYN = make(map[socketPair]*synAttempt)
		w.udpRequests = make(map[socketPair]int)
		w.udpVolume = make(map[socketPair]uint64)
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
	if i.SrcPort != nil {
		o.srcPort = *i.SrcPort
	}
	if i.Protocol == "TCP" && i.SrcPort != nil {
		o.closed = w.shortConnection(o, i)
	}
	// A server talking to many clients is not initiating connections to them.
	// SYN+ACK has its own counter. Keep all traffic in the model's v2 context.
	o.probe = i.Protocol == "TCP" && (o.syn > 0 ||
		f.GetNullFlagCount() > 0 || f.GetXmasFlagCount() > 0 || *f.FinOnlyCount > 0)
	// UDP has no handshake. Count the first direction of each exchange.
	if i.Protocol == "UDP" && w.udpRequests[o.reverse()] == 0 {
		o.probe = true
		w.udpRequests[o.pair()]++
	}
	s := w.bySource[o.src]
	if s == nil {
		s = &source{allHosts: make(map[string]int), allPorts: make(map[uint16]int)}
		w.bySource[o.src] = s
	}
	s.packets += uint64(o.packets)
	s.syn += uint64(o.syn)
	s.ack += uint64(o.ack)
	s.syn1 += uint64(o.syn)
	dst := addTarget(w.byTarget, o.dst, o)
	switch o.protocol {
	case "UDP":
		o.udpPair = !i.Partial && i.SrcPort != nil && i.DstPort != nil && o.pair() != o.reverse()
		// During a sustained two-way exchange, allow a bounded number of
		// first contacts with both a new host and a new port. Keep the
		// request direction, flood counts and ML context unchanged.
		if o.probe && o.udpPair && f.GetPayloadBytes() > 0 && s.duplex[o.srcPort] > 0 &&
			s.contacts < maxContacts && s.allHosts[o.dst] == 0 && s.allPorts[o.port] == 0 {
			o.probe, o.contact = false, true
			s.contacts++
		}
		w.updateUDP(o, false)
	case "ICMP":
		s.icmp1 += uint64(o.packets)
	}
	if o.protocol == "TCP" || o.protocol == "UDP" {
		s.allHosts[o.dst]++
		if o.port != 0 {
			s.allPorts[o.port]++
		}
	}
	if o.probe {
		if s.hosts == nil {
			s.hosts = make(map[string]int)
			s.perPort = make(map[uint16]*hostScan)
		}
		s.hosts[o.dst]++
		if o.port != 0 {
			h := s.perPort[o.port]
			if h == nil {
				h = &hostScan{hosts: make(map[string]int)}
				s.perPort[o.port] = h
			}
			h.hosts[o.dst]++
			h.total++
		}
	}
	w.trackTCP(&o, i)
	w.active = append(w.active, o)
	svc := addTarget(w.byService, o.serviceKey, o)
	stats := windowStats{
		WindowMS: windowUS / 1000, SourcePackets: s.packets, SourcePorts: len(s.allPorts), SourceHosts: len(s.allHosts),
		TargetPackets: dst.packets, TargetSources: len(dst.sources),
		ServicePackets: svc.packets, ServiceSources: len(svc.sources),
	}
	matches := s.check(o, f)
	return stats, w.targetRules(o, i, dst, matches)
}
