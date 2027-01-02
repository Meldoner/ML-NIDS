package main

import (
	"container/list"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

const (
	udpSenderCap     = 200
	distributedLimit = 3 * udpSenderCap
	slowIdle         = 30 * secondUS
	slowGap          = 5 * secondUS
	slowBytes        = 128
	slowOpeningBytes = 256
	slowLimit        = 15
	maxSlowSockets   = 8192 // per sensor/run, including unconfirmed candidates
)

// Bound each sender's contribution across all ports. A single busy flow with
// a few incidental senders must never constitute a distributed flood.
func (t *target) changeUDP(before, after uint64) {
	t.udpCredit = t.udpCredit - min(before, udpSenderCap) + min(after, udpSenderCap)
	if before == 0 && after != 0 {
		t.udpSenders++
	} else if before != 0 && after == 0 {
		t.udpSenders--
	}
}

func (w *windows) targetRules(o observation, i traffic.Interval, dst *target, hits []finding) []finding {
	switch o.protocol {
	case "UDP":
		if dst.udpCredit > distributedLimit && o.at >= dst.nextFlood {
			dst.nextFlood = o.at + windowUS
			hit := finding{"distributed_udp_flood", "high", evidence{
				WindowMS: secondUS / 1000, Threshold: distributedLimit, Value: dst.udpCredit,
				Senders: dst.udpSenders, SenderCap: udpSenderCap}}
			// A coincident single-source event shares the flood card. Show the wider evidence first.
			return append([]finding{hit}, hits...)
		}
	case "TCP":
		if count, resets := w.slow.track(o, i); count > slowLimit {
			size := slowBytes
			if resets {
				size = slowOpeningBytes
			}
			return append(hits, finding{"slow_tcp", "high", evidence{
				WindowMS: slowIdle / 1000, Threshold: slowLimit, Value: uint64(count),
				MinGapMS: slowGap / 1000, MaxBytes: size, DelayedResets: resets}})
		}
	}
	return hits
}

// One entry per socket, ordered by the last small write. No payload is stored.
type slowTracker struct {
	order    list.List
	sockets  map[socketPair]*list.Element
	services map[serviceKey]*slowService
}

type slowState uint8

const (
	firstWrite slowState = iota
	repeatedWrite
	shortOpening
	acceptedOpening
	delayedReset
)

type slowSocket struct {
	pair  socketPair
	at    int64
	state slowState
}

type slowService struct {
	count, resets int
	next          int64
}

func (s *slowTracker) forget(key socketPair) {
	e := s.sockets[key]
	if e == nil {
		return
	}
	delete(s.sockets, key)
	state := s.order.Remove(e).(*slowSocket).state
	if state == repeatedWrite || state == delayedReset {
		k := serviceKey{key.server, "TCP", key.dst}
		g := s.services[k]
		if state == delayedReset {
			g.resets--
		} else {
			g.count--
		}
		if g.count == 0 && g.resets == 0 {
			delete(s.services, k)
		}
	}
}

func (s *slowTracker) expire(now int64) {
	for s.order.Len() != 0 {
		old := s.order.Front().Value.(*slowSocket)
		if old.at >= now-slowIdle {
			break
		}
		s.forget(old.pair)
	}
}

func (s *slowTracker) remember(key socketPair, at int64, state slowState) {
	if s.sockets == nil {
		s.sockets = make(map[socketPair]*list.Element)
		s.services = make(map[serviceKey]*slowService)
	}
	if s.order.Len() >= maxSlowSockets {
		s.forget(s.order.Front().Value.(*slowSocket).pair)
	}
	s.sockets[key] = s.order.PushBack(&slowSocket{pair: key, at: at, state: state})
}

func (s *slowTracker) service(key serviceKey) *slowService {
	if s.services[key] == nil {
		s.services[key] = &slowService{}
	}
	return s.services[key]
}

// Some services reset stalled connections before a second write. Count only
// openings with a separate SYN+ACK and a later, data-free reset by the peer.
// Keep the original opening time so all evidence fits inside the 30 s window.
func (s *slowTracker) response(o observation, f traffic.Stats) bool {
	e := s.sockets[o.reverse()]
	if e == nil {
		return false
	}
	a := e.Value.(*slowSocket)
	if a.state == shortOpening && f.GetSynAckCount() > 0 && f.GetRstCount() == 0 {
		a.state = acceptedOpening
	} else if a.state == acceptedOpening && f.GetRstCount() > 0 &&
		f.GetSynAckCount() == 0 && o.at-a.at >= slowGap {
		a.state = delayedReset
		s.service(serviceKey{a.pair.server, "TCP", a.pair.dst}).resets++
	}
	return a.state == delayedReset
}

func (s *slowTracker) track(o observation, i traffic.Interval) (count int, resets bool) {
	if i.SrcPort == nil || i.DstPort == nil {
		return 0, false
	}
	key, peer := o.pair(), o.reverse()
	f := i.Stats
	n := f.GetPayloadBytes()
	if i.Partial || f.GetFinCount() != 0 || key == peer {
		s.forget(key)
		s.forget(peer)
		return 0, false
	}
	if o.syn > 0 {
		s.forget(key)
		s.forget(peer)
		// Report on a new client request, never on a server's reset.
		if o.syn == 1 && o.ack > 0 && f.GetPshCount() >= 2 && f.GetRstCount() == 0 &&
			n > 0 && n <= slowOpeningBytes {
			s.remember(key, o.at, shortOpening)
			if g := s.services[o.serviceKey]; g != nil && g.resets > slowLimit && o.at >= g.next {
				g.next = o.at + slowIdle
				return g.resets, true
			}
		}
		return 0, false
	}
	if n == 0 && s.response(o, f) {
		return 0, false
	}
	if f.GetRstCount() != 0 {
		s.forget(key)
		s.forget(peer)
		return 0, false
	}
	if n == 0 {
		return 0, false
	}
	s.forget(peer)
	if o.ack == 0 || n > slowBytes {
		s.forget(key)
		return 0, false
	}
	if e := s.sockets[key]; e != nil {
		a := e.Value.(*slowSocket)
		if (a.state == firstWrite || a.state == repeatedWrite) && o.at-a.at >= slowGap {
			s.order.MoveToBack(e)
			a.at = o.at
			g := s.service(o.serviceKey)
			if a.state == firstWrite {
				a.state = repeatedWrite
				g.count++
			}
			if g.count > slowLimit && o.at >= g.next {
				g.next = o.at + slowIdle
				return g.count, false
			}
			return 0, false
		}
		s.forget(key)
	}
	s.remember(key, o.at, firstWrite)
	return 0, false
}
