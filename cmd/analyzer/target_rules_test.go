package main

import (
	"fmt"
	"testing"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func udpSender(n int, at int64, packets uint32) traffic.Interval {
	i := sample("UDP", at, packets)
	i.SrcIP = fmt.Sprintf("192.0.2.%d", n)
	i.SrcPort = new(uint16(42000 + n))
	return i
}

func TestDistributedUDPByTarget(t *testing.T) {
	for _, gap := range []int64{secondUS, secondUS + 1} {
		var w windows
		for n := 1; n <= 4; n++ {
			i := udpSender(n, 0, 150)
			i.DstPort = new(uint16(500 + n))
			checkRule(t, &w, i, "distributed_udp_flood", false)
		}
		unrelated := udpSender(1, 0, 1000)
		unrelated.DstIP = "198.51.100.2"
		checkRule(t, &w, unrelated, "distributed_udp_flood", false)
		e := checkRule(t, &w, udpSender(1, gap, 1), "distributed_udp_flood", gap == secondUS)
		if gap == secondUS && (e.Value != 601 || e.Senders != 4 || e.SenderCap != 200 || e.Threshold != 600) {
			t.Fatal(e)
		}
		checkRule(t, &w, udpSender(2, gap, 10), "distributed_udp_flood", false)
		w.expire(gap + secondUS + 1)
		for _, d := range w.byTarget {
			if d.udpCredit != 0 || d.udpSenders != 0 {
				t.Fatal(d)
			}
		}
	}
}

func TestDistributedUDPCapAndReverseExpiry(t *testing.T) {
	var w windows
	for n := 1; n <= 3; n++ {
		i := udpSender(n, 0, 900)
		for port := 1; port <= 4; port++ {
			i.DstPort = new(uint16(port))
			checkRule(t, &w, i, "distributed_udp_flood", false)
		}
	}
	i := udpSender(4, 1, 200)
	reply := udpSender(4, 0, 100)
	reply.SrcIP, reply.DstIP, reply.SrcPort, reply.DstPort = i.DstIP, i.SrcIP, i.DstPort, i.SrcPort
	w.observe(reply)
	checkRule(t, &w, i, "distributed_udp_flood", false)
	dst := w.byTarget[i.DstIP]
	if dst.udpCredit != 600 || dst.udpSenders != 3 {
		t.Fatal(dst)
	}
	w.expire(secondUS + 1)
	if dst.udpCredit != 200 || dst.udpSenders != 1 {
		t.Fatal(dst)
	}
	i.SrcIP = i.DstIP
	i.FirstSeen = secondUS + 2
	w.observe(i)
	i.SrcPort, i.DstPort = i.DstPort, i.SrcPort
	w.observe(i)
	if dst.udpCredit != 0 || dst.udpSenders != 0 {
		t.Fatal(dst)
	}
}

func smallWrite(n int, at int64) traffic.Interval {
	i := sample("TCP", at, 1)
	i.Stats = measurements(1)
	i.Stats.AckCount = new(uint32(1))
	i.Stats.PayloadBytes = new(uint32(128))
	i.SrcPort = new(uint16(40000 + n))
	return i
}

func TestSlowWritesPerService(t *testing.T) {
	for _, gap := range []int64{slowGap - 1, slowGap, slowIdle, slowIdle + 1} {
		var w windows
		for n := 0; n < 17; n++ {
			w.observe(smallWrite(n, 0))
		}
		for n := 0; n < 17; n++ {
			ack := smallWrite(n, 1)
			ack.SrcIP, ack.DstIP, ack.SrcPort, ack.DstPort = ack.DstIP, ack.SrcIP, ack.DstPort, ack.SrcPort
			ack.Stats.PayloadBytes = new(uint32)
			w.observe(ack)
		}
		for n := 0; n < 17; n++ {
			want := n == 15 && gap >= slowGap && gap <= slowIdle
			e := checkRule(t, &w, smallWrite(n, gap), "slow_tcp", want)
			if want && (e.Value != 16 || e.MinGapMS != 5000 || e.MaxBytes != 128 || e.WindowMS != 30000) {
				t.Fatal(e)
			}
		}
		w.expire(gap + slowIdle + 1)
		if len(w.slow.sockets)+len(w.slow.services)+w.slow.order.Len() != 0 {
			t.Fatal("stale slow connections")
		}
	}
}

func TestSlowWritesNeedDistinctOpenSockets(t *testing.T) {
	for _, mode := range []string{"reply", "reset", "fin", "syn", "partial", "large", "other service", "other target", "no ack"} {
		t.Run(mode, func(t *testing.T) {
			var w windows
			for n := 0; n < 16; n++ {
				w.observe(smallWrite(n, 0))
			}
			for n := 0; n < 15; n++ {
				checkRule(t, &w, smallWrite(n, slowGap), "slow_tcp", false)
			}
			i := smallWrite(15, slowGap)
			switch mode {
			case "reply":
				i.SrcIP, i.DstIP, i.SrcPort, i.DstPort = i.DstIP, i.SrcIP, i.DstPort, i.SrcPort
			case "reset":
				i.Stats.RstCount = new(uint32(1))
			case "fin":
				i.Stats.FinCount = new(uint32(1))
			case "syn":
				i.Stats.SynCount = new(uint32(1))
			case "partial":
				i.Partial = true
			case "large":
				i.Stats.PayloadBytes = new(uint32(129))
			case "other service":
				i.DstPort = new(uint16(80))
			case "other target":
				i.DstIP = "198.51.100.2"
			case "no ack":
				i.Stats.AckCount = new(uint32)
			}
			checkRule(t, &w, i, "slow_tcp", false)
			checkRule(t, &w, smallWrite(0, 2*slowGap), "slow_tcp", false)
			if mode != "other service" && mode != "other target" {
				checkRule(t, &w, smallWrite(15, 2*slowGap), "slow_tcp", false)
			}
		})
	}
}

func TestSlowTrackerBound(t *testing.T) {
	var w windows
	w.observe(smallWrite(0, 0))
	for n := 0; n <= maxSlowSockets; n++ {
		w.observe(smallWrite(n, slowGap))
	}
	if len(w.slow.sockets) != maxSlowSockets || len(w.slow.services) != 0 {
		t.Fatal("oldest repeated socket was not evicted")
	}
}

func TestSpecificRuleRetainsCard(t *testing.T) {
	for old, specific := range map[string]string{"syn_flood": "slow_tcp", "udp_flood": "distributed_udp_flood"} {
		var g signalGroup
		first := episode{Rule: old, IntervalIDs: []string{"one"}, DetectedAt: 1, ReviewStatus: "unreviewed"}
		e, _ := g.rule(first)
		id := e.ID
		e.ReviewStatus = "confirmed"
		e.Assessments = map[string]assessment{"lightgbm": {IntervalID: "one"}}
		e.MLStatus = "ready"
		e, ok := g.rule(episode{Rule: specific, IntervalIDs: []string{"two"}, DetectedAt: 2, Severity: "high"})
		if !ok || e.Rule != specific || e.ID != id || e.DetectedAt != 1 || e.ReviewStatus != "confirmed" || e.SignalRevision != 2 ||
			e.Severity != "high" || e.MLStatus != "ready" || len(e.Assessments) != 1 || len(e.IntervalIDs) != 2 {
			t.Fatal(e)
		}
		if _, ok := g.rule(first); ok {
			t.Fatal("specific evidence lost")
		}
	}
}

func shortRequest(n int, at int64) traffic.Interval {
	i := smallWrite(n, at)
	i.Stats.PacketCount = new(uint32(4))
	i.Stats.SynCount = new(uint32(1))
	i.Stats.AckCount = new(uint32(3))
	i.Stats.PshCount = new(uint32(2))
	i.Stats.PayloadBytes = new(uint32(slowOpeningBytes))
	return i
}

func peerPacket(i traffic.Interval, at int64) traffic.Interval {
	i.FirstSeen = at
	i.SrcIP, i.DstIP, i.SrcPort, i.DstPort = i.DstIP, i.SrcIP, i.DstPort, i.SrcPort
	i.Stats = measurements(1)
	return i
}

func TestSlowDelayedResets(t *testing.T) {
	for _, mode := range []string{"match", "early", "expired", "same socket", "other service", "no handshake",
		"partial", "payload", "client reset", "large", "one push", "fin", "single reset", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			var w windows
			for n := range 16 {
				i := shortRequest(n, 0)
				if n == 15 {
					switch mode {
					case "other service":
						i.DstPort = new(uint16(8080))
					case "large":
						i.Stats.PayloadBytes = new(uint32(slowOpeningBytes + 1))
					case "one push":
						i.Stats.PshCount = new(uint32(1))
					}
				}
				checkRule(t, &w, i, "slow_tcp", false)
				ack := peerPacket(i, 0)
				ack.Stats.SynAckCount = new(uint32(1))
				ack.Stats.AckCount = new(uint32(1))
				if n == 15 && mode == "no handshake" {
					continue
				}
				w.observe(ack)
			}
			at := int64(slowGap)
			if mode == "early" {
				at--
			}
			for n := range 16 {
				i := peerPacket(shortRequest(n, 0), at)
				if n == 15 && mode == "other service" {
					i.SrcPort = new(uint16(8080))
				}
				if mode == "single reset" || mode == "duplicate" && n == 15 {
					i = peerPacket(shortRequest(0, 0), at)
				}
				if n == 15 {
					switch mode {
					case "partial":
						i.Partial = true
					case "payload":
						i.Stats.PayloadBytes = new(uint32(1))
					case "client reset":
						i = peerPacket(i, at)
					case "fin":
						i.Stats.FinCount = new(uint32(1))
					}
				}
				i.Stats.RstCount = new(uint32(1))
				checkRule(t, &w, i, "slow_tcp", false)
			}
			next := shortRequest(20, slowIdle)
			if mode == "expired" {
				next.FirstSeen++
			}
			if mode == "same socket" {
				next = shortRequest(0, slowIdle)
			}
			e := checkRule(t, &w, next, "slow_tcp", mode == "match")
			if mode == "match" && (!e.DelayedResets || e.Value != 16 || e.MaxBytes != 256) {
				t.Fatal(e)
			}
			checkRule(t, &w, shortRequest(21, next.FirstSeen), "slow_tcp", false)
			w.expire(next.FirstSeen + slowIdle + 1)
			if len(w.slow.services)+len(w.slow.sockets)+w.slow.order.Len() != 0 {
				t.Fatal("stale reset evidence")
			}
		})
	}
}

func TestDuplexUDPContacts(t *testing.T) {
	for _, mode := range []string{"duplex", "one way", "too few", "expired", "other socket", "empty", "partial", "same target", "same port"} {
		t.Run(mode, func(t *testing.T) {
			var w windows
			i := udpSender(1, 0, duplexPackets)
			w.observe(i)
			response := peerPacket(i, 0)
			response.Stats.PacketCount = new(uint32(duplexPackets))
			if mode == "too few" {
				response.Stats.PacketCount = new(uint32(duplexPackets - 1))
			}
			if mode != "one way" {
				w.observe(response)
			}
			at := int64(1)
			if mode == "expired" {
				at = secondUS + 1
			}
			for n := 1; n <= 20; n++ {
				flow := udpSender(1, at, 1)
				if mode != "empty" {
					flow.Stats.PayloadBytes = new(uint32(32))
				}
				if mode != "same target" {
					flow.DstIP = fmt.Sprintf("203.0.113.%d", n)
				}
				if mode != "same port" {
					flow.DstPort = new(uint16(2000 + n))
				}
				if mode == "other socket" {
					flow.SrcPort = new(uint16(42))
				}
				flow.Partial = mode == "partial"
				stats, hits := w.observe(flow)
				if mode == "duplex" && (len(hits) != 0 || stats.SourceHosts != n+1 || stats.SourcePorts != n+1) {
					t.Fatal(stats, hits)
				}
				if mode != "duplex" && n == 20 && len(hits) == 0 {
					t.Fatal("lost scan")
				}
			}
			s := w.bySource[i.SrcIP]
			if mode == "duplex" {
				if s.contacts != maxContacts {
					t.Fatal(s.contacts)
				}
				f := udpSender(1, at, 1)
				f.DstIP = "203.0.113.200"
				f.DstPort = new(uint16(9000))
				f.Stats.PayloadBytes = new(uint32(32))
				w.observe(f)
				if len(s.hosts) != 2 {
					t.Fatal("unbounded discount")
				}
			}
			w.expire(at + windowUS + 1)
			if s.contacts != 0 || len(s.duplex)+len(w.udpRequests)+len(w.udpVolume) != 0 {
				t.Fatal("stale UDP counts")
			}
		})
	}
}
