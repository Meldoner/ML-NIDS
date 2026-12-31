package main

import (
	"fmt"
	"io"
	"testing"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func measurements(n uint32) traffic.Stats {
	return traffic.Stats{FlowFeatures: &nids.FlowFeatures{PacketCount: &n}, FinOnlyCount: new(uint32)}
}

func sample(protocol string, at int64, packets uint32) traffic.Interval {
	i := traffic.Interval{Protocol: protocol, FirstSeen: at, SrcIP: "192.0.2.1", DstIP: "198.51.100.1",
		Stats: measurements(packets)}
	switch protocol {
	case "TCP":
		i.Stats.SynCount = new(packets)
		fallthrough
	case "UDP":
		i.DstPort = new(uint16(443))
	}
	return i
}

func checkRule(t *testing.T, w *windows, i traffic.Interval, rule string, want bool) evidence {
	t.Helper()
	_, matches := w.observe(i)
	for _, f := range matches {
		if f.rule == rule {
			if !want {
				t.Fatalf("unexpected %s at %d: %+v", rule, i.FirstSeen, f.proof)
			}
			return f.proof
		}
	}
	if want {
		t.Fatalf("%s absent at %d: %+v", rule, i.FirstSeen, matches)
	}
	return evidence{}
}

func TestFloodRules(t *testing.T) {
	for _, tc := range []struct {
		protocol, rule string
		limit          uint32
	}{
		{"TCP", "syn_flood", 50}, {"UDP", "udp_flood", 200}, {"ICMP", "icmp_flood", 100},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			for _, gap := range []int64{secondUS, secondUS + 1} {
				var w windows
				checkRule(t, &w, sample(tc.protocol, 0, tc.limit), tc.rule, false)
				e := checkRule(t, &w, sample(tc.protocol, gap, 1), tc.rule, gap == secondUS)
				if gap == secondUS && (e.Value != uint64(tc.limit+1) || e.WindowMS != 1000) {
					t.Fatal(e)
				}
			}
			var w windows
			for _, at := range []int64{0, secondUS - 1, secondUS} {
				checkRule(t, &w, sample(tc.protocol, at, tc.limit+1), tc.rule, at != secondUS-1)
			}
		})
	}
}

func TestUniformUDPAndPortChanges(t *testing.T) {
	var w windows
	// 210 packets in fifteen equal 100 ms bins. At most 11 bins are visible.
	for n := range 15 {
		i := sample("UDP", int64(n)*100_000, 14)
		i.DstPort = new(uint16(80 + n))
		checkRule(t, &w, i, "udp_flood", false)
	}
	if w.bySource["192.0.2.1"].udp["198.51.100.1"] != 154 {
		t.Fatal("wrong one-second total")
	}
	w = windows{}
	for n := range 3 {
		i := sample("UDP", int64(n)*100_000, 67)
		i.DstPort = new(uint16(80 + n))
		checkRule(t, &w, i, "udp_flood", n == 2)
	}
}

func TestResponseTrafficStaysInContextWithoutScanning(t *testing.T) {
	var w windows
	for n := 1; n <= 32; n++ {
		i := sample("TCP", 0, 1)
		i.Stats.SynCount, i.Stats.SynAckCount = new(uint32), new(uint32(1))
		i.DstIP, i.DstPort = fmt.Sprintf("198.51.100.%d", n), new(uint16(40000+n))
		stats, hits := w.observe(i)
		if len(hits) != 0 || stats.SourcePorts != n || stats.SourceHosts != n {
			t.Fatal(n, stats, hits)
		}
	}
	for n := 1; n <= 21; n++ {
		i := sample("TCP", 1, 1)
		i.DstPort = new(uint16(n))
		proof := checkRule(t, &w, i, "port_scan", n == 21)
		if n == 21 && (len(proof.Ports) != 21 || proof.Value != 21) {
			t.Fatal(proof)
		}
	}
}

func TestUDPReplyAndFloodDestination(t *testing.T) {
	var w windows
	for n := 1; n <= 25; n++ {
		i := sample("UDP", 0, 1)
		i.SrcPort, i.DstPort = new(uint16(40000+n)), new(uint16(53))
		w.observe(i)
		i.SrcIP, i.DstIP, i.SrcPort, i.DstPort = i.DstIP, i.SrcIP, i.DstPort, i.SrcPort
		checkRule(t, &w, i, "port_scan", false)
	}
	w.expire(windowUS + 1)
	if len(w.udpRequests) != 0 {
		t.Fatal("expired UDP pairs")
	}
	i := sample("UDP", 2*windowUS, 110)
	checkRule(t, &w, i, "udp_flood", false)
	i.DstIP = "198.51.100.2"
	checkRule(t, &w, i, "udp_flood", false)
	checkRule(t, &w, i, "udp_flood", true)
	i.DstIP = "198.51.100.1"
	checkRule(t, &w, i, "udp_flood", false)
}

func TestImbalance(t *testing.T) {
	for _, tc := range []struct {
		syn, ack uint32
		want     bool
	}{
		{49, 0, false}, {50, 10, true}, {50, 11, false}, {51, 0, true},
	} {
		i := sample("TCP", 0, tc.syn+tc.ack)
		i.Stats.SynCount, i.Stats.AckCount = &tc.syn, &tc.ack
		e := checkRule(t, &windows{}, i, "syn_ack_imbalance", tc.want)
		if tc.want && (*e.ACK != uint64(tc.ack) || e.Value != uint64(tc.syn)) {
			t.Fatal(e)
		}
	}
	for _, gap := range []int64{windowUS, windowUS + 1} {
		var w windows
		checkRule(t, &w, sample("TCP", 0, 49), "syn_ack_imbalance", false)
		checkRule(t, &w, sample("TCP", gap, 1), "syn_ack_imbalance", gap == windowUS)
	}
	i := sample("TCP", 0, 51)
	i.Stats.SynCount, i.Stats.SynAckCount, i.Stats.AckCount = new(uint32), new(uint32(51)), new(uint32(51))
	if _, matches := (&windows{}).observe(i); len(matches) != 0 {
		t.Fatal(matches)
	}
}

func TestDistinctTargets(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		limit int
	}{{"horizontal_scan", 20}, {"multi_target_scan", 30}} {
		for _, gap := range []int64{windowUS, windowUS + 1} {
			var w windows
			i := sample("UDP", 0, 1)
			for n := 1; n <= tc.limit; n++ {
				i.DstIP = fmt.Sprintf("198.51.100.%d", n)
				if tc.rule == "multi_target_scan" {
					i.DstPort = new(uint16(n))
				}
				checkRule(t, &w, i, tc.rule, false)
				checkRule(t, &w, i, tc.rule, false)
			}
			i.FirstSeen, i.DstIP = gap, "198.51.100.254"
			e := checkRule(t, &w, i, tc.rule, gap == windowUS)
			if gap == windowUS && e.Value != uint64(tc.limit+1) {
				t.Fatal(e)
			}
			checkRule(t, &w, i, tc.rule, false)
		}
	}
	var w windows
	for n := 1; n <= 21; n++ {
		i := sample("TCP", 0, 1)
		i.DstIP = fmt.Sprintf("198.51.100.%d", n)
		i.DstPort = new(uint16(80 + n%2))
		checkRule(t, &w, i, "horizontal_scan", false)
	}
}

func TestIntervalRules(t *testing.T) {
	for _, size := range []uint32{999, 1000, 1001} {
		i := sample("ICMP", 0, 2)
		i.Stats.PayloadMax = &size
		checkRule(t, &windows{}, i, "large_icmp", size > 1000)
	}
	for _, flags := range [][3]uint32{{}, {1, 0, 0}, {0, 1, 0}, {0, 0, 1}, {1, 1, 1}} {
		i := sample("TCP", 0, 4)
		i.Stats.SynCount = new(uint32)
		i.Stats.NullFlagCount, i.Stats.FinOnlyCount, i.Stats.XmasFlagCount = &flags[0], &flags[1], &flags[2]
		e := checkRule(t, &windows{}, i, "tcp_flag_anomaly", flags != [3]uint32{})
		if [3]uint32{e.Null, e.FIN, e.Xmas} != flags {
			t.Fatal(e)
		}
	}
}

func TestContextAndExpiration(t *testing.T) {
	var w windows
	for n := 1; n <= 100; n++ {
		i := sample("UDP", 0, 4)
		i.SrcIP = fmt.Sprintf("192.0.2.%d", n)
		stats, matches := w.observe(i)
		if stats.SourcePackets != 4 || stats.TargetSources != n || stats.ServiceSources != n ||
			stats.ServicePackets != uint64(4*n) || len(matches) != 0 {
			t.Fatal(stats, matches)
		}
	}
	i := sample("TCP", 0, 1)
	got, _ := w.observe(i)
	if got.TargetPackets != 401 || got.ServicePackets != 1 || got.SourcePorts != 1 || got.SourcePackets != 5 {
		t.Fatal(got)
	}
	i.DstPort = new(uint16(80))
	i.FirstSeen = 1
	got, _ = w.observe(i)
	if got.ServiceSources != 1 || got.ServicePackets != 1 || got.TargetSources != 100 || got.SourcePorts != 2 {
		t.Fatal(got)
	}
	i.FirstSeen = windowUS + 1
	got, _ = w.observe(i)
	if got.TargetSources != 1 || got.SourcePorts != 1 || got.SourceHosts != 1 || got.SourcePackets != 2 || len(w.byService) != 1 {
		t.Fatal(got)
	}
	w.expire(2*windowUS + 2)
	if len(w.active)+len(w.bySource)+len(w.byTarget)+len(w.byService)+w.short != 0 {
		t.Fatal("stale window state")
	}
}

func TestObservationLimitIsShared(t *testing.T) {
	a := newAnalyzer("local", io.Discard)
	a.runs[runKey{"other", "run"}] = &run{updated: time.Now(), windows: windows{active: make([]observation, maxObservations)}}
	b := example(t, 1)
	sendBatch(t, a, b, 503)
	if len(a.runs) != 1 || len(a.seen) != 0 || a.stats.Intervals != 0 {
		t.Fatal("capacity changed rule state")
	}
	a.cleanup(time.Now().Add(retention + time.Minute))
	sendBatch(t, a, b, 202)
}

func TestEstablishedTCPDiscountKeepsModelContext(t *testing.T) {
	var w windows
	for n := range 35 {
		i := sample("TCP", int64(n*2), 1)
		i.SrcPort = new(uint16(40000 + n))
		i.DstIP = fmt.Sprintf("198.51.100.%d", n+1)
		stats, hits := w.observe(i)
		if len(hits) != 0 || stats.SourceHosts != n+1 || stats.SourcePorts != 1 {
			t.Fatalf("unexpected rules or changed model context: %+v %+v", hits, stats)
		}
		i.FirstSeen++
		i.Stats = measurements(1)
		i.Stats.AckCount = new(uint32(1))
		i.Stats.PayloadBytes = new(uint32(32))
		if n%2 == 0 {
			i.SrcIP, i.DstIP = i.DstIP, i.SrcIP
			i.SrcPort, i.DstPort = i.DstPort, i.SrcPort
		}
		w.observe(i)
	}
	s := w.bySource["192.0.2.1"]
	if len(s.hosts) != 0 || len(s.perPort[443].hosts) != 0 || len(w.pendingTCP) != 0 {
		t.Fatal("answered observations remained in host counts")
	}
	for n := range 21 {
		i := sample("TCP", int64(100+n), 1)
		i.SrcPort = new(uint16(50000 + n))
		i.DstIP = fmt.Sprintf("203.0.113.%d", n+1)
		checkRule(t, &w, i, "horizontal_scan", n == 20)
	}
	w.expire(windowUS + 1000)
	if len(w.pendingTCP) != 0 || len(s.hosts) != 0 || len(s.perPort) != 0 || len(w.bySource) != 0 {
		t.Fatal("scan state outlived its window")
	}
}

func TestSynFloodDiscountTracksOnlyRecentSYNs(t *testing.T) {
	var w windows
	i := sample("TCP", 0, 30)
	i.SrcPort = new(uint16(40000))
	w.observe(i)
	i.FirstSeen = secondUS + 1
	w.observe(i)
	response := sample("TCP", i.FirstSeen+1, 1)
	response.SrcIP, response.DstIP = i.DstIP, i.SrcIP
	response.SrcPort, response.DstPort = i.DstPort, i.SrcPort
	response.Stats.SynCount = nil
	response.Stats.AckCount = new(uint32(1))
	response.Stats.PayloadBytes = new(uint32(20))
	w.observe(response)
	s := w.bySource[i.SrcIP]
	if s.syn != 60 || s.syn1 != 30 || s.answered1 != 30 {
		t.Fatalf("wrong SYN counters: %+v", s)
	}
	i.FirstSeen += 2
	checkRule(t, &w, i, "syn_flood", false)
	i.FirstSeen++
	if proof := checkRule(t, &w, i, "syn_flood", true); proof.Value != 60 {
		t.Fatal(proof)
	}
	w.expire(2*secondUS + 2)
	if s.answered1 != 0 || s.syn1 != 60 {
		t.Fatal("late ACK affected a new attempt on the same socket")
	}
}

func TestSynFloodNeedsConfirmedData(t *testing.T) {
	for _, mode := range []string{"normal", "partial", "reset", "ack only", "no port", "client only"} {
		var w windows
		for n := range 51 {
			i := sample("TCP", int64(n), 2)
			i.SrcPort = new(uint16(40000 + n))
			i.Stats.SynCount = new(uint32(1))
			i.Stats.AckCount = new(uint32(1))
			i.Stats.PayloadBytes = new(uint32(12))
			switch mode {
			case "partial":
				i.Partial = true
			case "reset":
				i.Stats.RstCount = new(uint32(1))
			case "no port":
				i.SrcPort = nil
			}
			checkRule(t, &w, i, "syn_flood", n == 50 && mode != "normal")
			if mode != "client only" {
				i.SrcIP, i.DstIP = i.DstIP, i.SrcIP
				i.SrcPort, i.DstPort = i.DstPort, i.SrcPort
				i.Stats.SynCount = nil
				if mode == "ack only" {
					i.Stats.PayloadBytes = nil
				}
				w.observe(i)
			}
		}
		w.expire(secondUS + 51)
		if len(w.pendingSYN) != 0 {
			t.Fatal("unanswered SYN survived expiry")
		}
	}
}

func TestSynWithResetStillCountsAfterPeerData(t *testing.T) {
	var w windows
	i := sample("TCP", 0, 51)
	i.SrcPort = new(uint16(40000))
	i.Stats.SynCount = new(uint32(50))
	i.Stats.RstCount = new(uint32(1))
	w.observe(i)
	reply := sample("TCP", 1, 1)
	reply.SrcIP, reply.DstIP = i.DstIP, i.SrcIP
	reply.SrcPort, reply.DstPort = i.DstPort, i.SrcPort
	reply.Stats = measurements(1)
	reply.Stats.AckCount = new(uint32(1))
	reply.Stats.PayloadBytes = new(uint32(10))
	w.observe(reply)
	proof := checkRule(t, &w, sample("TCP", 2, 1), "syn_flood", true)
	if proof.Value != 51 {
		t.Fatal(proof)
	}
	w.expire(secondUS + 3)
	if s := w.bySource[i.SrcIP]; s.syn1 != 0 || s.answered1 != 0 {
		t.Fatal("reset affected the next window")
	}
}

func TestUDPFloodTracksBothDirectionsAndExpiry(t *testing.T) {
	var w windows
	i := sample("UDP", 0, 120)
	i.SrcPort = new(uint16(40000))
	reply := sample("UDP", 1, 30)
	reply.SrcIP, reply.DstIP = i.DstIP, i.SrcIP
	reply.SrcPort, reply.DstPort = i.DstPort, i.SrcPort
	w.observe(i)
	w.observe(reply)
	i.FirstSeen = 2
	checkRule(t, &w, i, "udp_flood", false)
	s, r := w.bySource[i.SrcIP], w.bySource[i.DstIP]
	if s.matched[i.DstIP] != 60 || r.matched[i.SrcIP] != 30 || s.packets != 240 {
		t.Fatal("bad matched volume or lost ML input")
	}
	i.FirstSeen = secondUS + 1
	checkRule(t, &w, i, "udp_flood", false)
	i.FirstSeen++
	if proof := checkRule(t, &w, i, "udp_flood", true); proof.Value != 360 {
		t.Fatal(proof)
	}
	w.expire(i.FirstSeen + secondUS + 1)
	if len(w.udpVolume)+len(s.matched)+len(r.matched)+len(s.udp)+len(r.udp) != 0 {
		t.Fatal("one-second UDP state leaked")
	}
}

func TestUDPFloodDoesNotDiscountUnrelatedOrPartialReplies(t *testing.T) {
	for _, mode := range []string{"balanced", "other port", "partial", "no port", "one reply"} {
		var w windows
		i := sample("UDP", 1, 203)
		i.SrcPort = new(uint16(40000))
		reply := sample("UDP", 0, 150)
		reply.SrcIP, reply.DstIP = i.DstIP, i.SrcIP
		reply.SrcPort, reply.DstPort = i.DstPort, i.SrcPort
		switch mode {
		case "other port":
			reply.DstPort = new(uint16(40001))
		case "partial":
			reply.Partial = true
		case "no port":
			reply.SrcPort = nil
		case "one reply":
			reply.Stats = measurements(1)
		}
		w.observe(reply)
		proof := checkRule(t, &w, i, "udp_flood", mode != "balanced")
		if mode == "one reply" && proof.Value != 201 {
			t.Fatal(proof)
		}
	}
}

func TestTCPDiscountNeedsDataOnSameTuple(t *testing.T) {
	var w windows
	i := sample("TCP", 0, 1)
	i.SrcPort = new(uint16(50000))
	w.observe(i)
	i.FirstSeen++
	w.observe(i)
	s := w.bySource[i.SrcIP]
	response := i
	response.Stats = measurements(1)
	response.Stats.AckCount = new(uint32(1))
	w.observe(response)
	response.Stats.PayloadBytes = new(uint32(12))
	response.SrcPort = new(uint16(50001))
	w.observe(response)
	response.SrcPort = i.SrcPort
	response.Partial = true
	w.observe(response)
	response.Partial = false
	response.Stats.RstCount = new(uint32(1))
	w.observe(response)
	if s.hosts[i.DstIP] != 2 {
		t.Fatal("unconfirmed connections were discounted")
	}
	response.Stats.RstCount = nil
	response.FirstSeen = windowUS + 1
	w.observe(response)
	if len(s.hosts) != 0 || len(w.pendingTCP) != 0 {
		t.Fatal("did not discount just the unexpired retry")
	}
	i.FirstSeen = response.FirstSeen
	w.observe(i)
	w.expire(windowUS + 2)
	if len(w.pendingTCP) != 1 || s.hosts[i.DstIP] != 1 {
		t.Fatal("expired retry affected a reused socket")
	}
}

func TestTCPExchangeStillCountsForVerticalScansAndAbnormalFlags(t *testing.T) {
	var w windows
	for n := range 21 {
		i := sample("TCP", int64(n), 2)
		i.Stats.SynCount = new(uint32(1))
		i.Stats.AckCount = new(uint32(1))
		i.Stats.PayloadBytes = new(uint32(12))
		i.SrcPort = new(uint16(50000))
		i.DstPort = new(uint16(100 + n))
		if n == 0 {
			i.Stats.NullFlagCount = new(uint32(1))
		}
		checkRule(t, &w, i, "port_scan", n == 20)
		if w.bySource[i.SrcIP].hosts[i.DstIP] != 1 {
			t.Fatal("lost abnormal flag or retained a completed SYN")
		}
	}
}
