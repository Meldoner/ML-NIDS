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
	if w.bySource["192.0.2.1"].udp1 != 154 {
		t.Fatal("wrong one-second total")
	}
	w = windows{}
	for n := range 3 {
		i := sample("UDP", int64(n)*100_000, 67)
		i.DstPort = new(uint16(80 + n))
		checkRule(t, &w, i, "udp_flood", n == 2)
	}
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
