package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Only the offline comparison accepts the lossy coursework representation.
// It must never enter HTTP validation or model inference.
type mvpSummary struct {
	Timestamp float64
	Protocol  string
	SrcIP     string  `json:"src_ip"`
	DstIP     string  `json:"dst_ip"`
	SrcPort   *uint16 `json:"src_port"`
	DstPort   *uint16 `json:"dst_port"`
	TCPFlags  string  `json:"tcp_flags"`
	Packets   uint32  `json:"packet_count"`
	Syn       uint32  `json:"syn_count"`
	Ack       uint32  `json:"ack_count"`
	Payload   uint32  `json:"payload_size"`
}

func (m mvpSummary) interval() traffic.Interval {
	at := int64(math.Round(m.Timestamp * 1e6))
	flags := m.TCPFlags
	stats := traffic.Stats{FlowFeatures: &nids.FlowFeatures{
		PacketCount: &m.Packets, SynCount: &m.Syn, AckCount: &m.Ack, PayloadMax: &m.Payload,
	}, FinOnlyCount: new(uint32)}
	// MVP flags describe the entire summary, not individual packets.
	switch {
	case flags == "":
		stats.NullFlagCount = new(uint32(1))
	case flags == "F":
		*stats.FinOnlyCount = 1
	case strings.Contains(flags, "F") && strings.Contains(flags, "P") && strings.Contains(flags, "U") && !strings.ContainsAny(flags, "SAR"):
		stats.XmasFlagCount = new(uint32(1))
	}
	return traffic.Interval{
		Start: at, End: at, FirstSeen: at, LastSeen: at, Partial: true, Stats: stats,
		Protocol: m.Protocol, SrcIP: m.SrcIP, DstIP: m.DstIP, SrcPort: m.SrcPort, DstPort: m.DstPort,
	}
}

func TestMVPProjection(t *testing.T) {
	for flags, anomaly := range map[string]bool{"": true, "F": true, "UPF": true, "AFPU": false, "S": false} {
		i := mvpSummary{Timestamp: 1499449928.747620, Protocol: "TCP", Packets: 2, Syn: 1, Ack: 1, TCPFlags: flags}.interval()
		w := new(windows)
		_, hits := w.observe(i)
		if i.FirstSeen != 1499449928747620 || w.bySource[""].syn != 1 || w.bySource[""].ack != 1 || (len(hits) == 1) != anomaly {
			t.Fatalf("flags %q: %+v, %+v", flags, i, hits)
		}
	}
}

var compareMVP = flag.Bool("compare-mvp", false, "read the offline rules benchmark from stdin")

func TestCompareMVP(t *testing.T) {
	if !*compareMVP {
		t.Skip("run via scripts.benchmark_rules")
	}
	var input [][]mvpSummary
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal(err)
	}
	samples := make([][]traffic.Interval, len(input))
	for n, rows := range input {
		for _, row := range rows {
			samples[n] = append(samples[n], row.interval())
		}
	}
	// Collect identities outside the timed pass. The sample and index
	// also pin the time, endpoints, protocol and both ports.
	hits := make([][4]any, 0)
	for n, rows := range samples {
		var w windows
		for j, i := range rows {
			_, alerts := w.observe(i)
			for _, a := range alerts {
				hits = append(hits, [4]any{n, j, a.rule, a.severity})
			}
		}
	}
	usage := func() syscall.Rusage {
		var r syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	runtime.GC()
	before := usage()
	start := time.Now()
	count := 0
	for _, rows := range samples {
		var w windows
		for _, i := range rows {
			_, a := w.observe(i)
			count += len(a)
		}
	}
	elapsed := time.Since(start)
	after := usage()
	if count != len(hits) {
		t.Fatal("inconsistent alert count")
	}
	// Unlike ru_maxrss, VmHWM excludes the launching process before exec.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	_, peak, _ := strings.Cut(string(status), "VmHWM:")
	var rss int64
	if _, err := fmt.Sscan(peak, &rss); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"version": runtime.Version(), "wall_ns": elapsed.Nanoseconds(),
		"cpu_ns":       after.Utime.Nano() + after.Stime.Nano() - before.Utime.Nano() - before.Stime.Nano(),
		"peak_rss_kib": rss, "hits": hits,
	}); err != nil {
		t.Fatal(err)
	}
}
