package main

import (
	"encoding/csv"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Limit the assertion to this rule even when the interval also triggers another one.
func portCount(w *windows, i traffic.Interval) int {
	i.Protocol = "TCP"
	if i.Stats.FlowFeatures == nil {
		i.Stats = sample("TCP", 0, 1).Stats
	}
	_, matches := w.observe(i)
	for _, m := range matches {
		if m.rule == "port_scan" {
			return int(m.proof.Value)
		}
	}
	return 0
}

func TestPythonFixtures(t *testing.T) {
	f, err := os.Open("../../tests/fixtures/port_scan.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var s windows
	for j, row := range rows[1:] {
		// Preserve the coursework's processing order for this rule-only test.
		if j%21 == 0 {
			s = windows{}
		}
		stamp, err := strconv.ParseFloat(row[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.ParseUint(row[5], 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		i := traffic.Interval{FirstSeen: int64(math.Round(stamp * 1e6)), SrcIP: row[2], DstIP: row[3], DstPort: new(uint16(port))}
		i.Stats = measurements(1)
		if row[8] == "1" {
			i.Stats.SynCount = new(uint32(1))
		}
		got := portCount(&s, i)
		// The second fixture contains replies, which triggered the MVP rule.
		if j == 20 && got != 21 || j != 20 && got != 0 {
			t.Fatalf("%s row %d: %d", row[0], j, got)
		}
	}
}

func TestScanBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		gap  int64
		want int
	}{
		{"at inclusive limit", windowUS, 21}, {"one microsecond outside", windowUS + 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s windows
			i := traffic.Interval{SrcIP: "192.0.2.1"}
			for port := 1; port <= 20; port++ {
				i.DstPort = new(uint16(port))
				if portCount(&s, i) != 0 || portCount(&s, i) != 0 {
					t.Fatal("triggered at or below 20 ports")
				}
			}
			i.FirstSeen = tc.gap
			i.DstPort = new(uint16(21))
			if n := portCount(&s, i); n != tc.want {
				t.Fatalf("got %d, want %d", n, tc.want)
			}
			i.DstPort = new(uint16(22))
			if portCount(&s, i) != 0 {
				t.Fatal("repeated within cooldown")
			}
			i.FirstSeen += windowUS + 1
			i.SrcIP = "192.0.2.2"
			portCount(&s, i)
			if len(s.bySource) != 1 || len(s.active) != 1 {
				t.Fatal("state not expired")
			}
		})
	}
}

func TestTwoTargets(t *testing.T) {
	var original windows
	byTarget := map[string]*windows{"192.0.2.2": {}, "192.0.2.3": {}}
	for port := 1; port <= 21; port++ {
		i := traffic.Interval{FirstSeen: int64(port), SrcIP: "192.0.2.1", DstIP: "192.0.2.2", DstPort: new(uint16(port))}
		if port > 11 {
			i.DstIP = "192.0.2.3"
		}
		if got := portCount(&original, i); (got == 21) != (port == 21) {
			t.Fatalf("port %d: got %d", port, got)
		}
		if portCount(byTarget[i.DstIP], i) != 0 {
			t.Fatal("grouping by target should not trigger")
		}
	}
}
