package main

import (
	"testing"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"google.golang.org/protobuf/proto"
)

func TestPriorSYNsNeedDataFromSameService(t *testing.T) {
	for _, mode := range []string{"answered", "expired", "ack only", "no ack", "partial", "wrong socket", "other host",
		"other service", "outstanding", "payload", "reset", "multiple packets"} {
		t.Run(mode, func(t *testing.T) {
			var w windows
			first := sample("TCP", 0, 1)
			first.SrcPort = new(uint16(40000))
			ctx, _ := w.observe(first)
			if w.priorSYNsAnswered(first, ctx) {
				t.Fatal("no history")
			}
			reply := peerPacket(first, 50000)
			reply.Stats.AckCount = new(uint32(1))
			reply.Stats.PayloadBytes = new(uint32(4))
			next := sample("TCP", secondUS, 1)
			next.SrcPort = new(uint16(40001))
			switch mode {
			case "expired":
				next.FirstSeen++
			case "ack only":
				reply.Stats.PayloadBytes = new(uint32)
			case "no ack":
				reply.Stats.AckCount = new(uint32)
			case "partial":
				reply.Partial = true
			case "wrong socket":
				reply.DstPort = new(uint16(50000))
			case "other host":
				next.DstIP = "203.0.113.1"
			case "other service":
				next.DstPort = new(uint16(80))
			case "payload":
				next.Stats.PayloadBytes = new(uint32(1))
			case "reset":
				next.Stats.RstCount = new(uint32(1))
			case "multiple packets":
				next.Stats.PacketCount = new(uint32(2))
			}
			w.observe(reply)
			if mode == "outstanding" {
				pending := sample("TCP", 100000, 1)
				pending.SrcPort = new(uint16(50100))
				w.observe(pending)
			}
			ctx, _ = w.observe(next)
			if got := w.priorSYNsAnswered(next, ctx); got != (mode == "answered") {
				t.Fatal(got)
			}
		})
	}
}

func TestConfirmationUsesHistoryAtIngest(t *testing.T) {
	a, b, saved := testML(t, 1)
	base := b.Intervals[0]
	syn := func(id string, at int64, port uint16) traffic.Interval {
		i := shift(base, at)
		i.ID, i.SrcPort, i.LastSeen = id, &port, i.FirstSeen
		f := proto.Clone(base.Stats.FlowFeatures).(*nids.FlowFeatures)
		i.Stats.FlowFeatures = f
		f.PacketCount, f.AckCount, f.PshCount = new(uint32(1)), new(uint32), new(uint32)
		f.PayloadBytes, f.PayloadMin, f.PayloadMax = new(uint32), new(uint32), new(uint32)
		f.PayloadMean, f.IatMinMs, f.IatMaxMs, f.IatMeanMs, f.IatStdMs = new(float64), new(float64), new(float64), new(float64), new(float64)
		return i
	}
	answer := shift(base, 100000)
	answer.ID = "answer"
	answer.SrcIP, answer.DstIP = base.DstIP, base.SrcIP
	answer.SrcPort, answer.DstPort = base.DstPort, base.SrcPort
	answer.Stats.FlowFeatures = proto.Clone(base.Stats.FlowFeatures).(*nids.FlowFeatures)
	answer.Stats.SynCount = new(uint32)
	b.Intervals = []traffic.Interval{syn("a", 0, *base.SrcPort), answer, syn("b", 200000, 51001)}
	sendBatch(t, a, b, 202)
	job := <-a.ml.jobs
	if job.rows[0].priorSYNsAnswered || !job.rows[2].priorSYNsAnswered {
		t.Fatal("wrong response history")
	}
	// Later traffic must not retroactively change the confirmation decision.
	b.BatchID = "later"
	b.Intervals = []traffic.Interval{syn("later", 300000, 51002)}
	sendBatch(t, a, b, 202)
	if (<-a.ml.jobs).rows[0].priorSYNsAnswered {
		t.Fatal("unanswered opening ignored")
	}
	reply := map[string]*nids.IntervalResult{}
	for _, id := range []string{"a", "b"} {
		r := mlResult(id, id == "b", false)
		r.Lightgbm.PredictedClass = new("dos")
		r.Lightgbm.NeedsConfirmation = new(true)
		r.Lightgbm.Score = new(0.9985)
		reply[id] = r
	}
	a.applyML(job, reply)
	if len(*saved) != 1 || a.ml.light.Load() != 0 || a.ml.isolation.Load() != 1 {
		t.Fatal(*saved)
	}
	scores := (*saved)[0].Assessments
	if len(scores) != 2 || !scores["isolation_forest"].Triggered || scores["lightgbm"].Triggered || scores["lightgbm"].Score != 0.9985 {
		t.Fatal(scores)
	}
}

func TestAnsweredSYNDoesNotSeedDoSConfirmation(t *testing.T) {
	var g signalGroup
	m := mlResult("1", false, false).Lightgbm
	m.PredictedClass = new("dos")
	m.NeedsConfirmation = new(true)
	if g.lightSignal(0, m, true) || g.lightSignal(100000, m, false) || g.lightSignal(200000, m, true) || !g.lightSignal(300000, m, false) {
		t.Fatal("moderate DoS confirmation")
	}
	m.PredictedClass = new("ddos")
	if g.lightSignal(400000, m, true) || !g.lightSignal(500000, m, true) {
		t.Fatal("DDoS changed")
	}
	m.PredictedClass = new("dos")
	m.Triggered, m.NeedsConfirmation = new(true), new(false)
	if !g.lightSignal(secondUS, m, true) {
		t.Fatal("immediate DoS blocked")
	}
}
