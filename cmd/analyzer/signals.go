package main

import (
	"maps"
	"slices"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type direction struct {
	serviceKey
	src     string
	hasPort bool
}

// A group belongs to one sensor/run and one fixed 5 s UTC bucket. Outstanding
// requests retain their original group even after the live window advances.
type signalGroup struct {
	cards     map[string]*episode
	firstTick map[string]int64
	version   string
}

func (s *run) group(i traffic.Interval, scan bool) *signalGroup {
	slot := i.Start / windowUS
	if s.groups == nil || s.slot != slot {
		s.slot = slot
		s.groups = make(map[direction]*signalGroup)
	}
	key := direction{src: i.SrcIP, serviceKey: serviceKey{dst: i.DstIP, protocol: i.Protocol}}
	if i.DstPort != nil && !scan {
		key.port = *i.DstPort
		key.hasPort = true
	}
	g := s.groups[key]
	if g == nil {
		g = &signalGroup{}
		s.groups[key] = g
	}
	return g
}

// Vertical scans span destination ports. Confirmation still uses the exact service.
func (row mlRow) target(kind string) *signalGroup {
	if kind == "port_scan" {
		return row.scan
	}
	return row.group
}

func family(kind string) string {
	switch kind {
	case "dos", "ddos", "syn_flood", "icmp_flood", "udp_flood", "distributed_udp_flood", "slow_tcp":
		return "flood"
	}
	return kind
}

// An unclassified signal can enrich a sole card. Never guess between two events.
func (g *signalGroup) card(kind string, seed episode) *episode {
	if g.cards == nil {
		g.cards = make(map[string]*episode)
	}
	key := family(kind)
	if e := g.cards[key]; e != nil {
		return e
	}
	if len(g.cards) == 1 {
		if key == "" {
			for _, e := range g.cards {
				return e
			}
		}
		if unknown := g.cards[""]; unknown != nil {
			delete(g.cards, "")
			g.cards[key] = unknown
			return unknown
		}
	}
	// Rule and ML can win the race in either order, including on replay.
	port := seed.DstPort
	if key == "port_scan" {
		port = nil
	}
	seed.ID = stableID(seed.SensorID, seed.RunID, seed.SrcIP, seed.DstIP, seed.Evidence.Protocol, port, seed.FirstSeen/windowUS, key)
	g.cards[key] = &seed
	return &seed
}

// Prefer evidence from multiple senders or repeated slow writes over a
// single sender's rate. Keep the same public card, including a prior ML hit.
func (g *signalGroup) rule(event episode) (*episode, bool) {
	e := g.card(event.Rule, event)
	upgrade := (e.Rule == "udp_flood" && event.Rule == "distributed_udp_flood") ||
		(e.Rule == "syn_flood" && event.Rule == "slow_tcp")
	if e.Rule != "" && e.SignalRevision > 0 && !upgrade {
		return e, false
	}
	event.ID, event.Assessments = e.ID, e.Assessments
	event.pendingML = e.pendingML
	event.ReviewStatus = e.ReviewStatus
	event.DetectedAt = min(event.DetectedAt, e.DetectedAt)
	event.SignalRevision = e.SignalRevision + 1
	if len(e.Assessments) > 0 {
		event.MLStatus = e.MLStatus
	}
	*e = event
	e.linkIntervals()
	return e, true
}

// Only the first qualifying tick of each class is needed within the current second.
// A retry or two flows in the same 100 ms tick cannot confirm each other.
func (g *signalGroup) lightSignal(tick int64, m *nids.ModelResult, priorSYNsAnswered bool) bool {
	if !m.GetTriggered() && !m.GetNeedsConfirmation() {
		return false
	}
	if g.version != m.ModelVersion || g.firstTick == nil {
		g.version, g.firstTick = m.ModelVersion, make(map[string]int64)
	}
	kind := m.GetPredictedClass()
	// A lone SYN after successful exchanges cannot confirm a moderate DoS
	// prediction or serve as its first tick. Immediate signals still qualify.
	if priorSYNsAnswered && kind == "dos" && m.GetNeedsConfirmation() {
		return false
	}
	first, ok := g.firstTick[kind]
	if !ok || first/secondUS != tick/secondUS {
		g.firstTick[kind] = tick
		return m.GetTriggered()
	}
	return m.GetTriggered() || tick > first
}

func (row mlRow) merge(b traffic.Batch, r *nids.IntervalResult, light bool) []*episode {
	targets := row.rules
	if r != nil && len(targets) == 0 && (light || r.IsolationForest.GetTriggered()) {
		kind := ""
		if light {
			kind = r.Lightgbm.GetPredictedClass()
		}
		seed := newEpisode(b, row.flow, row.stats, finding{severity: "medium"}, time.Now().UnixMicro())
		targets = []*episode{row.target(kind).card(kind, seed)}
	}
	var changed []*episode
	for _, e := range targets {
		updated := e.MLStatus == "pending" && e.pendingML == 0
		if r != nil {
			isolation := e.keep(b, row.flow, r, "isolation_forest", r.IsolationForest, r.IsolationForest.GetTriggered())
			classified := e.keep(b, row.flow, r, "lightgbm", r.Lightgbm, light)
			updated = updated || isolation || classified
		}
		if updated {
			e.MLStatus = [...]string{"unavailable", "partial", "ready"}[len(e.Assessments)]
			e.SignalRevision++
			e.linkIntervals()
			changed = append(changed, e)
		}
	}
	return changed
}

// Keep one representative interval per model. Never replace a positive with a
// negative, even when the latter has a higher unconfirmed score.
func (e *episode) keep(b traffic.Batch, i traffic.Interval, r *nids.IntervalResult, name string, m *nids.ModelResult, triggered bool) bool {
	if m.Score == nil {
		return false
	}
	prev, ok := e.Assessments[name]
	if ok && ((prev.Triggered && !triggered) || (prev.Triggered == triggered && prev.Score >= *m.Score)) {
		return false
	}
	e.Assessments = maps.Clone(e.Assessments)
	if e.Assessments == nil {
		e.Assessments = make(map[string]assessment)
	}
	e.Assessments[name] = assessment{
		ID: stableID(e.ID, b.BatchID, i.ID, modelFeatureVersion, name, m.ModelVersion), EpisodeID: e.ID,
		SensorID: b.SensorID, RunID: b.RunID, BatchID: b.BatchID, IntervalID: i.ID, FeatureVersion: modelFeatureVersion,
		Model: name, Version: m.ModelVersion, Score: *m.Score, Triggered: triggered, PredictedClass: m.GetPredictedClass(),
		Confirmed: triggered && m.GetNeedsConfirmation(), Deviations: r.Deviations,
	}
	return true
}

func (e *episode) linkIntervals() {
	ids := []string{e.IntervalIDs[0]}
	for _, name := range []string{"isolation_forest", "lightgbm"} {
		if m, ok := e.Assessments[name]; ok && !slices.Contains(ids, m.IntervalID) {
			ids = append(ids, m.IntervalID)
		}
	}
	e.IntervalIDs = ids
}
