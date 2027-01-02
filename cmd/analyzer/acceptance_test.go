package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Only identifiers and timestamps from already validated agent rows are exported.
type candidateFlow traffic.Interval

// The offline export omits negative rows, except rule hits. Every possible
// confirmation tick is present. No label reaches the detector or signal key.
type candidate struct {
	Batch, Label, Predicted string
	Flow                    candidateFlow
	Rules                   []string
	Isolation, Light        float64
	Immediate, Eligible     bool
	PriorSYNsAnswered       bool `json:"prior_syns_answered"`
}

type eventHits struct {
	Rules     map[string]int   `json:"rules"`
	Isolation int              `json:"isolation"`
	Light     int              `json:"light"`
	Peak      float64          `json:"peak"`
	Predicted string           `json:"predicted"`
	First     map[string]int64 `json:"first_us"`
	FirstRule map[string]int64 `json:"first_rule_us,omitempty"`
}

type falseCard struct {
	First     int64  `json:"first_us"`
	Rule      string `json:"rule"`
	Predicted string `json:"predicted"`
	Isolation bool   `json:"isolation"`
}

type background struct {
	state   run
	Cards   map[string]falseCard `json:"cards"`
	Signals int                  `json:"signals"`
}

func (s *background) save(e *episode) {
	card := s.Cards[e.ID]
	if card.First == 0 {
		card.First = e.FirstSeen
	}
	card.Rule = e.Rule
	if a := e.Assessments["lightgbm"]; a.Triggered {
		card.Predicted = a.PredictedClass
	}
	card.Isolation = e.Assessments["isolation_forest"].Triggered
	s.Cards[e.ID] = card
}

// Apply the regular grouping even for R alone to isolate detector changes.
// Within one exported batch all rule publications precede model replies.
func (s *background) apply(mode string, rows []candidate) {
	if s.Cards == nil {
		s.Cards = map[string]falseCard{}
	}
	inputs := make([]mlRow, len(rows))
	for j, c := range rows {
		b := traffic.Batch{SensorID: "test", RunID: "offline", BatchID: c.Batch}
		i := traffic.Interval(c.Flow)
		row := mlRow{flow: i}
		if c.Eligible {
			row.group = s.state.group(i, false)
			row.scan = s.state.group(i, true)
		}
		if strings.Contains(mode, "R") {
			for _, name := range c.Rules {
				s.Signals++
				e := newEpisode(b, i, windowStats{}, finding{rule: name}, c.Flow.FirstSeen)
				if !c.Eligible {
					s.save(&e)
					continue
				}
				card, fresh := row.target(name).rule(e)
				row.rules = append(row.rules, card)
				if fresh {
					s.save(card)
				}
			}
		}
		inputs[j] = row
	}
	for j, c := range rows {
		isolation := strings.Contains(mode, "I") && c.Isolation > 0
		light := strings.Contains(mode, "L") && c.Light > 0
		if !isolation && !light {
			continue
		}
		res := &nids.IntervalResult{IsolationForest: &nids.ModelResult{}, Lightgbm: &nids.ModelResult{}}
		if isolation {
			s.Signals++
			res.IsolationForest.Score = &c.Isolation
			res.IsolationForest.Triggered = new(true)
		}
		if light {
			s.Signals++
			res.Lightgbm.Score = &c.Light
			res.Lightgbm.PredictedClass = &c.Predicted
		}
		b := traffic.Batch{SensorID: "test", RunID: "offline", BatchID: c.Batch}
		for _, e := range inputs[j].merge(b, res, light) {
			s.save(e)
		}
	}
}

func (h *eventHits) observe(c candidate) {
	first := func(k string) {
		if h.First[k] == 0 {
			h.First[k] = c.Flow.FirstSeen
		}
	}
	for _, rule := range c.Rules {
		if h.FirstRule == nil {
			h.FirstRule = make(map[string]int64)
		}
		if _, ok := h.FirstRule[rule]; !ok {
			h.FirstRule[rule] = c.Flow.FirstSeen
		}
		h.Rules[rule]++
		first("R")
	}
	if c.Isolation > 0 {
		h.Isolation++
		first("I")
	}
	if c.Light > 0 {
		h.Light++
		first("L")
		if c.Light > h.Peak {
			h.Peak = c.Light
			h.Predicted = c.Predicted
		}
	}
}

func evaluateSignals(in io.Reader, out io.Writer) error {
	events := map[string]*eventHits{}
	modes := map[string]*background{}
	for _, mode := range []string{"R", "I", "L", "IL", "RI", "RL", "RIL"} {
		modes[mode] = &background{Cards: map[string]falseCard{}}
	}
	var confirm run
	var batch []candidate
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for mode, s := range modes {
			s.apply(mode, batch)
		}
		batch = batch[:0]
	}
	dec := json.NewDecoder(in)
	for {
		var c candidate
		err := dec.Decode(&c)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if c.Light > 0 {
			m := &nids.ModelResult{ModelVersion: "frozen", PredictedClass: &c.Predicted, Triggered: &c.Immediate, NeedsConfirmation: new(!c.Immediate)}
			if !confirm.group(traffic.Interval(c.Flow), false).lightSignal(c.Flow.Start, m, c.PriorSYNsAnswered) {
				c.Light = 0
			}
		}
		if len(c.Rules) == 0 && c.Light == 0 && c.Isolation == 0 {
			continue
		}
		if c.Label == "background" {
			if len(batch) > 0 && batch[0].Batch != c.Batch {
				flush()
			}
			batch = append(batch, c)
			continue
		}
		if events[c.Label] == nil {
			events[c.Label] = &eventHits{Rules: map[string]int{}, First: map[string]int64{}}
		}
		events[c.Label].observe(c)
	}
	flush()
	return json.NewEncoder(out).Encode(map[string]any{"hits": events, "background": modes})
}

var compareModes = flag.Bool("compare-modes", false, "group held-out signal candidates from stdin")

func TestCompareModes(t *testing.T) {
	if !*compareModes {
		t.Skip("run via ml.training.acceptance")
	}
	if err := evaluateSignals(os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}
