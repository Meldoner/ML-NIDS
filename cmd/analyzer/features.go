package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	modelFeatureVersion = 2
	modelIntervalUS     = 100_000
)

type socketPair struct {
	client, server string
	src, dst       uint16
}

func (o observation) pair() socketPair {
	return socketPair{o.src, o.dst, o.srcPort, o.port}
}

func (o observation) reverse() socketPair {
	return socketPair{o.dst, o.src, o.port, o.srcPort}
}

// One SYN followed by FIN/RST in either direction within one second.
// An interval does not preserve flag order. Use its last packet as an upper
// bound, and never treat a single SYN+FIN packet as a completed exchange.
func (w *windows) shortConnection(o observation, i traffic.Interval) *serviceKey {
	if i.Partial {
		return nil
	}
	key := o.pair()
	if o.syn > 0 {
		if _, ok := w.opened[key]; !ok {
			w.opened[key] = o.at
		}
	}
	if i.Stats.GetFinCount() == 0 && i.Stats.GetRstCount() == 0 {
		return nil
	}
	start, ok := w.opened[key]
	if !ok {
		key = o.reverse()
		start, ok = w.opened[key]
	}
	if !ok {
		return nil
	}
	delete(w.opened, key)
	if i.LastSeen-start > secondUS || (start == o.at && o.syn > 0 && o.packets == 1) {
		return nil
	}
	service := serviceKey{key.server, "TCP", key.dst}
	w.closed[service]++
	return &service
}

// Input was validated as part of the batch. Snapshot immediately after
// observe, before the next flow (even one from this same batch) is visible.
func (w *windows) appendInput(req *nids.PredictBatchRequest, i traffic.Interval, ctx windowStats) {
	if i.Partial || i.Start < w.readyAt {
		return
	}
	input := i.ValidatedInput()
	var rate float64
	if i.Protocol == "TCP" {
		rate = float64(w.closed[serviceKey{i.DstIP, i.Protocol, *i.DstPort}]) / (windowUS / secondUS)
	}
	input.Window = &nids.WindowFeatures{
		SourceHosts: new(uint32(ctx.SourceHosts)), SourcePorts: new(uint32(ctx.SourcePorts)),
		ServiceShortTcpPerSec: &rate, TargetPackets: &ctx.TargetPackets,
	}
	req.Intervals = append(req.Intervals, input)
}

// Read the agent's NDJSON with no listener, credentials, or persistent state.
// The same accept path handles ordering, duplicate batches and rule windows.
func exportBatches(in io.Reader, out io.Writer, training, includeRules, includeConfirmation bool) error {
	a := newAnalyzer("", io.Discard)
	if includeConfirmation {
		a.answeredIDs = []string{}
	}
	var matches map[string][]string
	if includeRules {
		matches = make(map[string][]string)
		a.save = func(events []episode) error {
			for _, e := range events {
				for _, id := range e.IntervalIDs {
					matches[id] = append(matches[id], e.Rule)
				}
			}
			return nil
		}
	}
	var result *nids.PredictBatchRequest
	a.onInputs = func(r *nids.PredictBatchRequest) { result = r }
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, traffic.MaxBatchBytes+1)
	format := protojson.MarshalOptions{UseProtoNames: true}
	for line := 1; scanner.Scan(); line++ {
		var b traffic.Batch
		d := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(&b); err != nil || d.Decode(new(any)) != io.EOF {
			return fmt.Errorf("line %d: invalid batch JSON", line)
		}
		if err := b.Validate(); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		result = nil
		now := time.Now()
		if training {
			// A fast replay may cover hours in seconds. Expire receipts in capture time.
			now = time.UnixMicro(b.Intervals[0].FirstSeen)
		}
		if _, status := a.accept(b, now); status != 202 {
			return fmt.Errorf("line %d: batch rejected (%d)", line, status)
		}
		if training {
			// Keep the default two-line export. Evaluation also needs rules during warm-up.
			if _, err := fmt.Fprintf(out, "%s\n", scanner.Bytes()); err != nil {
				return err
			}
			if includeRules {
				if err := json.NewEncoder(out).Encode(matches); err != nil {
					return err
				}
				clear(matches)
			}
			if includeConfirmation {
				if err := json.NewEncoder(out).Encode(a.answeredIDs); err != nil {
					return err
				}
				a.answeredIDs = a.answeredIDs[:0]
			}
			if result == nil {
				if _, err := io.WriteString(out, "null\n"); err != nil {
					return err
				}
			}
		}
		if result == nil {
			continue
		}
		data, err := format.Marshal(result)
		if err != nil {
			return err
		}
		if _, err := out.Write(append(data, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}
