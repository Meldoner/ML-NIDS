package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"github.com/gopacket/gopacket"
)

// A window of 65536 IPv4 packets fits the uint32 payload counter even for
// maximum-length datagrams. Never silently wrap it or buffer an entire trace.
const maxWindowPackets = 65536
const maxTimeUS = 1<<53 - 1

type report struct {
	traffic.Delivery
	Frames         int64 `json:"frames"`
	NonIPv4        int64 `json:"non_ipv4"`
	Malformed      int64 `json:"malformed"`
	HeaderOnly     int64 `json:"header_only,omitempty"`
	Fragments      int64 `json:"fragments"`
	Late           int64 `json:"late"`
	Overflow       int64 `json:"overflow"`
	KernelDrops    int64 `json:"kernel_drops"`
	Packets        int64 `json:"packets"`
	PayloadBytes   int64 `json:"payload_bytes"`
	Windows        int64 `json:"windows"`
	Intervals      int64 `json:"intervals"`
	Partial        int64 `json:"partial_intervals"`
	Batches        int64 `json:"batches"`
	FrameEnteredUS int64 `json:"frame_entered_us,omitempty"`
	Interrupted    bool  `json:"interrupted"`
}

type stream struct {
	pulse           func(time.Time)
	trace           *bufio.Writer
	traceAt         int64
	fromUS, untilUS int64
	width, period   int64 // microseconds of observation time
	batchSize       int
	batch           traffic.Batch
	write           func(*traffic.Batch) error
	report          report

	start, end, due int64
	partial         bool
	packets         []packet
}

func newStream(c config, w io.Writer) *stream {
	encoder := json.NewEncoder(w)
	return &stream{
		traceAt: c.traceAt, fromUS: c.fromUS, untilUS: c.untilUS,
		width: int64(c.windowMS) * 1000, period: int64(c.batchSeconds * 1e6), batchSize: c.batchSize,
		write: func(b *traffic.Batch) error { return encoder.Encode(b) },
		batch: traffic.Batch{SensorID: c.sensor, RunID: c.run, Version: traffic.FeatureVersion},
	}
}

// Measure only large batches. The envelope (two escaped 128-character IDs)
// and each agent-generated row (IPv4, decimal ID and fixed numeric fields)
// each fit in 2 KiB, including delimiters.
const smallBatchRows = traffic.MaxBatchBytes/2048 - 1

func batchPrefix(b traffic.Batch, limit int) (int, error) {
	rows := b.Intervals
	b.Intervals = rows[:0]
	header, err := json.Marshal(b)
	if err != nil {
		return 0, err
	}
	// Each Encode adds a newline, the same size as a comma except after the last row.
	left := limit - len(header) + 1
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for j := range rows {
		buf.Reset()
		if err := enc.Encode(&rows[j]); err != nil {
			return 0, err
		}
		left -= buf.Len()
		if left < 0 {
			if j == 0 {
				return 0, fmt.Errorf("interval %s exceeds batch size limit", rows[j].ID)
			}
			return j, nil
		}
	}
	return len(rows), nil
}

func (s *stream) send() error {
	rows := s.batch.Intervals
	for len(s.batch.Intervals) > 0 {
		s.batch.BatchID = strconv.FormatInt(s.report.Batches+1, 10)
		remaining := s.batch.Intervals
		if len(remaining) > smallBatchRows {
			n, err := batchPrefix(s.batch, traffic.MaxBatchBytes)
			if err != nil {
				return err
			}
			s.batch.Intervals = remaining[:n]
		}
		if err := s.write(&s.batch); err != nil {
			s.batch.Intervals = remaining // count only the unconfirmed tail
			return fmt.Errorf("write batch: %w", err)
		}
		s.report.Batches++
		s.batch.Intervals = remaining[len(s.batch.Intervals):]
	}
	clear(rows)
	s.batch.Intervals = rows[:0]
	s.due = 0
	return nil
}

// Process each window once. First appearance in capture-time order determines
// interval order, including ties. Go map iteration never assigns IDs.
func (s *stream) closeWindow() error {
	if len(s.packets) == 0 {
		return nil
	}
	if s.trace != nil {
		if _, err := fmt.Fprintln(s.trace, "window", s.end, time.Now().UnixMicro()); err != nil {
			return err
		}
	}
	byTime := func(a, b packet) int { return cmp.Compare(a.at, b.at) }
	if !slices.IsSortedFunc(s.packets, byTime) {
		slices.SortStableFunc(s.packets, byTime)
	}
	byKey := make(map[flowKey]*flow)
	var ordered []*flow
	for _, p := range s.packets {
		f := byKey[p.flowKey]
		if f == nil {
			f = &flow{flowKey: p.flowKey}
			byKey[p.flowKey] = f
			ordered = append(ordered, f)
		}
		f.add(p)
	}
	s.packets = s.packets[:0]
	s.report.Windows++
	for _, f := range ordered {
		if s.due == 0 {
			s.due = ((s.end + s.period - 1) / s.period) * s.period
		}
		s.report.Intervals++
		if s.partial {
			s.report.Partial++
		}
		id := strconv.FormatInt(s.report.Intervals, 10)
		s.batch.Intervals = append(s.batch.Intervals, f.interval(id, s.start, s.end, s.partial))
		if len(s.batch.Intervals) >= s.batchSize {
			if err := s.send(); err != nil {
				return err
			}
		}
	}
	return nil
}

// Advance over a gap in one step. If an earlier batch was due before this
// window ended it must leave before any records from this window are added.
func (s *stream) advance(at int64) error {
	if s.due != 0 && s.due < s.end && at >= s.due {
		if err := s.send(); err != nil {
			return err
		}
	}
	if at >= s.end {
		if err := s.closeWindow(); err != nil {
			return err
		}
		first := s.end == 0
		s.start = at - at%s.width
		s.end = s.start + s.width
		s.partial = first && at != s.start
	}
	if s.due != 0 && at >= s.due {
		return s.send()
	}
	return nil
}

func (s *stream) validTime(at int64) bool {
	return at >= 0 && at <= maxTimeUS-s.width
}

func (s *stream) frame(data []byte, ci gopacket.CaptureInfo) error {
	at := ci.Timestamp.UnixMicro()
	if !s.validTime(at) {
		return fmt.Errorf("missing or unsupported capture timestamp at frame %d", s.report.Frames+1)
	}
	if err := s.advance(at); err != nil {
		return err
	}
	s.report.Frames++
	if at < s.start {
		s.report.Late++
		return nil
	}
	if len(data) != ci.Length && len(data) != ci.CaptureLength {
		s.report.Malformed++
		s.partial = true
		return nil
	}
	p, err := decode(data, ci.Length)
	switch err {
	case errNonIPv4:
		s.report.NonIPv4++
		return nil
	case errFragment:
		s.report.Fragments++
		s.partial = true
		return nil
	case errMalformed:
		s.report.Malformed++
		s.partial = true
		return nil
	case nil:
	default:
		return err
	}
	if len(s.packets) >= maxWindowPackets {
		s.report.Overflow++
		s.partial = true
		return nil
	}
	p.at = at
	s.packets = append(s.packets, p)
	if len(data) < ci.Length {
		s.report.HeaderOnly++
	}
	s.report.Packets++
	s.report.PayloadBytes += int64(p.payload)
	return nil
}

// A stop, EOF or read failure cannot certify the remainder of an open window.
func (s *stream) finish() error {
	s.partial = true
	if err := s.closeWindow(); err != nil {
		return err
	}
	return s.send()
}
