package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func testConfig() config {
	return config{sensor: "test", run: "test-1", windowMS: 100, batchSeconds: .1, batchSize: 500}
}

func TestSettings(t *testing.T) {
	env := map[string]string{"SENSOR_ID": "s", "PCAP_FILE": "a", "FLOW_WINDOW_MS": "50", "BATCH_INTERVAL": "0.2", "BATCH_MAX_SIZE": "2"}
	get := func(key string) string { return env[key] }
	cfg, err := parseArgs([]string{"-window-ms", "100", "-speed", "10"}, get)
	if err != nil || cfg.windowMS != 100 || cfg.batchSize != 2 || cfg.batchSeconds != .2 || cfg.run == "" {
		t.Fatal(cfg, err)
	}
	for _, args := range [][]string{
		{"-interface", "eth0"}, {"-pcap", ""}, {"-speed", "NaN"}, {"-speed", "-1"}, {"-batch-size", "0"},
		{"-window-ms", "0"}, {"-batch-interval", "0"}, {"-sensor-id", " "}, {"-run-id", ""},
		{"-from-us", "-1"}, {"-from-us", "5", "-until-us", "5"}, {"-until-us", "-1"},
		{"-pcap", "", "-interface", "eth0", "-from-us", "1"},
		{"-trace-replay"}, {"-pcap", "", "-interface", "eth0", "-post", "-trace-replay"},
	} {
		if _, err := parseArgs(args, get); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestSecureDelivery(t *testing.T) {
	if _, err := localSender("https://analyzer:8443/api/v2/traffic", "test"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{
		"http://192.0.2.1:8081/api/v2/traffic", "http://127.0.0.1/api/v1/traffic",
		"http://127.0.0.1@example.org/api/v2/traffic", "https:///api/v2/traffic", "https://u@host/api/v2/traffic",
	} {
		if _, err := localSender(address, "test"); err == nil {
			t.Errorf("accepted unexpected endpoint %s", address)
		}
	}
	if _, err := localSender("", ""); err == nil {
		t.Fatal("enabled delivery without a key")
	}
}

func TestInterruptDuringReplayGap(t *testing.T) {
	// A gap of 30 seconds must not delay cancellation or consume the next frame.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	s := newStream(testConfig(), io.Discard)
	if err := replay(ctx, bytes.NewReader(capture(t, 0, 30_000_000)), 1, s); err != nil {
		t.Fatal(err)
	}
	if !s.report.Interrupted || s.report.Packets != 1 || s.report.Batches != 1 {
		t.Fatal(s.report)
	}
}

func TestFlagsAndMoments(t *testing.T) {
	f := flow{flowKey: flowKey{protocol: "TCP"}}
	for i, flags := range []uint16{syn, syn | ack, ack, fin, rst, psh, urg, 0, fin | psh | urg, fin | psh | urg | ack} {
		f.add(packet{flowKey: f.flowKey, flags: flags, at: int64(i) * 1000, payload: uint32(i%2) * 2})
	}
	interval := f.interval("1", 0, 100000, false)
	if f.syn != 1 || f.synAck != 1 || f.ack != 3 || f.fin != 3 || f.rst != 1 || f.psh != 3 || f.urg != 3 ||
		f.null != 1 || f.xmas != 1 || *interval.Stats.FinOnlyCount != 1 {
		t.Fatalf("flags: %+v", f)
	}
	input, err := interval.ModelInput(traffic.FeatureVersion)
	if err != nil {
		t.Fatal(err)
	}
	m := input.Features
	if m.GetPayloadBytes() != 10 || m.GetPayloadMean() != 1 || m.GetPayloadStd() != 1 || m.GetIatMeanMs() != 1 ||
		m.GetIatStdMs() != 0 || m.GetFlowDurationMs() != 9 || m.GetBytesPerSec() != 100 {
		t.Fatal(m)
	}
}

func capture(t *testing.T, times ...int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	// Padded Ethernet, IPv4, UDP, port 0 and a two-byte payload.
	data := make([]byte, 60)
	data[12], data[14], data[17], data[23] = 8, 0x45, 30, 17
	data[37], data[39] = 53, 10
	for _, at := range times {
		info := gopacket.CaptureInfo{Timestamp: time.UnixMicro(at), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(info, data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestCapturedHeadersMatchFullPacket(t *testing.T) {
	udp := capture(t, 0)[40:]
	tcp := make([]byte, 154)
	tcp[12], tcp[14], tcp[17], tcp[23] = 8, 0x45, 140, 6
	tcp[46], tcp[47] = 0x60, 0x18 // TCP header with four bytes of options
	icmp := bytes.Clone(udp)
	icmp[23] = 1
	for _, tc := range []struct {
		data    []byte
		headers int
		payload uint32
	}{
		{udp, 42, 2}, {tcp, 58, 96}, {icmp, 42, 2},
	} {
		full, err := decode(tc.data, len(tc.data))
		if err != nil || full.payload != tc.payload {
			t.Fatal(full, err)
		}
		short, err := decode(tc.data[:tc.headers], len(tc.data))
		if err != nil || short != full {
			t.Fatal(short, full, err)
		}
		if _, err := decode(tc.data[:tc.headers-1], len(tc.data)); !errors.Is(err, errMalformed) {
			t.Fatal("truncated transport header accepted", tc.headers)
		}
	}
}

func TestSnapshotLengthsAndPartialStatus(t *testing.T) {
	data := capture(t, 0)[40:82]
	s := newStream(testConfig(), io.Discard)
	info := gopacket.CaptureInfo{Timestamp: time.UnixMicro(0), Length: 60, CaptureLength: 42}
	if err := s.frame(data, info); err != nil || s.partial || s.report.HeaderOnly != 1 || s.report.PayloadBytes != 2 {
		t.Fatal(s.report, err)
	}
	info.CaptureLength--
	if err := s.frame(data, info); err != nil || !s.partial || s.report.Malformed != 1 {
		t.Fatal(s.report, err)
	}
	for _, wire := range []int{41, 42, 43} {
		if _, err := decode(data, wire); !errors.Is(err, errMalformed) {
			t.Fatal("invalid wire length", wire)
		}
	}
	for _, change := range [][2]byte{{17, 0}, {17, 19}, {39, 7}, {39, 11}} {
		invalid := bytes.Clone(data)
		invalid[change[0]] = change[1]
		if _, err := decode(invalid, 60); !errors.Is(err, errMalformed) {
			t.Fatal("accepted inconsistent length", change)
		}
	}
}

func TestReplayRange(t *testing.T) {
	cfg := testConfig()
	cfg.fromUS, cfg.untilUS = 100000, 300000
	s := newStream(cfg, io.Discard)
	data := capture(t, 99999, 100000, 299999, 300000, 400000)
	// A damaged record after the exclusive upper bound is never read.
	if err := replay(t.Context(), bytes.NewReader(data[:len(data)-1]), 0, s); err != nil {
		t.Fatal(err)
	}
	if s.report.Frames != 2 || s.report.Windows != 2 || s.report.Partial != 1 {
		t.Fatal(s.report)
	}
}

func TestBatchingDoesNotChangeStatistics(t *testing.T) {
	data := capture(t, 0, 30000, 10000, 99999, 100000, 99999, 200000, 900000)
	var want []traffic.Interval
	for _, opt := range []struct {
		period        float64
		size, batches int
	}{
		{.1, 500, 4}, {.25, 500, 3}, {1, 2, 2}, {1, 500, 1},
	} {
		var out bytes.Buffer
		cfg := testConfig()
		cfg.batchSeconds, cfg.batchSize = opt.period, opt.size
		s := newStream(cfg, &out)
		if err := replay(t.Context(), bytes.NewReader(data), 0, s); err != nil {
			t.Fatal(err)
		}
		if s.report.Batches != int64(opt.batches) || s.report.Late != 1 || s.report.Packets != 7 ||
			s.report.Windows != 4 || s.report.Partial != 1 || s.report.PayloadBytes != 14 {
			t.Fatalf("%v: %+v", opt, s.report)
		}
		var got []traffic.Interval
		d := json.NewDecoder(&out)
		for d.More() {
			var batch traffic.Batch
			if err := d.Decode(&batch); err != nil {
				t.Fatal(err)
			}
			if len(batch.Intervals) == 0 || len(batch.Intervals) > opt.size {
				t.Fatal("invalid batch size")
			}
			got = append(got, batch.Intervals...)
		}
		if want == nil {
			want = got
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("intervals changed with batching %v", opt)
		}
		first := got[0]
		if first.LastSeen != 99999 || first.Stats.GetIatMinMs() != 10 || first.Stats.GetPacketCount() != 4 ||
			first.Stats.GetNullFlagCount() != 0 || *first.SrcPort != 0 || *first.DstPort != 53 ||
			got[1].FirstSeen != 100000 || !got[3].Partial {
			t.Fatal(got)
		}
	}
}

func TestLargeWindowSplitByEncodedSize(t *testing.T) {
	cfg := testConfig()
	cfg.batchSize, cfg.batchSeconds = maxWindowPackets, 60
	cfg.sensor, cfg.run = strings.Repeat("<", 128), strings.Repeat("&", 128)
	var out bytes.Buffer
	s := newStream(cfg, &out)
	// Each source port creates a distinct flow in the same capture window.
	data := capture(t, 0)[40:]
	const count = 18000
	for j := range count {
		data[34], data[35] = byte(j>>8), byte(j)
		if err := s.frame(data, gopacket.CaptureInfo{Timestamp: time.UnixMicro(0), Length: len(data)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.finish(); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(out.Bytes(), []byte("\n")), []byte("\n"))
	if len(lines) < 2 || int64(len(lines)) != s.report.Batches {
		t.Fatalf("batches %d, report %+v", len(lines), s.report)
	}
	seen := 0
	for j, line := range lines {
		if len(line) > 4<<20 {
			t.Fatalf("batch %d has %d bytes", j, len(line))
		}
		var b traffic.Batch
		if err := json.Unmarshal(line, &b); err != nil {
			t.Fatal(err)
		}
		if b.BatchID != strconv.Itoa(j+1) || b.SensorID != cfg.sensor || b.RunID != cfg.run || b.Validate() != nil {
			t.Fatalf("batch %d: invalid envelope or intervals", j)
		}
		for _, row := range b.Intervals {
			if int(*row.SrcPort) != seen || row.ID != strconv.Itoa(seen+1) || !row.Partial {
				t.Fatalf("interval %d changed or reordered", seen)
			}
			seen++
		}
	}
	if seen != count || s.report.Intervals != count || s.report.Partial != count {
		t.Fatalf("seen %d, report %+v", seen, s.report)
	}
}

func TestBatchPrefixCountsEnvelopeAndCommas(t *testing.T) {
	b := traffic.Batch{SensorID: "<sensor>", RunID: "ю&", BatchID: "9", Version: traffic.FeatureVersion,
		Intervals: []traffic.Interval{{ID: "1"}, {ID: "2"}}}
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id          string
		limit, want int
	}{
		{"9", len(data), 2},
		{"9", len(data) - 1, 1},
		{"10", len(data), 1},
	} {
		b.BatchID = tc.id
		if got, err := batchPrefix(b, tc.limit); err != nil || got != tc.want {
			t.Fatalf("batch %s, limit %d: %d, %v", tc.id, tc.limit, got, err)
		}
	}
	if _, err := batchPrefix(b, 1); err == nil {
		t.Fatal("cannot make progress when one row exceeds the limit")
	}
}

func TestSplitWriteFailureKeepsOnlyUnconfirmedTail(t *testing.T) {
	s := newStream(testConfig(), io.Discard)
	const count = maxWindowPackets
	s.batch.Intervals = make([]traffic.Interval, count)
	for j := range s.batch.Intervals {
		s.batch.Intervals[j].ID = strconv.Itoa(j + 1)
	}
	var sent, failed int
	s.write = func(b *traffic.Batch) error {
		switch b.BatchID {
		case "1":
			sent = len(b.Intervals)
			return nil
		case "2":
			failed = len(b.Intervals)
			return io.ErrClosedPipe
		default:
			t.Fatalf("unexpected batch %s", b.BatchID)
			return nil
		}
	}
	if err := s.send(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	tail := s.batch.Intervals
	if sent == 0 || failed == 0 || sent+failed >= count || s.report.Batches != 1 ||
		len(tail) != count-sent || tail[0].ID != strconv.Itoa(sent+1) || tail[len(tail)-1].ID != strconv.Itoa(count) {
		t.Fatalf("sent %d, failed %d, unconfirmed %d", sent, failed, len(tail))
	}
}

func TestEmptyAndDamagedCapture(t *testing.T) {
	for _, tc := range []struct {
		name     string
		data     []byte
		fail     bool
		accepted int64
	}{
		{"no header", nil, true, 0},
		{"bad header", []byte("this is not a capture file"), true, 0},
		{"header only", capture(t), false, 0},
		{"truncated body", capture(t, 100)[:40], true, 0},
		{"truncated second record", capture(t, 100, 200)[:115], true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStream(testConfig(), io.Discard)
			err := replay(t.Context(), bytes.NewReader(tc.data), 0, s)
			if (err != nil) != tc.fail || s.report.Packets != tc.accepted || s.report.Partial != tc.accepted {
				t.Fatal(err, s.report)
			}
		})
	}
}

type cancelAtEOF struct{ context.CancelFunc }

func (r cancelAtEOF) Read([]byte) (int, error) {
	r.CancelFunc()
	return 0, io.EOF
}

func TestCancelBetweenBatches(t *testing.T) {
	// Read exactly one packet, cancel while asking for the next one.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := io.MultiReader(bytes.NewReader(capture(t, 10000)), cancelAtEOF{cancel})
	s := newStream(testConfig(), io.Discard)
	if err := replay(ctx, reader, 1, s); err != nil {
		t.Fatal(err)
	}
	if !s.report.Interrupted || s.report.Batches != 1 || s.report.Partial != 1 || s.report.Packets != 1 {
		t.Fatal(s.report)
	}
}

func TestOutputFailure(t *testing.T) {
	r, w := io.Pipe()
	r.Close()
	defer w.Close()
	s := newStream(testConfig(), w)
	if err := replay(t.Context(), bytes.NewReader(capture(t, 0, 100000)), 0, s); !errors.Is(err, io.ErrClosedPipe) || s.report.Batches != 0 {
		t.Fatal(err, s.report)
	}
}

func TestDroppedFramesAndLimit(t *testing.T) {
	s := newStream(testConfig(), io.Discard)
	data := capture(t, 0)[40:]
	info := gopacket.CaptureInfo{Timestamp: time.UnixMicro(0), Length: len(data)}
	if err := s.frame(data[:20], info); err != nil {
		t.Fatal(err)
	}
	fragment := bytes.Clone(data)
	fragment[20] = 0x20 // IPv4 more fragments
	if err := s.frame(fragment, info); err != nil {
		t.Fatal(err)
	}
	if !s.partial || s.report.Fragments != 1 || s.report.Malformed != 1 {
		t.Fatal(s.report)
	}
	for i := 0; i <= maxWindowPackets; i++ {
		if err := s.frame(data, info); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.advance(100000); err != nil {
		t.Fatal(err)
	}
	if s.report.Overflow != 1 || s.report.Packets != maxWindowPackets || s.report.Partial != 1 || s.report.Batches != 1 {
		t.Fatal(s.report)
	}
}

func TestReplayTimingIsOptIn(t *testing.T) {
	for _, at := range []int64{0, 100000, 120000} {
		c := testConfig()
		c.traceAt = at
		s := newStream(c, io.Discard)
		start := time.Now().UnixMicro()
		if err := replay(t.Context(), bytes.NewReader(capture(t, 0, 100000)), 0, s); err != nil {
			t.Fatal(err)
		}
		got := s.report.FrameEnteredUS
		if at == 100000 && (got < start || got > time.Now().UnixMicro()) || at != 100000 && got != 0 {
			t.Fatalf("unexpected measurement %d for timestamp %d", got, at)
		}
	}
}

func TestReplayTrace(t *testing.T) {
	var out bytes.Buffer
	s := newStream(testConfig(), io.Discard)
	s.trace = bufio.NewWriter(&out)
	if err := replay(t.Context(), bytes.NewReader(capture(t, 1, 200001)), 0, s); err != nil {
		t.Fatal(err)
	}
	if err := s.trace.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"frame 1 ", "window 100000 ", "frame 200001 ", "window 300000 "} {
		line, err := out.ReadBytes('\n')
		if err != nil || !bytes.HasPrefix(line, []byte(prefix)) {
			t.Fatalf("want %q, got %q", prefix, line)
		}
	}
	if out.Len() != 0 || s.report.FrameEnteredUS != 0 || s.report.Intervals != 2 {
		t.Fatal(out.String(), s.report)
	}
}
