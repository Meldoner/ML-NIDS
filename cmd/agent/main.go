// Command ml-nids-agent emits one v2 JSON batch per line. It never transmits
// captured frames. The source must be chosen explicitly.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Meldoner/ML-NIDS/internal/settings"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type config struct {
	file, iface, sensor, run string
	post                     bool
	traceReplay              bool
	traceAt                  int64
	fromUS, untilUS          int64
	windowMS, batchSize      int
	batchSeconds, speed      float64
}

func parseArgs(args []string, getenv func(string) string) (config, error) {
	var c config
	flags := flag.NewFlagSet("ml-nids-agent", flag.ContinueOnError)
	flags.StringVar(&c.file, "pcap", getenv("PCAP_FILE"), "local Ethernet PCAP or PCAPNG file")
	flags.StringVar(&c.iface, "interface", getenv("SNIFF_INTERFACE"), "Linux Ethernet interface")
	flags.StringVar(&c.sensor, "sensor-id", getenv("SENSOR_ID"), "sensor ID (required)")
	flags.StringVar(&c.run, "run-id", rand.Text(), "unique run ID (random by default)")
	flags.Int64Var(&c.traceAt, "trace-at-us", 0, "measure local arrival of one PCAP timestamp in microseconds")
	flags.BoolVar(&c.traceReplay, "trace-replay", false, "trace PCAP frame arrivals and window closures to stdout (requires -post)")
	flags.Int64Var(&c.fromUS, "from-us", 0, "first PCAP timestamp to replay (inclusive)")
	flags.Int64Var(&c.untilUS, "until-us", 0, "stop PCAP replay at this timestamp (exclusive)")
	flags.BoolVar(&c.post, "post", false, "send summaries to the v2 analyzer instead of stdout")
	flags.Float64Var(&c.speed, "speed", 1, "replay multiplier, 0 for no waits")
	flags.IntVar(&c.windowMS, "window-ms", 100, "flow measurement window in milliseconds")
	flags.Float64Var(&c.batchSeconds, "batch-interval", 0.1, "output interval in seconds")
	flags.IntVar(&c.batchSize, "batch-size", 500, "maximum intervals per batch")
	for env, name := range map[string]string{
		"FLOW_WINDOW_MS": "window-ms", "BATCH_INTERVAL": "batch-interval", "BATCH_MAX_SIZE": "batch-size",
	} {
		if raw := getenv(env); raw != "" {
			if err := flags.Set(name, raw); err != nil {
				return c, fmt.Errorf("%s: %w", env, err)
			}
		}
	}
	if err := flags.Parse(args); err != nil {
		return c, err
	}
	if flags.NArg() != 0 || (c.file == "") == (c.iface == "") {
		return c, errors.New("select exactly one input: -pcap or -interface")
	}
	if c.traceAt < 0 || (c.traceAt != 0 && c.file == "") {
		return c, errors.New("trace-at-us requires a file and a positive timestamp")
	}
	if c.traceReplay && (c.file == "" || !c.post) {
		return c, errors.New("trace-replay requires -pcap and -post")
	}
	if c.fromUS < 0 || (c.untilUS != 0 && c.untilUS <= c.fromUS) ||
		(c.file == "" && (c.fromUS != 0 || c.untilUS != 0)) {
		return c, errors.New("invalid PCAP time range")
	}
	for _, id := range []string{c.sensor, c.run} {
		if strings.TrimSpace(id) == "" || strings.ContainsRune(id, 0) || !utf8.ValidString(id) || utf8.RuneCountInString(id) > 128 {
			return c, errors.New("sensor-id and run-id must each contain 1 to 128 characters")
		}
	}
	if c.windowMS < 1 || c.windowMS > 60000 || !(c.batchSeconds >= 0.001 && c.batchSeconds <= 60) ||
		c.batchSize < 1 || c.batchSize > maxWindowPackets {
		return c, errors.New("window and output period must be 1 ms to 60 s, batch size 1 to 65536")
	}
	if !(c.speed == 0 || c.speed >= 1) || math.IsInf(c.speed, 0) || (c.iface != "" && c.speed != 1) {
		return c, errors.New("use speed 1 for live capture, 0 or a finite multiplier >=1 for files")
	}
	return c, nil
}

func run(ctx context.Context, c config, out, summary io.Writer) error {
	s := newStream(c, out)
	if c.traceReplay {
		s.trace = bufio.NewWriter(out)
	}
	var client *sender
	var queue *delivery
	if c.post {
		key, err := settings.Secret("BACKEND_API_KEY")
		if err != nil {
			return err
		}
		client, err = localSender(os.Getenv("BACKEND_URL"), key)
		if err != nil {
			return err
		}
		if c.file != "" {
			s.write = func(b *traffic.Batch) error { return client.send(context.Background(), b) }
		} else {
			queue = startDelivery(client.send)
			s.write = queue.enqueue
		}
	}
	// A slow status receiver must not stall capture. Skip intervening ticks.
	var pulses chan traffic.Heartbeat
	var done chan struct{}
	heartbeat := func(state string) traffic.Heartbeat {
		r := &s.report
		if queue != nil {
			r.Delivery = queue.snapshot()
		}
		r.Retries = client.retries.Load()
		return traffic.Heartbeat{SensorID: c.sensor, RunID: c.run, State: state, Packets: r.Packets,
			Drops:       r.KernelDrops + r.Overflow + r.Late + r.Malformed + r.Fragments,
			KernelDrops: r.KernelDrops, Delivery: r.Delivery}
	}
	if client != nil {
		mode := "live"
		if c.file != "" {
			mode = "replay"
		}
		pulses = make(chan traffic.Heartbeat, 1)
		done = make(chan struct{})
		go func() {
			defer close(done)
			for h := range pulses {
				client.heartbeat(h)
			}
		}()
		var next time.Time
		s.pulse = func(now time.Time) {
			if !now.Before(next) {
				select {
				case pulses <- heartbeat(mode):
				default:
				}
				next = now.Add(time.Second)
			}
		}
		s.pulse(time.Now())
	}

	err := captureSource(ctx, c, s)
	if s.trace != nil {
		err = errors.Join(err, s.trace.Flush())
	}
	if client != nil {
		close(pulses)
		if queue != nil {
			queue.finish(3 * time.Second)
		}
		<-done
		state := "stopped"
		if err != nil {
			state = "failed"
			s.report.Unconfirmed += int64(len(s.batch.Intervals))
		} else if c.file != "" && !s.report.Interrupted {
			state = "finished"
		}
		client.heartbeat(heartbeat(state))
	}
	return errors.Join(err, json.NewEncoder(summary).Encode(s.report))
}

func captureSource(ctx context.Context, c config, s *stream) error {
	if c.file == "" {
		return live(ctx, c.iface, s)
	}
	f, err := os.Open(c.file)
	if err != nil {
		return err
	}
	defer f.Close()
	return replay(ctx, f, c.speed, s)
}

func main() {
	c, err := parseArgs(os.Args[1:], os.Getenv)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = run(ctx, c, os.Stdout, os.Stderr)
		stop()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ml-nids-agent:", err)
		os.Exit(1)
	}
}
