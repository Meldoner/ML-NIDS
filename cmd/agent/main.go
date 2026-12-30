// Command ml-nids-agent emits one v2 JSON batch per line. It never transmits
// captured frames. The source must be chosen explicitly.
package main

import (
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

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

type config struct {
	file, iface, sensor, run string
	post                     bool
	traceAt                  int64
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
	flags.BoolVar(&c.post, "post", false, "send summaries to the local v2 analyzer instead of stdout")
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
	for _, id := range []string{c.sensor, c.run} {
		if strings.TrimSpace(id) == "" || !utf8.ValidString(id) || utf8.RuneCountInString(id) > 128 {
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

func run(ctx context.Context, c config, out, summary io.Writer) (err error) {
	s := newStream(c, out)
	if c.post {
		client, configErr := localSender(os.Getenv("BACKEND_URL"), os.Getenv("BACKEND_API_KEY"))
		if configErr != nil {
			return configErr
		}
		s.write = client.send
		mode := "live"
		if c.file != "" {
			mode = "replay"
		}
		report := func(state string) {
			r := s.report
			var unconfirmed int64
			if state == "failed" {
				unconfirmed = int64(len(s.batch.Intervals))
			}
			client.heartbeat(traffic.Heartbeat{SensorID: c.sensor, RunID: c.run, State: state,
				Packets: r.Packets, Drops: r.KernelDrops + r.Overflow + r.Late + r.Malformed + r.Fragments,
				Unconfirmed: unconfirmed})
		}
		var next time.Time
		s.pulse = func(now time.Time) {
			if !now.Before(next) {
				report(mode)
				next = now.Add(time.Second)
			}
		}
		s.pulse(time.Now())
		defer func() {
			switch {
			case err != nil:
				report("failed")
			case c.file != "" && !s.report.Interrupted:
				report("finished")
			default:
				report("stopped")
			}
		}()
	}
	if c.file != "" {
		f, e := os.Open(c.file)
		if e != nil {
			return e
		}
		defer f.Close()
		err = replay(ctx, f, c.speed, s)
	} else {
		err = live(ctx, c.iface, s)
	}
	return errors.Join(err, json.NewEncoder(summary).Encode(s.report))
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
