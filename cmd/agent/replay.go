package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func captureReader(input io.Reader) (gopacket.PacketDataSource, error) {
	r := bufio.NewReader(input)
	magic, err := r.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	var reader interface {
		gopacket.PacketDataSource
		LinkType() layers.LinkType
	}
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		reader, err = pcapgo.NewNgReader(r, pcapgo.NgReaderOptions{ErrorOnMismatchingLinkType: true})
	} else {
		reader, err = pcapgo.NewReader(r)
	}
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	if reader.LinkType() != layers.LinkTypeEthernet {
		return nil, fmt.Errorf("expected Ethernet, got link type %v", reader.LinkType())
	}
	return reader, nil
}

type replayClock struct {
	pulse  func(time.Time)
	speed  float64
	origin time.Time
	first  int64
}

// Anchor all waits to the start, so processing time does not accumulate as drift.
func (c *replayClock) wait(ctx context.Context, at int64) error {
	if c.pulse != nil {
		c.pulse(time.Now())
	}
	if c.speed == 0 {
		return ctx.Err()
	}
	if c.origin.IsZero() {
		c.origin, c.first = time.Now(), at
	}
	elapsed := float64(at-c.first) * 1000 / c.speed
	if elapsed >= math.MaxInt64 {
		return errors.New("capture exceeds replay clock range")
	}
	if c.pulse != nil {
		for time.Duration(elapsed)-time.Since(c.origin) > time.Second {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case now := <-time.After(time.Second):
				c.pulse(now)
			}
		}
	}
	remaining := time.Duration(elapsed) - time.Since(c.origin)
	if remaining <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func replay(ctx context.Context, input io.Reader, speed float64, s *stream) error {
	reader, err := captureReader(input)
	if err != nil {
		return err
	}
	clock := replayClock{speed: speed, pulse: s.pulse}
	for ctx.Err() == nil {
		data, info, err := reader.ReadPacketData()
		if err == io.EOF && info.CaptureLength == 0 {
			break
		}
		if err != nil {
			return errors.Join(fmt.Errorf("read frame %d: %w", s.report.Frames+1, err), s.finish())
		}
		at := info.Timestamp.UnixMicro()
		if !s.validTime(at) {
			return errors.Join(fmt.Errorf("missing or unsupported timestamp at frame %d", s.report.Frames+1), s.finish())
		}
		if at < s.fromUS {
			continue
		}
		if s.untilUS != 0 && at >= s.untilUS {
			break
		}
		// Deliver due output during long quiet periods, without walking empty windows.
		for ctx.Err() == nil {
			next := s.due
			if len(s.packets) > 0 && (next == 0 || s.end < next) {
				next = s.end
			}
			if next == 0 || next >= at {
				break
			}
			if err = clock.wait(ctx, next); err != nil {
				break
			}
			if err = s.advance(next); err != nil {
				return err
			}
		}
		if err == nil {
			err = clock.wait(ctx, at)
		}
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			return errors.Join(err, s.finish())
		}
		if s.traceAt != 0 && at == s.traceAt && s.report.FrameEnteredUS == 0 {
			s.report.FrameEnteredUS = time.Now().UnixMicro()
		}
		if s.trace != nil {
			if _, err := fmt.Fprintln(s.trace, "frame", at, time.Now().UnixMicro(), info.Length); err != nil {
				return err
			}
		}
		if err := s.frame(data, info); err != nil {
			return err
		}
	}
	s.report.Interrupted = ctx.Err() != nil
	return s.finish()
}
