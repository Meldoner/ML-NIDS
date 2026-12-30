package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
)

// Only the reader can block on the socket. The stream has a single owner
// and keeps flushing on idle interfaces and during shutdown.
func live(ctx context.Context, name string, s *stream) error {
	device, err := pcapgo.NewEthernetHandle(name)
	if err != nil {
		return err
	}
	defer device.Close()
	if err := device.SetPromiscuous(true); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type frame struct {
		data []byte
		info gopacket.CaptureInfo
		err  error
	}
	frames := make(chan frame)
	go func() {
		for {
			data, info, err := device.ReadPacketData()
			select {
			case frames <- frame{data, info, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	drops := func() error {
		counters, err := device.Stats()
		if err != nil {
			return fmt.Errorf("read capture statistics: %w", err)
		}
		if counters.Drops > 0 {
			s.report.KernelDrops += int64(counters.Drops)
			s.partial = true
		}
		return nil
	}
	tick := time.NewTicker(time.Duration(min(s.width, s.period, 1_000_000)) * time.Microsecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.report.Interrupted = true
			return errors.Join(drops(), s.finish())
		case f := <-frames:
			if f.err != nil {
				return errors.Join(f.err, s.finish())
			}
			if err := s.frame(f.data, f.info); err != nil {
				return err
			}
		case now := <-tick.C:
			if s.pulse != nil {
				s.pulse(now)
			}
			if err := drops(); err != nil {
				return errors.Join(err, s.finish())
			}
			if err := s.advance(now.UnixMicro()); err != nil {
				return err
			}
		}
	}
}
