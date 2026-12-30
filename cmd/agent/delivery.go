package main

import (
	"context"
	"log"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

const queueCapacity = 16

// Only live capture uses this queue. One worker preserves the order of windows.
type delivery struct {
	batches     chan traffic.Batch
	cancel      context.CancelFunc
	done        chan struct{}
	dropped     int64 // owned by the capture loop
	unconfirmed atomic.Int64
}

func startDelivery(send func(context.Context, *traffic.Batch) error) *delivery {
	ctx, cancel := context.WithCancel(context.Background())
	q := &delivery{batches: make(chan traffic.Batch, queueCapacity), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(q.done)
		failing := false
		for batch := range q.batches {
			err := ctx.Err()
			if err == nil {
				err = send(ctx, &batch)
			}
			if err != nil {
				q.unconfirmed.Add(int64(len(batch.Intervals)))
				if !failing {
					log.Printf("live delivery unconfirmed: %v", err)
				}
			} else if failing {
				log.Print("live delivery resumed")
			}
			failing = err != nil
		}
	}()
	return q
}

func (q *delivery) enqueue(b *traffic.Batch) error {
	// There is only one producer. Avoid allocating when the queue is full.
	if len(q.batches) == cap(q.batches) {
		q.dropped += int64(len(b.Intervals))
		return nil
	}
	// The stream reuses its slice. The completed flow statistics are immutable.
	next := *b
	next.Intervals = slices.Clone(b.Intervals)
	q.batches <- next
	return nil
}

func (q *delivery) snapshot() traffic.Delivery {
	return traffic.Delivery{QueueDepth: len(q.batches), QueueLimit: cap(q.batches), QueueDrops: q.dropped,
		Unconfirmed: q.dropped + q.unconfirmed.Load()}
}

func (q *delivery) finish(timeout time.Duration) {
	close(q.batches)
	timer := time.AfterFunc(timeout, q.cancel)
	<-q.done
	timer.Stop()
	q.cancel()
}
