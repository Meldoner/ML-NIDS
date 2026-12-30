package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

func TestLiveQueueBoundAndOrder(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var got []string
	q := startDelivery(func(ctx context.Context, b *traffic.Batch) error {
		if len(got) == 0 {
			close(entered)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
			}
		}
		got = append(got, b.Intervals[0].ID)
		if len(got) == 2 {
			return errors.New("unconfirmed")
		}
		return nil
	})
	b := traffic.Batch{Intervals: make([]traffic.Interval, 1)}
	for i := 0; i < queueCapacity+2; i++ {
		b.Intervals[0].ID = strconv.Itoa(i)
		q.enqueue(&b)
		if i == 0 {
			<-entered
		}
	}
	full := q.snapshot()
	close(release)
	q.finish(time.Second)
	if full.QueueDepth != queueCapacity || full.QueueDrops != 1 || q.snapshot().Unconfirmed != 2 || len(got) != queueCapacity+1 {
		t.Fatalf("full=%+v final=%+v sent=%v", full, q.snapshot(), got)
	}
	for i, id := range got {
		if id != strconv.Itoa(i) {
			t.Fatalf("reused or reordered: %v", got)
		}
	}
}

func TestStopCountsUndelivered(t *testing.T) {
	q := startDelivery(func(ctx context.Context, _ *traffic.Batch) error {
		<-ctx.Done()
		return ctx.Err()
	})
	for range 3 {
		q.enqueue(&traffic.Batch{Intervals: make([]traffic.Interval, 2)})
	}
	q.finish(10 * time.Millisecond)
	if s := q.snapshot(); s.QueueDepth != 0 || s.Unconfirmed != 6 || s.QueueDrops != 0 {
		t.Fatal(s)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAgentRetryPreservesBatch(t *testing.T) {
	for _, test := range []struct {
		codes []int
		ok    bool
	}{
		{[]int{503, 202}, true}, {[]int{0, 202}, true},
		{[]int{429, 503, 503}, false}, {[]int{409}, false}, {[]int{401}, false}, {[]int{422}, false},
	} {
		client, _ := localSender("", "test")
		var first []byte
		calls := 0
		client.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			data, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if calls == 0 {
				first = data
			}
			if !bytes.Equal(first, data) || calls >= len(test.codes) || r.Header.Get("X-API-Key") != "test" {
				t.Fatal("unexpected retry")
			}
			code := test.codes[calls]
			calls++
			if code == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			w := httptest.NewRecorder()
			w.WriteHeader(code)
			w.WriteString(`{"batch_id":"42","received_at_us":1,"duplicate":true}`)
			return w.Result(), nil
		})
		err := client.send(t.Context(), &traffic.Batch{BatchID: "42"})
		if (err == nil) != test.ok || calls != len(test.codes) || client.retries.Load() != int64(calls-1) {
			t.Fatalf("%v: %v (%d calls)", test, err, calls)
		}
	}
}
