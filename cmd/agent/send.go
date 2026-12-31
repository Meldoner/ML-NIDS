package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Plain HTTP is only safe on the local interface. HTTPS uses the system trust store.
// Never follow a redirect with the agent key. No network calls in file-only mode.
type sender struct {
	client       http.Client
	address, key string
	retries      atomic.Int64
}

func localSender(address, key string) (*sender, error) {
	if address == "" {
		address = "http://127.0.0.1:8081/api/v2/traffic"
	}
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Path != "/api/v2/traffic" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected HTTP(S) BACKEND_URL ending in /api/v2/traffic")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if (u.Scheme == "http" && (err != nil || !ip.IsLoopback())) || key == "" {
		return nil, errors.New("use HTTPS or a loopback IP and set BACKEND_API_KEY")
	}
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &sender{client: client, address: address, key: key}, nil
}

// A timeout may happen after acceptance. Retry the exact bytes with the same ID.
func (s *sender) send(ctx context.Context, b *traffic.Batch) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		retry, err := s.attempt(ctx, b.BatchID, data)
		if !retry || attempt == 2 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After((100 * time.Millisecond) << attempt):
			s.retries.Add(1)
		}
	}
}

func (s *sender) attempt(ctx context.Context, id string, data []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.address, bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.key)
	resp, err := s.client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	code := resp.StatusCode
	if code != http.StatusAccepted {
		return code == 408 || code == 429 || code >= 500, fmt.Errorf("batch %s: %s", id, resp.Status)
	}
	var receipt traffic.Receipt
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&receipt); err != nil {
		return true, err
	}
	if receipt.BatchID != id || receipt.ReceivedAt <= 0 {
		return false, errors.New("invalid batch receipt")
	}
	return false, nil
}

// Status reports are best effort. A failed heartbeat must not stop detection.
func (s *sender) heartbeat(h traffic.Heartbeat) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	body, _ := json.Marshal(h)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.address, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.URL.Path = "/api/v2/heartbeat"
	req.URL.RawPath = ""
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.key)
	if resp, err := s.client.Do(req); err == nil {
		resp.Body.Close()
	}
}
