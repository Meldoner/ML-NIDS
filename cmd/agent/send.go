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
	"time"

	"github.com/Meldoner/ML-NIDS/internal/traffic"
)

// Until TLS is configured the optional HTTP sink is restricted to loopback.
// Never follow a redirect with the agent key. No network calls in file-only mode.
type sender struct {
	client       http.Client
	address, key string
}

func localSender(address, key string) (*sender, error) {
	if address == "" {
		address = "http://127.0.0.1:8081/api/v2/traffic"
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Path != "/api/v2/traffic" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected local HTTP BACKEND_URL ending in /api/v2/traffic")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || key == "" {
		return nil, errors.New("use a loopback IP and set BACKEND_API_KEY")
	}
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &sender{client, address, key}, nil
}

func (s *sender) send(b *traffic.Batch) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, s.address, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.key)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("batch %s: %s", b.BatchID, resp.Status)
	}
	var receipt traffic.Receipt
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&receipt); err != nil {
		return err
	}
	if receipt.BatchID != b.BatchID || receipt.ReceivedAt <= 0 {
		return errors.New("invalid batch receipt")
	}
	return nil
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
