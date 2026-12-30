package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/Meldoner/ML-NIDS/contracts"
)

// Until TLS is configured the optional HTTP sink is restricted to loopback.
// Never follow a redirect with the agent key. No network calls in file-only mode.
func localSender(address, key string) (func(*contracts.TrafficBatch) error, error) {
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
	return func(b *contracts.TrafficBatch) error {
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(http.MethodPost, address, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", key)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			return fmt.Errorf("batch %s: %s", b.BatchID, resp.Status)
		}
		var receipt contracts.Receipt
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&receipt); err != nil {
			return err
		}
		if receipt.BatchID != b.BatchID || receipt.ReceivedAt <= 0 {
			return errors.New("invalid batch receipt")
		}
		return nil
	}, nil
}
