package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"github.com/Meldoner/ML-NIDS/internal/traffic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

const maxMLBatch = 500

// All RPCs from one accepted HTTP batch share this outcome under analyzer.mu.
type mlBatch struct {
	sequence  int64
	remaining int
	status    string
}

type mlJob struct {
	batch    *mlBatch
	request  *nids.PredictBatchRequest
	rows     []mlRow
	deadline time.Time
}

type mlRow struct {
	flow              traffic.Interval
	stats             windowStats
	group, scan       *signalGroup
	rules             []*episode
	priorSYNsAnswered bool
}

type mlClient struct {
	jobs                             chan mlJob
	timeout                          time.Duration
	dropped, failed, partial, scored atomic.Int64
	isolation, light, confirmed      atomic.Int64
	lastStatus                       string // guarded by analyzer.mu
	lastSequence                     int64
}

func mlCredentials(addr, dir string) (credentials.TransportCredentials, error) {
	host, port, err := net.SplitHostPort(addr)
	number, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || number == 0 || host == "" {
		return nil, errors.New("ML_GRPC_ADDR must be host:port")
	}
	if dir == "" {
		if !net.ParseIP(host).IsLoopback() && host != "localhost" {
			return nil, errors.New("ML_TLS_DIR required outside loopback")
		}
		return insecure.NewCredentials(), nil
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot load ML CA")
	}
	return credentials.NewTLS(&tls.Config{ServerName: host, RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil
}

func (a *analyzer) startML(addr string) (func(), error) {
	creds, err := mlCredentials(addr, os.Getenv("ML_TLS_DIR"))
	if err != nil {
		return nil, err
	}
	ms := 1500
	if raw := os.Getenv("ML_TIMEOUT_MS"); raw != "" {
		ms, err = strconv.Atoi(raw)
		if err != nil || ms < 1 || ms > 2000 {
			return nil, errors.New("ML_TIMEOUT_MS must be between 1 and 2000")
		}
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, err
	}
	a.ml = &mlClient{jobs: make(chan mlJob, 16), timeout: time.Duration(ms) * time.Millisecond}
	done := make(chan struct{})
	go func() {
		a.runML(nids.NewDetectorClient(conn))
		close(done)
	}()
	return func() {
		// Stop admission after HTTP shutdown, then drain within the original deadlines.
		a.mu.Lock()
		close(a.ml.jobs)
		a.mu.Unlock()
		<-done
		conn.Close()
	}, nil
}

// The only producer holds a.mu. Reserve capacity before marking a rule pending.
// Splitting a large HTTP batch must not change its interval IDs or ordering.
func (m *mlClient) prepare(jobs *[]mlJob, b traffic.Batch, received time.Time) *mlJob {
	if len(*jobs) == 0 || len((*jobs)[len(*jobs)-1].rows) == maxMLBatch {
		if len(*jobs) >= cap(m.jobs)-len(m.jobs) {
			m.dropped.Add(1)
			return nil
		}
		req := &nids.PredictBatchRequest{SensorId: b.SensorID, RunId: b.RunID, BatchId: b.BatchID, FeatureVersion: modelFeatureVersion}
		*jobs = append(*jobs, mlJob{request: req, deadline: received.Add(m.timeout)})
	}
	return &(*jobs)[len(*jobs)-1]
}

func (m *mlClient) submit(jobs []mlJob, sequence int64, dropped bool) {
	batch := &mlBatch{sequence: sequence, remaining: len(jobs), status: "ready"}
	if dropped {
		batch.status = "unavailable"
	}
	if len(jobs) == 0 {
		// All eligible rows were dropped. No RPC will complete this batch.
		m.lastSequence, m.lastStatus = sequence, batch.status
		return
	}
	for _, job := range jobs {
		job.batch = batch
		m.jobs <- job
	}
}

func validModel(m *nids.ModelResult, classifier bool) bool {
	if m == nil {
		return false
	}
	if m.Status == nids.ModelStatus_MODEL_STATUS_UNAVAILABLE {
		return m.Score == nil && m.Triggered == nil && m.PredictedClass == nil && m.NeedsConfirmation == nil
	}
	if m.Status != nids.ModelStatus_MODEL_STATUS_OK || m.ModelVersion == "" || len(m.ModelVersion) > 128 || strings.ContainsRune(m.ModelVersion, 0) || m.Score == nil ||
		m.Triggered == nil || math.IsNaN(*m.Score) || *m.Score < 0 || *m.Score > 1 {
		return false
	}
	if !classifier {
		return m.PredictedClass == nil && m.NeedsConfirmation == nil
	}
	switch m.GetPredictedClass() {
	case "benign", "port_scan", "brute_force", "dos", "ddos":
		return !(m.GetTriggered() && m.GetNeedsConfirmation())
	}
	return false
}

// Never pair by position. A missing, foreign or repeated row invalidates the response.
func matchReply(req *nids.PredictBatchRequest, reply *nids.PredictBatchResponse) map[string]*nids.IntervalResult {
	if reply == nil || reply.SensorId != req.SensorId || reply.RunId != req.RunId || reply.BatchId != req.BatchId ||
		reply.FeatureVersion != req.FeatureVersion || len(reply.Results) != len(req.Intervals) {
		return nil
	}
	byID := make(map[string]*nids.IntervalResult, len(reply.Results))
	for _, r := range reply.Results {
		if r == nil || !validModel(r.IsolationForest, false) || !validModel(r.Lightgbm, true) {
			return nil
		}
		for _, d := range r.Deviations {
			if d == nil || !typeID.MatchString(d.Feature) || !(d.Value > d.BenignP99 && d.BenignP99 >= 0) || math.IsInf(d.Value, 0) {
				return nil
			}
		}
		byID[r.IntervalId] = r
	}
	for _, input := range req.Intervals {
		if byID[input.IntervalId] == nil {
			return nil
		}
	}
	return byID
}

func (a *analyzer) runML(client nids.DetectorClient) {
	for job := range a.ml.jobs {
		ctx, cancel := context.WithDeadline(context.Background(), job.deadline)
		var results map[string]*nids.IntervalResult
		if ctx.Err() == nil {
			reply, err := client.PredictBatch(ctx, job.request)
			if err == nil && ctx.Err() == nil {
				results = matchReply(job.request, reply)
			}
		}
		cancel()
		a.applyML(job, results)
	}
}

// RPC runs outside the lock. The short commit section is shared with rule publication.
func (a *analyzer) applyML(job mlJob, results map[string]*nids.IntervalResult) {
	a.mu.Lock()
	defer a.mu.Unlock()
	req := job.request
	b := traffic.Batch{SensorID: req.SensorId, RunID: req.RunId, BatchID: req.BatchId}
	batch := job.batch
	if batch.remaining == 0 {
		return
	}
	for _, row := range job.rows {
		r := results[row.flow.ID]
		switch {
		case r == nil || r.IsolationForest.Score == nil && r.Lightgbm.Score == nil:
			a.ml.failed.Add(1)
			batch.status = "unavailable"
		case r.IsolationForest.Score == nil || r.Lightgbm.Score == nil:
			a.ml.partial.Add(1)
			if batch.status == "ready" {
				batch.status = "partial"
			}
		default:
			a.ml.scored.Add(1)
		}
		light := false
		if r != nil {
			light = row.group.lightSignal(row.flow.Start, r.Lightgbm, row.priorSYNsAnswered)
			if light {
				a.ml.light.Add(1)
				if r.Lightgbm.GetNeedsConfirmation() {
					a.ml.confirmed.Add(1)
				}
			}
			if r.IsolationForest.GetTriggered() {
				a.ml.isolation.Add(1)
			}
		}
		for _, e := range row.rules {
			e.pendingML--
		}
		for _, event := range row.merge(b, r, light) {
			a.publish(event)
		}
	}
	batch.remaining--
	// A newer batch can already have completed by being dropped in full.
	if batch.remaining == 0 && batch.sequence > a.ml.lastSequence {
		a.ml.lastSequence, a.ml.lastStatus = batch.sequence, batch.status
	}
	if err := a.flush(); err != nil {
		log.Print("ML updates awaiting disk space")
	}
}
