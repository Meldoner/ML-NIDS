package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
)

// Internal writes only. A decision and its audit information are one indivisible record.
type decision struct {
	ID        string `json:"id"`
	EpisodeID string `json:"episode_id"`
	Actor     string `json:"actor"`
	Status    string `json:"status"`
	Previous  string `json:"previous,omitempty"`
}

type assessment struct {
	BatchID        string            `json:"batch_id,omitempty"`
	FeatureVersion uint32            `json:"feature_version,omitempty"`
	Confirmed      bool              `json:"confirmed_by_repeat,omitempty"`
	Deviations     []*nids.Deviation `json:"deviations,omitempty"`
	PredictedClass string            `json:"predicted_class,omitempty"`
	ID             string            `json:"id"`
	SensorID       string            `json:"sensor_id"`
	RunID          string            `json:"run_id"`
	IntervalID     string            `json:"interval_id"`
	EpisodeID      string            `json:"episode_id"`
	Model          string            `json:"model"`
	Version        string            `json:"version"`
	Score          float64           `json:"score"`
	Triggered      bool              `json:"triggered"`
}

type record struct {
	AcceptedAt time.Time   `json:"accepted_at"`
	Alerts     []episode   `json:"alerts,omitempty"`
	Decision   *decision   `json:"decision,omitempty"`
	Assessment *assessment `json:"assessment,omitempty"`
}

func (r record) valid() bool {
	if r.AcceptedAt.IsZero() {
		return false
	}
	if d := r.Decision; d != nil {
		return len(r.Alerts) == 0 && r.Assessment == nil && d.Actor != "" && d.ID != "" && d.EpisodeID != "" &&
			(d.Status == "confirmed" || d.Status == "false_positive")
	}
	if m := r.Assessment; m != nil {
		return len(r.Alerts) == 0 && m.ID != "" && m.SensorID != "" && m.RunID != "" && m.IntervalID != "" && m.Version != "" && (m.Model == "isolation_forest" || m.Model == "lightgbm")
	}
	for _, e := range r.Alerts {
		if e.ID == "" || len(e.IntervalIDs) == 0 || e.DetectedAt <= 0 {
			return false
		}
	}
	return len(r.Alerts) > 0
}

const defaultLimit = 64 << 20
const defaultMLReserve = 16 << 20
const mlSuffix = ".ml.json"

var errFull = errors.New("result queue limit reached")
var errOversized = fmt.Errorf("%w: record exceeds total quota", errFull)

type fileEntry struct {
	reviewFor string
	name      string
	bytes     int64
}

type spool struct {
	mu          sync.Mutex
	dir         *os.File
	files       []fileEntry
	next        uint64
	used, limit int64
	mlLimit     int64
	mlUsed      atomic.Int64 // admission reads this without waiting for disk I/O
	blocked     bool
	wake        chan struct{}
	unsynced    *[sha256.Size]byte // last alert file published before a failed directory sync
}

// Charge at least one 4 KiB block per entry to bound small files as well.
func charge(n int64) int64 { return max(4096, (n+4095)/4096*4096) }

func openSpool(path string, limit int64) (*spool, error) {
	if path == "" || limit <= 0 {
		return nil, errors.New("invalid queue configuration")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	q := &spool{dir: dir, limit: limit, mlLimit: defaultMLReserve, wake: make(chan struct{}, 1)}
	if err = q.load(); err != nil {
		dir.Close()
		return nil, err
	}
	return q, nil
}

func (q *spool) load() error {
	if err := q.lockDirectory(); err != nil {
		return err
	}
	entries, err := os.ReadDir(q.dir.Name()) // sorted by zero-padded sequence
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".nids-writing-") && entry.Type().IsRegular() {
			// A temporary file has never been acknowledged.
			if err := os.Remove(filepath.Join(q.dir.Name(), name)); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		suffix := ".json"
		if strings.HasSuffix(name, mlSuffix) {
			suffix = mlSuffix
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(name, suffix), 10, 64)
		if err != nil || name != fmt.Sprintf("%020d%s", n, suffix) || !entry.Type().IsRegular() || n <= q.next {
			return fmt.Errorf("invalid queue entry %s", name)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		q.next = n
		file := fileEntry{name: name, bytes: charge(info.Size())}
		q.account(file, file.bytes)
		// Recover outstanding reviews before accepting new changes to their cards.
		if r, err := q.read(name); err == nil && r.Decision != nil {
			file.reviewFor = r.Decision.EpisodeID
		}
		q.files = append(q.files, file)
	}
	return nil
}

// Both budgets share one sequence, one ordered delivery worker and the same SQL.
func (q *spool) account(file fileEntry, delta int64) {
	if strings.HasSuffix(file.name, mlSuffix) {
		q.mlUsed.Add(delta)
	} else {
		q.used += delta
	}
}

func (r record) hasScores() bool {
	for _, e := range r.Alerts {
		if len(e.Assessments) != 0 {
			return true
		}
	}
	return false
}

func (q *spool) enqueue(r record) error {
	if !r.valid() {
		return errors.New("invalid result record")
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.unsynced != nil && len(r.Alerts) != 0 && sha256.Sum256(data) == *q.unsynced {
		// The file is already queued or delivered. Even a full queue can retry Sync.
		return q.syncPublished(data, true)
	}
	size := charge(int64(len(data)))
	suffix := ".json"
	if size > q.limit-q.used {
		// A completed ML job cannot be requested again after a crash.
		// Only snapshots with scores may consume the extra disk budget.
		if size <= q.mlLimit-q.mlUsed.Load() && r.hasScores() {
			suffix = mlSuffix
		} else {
			if size > q.limit && len(r.Alerts) > 1 {
				return errOversized
			}
			if !q.blocked {
				log.Print("result queue full; new results unconfirmed")
			}
			q.blocked = true
			return errFull
		}
	}
	q.next++
	name := fmt.Sprintf("%020d%s", q.next, suffix)
	if err := q.publish(name, data); err != nil {
		q.blocked = true
		return err
	}
	file := fileEntry{name: name, bytes: size}
	if r.Decision != nil {
		file.reviewFor = r.Decision.EpisodeID
	}
	q.files = append(q.files, file)
	q.account(file, size)
	if suffix == mlSuffix {
		if q.mlUsed.Load() == size {
			log.Print("using ML recovery reserve; pausing new traffic")
		}
	} else if q.used >= q.limit-q.limit/5 && q.used-size < q.limit-q.limit/5 {
		log.Print("result queue at 80% capacity")
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return q.syncPublished(data, len(r.Alerts) != 0)
}

func (q *spool) syncPublished(data []byte, alerts bool) error {
	err := q.dir.Sync()
	q.blocked = err != nil
	if alerts {
		q.unsynced = nil
		if err != nil {
			sum := sha256.Sum256(data)
			q.unsynced = &sum
		}
	}
	return err
}

func (q *spool) publish(name string, data []byte) error {
	f, err := os.CreateTemp(q.dir.Name(), ".nids-writing-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(q.dir.Name(), name))
}

func (q *spool) read(name string) (record, error) {
	var r record
	data, err := os.ReadFile(filepath.Join(q.dir.Name(), name))
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r) != nil || !r.valid() {
		return r, fmt.Errorf("invalid queue record %s", name)
	}
	return r, nil
}

// Only the recovery worker removes files. It never holds the queue lock during SQL.
func (q *spool) drainOne(apply func(record) error) (bool, error) {
	q.mu.Lock()
	if len(q.files) == 0 {
		q.mu.Unlock()
		return false, nil
	}
	file := q.files[0]
	q.mu.Unlock()
	r, err := q.read(file.name)
	if err != nil {
		return false, err
	}
	if err := apply(r); err != nil {
		return false, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := os.Remove(filepath.Join(q.dir.Name(), file.name)); err != nil {
		return false, err
	}
	q.files = q.files[1:]
	q.account(file, -file.bytes)
	return true, q.dir.Sync()
}

type queueStatus struct {
	Records int       `json:"records"`
	Bytes   int64     `json:"bytes"`
	Limit   int64     `json:"limit"`
	MLBytes int64     `json:"ml_reserve_bytes"`
	MLLimit int64     `json:"ml_reserve_limit"`
	Warning bool      `json:"warning"`
	Blocked bool      `json:"blocked"`
	Alerts  []episode `json:"alerts"`
}

func (q *spool) status() queueStatus { return q.snapshot(true) }

func (q *spool) snapshot(preview bool) queueStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := queueStatus{Records: len(q.files), Bytes: q.used, Limit: q.limit, Blocked: q.blocked,
		MLBytes: q.mlUsed.Load(), MLLimit: q.mlLimit,
		Warning: q.used >= q.limit-q.limit/5 || q.mlUsed.Load() != 0, Alerts: []episode{}}
	// Other files on the same volume can exhaust free space before our quota.
	if q.lowDiskSpace() {
		s.Warning = true
	}
	if !preview {
		return s
	}
	// Files are newest first. Show only the latest snapshot of a queued card.
	shown := make(map[string]bool)
	for i := len(q.files) - 1; i >= max(0, len(q.files)-pageSize) && len(s.Alerts) < pageSize; i-- {
		r, err := q.read(q.files[i].name)
		if err != nil {
			s.Blocked = true
			break
		}
		for j := len(r.Alerts) - 1; j >= 0 && len(s.Alerts) < pageSize; j-- {
			if !shown[r.Alerts[j].ID] {
				shown[r.Alerts[j].ID] = true
				s.Alerts = append(s.Alerts, r.Alerts[j])
			}
		}
	}
	return s
}
