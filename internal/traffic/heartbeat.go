package traffic

// Delivery counters cover one run. QueueDrops are included in Unconfirmed.
type Delivery struct {
	QueueDepth  int   `json:"queue_depth"`
	QueueLimit  int   `json:"queue_limit"`
	QueueDrops  int64 `json:"queue_dropped_intervals"`
	Unconfirmed int64 `json:"unconfirmed_intervals"`
	Retries     int64 `json:"retries"`
}

// Cumulative capture counters let a later heartbeat cover a missed heartbeat.
type Heartbeat struct {
	SensorID    string `json:"sensor_id"`
	RunID       string `json:"run_id"`
	State       string `json:"state"`
	Packets     int64  `json:"packets"`
	Drops       int64  `json:"drops"`
	KernelDrops int64  `json:"kernel_drops"`
	Delivery
}

func (h Heartbeat) Valid() bool {
	switch h.State {
	case "live", "replay", "finished", "stopped", "failed":
		return validID(h.SensorID) && validID(h.RunID) && h.Packets >= 0 &&
			h.KernelDrops >= 0 && h.Drops >= h.KernelDrops && h.QueueDepth >= 0 && h.QueueDepth <= h.QueueLimit &&
			h.QueueDrops >= 0 && h.Unconfirmed >= h.QueueDrops && h.Retries >= 0
	}
	return false
}
