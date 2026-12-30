package traffic

// Cumulative capture counters let a later heartbeat cover a missed heartbeat.
type Heartbeat struct {
	SensorID    string `json:"sensor_id"`
	RunID       string `json:"run_id"`
	State       string `json:"state"`
	Packets     int64  `json:"packets"`
	Drops       int64  `json:"drops"`
	Unconfirmed int64  `json:"unconfirmed_intervals"`
}

func (h Heartbeat) Valid() bool {
	switch h.State {
	case "live", "replay", "finished", "stopped", "failed":
		return validID(h.SensorID) && validID(h.RunID) && h.Packets >= 0 && h.Drops >= 0 && h.Unconfirmed >= 0
	}
	return false
}
