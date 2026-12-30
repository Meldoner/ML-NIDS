package main

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// The two stores may fail independently. null means unavailable, never zero traffic.
func (d *dashboard) overview(w http.ResponseWriter, r *http.Request, _ account) {
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "1h"
	}
	duration := map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "24h": 24 * time.Hour}[period]
	if duration == 0 {
		http.Error(w, "invalid period", 400)
		return
	}
	end := time.Now().UTC().Truncate(time.Microsecond)
	start := end.Add(-duration)
	var alerts, flows json.RawMessage
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	err := d.store.history.db.QueryRowContext(ctx, `
		SELECT json_build_object(
			'head',(SELECT COALESCE(max(change_id),0)::text FROM episodes),
			'threats',count(*) FILTER(WHERE payload->>'rule'<>''),
			'ml',count(*) FILTER(WHERE `+mlOnly+`),
			'unreviewed',count(*) FILTER(WHERE payload->>'review_status'='unreviewed'),
			'unreviewed_ml',count(*) FILTER(WHERE `+mlOnly+` AND payload->>'review_status'='unreviewed'),
			'confirmed',count(*) FILTER(WHERE payload->>'review_status'='confirmed'),
			'false_positive',count(*) FILTER(WHERE payload->>'review_status'='false_positive'))
		FROM episodes WHERE (payload->>'detected_at_us')::bigint >= $1 AND (payload->>'detected_at_us')::bigint < $2`,
		start.UnixMicro(), end.UnixMicro()).Scan(&alerts)
	if err != nil {
		alerts = nil
	}
	ctx, stop := context.WithTimeout(r.Context(), 3*time.Second)
	defer stop()
	err = d.store.flows.QueryRowContext(ctx, `
		WITH samples AS (
			SELECT floor(extract(epoch FROM received_at-$1::timestamptz)/$3)::int AS bucket,
				i->>'src_ip' AS ip, i->>'protocol' AS protocol,
				(i#>>'{stats,packet_count}')::bigint AS packets, (i#>>'{stats,payload_bytes}')::bigint AS bytes
			FROM flow_batches CROSS JOIN LATERAL jsonb_array_elements(intervals) AS i
			WHERE received_at >= $1 AND received_at < $2
		), sources AS (
			SELECT ip, sum(packets) AS packets FROM samples GROUP BY ip ORDER BY packets DESC,ip LIMIT 5
		), protocols AS (
			SELECT protocol,sum(packets) AS packets FROM samples GROUP BY protocol ORDER BY packets DESC,protocol
		), series AS (
			SELECT bucket,sum(packets) AS packets,sum(bytes) AS bytes FROM samples GROUP BY bucket
		)
		SELECT json_build_object(
			'packets',coalesce(sum(packets),0),'bytes',coalesce(sum(bytes),0),'intervals',count(*),
			'series',coalesce((SELECT json_agg(series ORDER BY bucket) FROM series),'[]'),
			'sources',coalesce((SELECT json_agg(sources) FROM sources),'[]'),
			'protocols',coalesce((SELECT json_agg(protocols) FROM protocols),'[]'))
		FROM samples`, start, end, int(duration.Seconds())/30).Scan(&flows)
	if err != nil {
		flows = nil
	}
	respond(w, 200, map[string]any{"from_us": start.UnixMicro(), "until_us": end.UnixMicro(), "alerts": alerts, "flows": flows})
}
