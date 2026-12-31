package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	_ "github.com/lib/pq"
)

const pageSize = 50

type change struct {
	Cursor  int64           `json:"cursor,string"`
	Episode json.RawMessage `json:"episode"`
}

type history struct{ db *sql.DB }

func openHistory(url string) (*history, error) {
	db, err := sql.Open("postgres", url)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	// A temporarily unreachable database must not disable local detection.
	return &history{db}, nil
}

// One statement per record. ON CONFLICT and RETURNING make a retry
// safe if the process stopped after commit but before the file was removed.
func (h *history) apply(ctx context.Context, r record) error {
	if d := r.Decision; d != nil {
		_, err := h.db.ExecContext(ctx, `
			WITH accepted AS (
				INSERT INTO review_audit(decision_id,episode_id,actor,review_status,decided_at,previous_status)
				VALUES ($1,$2,$3,$4,$5,COALESCE((SELECT payload->>'review_status' FROM episodes
                    WHERE payload->>'episode_id'=$2),NULLIF($6,'')))
                ON CONFLICT (decision_id) DO NOTHING
				RETURNING episode_id,review_status
			)
			UPDATE episodes SET payload=payload||jsonb_build_object('review_status',accepted.review_status)
			FROM accepted WHERE payload->>'episode_id'=accepted.episode_id`, d.ID, d.EpisodeID, d.Actor, d.Status, r.AcceptedAt, d.Previous)
		return err
	}
	if m := r.Assessment; m != nil {
		data, err := json.Marshal(m)
		if err != nil {
			return err
		}
		_, err = h.db.ExecContext(ctx, `
			WITH accepted AS (
				INSERT INTO analysis_results(result_id,received_at,payload)
				VALUES ($1,$2,$3::jsonb) ON CONFLICT (result_id) DO NOTHING RETURNING payload
			)
			UPDATE episodes e SET payload=e.payload||jsonb_build_object('assessments',
				COALESCE(e.payload->'assessments','{}'::jsonb)||jsonb_build_object(accepted.payload->>'model',accepted.payload))
			FROM accepted WHERE e.payload->>'episode_id'=accepted.payload->>'episode_id'`,
			m.ID, r.AcceptedAt, string(data))
		return err
	}
	data, err := json.Marshal(r.Alerts)
	if err != nil {
		return err
	}
	// A detector snapshot never owns the analyst's decision. Compare detector
	// versions separately from the SSE revision advanced by every human review.
	_, err = h.db.ExecContext(ctx, `
		WITH incoming AS (SELECT value AS payload FROM jsonb_array_elements($1::jsonb)),
        created AS (
            INSERT INTO episodes (payload,stored_at)
            SELECT payload,$2 FROM incoming ON CONFLICT DO NOTHING RETURNING payload
        ), revised AS (
            UPDATE episodes AS e
            SET payload = i.payload || jsonb_build_object('review_status',e.payload->>'review_status')
            FROM incoming i
            WHERE e.payload->>'episode_id'=i.payload->>'episode_id'
              AND (i.payload->>'signal_revision')::int > COALESCE((e.payload->>'signal_revision')::int,0)
            RETURNING e.payload
        ), written AS (SELECT * FROM created UNION ALL SELECT * FROM revised)
        INSERT INTO analysis_results(result_id,received_at,payload)
		SELECT item.value->>'id',$2,item.value FROM written
		CROSS JOIN LATERAL jsonb_each(written.payload->'assessments') item
		ON CONFLICT DO NOTHING`, string(data), r.AcceptedAt)
	return err
}

// The pilot has a single serialized writer. History moves back, SSE moves forward.
func (h *history) read(ctx context.Context, cursor int64, forward bool, filter episodeFilter) ([]change, error) {
	var query string
	var args []any
	if forward {
		query = "SELECT change_id, payload FROM episodes WHERE change_id > $1 ORDER BY change_id LIMIT $2"
		args = []any{cursor, pageSize + 1}
	} else {
		query, args = filter.queryBefore(cursor)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]change, 0)
	for rows.Next() {
		var item change
		var raw []byte
		if err := rows.Scan(&item.Cursor, &raw); err != nil {
			return nil, err
		}
		item.Episode = raw
		items = append(items, item)
	}
	return items, rows.Err()
}
