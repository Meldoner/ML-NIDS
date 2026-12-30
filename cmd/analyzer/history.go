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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, "SELECT change_id, payload FROM episodes LIMIT 0"); err != nil {
		db.Close()
		return nil, err
	}
	return &history{db}, nil
}

// One INSERT commits every alert in the batch together. An ambiguous timeout
// can be retried without overwriting an existing episode or its newer revision.
func (h *history) save(events []episode) error {
	data, err := json.Marshal(events)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = h.db.ExecContext(ctx, `INSERT INTO episodes (payload)
		SELECT value FROM jsonb_array_elements($1::jsonb)
		ON CONFLICT DO NOTHING`, string(data))
	return err
}

// The pilot has a single serialized writer. History moves back, SSE moves forward.
func (h *history) read(ctx context.Context, cursor int64, forward bool) ([]change, error) {
	query := "SELECT change_id, payload FROM episodes WHERE change_id < $1 ORDER BY change_id DESC LIMIT $2"
	if forward {
		query = "SELECT change_id, payload FROM episodes WHERE change_id > $1 ORDER BY change_id LIMIT $2"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := h.db.QueryContext(ctx, query, cursor, pageSize+1)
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
