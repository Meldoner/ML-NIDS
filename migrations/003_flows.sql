BEGIN;

-- May be installed in a separate database. A batch is the unit of delivery and expiry.
CREATE TABLE IF NOT EXISTS flow_batches (
    sensor_id text NOT NULL,
    run_id text NOT NULL,
    batch_id text NOT NULL,
    received_at timestamptz NOT NULL,
    feature_version integer NOT NULL,
    intervals jsonb NOT NULL CHECK (jsonb_array_length(intervals) > 0),
    PRIMARY KEY (sensor_id, run_id, batch_id)
);
CREATE INDEX IF NOT EXISTS flow_batches_time ON flow_batches(received_at);

CREATE OR REPLACE FUNCTION expire_flows(as_of timestamptz) RETURNS void LANGUAGE sql AS $$
    DELETE FROM flow_batches WHERE received_at <= as_of - interval '168 hours';
$$;

COMMIT;
