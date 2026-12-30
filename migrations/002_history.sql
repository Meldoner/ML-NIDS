BEGIN;

CREATE INDEX IF NOT EXISTS episodes_stored_at ON episodes(stored_at);

-- No cascading reference to the shorter-lived episode. Keep only the decision.
CREATE TABLE IF NOT EXISTS review_audit (
    decision_id text PRIMARY KEY,
    episode_id text NOT NULL,
    actor text NOT NULL CHECK (actor <> ''),
    review_status text NOT NULL CHECK (review_status IN ('confirmed', 'false_positive')),
    decided_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS review_audit_time ON review_audit(decided_at);

-- A prediction can exist without an alert. Store its interval and model independently.
CREATE TABLE IF NOT EXISTS analysis_results (
    result_id text PRIMARY KEY,
    received_at timestamptz NOT NULL,
    payload jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS analysis_results_time ON analysis_results(received_at);

-- Cutoffs use acceptance time on the analyzer, never PCAP time or replay time of the spool.
CREATE OR REPLACE FUNCTION expire_history(as_of timestamptz) RETURNS void LANGUAGE sql AS $$
    DELETE FROM episodes WHERE stored_at <= as_of - interval '2160 hours';
    DELETE FROM analysis_results WHERE received_at <= as_of - interval '2160 hours';
    DELETE FROM review_audit WHERE decided_at <= as_of - interval '4320 hours';
$$;

COMMIT;
