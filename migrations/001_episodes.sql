BEGIN;

-- One current snapshot per detection. Replay IDs are scoped to a sensor and run.
CREATE TABLE IF NOT EXISTS episodes (
    change_id bigserial PRIMARY KEY,
    payload jsonb NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    CHECK (payload ?& ARRAY['episode_id', 'sensor_id', 'run_id', 'rule', 'revision', 'interval_ids']),
    CHECK (jsonb_array_length(payload->'interval_ids') > 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS episodes_id ON episodes ((payload->>'episode_id'));
CREATE UNIQUE INDEX IF NOT EXISTS episodes_observation ON episodes
    ((payload->>'sensor_id'), (payload->>'run_id'), (payload->>'rule'), (payload->'interval_ids'->>0));

-- A revision keeps its episode ID and moves past existing SSE cursors.
CREATE OR REPLACE FUNCTION revise_episode() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.payload->>'episode_id' IS DISTINCT FROM OLD.payload->>'episode_id' THEN
        RAISE EXCEPTION 'episode_id is immutable';
    END IF;
    NEW.change_id := nextval('episodes_change_id_seq');
    NEW.payload := NEW.payload || jsonb_build_object('revision', (OLD.payload->>'revision')::int + 1);
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER episodes_revision BEFORE UPDATE ON episodes
    FOR EACH ROW EXECUTE FUNCTION revise_episode();

COMMIT;
