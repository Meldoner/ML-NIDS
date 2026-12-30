BEGIN;
-- Earlier reviews do not have a known previous status.
ALTER TABLE review_audit ADD COLUMN IF NOT EXISTS previous_status text
    CHECK (previous_status IN ('unreviewed', 'confirmed', 'false_positive'));
CREATE INDEX IF NOT EXISTS review_episode_time ON review_audit(episode_id, decided_at DESC);
COMMIT;
