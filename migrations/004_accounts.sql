BEGIN;

-- May share the history database or use AUTH_DATABASE_URL.
CREATE TABLE IF NOT EXISTS accounts (
    username text PRIMARY KEY CHECK (username ~ '^[a-z][a-z0-9._-]{2,31}$'),
    roles text[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 3 AND
        roles <@ ARRAY['viewer','analyst','admin']::text[]),
    disabled boolean NOT NULL DEFAULT false,
    version bigint NOT NULL DEFAULT 1,
    salt bytea NOT NULL CHECK (octet_length(salt) = 16),
    argon2id bytea NOT NULL CHECK (octet_length(argon2id) = 32)
);

CREATE TABLE IF NOT EXISTS account_audit (
    id bigserial PRIMARY KEY,
    changed_at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    username text NOT NULL,
    previous jsonb,
    current_state jsonb NOT NULL,
    password_changed boolean NOT NULL
);
CREATE INDEX IF NOT EXISTS account_audit_time ON account_audit(changed_at);

CREATE OR REPLACE FUNCTION expire_accounts_audit(as_of timestamptz) RETURNS void LANGUAGE sql AS $$
    DELETE FROM account_audit WHERE changed_at <= as_of - interval '4320 hours';
$$;

COMMIT;
