-- Server-side sessions. The cookie carries a random 256-bit id; only its SHA-256 is stored, so a database leak does
-- not yield usable cookies. user_id is NULL for anonymous (pre-login) sessions.
CREATE TABLE sessions (
    id_hash      bytea       PRIMARY KEY CHECK (octet_length(id_hash) = 32),
    user_id      bigint      REFERENCES users (id) ON DELETE CASCADE,
    csrf_token   text        NOT NULL CHECK (length(csrf_token) BETWEEN 1 AND 128),
    data         jsonb       NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);
