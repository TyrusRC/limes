-- Two-step sign-in for local accounts: a TOTP secret (sealed with the instance key) and single-use recovery codes.
CREATE TABLE user_totp (
    user_id      bigint      PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret       text        NOT NULL CHECK (length(secret) <= 500),
    -- NULL until the user has entered a first code; only a confirmed row is asked for at sign-in.
    confirmed_at timestamptz,
    -- The newest 30-second step whose code was accepted, so a code works once.
    last_step    bigint      NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE totp_recovery_codes (
    user_id bigint NOT NULL REFERENCES user_totp (user_id) ON DELETE CASCADE,
    sha256  bytea  NOT NULL CHECK (octet_length(sha256) = 32),
    PRIMARY KEY (user_id, sha256)
);
