-- User administration. A one-time link lets a person choose their own password, for a new account or after a reset.
-- Only the SHA-256 of the link's code is stored, and a user has at most one link: making a new one replaces it.
CREATE TABLE account_links (
    user_id    bigint      PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    sha256     bytea       NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

-- Disabling or demoting must leave an active global admin who can sign in: one with a password or a linked
-- provider identity, not one who has yet to open an invitation. The lock makes two admins who demote each other at
-- the same time take turns, so the second one sees the first change and is refused.
CREATE FUNCTION ensure_instance_has_admin() RETURNS trigger AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(190, 1);
    IF NOT EXISTS (
        SELECT 1 FROM users u
        WHERE u.is_active AND u.is_global_admin
          AND (u.password_hash IS NOT NULL OR EXISTS (SELECT 1 FROM oidc_identities i WHERE i.user_id = u.id))
    ) THEN
        RAISE EXCEPTION 'the last global admin cannot be disabled or demoted' USING ERRCODE = 'P0001';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_keep_global_admin
    AFTER UPDATE OF is_active, is_global_admin ON users
    FOR EACH ROW
    WHEN (OLD.is_active AND OLD.is_global_admin AND NOT (NEW.is_active AND NEW.is_global_admin))
    EXECUTE FUNCTION ensure_instance_has_admin();
