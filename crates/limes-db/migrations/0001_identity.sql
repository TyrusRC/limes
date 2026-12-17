-- Identity and access. Every later project-owned table carries project_id (plan section 4.1).
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE users (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username        citext      NOT NULL UNIQUE
                    CHECK (length(username) BETWEEN 1 AND 150 AND username::text ~ '^[A-Za-z0-9_.@+-]+$'),
    email           citext UNIQUE CHECK (length(email) <= 254),
    -- argon2 PHC string; NULL for accounts that sign in only through OIDC.
    password_hash   text,
    is_active       boolean     NOT NULL DEFAULT true,
    is_global_admin boolean     NOT NULL DEFAULT false,
    global_role     text        CHECK (global_role IN ('pentester', 'auditor')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_login_at   timestamptz
);

CREATE TABLE oidc_identities (
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer  text   NOT NULL CHECK (length(issuer) <= 500),
    subject text   NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    UNIQUE (issuer, subject),
    UNIQUE (user_id, issuer)
);

CREATE TABLE projects (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug           text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    brand_keywords text[]      NOT NULL DEFAULT '{}',
    settings       jsonb       NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE project_members (
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role       text        NOT NULL CHECK (role IN ('read_only', 'standard', 'admin')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_members_user ON project_members (user_id);

-- A project that still exists must keep at least one admin. Deleting the project itself (which cascades to its
-- members) is allowed because the project row is already gone when this fires.
CREATE FUNCTION ensure_project_has_admin() RETURNS trigger AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM projects WHERE id = OLD.project_id)
       AND NOT EXISTS (SELECT 1 FROM project_members WHERE project_id = OLD.project_id AND role = 'admin') THEN
        RAISE EXCEPTION 'a project must keep at least one admin' USING ERRCODE = 'P0001';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER project_members_keep_admin
    AFTER DELETE OR UPDATE OF role, project_id ON project_members
    FOR EACH ROW EXECUTE FUNCTION ensure_project_has_admin();

CREATE TABLE api_tokens (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Shown in the UI to recognise a token; the secret itself is never stored, only its SHA-256.
    public_id    char(8)     NOT NULL UNIQUE,
    user_id      bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    sha256       bytea       NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
    scope        text        NOT NULL CHECK (scope IN ('read', 'read_write')),
    expires_at   timestamptz,
    revoked_at   timestamptz,
    burned_at    timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);

-- Append-only record of security-relevant events. Rows can never be changed or removed, even by the application.
CREATE TABLE audit_events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    actor_user_id bigint REFERENCES users (id) ON DELETE SET NULL,
    project_id    bigint,
    action        text        NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    target        text        NOT NULL DEFAULT '' CHECK (length(target) <= 300),
    detail        jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_project ON audit_events (project_id, at DESC);

CREATE FUNCTION refuse_audit_change() RETURNS trigger AS $$
BEGIN
    -- ON DELETE SET NULL on actor_user_id is the one allowed change: it keeps the event when a user is deleted.
    IF TG_OP = 'UPDATE' AND NEW.actor_user_id IS NULL AND OLD.actor_user_id IS NOT NULL
       AND (NEW.id, NEW.at, NEW.project_id, NEW.action, NEW.target, NEW.detail)
           IS NOT DISTINCT FROM (OLD.id, OLD.at, OLD.project_id, OLD.action, OLD.target, OLD.detail) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION refuse_audit_change();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change();
