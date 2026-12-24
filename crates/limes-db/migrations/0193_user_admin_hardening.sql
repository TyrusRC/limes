-- What a person decided about someone's rights outranks the identity provider's groups.
-- Set when a person sets the global role: the groups mapping then no longer changes it.
ALTER TABLE users ADD COLUMN global_role_by_hand boolean NOT NULL DEFAULT false;

-- Members someone removed: the groups mapping does not add them again. Adding them by hand deletes the row.
CREATE TABLE project_sso_exclusions (
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_sso_exclusions_user ON project_sso_exclusions (user_id);

-- Wrong codes in a row, kept across restarts and addresses, and until when app codes are refused because of them.
ALTER TABLE user_totp ADD COLUMN failed_count integer NOT NULL DEFAULT 0;
ALTER TABLE user_totp ADD COLUMN locked_until timestamptz;
