-- Remediation: a request groups findings that one person or team must fix, with a due date, a status and a
-- message thread; notes attach free text to a finding, a request, a waiver or an asset (plan section 4.2).
-- Every child references its parent through (project_id, id), so the database refuses a row that mixes projects.
CREATE TABLE remediation_requests (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id       bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    title            text        NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    -- The owner is a project member, or a free-text name for someone without an account; never both.
    assignee_user_id bigint,
    owner_name       text        CHECK (length(btrim(owner_name)) BETWEEN 1 AND 100),
    due_date         date,
    status           text        NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'in_progress', 'resolved', 'verified', 'wont_fix')),
    created_by       bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    CHECK (assignee_user_id IS NULL OR owner_name IS NULL),
    FOREIGN KEY (project_id, assignee_user_id) REFERENCES project_members (project_id, user_id)
        ON DELETE SET NULL (assignee_user_id)
);
CREATE INDEX remediation_requests_project ON remediation_requests (project_id, status, due_date);

CREATE TABLE remediation_items (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    request_id bigint      NOT NULL,
    finding_id bigint      NOT NULL,
    added_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (request_id, finding_id),
    FOREIGN KEY (project_id, request_id) REFERENCES remediation_requests (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX remediation_items_finding ON remediation_items (finding_id);

CREATE TABLE remediation_messages (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    request_id bigint      NOT NULL,
    author_id  bigint      REFERENCES users (id) ON DELETE SET NULL,
    body       text        NOT NULL CHECK (length(btrim(body)) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, request_id) REFERENCES remediation_requests (project_id, id) ON DELETE CASCADE
);
CREATE INDEX remediation_messages_request ON remediation_messages (request_id, created_at);

-- The legal status moves. verified is final; a request that was closed as wont_fix can only be reopened.
CREATE FUNCTION enforce_remediation_transition() RETURNS trigger AS $$
BEGIN
    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;
    IF NOT ((OLD.status = 'open' AND NEW.status IN ('in_progress', 'resolved', 'wont_fix'))
         OR (OLD.status = 'in_progress' AND NEW.status IN ('open', 'resolved', 'wont_fix'))
         OR (OLD.status = 'resolved' AND NEW.status IN ('in_progress', 'verified', 'wont_fix'))
         OR (OLD.status = 'wont_fix' AND NEW.status = 'open')) THEN
        RAISE EXCEPTION 'illegal remediation status change % -> %', OLD.status, NEW.status
            USING ERRCODE = 'P0001';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER remediation_requests_transition BEFORE UPDATE OF status ON remediation_requests
    FOR EACH ROW EXECUTE FUNCTION enforce_remediation_transition();

CREATE TABLE notes (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    author_id      bigint      REFERENCES users (id) ON DELETE SET NULL,
    body           text        NOT NULL CHECK (length(btrim(body)) BETWEEN 1 AND 4000),
    created_at     timestamptz NOT NULL DEFAULT now(),
    finding_id     bigint,
    remediation_id bigint,
    waiver_id      bigint,
    asset_id       bigint,
    CHECK (num_nonnulls(finding_id, remediation_id, waiver_id, asset_id) = 1),
    FOREIGN KEY (project_id, finding_id)     REFERENCES findings (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, remediation_id) REFERENCES remediation_requests (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, waiver_id)      REFERENCES waivers (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, asset_id)       REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX notes_finding ON notes (finding_id) WHERE finding_id IS NOT NULL;
CREATE INDEX notes_asset ON notes (asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX notes_remediation ON notes (remediation_id) WHERE remediation_id IS NOT NULL;
CREATE INDEX notes_waiver ON notes (waiver_id) WHERE waiver_id IS NOT NULL;
