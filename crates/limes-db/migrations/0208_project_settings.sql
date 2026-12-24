-- Project settings. An archived project is hidden from the lists and starts no scan, but keeps its data.
ALTER TABLE projects ADD COLUMN archived_at timestamptz;

-- The options a report was made with (target, severity, period); `{}` is the report of the whole project, the only
-- kind the weekly and monthly schedules make. One report per project, period and options.
ALTER TABLE report_runs ADD COLUMN params jsonb NOT NULL DEFAULT '{}';
ALTER TABLE report_runs DROP CONSTRAINT report_runs_project_id_period_key_key;
ALTER TABLE report_runs ADD CONSTRAINT report_runs_project_period_params UNIQUE (project_id, period_key, params);

-- Scheduled reports somebody deleted, so the schedule does not make (and mail) them again.
CREATE TABLE report_dismissals (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    period_key text   NOT NULL CHECK (length(period_key) BETWEEN 1 AND 40),
    PRIMARY KEY (project_id, period_key)
);
