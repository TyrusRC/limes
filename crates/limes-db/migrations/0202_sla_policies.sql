-- Days-to-fix per severity, configurable per project. A severity without a row here uses the built-in default
-- (limes_db::sla::DEFAULT_DAYS); a project only gets a row once it overrides a severity.
CREATE TABLE sla_policies (
    project_id bigint  NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    severity   smallint NOT NULL CHECK (severity BETWEEN 0 AND 4),
    days       integer NOT NULL CHECK (days BETWEEN 1 AND 3650),
    PRIMARY KEY (project_id, severity)
);
