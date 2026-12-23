-- The audit log page reads one project's events newest first, a page at a time.
CREATE INDEX audit_events_project_page ON audit_events (project_id, id DESC);
