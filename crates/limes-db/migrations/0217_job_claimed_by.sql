-- `jobs.worker_id` is cleared when a job ends, so which worker a failed job ran on is kept separately: the last worker
-- that claimed it. Jobs that ended before this migration have none.
ALTER TABLE jobs ADD COLUMN claimed_by text;
CREATE INDEX jobs_failed_by_worker ON jobs (claimed_by, finished_at) WHERE status IN ('failed', 'dead');
