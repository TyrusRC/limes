-- At most one run in flight per root asset, enforced by the database so two racing starts cannot both win.
CREATE UNIQUE INDEX scan_runs_one_active_per_root ON scan_runs (project_id, root_asset_id)
    WHERE status IN ('queued', 'running', 'cancelling');
