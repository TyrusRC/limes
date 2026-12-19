//! Per-job scratch directories (`<work>/<project>/<run>/<job>-<attempt>`): removed when the job ends, and stale
//! leftovers of a crashed worker are swept at start-up. Nothing here follows a symlink, so a link planted in the
//! work directory cannot lead the removal outside it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A job directory untouched for this long belongs to a dead worker (stage timeouts are far shorter).
pub(crate) const STALE_JOB_DIR_AGE: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) fn job_dir_path(
    work_dir: &Path,
    project_id: i64,
    run_id: i64,
    job_name: &str,
) -> PathBuf {
    work_dir
        .join(project_id.to_string())
        .join(run_id.to_string())
        .join(job_name)
}

/// Removes a job directory, then its run and project parents when they are left empty.
pub(crate) fn remove_job_dir(job_dir: &Path) {
    if let Err(error) = fs::remove_dir_all(job_dir)
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "could not remove a job directory");
        return;
    }
    // `remove_dir` only succeeds on an empty directory, so a sibling job's directory is never touched.
    for parent in job_dir.ancestors().skip(1).take(2) {
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
}

/// Removes job directories older than `max_age`. Returns how many were removed. Only real directories at the
/// expected depth are considered; symlinks (at any level) are skipped, never followed or deleted.
pub(crate) fn sweep_stale_job_dirs(work_dir: &Path, max_age: Duration) -> usize {
    let now = SystemTime::now();
    let mut removed = 0;
    for project in real_subdirectories(work_dir) {
        for run in real_subdirectories(&project) {
            for job in real_subdirectories(&run) {
                if is_older_than(&job, now, max_age) {
                    remove_job_dir(&job);
                    removed += 1;
                }
            }
        }
    }
    removed
}

/// A scratch directory that can hold header values older than this belongs to a dead worker.
pub(crate) const STALE_SCRATCH_AGE: Duration = Duration::from_secs(60 * 60);
const SECRET_SCRATCH_NAMES: [&str; 2] = ["secrets", "vigil-out"];

/// Removes `secrets` and `vigil-out*` directories left inside job directories (kept after a failure, or by a crash)
/// once they are `max_age` old. Returns how many were removed. Symlinks are never followed.
pub(crate) fn sweep_stale_scratch(work_dir: &Path, max_age: Duration) -> usize {
    let now = SystemTime::now();
    let mut removed = 0;
    for project in real_subdirectories(work_dir) {
        for run in real_subdirectories(&project) {
            for job in real_subdirectories(&run) {
                for dir in real_subdirectories(&job) {
                    let is_scratch =
                        dir.file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| {
                                SECRET_SCRATCH_NAMES.iter().any(|prefix| {
                                    name == *prefix || name.starts_with(&format!("{prefix}-"))
                                })
                            });
                    if is_scratch
                        && is_older_than(&dir, now, max_age)
                        && fs::remove_dir_all(&dir).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
        }
    }
    removed
}

fn real_subdirectories(parent: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect()
}

fn is_older_than(path: &Path, now: SystemTime, max_age: Duration) -> bool {
    fs::symlink_metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| now.duration_since(modified).ok())
        .is_some_and(|age| age >= max_age)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_job(work: &Path, project: i64, run: i64, job: &str) -> PathBuf {
        let dir = job_dir_path(work, project, run, job);
        fs::create_dir_all(dir.join("vigil-out")).unwrap();
        fs::write(dir.join("stdout.jsonl"), b"x").unwrap();
        dir
    }

    #[test]
    fn removing_a_job_dir_drops_empty_parents_but_keeps_siblings() {
        let work = tempfile::tempdir().unwrap();
        let first = make_job(work.path(), 1, 2, "3-1");
        let second = make_job(work.path(), 1, 2, "4-1");
        remove_job_dir(&first);
        assert!(!first.exists() && second.exists());
        remove_job_dir(&second);
        assert!(!work.path().join("1").exists());
        remove_job_dir(&second);
    }

    #[test]
    fn the_sweep_removes_only_stale_job_dirs() {
        let work = tempfile::tempdir().unwrap();
        let job = make_job(work.path(), 1, 2, "3-1");
        assert_eq!(
            sweep_stale_job_dirs(work.path(), Duration::from_secs(3600)),
            0
        );
        assert!(job.exists());
        assert_eq!(sweep_stale_job_dirs(work.path(), Duration::ZERO), 1);
        assert!(!job.exists());
    }

    #[test]
    fn stale_secret_scratch_goes_while_the_rest_of_the_job_dir_stays() {
        let work = tempfile::tempdir().unwrap();
        let job = make_job(work.path(), 1, 2, "3-1");
        fs::create_dir_all(job.join("vigil-out-1")).unwrap();
        fs::create_dir_all(job.join("secrets")).unwrap();
        fs::create_dir_all(job.join("other")).unwrap();
        assert_eq!(
            sweep_stale_scratch(work.path(), Duration::from_secs(3600)),
            0
        );
        assert_eq!(sweep_stale_scratch(work.path(), Duration::ZERO), 3);
        assert!(job.join("other").exists() && job.join("stdout.jsonl").exists());
        assert!(!job.join("vigil-out").exists() && !job.join("secrets").exists());
    }

    #[test]
    fn the_sweep_never_follows_symlinks_out_of_the_work_dir() {
        let work = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("1/2/3-1");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.txt"), b"keep").unwrap();
        // A linked project directory, a linked run directory and a linked job directory.
        symlink(outside.path().join("1"), work.path().join("1")).unwrap();
        fs::create_dir_all(work.path().join("5")).unwrap();
        symlink(outside.path().join("1/2"), work.path().join("5/2")).unwrap();
        fs::create_dir_all(work.path().join("6/7")).unwrap();
        symlink(&victim, work.path().join("6/7/3-1")).unwrap();
        sweep_stale_job_dirs(work.path(), Duration::ZERO);
        assert!(victim.join("keep.txt").exists());
        assert!(work.path().join("6/7/3-1").is_symlink());
    }
}
