//! Secret values handed to tools as `@file` arguments, never inline in argv.

use crate::error::ExecError;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const SECRETS_DIR: &str = "secrets";
const SECRET_FILE_MODE: u32 = 0o600;
const SECRETS_DIR_MODE: u32 = 0o700;

/// Writes secrets to `0600` files under `job_dir/secrets/` and deletes them on drop.
///
/// The drop guard runs on every exit path, including unwinding from a panic.
pub struct SecretFiles {
    dir: PathBuf,
}

impl SecretFiles {
    /// Creates `job_dir/secrets/` with mode `0700`.
    pub fn new(job_dir: &Path) -> Result<Self, ExecError> {
        let dir = job_dir.join(SECRETS_DIR);
        DirBuilder::new().mode(SECRETS_DIR_MODE).create(&dir)?;
        Ok(Self { dir })
    }

    /// Stores `value` in a new file called `name` and returns the `@path` argument that refers to it.
    pub fn add(&self, name: &str, value: &str) -> Result<OsString, ExecError> {
        let is_valid = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !is_valid {
            return Err(ExecError::InvalidSecretName);
        }
        let path = self.dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(SECRET_FILE_MODE)
            .open(&path)?;
        file.write_all(value.as_bytes())?;
        let mut argument = OsString::from("@");
        argument.push(path);
        Ok(argument)
    }
}

impl Drop for SecretFiles {
    fn drop(&mut self) {
        // Nothing useful can be done with a failure while dropping (possibly during a panic).
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn path_of(argument: &OsString) -> PathBuf {
        PathBuf::from(argument.to_str().unwrap().strip_prefix('@').unwrap())
    }

    #[test]
    fn writes_private_files_and_returns_at_arguments() {
        let job = tempfile::tempdir().unwrap();
        let secrets = SecretFiles::new(job.path()).unwrap();
        let argument = secrets.add("header-1", "Bearer abcd").unwrap();
        let path = path_of(&argument);
        assert_eq!(path, job.path().join("secrets/header-1"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "Bearer abcd");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn files_are_deleted_on_drop() {
        let job = tempfile::tempdir().unwrap();
        let secrets = SecretFiles::new(job.path()).unwrap();
        secrets.add("a", "value-a").unwrap();
        drop(secrets);
        assert!(!job.path().join("secrets").exists());
    }

    #[test]
    fn files_are_deleted_when_a_panic_unwinds() {
        let job = tempfile::tempdir().unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let secrets = SecretFiles::new(job.path()).unwrap();
            secrets.add("a", "value-a").unwrap();
            panic!("job failed");
        }));
        assert!(result.is_err());
        assert!(!job.path().join("secrets").exists());
    }

    #[test]
    fn rejects_path_like_names_and_duplicates() {
        let job = tempfile::tempdir().unwrap();
        let secrets = SecretFiles::new(job.path()).unwrap();
        for name in ["", "../x", "a/b", "a.b"] {
            assert!(
                matches!(
                    secrets.add(name, "value"),
                    Err(ExecError::InvalidSecretName)
                ),
                "{name}"
            );
        }
        secrets.add("dup", "one").unwrap();
        assert!(matches!(secrets.add("dup", "two"), Err(ExecError::Io(_))));
    }
}
