//! `limes doctor`: checks a native install and says how to fix what is wrong. Only required checks make it fail.
//! Nothing secret is printed: no file contents, no database URL, no database error text, and secret files are
//! named by the variable that points at them (a secret pasted into such a variable would otherwise be shown).

use crate::migrate;
use limes_checks::geo::{self, GeoIp};
use limes_config::Config;
use limes_notify::SmtpConfig;
use limes_pipeline::tool_check::{ToolState, check_tool, pinned_version, probe_program};
use limes_pipeline::{Tool, ToolPaths, WorkerConfig};
use secrecy::ExposeSecret;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DATABASE_TIMEOUT: Duration = Duration::from_secs(10);
/// The oldest PostgreSQL major version the queries are written for.
const MIN_POSTGRES_MAJOR: i32 = 15;
/// Write or execute for the group, or anything for others. Group read is a normal layout (`root:limes 0640`).
const FORBIDDEN_SECRET_MODE: u32 = 0o037;
/// Variables that name a file holding a secret; the first one is always needed.
const SECRET_FILES: [&str; 5] = [
    "LIMES_SECRET_KEY_FILE",
    "DATABASE_URL_FILE",
    "LIMES_OIDC_CLIENT_SECRET_FILE",
    "LIMES_SMTP_PASSWORD_FILE",
    "LIMES_CERTSPOTTER_KEY_FILE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    /// Something optional is missing or unusual.
    Warn,
    /// Limes will not work, or not safely.
    Fail,
}

#[derive(Debug)]
struct Check {
    level: Level,
    name: String,
    detail: String,
    fix: Option<String>,
}

impl Check {
    fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            level: Level::Ok,
            name: name.into(),
            detail: detail.into(),
            fix: None,
        }
    }

    fn problem(
        level: Level,
        name: impl Into<String>,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            level,
            name: name.into(),
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::problem(Level::Fail, name, detail, fix)
    }

    fn warn(name: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::problem(Level::Warn, name, detail, fix)
    }
}

impl fmt::Display for Check {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.level {
            Level::Ok => "OK  ",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        write!(formatter, "{level} {}: {}", self.name, self.detail)?;
        if let Some(fix) = &self.fix {
            write!(formatter, " (fix: {fix})")?;
        }
        Ok(())
    }
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub async fn run() -> Result<(), String> {
    let config = Config::from_env();
    let worker = WorkerConfig::from_env();
    let mut checks = Vec::new();

    let fix = "set the named variable, see docs/configuration.md";
    checks.push(match &config {
        Ok(_) => Check::ok("config", "web settings are valid"),
        Err(error) => Check::fail("config", error.to_string(), fix),
    });
    checks.push(match &worker {
        Ok(_) => Check::ok("worker config", "worker settings are valid"),
        Err(error) => Check::fail("worker config", error.to_string(), fix),
    });
    if let Err(error) = SmtpConfig::from_env() {
        checks.push(Check::warn(
            "mail config",
            format!("email alerts are off: {error}"),
            "correct the LIMES_SMTP_* settings",
        ));
    }

    for (index, variable) in SECRET_FILES.into_iter().enumerate() {
        match setting(variable) {
            Some(path) => checks.push(secret_file_check(variable, Path::new(&path))),
            None if index == 0 => checks.push(Check::fail(
                variable,
                "not set",
                "head -c 32 /dev/urandom | base64 > a file of mode 0600 and name it in this variable",
            )),
            None => {}
        }
    }

    let url = match (&config, &worker) {
        (Ok(config), _) => Some(config.database_url.expose_secret().to_owned()),
        (Err(_), Ok(worker)) => Some(worker.database_url.clone()),
        (Err(_), Err(_)) => None,
    };
    match url {
        Some(url) => checks.extend(database_checks(&url).await),
        None => checks.push(Check::warn(
            "database",
            "not checked because the configuration is invalid",
            "fix the configuration and run doctor again",
        )),
    }

    let tools_dir = match &worker {
        Ok(worker) => Some(worker.tools_dir.clone()),
        Err(_) => setting("LIMES_TOOLS_DIR").map(PathBuf::from),
    };
    let (nuclei, nmap) = worker
        .as_ref()
        .map_or((true, true), |worker| (worker.nuclei, worker.nmap));
    match tools_dir.as_deref().map(ToolPaths::new) {
        Some(Ok(tools)) => checks.extend(tool_checks(&tools, nuclei, nmap).await),
        _ => checks.push(Check::fail(
            "tools",
            "LIMES_TOOLS_DIR is not set to an absolute path",
            "install the tools with scripts/fetch-tools.sh and set LIMES_TOOLS_DIR to that directory",
        )),
    }

    let work_dir = match &worker {
        Ok(worker) => worker.work_dir.clone(),
        Err(_) => setting("LIMES_WORK_DIR")
            .map_or_else(|| std::env::temp_dir().join("limes-work"), PathBuf::from),
    };
    checks.push(work_dir_check(&work_dir));

    checks.extend(sandbox_checks().await);
    checks.push(location_data_check(
        setting("LIMES_GEOIP_DIR").map(PathBuf::from).as_deref(),
    ));

    for check in &checks {
        println!("{check}");
    }
    outcome(&checks)
}

/// The data behind the country, network and provider tags. All of it is optional.
fn location_data_check(directory: Option<&Path>) -> Check {
    const NAME: &str = "location data";
    let fix = "run scripts/fetch-geoip.sh into the directory LIMES_GEOIP_DIR names, then restart";
    let Some(directory) = directory else {
        return Check::warn(
            NAME,
            "LIMES_GEOIP_DIR is not set: addresses are only tagged public or private",
            fix,
        );
    };
    let (_, problems) = GeoIp::load(directory);
    let missing: Vec<&str> = [geo::COUNTRY_FILE, geo::ASN_FILE, geo::RANGES_FILE]
        .into_iter()
        .filter(|name| !directory.join(name).is_file())
        .collect();
    if !problems.is_empty() {
        Check::warn(NAME, problems.join("; "), fix)
    } else if !missing.is_empty() {
        Check::warn(NAME, format!("missing {}", missing.join(", ")), fix)
    } else {
        Check::ok(NAME, "country, network and provider files can be read")
    }
}

fn outcome(checks: &[Check]) -> Result<(), String> {
    match checks
        .iter()
        .filter(|check| check.level == Level::Fail)
        .count()
    {
        0 => Ok(()),
        failed => Err(format!("{failed} required check(s) failed")),
    }
}

fn secret_file_check(variable: &str, path: &Path) -> Check {
    match fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() => Check::fail(
            variable,
            "does not name a regular file",
            "point it at the secret file",
        ),
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & FORBIDDEN_SECRET_MODE == 0 {
                Check::ok(variable, format!("file mode {mode:04o}"))
            } else {
                Check::fail(
                    variable,
                    format!("file mode {mode:04o} is too open"),
                    format!("chmod 0600 \"${variable}\" (0640 if the service reads it by group)"),
                )
            }
        }
        Err(error) => Check::fail(
            variable,
            format!("cannot inspect the file: {}", error.kind()),
            "create it and let the service user read it; run doctor as that user",
        ),
    }
}

/// Says what kind of failure it was without quoting the driver, whose text can repeat parts of the URL.
fn connection_problem(error: &sqlx::Error) -> (&'static str, &'static str) {
    let code = error
        .as_database_error()
        .and_then(|database| database.code());
    match code.as_deref() {
        Some("28P01" | "28000") => (
            "the server refused the user or password",
            "correct the user and password in DATABASE_URL",
        ),
        Some("3D000") => (
            "the database does not exist",
            "create it with createdb, owned by the user in DATABASE_URL",
        ),
        _ => (
            "cannot connect",
            "start PostgreSQL and check host, port and TLS options in DATABASE_URL",
        ),
    }
}

async fn database_checks(url: &str) -> Vec<Check> {
    let connected = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DATABASE_TIMEOUT)
        .connect(url)
        .await;
    let pool = match connected {
        Ok(pool) => pool,
        Err(error) => {
            let (detail, fix) = connection_problem(&error);
            return vec![Check::fail("database", detail, fix)];
        }
    };
    let checks = vec![
        Check::ok("database", "connected"),
        version_check(&pool).await,
        migration_check(&pool).await,
    ];
    pool.close().await;
    checks
}

async fn version_check(pool: &PgPool) -> Check {
    let version: Result<i32, sqlx::Error> =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::int4")
            .fetch_one(pool)
            .await;
    match version.map(|number| number / 10_000) {
        Ok(major) if major >= MIN_POSTGRES_MAJOR => {
            Check::ok("database version", format!("PostgreSQL {major}"))
        }
        Ok(major) => Check::fail(
            "database version",
            format!("PostgreSQL {major} is too old"),
            format!("upgrade to PostgreSQL {MIN_POSTGRES_MAJOR} or later"),
        ),
        Err(_) => Check::fail(
            "database version",
            "cannot be read",
            "check that the server is PostgreSQL",
        ),
    }
}

async fn migration_check(pool: &PgPool) -> Check {
    match migrate::status(pool).await {
        Err(_) => Check::fail(
            "migrations",
            "cannot be read",
            "grant the user in DATABASE_URL access to its database",
        ),
        Ok(status) if status.unknown > 0 => Check::fail(
            "migrations",
            format!("{} applied by a newer limes", status.unknown),
            "install that version of limes or restore a backup",
        ),
        Ok(status) if status.changed + status.failed > 0 => Check::fail(
            "migrations",
            format!("{} changed, {} unfinished", status.changed, status.failed),
            "restore a backup, see docs/operations.md",
        ),
        Ok(status) if status.pending > 0 => Check::fail(
            "migrations",
            format!("{} pending", status.pending),
            "run `limes migrate`",
        ),
        Ok(_) => Check::ok("migrations", "up to date"),
    }
}

async fn tool_checks(tools: &ToolPaths, nuclei: bool, nmap: bool) -> Vec<Check> {
    let mut checks = Vec::new();
    for tool in Tool::ALL {
        let state = check_tool(tools, tool).await;
        let required = match tool {
            Tool::Nmap => nmap,
            Tool::Nuclei => nuclei,
            _ => true,
        };
        checks.push(tool_check_line(tool, state, required));
    }
    if nuclei {
        let directory = tools.nuclei_templates_dir();
        checks.push(if directory.join("http").is_dir() {
            Check::ok("nuclei templates", "present")
        } else {
            Check::fail(
                "nuclei templates",
                format!("not found in {}", directory.display()),
                "run scripts/fetch-tools.sh, or set LIMES_NUCLEI=false",
            )
        });
    }
    checks
}

fn tool_check_line(tool: Tool, state: ToolState, required: bool) -> Check {
    let name = tool.binary_name();
    let pinned = pinned_version(tool).unwrap_or("unknown");
    let fix = if tool == Tool::Nmap {
        "install the nmap package and link it into LIMES_TOOLS_DIR, or set LIMES_NMAP=false"
            .to_owned()
    } else {
        format!("install {name} {pinned} into LIMES_TOOLS_DIR with scripts/fetch-tools.sh")
    };
    // nmap comes from the distribution, whose version this project does not choose.
    let level = if required { Level::Fail } else { Level::Warn };
    match state {
        ToolState::Pinned { version } => Check::ok(name, version),
        ToolState::Different { found, pinned } => Check::problem(
            if tool == Tool::Nmap {
                Level::Warn
            } else {
                level
            },
            name,
            format!("version {found}, this build pins {pinned}"),
            fix,
        ),
        ToolState::Missing => Check::problem(level, name, "not found or not executable", fix),
        ToolState::Unusable => Check::problem(level, name, "did not report a version", fix),
    }
}

/// Creates and removes a file, which also catches read-only mounts that the mode bits do not show.
fn can_write(directory: &Path) -> io::Result<()> {
    let probe = directory.join(format!(".limes-doctor-{}", std::process::id()));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    fs::remove_file(probe)
}

fn work_dir_check(work_dir: &Path) -> Check {
    let fix = format!(
        "install -d -m 0700 -o <service user> {}, or set LIMES_WORK_DIR",
        work_dir.display()
    );
    if work_dir.exists() {
        return match can_write(work_dir) {
            Ok(()) => Check::ok("work dir", format!("{} is writable", work_dir.display())),
            Err(error) => Check::fail(
                "work dir",
                format!("{} is not writable: {}", work_dir.display(), error.kind()),
                fix,
            ),
        };
    }
    let parent = work_dir.ancestors().skip(1).find(|path| path.exists());
    match parent.map(can_write) {
        Some(Ok(())) => Check::ok(
            "work dir",
            format!("{} will be created by the worker", work_dir.display()),
        ),
        _ => Check::fail(
            "work dir",
            format!(
                "{} does not exist and cannot be created",
                work_dir.display()
            ),
            fix,
        ),
    }
}

/// Only screenshots taken without a container need the sandbox, so neither line is ever a failure.
async fn sandbox_checks() -> Vec<Check> {
    let bwrap = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .map(Path::new)
        .find(|path| path.is_file());
    let Some(bwrap) = bwrap else {
        return vec![Check::warn(
            "bwrap",
            "not installed (optional: screenshots without a container); user namespaces not checked",
            "install the bubblewrap package",
        )];
    };
    let arguments = ["--unshare-user", "--ro-bind", "/", "/", "/bin/true"];
    let works = probe_program(bwrap, &arguments)
        .await
        .is_some_and(|probe| probe.success);
    vec![
        Check::ok("bwrap", "installed"),
        if works {
            Check::ok("user namespaces", "usable without privileges")
        } else {
            Check::warn(
                "user namespaces",
                "bwrap cannot create one (optional: screenshots without a container)",
                "allow bwrap in AppArmor (Ubuntu) or set sysctl kernel.unprivileged_userns_clone=1 (Debian)",
            )
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new directory under the system temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("limes-doctor-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn open_secret_files_fail_and_are_named_by_variable() {
        let scratch = Scratch::new("secret");
        let file = scratch.0.join("key-value-that-must-not-show");
        fs::write(&file, "secret").unwrap();
        for (mode, level) in [
            (0o600, Level::Ok),
            (0o400, Level::Ok),
            (0o640, Level::Ok),
            (0o660, Level::Fail),
            (0o644, Level::Fail),
        ] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let check = secret_file_check("LIMES_SECRET_KEY_FILE", &file);
            assert_eq!(check.level, level, "{mode:o}");
            assert!(!check.to_string().contains("must-not-show"));
        }
        let missing = secret_file_check("LIMES_SECRET_KEY_FILE", &scratch.0.join("must-not-show"));
        assert_eq!(missing.level, Level::Fail);
        assert!(!missing.to_string().contains("must-not-show"));
    }

    #[test]
    fn only_required_problems_fail_the_run() {
        let optional = [
            tool_check_line(Tool::Nmap, ToolState::Missing, false),
            tool_check_line(
                Tool::Nmap,
                ToolState::Different {
                    found: "7.80".to_owned(),
                    pinned: "7.95".to_owned(),
                },
                true,
            ),
        ];
        assert!(optional.iter().all(|check| check.level == Level::Warn));
        assert!(outcome(&optional).is_ok());
        let required = [tool_check_line(Tool::Groma, ToolState::Missing, true)];
        assert!(required[0].to_string().starts_with("FAIL groma: "));
        assert!(required[0].to_string().contains("(fix: install groma "));
        assert!(outcome(&required).is_err());
    }

    #[test]
    fn the_work_directory_may_exist_or_be_creatable() {
        let scratch = Scratch::new("work");
        assert_eq!(work_dir_check(&scratch.0).level, Level::Ok);
        assert_eq!(work_dir_check(&scratch.0.join("a/b")).level, Level::Ok);
        let file = scratch.0.join("file");
        fs::write(&file, "").unwrap();
        assert_eq!(work_dir_check(&file).level, Level::Fail);
        assert_eq!(work_dir_check(&file.join("below")).level, Level::Fail);
    }

    #[tokio::test]
    async fn an_unreachable_database_fails_without_the_password() {
        let checks = database_checks("postgres://limes:hunter2-pw@127.0.0.1:1/limes").await;
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].level, Level::Fail);
        assert!(!checks[0].to_string().contains("hunter2"));
    }

    #[sqlx::test]
    async fn an_unmigrated_database_asks_for_migrate(pool: PgPool) {
        let check = migration_check(&pool).await;
        assert_eq!(check.level, Level::Fail);
        assert!(check.to_string().contains("limes migrate"));
        migrate::apply(&pool).await.unwrap();
        assert_eq!(migration_check(&pool).await.level, Level::Ok);
    }
}
