//! The native screenshot sandbox, with a shell script in the browser's place. Where bubblewrap or unprivileged user
//! namespaces are missing (some CI runners), the tests that need them say so and pass: there the renderer refuses.

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use limes_render::client::CaptureError;
use limes_render::local::LocalRenderer;

const PUBLIC: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

const HELPER: &str = env!("CARGO_BIN_EXE_limes");

fn sandbox_available() -> bool {
    let works = std::process::Command::new("/usr/bin/bwrap")
        .args(["--unshare-all", "--unshare-user", "--disable-userns"])
        .args(["--ro-bind", "/usr", "/usr"])
        .args([
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
        ])
        .arg("/usr/bin/true")
        .status()
        .is_ok_and(|status| status.success());
    if !works {
        eprintln!("skipped: bubblewrap cannot create a sandbox here");
    }
    works
}

fn script(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("browser");
    std::fs::write(&path, format!("#!/usr/bin/bash\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// Sets `$out` to the path of the picture.
const OUT: &str = r#"url="$4"; out="$6""#;

#[tokio::test]
async fn inside_the_sandbox_there_is_no_direct_network_and_no_host_file() {
    if !sandbox_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("instance.key");
    std::fs::write(&secret, "host-secret-value").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = format!(
        r#"{OUT}
try() {{ (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && echo "$1 open" || echo "$1 refused"; }}
{{
  try 127.0.0.1 {port}
  try 93.184.216.34 80
  cat {secret} 2>/dev/null || echo "secret unreadable"
  cat {manifest} 2>/dev/null || echo "source unreadable"
  cat /etc/passwd 2>/dev/null || echo "passwd unreadable"
  env
}} > "$out""#,
        secret = secret.display(),
        manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
    );
    let seen = LocalRenderer::new(script(dir.path(), &body), HELPER.into())
        .with_read_only("/usr/bin".into())
        .capture("https://public.example/", &PUBLIC)
        .await
        .unwrap();
    let seen = String::from_utf8(seen).unwrap();
    for expected in [
        "127.0.0.1 refused",
        "93.184.216.34 refused",
        "secret unreadable",
        "source unreadable",
        "passwd unreadable",
    ] {
        assert!(seen.contains(expected), "{expected}: {seen}");
    }
    assert!(
        !seen.contains("host-secret-value") && !seen.contains("CARGO"),
        "{seen}"
    );
    assert!(listener.accept().is_err(), "the sandbox reached the host");
}

#[tokio::test]
async fn a_browser_that_does_not_end_is_killed() {
    if !sandbox_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let browser = script(dir.path(), "/usr/bin/sleep 60");
    let started = std::time::Instant::now();
    let shot = LocalRenderer::new(browser, HELPER.into())
        .with_read_only("/usr/bin".into())
        .with_limits("/usr/bin/bwrap".into(), Duration::from_secs(1))
        .capture("https://public.example/", &PUBLIC)
        .await;
    assert_eq!(shot, Err(CaptureError::PageFailed));
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[tokio::test]
async fn without_a_working_sandbox_the_browser_is_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let browser = script(dir.path(), &format!("echo > {}", marker.display()));
    for bwrap in ["/nonexistent/bwrap", "/usr/bin/false"] {
        let shot = LocalRenderer::new(browser.clone(), HELPER.into())
            .with_limits(bwrap.into(), Duration::from_secs(10))
            .capture("https://public.example/", &PUBLIC)
            .await;
        assert!(shot.is_err(), "{bwrap}");
    }
    assert!(!marker.exists());
}
