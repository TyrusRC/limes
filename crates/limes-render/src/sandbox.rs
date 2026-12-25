//! The bubblewrap sandbox of a native capture. The browser gets new namespaces (so no network but its own loopback),
//! read-only binds of itself, this program, the system libraries, certificates and fonts, and an empty `tmpfs` to
//! write in. Two unix sockets lead out: one to the egress filter, one for the picture. Inside, [`run_inside`] puts a
//! loopback port in front of the first and runs the browser.
//!
//! There is no unsandboxed path: where bubblewrap or unprivileged user namespaces are missing, there is no picture.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::Command;

use crate::MAX_CAPTURE_BYTES;

/// Paths inside the sandbox.
const PROXY_SOCKET: &str = "/run/limes/proxy.sock";
const RESULT_SOCKET: &str = "/run/limes/result.sock";
const HELPER: &str = "/opt/limes";
const BROWSER: &str = "/opt/browser";
pub(crate) const IMAGE: &str = "/tmp/page.png";
/// The loopback port of the proxy; the namespace is the sandbox's own, so it is always free.
pub(crate) const PROXY_PORT: u16 = 3128;
/// What of the host is visible, where it exists.
const SYSTEM_PATHS: [&str; 6] = [
    "/usr/lib",
    "/usr/lib64",
    "/usr/share/fonts",
    "/etc/fonts",
    "/etc/ssl/certs",
    "/etc/ld.so.cache",
];

pub(crate) struct Mounts<'a> {
    pub browser: &'a Path,
    /// This program.
    pub helper: &'a Path,
    pub proxy_socket: &'a Path,
    pub result_socket: &'a Path,
    /// Further read-only paths; tests only.
    pub extra: &'a [PathBuf],
}

/// The `bwrap` arguments that run [`run_inside`] with `browser_args`.
pub(crate) fn bwrap_args(mounts: &Mounts<'_>, browser_args: Vec<OsString>) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut add = |items: &[&std::ffi::OsStr]| args.extend(items.iter().map(Into::into));
    for flag in [
        "--unshare-all",
        // Not only "try": without a user namespace there is no sandbox, so bubblewrap must fail.
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ] {
        add(&[flag.as_ref()]);
    }
    add(&["--cap-drop".as_ref(), "ALL".as_ref()]);
    for path in SYSTEM_PATHS {
        add(&["--ro-bind-try".as_ref(), path.as_ref(), path.as_ref()]);
    }
    for path in mounts.extra {
        add(&["--ro-bind".as_ref(), path.as_ref(), path.as_ref()]);
    }
    for (from, to) in [
        ("usr/bin", "/bin"),
        ("usr/lib", "/lib"),
        ("usr/lib64", "/lib64"),
    ] {
        add(&["--symlink".as_ref(), from.as_ref(), to.as_ref()]);
    }
    add(&["--proc".as_ref(), "/proc".as_ref()]);
    add(&["--dev".as_ref(), "/dev".as_ref()]);
    add(&[
        "--size".as_ref(),
        "268435456".as_ref(),
        "--tmpfs".as_ref(),
        "/tmp".as_ref(),
    ]);
    for (from, to) in [
        (mounts.browser, BROWSER),
        (mounts.helper, HELPER),
        (mounts.proxy_socket, PROXY_SOCKET),
        (mounts.result_socket, RESULT_SOCKET),
    ] {
        add(&["--ro-bind".as_ref(), from.as_ref(), to.as_ref()]);
    }
    add(&["--setenv".as_ref(), "HOME".as_ref(), "/tmp".as_ref()]);
    add(&["--chdir".as_ref(), "/tmp".as_ref()]);
    add(&[
        "--".as_ref(),
        HELPER.as_ref(),
        "render-sandbox".as_ref(),
        BROWSER.as_ref(),
    ]);
    args.extend(browser_args);
    args
}

/// `limes render-sandbox <browser> <args>...`, only ever run inside [`bwrap_args`]: forwards the loopback proxy port
/// to the filter's socket, runs the browser and sends the picture out.
pub async fn run_inside(command: &[OsString]) -> io::Result<()> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::other("no browser given"))?;
    let listener = TcpListener::bind(("127.0.0.1", PROXY_PORT)).await?;
    let forwarder = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut filter) = UnixStream::connect(PROXY_SOCKET).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut filter).await;
            });
        }
    });
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await;
    forwarder.abort();
    if !status?.success() {
        return Err(io::Error::other("the browser did not finish"));
    }
    let size = tokio::fs::metadata(IMAGE).await?.len();
    if usize::try_from(size).map_or(true, |size| size > MAX_CAPTURE_BYTES) {
        return Err(io::Error::other("the picture is too large"));
    }
    let image = tokio::fs::read(IMAGE).await?;
    let mut out = UnixStream::connect(RESULT_SOCKET).await?;
    out.write_all(&image).await?;
    out.shutdown().await
}
