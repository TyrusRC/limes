//! The egress proxy of the renderer. It is a forward proxy that only reaches public addresses: it resolves the name
//! itself, refuses the name if **any** answer is not public, and connects to an address it checked, so a name that
//! changes its answer between check and use (DNS rebinding) gains nothing. It speaks `CONNECT` and plain `GET` and
//! `HEAD`; request bodies are not forwarded, and one client connection carries one request.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use limes_net::{Resolve, resolve_vetted, vet_url};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use url::Host;

const MAX_HEAD_BYTES: usize = 32 * 1024;
const MAX_CONNECTIONS: usize = 128;
/// Bytes one connection may move in either direction.
const MAX_TRANSFER_BYTES: u64 = 20 * 1024 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(45);
/// Mail submission between servers: nothing a web page needs, and what a misused renderer would want.
const REFUSED_PORTS: [u16; 1] = [25];

/// Opens the upstream connection; a trait so the rules can be tested without leaving the machine.
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

pub struct SystemDialer;

impl Dial for SystemDialer {
    fn dial(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send {
        TcpStream::connect(address)
    }
}

/// The request header by which the renderer's relay narrows the egress proxy to the addresses the scope gate vetted.
/// It can only narrow: every address still has to pass the proxy's own rules.
const PIN_HEADER: &str = "proxy-limes-addresses";

/// What one capture may reach: the page's own host, on the service's port, 80 or 443, at the addresses the scope gate
/// vetted, which already honours the project's exclusions.
pub(crate) struct Allowed {
    host: String,
    ports: [u16; 3],
    addresses: Vec<IpAddr>,
}

impl Allowed {
    pub(crate) fn new(host: &str, service_port: u16, addresses: &[IpAddr]) -> Self {
        Self {
            host: host.to_owned(),
            ports: [service_port, 80, 443],
            addresses: addresses.to_vec(),
        }
    }

    fn permits(&self, target: &Target) -> bool {
        target.host == self.host && self.ports.contains(&target.port)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Request {
    /// The addresses of [`PIN_HEADER`].
    pin: Option<Vec<IpAddr>>,
    authority: Target,
    /// `None` for `CONNECT`; otherwise the head to send upstream.
    forward: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Target {
    host: String,
    literal: Option<IpAddr>,
    port: u16,
}

/// The host and port of `authority`, refused unless the URL policy of `limes-net` allows it.
fn target(authority: &str) -> Option<Target> {
    if authority.contains(['/', '?', '#', '@']) {
        return None;
    }
    let url = vet_url(&format!("http://{authority}/")).ok()?;
    let port = url.port_or_known_default()?;
    if REFUSED_PORTS.contains(&port) {
        return None;
    }
    let (host, literal) = match url.host()? {
        Host::Domain(name) => (name.to_owned(), None),
        Host::Ipv4(address) => (address.to_string(), Some(IpAddr::V4(address))),
        Host::Ipv6(address) => (address.to_string(), Some(IpAddr::V6(address))),
    };
    Some(Target {
        host,
        literal,
        port,
    })
}

/// Reads the request head into the request to make, or the status to answer with.
fn parse(head: &str) -> Result<Request, u16> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(uri), Some(version), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(400);
    };
    if !version.starts_with("HTTP/1.") {
        return Err(400);
    }
    let pin = lines
        .clone()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case(PIN_HEADER))
        .map(|(_, list)| {
            list.split(',')
                .filter_map(|text| text.trim().parse().ok())
                .collect()
        });
    if method == "CONNECT" {
        // The port is required: without it `vet_url` would assume 80.
        let has_port = uri
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok());
        let authority = has_port.then(|| target(uri)).flatten().ok_or(403_u16)?;
        return Ok(Request {
            pin,
            authority,
            forward: None,
        });
    }
    if method != "GET" && method != "HEAD" {
        return Err(405);
    }
    let rest = uri.strip_prefix("http://").ok_or(400_u16)?;
    let (authority_text, path) = match rest.find(['/', '?']) {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let authority = target(authority_text).ok_or(403_u16)?;
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut forward = format!(
        "{method} {slash}{path} HTTP/1.1\r\nHost: {authority_text}\r\nConnection: close\r\n"
    );
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, _) = line.split_once(':').ok_or(400_u16)?;
        if line.contains(['\r', '\n', '\0']) || name.is_empty() || name.contains([' ', '\t']) {
            return Err(400);
        }
        let name = name.to_ascii_lowercase();
        let dropped = name.starts_with("proxy-")
            || matches!(
                name.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "content-length"
                    | "transfer-encoding"
                    | "upgrade"
                    | "te"
                    | "trailer"
                    | "expect"
            );
        if !dropped {
            forward.push_str(line);
            forward.push_str("\r\n");
        }
    }
    forward.push_str("\r\n");
    Ok(Request {
        pin,
        authority,
        forward: Some(forward),
    })
}

/// Reads up to and including the blank line. Returns the head and whatever was read past it.
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(at + 4);
            buffer.truncate(at);
            return Some((String::from_utf8(buffer).ok()?, rest));
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 || buffer.len() + read > MAX_HEAD_BYTES {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn reply(client: &mut (impl AsyncWrite + Unpin), status: u16) {
    let text =
        format!("HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(text.as_bytes()).await;
    let _ = client.shutdown().await;
}

/// Connects to a checked address of the target.
async fn connect<R: Resolve, D: Dial>(
    resolver: &R,
    dialer: &D,
    target: &Target,
    pin: Option<&[IpAddr]>,
) -> Result<TcpStream, u16> {
    // A literal was already checked by the URL policy.
    let addresses = match target.literal {
        Some(address) => vec![address],
        None => resolve_vetted(resolver, &target.host)
            .await
            .map_err(|_| 403_u16)?,
    };
    let mut addresses = addresses;
    if let Some(pin) = pin {
        addresses.retain(|address| pin.contains(address));
        if addresses.is_empty() {
            return Err(403);
        }
    }
    for address in addresses {
        if let Ok(Ok(stream)) = timeout(
            DIAL_TIMEOUT,
            dialer.dial(SocketAddr::new(address, target.port)),
        )
        .await
        {
            return Ok(stream);
        }
    }
    Err(502)
}

async fn handle<S, R: Resolve, D: Dial>(
    mut client: S,
    resolver: &R,
    dialer: &D,
    only: Option<&Allowed>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Some((head, early))) = timeout(HEAD_TIMEOUT, read_head(&mut client)).await else {
        return;
    };
    let request = match parse(&head) {
        Ok(request) => request,
        Err(status) => return reply(&mut client, status).await,
    };
    // Dropped without an answer, so that the browser has no page to take a picture of.
    if only.is_some_and(|allowed| !allowed.permits(&request.authority)) {
        return;
    }
    let pin = only.map_or(request.pin.as_deref(), |allowed| Some(&allowed.addresses));
    let mut upstream = match connect(resolver, dialer, &request.authority, pin).await {
        Ok(upstream) => upstream,
        Err(status) => {
            tracing::info!(host = %request.authority.host, port = request.authority.port, status, "refused");
            return reply(&mut client, status).await;
        }
    };
    match request.forward {
        None => {
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
                || upstream.write_all(&early).await.is_err()
            {
                return;
            }
            let (client_read, mut client_write) = tokio::io::split(client);
            let (upstream_read, mut upstream_write) = upstream.into_split();
            let mut sent = client_read.take(MAX_TRANSFER_BYTES);
            let mut received = upstream_read.take(MAX_TRANSFER_BYTES);
            // Either end closing ends the tunnel.
            tokio::select! {
                _ = tokio::io::copy(&mut sent, &mut upstream_write) => {}
                _ = tokio::io::copy(&mut received, &mut client_write) => {}
            }
        }
        Some(forward) => {
            if upstream.write_all(forward.as_bytes()).await.is_err() {
                return;
            }
            // The client must not put a second request, for another host, on this connection.
            let Some((response, body)) = read_head(&mut upstream).await else {
                return reply(&mut client, 502).await;
            };
            let mut head = String::new();
            for line in response.split("\r\n") {
                let lower = line.to_ascii_lowercase();
                if !lower.starts_with("connection:") && !lower.starts_with("keep-alive:") {
                    head.push_str(line);
                    head.push_str("\r\n");
                }
            }
            head.push_str("Connection: close\r\n\r\n");
            if client.write_all(head.as_bytes()).await.is_err()
                || client.write_all(&body).await.is_err()
            {
                return;
            }
            let _ = tokio::io::copy(&mut upstream.take(MAX_TRANSFER_BYTES), &mut client).await;
            let _ = client.shutdown().await;
        }
    }
}

/// Serves until the listener fails.
pub async fn serve<R, D>(listener: TcpListener, resolver: R, dialer: D) -> io::Result<()>
where
    R: Resolve + Send + Sync + 'static,
    D: Dial,
{
    serve_shared(listener, Arc::new((resolver, dialer)), None).await
}

/// Where clients of a proxy come from.
pub(crate) trait Accept: Send + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn next(&mut self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

impl Accept for TcpListener {
    type Stream = TcpStream;
    async fn next(&mut self) -> io::Result<TcpStream> {
        Ok(self.accept().await?.0)
    }
}

impl Accept for UnixListener {
    type Stream = UnixStream;
    async fn next(&mut self) -> io::Result<UnixStream> {
        Ok(self.accept().await?.0)
    }
}

/// [`serve`] over shared parts; with `only`, no other host is reached.
pub(crate) async fn serve_shared<A, R, D>(
    mut listener: A,
    shared: Arc<(R, D)>,
    only: Option<Arc<Allowed>>,
) -> io::Result<()>
where
    A: Accept,
    R: Resolve + Send + Sync + 'static,
    D: Dial,
{
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let client = listener.next().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let shared = Arc::clone(&shared);
        let only = only.clone();
        tokio::spawn(async move {
            let (resolver, dialer) = &*shared;
            let _ = timeout(
                CONNECTION_TIMEOUT,
                handle(client, resolver, dialer, only.as_deref()),
            )
            .await;
            drop(permit);
        });
    }
}

/// In the renderer container: passes what `only` permits on to the egress proxy at `upstream`, with the vetted
/// addresses, and drops everything else. The egress proxy applies the address rules and takes one request per
/// connection.
pub(crate) async fn relay(listener: TcpListener, upstream: Arc<str>, only: Arc<Allowed>) {
    while let Ok((mut client, _)) = listener.accept().await {
        let (upstream, only) = (Arc::clone(&upstream), Arc::clone(&only));
        tokio::spawn(timeout(CONNECTION_TIMEOUT, async move {
            let Ok(Some((head, early))) = timeout(HEAD_TIMEOUT, read_head(&mut client)).await
            else {
                return;
            };
            if !parse(&head).is_ok_and(|request| only.permits(&request.authority)) {
                return;
            }
            let Ok(mut server) = TcpStream::connect(&*upstream).await else {
                return;
            };
            let head = pinned(&head, &only.addresses);
            if server.write_all(head.as_bytes()).await.is_ok()
                && server.write_all(&early).await.is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        }));
    }
}

/// `head` with [`PIN_HEADER`] naming `addresses`, in place of any the browser sent.
fn pinned(head: &str, addresses: &[IpAddr]) -> String {
    let mut lines = head.split("\r\n");
    let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    let mut out = format!(
        "{}\r\n{PIN_HEADER}: {}\r\n",
        lines.next().unwrap_or_default(),
        list.join(",")
    );
    for line in lines {
        let is_pin = line
            .split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case(PIN_HEADER));
        if !is_pin && !line.is_empty() {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `public.example` is public; `rebind.example` turns private after its first answer; `mixed.example` has both.
    struct Names(AtomicUsize);

    impl Resolve for Names {
        async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
            let addresses: &[&str] = match host {
                "public.example" => &["93.184.216.34"],
                "mixed.example" => &["93.184.216.34", "10.0.0.1"],
                "metadata.example" => &["169.254.169.254"],
                "rebind.example" if self.0.fetch_add(1, Ordering::SeqCst) == 0 => {
                    &["93.184.216.34"]
                }
                "rebind.example" => &["127.0.0.1"],
                _ => return Err(io::Error::from(io::ErrorKind::NotFound)),
            };
            Ok(addresses.iter().map(|text| text.parse().unwrap()).collect())
        }
    }

    /// Records what was dialled and answers from a local server instead.
    #[derive(Clone)]
    struct Local(SocketAddr, Arc<Mutex<Vec<SocketAddr>>>);

    impl Dial for Local {
        fn dial(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send {
            self.1.lock().unwrap().push(address);
            TcpStream::connect(self.0)
        }
    }

    /// A proxy and an upstream that echoes the request head it got as the body of its answer.
    async fn proxy() -> (SocketAddr, Local) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = Local(upstream.local_addr().unwrap(), Arc::default());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let (head, _) = read_head(&mut stream).await.unwrap();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{head}",
                    head.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Names(AtomicUsize::new(0)), dialer.clone()));
        (address, dialer)
    }

    async fn ask(proxy: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = [0; 2048];
        let mut text = String::new();
        loop {
            let read = timeout(Duration::from_millis(500), stream.read(&mut answer)).await;
            match read {
                Ok(Ok(read)) if read > 0 => {
                    text.push_str(&String::from_utf8_lossy(&answer[..read]))
                }
                _ => return text,
            }
        }
    }

    fn get(url: &str) -> String {
        format!(
            "GET {url} HTTP/1.1\r\nHost: ignored\r\nProxy-Authorization: x\r\nAccept: */*\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn non_public_targets_are_refused_before_any_connection() {
        let (proxy, dialer) = proxy().await;
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "2130706433",
            "0x7f.1",
            "[::1]",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[::ffff:127.0.0.1]",
            "localhost",
            "postgres",
            "metadata.google.internal",
            "mixed.example",
            "metadata.example",
            "nope.example",
            "user@public.example",
        ] {
            let tunnel = ask(proxy, &format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n")).await;
            assert!(tunnel.starts_with("HTTP/1.1 403"), "{host}: {tunnel}");
            let plain = ask(proxy, &get(&format!("http://{host}/"))).await;
            assert!(plain.starts_with("HTTP/1.1 403"), "{host}: {plain}");
        }
        let mail = ask(proxy, "CONNECT public.example:25 HTTP/1.1\r\n\r\n").await;
        assert!(mail.starts_with("HTTP/1.1 403"));
        let post = ask(proxy, "POST http://public.example/ HTTP/1.1\r\n\r\n").await;
        assert!(post.starts_with("HTTP/1.1 405"));
        assert!(dialer.1.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_name_that_turns_private_is_refused_and_the_checked_address_is_dialled() {
        let (proxy, dialer) = proxy().await;
        let first = ask(proxy, &get("http://rebind.example:8080/a?b=1")).await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(first.contains("Connection: close") && !first.contains("keep-alive"));
        assert!(first.contains("GET /a?b=1 HTTP/1.1\r\nHost: rebind.example:8080\r\n"));
        assert!(first.contains("Accept: */*") && !first.contains("Proxy-Authorization"));
        let second = ask(proxy, &get("http://rebind.example:8080/")).await;
        assert!(second.starts_with("HTTP/1.1 403"), "{second}");
        assert_eq!(
            *dialer.1.lock().unwrap(),
            ["93.184.216.34:8080".parse::<SocketAddr>().unwrap()]
        );
    }

    fn allowed(host: &str, address: &str) -> Arc<Allowed> {
        Arc::new(Allowed::new(host, 8443, &[address.parse().unwrap()]))
    }

    #[tokio::test]
    async fn a_one_host_filter_holds_the_host_the_ports_and_the_vetted_addresses() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = Local(upstream.local_addr().unwrap(), Arc::default());
        for (host, pin, asked, expected) in [
            ("public.example", "93.184.216.34", "other.example", ""),
            ("public.example", "93.184.216.34", "public.example:22", ""),
            (
                "public.example",
                "93.184.216.35",
                "public.example:8443",
                "HTTP/1.1 403",
            ),
            (
                "metadata.example",
                "169.254.169.254",
                "metadata.example",
                "HTTP/1.1 403",
            ),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1", "HTTP/1.1 403"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let parts = Arc::new((Names(AtomicUsize::new(0)), dialer.clone()));
            tokio::spawn(serve_shared(listener, parts, Some(allowed(host, pin))));
            let answer = ask(address, &get(&format!("http://{asked}/"))).await;
            assert!(answer.starts_with(expected), "{asked}: {answer}");
            assert_eq!(answer.is_empty(), expected.is_empty(), "{asked}: {answer}");
        }
        assert!(dialer.1.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_relay_passes_on_its_own_pin_which_the_egress_proxy_holds_to() {
        let (egress, dialer) = proxy().await;
        for (pin, expected) in [
            ("93.184.216.35", "HTTP/1.1 403"),
            ("93.184.216.34", "HTTP/1.1 200"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(relay(
                listener,
                Arc::from(egress.to_string()),
                allowed("public.example", pin),
            ));
            // A pin of the browser's own does not count.
            let request = "GET http://public.example/ HTTP/1.1\r\nProxy-Limes-Addresses: 93.184.216.34\r\n\r\n";
            let answer = ask(address, request).await;
            assert!(answer.starts_with(expected), "{pin}: {answer}");
            assert!(
                ask(address, &get("http://rebind.example/"))
                    .await
                    .is_empty()
            );
        }
        assert_eq!(dialer.1.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_public_tunnel_is_opened() {
        let (proxy, dialer) = proxy().await;
        let answer = ask(
            proxy,
            "CONNECT public.example:443 HTTP/1.1\r\n\r\nping\r\n\r\n",
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 200 Connection established"),
            "{answer}"
        );
        assert!(answer.contains("ping"), "{answer}");
        assert_eq!(dialer.1.lock().unwrap()[0].port(), 443);
    }
}
