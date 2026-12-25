//! A real Obscura in the native sandbox. Run by hand:
//! `LIMES_SCREENSHOT_BROWSER=/path/to/obscura cargo test -p limes --test render_obscura -- --ignored`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use limes_net::Resolve;
use limes_render::local::LocalRenderer;
use limes_render::proxy::Dial;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const PUBLIC: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

/// `public.example` is public, `private.example` is not.
struct Names;

impl Resolve for Names {
    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let address = if host == "public.example" {
            "93.184.216.34"
        } else {
            "10.0.0.1"
        };
        Ok(vec![address.parse().unwrap()])
    }
}

/// Records what was dialled and connects to a local server instead.
#[derive(Clone)]
struct Recorded(SocketAddr, Arc<Mutex<Vec<SocketAddr>>>);

impl Dial for Recorded {
    fn dial(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send {
        self.1.lock().unwrap().push(address);
        TcpStream::connect(self.0)
    }
}

#[tokio::test]
#[ignore = "needs Obscura and bubblewrap"]
async fn a_public_page_is_pictured_and_private_addresses_are_refused() {
    let browser = std::env::var("LIMES_SCREENSHOT_BROWSER").unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = Recorded(upstream.local_addr().unwrap(), Arc::default());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = [0; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let answer = if request[..read].starts_with(b"GET /away ") {
                "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\nContent-Length: 0\r\n\r\n"
                    .to_owned()
            } else {
                let body = "<h1>hello</h1><img src=\"http://169.254.169.254/x\">";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    let renderer = LocalRenderer::over(
        browser.into(),
        env!("CARGO_BIN_EXE_limes").into(),
        Names,
        dialer.clone(),
    );
    let shot = renderer
        .capture("http://public.example/", &PUBLIC)
        .await
        .unwrap();
    assert!(limes_render::image::reencode(&shot).is_ok());
    assert!(!dialer.1.lock().unwrap().is_empty());
    assert!(
        renderer
            .capture("http://public.example/away", &PUBLIC)
            .await
            .is_err()
    );
    dialer.1.lock().unwrap().clear();
    // The filter answers 403; whatever the browser shows for that, nothing is dialled.
    let _ = renderer.capture("http://private.example/", &PUBLIC).await;
    assert!(dialer.1.lock().unwrap().is_empty());
}
