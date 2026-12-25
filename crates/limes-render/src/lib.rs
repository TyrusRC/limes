//! Screenshots of web services. Three pieces run in three places:
//!
//! - [`server`] (renderer container): runs a headless browser (Obscura) over one URL and returns the PNG. It holds no secret and
//!   no database access, and everything it returns is untrusted.
//! - [`proxy`] (egress container): the only way out of the renderer's network. It refuses every non-public address,
//!   after resolving names itself, and connects to the address it checked.
//! - [`client`] and [`image`] (worker): asks for a capture and re-encodes the answer before it is stored.
//!
//! Without a renderer container (a native install), [`local`] runs the browser as a child of the worker, inside the
//! bubblewrap [`sandbox`].

pub mod client;
pub mod image;
pub mod local;
pub mod proxy;
pub mod sandbox;
pub mod server;

/// The browser window, and so the largest image accepted from the renderer.
pub const WIDTH: u32 = 1280;
pub const HEIGHT: u32 = 800;
/// Cap on the bytes the renderer may send back for one capture.
pub const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
