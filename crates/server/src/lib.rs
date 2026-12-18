//! HTTP server in front of the engine (Phase 2).
//!
//! - One request per connection: HTTP/1.1 with keep-alive off, so every response ends with `Connection: close`.
//! - The client IP given to the engine is the TCP peer address. No request header (`X-Forwarded-For`, `X-Real-IP`,
//!   `Forwarded`, ...) is ever read for it: without a configured trusted proxy, any client could pick its own
//!   throttle key. The cost: behind a reverse proxy every client shares the proxy's IP throttle.
//! - Logins run on tokio's blocking pool, never on a runtime worker. The engine's admission gate is the only limit
//!   on concurrent logins; the server adds none of its own.
//! - The server never creates, imports or migrates accounts by itself: only a correct login migrates one.

mod admin;
mod http;
mod login;
mod static_files;

pub use admin::{
    admin_peer_allowed, AdminSetting, AdminToken, ADMIN_FAILURE_WINDOW, ADMIN_FREE_FAILURES, ADMIN_MAX_BACKOFF,
    ADMIN_THROTTLE_MAX_PEERS, ADMIN_TOKEN_ENV, ADMIN_TOKEN_MAX_BYTES, ADMIN_TOKEN_MIN_CHARS, STATUS_RECENT_EVENTS,
};
pub use login::{BODY_LIMIT_BYTES, PASSWORD_MAX_BYTES, USERNAME_MAX_BYTES};

use engine::auth::Engine;
use engine::store::Store;
use http::Body;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// The port `serve` listens on by default.
pub const DEFAULT_PORT: u16 = 8080;

/// The default cap on open connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// The highest accepted value for the connection cap.
pub const MAX_CONNECTIONS_LIMIT: usize = 1024;

/// hyper's smallest allowed read buffer; it also bounds the request line and headers.
const MAX_BUF_BYTES: usize = 8192;

/// The most request headers hyper accepts before refusing the request.
const MAX_HEADERS: usize = 32;

/// How long the accept loop pauses after an accept error (for example, too many open files).
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);

/// Limits and timeouts of one server.
#[derive(Clone, Debug)]
pub struct ServeConfig {
    /// Open connections at once. While full, the server stops accepting; the kernel backlog holds the rest.
    /// Clamped to 1 ..= `MAX_CONNECTIONS_LIMIT`.
    pub max_connections: usize,
    /// How long a client may take to send the request line and headers.
    pub header_read_timeout: Duration,
    /// How long a connection may live in total, from accept to the end of the response.
    pub request_timeout: Duration,
    /// After the stop signal, how long open connections get to finish.
    pub shutdown_grace: Duration,
    /// The admin token; `None` disables every admin route (404).
    pub admin_token: Option<Arc<AdminToken>>,
    /// Serve admin routes to non-loopback peers too (`--admin-allow-remote`).
    pub admin_allow_remote: bool,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            header_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(5),
            admin_token: None,
            admin_allow_remote: false,
        }
    }
}

impl ServeConfig {
    fn connection_cap(&self) -> usize {
        self.max_connections.clamp(1, MAX_CONNECTIONS_LIMIT)
    }
}

/// What every request handler shares.
pub(crate) struct App<S: Store> {
    pub(crate) engine: Arc<Engine<S>>,
    pub(crate) config: ServeConfig,
    pub(crate) admin_throttle: admin::AdminThrottle,
}

/// The warning to print when the server listens on `ip`, or `None` for a loopback address.
pub fn bind_warning(ip: IpAddr) -> Option<String> {
    if ip.to_canonical().is_loopback() {
        return None;
    }
    Some(format!(
        "warning: listening on {} without TLS. Passwords and the admin token would cross the network in clear text. \
         Run it only behind a TLS reverse proxy.",
        ip
    ))
}

/// Runs the server on `listener` until Ctrl-C, then lets open connections finish (within `shutdown_grace`).
///
/// `on_ready` is called with the listening address once the Ctrl-C handler is in place, so a signal sent after it
/// returns always stops the server cleanly. Logins run on the blocking pool, sized to the connection cap, so an
/// admitted connection never waits for a thread.
pub fn serve<S>(
    listener: std::net::TcpListener,
    engine: Arc<Engine<S>>,
    config: ServeConfig,
    on_ready: impl FnOnce(SocketAddr),
) -> io::Result<()>
where
    S: Store + Send + Sync + 'static,
{
    let local = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let grace = config.shutdown_grace;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(config.connection_cap())
        .build()?;
    let result = runtime.block_on(async move {
        let listener = TcpListener::from_std(listener)?;
        let stop = stop_signal()?;
        on_ready(local);
        run_until(listener, engine, config, stop).await
    });
    runtime.shutdown_timeout(grace);
    result
}

/// Resolves on Ctrl-C. On Unix the SIGINT handler is registered here, before the future is first polled.
#[cfg(unix)]
fn stop_signal() -> io::Result<Pin<Box<dyn Future<Output = ()> + Send>>> {
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        interrupt.recv().await;
    }))
}

#[cfg(not(unix))]
fn stop_signal() -> io::Result<Pin<Box<dyn Future<Output = ()> + Send>>> {
    Ok(Box::pin(async {
        let _ = tokio::signal::ctrl_c().await;
    }))
}

/// Serves connections from `listener` until `shutdown` resolves, then stops accepting and gives open connections
/// up to `shutdown_grace` to finish. Must run inside a tokio runtime with IO and time enabled.
pub async fn run_until<S, F>(listener: TcpListener, engine: Arc<Engine<S>>, config: ServeConfig, shutdown: F) -> io::Result<()>
where
    S: Store + Send + Sync + 'static,
    F: Future<Output = ()>,
{
    let cap = config.connection_cap();
    let grace = config.shutdown_grace;
    let app = Arc::new(App { engine, config, admin_throttle: admin::AdminThrottle::new(ADMIN_THROTTLE_MAX_PEERS) });
    let slots = Arc::new(Semaphore::new(cap));
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut shutdown = pin!(shutdown);
    loop {
        // A slot first: while every slot is taken, nothing more is accepted.
        let slot = tokio::select! {
            _ = &mut shutdown => break,
            slot = Arc::clone(&slots).acquire_owned() => match slot {
                Ok(slot) => slot,
                Err(_) => break,
            },
        };
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("error: accept failed ({})", e);
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    continue;
                }
            },
        };
        tokio::spawn(connection(tcp, peer, Arc::clone(&app), slot, stop_rx.clone()));
    }
    drop(listener);
    let _ = stop_tx.send(true);
    // Every open connection holds a slot, so taking them all means every connection has ended.
    let all = u32::try_from(cap).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(grace, slots.acquire_many(all)).await;
    Ok(())
}

/// Serves one connection (one request) within `request_timeout`, holding `_slot` until it ends.
async fn connection<S>(
    tcp: TcpStream,
    peer: SocketAddr,
    app: Arc<App<S>>,
    _slot: OwnedSemaphorePermit,
    mut stop: watch::Receiver<bool>,
) where
    S: Store + Send + Sync + 'static,
{
    let (header_read_timeout, request_timeout) = (app.config.header_read_timeout, app.config.request_timeout);
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .keep_alive(false)
        .max_buf_size(MAX_BUF_BYTES)
        .max_headers(MAX_HEADERS)
        .auto_date_header(false);
    let service = service_fn(move |req| {
        let app = Arc::clone(&app);
        async move { Ok::<_, Infallible>(route(req, peer, app).await) }
    });
    let mut conn = pin!(builder.serve_connection(TokioIo::new(tcp), service));
    let mut deadline = pin!(tokio::time::sleep(request_timeout));
    tokio::select! {
        _ = conn.as_mut() => return,
        // Dropping the connection closes the socket.
        _ = &mut deadline => return,
        _ = stop.wait_for(|stopping| *stopping) => conn.as_mut().graceful_shutdown(),
    }
    // Stopping: the request in progress may finish, still within the same deadline.
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = &mut deadline => {}
    }
}

/// Picks the handler. Every response, including errors, comes from `http`'s fixed builders.
async fn route<S>(req: Request<Incoming>, peer: SocketAddr, app: Arc<App<S>>) -> Response<Body>
where
    S: Store + Send + Sync + 'static,
{
    match req.uri().path() {
        "/login" if req.method() == Method::POST => login::handle(req, peer, Arc::clone(&app.engine)).await,
        "/login" => http::method_not_allowed("POST"),
        // Any method: the method is checked only after the admin checks, so the route is not revealed.
        "/admin/status" => admin::status(req, peer, app).await,
        // The status page: gated like /admin/status, but without the token (the page holds no secret).
        path @ ("/admin/" | "/admin/app.js" | "/admin/style.css") => static_files::serve(path, req.method(), peer, &app.config),
        _ => http::not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_warning_only_for_non_loopback() {
        for ip in ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1", "2001:db8::1"] {
            let w = bind_warning(ip.parse().unwrap()).unwrap_or_default();
            assert!(w.contains("without TLS") && w.contains("reverse proxy"), "{ip}: {w}");
        }
        for ip in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(bind_warning(ip.parse().unwrap()), None, "{ip}");
        }
    }

    #[test]
    fn default_config_matches_the_help_text() {
        let c = ServeConfig::default();
        assert_eq!((c.max_connections, c.header_read_timeout, c.request_timeout), (64, Duration::from_secs(5), Duration::from_secs(10)));
        assert_eq!(ServeConfig { max_connections: 0, ..c.clone() }.connection_cap(), 1);
        assert_eq!(ServeConfig { max_connections: 5000, ..c }.connection_cap(), MAX_CONNECTIONS_LIMIT);
    }
}
