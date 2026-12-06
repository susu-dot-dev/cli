//! Production I/O for `susu approve`: a `tiny_http` loopback server, the browser
//! launcher, the system clock and one-time token generation.

use std::ffi::OsString;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use tiny_http::{Header, Method, Request, Response, Server};

use crate::approval::{MAX_BODY_BYTES, TOKEN_BYTES};
use crate::commands::approve::{BrowserOpener, Clock, Loopback, LoopbackRequest, Responder};

/// A loopback HTTP server bound to `127.0.0.1` on an OS-assigned port.
///
/// Requests are accepted and their bodies read on background threads, one per request;
/// [`Loopback::next`] only waits on a channel. `tiny_http` has no socket read timeout, so
/// a client that announces a body and never sends it pins only its own reader thread: it
/// can neither delay the caller's deadline nor starve other requests. Such a thread ends
/// when the client disconnects or the process exits.
pub struct LoopbackServer {
    requests: Receiver<Event>,
    port: u16,
}

/// What the background threads report to [`Loopback::next`].
enum Event {
    /// A complete request, body read.
    Request(LoopbackRequest),
    /// The acceptor is alive but nothing arrived (a liveness probe that also lets it
    /// notice the receiver is gone).
    Idle,
    /// The acceptor failed and has stopped.
    Failed(io::Error),
}

impl std::fmt::Debug for LoopbackServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackServer")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl LoopbackServer {
    /// Binds `127.0.0.1:0`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no loopback port can be bound.
    pub fn bind() -> io::Result<Self> {
        Self::bind_to((Ipv4Addr::LOCALHOST, 0))
    }

    /// Binds the given address; production always passes loopback with port 0.
    fn bind_to(addr: (Ipv4Addr, u16)) -> io::Result<Self> {
        // We bind an IP socket, so `to_ip` is always `Some`; the OS never assigns port 0
        // (asserted in tests), which makes the fallback value unobservable.
        Server::http(addr).map_err(io::Error::other).map(|server| {
            let port = server.server_addr().to_ip().map_or(0, |addr| addr.port());
            let (tx, requests) = mpsc::channel();
            thread::spawn(move || accept_loop(&mut |wait| server.recv_timeout(wait), &tx));
            Self { requests, port }
        })
    }
}

/// Accepts requests until the receiving side is dropped or the server fails.
///
/// `recv` is the server's `recv_timeout`, injected so its failure is testable.
fn accept_loop(recv: &mut dyn FnMut(Duration) -> io::Result<Option<Request>>, tx: &Sender<Event>) {
    loop {
        match recv(ACCEPT_POLL) {
            Ok(Some(request)) => {
                let tx = tx.clone();
                thread::spawn(move || {
                    // A send error means the command already finished.
                    let _ = tx.send(Event::Request(into_loopback(request)));
                });
            }
            // Idle: stop once the command has finished and dropped the receiver.
            Ok(None) => {}
            Err(err) => {
                let _ = tx.send(Event::Failed(err));
                return;
            }
        }
        if tx.send(Event::Idle).is_err() {
            return;
        }
    }
}

/// How often the acceptor checks whether the command has finished.
const ACCEPT_POLL: Duration = Duration::from_millis(250);

impl Loopback for LoopbackServer {
    fn port(&self) -> u16 {
        self.port
    }

    fn next(&self, timeout: Duration) -> io::Result<Option<LoopbackRequest>> {
        next_from(&self.requests, timeout)
    }
}

/// Waits up to `timeout` on `requests` and maps what arrives to [`Loopback::next`]'s result.
fn next_from(requests: &Receiver<Event>, timeout: Duration) -> io::Result<Option<LoopbackRequest>> {
    match requests.recv_timeout(timeout) {
        Ok(Event::Request(request)) => Ok(Some(request)),
        Ok(Event::Failed(err)) => Err(err),
        Ok(Event::Idle) | Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other("loopback acceptor stopped")),
    }
}

fn into_loopback(mut request: Request) -> LoopbackRequest {
    let method = request.method().as_str().to_ascii_uppercase();
    let path = request.url().split('?').next().unwrap_or("").to_owned();
    let origin = header_value(&request, "Origin");
    let body = read_body(&mut request);
    LoopbackRequest {
        method,
        path,
        origin,
        body,
        responder: Box::new(HttpResponder { request }),
    }
}

fn header_value(request: &Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_owned())
}

/// Reads at most one byte more than the limit, so an oversized body is detectable
/// without buffering it.
fn read_body(request: &mut Request) -> Vec<u8> {
    let mut body = Vec::new();
    let limit = u64::try_from(MAX_BODY_BYTES).map_or(u64::MAX, |n| n + 1);
    // A read error just yields a short (and therefore invalid) body.
    let _ = request.as_reader().take(limit).read_to_end(&mut body);
    body
}

struct HttpResponder {
    request: Request,
}

impl Responder for HttpResponder {
    fn respond(
        self: Box<Self>,
        status: u16,
        body: Option<&str>,
        allow_origin: Option<&str>,
    ) -> io::Result<()> {
        let is_preflight = *self.request.method() == Method::Options;
        let response = response_headers(allow_origin, is_preflight)
            .into_iter()
            .filter_map(|(name, value)| Header::from_bytes(name.as_bytes(), value.as_bytes()).ok())
            .fold(
                Response::from_string(body.unwrap_or("")).with_status_code(status),
                Response::with_header,
            );
        self.request.respond(response)
    }
}

/// Headers for a loopback response. CORS is granted only to the pinned origin.
fn response_headers(allow_origin: Option<&str>, preflight: bool) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Content-Type", "application/json".to_owned()),
        ("Cache-Control", "no-store".to_owned()),
    ];
    if let Some(origin) = allow_origin {
        headers.push(("Access-Control-Allow-Origin", origin.to_owned()));
        headers.push(("Vary", "Origin".to_owned()));
        if preflight {
            headers.push(("Access-Control-Allow-Methods", "POST, OPTIONS".to_owned()));
            headers.push(("Access-Control-Allow-Headers", "Content-Type".to_owned()));
            // Chrome's Private Network Access preflight for public-site -> loopback.
            headers.push(("Access-Control-Allow-Private-Network", "true".to_owned()));
            headers.push(("Access-Control-Max-Age", "60".to_owned()));
        }
    }
    headers
}

/// Launches a URL opener program (`xdg-open`, `open`, ...).
#[derive(Clone, Debug)]
pub struct SystemBrowser {
    program: OsString,
}

impl SystemBrowser {
    /// The opener program for this platform.
    #[must_use]
    pub const fn default_program() -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "open"
        }
        #[cfg(target_os = "windows")]
        {
            "explorer"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            "xdg-open"
        }
    }

    /// Uses this platform's standard opener.
    #[must_use]
    pub fn platform() -> Self {
        Self::with_program(Self::default_program())
    }

    /// Uses a specific opener program.
    #[must_use]
    pub fn with_program(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl BrowserOpener for SystemBrowser {
    fn open(&self, url: &str) -> io::Result<()> {
        // Detached: the opener's output must not mix into the CLI's streams.
        Command::new(&self.program)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(drop)
    }
}

/// The real monotonic clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Generates the hex-encoded one-time token from the OS random source.
///
/// # Errors
///
/// Returns an I/O error if the OS random source fails.
pub fn generate_token() -> io::Result<String> {
    token_from(|bytes| getrandom::fill(bytes).map_err(io::Error::other))
}

/// Builds a token from an entropy source, so the failure path is testable.
fn token_from(fill: impl FnOnce(&mut [u8]) -> io::Result<()>) -> io::Result<String> {
    let mut bytes = [0u8; TOKEN_BYTES];
    fill(&mut bytes).map(|()| hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::thread;

    use super::*;

    fn http(port: u16, raw: &str) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        stream.write_all(raw.as_bytes()).expect("write");
        let mut out = String::new();
        stream.read_to_string(&mut out).expect("read");
        out
    }

    fn serve_one(
        server: LoopbackServer,
        status: u16,
        body: Option<&'static str>,
        origin: Option<&'static str>,
    ) -> thread::JoinHandle<(String, String, Option<String>, Vec<u8>)> {
        thread::spawn(move || {
            let req = loop {
                if let Some(req) = server.next(Duration::from_secs(5)).expect("recv") {
                    break req;
                }
            };
            let seen = (
                req.method.clone(),
                req.path.clone(),
                req.origin.clone(),
                req.body.clone(),
            );
            req.responder
                .respond(status, body, origin)
                .expect("respond");
            seen
        })
    }

    #[test]
    fn server_binds_loopback_and_surfaces_request_parts() {
        let server = LoopbackServer::bind().expect("bind");
        let port = server.port();
        assert_ne!(port, 0);
        assert!(format!("{server:?}").contains(&port.to_string()));
        let handle = serve_one(
            server,
            200,
            Some(r#"{"ok":true}"#),
            Some("https://susu.dev"),
        );

        let raw = "POST /result?x=1 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://susu.dev\r\n\
                   Content-Length: 4\r\nConnection: close\r\n\r\nbody";
        let response = http(port, raw);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains(r#"{"ok":true}"#));
        let lower = response.to_ascii_lowercase();
        assert!(lower.contains("access-control-allow-origin: https://susu.dev"));
        assert!(lower.contains("cache-control: no-store"));
        assert!(!lower.contains("access-control-allow-methods"));

        let (method, path, origin, body) = handle.join().expect("thread");
        assert_eq!(method, "POST");
        assert_eq!(path, "/result");
        assert_eq!(origin.as_deref(), Some("https://susu.dev"));
        assert_eq!(body, b"body");
    }

    #[test]
    fn preflight_gets_private_network_headers_and_refusals_get_no_cors() {
        let server = LoopbackServer::bind().expect("bind");
        let port = server.port();
        let handle = serve_one(server, 200, None, Some("https://susu.dev"));
        let response = http(
            port,
            "OPTIONS /key HTTP/1.1\r\nHost: localhost\r\nOrigin: https://susu.dev\r\nConnection: close\r\n\r\n",
        );
        let lower = response.to_ascii_lowercase();
        assert!(
            lower.contains("access-control-allow-private-network: true"),
            "{response}"
        );
        assert!(lower.contains("access-control-allow-methods: post, options"));
        let (_, _, _, body) = handle.join().expect("thread");
        assert_eq!(body.len(), 0);

        let server = LoopbackServer::bind().expect("bind");
        let port = server.port();
        let handle = serve_one(server, 403, None, None);
        let response = http(
            port,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(
            !response
                .to_ascii_lowercase()
                .contains("access-control-allow-origin")
        );
        let (method, path, origin, _) = handle.join().expect("thread");
        assert_eq!((method.as_str(), path.as_str(), origin), ("GET", "/", None));
    }

    #[test]
    fn oversized_bodies_are_truncated_to_one_byte_over_the_limit() {
        let server = LoopbackServer::bind().expect("bind");
        let port = server.port();
        let handle = serve_one(server, 413, None, None);
        let big = "a".repeat(MAX_BODY_BYTES * 3);
        let raw = format!(
            "POST /key HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        );
        let _ = http(port, &raw);
        let (_, _, _, body) = handle.join().expect("thread");
        assert_eq!(body.len(), MAX_BODY_BYTES + 1);
    }

    #[test]
    fn a_stalled_body_neither_blocks_next_nor_starves_other_requests() {
        let server = LoopbackServer::bind().expect("bind");
        let port = server.port();

        // Announce a body and never send it; keep the socket open for the whole test.
        let mut stalled = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        stalled
            .write_all(b"POST /result HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
            .expect("write");

        // `next` still honours its timeout instead of blocking on the missing body.
        let started = Instant::now();
        assert!(
            server
                .next(Duration::from_millis(300))
                .expect("recv")
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(3));

        // A well-formed request arriving afterwards is served promptly.
        let client = thread::spawn(move || {
            http(
                port,
                "POST /result HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\
                 Connection: close\r\n\r\nok",
            )
        });
        let req = loop {
            if let Some(req) = server.next(Duration::from_secs(5)).expect("recv") {
                break req;
            }
        };
        assert_eq!(req.body, b"ok");
        req.responder.respond(200, None, None).expect("respond");
        assert!(client.join().expect("client").starts_with("HTTP/1.1 200"));
        drop(stalled);
    }

    #[test]
    fn acceptor_failure_and_disappearance_are_reported_as_errors() {
        let (tx, rx) = mpsc::channel();
        accept_loop(&mut |_| Err(io::Error::other("accept failed")), &tx);
        let err = next_from(&rx, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err.to_string(), "accept failed");

        // Once the acceptor is gone and its queue drained, `next` fails rather than
        // idling until the deadline.
        drop(tx);
        let err = next_from(&rx, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err.to_string(), "loopback acceptor stopped");
    }

    #[test]
    fn acceptor_stops_once_the_receiver_is_dropped() {
        let (tx, rx) = mpsc::channel();
        drop(rx);
        // Returns instead of looping forever.
        accept_loop(&mut |_| Ok(None), &tx);
    }

    #[test]
    fn binding_a_taken_port_is_an_error() {
        let first = LoopbackServer::bind().expect("bind");
        let err = LoopbackServer::bind_to((Ipv4Addr::LOCALHOST, first.port())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn token_entropy_failure_is_an_error() {
        let err = token_from(|_| Err(io::Error::other("no entropy"))).unwrap_err();
        assert_eq!(err.to_string(), "no entropy");
        assert_eq!(
            token_from(|bytes| {
                bytes.fill(0xab);
                Ok(())
            })
            .expect("token"),
            "ab".repeat(TOKEN_BYTES)
        );
    }

    #[test]
    fn next_times_out_when_idle() {
        let server = LoopbackServer::bind().expect("bind");
        assert!(
            server
                .next(Duration::from_millis(10))
                .expect("recv")
                .is_none()
        );
    }

    #[test]
    fn tokens_are_hex_of_the_right_length_and_unique() {
        let a = generate_token().expect("token");
        let b = generate_token().expect("token");
        assert_eq!(a.len(), TOKEN_BYTES * 2);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn clock_is_monotonic_and_platform_opener_is_named() {
        assert_ne!(SystemBrowser::default_program(), "");
        assert_eq!(
            SystemBrowser::platform().program,
            OsString::from(SystemBrowser::default_program())
        );
        let clock = SystemClock;
        let first = clock.now();
        assert!(clock.now() >= first);
    }

    #[test]
    fn browser_spawns_the_opener_and_reports_a_missing_one() {
        // `true` stands in for an opener so tests never launch a real browser.
        SystemBrowser::with_program("true")
            .open("https://susu.dev/approve/x")
            .expect("spawn");
        let err = SystemBrowser::with_program("susu-no-such-opener-binary")
            .open("https://susu.dev/approve/x")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
