//! Library logic for `susu approve`.
//!
//! `susu approve <id>` waits for the admin to approve a pending `authsu` approval in
//! their browser. The CLI holds no credentials: it runs a loopback server, sends the
//! browser to the approval page, proves to the page that the sealing key's private half
//! is on this machine, and reports the admin's decision through its exit code.

use std::fmt;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::approval::{ApprovalId, Decision, Incoming, Policy, Reply, approval_url};
use crate::keystore::KeyLookup;

/// Default time to wait for the admin: the approval's own pending window.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_mins(5);

/// Poll granularity while waiting, so a deadline is honoured promptly.
pub const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Exit code when the admin rejected the approval.
pub const EXIT_REJECTED: u8 = 3;

/// Exit code when the wait timed out.
pub const EXIT_TIMEOUT: u8 = 4;

/// A loopback request as the server hands it to [`run_approve`].
#[derive(Debug)]
pub struct LoopbackRequest {
    /// HTTP method, upper-case.
    pub method: String,
    /// Path without query string.
    pub path: String,
    /// `Origin` header, if present.
    pub origin: Option<String>,
    /// Request body (already bounded by the server).
    pub body: Vec<u8>,
    /// Where the answer goes.
    pub responder: Box<dyn Responder>,
}

/// Sends the answer to one loopback request.
pub trait Responder: Send {
    /// Answers with `status` and an optional JSON body; `allow_origin` is echoed in
    /// the CORS headers when present.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection fails. Callers ignore it: a page that
    /// hung up cannot be helped, and the wait simply continues.
    fn respond(
        self: Box<Self>,
        status: u16,
        body: Option<&str>,
        allow_origin: Option<&str>,
    ) -> io::Result<()>;
}

impl fmt::Debug for dyn Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Responder")
    }
}

/// The loopback server `susu approve` waits on.
pub trait Loopback {
    /// Port the server is listening on (127.0.0.1).
    fn port(&self) -> u16;

    /// Waits up to `timeout` for the next request.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the server fails.
    fn next(&self, timeout: Duration) -> io::Result<Option<LoopbackRequest>>;
}

/// Opens a URL in the user's browser.
pub trait BrowserOpener {
    /// Opens `url`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no browser could be launched. The URL is always printed
    /// too, so this is reported but not fatal.
    fn open(&self, url: &str) -> io::Result<()>;
}

/// Monotonic clock, injectable so timeouts are tested without sleeping.
pub trait Clock {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// Inputs for [`run_approve`].
pub struct ApproveRequest<'a> {
    /// The approval to wait for.
    pub id: &'a ApprovalId,
    /// One-time token the page must echo.
    pub token: &'a str,
    /// Approval site origin (also the only origin allowed to call the server).
    pub origin: &'a str,
    /// How long to wait for the admin.
    pub timeout: Duration,
    /// Skip launching the browser; only print the URL.
    pub no_browser: bool,
}

impl fmt::Debug for ApproveRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApproveRequest")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("timeout", &self.timeout)
            .field("no_browser", &self.no_browser)
            .finish_non_exhaustive()
    }
}

/// How `susu approve` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The admin made a decision.
    Decided(Decision),
    /// Nobody answered before the deadline.
    TimedOut,
}

impl Outcome {
    /// Process exit code for this outcome: `0` approved, `3` rejected, `4` timed out,
    /// `1` the page reported a failure.
    pub fn exit_code(self) -> ExitCode {
        match self {
            Self::Decided(Decision::Approved) => ExitCode::SUCCESS,
            Self::Decided(Decision::Rejected) => ExitCode::from(EXIT_REJECTED),
            Self::Decided(Decision::Failed) => ExitCode::FAILURE,
            Self::TimedOut => ExitCode::from(EXIT_TIMEOUT),
        }
    }

    /// One-line, human- and agent-readable result written to stdout.
    #[must_use]
    pub fn message(self, id: &ApprovalId) -> String {
        match self {
            Self::Decided(Decision::Approved) => format!(
                "approved: approval {} was approved; retry the original request with approval_id {}",
                id.as_str(),
                id.as_str()
            ),
            Self::Decided(Decision::Rejected) => {
                format!("rejected: the admin rejected approval {}", id.as_str())
            }
            Self::Decided(Decision::Failed) => format!(
                "failed: approval {} could not be approved (it may have expired); repeat the \
                 original request to get a new approval",
                id.as_str()
            ),
            Self::TimedOut => format!(
                "timeout: nobody answered approval {} in time; run the command again or repeat \
                 the original request",
                id.as_str()
            ),
        }
    }
}

/// Errors returned by [`run_approve`].
#[derive(Debug)]
#[non_exhaustive]
pub enum ApproveError {
    /// The loopback server failed while waiting.
    Server(io::Error),
    /// Writing progress or the result failed.
    Output(io::Error),
}

impl fmt::Display for ApproveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(err) => write!(f, "loopback server failed: {err}"),
            Self::Output(err) => write!(f, "failed to write output: {err}"),
        }
    }
}

impl std::error::Error for ApproveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Server(err) | Self::Output(err) => Some(err),
        }
    }
}

/// Opens the approval page and waits for the admin's decision.
///
/// The browser URL is always written to `stderr` so a person can open it by hand; the
/// final result line goes to `stdout` so that callers (including agents that only read
/// stdout) always see why the command ended. Requests that fail the [`Policy`] (wrong
/// token, foreign origin, malformed) are refused and do not end the wait.
///
/// # Errors
///
/// Returns [`ApproveError`] if the server fails or output cannot be written.
pub fn run_approve(
    req: &ApproveRequest<'_>,
    keys: &dyn KeyLookup,
    server: &dyn Loopback,
    browser: &dyn BrowserOpener,
    clock: &dyn Clock,
    stderr: &mut dyn Write,
) -> Result<Outcome, ApproveError> {
    let policy = Policy {
        token: req.token,
        allowed_origin: req.origin,
        keys,
    };
    let url = approval_url(req.origin, req.id, server.port(), req.token);
    writeln!(stderr, "Approve in your browser: {url}").map_err(ApproveError::Output)?;
    if !req.no_browser
        && let Err(err) = browser.open(&url)
    {
        writeln!(
            stderr,
            "could not open a browser ({err}); open the URL above manually"
        )
        .map_err(ApproveError::Output)?;
    }

    let deadline = clock.now() + req.timeout;
    loop {
        let remaining = deadline.saturating_duration_since(clock.now());
        if remaining.is_zero() {
            return Ok(Outcome::TimedOut);
        }
        let wait = remaining.min(POLL_INTERVAL);
        let Some(request) = server.next(wait).map_err(ApproveError::Server)? else {
            continue;
        };
        if let Some(decision) = answer(&policy, req.origin, request) {
            return Ok(Outcome::Decided(decision));
        }
    }
}

/// Applies the policy to one request, replies, and returns the decision if it ended
/// the wait.
fn answer(policy: &Policy<'_>, origin: &str, request: LoopbackRequest) -> Option<Decision> {
    let reply = policy.handle(&Incoming {
        method: &request.method,
        path: &request.path,
        origin: request.origin.as_deref(),
        body: &request.body,
    });
    // A failed reply means the page went away; the decision (if any) still stands.
    match reply {
        Reply::Json(body) => {
            let _ = request
                .responder
                .respond(200, body.as_deref(), Some(origin));
            None
        }
        Reply::Finish(decision, body) => {
            let _ = request.responder.respond(200, Some(&body), Some(origin));
            Some(decision)
        }
        Reply::Refuse(status) => {
            let _ = request.responder.respond(status, None, None);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    use crate::keystore::{KeyId, KeyStoreError};
    use crate::seal::PrivateKey;

    use super::*;

    const ORIGIN: &str = "https://susu.dev";
    const TOKEN: &str = "tok0123456789abcdef";

    type Sent = Arc<Mutex<Vec<(u16, Option<String>, Option<String>)>>>;

    struct FakeResponder {
        sent: Sent,
        fail: bool,
    }

    impl Responder for FakeResponder {
        fn respond(
            self: Box<Self>,
            status: u16,
            body: Option<&str>,
            allow_origin: Option<&str>,
        ) -> io::Result<()> {
            self.sent.lock().expect("sent lock").push((
                status,
                body.map(str::to_owned),
                allow_origin.map(str::to_owned),
            ));
            if self.fail {
                Err(io::Error::other("hung up"))
            } else {
                Ok(())
            }
        }
    }

    enum Step {
        Req(LoopbackRequest),
        Idle,
        Fail,
    }

    struct FakeServer {
        steps: RefCell<VecDeque<Step>>,
        clock: Rc<FakeClock>,
    }

    impl Loopback for FakeServer {
        fn port(&self) -> u16 {
            4242
        }

        fn next(&self, timeout: Duration) -> io::Result<Option<LoopbackRequest>> {
            match self.steps.borrow_mut().pop_front() {
                Some(Step::Req(r)) => Ok(Some(r)),
                Some(Step::Fail) => Err(io::Error::other("accept failed")),
                Some(Step::Idle) | None => {
                    self.clock.advance(timeout);
                    Ok(None)
                }
            }
        }
    }

    struct FakeClock {
        base: Instant,
        offset: Cell<Duration>,
    }

    impl FakeClock {
        fn new() -> Rc<Self> {
            Rc::new(Self {
                base: Instant::now(),
                offset: Cell::new(Duration::ZERO),
            })
        }

        fn advance(&self, by: Duration) {
            self.offset.set(self.offset.get() + by);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.base + self.offset.get()
        }
    }

    #[derive(Default)]
    struct FakeBrowser {
        opened: RefCell<Vec<String>>,
        fail: bool,
    }

    impl BrowserOpener for FakeBrowser {
        fn open(&self, url: &str) -> io::Result<()> {
            self.opened.borrow_mut().push(url.to_owned());
            if self.fail {
                Err(io::Error::other("no display"))
            } else {
                Ok(())
            }
        }
    }

    /// Holds at most one key, as PEM because `PrivateKey` is deliberately not `Clone`.
    struct OneKey(Option<(KeyId, String)>);

    impl OneKey {
        fn none() -> Self {
            Self(None)
        }

        fn holding(private: &PrivateKey) -> Self {
            let id = KeyId::from_public_key(&private.public_key());
            Self(Some((id, private.to_pkcs8_pem().to_string())))
        }
    }

    impl KeyLookup for OneKey {
        fn lookup_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
            Ok(self
                .0
                .iter()
                .find(|(held, _)| held == id)
                .map(|(_, pem)| PrivateKey::from_pkcs8_pem(pem).expect("valid test pem")))
        }
    }

    fn request(sent: &Sent, path: &str, origin: Option<&str>, body: &str) -> Step {
        Step::Req(LoopbackRequest {
            method: "POST".into(),
            path: path.into(),
            origin: origin.map(str::to_owned),
            body: body.as_bytes().to_vec(),
            responder: Box::new(FakeResponder {
                sent: Arc::clone(sent),
                fail: false,
            }),
        })
    }

    struct Run {
        outcome: Result<Outcome, ApproveError>,
        stderr: String,
        sent: Sent,
        opened: Vec<String>,
    }

    fn run(
        steps: impl FnOnce(&Sent) -> Vec<Step>,
        timeout: Duration,
        no_browser: bool,
        browser: FakeBrowser,
    ) -> Run {
        let sent: Sent = Sent::default();
        let clock = FakeClock::new();
        let server = FakeServer {
            steps: RefCell::new(steps(&sent).into()),
            clock: Rc::clone(&clock),
        };
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let req = ApproveRequest {
            id: &id,
            token: TOKEN,
            origin: ORIGIN,
            timeout,
            no_browser,
        };
        let mut stderr = Vec::new();
        let outcome = run_approve(
            &req,
            &OneKey::none(),
            &server,
            &browser,
            clock.as_ref(),
            &mut stderr,
        );
        Run {
            outcome,
            stderr: String::from_utf8(stderr).expect("utf8"),
            sent,
            opened: browser.opened.into_inner(),
        }
    }

    fn result(sent: &Sent, status: &str) -> Step {
        request(sent, "/result", Some(ORIGIN), &status_body(TOKEN, status))
    }

    fn status_body(token: &str, status: &str) -> String {
        format!(r#"{{"token":"{token}","status":"{status}"}}"#)
    }

    #[test]
    fn each_decision_ends_the_wait_with_its_exit_code_and_message() {
        let id = ApprovalId::parse("apr_1").expect("valid id");
        for (status, decision, code, prefix) in [
            (
                "approved",
                Decision::Approved,
                ExitCode::SUCCESS,
                "approved:",
            ),
            (
                "rejected",
                Decision::Rejected,
                ExitCode::from(EXIT_REJECTED),
                "rejected:",
            ),
            ("failed", Decision::Failed, ExitCode::FAILURE, "failed:"),
        ] {
            let r = run(
                |s| vec![result(s, status)],
                DEFAULT_TIMEOUT,
                false,
                FakeBrowser::default(),
            );
            let outcome = r.outcome.expect("ok");
            assert_eq!(outcome, Outcome::Decided(decision));
            assert_eq!(outcome.exit_code(), code);
            assert!(
                outcome.message(&id).starts_with(prefix),
                "{}",
                outcome.message(&id)
            );
            assert!(outcome.message(&id).contains("apr_1"));
            let sent = r.sent.lock().expect("sent lock");
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, 200);
            assert_eq!(sent[0].2.as_deref(), Some(ORIGIN));
        }
    }

    #[test]
    fn approved_message_tells_the_caller_to_retry_with_the_approval_id() {
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let msg = Outcome::Decided(Decision::Approved).message(&id);
        assert!(msg.contains("retry the original request with approval_id apr_1"));
    }

    #[test]
    fn timeout_has_its_own_exit_code_and_message() {
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let r = run(
            |_| vec![],
            Duration::from_secs(1),
            false,
            FakeBrowser::default(),
        );
        let outcome = r.outcome.expect("ok");
        assert_eq!(outcome, Outcome::TimedOut);
        assert_eq!(outcome.exit_code(), ExitCode::from(EXIT_TIMEOUT));
        assert!(outcome.message(&id).starts_with("timeout:"));
    }

    #[test]
    fn zero_timeout_returns_immediately_without_polling() {
        let r = run(
            |s| vec![result(s, "approved")],
            Duration::ZERO,
            true,
            FakeBrowser::default(),
        );
        assert_eq!(r.outcome.expect("ok"), Outcome::TimedOut);
        assert_eq!(r.sent.lock().expect("sent lock").len(), 0);
    }

    #[test]
    fn url_goes_to_stderr_and_browser_with_port_and_token() {
        let r = run(
            |s| vec![result(s, "approved")],
            DEFAULT_TIMEOUT,
            false,
            FakeBrowser::default(),
        );
        let url = format!("{ORIGIN}/approve/apr_1?port=4242&token={TOKEN}");
        assert!(r.stderr.contains(&url));
        assert_eq!(r.opened, vec![url]);
    }

    #[test]
    fn no_browser_prints_the_url_but_does_not_launch() {
        let r = run(
            |s| vec![result(s, "approved")],
            DEFAULT_TIMEOUT,
            true,
            FakeBrowser::default(),
        );
        assert!(r.stderr.contains("/approve/apr_1"));
        assert_eq!(r.opened.len(), 0);
    }

    #[test]
    fn browser_failure_is_reported_but_not_fatal() {
        let browser = FakeBrowser {
            fail: true,
            ..FakeBrowser::default()
        };
        let r = run(
            |s| vec![result(s, "approved")],
            DEFAULT_TIMEOUT,
            false,
            browser,
        );
        assert_eq!(r.outcome.expect("ok"), Outcome::Decided(Decision::Approved));
        assert!(r.stderr.contains("could not open a browser (no display)"));
    }

    #[test]
    fn refused_requests_do_not_end_the_wait() {
        let r = run(
            |s| {
                vec![
                    request(
                        s,
                        "/result",
                        Some("https://evil.example"),
                        &status_body(TOKEN, "approved"),
                    ),
                    request(
                        s,
                        "/result",
                        Some(ORIGIN),
                        &status_body("wrong", "approved"),
                    ),
                    Step::Idle,
                    request(
                        s,
                        "/key",
                        Some(ORIGIN),
                        &format!(r#"{{"token":"{TOKEN}","publicKey":"nope"}}"#),
                    ),
                    result(s, "rejected"),
                ]
            },
            DEFAULT_TIMEOUT,
            true,
            FakeBrowser::default(),
        );
        assert_eq!(r.outcome.expect("ok"), Outcome::Decided(Decision::Rejected));
        let sent = r.sent.lock().expect("sent lock");
        assert_eq!(sent.len(), 4);
        assert_eq!(
            (sent[0].0, sent[0].1.clone(), sent[0].2.clone()),
            (403, None, None)
        );
        assert_eq!(sent[1].0, 403);
        assert_eq!(sent[2].0, 200);
        assert_eq!(sent[2].1.as_deref(), Some(r#"{"holds":false}"#));
        assert_eq!(sent[3].0, 200);
    }

    #[test]
    fn key_check_reports_a_held_key_through_the_responder() {
        let (private, public) = PrivateKey::generate();
        let sent: Sent = Sent::default();
        let clock = FakeClock::new();
        let key_request = request(
            &sent,
            "/key",
            Some(ORIGIN),
            &format!(
                r#"{{"token":"{TOKEN}","publicKey":"{}"}}"#,
                public.encode_recipient()
            ),
        );
        let server = FakeServer {
            steps: RefCell::new(VecDeque::from([key_request, result(&sent, "approved")])),
            clock: Rc::clone(&clock),
        };
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let req = ApproveRequest {
            id: &id,
            token: TOKEN,
            origin: ORIGIN,
            timeout: DEFAULT_TIMEOUT,
            no_browser: true,
        };
        let outcome = run_approve(
            &req,
            &OneKey::holding(&private),
            &server,
            &FakeBrowser::default(),
            clock.as_ref(),
            &mut Vec::new(),
        )
        .expect("ok");
        assert_eq!(outcome, Outcome::Decided(Decision::Approved));
        assert_eq!(
            sent.lock().expect("sent lock")[0].1.as_deref(),
            Some(r#"{"holds":true}"#)
        );
    }

    #[test]
    fn preflight_is_answered_with_cors_and_no_body() {
        let r = run(
            |s| {
                let preflight = Step::Req(LoopbackRequest {
                    method: "OPTIONS".into(),
                    path: "/key".into(),
                    origin: Some(ORIGIN.into()),
                    body: Vec::new(),
                    responder: Box::new(FakeResponder {
                        sent: Arc::clone(s),
                        fail: false,
                    }),
                });
                vec![preflight, result(s, "approved")]
            },
            DEFAULT_TIMEOUT,
            true,
            FakeBrowser::default(),
        );
        assert_eq!(r.outcome.expect("ok"), Outcome::Decided(Decision::Approved));
        let sent = r.sent.lock().expect("sent lock");
        assert_eq!(sent[0], (200, None, Some(ORIGIN.to_owned())));
    }

    #[test]
    fn a_page_that_hangs_up_does_not_lose_the_decision() {
        let r = run(
            |s| {
                vec![Step::Req(LoopbackRequest {
                    method: "POST".into(),
                    path: "/result".into(),
                    origin: Some(ORIGIN.into()),
                    body: status_body(TOKEN, "approved").into_bytes(),
                    responder: Box::new(FakeResponder {
                        sent: Arc::clone(s),
                        fail: true,
                    }),
                })]
            },
            DEFAULT_TIMEOUT,
            true,
            FakeBrowser::default(),
        );
        assert_eq!(r.outcome.expect("ok"), Outcome::Decided(Decision::Approved));
    }

    #[test]
    fn server_failure_is_an_error() {
        let r = run(
            |_| vec![Step::Fail],
            DEFAULT_TIMEOUT,
            true,
            FakeBrowser::default(),
        );
        let err = r.outcome.unwrap_err();
        assert!(
            err.to_string()
                .contains("loopback server failed: accept failed")
        );
        assert!(std::error::Error::source(&err).is_some());
    }

    /// Accepts `ok_lines` complete lines, then fails every write after that.
    struct FlakyWriter {
        ok_lines: u8,
    }

    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.ok_lines == 0 {
                return Err(io::Error::other("closed"));
            }
            if buf.ends_with(b"\n") {
                self.ok_lines -= 1;
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stderr_write_failure_is_an_error() {
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let clock = FakeClock::new();
        let server = FakeServer {
            steps: RefCell::default(),
            clock: Rc::clone(&clock),
        };
        let req = ApproveRequest {
            id: &id,
            token: TOKEN,
            origin: ORIGIN,
            timeout: DEFAULT_TIMEOUT,
            no_browser: true,
        };
        let mut closed = FlakyWriter { ok_lines: 0 };
        closed.flush().expect("flush is a no-op");
        let err = run_approve(
            &req,
            &OneKey::none(),
            &server,
            &FakeBrowser::default(),
            clock.as_ref(),
            &mut closed,
        )
        .unwrap_err();
        assert!(err.to_string().contains("failed to write output: closed"));
        assert!(std::error::Error::source(&err).is_some());

        // A failing browser-failure note is also surfaced.
        let browser = FakeBrowser {
            fail: true,
            ..FakeBrowser::default()
        };
        let req = ApproveRequest {
            no_browser: false,
            ..req
        };
        let err = run_approve(
            &req,
            &OneKey::none(),
            &server,
            &browser,
            clock.as_ref(),
            &mut FlakyWriter { ok_lines: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ApproveError::Output(_)));
    }

    #[test]
    fn debug_impls_hide_the_token() {
        let id = ApprovalId::parse("apr_1").expect("valid id");
        let req = ApproveRequest {
            id: &id,
            token: TOKEN,
            origin: ORIGIN,
            timeout: DEFAULT_TIMEOUT,
            no_browser: false,
        };
        assert!(!format!("{req:?}").contains(TOKEN));
        let responder: Box<dyn Responder> = Box::new(FakeResponder {
            sent: Sent::default(),
            fail: false,
        });
        assert_eq!(format!("{responder:?}"), "Responder");
        let lr = LoopbackRequest {
            method: "POST".into(),
            path: "/".into(),
            origin: None,
            body: vec![],
            responder,
        };
        assert!(format!("{lr:?}").contains("Responder"));
    }
}
