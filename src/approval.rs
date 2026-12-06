//! Pure wire protocol between `susu approve` and the approval page.
//!
//! The approval page (`<origin>/approve/<id>`) runs in the admin's signed-in browser.
//! It reads the stored approval from `authsu`, then talks to a loopback server run by
//! the CLI. This module defines that conversation and performs no I/O, so every rule
//! (one-time token, origin pinning, "private half must be on disk") is unit-testable.
//!
//! # Conversation
//!
//! All requests are `POST` with a JSON body and carry the one-time `token` that the CLI
//! placed in the page URL:
//!
//! 1. `POST /key` `{"token", "publicKey"}`: the page sends the sealing key stored on the
//!    approval. The CLI replies `{"holds": true|false}`, true only when the private half
//!    is in the local key store. The page enables *Approve* only on `true`.
//! 2. `POST /result` `{"token", "status"}` where `status` is `approved`, `rejected`
//!    or `failed`. This ends the wait.
//!
//! A request with a wrong token or a foreign `Origin` is refused without learning
//! anything, so other pages cannot probe the server.

use std::fmt;

use crate::keystore::{KeyId, KeyLookup};
use crate::seal::PublicKey;

/// Length in bytes of the random one-time token (hex-encoded to twice this length).
pub const TOKEN_BYTES: usize = 16;

/// Maximum accepted request body, far above any legitimate message.
pub const MAX_BODY_BYTES: usize = 4096;

/// Route the page uses to prove which sealing key the approval is bound to.
pub const PATH_KEY: &str = "/key";

/// Route the page uses to report the final decision.
pub const PATH_RESULT: &str = "/result";

/// Longest accepted approval id (ids are opaque to the CLI).
const MAX_ID_LEN: usize = 128;

/// The admin's decision as reported by the approval page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The admin approved the stored request with their passkey.
    Approved,
    /// The admin rejected the request.
    Rejected,
    /// The page tried to approve but failed (expired, bad proof, network).
    Failed,
}

impl Decision {
    /// Stable lowercase name, as used on the wire and on stdout.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// An approval id that is safe to embed in a URL path and print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalId(String);

impl ApprovalId {
    /// Validates an approval id taken from the command line.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalIdError`] if the id is empty, too long, or has characters
    /// outside `[A-Za-z0-9_-]` (so it cannot alter the URL it is placed in).
    pub fn parse(raw: &str) -> Result<Self, ApprovalIdError> {
        let valid = !raw.is_empty()
            && raw.len() <= MAX_ID_LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(ApprovalIdError)
        }
    }

    /// The id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An approval id that is empty, too long, or contains unsafe characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalIdError;

impl fmt::Display for ApprovalIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid approval id (expected letters, digits, '-' or '_')")
    }
}

impl std::error::Error for ApprovalIdError {}

/// Builds the page URL the admin's browser is sent to.
///
/// The URL carries only the id, the loopback port and the one-time token; everything
/// else the page shows comes from the server, so a crafted link cannot describe an
/// action the server never saw.
#[must_use]
pub fn approval_url(origin: &str, id: &ApprovalId, port: u16, token: &str) -> String {
    format!(
        "{}/approve/{}?port={port}&token={token}",
        origin.trim_end_matches('/'),
        id.as_str()
    )
}

/// What the loopback server should do with one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Respond `200` with this JSON body (`None` for a bodyless preflight answer).
    Json(Option<String>),
    /// Respond `200` with this JSON body and finish the wait with this decision.
    Finish(Decision, String),
    /// Respond with `status` and no body.
    Refuse(u16),
}

/// Everything about an incoming loopback request that the policy looks at.
#[derive(Clone, Copy, Debug)]
pub struct Incoming<'a> {
    /// HTTP method, upper-case.
    pub method: &'a str,
    /// Request path without the query string.
    pub path: &'a str,
    /// Value of the `Origin` header, if any.
    pub origin: Option<&'a str>,
    /// Raw request body.
    pub body: &'a [u8],
}

/// Decides one loopback request. Pure apart from reading the key store.
pub struct Policy<'a> {
    /// Token the page must present.
    pub token: &'a str,
    /// The only origin allowed to call the server.
    pub allowed_origin: &'a str,
    /// Where the private half of the sealing key must be found.
    pub keys: &'a dyn KeyLookup,
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("allowed_origin", &self.allowed_origin)
            .finish_non_exhaustive()
    }
}

impl Policy<'_> {
    /// Applies the policy to one request.
    #[must_use]
    pub fn handle(&self, req: &Incoming<'_>) -> Reply {
        if req.method == "OPTIONS" {
            // CORS preflight carries no body or token, so it can only be origin-checked.
            return self.origin_gate(req.origin, || Reply::Json(None));
        }
        self.origin_gate(req.origin, || self.authenticated(req))
    }

    fn origin_gate(&self, origin: Option<&str>, next: impl FnOnce() -> Reply) -> Reply {
        if origin == Some(self.allowed_origin) {
            next()
        } else {
            Reply::Refuse(403)
        }
    }

    fn authenticated(&self, req: &Incoming<'_>) -> Reply {
        if req.method != "POST" {
            return Reply::Refuse(405);
        }
        if req.body.len() > MAX_BODY_BYTES {
            return Reply::Refuse(413);
        }
        let Some(body) = parse_flat_object(req.body) else {
            return Reply::Refuse(400);
        };
        let presented = body.string("token").unwrap_or("");
        if !constant_time_eq(presented.as_bytes(), self.token.as_bytes()) {
            return Reply::Refuse(403);
        }
        match req.path {
            PATH_KEY => self.key_check(body.string("publicKey")),
            PATH_RESULT => Self::result(body.string("status")),
            _ => Reply::Refuse(404),
        }
    }

    fn key_check(&self, public_key: Option<&str>) -> Reply {
        let Some(raw) = public_key else {
            return Reply::Refuse(400);
        };
        // An unparseable key can never have a private half here: report it as absent
        // rather than as an error, so the page simply keeps Approve disabled.
        let holds =
            PublicKey::decode_recipient(raw.trim()).is_ok_and(|pk| self.holds_private_half(&pk));
        Reply::Json(Some(format!("{{\"holds\":{holds}}}")))
    }

    fn holds_private_half(&self, public_key: &PublicKey) -> bool {
        let id = KeyId::from_public_key(public_key);
        // Any store failure must not read as "the key is here".
        matches!(
            self.keys.lookup_key(&id),
            Ok(Some(private)) if private.public_key() == *public_key
        )
    }

    fn result(status: Option<&str>) -> Reply {
        status
            .and_then(Decision::parse)
            .map_or(Reply::Refuse(400), |decision| {
                Reply::Finish(decision, r#"{"ok":true}"#.to_owned())
            })
    }
}

/// A decoded top-level JSON object whose members of interest are strings.
///
/// Only string members are kept: the protocol has no other shapes, and other value
/// kinds are skipped (but must still be well-formed).
#[derive(Debug, Default, PartialEq, Eq)]
struct FlatObject(Vec<(String, String)>);

impl FlatObject {
    /// The string member `name`, or `None` if absent or not a string.
    fn string(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Parses a JSON object with scalar members. Returns `None` for anything else
/// (arrays, nested containers, trailing data, malformed escapes).
fn parse_flat_object(input: &[u8]) -> Option<FlatObject> {
    let text = std::str::from_utf8(input).ok()?;
    let mut cursor = Cursor { rest: text };
    cursor.skip_ws();
    cursor.eat('{')?;
    let mut members = Vec::new();
    cursor.skip_ws();
    if cursor.eat('}').is_none() {
        loop {
            cursor.skip_ws();
            let key = cursor.string()?;
            cursor.skip_ws();
            cursor.eat(':')?;
            cursor.skip_ws();
            if let Scalar::Text(value) = cursor.value()? {
                members.push((key, value));
            }
            cursor.skip_ws();
            if cursor.eat(',').is_some() {
                continue;
            }
            cursor.eat('}')?;
            break;
        }
    }
    cursor.skip_ws();
    cursor.rest.is_empty().then_some(FlatObject(members))
}

/// A decoded JSON scalar: strings are kept, numbers, booleans and null are only
/// validated.
enum Scalar {
    Text(String),
    Other,
}

struct Cursor<'a> {
    rest: &'a str,
}

impl Cursor<'_> {
    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    fn eat(&mut self, expected: char) -> Option<()> {
        self.rest = self.rest.strip_prefix(expected)?;
        Some(())
    }

    /// A scalar value, or `None` if malformed or a container.
    fn value(&mut self) -> Option<Scalar> {
        if self.rest.starts_with('"') {
            return self.string().map(Scalar::Text);
        }
        let end = self
            .rest
            .find([',', '}', ' ', '\t', '\n', '\r'])
            .unwrap_or(self.rest.len());
        let (literal, rest) = self.rest.split_at(end);
        let scalar = matches!(literal, "true" | "false" | "null") || is_json_number(literal);
        scalar.then(|| {
            self.rest = rest;
            Scalar::Other
        })
    }

    fn string(&mut self) -> Option<String> {
        self.eat('"')?;
        let mut out = String::new();
        let mut chars = self.rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    self.rest = &self.rest[i + 1..];
                    return Some(out);
                }
                '\\' => out.push(unescape(&mut chars)?),
                c if c < '\u{20}' => return None,
                c => out.push(c),
            }
        }
        None
    }
}

fn unescape(chars: &mut std::str::CharIndices<'_>) -> Option<char> {
    match chars.next()?.1 {
        '"' => Some('"'),
        '\\' => Some('\\'),
        '/' => Some('/'),
        'b' => Some('\u{8}'),
        'f' => Some('\u{c}'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'u' => {
            // Fewer than four digits (or non-hex ones) fail the radix parse below.
            let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
            // Surrogate halves are not scalar values; tokens and keys are ASCII anyway.
            char::from_u32(u32::from_str_radix(&hex, 16).ok()?)
        }
        _ => None,
    }
}

fn is_json_number(literal: &str) -> bool {
    let digits = literal.strip_prefix('-').unwrap_or(literal);
    !digits.is_empty()
        && digits
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && digits.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Compares two byte strings without short-circuiting on the first difference.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use crate::keystore::KeyStoreError;
    use crate::seal::PrivateKey;

    use super::*;

    const ORIGIN: &str = "https://susu.dev";
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    struct KeyCase {
        key: String,
        holds: bool,
    }

    struct OriginCase {
        method: &'static str,
        origin: Option<&'static str>,
        expected: Reply,
    }

    fn holds(value: bool) -> Reply {
        Reply::Json(Some(format!("{{\"holds\":{value}}}")))
    }

    fn key_body(token: &str, key: &str) -> String {
        format!(r#"{{"token":"{token}","publicKey":"{key}"}}"#)
    }

    fn result_body(token: &str, status: &str) -> String {
        format!(r#"{{"token":"{token}","status":"{status}"}}"#)
    }

    /// Keys are held as PKCS#8 PEM because `PrivateKey` is deliberately not `Clone`.
    #[derive(Default)]
    struct FakeKeys {
        keys: RefCell<HashMap<String, String>>,
        fail: bool,
    }

    impl FakeKeys {
        fn insert(&self, id: &KeyId, private: &PrivateKey) {
            self.keys
                .borrow_mut()
                .insert(id.as_str().to_owned(), private.to_pkcs8_pem().to_string());
        }

        fn with(private: &PrivateKey) -> Self {
            let fake = Self::default();
            fake.insert(&KeyId::from_public_key(&private.public_key()), private);
            fake
        }
    }

    impl KeyLookup for FakeKeys {
        fn lookup_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
            if self.fail {
                return Err(KeyStoreError::NoKeyDir);
            }
            Ok(self
                .keys
                .borrow()
                .get(id.as_str())
                .map(|pem| PrivateKey::from_pkcs8_pem(pem).expect("valid test pem")))
        }
    }

    fn policy(keys: &FakeKeys) -> Policy<'_> {
        Policy {
            token: TOKEN,
            allowed_origin: ORIGIN,
            keys,
        }
    }

    fn post(path: &'static str, body: &[u8]) -> Reply {
        let keys = FakeKeys::default();
        policy(&keys).handle(&Incoming {
            method: "POST",
            path,
            origin: Some(ORIGIN),
            body,
        })
    }

    #[test]
    fn decision_names_round_trip() {
        for d in [Decision::Approved, Decision::Rejected, Decision::Failed] {
            assert_eq!(Decision::parse(d.as_str()), Some(d));
        }
        assert_eq!(Decision::parse("APPROVED"), None);
        assert_eq!(Decision::parse(""), None);
    }

    #[test]
    fn approval_id_validation_table() {
        struct Case {
            raw: String,
            ok: bool,
        }
        let cases = [
            Case {
                raw: "apr_01-AZaz9".into(),
                ok: true,
            },
            Case {
                raw: "a".repeat(MAX_ID_LEN),
                ok: true,
            },
            Case {
                raw: String::new(),
                ok: false,
            },
            Case {
                raw: "a".repeat(MAX_ID_LEN + 1),
                ok: false,
            },
            Case {
                raw: "../etc".into(),
                ok: false,
            },
            Case {
                raw: "a?b=c".into(),
                ok: false,
            },
            Case {
                raw: "a b".into(),
                ok: false,
            },
            Case {
                raw: "a/b".into(),
                ok: false,
            },
            Case {
                raw: "é".into(),
                ok: false,
            },
        ];
        for case in cases {
            let parsed = ApprovalId::parse(&case.raw);
            assert_eq!(parsed.is_ok(), case.ok, "{:?}", case.raw);
            if let Ok(id) = parsed {
                assert_eq!(id.as_str(), case.raw);
            }
        }
        let err = ApprovalId::parse("").unwrap_err();
        assert!(err.to_string().contains("invalid approval id"));
    }

    #[test]
    fn approval_url_carries_only_id_port_and_token() {
        let id = ApprovalId::parse("abc_123").expect("valid");
        assert_eq!(
            approval_url("https://susu.dev", &id, 4242, "tok"),
            "https://susu.dev/approve/abc_123?port=4242&token=tok"
        );
        assert_eq!(
            approval_url("http://localhost:3000/", &id, 1, "t"),
            "http://localhost:3000/approve/abc_123?port=1&token=t"
        );
    }

    #[test]
    fn key_check_reports_whether_private_half_is_held() {
        let (private, public) = PrivateKey::generate();
        let (_, stranger) = PrivateKey::generate();
        let keys = FakeKeys::with(&private);
        let p = policy(&keys);

        let cases = [
            KeyCase {
                key: public.encode_recipient(),
                holds: true,
            },
            KeyCase {
                key: format!("  {}\\n", public.encode_recipient()),
                holds: true,
            },
            KeyCase {
                key: stranger.encode_recipient(),
                holds: false,
            },
            KeyCase {
                key: "not-a-key".into(),
                holds: false,
            },
            KeyCase {
                key: String::new(),
                holds: false,
            },
        ];
        for case in cases {
            let body = key_body(TOKEN, &case.key);
            let reply = p.handle(&Incoming {
                method: "POST",
                path: PATH_KEY,
                origin: Some(ORIGIN),
                body: body.as_bytes(),
            });
            assert_eq!(reply, holds(case.holds), "{:?}", case.key);
        }
    }

    #[test]
    fn key_check_never_claims_a_key_on_store_failure_or_mismatch() {
        let (_, public) = PrivateKey::generate();
        let body = key_body(TOKEN, &public.encode_recipient());
        let incoming = Incoming {
            method: "POST",
            path: PATH_KEY,
            origin: Some(ORIGIN),
            body: body.as_bytes(),
        };

        let failing = FakeKeys {
            fail: true,
            ..FakeKeys::default()
        };
        assert_eq!(policy(&failing).handle(&incoming), holds(false));

        // A file stored under the right id but holding a different key is not a match.
        let (other, _) = PrivateKey::generate();
        let swapped = FakeKeys::default();
        swapped.insert(&KeyId::from_public_key(&public), &other);
        assert_eq!(policy(&swapped).handle(&incoming), holds(false));
    }

    #[test]
    fn result_maps_each_status_and_rejects_unknown() {
        for (status, decision) in [
            ("approved", Decision::Approved),
            ("rejected", Decision::Rejected),
            ("failed", Decision::Failed),
        ] {
            assert_eq!(
                post(PATH_RESULT, result_body(TOKEN, status).as_bytes()),
                Reply::Finish(decision, r#"{"ok":true}"#.to_owned())
            );
        }
        for body in [
            result_body(TOKEN, "maybe"),
            format!(r#"{{"token":"{TOKEN}"}}"#),
            format!(r#"{{"token":"{TOKEN}","status":7}}"#),
        ] {
            assert_eq!(post(PATH_RESULT, body.as_bytes()), Reply::Refuse(400));
        }
    }

    #[test]
    fn requests_are_refused_without_the_token_or_with_the_wrong_one() {
        let wrong = format!("{}x", &TOKEN[..TOKEN.len() - 1]);
        for body in [
            r#"{"status":"approved"}"#.to_owned(),
            result_body("", "approved"),
            result_body(&wrong, "approved"),
            r#"{"token":5,"status":"approved"}"#.to_owned(),
            result_body(&TOKEN[..8], "approved"),
        ] {
            assert_eq!(post(PATH_RESULT, body.as_bytes()), Reply::Refuse(403));
        }
    }

    #[test]
    fn malformed_oversized_and_misrouted_requests_are_refused() {
        assert_eq!(post(PATH_KEY, b"not json"), Reply::Refuse(400));
        assert_eq!(post(PATH_KEY, b"[1,2]"), Reply::Refuse(400));
        assert_eq!(
            post(PATH_KEY, &vec![b' '; MAX_BODY_BYTES + 1]),
            Reply::Refuse(413)
        );
        let missing_key = format!(r#"{{"token":"{TOKEN}"}}"#);
        assert_eq!(post(PATH_KEY, missing_key.as_bytes()), Reply::Refuse(400));
        assert_eq!(post("/other", missing_key.as_bytes()), Reply::Refuse(404));
    }

    #[test]
    fn origin_is_pinned_and_methods_are_limited() {
        let keys = FakeKeys::default();
        let p = policy(&keys);
        let body = result_body(TOKEN, "approved");

        let cases = [
            OriginCase {
                method: "POST",
                origin: None,
                expected: Reply::Refuse(403),
            },
            OriginCase {
                method: "POST",
                origin: Some("https://evil.example"),
                expected: Reply::Refuse(403),
            },
            OriginCase {
                method: "POST",
                origin: Some("https://susu.dev/"),
                expected: Reply::Refuse(403),
            },
            OriginCase {
                method: "OPTIONS",
                origin: None,
                expected: Reply::Refuse(403),
            },
            OriginCase {
                method: "OPTIONS",
                origin: Some("http://evil.example"),
                expected: Reply::Refuse(403),
            },
            OriginCase {
                method: "OPTIONS",
                origin: Some(ORIGIN),
                expected: Reply::Json(None),
            },
            OriginCase {
                method: "GET",
                origin: Some(ORIGIN),
                expected: Reply::Refuse(405),
            },
            OriginCase {
                method: "PUT",
                origin: Some(ORIGIN),
                expected: Reply::Refuse(405),
            },
        ];
        for case in cases {
            let reply = p.handle(&Incoming {
                method: case.method,
                path: PATH_RESULT,
                origin: case.origin,
                body: body.as_bytes(),
            });
            assert_eq!(reply, case.expected, "{} {:?}", case.method, case.origin);
        }
    }

    #[test]
    fn constant_time_eq_table() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn policy_debug_does_not_leak_the_token() {
        let keys = FakeKeys::default();
        let rendered = format!("{:?}", policy(&keys));
        assert!(rendered.contains(ORIGIN));
        assert!(!rendered.contains(TOKEN));
    }

    #[test]
    fn flat_object_parser_accepts_scalars_and_decodes_strings() {
        struct Case {
            input: &'static str,
            token: Option<&'static str>,
        }
        let cases = [
            Case {
                input: r#"{"token":"abc"}"#,
                token: Some("abc"),
            },
            Case {
                input: " \t\r\n{ \"token\" : \"abc\" , \"n\" : -1.5e+3 }\n",
                token: Some("abc"),
            },
            Case {
                input: r#"{"a":true,"b":false,"c":null,"d":0,"token":"x"}"#,
                token: Some("x"),
            },
            Case {
                input: r#"{"token":"a\"b\\c\/d\b\f\n\r\t\u0041"}"#,
                token: Some("a\"b\\c/d\u{8}\u{c}\n\r\tA"),
            },
            Case {
                input: r#"{"token":"é✓"}"#,
                token: Some("é✓"),
            },
            Case {
                input: r#"{"n":1}"#,
                token: None,
            },
            Case {
                input: "{}",
                token: None,
            },
            Case {
                input: "{ }",
                token: None,
            },
        ];
        for case in cases {
            let parsed = parse_flat_object(case.input.as_bytes());
            assert_eq!(
                parsed.as_ref().and_then(|o| o.string("token")),
                case.token,
                "{:?}",
                case.input
            );
            assert!(parsed.is_some(), "should parse {:?}", case.input);
        }
        // A non-string member is not readable as a string.
        let parsed = parse_flat_object(br#"{"token":5}"#).expect("parses");
        assert_eq!(parsed.string("token"), None);
        // Duplicate keys: the first wins deterministically.
        let parsed = parse_flat_object(br#"{"token":"a","token":"b"}"#).expect("parses");
        assert_eq!(parsed.string("token"), Some("a"));
    }

    #[test]
    fn flat_object_parser_rejects_malformed_and_nested_input() {
        let cases: &[&[u8]] = &[
            b"",
            b"   ",
            b"[]",
            b"\"s\"",
            b"{",
            b"}",
            b"{\"a\"}",
            b"{\"a\":}",
            b"{\"a\":1,}",
            b"{\"a\":1 \"b\":2}",
            b"{a:1}",
            b"{\"a\":[1]}",
            b"{\"a\":{\"b\":1}}",
            b"{\"a\":tru}",
            b"{\"a\":-}",
            b"{\"a\":-x}",
            b"{\"a\":.5}",
            b"{\"a\":\"unterminated}",
            b"{\"a\":\"bad\\q\"}",
            b"{\"a\":\"bad\\u12\"}",
            b"{\"a\":\"bad\\uzzzz\"}",
            b"{\"a\":\"bad\\ud800\"}",
            b"{\"a\":\"trailing backslash\\",
            b"{\"a\":\"raw\ncontrol\"}",
            b"{\"a\":1} extra",
            b"{\"a\":1}{\"b\":2}",
            b"\xff\xfe",
            b"{\"a\":\"\xff\"}",
        ];
        for input in cases {
            assert_eq!(
                parse_flat_object(input),
                None,
                "{:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn json_number_table() {
        for ok in ["0", "-0", "12", "1.5", "-1.5e10", "1E+2", "3e-2"] {
            assert!(is_json_number(ok), "{ok}");
        }
        for bad in ["", "-", ".5", "-.5", "e1", "+1", "x", "1x", "--1"] {
            assert!(!is_json_number(bad), "{bad}");
        }
    }
}
