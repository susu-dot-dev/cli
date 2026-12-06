//! End-to-end integration tests for the compiled `susu` binary.

use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;

use susu::seal::{PublicKey, seal};
use tempfile::TempDir;

fn susu_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_susu"))
}

#[test]
fn binary_prints_version() {
    let output = susu_bin()
        .arg("--version")
        .output()
        .expect("failed to run susu binary");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8");
    assert_eq!(stdout, format!("susu {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn binary_prints_help() {
    let output = susu_bin()
        .arg("--help")
        .output()
        .expect("failed to run susu binary");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8");
    assert!(stdout.contains("auth.susu.dev"));
    assert!(stdout.contains("keygen"));
    assert!(stdout.contains("save"));
    assert!(stdout.contains("decrypt"));
    assert!(stdout.contains("approve"));
}

#[test]
fn binary_rejects_unknown_argument() {
    let output = susu_bin()
        .arg("--does-not-exist")
        .output()
        .expect("failed to run susu binary");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("valid utf-8");
    assert!(stderr.contains("--does-not-exist"));
}

#[test]
fn binary_keygen_and_decrypt_to_file_and_burn() {
    let tmp = TempDir::new().expect("tempdir");
    let key_dir = tmp.path().join("keys");

    // 1. Generate ephemeral keypair via compiled binary.
    let keygen = susu_bin()
        .arg("keygen")
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());
    let pubkey_str = String::from_utf8(keygen.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let pk = PublicKey::decode_recipient(&pubkey_str).expect("valid recipient");

    // 2. Seal secret as authsu MCP server would.
    let secret = "susu_inv_integration_test_token";
    let sealed = seal(&pk, secret.as_bytes()).expect("seal");

    // 3. Piped stdout without explicit sink is refused (protects LLM tool calls) and keeps key.
    let refused = susu_bin()
        .args(["decrypt", &sealed])
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run decrypt non-tty");
    assert!(!refused.status.success());
    assert_eq!(refused.stdout, b"");
    let stderr = String::from_utf8(refused.stderr).expect("utf8");
    assert!(stderr.contains("non-interactive stdout"));

    // 4. Decrypt to --out file: writes 0600 file, prints only path, burns ephemeral key.
    let out_file = tmp.path().join("invite.txt");
    let decrypted = susu_bin()
        .args(["decrypt", &sealed, "--out"])
        .arg(&out_file)
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run decrypt --out");
    assert!(decrypted.status.success());
    assert_eq!(
        String::from_utf8(decrypted.stdout).expect("utf8"),
        format!("{}\n", out_file.display())
    );
    assert_eq!(fs::read_to_string(&out_file).expect("read"), secret);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&out_file).expect("meta").mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 5. Second decrypt fails because the ephemeral key was burned.
    let replay = susu_bin()
        .args(["decrypt", &sealed, "--out"])
        .arg(tmp.path().join("second.txt"))
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run second decrypt");
    assert!(!replay.status.success());
    let replay_err = String::from_utf8(replay.stderr).expect("utf8");
    assert!(replay_err.contains("no active ephemeral key"));
}

#[test]
fn binary_decrypt_from_stdin_exec_env_redacts_output() {
    let tmp = TempDir::new().expect("tempdir");
    let key_dir = tmp.path().join("keys");

    let keygen = susu_bin()
        .arg("keygen")
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());
    let pubkey_str = String::from_utf8(keygen.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let pk = PublicKey::decode_recipient(&pubkey_str).expect("valid recipient");

    let secret = "susu_key_never_leak_to_llm";
    let sealed = seal(&pk, secret.as_bytes()).expect("seal");

    let mut child = susu_bin()
        .args([
            "decrypt",
            "--env",
            "SUSU_SECRET",
            "--",
            "sh",
            "-c",
            "echo \"saw:$SUSU_SECRET\"",
        ])
        .env("SUSU_KEY_DIR", &key_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decrypt");

    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{sealed}\n").as_bytes())
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8"),
        "saw:[REDACTED]\n"
    );
}

#[test]
fn binary_decrypt_keep_force_and_stdin_sink() {
    let tmp = TempDir::new().expect("tempdir");
    let key_dir = tmp.path().join("keys");

    let keygen = susu_bin()
        .arg("keygen")
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());
    let pubkey_str = String::from_utf8(keygen.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let pk = PublicKey::decode_recipient(&pubkey_str).expect("valid recipient");

    let secret = "susu_key_stdin_sink_secret";
    let sealed = seal(&pk, secret.as_bytes()).expect("seal");

    // 1. Decrypt with --keep and --out, then overwrite with --force.
    let out_file = tmp.path().join("secret.txt");
    fs::write(&out_file, "old-value").expect("write old");
    let first = susu_bin()
        .args(["decrypt", &sealed, "--out"])
        .arg(&out_file)
        .args(["--force", "--keep"])
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run decrypt --force --keep");
    assert!(first.status.success());
    assert_eq!(fs::read_to_string(&out_file).expect("read"), secret);

    // 2. Key was retained by --keep; decrypt via '-' stdin and pipe to child --stdin.
    let mut child = susu_bin()
        .args(["decrypt", "-", "--stdin", "--", "cat"])
        .env("SUSU_KEY_DIR", &key_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decrypt --stdin");

    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{sealed}\n").as_bytes())
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8"),
        "[REDACTED]"
    );
}

#[test]
fn binary_save_and_decrypt_blob_id_one_time_and_keep() {
    let tmp = TempDir::new().expect("tempdir");
    let key_dir = tmp.path().join("keys");

    let keygen = susu_bin()
        .arg("keygen")
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());
    let pubkey_str = String::from_utf8(keygen.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let pk = PublicKey::decode_recipient(&pubkey_str).expect("valid recipient");

    let secret = "susu_saved_blob_secret";
    let sealed = seal(&pk, secret.as_bytes()).expect("seal");

    // 1. Save sealed blob via stdin -> prints opaque blob_id.
    let mut save_child = susu_bin()
        .args(["save", &pubkey_str])
        .env("SUSU_KEY_DIR", &key_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn save");
    save_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(sealed.as_bytes())
        .expect("write stdin");
    let save_out = save_child.wait_with_output().expect("wait save");
    assert!(save_out.status.success());
    let blob_id = String::from_utf8(save_out.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    assert_eq!(blob_id, format!("susu:blob:{pubkey_str}"));
    #[cfg(unix)]
    {
        let blobs_dir_mode = fs::metadata(key_dir.join("blobs"))
            .expect("blobs meta")
            .mode()
            & 0o777;
        assert_eq!(blobs_dir_mode, 0o700);
        let blob_file_mode =
            fs::metadata(key_dir.join("blobs").join(format!("{pubkey_str}.sealed")))
                .expect("blob file meta")
                .mode()
                & 0o777;
        assert_eq!(blob_file_mode, 0o600);
    }

    // 2. Duplicate save for the same key fails.
    let dup = susu_bin()
        .args(["save", &pubkey_str, &sealed])
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run dup save");
    assert!(!dup.status.success());
    assert!(
        String::from_utf8(dup.stderr)
            .expect("utf8")
            .contains("already saved")
    );

    // 3. Decrypt with --keep preserves both key and blob.
    let out_file = tmp.path().join("saved_out.txt");
    let keep_dec = susu_bin()
        .args(["decrypt", &blob_id, "--keep", "--out"])
        .arg(&out_file)
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run decrypt --keep");
    assert!(keep_dec.status.success());
    assert_eq!(fs::read_to_string(&out_file).expect("read"), secret);

    // 4. Final decrypt without --keep burns both key and blob.
    let final_dec = susu_bin()
        .args(["decrypt", &blob_id, "--out"])
        .arg(&out_file)
        .arg("--force")
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run final decrypt");
    assert!(final_dec.status.success());

    // 5. Reusing blob_id now fails with not found.
    let replay = susu_bin()
        .args(["decrypt", &blob_id, "--out"])
        .arg(tmp.path().join("replay.txt"))
        .env("SUSU_KEY_DIR", &key_dir)
        .output()
        .expect("run replay");
    assert!(!replay.status.success());
    assert!(
        String::from_utf8(replay.stderr)
            .expect("utf8")
            .contains("not found")
    );
}

// ---------------------------------------------------------------------------
// `susu approve`
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod approve {
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::Child;
    use std::time::{Duration, Instant};

    use super::*;

    const ORIGIN: &str = "https://susu.dev";

    /// A `PATH` directory whose `xdg-open`/`open` stub records the URL it was given, so no
    /// real browser is ever launched and the test can play the approval page itself.
    struct FakeBrowser {
        dir: TempDir,
    }

    impl FakeBrowser {
        fn new() -> Self {
            let dir = TempDir::new().expect("tempdir");
            for name in ["xdg-open", "open", "explorer"] {
                let path = dir.path().join(name);
                fs::write(&path, "#!/bin/sh\nprintf '%s' \"$1\" > \"$0.url\"\n").expect("stub");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
            }
            Self { dir }
        }

        fn wait_for_url(&self) -> String {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                for name in ["xdg-open", "open", "explorer"] {
                    if let Ok(url) = fs::read_to_string(self.dir.path().join(format!("{name}.url")))
                        && !url.is_empty()
                    {
                        return url;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("approval URL was never opened");
        }
    }

    fn approve_cmd(keys: &Path, browser: &FakeBrowser, args: &[&str]) -> Child {
        let path = format!(
            "{}:{}",
            browser.dir.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        susu_bin()
            .env("SUSU_KEY_DIR", keys)
            .env("PATH", path)
            .arg("approve")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn susu approve")
    }

    fn parse_url(url: &str) -> (u16, String) {
        let (path, query) = url.split_once('?').expect("query");
        assert!(path.starts_with(&format!("{ORIGIN}/approve/")), "{url}");
        let mut port = None;
        let mut token = None;
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("port", v)) => port = Some(v.parse().expect("port")),
                Some(("token", v)) => token = Some(v.to_owned()),
                _ => panic!("unexpected query pair {pair}"),
            }
        }
        (port.expect("port"), token.expect("token"))
    }

    /// Plays the browser: one JSON POST with the page's `Origin`, returning (status, body).
    fn page_post(port: u16, path: &str, origin: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).expect("write");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).expect("read");
        let status = raw
            .split_whitespace()
            .nth(1)
            .expect("status")
            .parse()
            .expect("code");
        let body = raw
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body)
    }

    struct Finished {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    }

    fn finish(child: Child) -> Finished {
        let out = child.wait_with_output().expect("wait");
        Finished {
            code: out.status.code(),
            stdout: String::from_utf8(out.stdout).expect("utf8"),
            stderr: String::from_utf8(out.stderr).expect("utf8"),
        }
    }

    fn keygen(keys: &Path) -> String {
        let out = susu_bin()
            .env("SUSU_KEY_DIR", keys)
            .arg("keygen")
            .output()
            .expect("keygen");
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned()
    }

    #[test]
    fn approved_flow_checks_the_key_then_exits_zero_with_reason_on_stdout() {
        let tmp = TempDir::new().expect("tempdir");
        let keys = tmp.path().join("keys");
        let public = keygen(&keys);
        let (_, stranger) = susu::seal::PrivateKey::generate();
        let browser = FakeBrowser::new();

        let child = approve_cmd(&keys, &browser, &["apr_ok1"]);
        let url = browser.wait_for_url();
        assert!(url.contains("/approve/apr_ok1?"), "{url}");
        let (port, token) = parse_url(&url);

        // Foreign origin and wrong token are refused and do not end the wait.
        let (status, _) = page_post(
            port,
            "/result",
            "https://evil.example",
            &format!(r#"{{"token":"{token}","status":"approved"}}"#),
        );
        assert_eq!(status, 403);
        let (status, _) = page_post(
            port,
            "/result",
            ORIGIN,
            r#"{"token":"nope","status":"approved"}"#,
        );
        assert_eq!(status, 403);

        // The page asks whether the stored key's private half is here.
        let (status, body) = page_post(
            port,
            "/key",
            ORIGIN,
            &format!(r#"{{"token":"{token}","publicKey":"{public}"}}"#),
        );
        assert_eq!((status, body.as_str()), (200, r#"{"holds":true}"#));
        let (status, body) = page_post(
            port,
            "/key",
            ORIGIN,
            &format!(
                r#"{{"token":"{token}","publicKey":"{}"}}"#,
                stranger.encode_recipient()
            ),
        );
        assert_eq!((status, body.as_str()), (200, r#"{"holds":false}"#));

        let (status, _) = page_post(
            port,
            "/result",
            ORIGIN,
            &format!(r#"{{"token":"{token}","status":"approved"}}"#),
        );
        assert_eq!(status, 200);

        let done = finish(child);
        assert_eq!(done.code, Some(0), "{}", done.stderr);
        assert!(done.stdout.starts_with("approved:"), "{}", done.stdout);
        assert!(done.stdout.contains("apr_ok1"));
        assert!(done.stderr.contains("/approve/apr_ok1?port="));
        // Approving never consumes or creates keys.
        assert_eq!(keygen_count(&keys), 1);
    }

    fn keygen_count(keys: &Path) -> usize {
        fs::read_dir(keys)
            .expect("keys dir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "pem"))
            .count()
    }

    #[test]
    fn rejected_flow_exits_three_with_reason_on_stdout() {
        let tmp = TempDir::new().expect("tempdir");
        let browser = FakeBrowser::new();
        let child = approve_cmd(&tmp.path().join("keys"), &browser, &["apr_no"]);
        let (port, token) = parse_url(&browser.wait_for_url());
        page_post(
            port,
            "/result",
            ORIGIN,
            &format!(r#"{{"token":"{token}","status":"rejected"}}"#),
        );
        let done = finish(child);
        assert_eq!(done.code, Some(3));
        assert!(done.stdout.starts_with("rejected:"), "{}", done.stdout);
    }

    #[test]
    fn failed_flow_exits_one_with_reason_on_stdout() {
        let tmp = TempDir::new().expect("tempdir");
        let browser = FakeBrowser::new();
        let child = approve_cmd(&tmp.path().join("keys"), &browser, &["apr_bad"]);
        let (port, token) = parse_url(&browser.wait_for_url());
        page_post(
            port,
            "/result",
            ORIGIN,
            &format!(r#"{{"token":"{token}","status":"failed"}}"#),
        );
        let done = finish(child);
        assert_eq!(done.code, Some(1));
        assert!(done.stdout.starts_with("failed:"), "{}", done.stdout);
    }

    #[test]
    fn timeout_exits_four_with_reason_on_stdout() {
        let tmp = TempDir::new().expect("tempdir");
        let browser = FakeBrowser::new();
        let child = approve_cmd(
            &tmp.path().join("keys"),
            &browser,
            &["apr_slow", "--timeout", "1"],
        );
        let done = finish(child);
        assert_eq!(done.code, Some(4), "{}", done.stderr);
        assert!(done.stdout.starts_with("timeout:"), "{}", done.stdout);
    }

    #[test]
    fn no_browser_prints_the_url_and_launches_nothing() {
        let tmp = TempDir::new().expect("tempdir");
        let browser = FakeBrowser::new();
        let child = approve_cmd(
            &tmp.path().join("keys"),
            &browser,
            &["apr_manual", "--no-browser", "--timeout", "1"],
        );
        let done = finish(child);
        assert_eq!(done.code, Some(4));
        assert!(done.stderr.contains("/approve/apr_manual?port="));
        for name in ["xdg-open", "open", "explorer"] {
            assert!(!browser.dir.path().join(format!("{name}.url")).exists());
        }
    }

    #[test]
    fn missing_browser_is_not_fatal() {
        let tmp = TempDir::new().expect("tempdir");
        let child = susu_bin()
            .env("SUSU_KEY_DIR", tmp.path().join("keys"))
            .env("PATH", tmp.path()) // no opener on PATH
            .args(["approve", "apr_nobrowser", "--timeout", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let done = finish(child);
        assert_eq!(done.code, Some(4));
        assert!(
            done.stderr.contains("could not open a browser"),
            "{}",
            done.stderr
        );
        assert!(done.stderr.contains("/approve/apr_nobrowser?port="));
    }

    #[test]
    fn invalid_id_is_rejected_before_anything_starts() {
        let tmp = TempDir::new().expect("tempdir");
        let out = susu_bin()
            .env("SUSU_KEY_DIR", tmp.path().join("keys"))
            .args(["approve", "../etc/passwd"])
            .output()
            .expect("run");
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid approval id"));
        assert_eq!(out.stdout.len(), 0);
    }

    #[test]
    fn usage_errors_exit_two() {
        let out = susu_bin().args(["approve"]).output().expect("run");
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("APPROVAL_ID"));
    }
}
