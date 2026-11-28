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
