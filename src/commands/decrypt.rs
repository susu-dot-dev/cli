//! Library logic for `susu decrypt`.
//!
//! Decryption follows a strict side-effect ordering:
//! 1. Parse the sealed blob before touching the key store.
//! 2. Load active keys (reaping expired ones) and find the matching private key.
//! 3. Deliver the plaintext to the requested sink (`--out`, `--env`, `--stdin`, or TTY stdout).
//! 4. Burn the ephemeral private key **only after** delivery succeeds (unless `--keep` is set).
//!
//! If delivery fails (for example, `--out` targets a missing directory or an existing file
//! without `--force`, or a child binary does not exist), the ephemeral key is preserved so
//! the caller can fix the mistake and retry without losing the secret.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use zeroize::Zeroizing;

use crate::cli::{DecryptArgs, DecryptSink};
use crate::commands::sink::{ExecInput, deliver_to_tty, exec_with_secret, write_secret_file};
use crate::keystore::{KeyId, KeyReader, KeyStoreError};
use crate::seal::{SealError, SealedSecret};

pub use crate::commands::sink::redact_bytes;

/// Outcome of a successful [`run_decrypt`] call.
#[derive(Debug)]
pub struct DecryptOutcome {
    /// Exit code to return from the CLI process.
    pub exit_code: ExitCode,
}

/// Errors returned by [`run_decrypt`].
#[derive(Debug)]
#[non_exhaustive]
pub enum DecryptError {
    /// No sealed secret was provided on the command line or stdin.
    EmptyInput,
    /// The sealed secret blob could not be parsed.
    InvalidSealed(SealError),
    /// Loading keys from the key store failed.
    KeyStore(KeyStoreError),
    /// No active ephemeral keys exist in the key store.
    NoActiveKeys,
    /// Active ephemeral keys exist, but none could open the sealed secret.
    NoMatchingKey,
    /// Refused to print plaintext to a non-TTY stdout (e.g., an LLM tool pipe).
    RefusedNonTtyStdout,
    /// The `--out` destination already exists and `--force` was not passed.
    OutputExists(PathBuf),
    /// The decrypted secret was not valid UTF-8 or contained a NUL byte and could not
    /// be placed in an environment variable.
    InvalidEnvSecret,
    /// The secret was delivered, but burning the used ephemeral key failed.
    BurnFailed {
        /// Underlying key store error.
        source: KeyStoreError,
    },
    /// Writing to stdout, a file, or spawning/waiting on a child process failed.
    Io {
        /// Human-readable operation description (including target path or command when relevant).
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("no sealed secret provided"),
            Self::InvalidSealed(err) => write!(f, "invalid sealed secret: {err}"),
            Self::KeyStore(err) => err.fmt(f),
            Self::NoActiveKeys => f.write_str(
                "no active ephemeral keys found (run 'susu keygen' first; ephemeral keys expire after 30 minutes and are burned on use)",
            ),
            Self::NoMatchingKey => f.write_str(
                "none of the active ephemeral keys could open the sealed secret (it may have been sealed to an expired or already-burned key)",
            ),
            Self::RefusedNonTtyStdout => f.write_str(
                "refusing to write plaintext secret to non-interactive stdout; pass --out <PATH>, --env <VAR> -- <CMD>, or --stdin -- <CMD>",
            ),
            Self::OutputExists(path) => write!(
                f,
                "refusing to overwrite existing file '{}' (pass --force to overwrite)",
                path.display()
            ),
            Self::InvalidEnvSecret => f.write_str(
                "decrypted secret must be valid UTF-8 without NUL bytes to be passed via --env",
            ),
            Self::BurnFailed { source } => {
                write!(f, "secret was delivered, but failed to burn ephemeral key: {source}")
            }
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for DecryptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSealed(err) => Some(err),
            Self::KeyStore(err) | Self::BurnFailed { source: err } => Some(err),
            Self::Io { source, .. } => Some(source),
            Self::EmptyInput
            | Self::NoActiveKeys
            | Self::NoMatchingKey
            | Self::RefusedNonTtyStdout
            | Self::OutputExists(_)
            | Self::InvalidEnvSecret => None,
        }
    }
}

/// Executes `susu decrypt` against `store`, reading stdin if `args.sealed` is `None`.
///
/// # Errors
///
/// Returns [`DecryptError`] if input is empty/malformed, no active key matches,
/// stdout is non-interactive without an explicit sink, or delivery fails.
pub fn run_decrypt(
    args: &DecryptArgs,
    store: &dyn KeyReader,
    stdin_text: Option<&str>,
    stdout_is_tty: bool,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<DecryptOutcome, DecryptError> {
    let raw_sealed = args
        .sealed
        .as_deref()
        .map_or_else(|| stdin_text.map_or("", str::trim), str::trim);
    if raw_sealed.is_empty() {
        return Err(DecryptError::EmptyInput);
    }

    let sealed = SealedSecret::parse(raw_sealed).map_err(DecryptError::InvalidSealed)?;

    if matches!(args.sink, DecryptSink::TtyStdout) && !stdout_is_tty {
        return Err(DecryptError::RefusedNonTtyStdout);
    }

    let (key_id, plaintext) = open_with_store(&sealed, store)?;

    let exit_code = match &args.sink {
        DecryptSink::TtyStdout => {
            deliver_to_tty(&plaintext, stdout)?;
            ExitCode::SUCCESS
        }
        DecryptSink::File { path, force } => {
            write_secret_file(path, &plaintext, *force)?;
            writeln!(stdout, "{}", path.display()).map_err(|source| DecryptError::Io {
                context: format!("failed to write output path '{}' to stdout", path.display()),
                source,
            })?;
            ExitCode::SUCCESS
        }
        DecryptSink::ExecEnv { var, command } => {
            let secret_str = std::str::from_utf8(&plaintext)
                .ok()
                .filter(|s| !s.contains('\0'))
                .ok_or(DecryptError::InvalidEnvSecret)?;
            exec_with_secret(
                command,
                ExecInput::Env(var, secret_str),
                &plaintext,
                stdout,
                stderr,
            )?
        }
        DecryptSink::ExecStdin { command } => exec_with_secret(
            command,
            ExecInput::Stdin(&plaintext),
            &plaintext,
            stdout,
            stderr,
        )?,
    };

    if !args.keep_key {
        store
            .burn(&key_id)
            .map_err(|source| DecryptError::BurnFailed { source })?;
    }

    Ok(DecryptOutcome { exit_code })
}

fn open_with_store(
    sealed: &SealedSecret,
    store: &dyn KeyReader,
) -> Result<(KeyId, Zeroizing<Vec<u8>>), DecryptError> {
    let keys = store.load_active().map_err(DecryptError::KeyStore)?;
    if keys.is_empty() {
        return Err(DecryptError::NoActiveKeys);
    }
    for stored in keys {
        if let Ok(plaintext) = sealed.open(&stored.key) {
            return Ok((stored.id, plaintext));
        }
    }
    Err(DecryptError::NoMatchingKey)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::error::Error as _;
    use std::ffi::OsString;
    use std::fs;
    use std::io::Write as _;

    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;

    use tempfile::TempDir;

    use crate::cli::ExecCommand;
    use crate::keystore::StoredKey;
    use crate::seal::{PrivateKey, seal};

    use super::*;

    struct FakeKeyReader {
        keys: RefCell<Vec<(KeyId, String)>>,
        burned: RefCell<Vec<KeyId>>,
        fail_load: bool,
        fail_burn: bool,
    }

    impl FakeKeyReader {
        fn with_keys(pairs: Vec<(KeyId, PrivateKey)>) -> Self {
            let entries = pairs
                .into_iter()
                .map(|(id, sk)| (id, sk.to_pkcs8_pem().to_string()))
                .collect();
            Self {
                keys: RefCell::new(entries),
                burned: RefCell::new(Vec::new()),
                fail_load: false,
                fail_burn: false,
            }
        }

        fn failing_load() -> Self {
            Self {
                keys: RefCell::new(Vec::new()),
                burned: RefCell::new(Vec::new()),
                fail_load: true,
                fail_burn: false,
            }
        }

        fn failing_burn(id: KeyId, sk: &PrivateKey) -> Self {
            Self {
                keys: RefCell::new(vec![(id, sk.to_pkcs8_pem().to_string())]),
                burned: RefCell::new(Vec::new()),
                fail_load: false,
                fail_burn: true,
            }
        }

        fn burned_ids(&self) -> Vec<KeyId> {
            self.burned.borrow().clone()
        }

        fn remaining_ids(&self) -> Vec<KeyId> {
            self.keys
                .borrow()
                .iter()
                .map(|(id, _)| id.clone())
                .collect()
        }
    }

    impl KeyReader for FakeKeyReader {
        fn load_active(&self) -> Result<Vec<StoredKey>, KeyStoreError> {
            if self.fail_load {
                return Err(KeyStoreError::NoKeyDir);
            }
            let out = self
                .keys
                .borrow()
                .iter()
                .map(|(id, pem)| StoredKey {
                    id: id.clone(),
                    key: PrivateKey::from_pkcs8_pem(pem).expect("valid fake pem"),
                })
                .collect();
            Ok(out)
        }

        fn burn(&self, id: &KeyId) -> Result<(), KeyStoreError> {
            if self.fail_burn {
                return Err(KeyStoreError::Io {
                    context: "cannot unlink",
                    path: PathBuf::from("/fake/key.pem"),
                    source: io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
                });
            }
            self.burned.borrow_mut().push(id.clone());
            self.keys.borrow_mut().retain(|(k, _)| k != id);
            Ok(())
        }
    }

    struct FailingWriter;

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    #[test]
    fn decrypt_input_and_precondition_errors_never_burn_keys() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let valid_sealed = seal(&pk, b"my-secret").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id, sk)]);

        let mut out = Vec::new();
        let mut err = Vec::new();

        // Empty stdin.
        let args_empty = DecryptArgs {
            sealed: None,
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let e =
            run_decrypt(&args_empty, &store, Some("  \n"), true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::EmptyInput));
        assert!(e.to_string().contains("no sealed secret provided"));
        assert!(e.source().is_none());

        // Malformed sealed blob.
        let args_bad = DecryptArgs {
            sealed: Some("!!!".to_owned()),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let e = run_decrypt(&args_bad, &store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::InvalidSealed(_)));
        assert!(e.to_string().contains("invalid sealed secret"));
        assert!(e.source().is_some());

        // Non-TTY stdout refused BEFORE touching or burning keys.
        let args_tty = DecryptArgs {
            sealed: Some(valid_sealed),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let e = run_decrypt(&args_tty, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::RefusedNonTtyStdout));
        assert!(e.to_string().contains("non-interactive stdout"));
        assert!(e.source().is_none());

        assert!(store.burned_ids().is_empty(), "errors must never burn keys");
    }

    #[test]
    fn decrypt_multi_key_burns_only_matching_key() {
        let (sk_old, pk_old) = PrivateKey::generate();
        let (sk_new, pk_new) = PrivateKey::generate();
        let id_old = KeyId::from_public_key(&pk_old);
        let id_new = KeyId::from_public_key(&pk_new);

        // Seal to the older key while a newer key sits ahead of it in the store.
        let sealed = seal(&pk_old, b"older-key-secret").expect("seal");
        let store =
            FakeKeyReader::with_keys(vec![(id_new.clone(), sk_new), (id_old.clone(), sk_old)]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let outcome = run_decrypt(&args, &store, None, true, &mut out, &mut err).expect("ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(out, b"older-key-secret\n");
        assert_eq!(store.burned_ids(), vec![id_old]);
        assert_eq!(
            store.remaining_ids(),
            vec![id_new],
            "unmatched active keys must remain untouched"
        );
    }

    #[test]
    fn decrypt_no_matching_key_and_keystore_load_failure() {
        let (_, pk) = PrivateKey::generate();
        let (wrong_priv, wrong_pub) = PrivateKey::generate();
        let sealed = seal(&pk, b"secret").expect("seal");

        let args = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();

        let empty_store = FakeKeyReader::with_keys(vec![]);
        let e = run_decrypt(&args, &empty_store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::NoActiveKeys));
        assert!(e.to_string().contains("susu keygen"));
        assert!(e.source().is_none());

        let wrong_store =
            FakeKeyReader::with_keys(vec![(KeyId::from_public_key(&wrong_pub), wrong_priv)]);
        let e = run_decrypt(&args, &wrong_store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::NoMatchingKey));
        assert!(e.to_string().contains("none of the active ephemeral keys"));
        assert!(e.source().is_none());

        let failing_store = FakeKeyReader::failing_load();
        let e = run_decrypt(&args, &failing_store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::KeyStore(_)));
        assert!(e.source().is_some());
    }

    #[test]
    fn decrypt_tty_stdout_newlines_and_keep_flag() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let sealed_no_nl = seal(&pk, b"susu_inv_abc").expect("seal");
        let sealed_with_nl = seal(&pk, b"susu_inv_xyz\n").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id.clone(), sk)]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let args_keep = DecryptArgs {
            sealed: Some(sealed_no_nl),
            sink: DecryptSink::TtyStdout,
            keep_key: true,
        };
        let outcome = run_decrypt(&args_keep, &store, None, true, &mut out, &mut err).expect("ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(out, b"susu_inv_abc\n");
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        let mut out2 = Vec::new();
        let args_burn = DecryptArgs {
            sealed: Some(sealed_with_nl),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let outcome = run_decrypt(&args_burn, &store, None, true, &mut out2, &mut err).expect("ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(out2, b"susu_inv_xyz\n");
        assert_eq!(store.burned_ids(), vec![id]);
    }

    #[test]
    fn decrypt_file_sink_preserves_key_and_files_on_failure() {
        let tmp = TempDir::new().expect("tempdir");
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let sealed = seal(&pk, b"susu_key_supersecret").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id, sk)]);

        let existing = tmp.path().join("existing.txt");
        fs::write(&existing, "original-content").expect("write existing");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args_no_force = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::File {
                path: existing.clone(),
                force: false,
            },
            keep_key: false,
        };
        let e = run_decrypt(&args_no_force, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::OutputExists(_)));
        assert!(e.to_string().contains("--force"));
        assert!(e.source().is_none());
        assert_eq!(
            fs::read_to_string(&existing).expect("read"),
            "original-content"
        );
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        for force in [false, true] {
            let missing = tmp.path().join("no-such-dir").join("secret.txt");
            let args_missing = DecryptArgs {
                sealed: Some(sealed.clone()),
                sink: DecryptSink::File {
                    path: missing,
                    force,
                },
                keep_key: false,
            };
            let e =
                run_decrypt(&args_missing, &store, None, false, &mut out, &mut err).unwrap_err();
            assert!(matches!(e, DecryptError::Io { .. }));
            assert!(e.source().is_some());
            assert_eq!(store.burned_ids(), Vec::<KeyId>::new());
        }

        // Target is a directory with force = true: rename fails, temp file cleaned up, key NOT burned.
        let target_dir = tmp.path().join("a-dir");
        fs::create_dir(&target_dir).expect("mkdir");
        let args_dir = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::File {
                path: target_dir,
                force: true,
            },
            keep_key: false,
        };
        let e = run_decrypt(&args_dir, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::Io { .. }));
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());
        let leftovers: Vec<_> = fs::read_dir(tmp.path())
            .expect("readdir")
            .flatten()
            .filter(|ent| ent.file_name().to_string_lossy().starts_with(".susu-tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file must be cleaned up on failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn decrypt_file_sink_handles_symlinks_safely() {
        let tmp = TempDir::new().expect("tempdir");
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let sealed = seal(&pk, b"fresh-secret").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id, sk)]);

        let target = tmp.path().join("target.txt");
        fs::write(&target, "do-not-clobber").expect("write target");
        let link = tmp.path().join("out-link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let mut out = Vec::new();
        let mut err = Vec::new();

        // Without --force: refuses symlink, leaves target untouched, preserves key.
        let args_no_force = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::File {
                path: link.clone(),
                force: false,
            },
            keep_key: false,
        };
        let e = run_decrypt(&args_no_force, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::OutputExists(_)));
        assert_eq!(fs::read_to_string(&target).expect("read"), "do-not-clobber");
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        // Dangling symlink without --force: also refused (O_EXCL does not follow).
        let dangling = tmp.path().join("dangling-link.txt");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent"), &dangling).expect("dangling");
        let args_dangling = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::File {
                path: dangling,
                force: false,
            },
            keep_key: false,
        };
        let e = run_decrypt(&args_dangling, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::OutputExists(_)));

        // With --force: atomically replaces the symlink itself; original target is untouched!
        let args_force = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::File {
                path: link.clone(),
                force: true,
            },
            keep_key: false,
        };
        run_decrypt(&args_force, &store, None, false, &mut out, &mut err).expect("force replace");
        assert!(
            !fs::symlink_metadata(&link)
                .expect("lstat")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&link).expect("read link"),
            "fresh-secret"
        );
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "do-not-clobber",
            "symlink target must never be modified"
        );
    }

    #[test]
    fn decrypt_file_sink_atomic_overwrite_and_stdout_error() {
        let tmp = TempDir::new().expect("tempdir");
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let sealed = seal(&pk, b"susu_key_supersecret").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id.clone(), sk)]);
        let mut err = Vec::new();

        // Failing stdout writer on --out: fails, key NOT burned.
        let fresh_fail_stdout = tmp.path().join("written-then-stdout-fails.txt");
        let mut bad_out = FailingWriter;
        let _ = bad_out.flush();
        let args_bad_stdout = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::File {
                path: fresh_fail_stdout,
                force: false,
            },
            keep_key: false,
        };
        let e = run_decrypt(
            &args_bad_stdout,
            &store,
            None,
            false,
            &mut bad_out,
            &mut err,
        )
        .unwrap_err();
        assert!(e.to_string().contains("failed to write output path"));
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        // Overwrite existing file with --force: replaces content, 0600 perms, prints ONLY path, burns key.
        let existing = tmp.path().join("existing.txt");
        fs::write(&existing, "old").expect("write old");
        let mut ok_out = Vec::new();
        let args_force = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::File {
                path: existing.clone(),
                force: true,
            },
            keep_key: false,
        };
        let outcome =
            run_decrypt(&args_force, &store, None, false, &mut ok_out, &mut err).expect("force ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(
            fs::read_to_string(&existing).expect("read"),
            "susu_key_supersecret"
        );
        let stdout_str = String::from_utf8(ok_out).expect("utf8");
        assert_eq!(stdout_str, format!("{}\n", existing.display()));
        assert!(!stdout_str.contains("supersecret"));
        #[cfg(unix)]
        {
            let mode = fs::metadata(&existing).expect("meta").mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(store.burned_ids(), vec![id]);
    }

    #[test]
    fn decrypt_exec_env_redacts_propagates_exit_code_and_burns_on_delivery() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let secret = "susu_key_TopSecretToken999";
        let sealed = seal(&pk, secret.as_bytes()).expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id.clone(), sk)]);

        let mut out = Vec::new();
        let mut err = Vec::new();

        // Spawn failure does NOT burn key.
        let args_missing_bin = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::ExecEnv {
                var: "SUSU_TEST_SECRET".to_owned(),
                command: ExecCommand::new("/nonexistent-susu-binary-xyz", vec![]),
            },
            keep_key: false,
        };
        let e =
            run_decrypt(&args_missing_bin, &store, None, false, &mut out, &mut err).unwrap_err();
        assert!(e.to_string().contains("failed to spawn child command"));
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        // Non-zero child exit still burns key because secret was delivered; echoes are redacted.
        let args_env = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::ExecEnv {
                var: "SUSU_TEST_SECRET".to_owned(),
                command: ExecCommand::new(
                    "sh",
                    vec![
                        OsString::from("-c"),
                        OsString::from(
                            "echo \"out:$SUSU_TEST_SECRET\"; echo \"err:$SUSU_TEST_SECRET\" >&2; exit 7",
                        ),
                    ],
                ),
            },
            keep_key: false,
        };
        let outcome =
            run_decrypt(&args_env, &store, None, false, &mut out, &mut err).expect("env ok");
        assert_eq!(outcome.exit_code, ExitCode::from(7));
        assert_eq!(String::from_utf8(out).expect("utf8"), "out:[REDACTED]\n");
        assert_eq!(String::from_utf8(err).expect("utf8"), "err:[REDACTED]\n");
        assert_eq!(store.burned_ids(), vec![id]);
    }

    #[test]
    fn decrypt_exec_stdin_handles_large_secret_and_early_exit_without_deadlock() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);

        // 128 KiB secret exceeds typical 64 KiB Linux pipe buffer; `cat` echoes it back.
        let large_secret = vec![b'X'; 128 * 1024];
        let sealed_large = seal(&pk, &large_secret).expect("seal large");
        let sealed_small = seal(&pk, b"ignored-by-true").expect("seal small");
        let store = FakeKeyReader::with_keys(vec![(id.clone(), sk)]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let args_large = DecryptArgs {
            sealed: None,
            sink: DecryptSink::ExecStdin {
                command: ExecCommand::new("cat", vec![]),
            },
            keep_key: true,
        };
        let outcome = run_decrypt(
            &args_large,
            &store,
            Some(&format!("  {sealed_large}\n")),
            false,
            &mut out,
            &mut err,
        )
        .expect("large stdin ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(String::from_utf8(out).expect("utf8"), "[REDACTED]");

        // Child exits immediately without reading stdin (BrokenPipe): succeeds and burns key.
        let mut out2 = Vec::new();
        let args_missing_stdin_bin = DecryptArgs {
            sealed: Some(sealed_small.clone()),
            sink: DecryptSink::ExecStdin {
                command: ExecCommand::new("/nonexistent-susu-stdin-bin-xyz", vec![]),
            },
            keep_key: false,
        };
        let e = run_decrypt(
            &args_missing_stdin_bin,
            &store,
            None,
            false,
            &mut out2,
            &mut err,
        )
        .unwrap_err();
        assert!(e.to_string().contains("failed to spawn child command"));
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        let args_early_exit = DecryptArgs {
            sealed: Some(sealed_small),
            sink: DecryptSink::ExecStdin {
                command: ExecCommand::new("true", vec![]),
            },
            keep_key: false,
        };
        let outcome =
            run_decrypt(&args_early_exit, &store, None, false, &mut out2, &mut err).expect("ok");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(store.burned_ids(), vec![id]);
    }

    #[test]
    fn decrypt_env_rejects_non_utf8_and_interior_nul_without_burning() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let store = FakeKeyReader::with_keys(vec![(id, sk)]);

        for bad_secret in [b"\xff\xfe\x00".as_slice(), b"abc\0def".as_slice()] {
            let sealed = seal(&pk, bad_secret).expect("seal");
            let args = DecryptArgs {
                sealed: Some(sealed),
                sink: DecryptSink::ExecEnv {
                    var: "SECRET".to_owned(),
                    command: ExecCommand::new("true", vec![]),
                },
                keep_key: false,
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let e = run_decrypt(&args, &store, None, false, &mut out, &mut err).unwrap_err();
            assert!(matches!(e, DecryptError::InvalidEnvSecret));
            assert!(e.to_string().contains("UTF-8 without NUL"));
            assert!(e.source().is_none());
            assert_eq!(store.burned_ids(), Vec::<KeyId>::new());
        }
    }

    #[test]
    fn decrypt_propagates_tty_child_and_burn_io_errors() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let sealed = seal(&pk, b"hello").expect("seal");
        let store = FakeKeyReader::with_keys(vec![(id, sk)]);

        let mut bad_out = FailingWriter;
        let mut err = Vec::new();
        let args_tty = DecryptArgs {
            sealed: Some(sealed.clone()),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let e = run_decrypt(&args_tty, &store, None, true, &mut bad_out, &mut err).unwrap_err();
        assert!(
            e.to_string()
                .contains("failed to write decrypted secret to terminal")
        );
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());

        let args_exec = DecryptArgs {
            sealed: Some(sealed),
            sink: DecryptSink::ExecEnv {
                var: "S".to_owned(),
                command: ExecCommand::new(
                    "sh",
                    vec![OsString::from("-c"), OsString::from("echo hi; echo e >&2")],
                ),
            },
            keep_key: true,
        };
        let e = run_decrypt(&args_exec, &store, None, false, &mut bad_out, &mut err).unwrap_err();
        assert!(e.to_string().contains("failed to write child stdout"));

        let mut ok_out = Vec::new();
        let mut bad_err = FailingWriter;
        let e =
            run_decrypt(&args_exec, &store, None, false, &mut ok_out, &mut bad_err).unwrap_err();
        assert!(e.to_string().contains("failed to write child stderr"));

        let (sk2, pk2) = PrivateKey::generate();
        let id2 = KeyId::from_public_key(&pk2);
        let sealed2 = seal(&pk2, b"hello").expect("seal");
        let burn_fail_store = FakeKeyReader::failing_burn(id2, &sk2);
        let args_burn_fail = DecryptArgs {
            sealed: Some(sealed2),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let e = run_decrypt(
            &args_burn_fail,
            &burn_fail_store,
            None,
            true,
            &mut ok_out,
            &mut err,
        )
        .unwrap_err();
        assert!(matches!(e, DecryptError::BurnFailed { .. }));
        assert!(e.to_string().contains("secret was delivered"));
        assert!(e.to_string().contains("cannot unlink"));
        assert!(e.source().is_some());
        assert_ne!(format!("{e:?}"), "");
    }
}
