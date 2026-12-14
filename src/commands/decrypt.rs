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
use crate::keystore::{BlobId, DecryptStore, KeyId, KeyStoreError};
use crate::seal::{PublicKey, SealError, SealedSecret};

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
    /// A saved blob loaded from the key store could not be parsed as a valid sealed secret.
    CorruptedBlob {
        /// Identifier of the corrupted saved blob.
        id: BlobId,
        /// Underlying parse error.
        source: SealError,
    },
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
            Self::CorruptedBlob { id, source } => {
                write!(f, "saved blob '{id}' is corrupted: {source}")
            }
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
            Self::InvalidSealed(err) | Self::CorruptedBlob { source: err, .. } => Some(err),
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
    store: &dyn DecryptStore,
    stdin_text: Option<&str>,
    stdout_is_tty: bool,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<DecryptOutcome, DecryptError> {
    let raw_input = args
        .sealed
        .as_deref()
        .map_or_else(|| stdin_text.map_or("", str::trim), str::trim);
    if raw_input.is_empty() {
        return Err(DecryptError::EmptyInput);
    }

    let input = parse_decrypt_input(raw_input)?;
    if matches!(args.sink, DecryptSink::TtyStdout) && !stdout_is_tty {
        return Err(DecryptError::RefusedNonTtyStdout);
    }

    let (key_id, plaintext) = match input {
        DecryptInput::Sealed(sealed) => open_with_any_key(&sealed, store)?,
        DecryptInput::Blob(blob_id) => open_saved_blob(&blob_id, store)?,
    };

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

enum DecryptInput {
    Sealed(SealedSecret),
    Blob(BlobId),
}

/// Classifies `raw_input` as a sealed secret or a saved blob ID.
///
/// The two shapes are disjoint by construction: a saved blob ID is a recipient public key
/// (`RECIPIENT_LEN` = 33 raw bytes), while a valid sealed secret is at least `MIN_SEALED_LEN`
/// = 49 raw bytes. A sealed secret is therefore tried first, and anything that is not one but
/// is a valid recipient encoding is treated as a blob ID. Otherwise the input is reported as an
/// invalid sealed secret.
fn parse_decrypt_input(raw_input: &str) -> Result<DecryptInput, DecryptError> {
    match SealedSecret::parse(raw_input) {
        Ok(sealed) => Ok(DecryptInput::Sealed(sealed)),
        Err(sealed_err) => PublicKey::decode_recipient(raw_input).map_or(
            Err(DecryptError::InvalidSealed(sealed_err)),
            |public_key| {
                Ok(DecryptInput::Blob(BlobId::from_key_id(
                    KeyId::from_public_key(&public_key),
                )))
            },
        ),
    }
}

fn open_saved_blob(
    blob_id: &BlobId,
    store: &dyn DecryptStore,
) -> Result<(KeyId, Zeroizing<Vec<u8>>), DecryptError> {
    let stored_sealed = store.load_blob(blob_id).map_err(DecryptError::KeyStore)?;
    let sealed = SealedSecret::parse(stored_sealed.trim()).map_err(|source| {
        DecryptError::CorruptedBlob {
            id: blob_id.clone(),
            source,
        }
    })?;
    let key_id = blob_id.key_id().clone();
    let key = store
        .load_key(&key_id)
        .map_err(DecryptError::KeyStore)?
        .ok_or_else(|| DecryptError::KeyStore(KeyStoreError::KeyNotFound(key_id.clone())))?;
    let plaintext = sealed.open(&key).map_err(|_| DecryptError::NoMatchingKey)?;
    Ok((key_id, plaintext))
}

fn open_with_any_key(
    sealed: &SealedSecret,
    store: &dyn DecryptStore,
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
    use crate::keystore::{BlobReader, KeyReader, StoredKey};
    use crate::seal::{PrivateKey, seal};

    use super::*;

    struct FakeKeyReader {
        keys: RefCell<Vec<(KeyId, String)>>,
        blobs: RefCell<Vec<(BlobId, String)>>,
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
                blobs: RefCell::new(Vec::new()),
                burned: RefCell::new(Vec::new()),
                fail_load: false,
                fail_burn: false,
            }
        }

        fn with_keys_and_blobs(
            pairs: Vec<(KeyId, PrivateKey)>,
            blobs: Vec<(BlobId, String)>,
        ) -> Self {
            let store = Self::with_keys(pairs);
            *store.blobs.borrow_mut() = blobs;
            store
        }

        fn failing_load() -> Self {
            Self {
                keys: RefCell::new(Vec::new()),
                blobs: RefCell::new(Vec::new()),
                burned: RefCell::new(Vec::new()),
                fail_load: true,
                fail_burn: false,
            }
        }

        fn failing_burn(id: KeyId, sk: &PrivateKey) -> Self {
            Self {
                keys: RefCell::new(vec![(id, sk.to_pkcs8_pem().to_string())]),
                blobs: RefCell::new(Vec::new()),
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

        fn load_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
            if self.fail_load {
                return Err(KeyStoreError::NoKeyDir);
            }
            Ok(self
                .keys
                .borrow()
                .iter()
                .find(|(k, _)| k == id)
                .map(|(_, pem)| PrivateKey::from_pkcs8_pem(pem).expect("valid fake pem")))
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
            self.blobs.borrow_mut().retain(|(b, _)| b.key_id() != id);
            Ok(())
        }
    }

    impl BlobReader for FakeKeyReader {
        fn load_blob(&self, id: &BlobId) -> Result<String, KeyStoreError> {
            self.blobs
                .borrow()
                .iter()
                .find(|(bid, _)| bid == id)
                .map(|(_, s)| s.clone())
                .ok_or_else(|| KeyStoreError::BlobNotFound(id.clone()))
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

    #[test]
    fn parse_decrypt_input_classifies_by_shape_table() {
        struct Case {
            name: &'static str,
            input: String,
            expect_blob: Option<bool>,
        }

        let (_sk, pk) = PrivateKey::generate();
        let recipient = pk.encode_recipient();
        let sealed = seal(&pk, b"x").expect("seal");
        let cases = [
            Case {
                name: "sealed_secret",
                input: sealed,
                expect_blob: Some(false),
            },
            Case {
                name: "bare_recipient_id",
                input: recipient.clone(),
                expect_blob: Some(true),
            },
            Case {
                name: "prefixed_id_is_not_special",
                input: format!("susu:blob:{recipient}"),
                expect_blob: None,
            },
            Case {
                name: "garbage",
                input: "not-base64!".to_owned(),
                expect_blob: None,
            },
            Case {
                name: "valid_base64_wrong_suite_and_length",
                input: "AAAA".to_owned(),
                expect_blob: None,
            },
        ];
        for case in cases {
            let got = parse_decrypt_input(&case.input);
            let (is_blob, blob_text) = match &got {
                Ok(DecryptInput::Blob(id)) => (Some(true), id.to_string()),
                Ok(DecryptInput::Sealed(_)) => (Some(false), String::new()),
                Err(_) => (None, String::new()),
            };
            assert_eq!(is_blob, case.expect_blob, "{}", case.name);
            assert!(
                is_blob.is_some() || matches!(got, Err(DecryptError::InvalidSealed(_))),
                "{}",
                case.name
            );
            if is_blob == Some(true) {
                assert_eq!(blob_text, recipient, "{}", case.name);
            }
        }
    }

    #[test]
    fn decrypt_by_blob_id_burns_both_key_and_blob_unless_keep_is_set() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let blob_id = BlobId::from_key_id(id.clone());
        let sealed = seal(&pk, b"saved-secret").expect("seal");
        let store = FakeKeyReader::with_keys_and_blobs(
            vec![(id.clone(), sk)],
            vec![(blob_id.clone(), sealed)],
        );

        let mut out = Vec::new();
        let mut err = Vec::new();

        // Input that is neither a sealed secret nor a recipient-shaped ID is rejected as an
        // invalid sealed secret.
        let bad_id_err = run_decrypt(
            &DecryptArgs {
                sealed: Some("../bad".to_owned()),
                sink: DecryptSink::TtyStdout,
                keep_key: false,
            },
            &store,
            None,
            true,
            &mut out,
            &mut err,
        )
        .unwrap_err();
        assert!(matches!(bad_id_err, DecryptError::InvalidSealed(_)));

        // Non-TTY stdout refusal happens before burning or removing blob.
        let e = run_decrypt(
            &DecryptArgs {
                sealed: Some(blob_id.to_string()),
                sink: DecryptSink::TtyStdout,
                keep_key: false,
            },
            &store,
            None,
            false,
            &mut out,
            &mut err,
        )
        .unwrap_err();
        assert!(matches!(e, DecryptError::RefusedNonTtyStdout));
        assert!(store.load_blob(&blob_id).is_ok());

        // --keep with non-TTY sink preserves both key and blob.
        let tmp = TempDir::new().expect("tempdir");
        let out_path = tmp.path().join("kept.txt");
        run_decrypt(
            &DecryptArgs {
                sealed: Some(blob_id.to_string()),
                sink: DecryptSink::File {
                    path: out_path.clone(),
                    force: false,
                },
                keep_key: true,
            },
            &store,
            None,
            false,
            &mut out,
            &mut err,
        )
        .expect("decrypt with --keep and --out");
        assert_eq!(fs::read_to_string(&out_path).expect("read"), "saved-secret");
        assert!(store.load_blob(&blob_id).is_ok());

        // Without --keep, both key and blob are burned.
        out.clear();
        run_decrypt(
            &DecryptArgs {
                sealed: Some(blob_id.to_string()),
                sink: DecryptSink::TtyStdout,
                keep_key: false,
            },
            &store,
            None,
            true,
            &mut out,
            &mut err,
        )
        .expect("decrypt and burn");
        assert_eq!(store.burned_ids(), vec![id]);
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
    }

    #[test]
    fn decrypt_by_blob_id_enforces_key_binding_and_handles_store_errors() {
        let tty = |id: &BlobId| DecryptArgs {
            sealed: Some(id.to_string()),
            sink: DecryptSink::TtyStdout,
            keep_key: false,
        };
        let (sk1, pk1) = PrivateKey::generate();
        let (sk2, pk2) = PrivateKey::generate();
        let id1 = KeyId::from_public_key(&pk1);
        let id2 = KeyId::from_public_key(&pk2);
        let blob1 = BlobId::from_key_id(id1.clone());
        let blob2 = BlobId::from_key_id(id2.clone());

        // Blob 1 holds ciphertext sealed to key 2: must NOT decrypt with key 2 or burn either key.
        let sealed_for_2 = seal(&pk2, b"wrong-key-secret").expect("seal for 2");
        let store = FakeKeyReader::with_keys_and_blobs(
            vec![(id1.clone(), sk1), (id2.clone(), sk2)],
            vec![(blob1.clone(), sealed_for_2)],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        let e = run_decrypt(&tty(&blob1), &store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::NoMatchingKey));
        assert_eq!(store.burned_ids(), Vec::<KeyId>::new());
        assert_eq!(store.remaining_ids(), vec![id1, id2]);
        assert!(store.load_blob(&blob1).is_ok());

        // Missing blob returns BlobNotFound.
        let e = run_decrypt(&tty(&blob2), &store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(
            e,
            DecryptError::KeyStore(KeyStoreError::BlobNotFound(_))
        ));

        // Corrupted saved blob returns CorruptedBlob without burning.
        let corrupt_store = FakeKeyReader::with_keys_and_blobs(
            vec![],
            vec![(blob1.clone(), "not-valid-base64!!!".to_owned())],
        );
        let e =
            run_decrypt(&tty(&blob1), &corrupt_store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::CorruptedBlob { .. }));
        assert!(e.to_string().contains("is corrupted"));
        assert!(e.source().is_some());

        // Saved blob whose key is absent returns KeyNotFound; load_key I/O error propagates.
        let (_sk3, pk3) = PrivateKey::generate();
        let blob3 = BlobId::from_key_id(KeyId::from_public_key(&pk3));
        let sealed3 = seal(&pk3, b"secret-3").expect("seal 3");
        let orphan_store =
            FakeKeyReader::with_keys_and_blobs(vec![], vec![(blob3.clone(), sealed3.clone())]);
        let e =
            run_decrypt(&tty(&blob3), &orphan_store, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(
            e,
            DecryptError::KeyStore(KeyStoreError::KeyNotFound(_))
        ));

        let failing_load = FakeKeyReader {
            fail_load: true,
            ..FakeKeyReader::with_keys_and_blobs(vec![], vec![(blob3.clone(), sealed3)])
        };
        let e =
            run_decrypt(&tty(&blob3), &failing_load, None, true, &mut out, &mut err).unwrap_err();
        assert!(matches!(e, DecryptError::KeyStore(KeyStoreError::NoKeyDir)));
    }

    #[test]
    fn decrypt_by_blob_id_preserves_on_delivery_failure_and_supports_exec_env() {
        let (sk, pk) = PrivateKey::generate();
        let id = KeyId::from_public_key(&pk);
        let blob_id = BlobId::from_key_id(id.clone());
        let sealed = seal(&pk, b"secret-3").expect("seal");
        let ok_store =
            FakeKeyReader::with_keys_and_blobs(vec![(id, sk)], vec![(blob_id.clone(), sealed)]);

        // Delivery failure (--out exists without --force) preserves BOTH key and blob.
        let tmp = TempDir::new().expect("tempdir");
        let existing = tmp.path().join("exists.txt");
        fs::write(&existing, "keep").expect("write");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let e = run_decrypt(
            &DecryptArgs {
                sealed: Some(blob_id.to_string()),
                sink: DecryptSink::File {
                    path: existing,
                    force: false,
                },
                keep_key: false,
            },
            &ok_store,
            None,
            false,
            &mut out,
            &mut err,
        )
        .unwrap_err();
        assert!(matches!(e, DecryptError::OutputExists(_)));
        assert_eq!(ok_store.burned_ids(), Vec::<KeyId>::new());
        assert!(ok_store.load_blob(&blob_id).is_ok());

        // BlobId with --env sink delivers, redacts, and burns both key and blob.
        let mut env_out = Vec::new();
        let mut env_err = Vec::new();
        let outcome = run_decrypt(
            &DecryptArgs {
                sealed: Some(blob_id.to_string()),
                sink: DecryptSink::ExecEnv {
                    var: "SAVED_SECRET".to_owned(),
                    command: ExecCommand::new(
                        "sh",
                        vec![
                            OsString::from("-c"),
                            OsString::from("echo \"val:$SAVED_SECRET\""),
                        ],
                    ),
                },
                keep_key: false,
            },
            &ok_store,
            None,
            false,
            &mut env_out,
            &mut env_err,
        )
        .expect("exec env with blob id");
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS);
        assert_eq!(
            String::from_utf8(env_out).expect("utf8"),
            "val:[REDACTED]\n"
        );
        assert!(matches!(
            ok_store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
    }
}
