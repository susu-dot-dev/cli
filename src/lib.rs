//! CLI companion to interact with `susu`.
//!
//! # Architecture
//!
//! - [`cli`] handles pure command-line argument parsing into typed structs.
//! - [`seal`] implements `authsu`'s HPKE (`SuiteX25519`) wire format and PKCS#8 PEM
//!   key serialization with zero I/O.
//! - [`keystore`] manages ephemeral `0600` private keys with 30-minute lazy TTL reaping.
//! - [`commands`] contains the library logic for each subcommand, decoupled from stdio
//!   and process globals so every code path and failure mode is unit-testable.

pub mod cli;
pub mod commands;
pub mod io_util;
pub mod keystore;
pub mod seal;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use crate::cli::{CliAction, Command, ParseError};
use crate::commands::decrypt::{DecryptError, run_decrypt};
use crate::commands::keygen::{KeygenError, run_keygen};
use crate::commands::save::{SaveError, run_save};
use crate::io_util::{BoundedReadError, read_bounded_to_string};
use crate::keystore::{FsKeyStore, KeyStore, KeyStoreError, resolve_key_dir};

/// Maximum sealed-secret input size read from stdin (1 MiB).
///
/// Prevents unbounded memory allocation if a caller accidentally pipes a huge file
/// into `susu save` or `susu decrypt`.
pub const MAX_SEALED_INPUT_BYTES: usize = keystore::MAX_BLOB_FILE_BYTES;

/// Runtime I/O and environment boundaries injected into [`dispatch`].
pub struct Runtime<'a> {
    /// Ephemeral private key store.
    pub store: &'a dyn KeyStore,
    /// Standard input stream (read when `susu decrypt` has no positional blob or `-`).
    pub stdin: &'a mut dyn Read,
    /// Standard output stream.
    pub stdout: &'a mut dyn Write,
    /// Standard error stream.
    pub stderr: &'a mut dyn Write,
    /// Whether `stdout` is connected to an interactive terminal.
    pub stdout_is_tty: bool,
}

impl fmt::Debug for Runtime<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime")
            .field("stdout_is_tty", &self.stdout_is_tty)
            .finish_non_exhaustive()
    }
}

/// Runs the CLI with process environment resolution for the key directory.
///
/// Accepting `args`, `stdin`, `stdout`, `stderr`, and `stdout_is_tty` directly keeps
/// all command handling deterministic and unit-testable without spawning subprocesses.
pub fn run<I, S>(
    args: I,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> ExitCode
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    run_with_env(
        args,
        |key| std::env::var_os(key),
        stdin,
        stdout,
        stderr,
        stdout_is_tty,
    )
}

/// Runs the CLI using an injected environment lookup function for key directory resolution.
pub fn run_with_env<I, S, F>(
    args: I,
    mut get_env: F,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> ExitCode
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
    F: FnMut(&str) -> Option<OsString>,
{
    let collected: Vec<OsString> = args.into_iter().map(Into::into).collect();
    run_args(
        &collected,
        &mut get_env,
        stdin,
        stdout,
        stderr,
        stdout_is_tty,
    )
}

#[derive(Debug)]
enum CliError {
    Parse(ParseError),
    KeyDir(KeyStoreError),
    Keygen(KeygenError),
    Save(SaveError),
    Decrypt(DecryptError),
    Stdin(BoundedReadError),
    Stdout(io::Error),
}

impl CliError {
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Parse(_) => ExitCode::from(2),
            Self::KeyDir(_)
            | Self::Keygen(_)
            | Self::Save(_)
            | Self::Decrypt(_)
            | Self::Stdin(_)
            | Self::Stdout(_) => ExitCode::FAILURE,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(err) => err.fmt(f),
            Self::KeyDir(err) => err.fmt(f),
            Self::Keygen(err) => err.fmt(f),
            Self::Save(err) => err.fmt(f),
            Self::Decrypt(err) => err.fmt(f),
            Self::Stdin(err) => write!(f, "failed to read sealed secret from stdin: {err}"),
            Self::Stdout(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(err) => Some(err),
            Self::KeyDir(err) => Some(err),
            Self::Keygen(err) => Some(err),
            Self::Save(err) => Some(err),
            Self::Decrypt(err) => Some(err),
            Self::Stdin(err) => Some(err),
            Self::Stdout(err) => Some(err),
        }
    }
}

fn render_error(stderr: &mut dyn Write, err: &CliError) {
    match err {
        // `clap` already formats its own `error:` prefix and trailing newline.
        CliError::Parse(parse_err) => {
            let _ = write!(stderr, "{}", parse_err.message);
        }
        other => {
            let _ = writeln!(stderr, "error: {other}");
        }
    }
}

fn run_args(
    args: &[OsString],
    get_env: &mut dyn FnMut(&str) -> Option<OsString>,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> ExitCode {
    match execute_args(args, get_env, stdin, stdout, stderr, stdout_is_tty) {
        Ok(code) => code,
        Err(err) => {
            render_error(stderr, &err);
            err.exit_code()
        }
    }
}

fn execute_args(
    args: &[OsString],
    get_env: &mut dyn FnMut(&str) -> Option<OsString>,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> Result<ExitCode, CliError> {
    let action = cli::parse_args(args).map_err(CliError::Parse)?;
    match action {
        CliAction::DisplayText(text) => {
            write!(stdout, "{text}").map_err(CliError::Stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Run(cmd) => {
            let key_dir = resolve_key_dir(get_env).map_err(CliError::KeyDir)?;
            let store = FsKeyStore::new(key_dir);
            let mut rt = Runtime {
                store: &store,
                stdin,
                stdout,
                stderr,
                stdout_is_tty,
            };
            dispatch_inner(&cmd, &mut rt)
        }
    }
}

/// Dispatches an already-parsed [`Command`] against an explicit [`Runtime`].
pub fn dispatch(cmd: &Command, rt: &mut Runtime<'_>) -> ExitCode {
    match dispatch_inner(cmd, rt) {
        Ok(code) => code,
        Err(err) => {
            render_error(rt.stderr, &err);
            err.exit_code()
        }
    }
}

fn dispatch_inner(cmd: &Command, rt: &mut Runtime<'_>) -> Result<ExitCode, CliError> {
    match cmd {
        Command::Keygen => {
            let public_key = run_keygen(rt.store).map_err(CliError::Keygen)?;
            writeln!(rt.stdout, "{public_key}").map_err(CliError::Stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Save(args) => {
            let stdin_buf = read_optional_stdin(args.sealed.is_none(), rt.stdin)?;
            let blob_id = run_save(args, rt.store, stdin_buf.as_deref()).map_err(CliError::Save)?;
            writeln!(rt.stdout, "{blob_id}").map_err(CliError::Stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Decrypt(args) => {
            let stdin_buf = read_optional_stdin(args.sealed.is_none(), rt.stdin)?;

            let outcome = run_decrypt(
                args,
                rt.store,
                stdin_buf.as_deref(),
                rt.stdout_is_tty,
                rt.stdout,
                rt.stderr,
            )
            .map_err(CliError::Decrypt)?;
            Ok(outcome.exit_code)
        }
    }
}

fn read_optional_stdin(
    should_read: bool,
    stdin: &mut dyn Read,
) -> Result<Option<String>, CliError> {
    if should_read {
        read_bounded_to_string(stdin, MAX_SEALED_INPUT_BYTES)
            .map(Some)
            .map_err(CliError::Stdin)
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tempfile::TempDir;

    use crate::keystore::{
        BlobId, BlobReader, BlobWriter, KeyId, KeyReader, KeyStoreError, KeyWriter, StoredKey,
    };
    use crate::seal::{PrivateKey, PublicKey, seal};

    use super::*;

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdin broken"))
        }
    }

    struct FailingKeyStore;

    impl KeyWriter for FailingKeyStore {
        fn store(
            &self,
            _public_key: &PublicKey,
            _key: &PrivateKey,
        ) -> Result<KeyId, KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }
    }

    impl BlobWriter for FailingKeyStore {
        fn save_blob(&self, _key_id: &KeyId, _sealed: &str) -> Result<BlobId, KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }
    }

    impl KeyReader for FailingKeyStore {
        fn load_active(&self) -> Result<Vec<StoredKey>, KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }

        fn load_key(&self, _id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }

        fn burn(&self, _id: &KeyId) -> Result<(), KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }
    }

    impl BlobReader for FailingKeyStore {
        fn load_blob(&self, _id: &BlobId) -> Result<String, KeyStoreError> {
            Err(KeyStoreError::NoKeyDir)
        }
    }

    #[test]
    fn help_version_and_unknown_args() {
        let mut stdin = io::empty();

        for flag in ["-h", "--help"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(["susu", flag], &mut stdin, &mut out, &mut err, false);
            assert_eq!(code, ExitCode::SUCCESS);
            assert!(String::from_utf8(out).expect("utf8").contains("keygen"));
            assert_eq!(err, b"");
        }

        for flag in ["-V", "--version"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(["susu", flag], &mut stdin, &mut out, &mut err, false);
            assert_eq!(code, ExitCode::SUCCESS);
            assert_eq!(
                String::from_utf8(out).expect("utf8"),
                format!("susu {}\n", env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(err, b"");
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["susu", "--bogus"], &mut stdin, &mut out, &mut err, false);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, b"");
        assert!(String::from_utf8(err).expect("utf8").contains("--bogus"));
    }

    #[test]
    fn display_text_write_error_and_missing_env_return_failure() {
        let mut stdin = io::empty();
        let mut writer = FailingWriter;
        let _ = writer.flush();
        let mut err = Vec::new();
        let code = run(
            ["susu", "--version"],
            &mut stdin,
            &mut writer,
            &mut err,
            false,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("broken pipe")
        );

        let mut out = Vec::new();
        let mut err2 = Vec::new();
        let code = run_with_env(
            ["susu", "keygen"],
            |_| None,
            &mut stdin,
            &mut out,
            &mut err2,
            false,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            String::from_utf8(err2)
                .expect("utf8")
                .contains("SUSU_KEY_DIR")
        );
    }

    #[test]
    fn end_to_end_keygen_and_decrypt_via_run_with_env() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let env_dir = key_dir.as_os_str().to_owned();

        let mut stdin = io::empty();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_env(
            ["susu", "keygen"],
            |k| (k == "SUSU_KEY_DIR").then(|| env_dir.clone()),
            &mut stdin,
            &mut out,
            &mut err,
            false,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(err, b"");
        let pubkey_str = String::from_utf8(out).expect("utf8").trim().to_owned();
        let pk = PublicKey::decode_recipient(&pubkey_str).expect("valid pubkey");

        let sealed = seal(&pk, b"susu_inv_end_to_end").expect("seal");

        let secret_file = tmp.path().join("invite.txt");
        let mut sealed_stdin = io::Cursor::new(format!("{sealed}\n"));
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code = run_with_env(
            ["susu", "decrypt", "--out", &secret_file.to_string_lossy()],
            |k| (k == "SUSU_KEY_DIR").then(|| env_dir.clone()),
            &mut sealed_stdin,
            &mut out2,
            &mut err2,
            false,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(&secret_file).expect("read secret"),
            "susu_inv_end_to_end"
        );
        assert_eq!(
            String::from_utf8(out2).expect("utf8"),
            format!("{}\n", secret_file.display())
        );

        // Second decrypt fails because ephemeral key was burned.
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let code = run_with_env(
            [
                "susu",
                "decrypt",
                &sealed,
                "--out",
                &secret_file.to_string_lossy(),
                "--force",
            ],
            |k| (k == "SUSU_KEY_DIR").then(|| env_dir.clone()),
            &mut io::empty(),
            &mut out3,
            &mut err3,
            false,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            String::from_utf8(err3)
                .expect("utf8")
                .contains("no active ephemeral key")
        );
    }

    #[test]
    fn dispatch_rejects_oversized_stdin() {
        let store = FailingKeyStore;
        let id = KeyId::parse("k").expect("id");
        let _ = store.burn(&id);
        let _ = store.load_key(&id);
        for cmd in [
            Command::Decrypt(cli::DecryptArgs {
                sealed: None,
                sink: cli::DecryptSink::TtyStdout,
                keep_key: false,
            }),
            Command::Save(cli::SaveArgs {
                public_key: "ignored".to_owned(),
                sealed: None,
            }),
        ] {
            let mut oversized = io::repeat(b'A');
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut rt = Runtime {
                store: &store,
                stdin: &mut oversized,
                stdout: &mut out,
                stderr: &mut err,
                stdout_is_tty: false,
            };
            assert_eq!(dispatch(&cmd, &mut rt), ExitCode::FAILURE);
            assert!(
                String::from_utf8(err)
                    .expect("utf8")
                    .contains("exceeds maximum allowed size")
            );
        }
    }

    #[test]
    fn dispatch_handles_io_and_store_failures() {
        let store = FailingKeyStore;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdin = io::empty();

        let mut rt = Runtime {
            store: &store,
            stdin: &mut stdin,
            stdout: &mut out,
            stderr: &mut err,
            stdout_is_tty: false,
        };
        assert!(format!("{rt:?}").contains("Runtime"));
        assert_eq!(dispatch(&Command::Keygen, &mut rt), ExitCode::FAILURE);

        let tmp = TempDir::new().expect("tempdir");
        let ok_store = FsKeyStore::new(tmp.path().join("keys"));
        let mut ok_out = Vec::new();
        let mut err_ok = Vec::new();
        let mut rt_ok = Runtime {
            store: &ok_store,
            stdin: &mut stdin,
            stdout: &mut ok_out,
            stderr: &mut err_ok,
            stdout_is_tty: false,
        };
        assert_eq!(dispatch(&Command::Keygen, &mut rt_ok), ExitCode::SUCCESS);
        assert_eq!(err_ok, b"");

        let mut bad_out = FailingWriter;
        let mut err2 = Vec::new();
        let mut rt2 = Runtime {
            store: &ok_store,
            stdin: &mut stdin,
            stdout: &mut bad_out,
            stderr: &mut err2,
            stdout_is_tty: false,
        };
        assert_eq!(dispatch(&Command::Keygen, &mut rt2), ExitCode::FAILURE);

        let mut bad_stdin = FailingReader;
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let mut rt3 = Runtime {
            store: &store,
            stdin: &mut bad_stdin,
            stdout: &mut out3,
            stderr: &mut err3,
            stdout_is_tty: false,
        };
        let cmd = Command::Decrypt(cli::DecryptArgs {
            sealed: None,
            sink: cli::DecryptSink::TtyStdout,
            keep_key: false,
        });
        assert_eq!(dispatch(&cmd, &mut rt3), ExitCode::FAILURE);
        assert!(
            String::from_utf8(err3)
                .expect("utf8")
                .contains("stdin broken")
        );

        let (_, pk) = PrivateKey::generate();
        let sealed = seal(&pk, b"hello").expect("seal");
        let mut out4 = Vec::new();
        let mut err4 = Vec::new();
        let mut rt4 = Runtime {
            store: &store,
            stdin: &mut stdin,
            stdout: &mut out4,
            stderr: &mut err4,
            stdout_is_tty: true,
        };
        let cmd4 = Command::Decrypt(cli::DecryptArgs {
            sealed: Some(sealed),
            sink: cli::DecryptSink::TtyStdout,
            keep_key: false,
        });
        assert_eq!(dispatch(&cmd4, &mut rt4), ExitCode::FAILURE);
        assert!(
            String::from_utf8(err4)
                .expect("utf8")
                .contains("SUSU_KEY_DIR")
        );
    }

    #[test]
    fn cli_error_implements_source_for_all_variants() {
        use std::error::Error as _;

        let errs = [
            CliError::Parse(ParseError {
                message: "bad args".to_owned(),
            }),
            CliError::KeyDir(KeyStoreError::NoKeyDir),
            CliError::Keygen(KeygenError::Store(KeyStoreError::NoKeyDir)),
            CliError::Save(SaveError::EmptyInput),
            CliError::Decrypt(DecryptError::EmptyInput),
            CliError::Stdin(BoundedReadError::InvalidUtf8),
            CliError::Stdout(io::Error::other("broken")),
        ];
        for err in errs {
            assert!(err.source().is_some());
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn save_and_decrypt_dispatch_roundtrip_and_error_paths() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir);
        let (sk, pk) = PrivateKey::generate();
        store.store(&pk, &sk).expect("store");
        let pub_str = pk.encode_recipient();
        let sealed = seal(&pk, b"via-save-dispatch").expect("seal");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdin = io::Cursor::new(sealed.as_bytes());
        let mut rt = Runtime {
            store: &store,
            stdin: &mut stdin,
            stdout: &mut out,
            stderr: &mut err,
            stdout_is_tty: false,
        };
        let save_cmd = Command::Save(cli::SaveArgs {
            public_key: pub_str.clone(),
            sealed: None,
        });
        assert_eq!(dispatch(&save_cmd, &mut rt), ExitCode::SUCCESS);
        let blob_id = String::from_utf8(out).expect("utf8").trim().to_owned();
        assert_eq!(blob_id, format!("susu:blob:{pub_str}"));

        // Decrypt using blob_id via stdin.
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let mut stdin2 = io::Cursor::new(blob_id.as_bytes());
        let mut rt2 = Runtime {
            store: &store,
            stdin: &mut stdin2,
            stdout: &mut out2,
            stderr: &mut err2,
            stdout_is_tty: true,
        };
        let dec_cmd = Command::Decrypt(cli::DecryptArgs {
            sealed: None,
            sink: cli::DecryptSink::TtyStdout,
            keep_key: false,
        });
        assert_eq!(dispatch(&dec_cmd, &mut rt2), ExitCode::SUCCESS);
        assert_eq!(out2, b"via-save-dispatch\n");
    }

    #[test]
    fn save_and_decrypt_dispatch_error_paths() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir);
        let (_sk, pk) = PrivateKey::generate();
        let pub_str = pk.encode_recipient();
        let save_cmd = Command::Save(cli::SaveArgs {
            public_key: pub_str,
            sealed: None,
        });

        // Failing stdin and failing stdout on Save.
        let mut bad_in = FailingReader;
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let mut rt3 = Runtime {
            store: &store,
            stdin: &mut bad_in,
            stdout: &mut out3,
            stderr: &mut err3,
            stdout_is_tty: false,
        };
        assert_eq!(dispatch(&save_cmd, &mut rt3), ExitCode::FAILURE);
        assert!(
            String::from_utf8(err3)
                .expect("utf8")
                .contains("stdin broken")
        );

        let (_sk2, pk2) = PrivateKey::generate();
        let pub_str2 = pk2.encode_recipient();
        let sealed2 = seal(&pk2, b"x").expect("seal");
        let mut empty_in = io::empty();
        let mut bad_out = FailingWriter;
        let mut err4 = Vec::new();
        let fail_store = FailingKeyStore;
        let mut rt4 = Runtime {
            store: &fail_store,
            stdin: &mut empty_in,
            stdout: &mut bad_out,
            stderr: &mut err4,
            stdout_is_tty: false,
        };
        let save_arg_cmd = Command::Save(cli::SaveArgs {
            public_key: pub_str2.clone(),
            sealed: Some(sealed2),
        });
        assert_eq!(dispatch(&save_arg_cmd, &mut rt4), ExitCode::FAILURE);
        assert!(
            String::from_utf8(err4)
                .expect("utf8")
                .contains("SUSU_KEY_DIR")
        );

        let mut err4b = Vec::new();
        let mut rt4b = Runtime {
            store: &fail_store,
            stdin: &mut empty_in,
            stdout: &mut bad_out,
            stderr: &mut err4b,
            stdout_is_tty: true,
        };
        let dec_blob_cmd = Command::Decrypt(cli::DecryptArgs {
            sealed: Some(format!("susu:blob:{pub_str2}")),
            sink: cli::DecryptSink::TtyStdout,
            keep_key: false,
        });
        assert_eq!(dispatch(&dec_blob_cmd, &mut rt4b), ExitCode::FAILURE);
        assert!(
            String::from_utf8(err4b)
                .expect("utf8")
                .contains("SUSU_KEY_DIR")
        );

        // Stdout failure after successful save.
        let (sk3, pk3) = PrivateKey::generate();
        store.store(&pk3, &sk3).expect("store3");
        let pub_str3 = pk3.encode_recipient();
        let sealed3 = seal(&pk3, b"y").expect("seal3");
        let mut empty_in2 = io::empty();
        let mut bad_out2 = FailingWriter;
        let mut err5 = Vec::new();
        let mut rt5 = Runtime {
            store: &store,
            stdin: &mut empty_in2,
            stdout: &mut bad_out2,
            stderr: &mut err5,
            stdout_is_tty: false,
        };
        let save_arg_cmd2 = Command::Save(cli::SaveArgs {
            public_key: pub_str3,
            sealed: Some(sealed3),
        });
        assert_eq!(dispatch(&save_arg_cmd2, &mut rt5), ExitCode::FAILURE);
    }
}
