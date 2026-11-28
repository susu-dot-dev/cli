//! Secret delivery sinks: TTY output, atomic `0600` files, and child process execution
//! with output redaction and zeroization.

use std::ffi::OsStr;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::{Command as ProcessCommand, ExitCode, Stdio};

use zeroize::Zeroize as _;

use crate::cli::ExecCommand;
use crate::commands::decrypt::DecryptError;
use crate::io_util::{write_private_file_atomic_replace, write_private_file_new};

#[derive(Clone, Copy)]
pub(super) enum ExecInput<'a> {
    Env(&'a str, &'a str),
    Stdin(&'a [u8]),
}

pub(super) fn deliver_to_tty(
    plaintext: &[u8],
    stdout: &mut dyn io::Write,
) -> Result<(), DecryptError> {
    stdout
        .write_all(plaintext)
        .and_then(|()| {
            if plaintext.ends_with(b"\n") {
                Ok(())
            } else {
                stdout.write_all(b"\n")
            }
        })
        .map_err(|source| DecryptError::Io {
            context: "failed to write decrypted secret to terminal".to_owned(),
            source,
        })
}

/// Writes `plaintext` atomically to `path` with mode `0600`.
///
/// - When `force` is `false`, uses `create_new` so an existing file or symlink is
///   never clobbered and there is no TOCTOU race.
/// - When `force` is `true`, writes to a private sibling temp file in the same parent
///   directory, fsyncs, and atomically renames over `path`, replacing symlinks rather
///   than following them and removing the temp file if any step fails.
pub(super) fn write_secret_file(
    path: &Path,
    plaintext: &[u8],
    force: bool,
) -> Result<(), DecryptError> {
    if !force {
        return match write_private_file_new(path, plaintext) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err(DecryptError::OutputExists(path.to_path_buf()))
            }
            Err(source) => Err(DecryptError::Io {
                context: format!("failed to write secret output file '{}'", path.display()),
                source,
            }),
        };
    }

    write_private_file_atomic_replace(path, plaintext).map_err(|source| DecryptError::Io {
        context: format!("failed to write secret output file '{}'", path.display()),
        source,
    })
}

pub(super) fn exec_with_secret(
    command: &ExecCommand,
    input: ExecInput<'_>,
    secret_bytes: &[u8],
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, DecryptError> {
    let mut cmd = ProcessCommand::new(&command.program);
    cmd.args(&command.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match input {
        ExecInput::Env(var, val) => {
            cmd.env(var, val).stdin(Stdio::null());
        }
        ExecInput::Stdin(_) => {
            cmd.stdin(Stdio::piped());
        }
    }

    let mut child = cmd.spawn().map_err(|source| DecryptError::Io {
        context: format!(
            "failed to spawn child command '{}'",
            command.program.to_string_lossy()
        ),
        source,
    })?;

    // Feed child stdin on a scoped thread while the main thread drains stdout/stderr via
    // `wait_with_output`, preventing pipe-buffer deadlocks on large secrets.
    let output = std::thread::scope(|scope| {
        if let ExecInput::Stdin(bytes) = input
            && let Some(mut child_stdin) = child.stdin.take()
        {
            scope.spawn(move || {
                // A child may exit early before consuming all of stdin (BrokenPipe);
                // its exit status is observed below.
                let _ = child_stdin.write_all(bytes);
            });
        }
        child.wait_with_output()
    });

    finish_child_output(&command.program, output, secret_bytes, stdout, stderr)
}

fn finish_child_output(
    program: &OsStr,
    result: io::Result<std::process::Output>,
    secret_bytes: &[u8],
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, DecryptError> {
    let mut output = result.map_err(|source| wait_io_err(program, source))?;

    let clean_out = redact_secret(&output.stdout, secret_bytes);
    let clean_err = redact_secret(&output.stderr, secret_bytes);
    output.stdout.zeroize();
    output.stderr.zeroize();

    stdout
        .write_all(&clean_out)
        .map_err(|source| DecryptError::Io {
            context: "failed to write child stdout".to_owned(),
            source,
        })?;
    stderr
        .write_all(&clean_err)
        .map_err(|source| DecryptError::Io {
            context: "failed to write child stderr".to_owned(),
            source,
        })?;

    Ok(exit_code_from_status(output.status))
}

fn redact_secret(haystack: &[u8], secret: &[u8]) -> Vec<u8> {
    let pass1 = redact_bytes(haystack, secret);
    let trimmed = secret
        .strip_suffix(b"\r\n")
        .or_else(|| secret.strip_suffix(b"\n"));
    if let Some(without_newline) = trimmed
        && !without_newline.is_empty()
    {
        redact_bytes(&pass1, without_newline)
    } else {
        pass1
    }
}

/// Replaces every occurrence of `secret` in `haystack` with `[REDACTED]`.
///
/// Empty secrets are not redacted (there is no secret content to match).
#[must_use]
pub fn redact_bytes(haystack: &[u8], secret: &[u8]) -> Vec<u8> {
    const REDACTED: &[u8] = b"[REDACTED]";
    if secret.is_empty() || haystack.len() < secret.len() {
        return haystack.to_vec();
    }

    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i <= haystack.len() - secret.len() {
        if &haystack[i..i + secret.len()] == secret {
            out.extend_from_slice(REDACTED);
            i += secret.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out.extend_from_slice(&haystack[i..]);
    out
}

fn wait_io_err(program: &OsStr, source: io::Error) -> DecryptError {
    DecryptError::Io {
        context: format!(
            "failed to wait for child command '{}'",
            program.to_string_lossy()
        ),
        source,
    }
}

fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_bytes_table() {
        struct Case {
            name: &'static str,
            haystack: &'static [u8],
            secret: &'static [u8],
            expected: &'static [u8],
        }

        let cases = [
            Case {
                name: "empty_secret_noop",
                haystack: b"hello world",
                secret: b"",
                expected: b"hello world",
            },
            Case {
                name: "secret_longer_than_haystack",
                haystack: b"hi",
                secret: b"secret",
                expected: b"hi",
            },
            Case {
                name: "no_match",
                haystack: b"hello world",
                secret: b"xyz",
                expected: b"hello world",
            },
            Case {
                name: "exact_match",
                haystack: b"secret",
                secret: b"secret",
                expected: b"[REDACTED]",
            },
            Case {
                name: "single_embedded",
                haystack: b"token=susu_inv_123 done",
                secret: b"susu_inv_123",
                expected: b"token=[REDACTED] done",
            },
            Case {
                name: "multiple_adjacent",
                haystack: b"abab",
                secret: b"ab",
                expected: b"[REDACTED][REDACTED]",
            },
            Case {
                name: "overlapping_prefix",
                haystack: b"aaab",
                secret: b"aab",
                expected: b"a[REDACTED]",
            },
            Case {
                name: "binary_bytes",
                haystack: &[0x01, 0xff, 0xfe, 0x02],
                secret: &[0xff, 0xfe],
                expected: b"\x01[REDACTED]\x02",
            },
        ];

        for case in cases {
            assert_eq!(
                redact_bytes(case.haystack, case.secret),
                case.expected,
                "case '{}'",
                case.name
            );
        }
    }

    #[test]
    fn redact_secret_handles_trailing_newlines() {
        assert_eq!(redact_secret(b"saw:abc", b"abc\n"), b"saw:[REDACTED]");
        assert_eq!(redact_secret(b"saw:abc", b"abc\r\n"), b"saw:[REDACTED]");
        assert_eq!(redact_secret(b"saw:abc\n", b"abc\n"), b"saw:[REDACTED]");
        // A secret consisting solely of a newline only redacts the literal newline.
        assert_eq!(redact_secret(b"a\nb", b"\n"), b"a[REDACTED]b");
    }

    #[test]
    fn finish_child_output_maps_wait_error() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let e = finish_child_output(
            OsStr::new("my-tool"),
            Err(io::Error::other("boom")),
            b"s",
            &mut out,
            &mut err,
        )
        .unwrap_err();
        assert!(
            e.to_string()
                .contains("failed to wait for child command 'my-tool'")
        );
    }
}
