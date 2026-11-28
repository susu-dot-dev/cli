//! CLI companion to interact with susu.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

const NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

/// Runs the CLI with the provided arguments and output streams.
///
/// Accepting `args`, `stdout`, and `stderr` directly keeps all command handling
/// deterministic and unit-testable without spawning subprocesses.
pub fn run<I, S>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    run_args(&args, stdout, stderr)
}

fn run_args(args: &[OsString], stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let result = match args.get(1) {
        None => write_help(stdout),
        Some(arg) => match arg.to_str() {
            Some("-h" | "--help") => write_help(stdout),
            Some("-V" | "--version") => writeln!(stdout, "{NAME} {VERSION}"),
            _ => {
                let display = arg.to_string_lossy();
                let _ = writeln!(stderr, "error: unrecognized argument '{display}'");
                let _ = writeln!(stderr, "Usage: {NAME} [OPTIONS]");
                return ExitCode::from(2);
            }
        },
    };

    if let Err(err) = result {
        let _ = writeln!(stderr, "error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

fn write_help(writer: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        writer,
        "{NAME} {VERSION}\n{DESCRIPTION}\n\nUsage: {NAME} [OPTIONS]\n\nOptions:\n  -h, --help     Print help\n  -V, --version  Print version"
    )
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn no_args_prints_help() {
        let mut out = Vec::new();
        let mut err = Vec::new();

        let code = run(["susu"], &mut out, &mut err);

        assert_eq!(code, ExitCode::SUCCESS);
        let stdout = String::from_utf8(out).expect("valid utf-8");
        assert!(stdout.contains("Usage: susu [OPTIONS]"));
        assert_eq!(String::from_utf8(err).expect("valid utf-8"), "");
    }

    #[test]
    fn help_flags_print_help() {
        for flag in ["-h", "--help"] {
            let mut out = Vec::new();
            let mut err = Vec::new();

            let code = run(["susu", flag], &mut out, &mut err);

            assert_eq!(code, ExitCode::SUCCESS);
            let stdout = String::from_utf8(out).expect("valid utf-8");
            assert!(stdout.contains("--version"));
            assert_eq!(String::from_utf8(err).expect("valid utf-8"), "");
        }
    }

    #[test]
    fn version_flags_print_version() {
        for flag in ["-V", "--version"] {
            let mut out = Vec::new();
            let mut err = Vec::new();

            let code = run(["susu", flag], &mut out, &mut err);

            assert_eq!(code, ExitCode::SUCCESS);
            let stdout = String::from_utf8(out).expect("valid utf-8");
            assert_eq!(stdout, format!("{NAME} {VERSION}\n"));
            assert_eq!(String::from_utf8(err).expect("valid utf-8"), "");
        }
    }

    #[test]
    fn unknown_arg_returns_exit_code_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();

        let code = run(["susu", "--bogus"], &mut out, &mut err);

        assert_eq!(code, ExitCode::from(2));
        assert_eq!(String::from_utf8(out).expect("valid utf-8"), "");
        let stderr = String::from_utf8(err).expect("valid utf-8");
        assert!(stderr.contains("unrecognized argument '--bogus'"));
    }

    #[test]
    fn stdout_write_error_returns_failure() {
        let mut err = Vec::new();

        let mut writer = FailingWriter;
        writer.flush().expect("flush succeeds");
        let code = run(["susu", "--version"], &mut writer, &mut err);

        assert_eq!(code, ExitCode::FAILURE);
        let stderr = String::from_utf8(err).expect("valid utf-8");
        assert!(stderr.contains("broken pipe"));
    }
}
