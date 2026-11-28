//! Binary entrypoint for the `susu` CLI.

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    susu::run(
        std::env::args_os(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}
