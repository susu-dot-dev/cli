//! Binary entrypoint for the `susu` CLI.

use std::io::{self, IsTerminal as _};
use std::process::ExitCode;

fn main() -> ExitCode {
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();
    susu::run(
        std::env::args_os(),
        &mut io::stdin().lock(),
        &mut stdout.lock(),
        &mut io::stderr().lock(),
        is_tty,
    )
}
