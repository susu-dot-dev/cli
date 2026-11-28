//! End-to-end integration tests for the compiled `susu` binary.

use std::process::Command;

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
    assert!(stdout.contains("Usage: susu [OPTIONS]"));
}

#[test]
fn binary_rejects_unknown_argument() {
    let output = susu_bin()
        .arg("--does-not-exist")
        .output()
        .expect("failed to run susu binary");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("valid utf-8");
    assert!(stderr.contains("unrecognized argument '--does-not-exist'"));
}
