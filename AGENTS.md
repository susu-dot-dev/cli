# susu

CLI companion for `susu` / `authsu`. Written in pure Rust (`unsafe_code = "forbid"`), with a strict separation between CLI parsing, domain libraries, and process I/O.

## Commands

The `Makefile` is the entrypoint; CI runs the same targets. Run `make help` to list them.

| Command | Purpose |
|---|---|
| `make check` | Pre-commit gate: `fmt-check`, `lint` (`clippy -D warnings`), `doc`, `test`, and `coverage` (100% lines, functions, and regions) |
| `make ci` | Full local equivalent of CI (`check` + `audit`) |
| `make fmt` | Format Rust code with `rustfmt` |
| `make coverage-html` | Generate HTML coverage report in `target/coverage/html` |

## Architecture & Module Boundaries

Keep layers cleanly separated with downward-only dependencies:

- **`src/main.rs`** — Thin process entrypoint only. Locks `stdin`/`stdout`/`stderr`, checks `stdout.is_terminal()`, and calls `susu::run(...)`. Contains no business logic or argument parsing.
- **`src/cli.rs`** — Pure command-line parsing (`clap` builder API → strongly typed `CliAction` / `Command` structs). Performs no I/O, reads no environment variables, and runs no business logic. Use `clap`'s builder API rather than `clap_derive` to keep dependencies free of duplicate proc-macro crate versions (`clippy::multiple_crate_versions`) and avoid hidden macro-generated coverage regions.
- **`src/seal.rs`** — Pure cryptography and wire formats with zero I/O. Implements the client side of `authsu/internal/seal` (HPKE RFC 9180 base mode: `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-128-GCM`, `info = "authsu secret v1"`, suite byte `1`, unpadded base64url, and RFC 8410 PKCS#8 PEM). Pin cross-implementation test vectors whenever the wire format changes.
- **`src/keystore.rs`** — Ephemeral key storage behind the `KeyStore` trait (`FsKeyStore` for production). Uses atomic `0600` file creation (`OpenOptionsExt::mode(0o600)`), enforces `0700` directory permissions, stores keys as RFC 8410 PKCS#8 PEM files, and lazily reaps keys older than `DEFAULT_KEY_TTL` (30 minutes) via an injectable clock.
- **`src/commands/`** — One module per subcommand (`keygen.rs`, `decrypt.rs`). Commands accept traits (`&dyn KeyStore`) and explicit streams (`&mut dyn Write`) rather than touching global state, `println!`, `eprintln!`, or `std::process::exit`.
- **`src/lib.rs`** — Orchestration (`run`, `run_with_env`, `dispatch`) wiring parsed commands to `Runtime` and translating domain errors into exit codes (`0` success, `1` runtime error, `2` CLI usage error).

## Security & Side-Effect Rules

- **Never print secrets to non-interactive stdout.** Plaintext output to stdout is only allowed when `stdout_is_tty` is true; piped/LLM callers must use an explicit sink (`--out <PATH>`, `--env <VAR> -- <CMD>`, or `--stdin -- <CMD>`).
- **Zeroize and redact secrets.** Wrap sensitive key material and plaintexts in `zeroize::Zeroizing`, implement `Debug` manually as `[REDACTED]` on secret-bearing types, and redact plaintext occurrences from child process stdout/stderr in `--env` / `--stdin` execution modes.
- **Burn ephemeral keys only after delivery succeeds.** Never destroy a private key before the decrypted secret has been successfully written to `--out`, delivered to a spawned child process, or written to the terminal. If delivery fails (existing file without `--force`, missing parent directory, child spawn failure), preserve the key so the caller can fix the mistake and retry.
- **Atomic file writes & cleanup.** Create secret and key files with `0600` mode at open time (never `create` then `chmod`). Refuse to overwrite `--out` unless `--force` is passed; with `--force`, write to a private sibling temp file, `sync_all`, and atomically `rename`, removing the temp file on any error.
- **Resilience to concurrent filesystem side effects.** Ignore `ErrorKind::NotFound` when reaping or burning keys, and skip corrupted, unreadable, non-`.pem`, or dangling-symlink entries during key enumeration so a stray file cannot block decryption with another valid key.

## Coding & Lint Conventions

- `Cargo.toml` forbids `unsafe_code` and enables `clippy::all`, `pedantic`, `nursery`, `cargo`, plus `unwrap_used`, `expect_used`, `panic`, `print_stdout`, `print_stderr`, `exit`, `dbg_macro`, `todo`, and `unimplemented`. Fix warnings cleanly instead of suppressing them.
- **Avoid generic bloat in `run*` / helper entrypoints.** Keep public generic wrappers (`I: IntoIterator<Item = S>`, `F: FnMut(...)`) as 1-2 line shims delegating to a non-generic inner function (`&[OsString]`, `&mut dyn FnMut(...)`). This reduces binary size and avoids duplicate monomorphization coverage regions.
- **Document everything.** `make doc` runs with `RUSTDOCFLAGS="-D warnings" --document-private-items`. Include `# Errors` sections on every `pub fn` returning `Result`.
- **Minimize dependencies and avoid duplicate crate versions.** Enable only required crate features (`default-features = false` where appropriate) and verify `make check` and `cargo tree -d` stay clean.

## Testing Standards

- **Treat tests as first-class code.** Organize tests with the same clarity and discipline as production code. Prefer data-driven tables (using named local `struct Case` types when tuples exceed 3 fields) for parsing, validation, redaction, and boundary cases.
- **Cover behavior and side effects, not just lines.** The coverage gate enforces **100% lines, functions, and regions** across `src/`, but do not chase coverage mechanically: explicitly test failure modes and side effects—unwritable directories, existing files with and without `--force`, temp-file cleanup on failed rename, key preservation on failed delivery, expired vs. active TTL boundaries (via injected clocks, never `sleep`), clock skew, corrupted/modified/deleted key files, insecure directory permissions, and secret redaction.
- **Unit tests** live in `#[cfg(test)] mod tests` beside the code they test, using small in-memory fakes (e.g., `FakeKeyStore`, `FailingWriter`, `FailingReader`) for deterministic error injection and side-effect ordering assertions.
- **Integration tests** live in `tests/cli.rs` and drive the compiled `susu` binary end-to-end using `SUSU_KEY_DIR` in a `TempDir`.
