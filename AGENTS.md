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
- **`src/keystore.rs`** — Ephemeral key and saved sealed-blob storage behind narrow capability traits (`KeyWriter`, `BlobWriter`, `KeyReader`, `BlobReader`, composed into `DecryptStore` and `KeyStore`, with `FsKeyStore` for production). Guards all directory operations through `PrivateDir` (verifying `lstat`, non-symlink, and `0700` permissions before `read_dir` or `remove_file`), uses atomic `0600` file creation (`OpenOptionsExt::mode(0o600)`), stores keys as RFC 8410 PKCS#8 PEM files and saved blobs as `.sealed` files in `blobs/`, and lazily reaps expired keys and orphaned/expired blobs older than `DEFAULT_KEY_TTL` (30 minutes) via an injectable clock.
- **`src/approval.rs`** — Pure wire protocol between `susu approve` and the approval page (`<origin>/approve/<id>?port=&token=`). Decides each loopback request (`Policy::handle`): `Origin` must equal the pinned approval origin, the one-time token is compared in constant time, `POST /key` answers whether the private half of the approval's sealing key is in the store (via the narrow `KeyLookup` trait), and `POST /result` ends the wait. No I/O and no JSON dependency (a small flat-object parser; `serde_json` would pull a second `syn` major).
- **`src/loopback.rs`** — Production I/O for `susu approve`: `tiny_http` server bound to `127.0.0.1:0` (CORS only for the pinned origin, including the Private Network Access preflight), the browser launcher (`xdg-open`/`open`), the system clock and OS-random token. Everything it implements is a trait from `commands/approve.rs`, so command logic is tested without sockets or sleeping.
- **`src/commands/`** — One module per subcommand (`keygen.rs`, `save.rs`, `decrypt.rs`, `approve.rs`) plus shared delivery sinks (`sink.rs`). Commands accept only the narrow trait(s) they actually call (`&dyn KeyWriter`, `&dyn BlobWriter`, `&dyn DecryptStore`) and explicit streams (`&mut dyn Write`) rather than touching global state, `println!`, `eprintln!`, or `std::process::exit`.
- **`src/lib.rs`** — Orchestration (`run`, `run_with_env`, `dispatch`) wiring parsed commands to `Runtime` and translating domain errors into exit codes (`0` success, `1` runtime error, `2` CLI usage error).

## Security & Side-Effect Rules

- **Never print secrets to non-interactive stdout.** Plaintext output to stdout is only allowed when `stdout_is_tty` is true; piped/LLM callers must use an explicit sink (`--out <PATH>`, `--env <VAR> -- <CMD>`, or `--stdin -- <CMD>`).
- **Zeroize and redact secrets.** Wrap sensitive key material and plaintexts in `zeroize::Zeroizing`, implement `Debug` manually as `[REDACTED]` on secret-bearing types, and redact plaintext occurrences from child process stdout/stderr in `--env` / `--stdin` execution modes.
- **`susu approve` never creates or burns keys and holds no credentials.** It only checks (read-only, `KeyLookup`) that the sealing key named by the approval is on disk, refuses requests with a wrong token or a foreign `Origin`, and takes the approval site origin from a build-time constant (`SUSU_APPROVE_ORIGIN`), never from the runtime environment. The outcome reason is written to **stdout** (agents read stdout); the URL and progress go to stderr. Exit codes: `0` approved, `1` failed/error, `2` usage, `3` rejected, `4` timeout.
- **Burn ephemeral keys only after delivery succeeds.** Never destroy a private key before the decrypted secret has been successfully written to `--out`, delivered to a spawned child process, or written to the terminal. If delivery fails (existing file without `--force`, missing parent directory, child spawn failure), preserve the key so the caller can fix the mistake and retry.
- **Atomic file writes & cleanup.** Create secret and key files with `0600` mode at open time (never `create` then `chmod`). Refuse to overwrite `--out` unless `--force` is passed; with `--force`, write to a private sibling temp file, `sync_all`, and atomically `rename`, removing the temp file on any error.
- **Resilience to concurrent filesystem side effects.** Verify directories are real `0700` directories (never symlinks) before *any* `read_dir` or `remove_file` (including lazy reaping and burning). Never create directories on disk before validating preconditions. Preserve unrelated non-`.pem`/non-`.sealed` files during reaping, ignore `ErrorKind::NotFound` when reaping or burning, and skip corrupted, unreadable, non-`.pem`, or dangling-symlink entries during key enumeration so a stray file cannot block decryption with another valid key.
- **Bind saved blobs strictly to their key.** When decrypting by `BlobId`, open only with `blob_id.key_id()` so a mismatched blob can never decrypt with or burn a different active key.
- **Classify `decrypt` input structurally, never by a textual tag.** A saved-secret ID is a bare recipient public key (33 raw bytes), a sealed secret is at least 49 raw bytes, so the two are disjoint. Parse as a sealed secret first; fall back to a recipient-shaped ID; otherwise report `InvalidSealed`. Do not reintroduce an identifier prefix.

## Adding a Subcommand or Store Operation

- **Keep traits narrow.** Never add dummy trait methods to test fakes or add coverage-chasing assertions in tests; if a command's fake would have to implement unused methods, split the trait.
- **Use exact error variants.** Do not reuse an unrelated variant (such as `NotADirectory` for a non-regular file) or swallow non-`NotFound` I/O errors as `NotFound`.
- **Update CLI and integration tables.** Add new subcommand cases to the category tables in `src/cli.rs` (`parse_valid_commands_table`, `parse_help_and_version_display_text`, `parse_rejects_invalid_invocations_table`) and assert the subcommand appears in `tests/cli.rs` (`binary_prints_help`).
- **Verify filesystem edge cases.** Every new filesystem path must have tests for symlinked directories and files, insecure permissions (`0755`/`0644`), read-only/unsearchable directories (`0500`/`0000`), missing directories (no unintended directory creation), oversized/corrupted files, exact TTL boundaries (`TTL - 1s` vs `TTL`), and failed-delivery preservation.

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
