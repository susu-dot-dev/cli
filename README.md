# susu CLI

CLI companion to interact with susu.

## Development

All developer and CI tasks go through `Makefile` (run `make help` to list them):

| Command | Purpose |
|---|---|
| `make check` | Pre-commit gate: `rustfmt`, strict `clippy`, `rustdoc`, tests, and 100% coverage |
| `make ci` | Full local equivalent of CI (`check` + `cargo audit`) |
| `make fmt` | Format Rust code |
| `make coverage-html` | Generate an HTML coverage report in `target/coverage/html` |
| `make audit` | Check `Cargo.lock` for vulnerabilities, unmaintained, unsound, and yanked crates |
| `make build` | Build the release binary |

## Automation

- **Dependency update PRs**: [`.github/dependabot.yml`](.github/dependabot.yml) opens weekly grouped PRs for Cargo crates and GitHub Actions (and immediate PRs for security updates).
- **Unmaintained & vulnerable crate alerts**: [`.github/workflows/scheduled.yml`](.github/workflows/scheduled.yml) runs `cargo audit --deny warnings` on a weekly schedule (and on manual dispatch), opening or updating a GitHub Issue whenever a dependency is flagged as unmaintained, unsound, yanked, or vulnerable.
