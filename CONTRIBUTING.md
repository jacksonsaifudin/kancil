# Contributing to Kancil

Thanks for helping keep Kancil small and honest.

## Ground rules

- **Stay light.** New dependencies need a clear justification; prefer the
  standard library. The release binary is measured and published; keep
  it under the 6.9 MB v1 gate and report the measured size in your PR.
- **No panics on user input.** Config, CLI, file, and provider errors are
  returned as readable messages with the documented exit codes. Avoid
  `unwrap`/`expect` outside tests.
- **Secrets stay out of config.** API keys are read only from the env
  var or `0600` regular file named in the config (symlinked secret
  files are refused). Never log, print, or commit a key.
- **Honest scope.** If a feature is partial, say so in the README limits
  section instead of implying it works.

## Development

Tests need the `sqlite3` CLI on PATH (several regression tests seed
and inspect the state DB with it), plus a Rust toolchain.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit && cargo deny check
cargo build --release
./target/release/kancil init
./target/release/kancil run "Plan a launch checklist"
```

The mock provider lets you exercise the full flow offline with no API
key, including `mock_delay_ms` (crash testing) and `mock_timeout`
(unknown-charge testing). Please add or update tests for behavior
changes: reservation/settlement, crash recovery, approval
single-use/expiry, audit verify, and the multi-agent pipeline are the
core contracts.

## Pull requests

- One focused change per PR, with a short description of what and why.
- `cargo test` green and `cargo fmt` applied.
- Update `README.md` and `kancil.example.toml` when config or CLI surface
  changes.

## License and sign-off

Kancil is licensed under Apache-2.0. Contributions are accepted under
the Developer Certificate of Origin (DCO): sign off each commit with
`git commit -s`, which adds a `Signed-off-by: Your Name <email>` line
certifying you have the right to submit the work under the project
license. No CLA.
