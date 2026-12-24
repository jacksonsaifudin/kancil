# Kancil

Kancil is a small Rust runtime for running a team of agents on a cheap
VPS or a phone. It ships as a single binary, keeps its state in one
SQLite file, and is built around a few guarantees that are easy to
test:

- **Hard budget caps.** Before any provider call, the worst-case cost
  is reserved in a SQLite transaction against every cap that applies:
  per task, per agent per day, per day, and global, in tokens and in
  integer micro-USD. If the reservation does not fit, the provider is
  not called. This holds even when several `kancil run` processes race
  against the same cap. If a provider nevertheless reports usage
  beyond the reserved worst case, the true amount is recorded, the
  run halts, and reruns stay halted until the operator reconciles.
- **No double spending after a crash.** Intent is committed before an
  effect runs, and a `call_started` record commits before any request
  bytes are sent. A crash before that point provably sent nothing, so
  the reservation is released. A crash after it — or an ambiguous
  provider failure such as a timeout after sending — leaves the
  reservation `unknown`: held against the caps, never retried
  automatically, and resolved only by the operator.
- **Approvals bound to the exact action.** Dangerous tasks and file
  deletion need a human decision from the operator CLI. An approval is
  single-use, expires, and is bound to the tool, target, arguments,
  the effective security policy, and the target file's current content
  hash. Change any of those and the approval no longer applies.
- **Jailed file tools.** The only built-in tools are `file_list`,
  `file_read`, `file_write`, and `file_delete`, deny-by-default per
  agent and confined to a workspace directory. Symlinks, `..`,
  absolute paths, hardlinked files, and mount crossings are refused.
  There is no shell tool and no web fetch.
- **Tamper-evident audit log.** Money movements, approvals, and tool
  effects are written to a hash-chained outbox in the same transaction
  as the state change, then exported to JSONL. `kancil log --verify`
  detects modified, deleted, or reordered entries.
- **Small footprint.** One binary, no daemon, no async runtime. The
  release binary is about 3.8 MB; a mock run peaks around 6 MB RSS.

Kancil is the engine underneath, not a chat assistant: no web UI, no
chat channels. Short-lived CLI processes, one TOML config, one state
file, one audit log, one workspace directory. A built-in deterministic
`mock` provider lets you try the whole flow offline with no API key.

## Quickstart

Build from source (Rust stable):

```sh
cargo build --release --no-default-features
./target/release/kancil init
./target/release/kancil run "Plan a launch checklist"
./target/release/kancil status [--verbose]
./target/release/kancil log --verify
./target/release/kancil provider check
```

`init` writes a `kancil.toml` with two mock agents (`researcher`, then
`writer`), records you as the operator, and creates the workspace.
Re-running `init` is safe: it repairs directories and never overwrites
config, secrets, database, or audit log.

`kancil status` prints a short plain-language summary (spent today,
money held against your caps, approvals waiting, uncertain charges).
`kancil status --verbose` prints the full detail.

### Directory permissions (the `chmod 0700` refusal)

Kancil keeps its state, audit log, and workspace in private
directories (mode `0700`, owner-only). If you point Kancil at an
existing directory that is group- or world-accessible, or run it
inside a parent directory that anyone can write to (without the
sticky bit), it refuses to start and names the exact fix, for
example:

```sh
chmod 0700 /path/it/named
```

It never changes permissions on a directory you already had — that
is your call, because other services may share it. The usual fix on
a fresh VPS is to run Kancil from a private home directory, or
`chmod 0700` the directory it names, then re-run. The workspace
must also be separate from the data directory: `workspace =
".kancil"` (or any workspace containing the state DB, audit log,
config, or a secret file) is refused by every command, because the
file jail must never be able to reach them.

A task pipelines through every agent in config order. Re-running the
exact same task is idempotent — it is skipped rather than paid for
twice. `--force-rerun` repeats it deliberately, but never bypasses an
unknown reservation.

## Configuration

See [`kancil.example.toml`](kancil.example.toml) for the complete
commented example. The shape:

```toml
[team]
name = "demo-team"
operators = ["alice"]        # validated at every start
workspace = "workspace"      # file-tool jail root
max_total_tokens = 100000    # global cap, reservation-enforced
# max_cost_usd = 5.00
# max_cost_usd_per_day = 1.00
dangerous_keywords = ["delete production", "drop database"]

[[agents]]
name = "researcher"
role = "You research the task and report the key facts briefly."
provider = "mock"            # or "openai"
model = "mock-1"
max_tokens_per_task = 1000   # bounded output, mandatory
tools = ["file_list", "file_read", "file_write", "file_delete"]
price_input_micro_per_1k = 1000
price_output_micro_per_1k = 2000
price_cached_input_micro_per_1k = 100
price_reasoning_micro_per_1k = 2000
price_per_request_micro = 0
price_version = "2026-12-22"
```

Secrets come only from an environment variable or a `0600` regular
file (`api_key_env` / `api_key_file`, same for the audit key). They
are never written to the config, the audit log, or any output.

Pricing is fail-closed. If any money cap is configured, every agent
must have complete pricing (input, output, cached input, reasoning,
per-request fee) or be marked `local_zero_cost = true`. Kancil refuses
to run rather than invent a price. Cost figures are estimates from
your configured prices and the provider's reported usage, not
invoices.

## Providers

The supported provider contract is a small OpenAI-compatible subset:
`POST {base_url}/chat/completions` with a Bearer key, non-streaming,
mandatory timeout, redirects never followed. Malformed success
responses count as `unknown` (possibly charged), never silently
degraded. Only failures that provably happened before sending — or
statuses your provider profile documents as rejection before
processing — are retried, always with a fresh reservation.

A `base_url` that resolves to a private, loopback, link-local, or
metadata address is refused unless `allow_private_endpoint = true`
(for local inference). The check runs at connect time and the
validated addresses are pinned, so a DNS answer that changes between
validation and connect is never used.

On networks where direct egress is blocked, an HTTP proxy can be
configured explicitly (`proxy_url`, `proxy_url_env`, or
`use_env_proxy = true`). Ambient proxy variables are ignored unless
you opt in, proxy credentials live only in the environment, and
private or metadata targets are still refused before any proxy
connection. Note the trust model: the proxy resolves the target
hostname, so the proxy itself is a trusted component.

`kancil provider check` is probe-only by default: it validates config,
pricing, endpoint policy, and auth without making a billable call.

## Approvals

A task needs approval when marked `dangerous = true`, when
`--dangerous` is passed, or when its text contains a configured
`dangerous_keywords` phrase. `file_delete` always needs approval;
`file_write` too when `file_write_requires_approval = true`.

Non-interactive runs deny by default and queue a pending approval.
`kancil status` lists pending approvals with a safe preview;
`kancil approve <id>` and `kancil reject <id>` decide. Interactive
terminals show the exact action and ask. Approvals expire after
`approval_ttl_secs` (default 900), and expiry means deny.

## Audit log, backup, restore

The audit log is one JSON object per line: sequence, timestamp, event,
agent, task, redacted summaries (hash and length by default), tokens,
cost, and the hash chain. The chain is HMAC-SHA256 when an audit key
is configured, plain SHA-256 otherwise. A hash anchor
(`kancil log --anchor-out anchor.json`, copied off-host) also detects
tail truncation. An anchor is not a signature.

`kancil backup [DIR]` writes a consistent snapshot — database, audit
log prefix, config — with a SHA-256 manifest. Backups are sensitive:
the database holds task prompts and provider replies, so store them
privately. `kancil restore DIR` verifies the snapshot before
installing it and invalidates pending approvals rather than
resurrecting them. Paid/completed history recorded after the
snapshot is carried over it, so restoring can never erase a paid
call or a completed effect and admit a replay, and budget
accounting is not reset. If that history cannot be read, restore
refuses unless `--force` explicitly acknowledges the possible
loss and the need to reconcile.

## Commands

```text
kancil init [--config PATH] [--force]
kancil run [--config PATH] [--dangerous] [--approve-dangerous]
           [--non-interactive] [--force-rerun] [TASK ...]
kancil status [--verbose]
kancil log [--limit N] [--task ID] [--verify [--anchor FILE]]
           [--anchor-out FILE] [--replay TASKID]
kancil approve ID
kancil reject ID
kancil task list | kancil task cancel ID [--job PREFIX] [--reason TEXT]
kancil budget export [--out PATH]
kancil budget resolve ID (--charged USD | --not-charged) --reason TEXT
kancil provider check [--agent NAME] [--live-completion]
kancil backup [DIR] [--force]
kancil restore DIR [--force]
kancil version
```

Exit codes: `0` success, `1` a task failed, was denied, hit the budget
guard, ended unknown, or audit verification failed, `2` usage or
config error.

## Limits

- No daemon, control socket, or OS-user separation yet. CLI processes
  open the state directly and operators are validated by username at
  every start. A process running as the same OS user could in theory
  read or modify operator files; run Kancil under a dedicated user if
  that matters to you.
- Execution is sequential inside one process. No scheduler, web UI,
  streaming, shell tool, or web fetch.
- Exactly-once provider charging is impossible in general. Kancil
  guarantees at-most-once charging per reservation and no repeated
  effect without operator visibility.
- Separately billed reasoning
  (`reasoning_included_in_completion = false`) is refused, because no
  separate reasoning limit is sent to the provider and neither a money
  cap nor a token cap could be guaranteed.
- `budget_timezone` supports UTC, the Indonesian zones, and fixed
  offsets. Other zones are refused rather than computed wrong.
- Log rotation is not built in yet; segments are never deleted
  automatically.
- The mock provider does not think. It exists for demos, tests, and
  wiring checks without a key. Scripted mock behaviours are excluded
  from official builds (`--no-default-features`); do not distribute a
  default-feature build as the official artifact.

## Development

Tests need the `sqlite3` CLI on PATH and a Rust toolchain.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
bash scripts/release.sh   # size gate + checksum
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for ground rules.

## The Kancil family

Three pieces, one idea: agents and AI-built apps should not be able to
surprise you with a bill, a changed tool, or a leaky launch.

- **Kancil** (this repo) — the runtime: hard budget caps, no double
  spending after a crash, approvals bound to the exact action, and a
  tamper-evident audit log.
- **[Kancil Guard](https://github.com/jacksonsaifudin/kancil-guard)** —
  change control for skills and MCP configs: scan locally, pin what you
  approved in a signed `skills.lock`, and get an alarm on drift.
- **[Kancil Preflight](preflight/README.md)** — a pre-launch audit for
  AI-built apps and agents: tenant isolation, payment webhooks, secrets,
  MCP permissions, and spend caps, with a [checklist](preflight/CHECKLIST.md),
  a [sample report](preflight/examples/sample-report.md), and a small
  [report generator](preflight/generator/README.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
