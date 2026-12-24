# Preflight report generator

A small Rust CLI that turns a findings JSON file into a Preflight report
(short executive summary plus evidence appendix): Markdown plus a
standalone HTML file (inline CSS, no external assets, safe to email or
print). It has **no external dependencies** — the JSON parser is built in
and strict.

All text from the input is escaped before rendering, so client names, evidence
notes, or pasted error messages cannot inject HTML into the report or break
the Markdown tables. Invalid input fails closed: a clear error message, a
non-zero exit code, and no output files written. The generator also refuses
contradictory reports (a Ready verdict above an open P0, untested agreed
scope carrying a launch verdict, a retest pass claimed for another build),
live-looking credentials anywhere in the text, and control/bidi characters
that could spoof the report. A custom disclaimer note is appended to the
standard limits, never a replacement for them.

## Build and run

```sh
cargo build --release
./target/release/kancil-preflight-report ../examples/findings.json --out-dir /tmp/preflight-out
# wrote /tmp/preflight-out/report.md
# wrote /tmp/preflight-out/report.html
```

Options:

- `--out-dir DIR` — write `report.md` and `report.html` into `DIR`
  (created if needed). Default: current directory.
- `--md FILE` / `--html FILE` — explicit output paths.
- `-h`, `--help` — usage.

The generator refuses to overwrite its own input file, and refuses identical
Markdown/HTML output paths.

## Input format

One JSON object. Unknown fields are rejected (typo guard). Text fields must be
non-empty and at most 4,000 characters; the file itself at most 1 MiB.

| Field | Type | Notes |
| --- | --- | --- |
| `app_name` | string | Application name as shown in the report |
| `sample` | boolean, optional | `true` adds a clear "fictional sample" notice |
| `environment` | string | e.g. `staging (test payments)` |
| `build` | string | Exact build/commit reviewed; the verdict is bound to it |
| `date` | string | Report date, `YYYY-MM-DD`, must be a real calendar date |
| `scope` | array of objects | 1–20 agreed areas: `{area, status, note}`, status `tested`, `partially-tested`, `not-applicable`, or `not-tested` |
| `status` | string | Exactly `Ready`, `Ready after fixes`, or `Hold` |
| `summary` | string | Short verdict summary |
| `top_risks` | array of strings | At most 3; may be empty |
| `findings` | array of objects | May be empty; at most 200 |
| `before_after` | array of objects, optional | Retest before/after rows |
| `launch_order` | array of strings | At least 1 step |
| `retest` | object | `{ "scope": "...", "result": "..." }` |
| `disclaimer` | string, optional | Defaults to the standard Preflight disclaimer |

Each finding object:

| Field | Notes |
| --- | --- |
| `id` | Unique, e.g. `F-01` |
| `severity` | `P0`, `P1`, or `P2` |
| `title` | What is wrong, in one line |
| `evidence` | What was observed or reproduced |
| `impact` | What it costs if launched as-is |
| `fix` | The concrete fix |
| `status` | `open`, `fixed-retest-passed`, `fixed-awaiting-retest`, or `accepted-risk` |
| `accepted_by`, `acceptance_reason`, `acceptance_expires` | Required together for `accepted-risk` (owner, reason, `YYYY-MM-DD` expiry on/after the report date); rejected on other statuses |

Each `before_after` object: `{ "finding": "F-01", "before": "...", "after": "..." }`,
where `finding` must match an existing finding `id`. Only fixed findings may
have a row, at most one row per finding, and every `fixed-retest-passed`
finding must have one. When any finding is `fixed-retest-passed`, `retest`
must also carry `audited_build` (the pre-fix build) and `build`, `environment`, and `date` matching the report build
and environment, dated on or before the report date.

Verdict consistency is enforced: Ready allows no open/awaiting P0/P1, no
accepted P0, and no partially/not-tested scope; Ready after fixes allows no
open/accepted P0 and no not-tested scope; Hold requires a P0 open, accepted,
or awaiting retest.

A complete working example is in
[`../examples/findings.json`](../examples/findings.json), which generates the
sample report in [`../examples/sample-report.md`](../examples/sample-report.md).

## Tests

```sh
cargo test
```

267 tests: JSON parser (valid/invalid/unicode/depth), fail-closed schema and
verdict/scope/retest consistency, accepted-risk expiry, live-credential and
control-character rejection, HTML/Markdown escaping, rendering, argument
handling, and end-to-end CLI behavior (exit codes, overwrite guards, atomic
two-file writes, oversize/BOM/non-UTF-8 input).
