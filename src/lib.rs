//! Kancil core library.
//!
//! Guarantees this version keeps:
//! - Hard budget guard: worst-case cost is *reserved* in a SQLite
//!   transaction before any provider call and *settled* afterwards, in
//!   integer tokens and micro-USD, per task / agent-day / day / global.
//!   Admission invariant: a call is admitted only while settled +
//!   reserved + call_started + unknown + worst case <= cap in every
//!   scope. A provider that reports usage beyond its bound settles
//!   at the true amount, halts, and the halt persists across reruns.
//!   A provider timeout after the request may have been charged leaves the
//!   reservation `unknown` and held; it is never auto-retried.
//! - No double spending after a crash: intent + idempotency key are
//!   committed before the effect; completed tasks/steps are never repeated;
//!   a recovery scanner marks interrupted intents `unknown`.
//! - Human approval bound to the exact dangerous action: single-use,
//!   expiring, hash-bound, decided only from the operator CLI.
//! - Tamper-evident audit: events are written to a hash-chained outbox in
//!   the same transaction as the money/state change, then exported to
//!   JSONL. HMAC-SHA256 when an audit key is available, plain SHA-256
//!   chain otherwise (documented honestly in the README).
//! - Secrets come only from an environment variable or a 0600 file, never
//!   from TOML, and never appear in the log, status, or output.
//!
//! Execution is sequential within one process; reservations stay correct
//! across concurrent `kancil run` processes because check-and-reserve is a
//! single `BEGIN IMMEDIATE` transaction. There is no daemon; see the README limits. The only built-in tools
//! are the workspace-jailed file tools in [`jail`]; shell and web fetch
//! are v1.1 and do not exist here.

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod jail;
pub use jail::{Jail, JailMechanism, ListEntry};

pub const DEFAULT_CONFIG_PATH: &str = "kancil.toml";
pub const DEFAULT_LOG_PATH: &str = ".kancil/log.jsonl";
pub const DEFAULT_MAX_TOKENS_PER_TASK: u64 = 1000;
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 900;
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub const EXAMPLE_CONFIG: &str = r#"# Kancil team configuration.
# Run it offline right away:  kancil run "Plan a launch checklist"
# The mock provider needs no API key and no network.

[team]
name = "demo-team"
# Operator usernames allowed to approve/reject/resolve/cancel. Validated
# at every start: an empty list or an unknown username refuses to start,
# and the current user must be listed. `kancil init` fills in your user.
operators = ["alice"]
# Workspace jail root for the file tools (file_list/read/write/delete).
# Must stay separate from the data directory (.kancil): a workspace
# containing the state DB, audit log, config, or secrets is refused.
workspace = "workspace"
# Day-cap boundary timezone (recorded at init). Supported: "UTC",
# "Asia/Jakarta", "Asia/Makassar", "Asia/Jayapura", or a fixed "+07:00"
# offset; anything else refuses to start rather than guessing the day.
# budget_timezone = "Asia/Jakarta"
# Agent loop bounds (liveness, on top of the money caps).
# max_steps = 25            # provider turns per task
# max_tool_calls = 50       # tool calls per task
# deadline_secs = 1800      # wall clock per task
# max_delegations = 8       # worker agents after the supervisor, depth 1
# Global hard caps across all recorded runs (reservation-enforced).
max_total_tokens = 100000
# Optional money guards. Money is tracked in integer micro-USD. If any
# money cap is set, every agent used must have COMPLETE pricing (input,
# output, cached-input and reasoning micro-USD per 1k tokens plus the
# per-request fee; zero is allowed, absence is not), or the run is
# refused (fail-closed). A model that is genuinely free must say so with
# local_zero_cost = true instead of omitting prices.
# max_cost_usd = 5.00             # global
# max_cost_usd_per_day = 1.00     # per local calendar day
# max_tokens_per_day = 200000
# max_cost_usd_per_task = 0.25    # per task, all its steps
# max_tokens_per_task = 5000      # per task, all its steps
# log_path = ".kancil/log.jsonl"
# state_path = ".kancil/state.db"
# timeout_secs = 60
# approval_ttl_secs = 900         # dangerous-task approvals expire
# Audit log is HMAC-chained when a key is available, else SHA-256 chained.
# audit_key_env = "KANCIL_AUDIT_KEY"
# audit_key_file = "/path/to/audit.key"   # must be mode 0600
# Optional HTTP proxy for provider calls (opt-in only; ambient proxy
# environment variables are ignored unless use_env_proxy is set).
# Choose AT MOST ONE of the three. The proxy scheme must be http://
# with an explicit port; https:// (TLS to the proxy) and socks proxies
# are refused, never silently downgraded.
# proxy_url = "http://proxy.example.com:3128"  # no credentials in TOML
# proxy_url_env = "KANCIL_PROXY_URL"  # env var holding the full proxy
#   URL; credentials (userinfo) are allowed there only, e.g.
#   http://user:password@proxy.example.com:3128
# use_env_proxy = true  # read HTTPS_PROXY/https_proxy (https targets)
#   or HTTP_PROXY/http_proxy (http targets), then ALL_PROXY/all_proxy;
#   NO_PROXY/no_proxy bypasses matching hosts to a direct connection.
# Tasks containing any of these phrases need human approval.
dangerous_keywords = ["delete production", "drop database"]

[[agents]]
name = "researcher"
role = "You research the task and report the key facts briefly."
provider = "mock"
model = "mock-1"
max_tokens_per_task = 1000
# Built-in tools this agent may call (deny-by-default; delete always
# needs exact-action human approval bound to the file's current hash).
tools = ["file_list", "file_read", "file_write", "file_delete"]
# Complete example pricing (micro-USD per 1k tokens) so the money guard
# can be tried with mock agents: $0.001/1k in, $0.002/1k out.
price_input_micro_per_1k = 1000
price_output_micro_per_1k = 2000
price_cached_input_micro_per_1k = 100
price_reasoning_micro_per_1k = 2000
price_per_request_micro = 0
price_version = "2026-12-22"
# Scripted mock testing requires the development feature; see README.

[[agents]]
name = "writer"
role = "You turn research into a clear, short final answer."
provider = "mock"
model = "mock-1"
max_tokens_per_task = 1000
tools = ["file_list", "file_read", "file_write"]
price_input_micro_per_1k = 1000
price_output_micro_per_1k = 2000
price_cached_input_micro_per_1k = 100
price_reasoning_micro_per_1k = 2000
price_per_request_micro = 0
price_version = "2026-12-22"

[tools.file]
max_read_bytes = 262144
max_write_bytes = 262144
max_list_entries = 200
delete_requires_approval = true   # always true in v1; false is refused

# Used only when `kancil run` is called without task arguments.
# Each task goes to its assigned agent, in order.
[[tasks]]
id = "research-1"
agent = "researcher"
prompt = "List three risks of launching on a Friday."

[[tasks]]
id = "write-1"
agent = "writer"
prompt = "Write a two-sentence launch announcement."

# A real provider looks like this. The key comes from the environment or
# a 0600 file only; it is never written in this config.
# [[agents]]
# name = "planner"
# role = "You plan carefully."
# provider = "openai"
# model = "gpt-4o-mini"
# base_url = "https://api.openai.com/v1"
# api_key_env = "OPENAI_API_KEY"
# api_key_file = "/path/to/openai.key"   # alternative, must be mode 0600
# max_tokens_per_task = 2000
# price_input_micro_per_1k = 150
# price_output_micro_per_1k = 600
# price_cached_input_micro_per_1k = 15
# price_reasoning_micro_per_1k = 600
# price_per_request_micro = 0
# price_version = "2026-12-22"
# allow_private_endpoint = true   # only for local inference on private IPs
# rejection_before_processing_statuses = [429, 503]  # only if the provider
#   documents these as rejected before processing; undeclared 5xx/timeout
#   after sending is ambiguous -> unknown, never auto-retried
"#;

// ---------------------------------------------------------------- config

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub team: Team,
    pub agents: Vec<Agent>,
    #[serde(default)]
    pub tasks: Vec<TaskCfg>,
    #[serde(default)]
    pub tools: ToolsCfg,
}

/// `[tools]` table; v1 has exactly one tool family, `[tools.file]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsCfg {
    #[serde(default)]
    pub file: FileToolsCfg,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileToolsCfg {
    #[serde(default)]
    pub max_read_bytes: Option<u64>,
    #[serde(default)]
    pub max_write_bytes: Option<u64>,
    #[serde(default)]
    pub max_list_entries: Option<usize>,
    /// Always true in v1; configuring false is refused at load.
    #[serde(default)]
    pub delete_requires_approval: Option<bool>,
}

impl FileToolsCfg {
    pub fn max_read_bytes(&self) -> u64 {
        self.max_read_bytes.unwrap_or(262_144)
    }
    pub fn max_write_bytes(&self) -> u64 {
        self.max_write_bytes.unwrap_or(262_144)
    }
    pub fn max_list_entries(&self) -> usize {
        self.max_list_entries.unwrap_or(200)
    }
}

/// The complete v1 file-tool surface. No move/rename tool in v1.
pub const FILE_TOOLS: [&str; 4] = ["file_list", "file_read", "file_write", "file_delete"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Team {
    pub name: String,
    /// Global token cap across all recorded reservations.
    #[serde(default)]
    pub max_total_tokens: Option<u64>,
    /// Global money cap (USD) across all recorded reservations.
    #[serde(default)]
    pub max_cost_usd: Option<f64>,
    #[serde(default)]
    pub max_cost_usd_per_task: Option<f64>,
    #[serde(default)]
    pub max_tokens_per_task: Option<u64>,
    #[serde(default)]
    pub max_cost_usd_per_day: Option<f64>,
    #[serde(default)]
    pub max_tokens_per_day: Option<u64>,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default)]
    pub state_path: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub approval_ttl_secs: Option<u64>,
    #[serde(default)]
    pub dangerous_keywords: Vec<String>,
    #[serde(default)]
    pub audit_key_env: Option<String>,
    #[serde(default)]
    pub audit_key_file: Option<String>,
    /// Operator usernames; validated at every CLI start (empty or unknown
    /// refuses to start, current user must be listed).
    #[serde(default)]
    pub operators: Vec<String>,
    /// Workspace jail root for the file tools.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Day-cap boundary timezone, recorded at init.
    #[serde(default)]
    pub budget_timezone: Option<String>,
    /// Agent loop bounds (spec §3.8); hard ceilings in validation.
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    #[serde(default)]
    pub deadline_secs: Option<u64>,
    #[serde(default)]
    pub max_delegations: Option<u64>,
    /// Automatic retries for provably-not-charged failures only.
    #[serde(default)]
    pub max_provider_retries: Option<u64>,
    /// Reservation lease: a `reserved` (never `call_started`) reservation
    /// whose owner died is released after this; `call_started` never is.
    #[serde(default)]
    pub reservation_lease_secs: Option<u64>,
    /// Workspace writes require exact-action approval too.
    #[serde(default)]
    pub file_write_requires_approval: bool,
    /// Audit payloads carry full prompt/result summaries instead of
    /// hash+length. Explicit opt-in; `status` warns when on.
    #[serde(default)]
    pub audit_full_content: bool,
    /// Free-space floor on the data volume before new effects.
    #[serde(default)]
    pub min_free_bytes: Option<u64>,
    /// Unexported audit backlog bound; new effects pause beyond it.
    #[serde(default)]
    pub max_audit_backlog: Option<u64>,
    /// Context truncation threshold (estimated tokens) for tool loops.
    #[serde(default)]
    pub context_max_tokens: Option<u64>,
    /// HTTP proxy for provider calls, `http://host:port` with an
    /// explicit port and NO credentials (userinfo in TOML is
    /// refused). Mutually exclusive with `proxy_url_env` and
    /// `use_env_proxy`. Ambient proxy env vars are never read
    /// unless `use_env_proxy` is set.
    #[serde(default)]
    pub proxy_url: Option<String>,
    /// Name of an environment variable holding the full proxy URL;
    /// credentials (userinfo) are allowed there only.
    #[serde(default)]
    pub proxy_url_env: Option<String>,
    /// Opt in to the conventional proxy environment variables
    /// (HTTPS_PROXY/https_proxy, HTTP_PROXY/http_proxy,
    /// ALL_PROXY/all_proxy, NO_PROXY/no_proxy bypass).
    #[serde(default)]
    pub use_env_proxy: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub name: String,
    #[serde(default)]
    pub role: String,
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub api_key_file: Option<String>,
    #[serde(default)]
    pub max_tokens_per_task: Option<u64>,
    #[serde(default)]
    pub max_tokens_per_day: Option<u64>,
    #[serde(default)]
    pub max_cost_usd_per_day: Option<f64>,
    /// Legacy single price (USD per 1k tokens). Enough for cost display
    /// when no money cap is set; money mode requires complete pricing.
    #[serde(default)]
    pub price_per_1k_tokens_usd: Option<f64>,
    /// Complete pricing, integer micro-USD per 1k tokens (spec §3.3).
    /// All five fields or none; zero is allowed, absence is not.
    #[serde(default)]
    pub price_input_micro_per_1k: Option<i64>,
    #[serde(default)]
    pub price_output_micro_per_1k: Option<i64>,
    #[serde(default)]
    pub price_cached_input_micro_per_1k: Option<i64>,
    #[serde(default)]
    pub price_reasoning_micro_per_1k: Option<i64>,
    #[serde(default)]
    pub price_per_request_micro: Option<i64>,
    #[serde(default)]
    pub price_version: Option<String>,
    /// Explicit zero-cost model (local inference); never inferred.
    #[serde(default)]
    pub local_zero_cost: bool,
    /// Whether reasoning tokens are already inside `completion_tokens`
    /// (default true, the OpenAI convention) or reported separately.
    #[serde(default)]
    pub reasoning_included_in_completion: Option<bool>,
    /// Built-in tools this agent may call (subset of FILE_TOOLS).
    #[serde(default)]
    pub tools: Vec<String>,
    /// Per-agent loop-bound overrides (still under the hard ceilings).
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    /// Allow a provider base_url on private/loopback/link-local/metadata
    /// addresses (local inference). Shown in `status`.
    #[serde(default)]
    pub allow_private_endpoint: bool,
    /// HTTP statuses the provider profile documents as
    /// rejection-before-processing (safe to auto-retry). Undeclared
    /// 5xx/timeout/drop after sending is ambiguous -> unknown.
    #[serde(default)]
    pub rejection_before_processing_statuses: Vec<u16>,
    /// Header name for the idempotency key, where the provider declares
    /// support (e.g. "Idempotency-Key").
    #[serde(default)]
    pub idempotency_header: Option<String>,
    /// Test/demo only: artificial mock latency.
    #[cfg(feature = "mock-test-behaviours")]
    #[serde(default)]
    pub mock_delay_ms: Option<u64>,
    /// Test/demo only: mock times out after a possible charge.
    #[cfg(feature = "mock-test-behaviours")]
    #[serde(default)]
    pub mock_timeout: bool,
    /// Test/demo only: mock answers with this HTTP status (classified by
    /// the same retry rules as a real provider).
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_http_status: Option<u16>,
    /// Test/demo only: mock fails this many times with mock_http_status
    /// (default: always) before succeeding.
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_failures_before_success: Option<u64>,
    /// Test/demo only: mock returns a malformed success body.
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_malformed: bool,
    /// Test/demo only: mock returns success without usage.
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_no_usage: bool,
    /// Test/demo only: mock returns this tool call (JSON object with
    /// name + arguments) until a tool result comes back, then answers.
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_tool_call: Option<String>,
    /// Test/demo only: mock keeps returning the tool call every turn
    /// (for loop-bound tests).
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_tool_call_always: bool,
    /// Test/demo only: sequence of mock tool calls, one per turn
    /// (indexed by tool results already in the transcript); after
    /// the sequence the mock answers normally.
    #[serde(default)]
    #[cfg(feature = "mock-test-behaviours")]
    pub mock_tool_calls: Vec<String>,
}

/// Complete token-class pricing in integer micro-USD per 1k tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pricing {
    pub input: i64,
    pub output: i64,
    pub cached_input: i64,
    pub reasoning: i64,
    pub per_request: i64,
}

impl Pricing {
    /// Worst-case reservation for `input_tokens` estimated input and
    /// `max_output` output tokens: cached share unknown (assume none),
    /// reasoning could fill the whole completion (price it at the higher
    /// of output/reasoning), plus the per-request fee.
    pub fn worst_case_micro(
        &self,
        input_tokens: i64,
        max_output: i64,
        reasoning_included: bool,
    ) -> i64 {
        // Cached input can be priced ABOVE plain input, so reserve the
        // whole input at the more expensive class. Separately billed
        // reasoning is reserved for another max_output tokens (the
        // enforceable bound we require of the provider profile; a
        // larger report settles over and halts as a budget stop).
        // +4 micro covers per-class ceil rounding at settlement.
        let input_cost = cost_micro(self.input.max(self.cached_input), input_tokens);
        let output_cost = if reasoning_included {
            cost_micro(self.output.max(self.reasoning), max_output)
        } else {
            cost_micro(self.output, max_output)
                .saturating_add(cost_micro(self.reasoning, max_output))
        };
        input_cost
            .saturating_add(output_cost)
            .saturating_add(self.per_request)
            .saturating_add(4)
    }

    /// Settlement from reported usage. Cached tokens are part of
    /// `prompt_tokens`; reasoning tokens are part of `completion_tokens`
    /// when `reasoning_included` (never double-counted).
    pub fn settle_micro(
        &self,
        prompt_tokens: i64,
        cached_tokens: i64,
        completion_tokens: i64,
        reasoning_tokens: i64,
        reasoning_included: bool,
    ) -> i64 {
        let cached = cached_tokens.clamp(0, prompt_tokens.max(0));
        let reasoning = reasoning_tokens.max(0);
        let (plain_completion, reasoning_part) = if reasoning_included {
            let r = reasoning.min(completion_tokens.max(0));
            (completion_tokens.max(0) - r, r)
        } else {
            (completion_tokens.max(0), reasoning)
        };
        cost_micro(self.input, prompt_tokens.max(0) - cached)
            .saturating_add(cost_micro(self.cached_input, cached))
            .saturating_add(cost_micro(self.output, plain_completion))
            .saturating_add(cost_micro(self.reasoning, reasoning_part))
            .saturating_add(self.per_request)
    }
}

impl Pricing {
    /// Exact worst-case micro-USD in i128, for overflow detection:
    /// a saturated i64 reservation must never fit under a huge cap.
    pub fn worst_case_micro_exact(
        &self,
        input_tokens: i64,
        max_output: i64,
        reasoning_included: bool,
    ) -> i128 {
        let cost = |price: i64, tokens: i64| -> i128 {
            if price <= 0 || tokens <= 0 {
                0
            } else {
                (price as i128 * tokens as i128 + 999) / 1000
            }
        };
        let input = cost(self.input.max(self.cached_input), input_tokens);
        let output = if reasoning_included {
            cost(self.output.max(self.reasoning), max_output)
        } else {
            cost(self.output, max_output) + cost(self.reasoning, max_output)
        };
        input + output + self.per_request as i128 + 4
    }
}

impl Agent {
    pub fn token_limit(&self) -> u64 {
        self.max_tokens_per_task
            .unwrap_or(DEFAULT_MAX_TOKENS_PER_TASK)
    }
    pub fn display_model(&self) -> &str {
        if self.model.trim().is_empty() {
            "mock-1"
        } else {
            self.model.trim()
        }
    }
    /// Legacy price in integer micro-USD per 1k tokens, if configured.
    pub fn price_micro_per_1k(&self) -> Option<i64> {
        self.price_per_1k_tokens_usd
            .map(|p| (p * 1_000_000.0).round() as i64)
    }

    /// Complete pricing when all five fields are present, zero pricing
    /// for an explicit `local_zero_cost` model, else None (fail closed
    /// in money mode).
    pub fn pricing(&self) -> Option<Pricing> {
        if self.local_zero_cost {
            return Some(Pricing {
                input: 0,
                output: 0,
                cached_input: 0,
                reasoning: 0,
                per_request: 0,
            });
        }
        Some(Pricing {
            input: self.price_input_micro_per_1k?,
            output: self.price_output_micro_per_1k?,
            cached_input: self.price_cached_input_micro_per_1k?,
            reasoning: self.price_reasoning_micro_per_1k?,
            per_request: self.price_per_request_micro?,
        })
    }

    pub fn reasoning_included(&self) -> bool {
        self.reasoning_included_in_completion.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCfg {
    pub id: String,
    pub agent: String,
    pub prompt: String,
    #[serde(default)]
    pub dangerous: bool,
    #[serde(default)]
    pub max_tokens: Option<u64>,
}

/// USD amount from config to integer micro-USD.
pub fn usd_to_micro(usd: f64) -> i64 {
    // Floor, never round a cap up past the operator's stated amount.
    (usd * 1_000_000.0).floor() as i64
}

/// Cost in micro-USD for `tokens` at `price_micro_per_1k`, rounded up so
/// reservations never understate the worst case.
pub fn cost_micro(price_micro_per_1k: i64, tokens: i64) -> i64 {
    if price_micro_per_1k <= 0 || tokens <= 0 {
        return 0;
    }
    let exact = (price_micro_per_1k as i128 * tokens as i128 + 999) / 1000;
    exact.min(i64::MAX as i128) as i64
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        #[cfg(not(feature = "mock-test-behaviours"))]
        {
            let value: toml::Value =
                toml::from_str(text).map_err(|e| format!("config parse failed: {e}"))?;
            if let Some(agents) = value.get("agents").and_then(|v| v.as_array()) {
                for agent in agents {
                    if let Some(fields) = agent.as_table() {
                        if let Some(field) = fields.keys().find(|k| k.starts_with("mock_")) {
                            return Err(format!("test-only config field {field:?} requires feature mock-test-behaviours; unavailable in official release"));
                        }
                    }
                }
            }
        }
        let cfg: Config = toml::from_str(text).map_err(|e| format!("invalid config TOML: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        use std::io::Read;
        // O_NONBLOCK + fstat: a FIFO/special file in place of the
        // config (e.g. in a hostile backup dir) can never hang us.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let file = options.open(path).map_err(|e| {
            format!(
                "cannot read config {}: {e} (run `kancil init` first)",
                path.display()
            )
        })?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat config {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "config {} is not a regular file; refusing",
                path.display()
            ));
        }
        let mut text = String::new();
        file.take(1_048_577)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        if text.len() > 1_048_576 {
            return Err(format!(
                "config {} exceeds 1 MiB; refusing to load it",
                path.display()
            ));
        }
        Config::parse(&text)
    }

    /// Load and also return the exact bytes parsed, so a caller
    /// (backup) can pin them: the config validated is byte-identical
    /// to the config stored, with no re-read race (R1).
    pub fn load_pinned(path: &Path) -> Result<(Config, String), String> {
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let file = options.open(path).map_err(|e| {
            format!(
                "cannot read config {}: {e} (run `kancil init` first)",
                path.display()
            )
        })?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat config {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "config {} is not a regular file; refusing",
                path.display()
            ));
        }
        let mut text = String::new();
        file.take(1_048_577)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        if text.len() > 1_048_576 {
            return Err(format!(
                "config {} exceeds 1 MiB; refusing to load it",
                path.display()
            ));
        }
        let cfg = Config::parse(&text)?;
        Ok((cfg, text))
    }

    pub fn agent(&self, name: &str) -> Option<&Agent> {
        self.agents.iter().find(|a| a.name == name)
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.team.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS))
    }

    pub fn approval_ttl_secs(&self) -> u64 {
        self.team
            .approval_ttl_secs
            .unwrap_or(DEFAULT_APPROVAL_TTL_SECS)
    }

    pub fn workspace_path(&self) -> PathBuf {
        PathBuf::from(self.team.workspace.as_deref().unwrap_or("workspace"))
    }

    pub fn max_steps(&self, agent: Option<&Agent>) -> u64 {
        agent
            .and_then(|a| a.max_steps)
            .or(self.team.max_steps)
            .unwrap_or(25)
    }

    pub fn max_tool_calls(&self, agent: Option<&Agent>) -> u64 {
        agent
            .and_then(|a| a.max_tool_calls)
            .or(self.team.max_tool_calls)
            .unwrap_or(50)
    }

    pub fn deadline(&self) -> Duration {
        Duration::from_secs(self.team.deadline_secs.unwrap_or(1800))
    }

    pub fn max_delegations(&self) -> u64 {
        self.team.max_delegations.unwrap_or(8)
    }

    pub fn max_provider_retries(&self) -> u64 {
        self.team.max_provider_retries.unwrap_or(2)
    }

    pub fn reservation_lease_secs(&self) -> u64 {
        self.team.reservation_lease_secs.unwrap_or(120)
    }

    pub fn min_free_bytes(&self) -> u64 {
        self.team.min_free_bytes.unwrap_or(1_048_576)
    }

    pub fn max_audit_backlog(&self) -> u64 {
        self.team.max_audit_backlog.unwrap_or(10_000)
    }

    pub fn context_max_tokens(&self) -> u64 {
        self.team.context_max_tokens.unwrap_or(32_000)
    }

    /// Calendar date for the per-day caps in `budget_timezone` when set
    /// (validated to a supported zone), else the local OS date.
    pub fn budget_date(&self) -> String {
        match self.team.budget_timezone.as_deref() {
            Some(tz) => match tz_offset_secs(tz) {
                Some(offset) => {
                    let shifted = now_unix() as i64 + offset;
                    civil_date_string(shifted.div_euclid(86_400))
                }
                None => local_date_string(),
            },
            None => local_date_string(),
        }
    }

    /// Validate the operator list at every start (spec §3.0): an empty
    /// list or an unknown username refuses startup, and the current user
    /// must be a listed operator. Returns (username, uid) pairs.
    pub fn validate_operators(&self) -> Result<Vec<(String, u32)>, String> {
        if self.team.operators.is_empty() {
            return Err(
                "team.operators is empty: list at least one operator username                  (approval authority must never be implicit); refusing to start"
                    .to_string(),
            );
        }
        let mut resolved = Vec::new();
        for name in &self.team.operators {
            match resolve_username(name) {
                Some(uid) => resolved.push((name.clone(), uid)),
                None => {
                    return Err(format!(
                        "team.operators: unknown username {name:?}; refusing to start                          (fix the config or re-run `kancil init`)"
                    ))
                }
            }
        }
        let my_uid = current_uid();
        if !resolved.iter().any(|(_, uid)| *uid == my_uid) {
            return Err(format!(
                "current user {} (uid {my_uid}) is not in team.operators {:?};                  refusing to start",
                current_username(),
                self.team.operators
            ));
        }
        Ok(resolved)
    }

    pub fn log_path(&self, flag: Option<&str>) -> PathBuf {
        if let Some(p) = flag {
            return PathBuf::from(p);
        }
        if let Some(p) = &self.team.log_path {
            return PathBuf::from(p);
        }
        PathBuf::from(DEFAULT_LOG_PATH)
    }

    /// State DB: flag wins, then config, else `state.db` beside the log.
    pub fn state_path(&self, flag: Option<&str>, log_path: &Path) -> PathBuf {
        if let Some(p) = flag {
            return PathBuf::from(p);
        }
        if let Some(p) = &self.team.state_path {
            return PathBuf::from(p);
        }
        match log_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("state.db"),
            _ => PathBuf::from("state.db"),
        }
    }

    pub fn is_dangerous(&self, prompt: &str, flagged: bool) -> bool {
        if flagged {
            return true;
        }
        let lower = prompt.to_lowercase();
        self.team
            .dangerous_keywords
            .iter()
            .any(|k| !k.trim().is_empty() && lower.contains(&k.trim().to_lowercase()))
    }

    /// True when any money cap is configured anywhere.
    pub fn money_mode(&self) -> bool {
        self.team.max_cost_usd.is_some()
            || self.team.max_cost_usd_per_task.is_some()
            || self.team.max_cost_usd_per_day.is_some()
            || self.agents.iter().any(|a| a.max_cost_usd_per_day.is_some())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.team.name.trim().is_empty() {
            return Err("team.name must not be empty".to_string());
        }
        // Bounded identity fields: audit entries built from them can
        // never exceed the audit reader's 1 MiB line cap (N7).
        if self.team.name.chars().count() > 128 || self.team.name.chars().any(|c| c.is_control()) {
            return Err(
                "team.name must be at most 128 characters with no control characters".to_string(),
            );
        }
        for (name, value) in [
            ("team.max_total_tokens", self.team.max_total_tokens),
            ("team.max_tokens_per_task", self.team.max_tokens_per_task),
            ("team.max_tokens_per_day", self.team.max_tokens_per_day),
            ("team.context_max_tokens", self.team.context_max_tokens),
        ] {
            if value.map(|v| v > 1_000_000_000_000).unwrap_or(false) {
                return Err(format!(
                    "{name} must be at most 1000000000000 (checked-arithmetic ceiling)"
                ));
            }
        }
        for (name, value) in [
            ("team.max_total_tokens", self.team.max_total_tokens),
            ("team.max_tokens_per_task", self.team.max_tokens_per_task),
            ("team.max_tokens_per_day", self.team.max_tokens_per_day),
        ] {
            if value == Some(0) {
                return Err(format!("{name} must be greater than 0"));
            }
        }
        for (name, value) in [
            ("team.max_cost_usd", self.team.max_cost_usd),
            (
                "team.max_cost_usd_per_task",
                self.team.max_cost_usd_per_task,
            ),
            ("team.max_cost_usd_per_day", self.team.max_cost_usd_per_day),
        ] {
            if let Some(max) = value {
                if !max.is_finite() || max < 0.000001 || max > 1e12 {
                    return Err(format!(
                        "{name} must be at least 0.000001 and at most 1e12 USD"
                    ));
                }
            }
        }
        if let Some(t) = self.team.timeout_secs {
            if t == 0 || t > 600 {
                return Err("team.timeout_secs must be between 1 and 600".to_string());
            }
        }
        if let Some(t) = self.team.approval_ttl_secs {
            if t > 86_400 {
                return Err("team.approval_ttl_secs must be at most 86400".to_string());
            }
        }
        if let Some(env_name) = &self.team.audit_key_env {
            if !valid_env_name(env_name) {
                return Err("team.audit_key_env must name an environment variable".to_string());
            }
        }
        {
            // Proxy source selection is explicit and singular: two
            // configured sources would make the egress path ambiguous.
            let proxy_sources = [
                self.team.proxy_url.is_some(),
                self.team.proxy_url_env.is_some(),
                self.team.use_env_proxy,
            ]
            .iter()
            .filter(|set| **set)
            .count();
            if proxy_sources > 1 {
                return Err("team proxy: set at most one of proxy_url, proxy_url_env, \
                     use_env_proxy (conflicting proxy sources are refused)"
                    .to_string());
            }
            if let Some(url) = &self.team.proxy_url {
                // Parse now so a malformed proxy fails at load, not
                // mid-run. The error never echoes the configured
                // value (it may contain credentials by mistake).
                parse_proxy_url(url, "team.proxy_url", false, true)?;
            }
            if let Some(env_name) = &self.team.proxy_url_env {
                if !valid_env_name(env_name) {
                    return Err("team.proxy_url_env must name an environment variable".to_string());
                }
            }
        }
        {
            let mut seen = HashSet::new();
            for name in &self.team.operators {
                if name.trim().is_empty() {
                    return Err("team.operators must not contain empty usernames".to_string());
                }
                if name.chars().count() > 128 || name.chars().any(|c| c.is_control()) {
                    return Err(
                        "team.operators usernames must be at most 128 characters".to_string()
                    );
                }
                if !seen.insert(name.clone()) {
                    return Err(format!("duplicate operator username: {name}"));
                }
            }
        }
        if let Some(tz) = &self.team.budget_timezone {
            if tz_offset_secs(tz).is_none() {
                return Err(format!(
                    "team.budget_timezone {tz:?} is not supported; use \"UTC\", \
                     \"Asia/Jakarta\", \"Asia/Makassar\", \"Asia/Jayapura\", or a \
                     fixed offset like \"+07:00\" (refusing to guess the day boundary)"
                ));
            }
        }
        for (name, value, ceiling) in [
            ("team.max_steps", self.team.max_steps, 200u64),
            ("team.max_tool_calls", self.team.max_tool_calls, 500),
            ("team.deadline_secs", self.team.deadline_secs, 86_400),
            ("team.max_delegations", self.team.max_delegations, 64),
            (
                "team.max_provider_retries",
                self.team.max_provider_retries,
                5,
            ),
            (
                "team.reservation_lease_secs",
                self.team.reservation_lease_secs,
                3600,
            ),
        ] {
            if let Some(v) = value {
                if v == 0 || v > ceiling {
                    return Err(format!("{name} must be between 1 and {ceiling}"));
                }
            }
        }
        if self.tools.file.delete_requires_approval == Some(false) {
            return Err("tools.file.delete_requires_approval must be true in v1: \
                 file_delete is always approval-gated"
                .to_string());
        }
        for (name, value) in [
            ("tools.file.max_read_bytes", self.tools.file.max_read_bytes),
            (
                "tools.file.max_write_bytes",
                self.tools.file.max_write_bytes,
            ),
        ] {
            if value == Some(0) || value.map(|v| v > 16 * 1024 * 1024).unwrap_or(false) {
                return Err(format!("{name} must be between 1 and 16777216 bytes"));
            }
        }
        if self
            .tools
            .file
            .max_list_entries
            .map(|v| v == 0 || v > 10_000)
            .unwrap_or(false)
        {
            return Err("tools.file.max_list_entries must be between 1 and 10000".to_string());
        }
        if self.agents.is_empty() {
            return Err("config must define at least one [[agents]] entry".to_string());
        }
        let mut names = HashSet::new();
        for agent in &self.agents {
            if agent.name.trim().is_empty() {
                return Err("agent name must not be empty".to_string());
            }
            if agent.name.chars().count() > 128 || agent.name.chars().any(|c| c.is_control()) {
                return Err(
                    "agent name must be at most 128 characters with no control characters"
                        .to_string(),
                );
            }
            if agent
                .max_tokens_per_task
                .map(|v| v > 10_000_000)
                .unwrap_or(false)
                || agent
                    .max_tokens_per_day
                    .map(|v| v > 1_000_000_000_000)
                    .unwrap_or(false)
            {
                return Err(format!(
                    "agent {}: token limits exceed the checked-arithmetic ceiling                      (max_tokens_per_task at most 10000000)",
                    agent.name
                ));
            }
            if !names.insert(agent.name.clone()) {
                return Err(format!("duplicate agent name: {}", agent.name));
            }
            if agent.max_tokens_per_task == Some(0) {
                return Err(format!(
                    "agent {}: max_tokens_per_task must be greater than 0",
                    agent.name
                ));
            }
            if agent.max_tokens_per_day == Some(0) {
                return Err(format!(
                    "agent {}: max_tokens_per_day must be greater than 0",
                    agent.name
                ));
            }
            if let Some(max) = agent.max_cost_usd_per_day {
                if !max.is_finite() || max < 0.000001 || max > 1e12 {
                    return Err(format!(
                        "agent {}: max_cost_usd_per_day must be at least 0.000001 \
                         and at most 1e12 USD",
                        agent.name
                    ));
                }
            }
            if let Some(price) = agent.price_per_1k_tokens_usd {
                if !price.is_finite() || price < 0.0 || price > 1e12 {
                    return Err(format!(
                        "agent {}: price_per_1k_tokens_usd must be zero or positive \
                         and at most 1e12 USD",
                        agent.name
                    ));
                }
            }
            #[cfg(feature = "mock-test-behaviours")]
            if let Some(delay) = agent.mock_delay_ms {
                if delay > 600_000 {
                    return Err(format!(
                        "agent {}: mock_delay_ms must be at most 600000",
                        agent.name
                    ));
                }
            }
            for tool in &agent.tools {
                if !FILE_TOOLS.contains(&tool.as_str()) {
                    return Err(format!(
                        "agent {}: unknown tool {tool:?} (v1 tools: {}; shell and \
                         web fetch are v1.1 and do not exist here)",
                        agent.name,
                        FILE_TOOLS.join(", ")
                    ));
                }
            }
            {
                let pricing_fields = [
                    agent.price_input_micro_per_1k,
                    agent.price_output_micro_per_1k,
                    agent.price_cached_input_micro_per_1k,
                    agent.price_reasoning_micro_per_1k,
                    agent.price_per_request_micro,
                ];
                let present = pricing_fields.iter().filter(|f| f.is_some()).count();
                if present != 0 && present != pricing_fields.len() {
                    return Err(format!(
                        "agent {}: incomplete pricing: set all of \
                         price_input_micro_per_1k, price_output_micro_per_1k, \
                         price_cached_input_micro_per_1k, \
                         price_reasoning_micro_per_1k, price_per_request_micro \
                         (zero is allowed, absence is not)",
                        agent.name
                    ));
                }
                if pricing_fields
                    .iter()
                    .flatten()
                    .any(|v| *v < 0 || *v > 1_000_000_000_000)
                {
                    return Err(format!(
                        "agent {}: pricing fields must be zero or positive",
                        agent.name
                    ));
                }
            }
            for (name, value, ceiling) in [
                ("max_steps", agent.max_steps, 200u64),
                ("max_tool_calls", agent.max_tool_calls, 500),
            ] {
                if let Some(v) = value {
                    if v == 0 || v > ceiling {
                        return Err(format!(
                            "agent {}: {name} must be between 1 and {ceiling}",
                            agent.name
                        ));
                    }
                }
            }
            #[cfg(feature = "mock-test-behaviours")]
            if let Some(status) = agent.mock_http_status {
                if !(100..=599).contains(&status) {
                    return Err(format!(
                        "agent {}: mock_http_status must be an HTTP status code",
                        agent.name
                    ));
                }
            }
            match agent.provider.as_str() {
                "mock" => {}
                "openai" => {
                    if agent.model.trim().is_empty() {
                        return Err(format!(
                            "agent {}: model is required for provider \"openai\"",
                            agent.name
                        ));
                    }
                    let base = agent.base_url.as_deref().unwrap_or("");
                    if !valid_base_url(base) {
                        return Err(format!(
                            "agent {}: base_url must be a valid http:// or https:// URL",
                            agent.name
                        ));
                    }
                    if base.starts_with("http://") && !agent.allow_private_endpoint {
                        return Err(format!(
                            "agent {}: base_url must use https:// (http:// is only \
                             allowed with allow_private_endpoint = true for local \
                             inference, so API keys never travel in cleartext)",
                            agent.name
                        ));
                    }
                    if !agent.allow_private_endpoint {
                        if let Some(host) = base_url_host(base) {
                            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                                if ip_is_private_or_metadata(&ip) {
                                    return Err(format!(
                                        "agent {}: base_url host {host} is a \
                                         private/loopback/link-local/metadata \
                                         address; set allow_private_endpoint = true \
                                         only for local inference",
                                        agent.name
                                    ));
                                }
                            }
                        }
                    }
                    match (&agent.api_key_env, &agent.api_key_file) {
                        (Some(env_name), _) if !valid_env_name(env_name) => {
                            return Err(format!(
                                "agent {}: api_key_env must name an environment variable",
                                agent.name
                            ));
                        }
                        (None, None) => {
                            return Err(format!(
                                "agent {}: set api_key_env or api_key_file \
                                 (the key itself never goes in the config)",
                                agent.name
                            ));
                        }
                        _ => {}
                    }
                }
                other => {
                    return Err(format!(
                        "agent {}: unknown provider \"{other}\" (expected \"mock\" or \"openai\")",
                        agent.name
                    ));
                }
            }
        }
        let mut task_ids = HashSet::new();
        for task in &self.tasks {
            if task.id.trim().is_empty() {
                return Err("task id must not be empty".to_string());
            }
            if task.id.chars().count() > 128 || task.id.chars().any(|c| c.is_control()) {
                return Err(
                    "task id must be at most 128 characters with no control characters".to_string(),
                );
            }
            if task.max_tokens.map(|v| v > 10_000_000).unwrap_or(false) {
                return Err(format!(
                    "task {}: max_tokens must be at most 10000000",
                    task.id
                ));
            }
            if !task_ids.insert(task.id.clone()) {
                return Err(format!("duplicate task id: {}", task.id));
            }
            if self.agent(&task.agent).is_none() {
                return Err(format!(
                    "task {}: unknown agent \"{}\"",
                    task.id, task.agent
                ));
            }
            if task.prompt.trim().is_empty() {
                return Err(format!("task {}: prompt must not be empty", task.id));
            }
            if task.max_tokens == Some(0) {
                return Err(format!(
                    "task {}: max_tokens must be greater than 0",
                    task.id
                ));
            }
        }
        Ok(())
    }

    /// Fail before running if a used agent needs a secret that is missing,
    /// or if money mode is on but an agent has no configured price
    /// (fail-closed: unknown price rejects the reservation).
    pub fn check_secrets_and_prices(&self, used_agent_names: &[&str]) -> Result<(), String> {
        for agent in &self.agents {
            if !used_agent_names.contains(&agent.name.as_str()) {
                continue;
            }
            if agent.provider == "openai" {
                agent_api_key(agent).map_err(|e| format!("agent {}: {e}", agent.name))?;
            }
            if !agent.reasoning_included() {
                return Err(format!(
                    "agent {}: reasoning_included_in_completion = false has no \
                     enforceable reasoning token bound in the provider contract \
                     (no separate reasoning limit is sent), so neither a hard \
                     money cap nor a hard token cap can be guaranteed; refusing \
                     in every mode (fail-closed)",
                    agent.name
                ));
            }
            if self.money_mode() && agent.pricing().is_none() {
                return Err(format!(
                    "agent {}: money caps are configured but complete pricing \
                     (price_input/output/cached_input/reasoning_micro_per_1k + \
                     price_per_request_micro) is missing; refusing to guess a \
                     price (fail-closed). Mark a genuinely free model \
                     local_zero_cost = true.",
                    agent.name
                ));
            }
        }
        Ok(())
    }
}

fn valid_base_url(url: &str) -> bool {
    let rest = match url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        Some(r) => r,
        None => return false,
    };
    // No userinfo, query, or fragment: the host we policy-check must be
    // exactly the host the HTTP client connects to.
    if url.contains('?') || url.contains('#') || url.contains('\\') {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    !authority.is_empty()
        && !authority.contains('@')
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// UTC offset seconds for a supported `budget_timezone`, else None.
/// Deliberately a small explicit set (no tz database dependency): zones
/// with DST are refused rather than computed wrong.
pub fn tz_offset_secs(tz: &str) -> Option<i64> {
    match tz {
        "UTC" | "Etc/UTC" => Some(0),
        "Asia/Jakarta" | "Asia/Pontianak" => Some(7 * 3600),
        "Asia/Makassar" => Some(8 * 3600),
        "Asia/Jayapura" => Some(9 * 3600),
        _ => {
            let bytes = tz.as_bytes();
            if bytes.len() == 6 && (bytes[0] == b'+' || bytes[0] == b'-') && bytes[3] == b':' {
                let hours: i64 = tz[1..3].parse().ok()?;
                let mins: i64 = tz[4..6].parse().ok()?;
                if hours > 14 || mins > 59 {
                    return None;
                }
                let total = hours * 3600 + mins * 60;
                Some(if bytes[0] == b'-' { -total } else { total })
            } else {
                None
            }
        }
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

/// Username for a uid via getpwuid, or the numeric uid as a string.
pub fn username_for_uid(uid: u32) -> String {
    // SAFETY: getpwuid returns a static buffer or null; we copy the name
    // out immediately and never retain the pointer.
    unsafe {
        let pw = libc::getpwuid(uid);
        if !pw.is_null() && !(*pw).pw_name.is_null() {
            return std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .to_string();
        }
    }
    uid.to_string()
}

pub fn current_username() -> String {
    username_for_uid(current_uid())
}

/// Resolve a username to a uid via getpwnam; None when unknown.
pub fn resolve_username(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    // SAFETY: getpwnam returns a static buffer or null; copy uid out now.
    unsafe {
        let pw = libc::getpwnam(cname.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some((*pw).pw_uid)
        }
    }
}

/// Host part of a base_url (without port or brackets).
pub fn base_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        return stripped.split(']').next().map(|h| h.to_string());
    }
    Some(authority.split(':').next()?.to_string())
}

/// True for private, loopback, link-local (incl. cloud metadata
/// 169.254.169.254), unspecified, broadcast, and translation /
/// special-purpose forms that can reach a non-public IPv4 target
/// Blocked ranges: "this host" 0.0.0.0/8, CGNAT 100.64.0.0/10,
/// IETF special registry
/// 192.0.0.0/24 (incl. 192.0.0.192), benchmarking 198.18.0.0/15,
/// NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
/// (whole translation prefixes: the embedded IPv4, private or
/// not, is reached through a translator, never directly), and
/// 6to4 2002::/16 whose embedded IPv4 is non-public.
pub fn ip_is_private_or_metadata(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0 // 0.0.0.0/8 "this host"
                || o[0] == 100 && (64..=127).contains(&o[1]) // CGNAT
                || o[0] == 192 && o[1] == 0 && o[2] == 0 // 192.0.0.0/24
                || o[0] == 198 && (o[1] == 18 || o[1] == 19) // 198.18.0.0/15
                || o[0] >= 224 // multicast + reserved 240/4
                || o[0] == 192 && o[1] == 0 && o[2] == 2 // TEST-NET-1
                || o[0] == 198 && o[1] == 51 && o[2] == 100 // TEST-NET-2
                || o[0] == 203 && o[1] == 0 && o[2] == 113 // TEST-NET-3
                || o[0] == 192 && o[1] == 88 && o[2] == 99 // 6to4 relay
                || o[0] == 192 && o[1] == 31 && o[2] == 196
                || o[0] == 192 && o[1] == 52 && o[2] == 193
                || o[0] == 192 && o[1] == 175 && o[2] == 48
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let nat64 =
                seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || seg[..3] == [0x0064, 0xff9b, 0x0001];
            // 6to4: embedded IPv4 in segments 1..3.
            let six_to_four_private = seg[0] == 0x2002 && {
                let embedded = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    seg[1] as u8,
                    (seg[2] >> 8) as u8,
                    seg[2] as u8,
                );
                ip_is_private_or_metadata(&std::net::IpAddr::V4(embedded))
            };
            v6.is_loopback()
                || v6.is_multicast()
                || seg[0] == 0x2001 && seg[1] == 0x0db8 // documentation
                || seg[0] == 0x2001 && seg[1] == 0 // Teredo
                || seg[0] == 0x0100 // discard-only 100::/64 (approx /8 guard)
                || seg[0] == 0x2001 && seg[1] == 0x0002 // benchmarking
                || seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020 // ORCHID
                || (seg[..6] == [0, 0, 0, 0, 0, 0]
                    && ip_is_private_or_metadata(&std::net::IpAddr::V4(
                        std::net::Ipv4Addr::new(
                            (seg[6] >> 8) as u8,
                            seg[6] as u8,
                            (seg[7] >> 8) as u8,
                            seg[7] as u8,
                        ),
                    )))
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || nat64
                || six_to_four_private
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| ip_is_private_or_metadata(&std::net::IpAddr::V4(v4)))
                    == Some(true)
        }
    }
}

// ---------------------------------------------------------------- proxy
//
// HTTP proxy support. Some networks only allow egress
// through an HTTP proxy (and map public names to fake-IP answers
// such as 198.18.0.0/15 locally, which the direct endpoint policy
// rightly refuses). Proxy use is explicit opt-in only: ambient
// proxy environment variables are ignored unless the operator sets
// `use_env_proxy = true`, names one env var with `proxy_url_env`,
// or writes a credential-free `proxy_url` in the config. Exactly
// one source may be configured.
//
// Trust model, stated plainly: with a proxy, the PROXY resolves the
// target hostname and chooses the target address; Kancil cannot
// validate that address locally. The proxy is therefore a trusted
// component. What Kancil still enforces before any byte is sent:
// the target is exactly the configured base_url host:port (CONNECT
// for https, absolute-URI for http), IP-literal private/metadata
// targets and dangerous local hostnames are refused unless
// `allow_private_endpoint = true`, plain-http targets still need
// that opt-in, redirects are never followed, and TLS SNI /
// certificate verification still use the target hostname.

/// A parsed proxy endpoint. Credentials are held only to build the
/// ureq proxy and to redact them from every output; `Debug` and
/// [`ResolvedProxy::display`] never show them.
#[derive(Clone)]
pub struct ResolvedProxy {
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    raw_userinfo: Option<String>,
    source: String,
}

impl std::fmt::Debug for ResolvedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "credentials",
                &if self.user.is_some() {
                    "[redacted]"
                } else {
                    "none"
                },
            )
            .field("source", &self.source)
            .finish()
    }
}

impl ResolvedProxy {
    /// `host:port (source: ...)` — never credentials.
    pub fn display(&self) -> String {
        format!("{}:{} (source: {})", self.host, self.port, self.source)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Every textual form of the proxy credential that must be
    /// redacted from provider responses, errors, and audit text:
    /// raw userinfo as configured, decoded user, password,
    /// `user:password`, and the base64 Basic form sent on CONNECT.
    /// (Percent-encoded variants are covered by the percent-aware
    /// redaction matcher over the decoded forms.)
    pub fn secrets(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |value: &str| {
            if !value.is_empty() && !out.iter().any(|v| v == value) {
                out.push(value.to_string());
            }
        };
        if let Some(raw) = &self.raw_userinfo {
            push(raw);
        }
        if let (Some(user), Some(password)) = (&self.user, &self.password) {
            push(user);
            push(password);
            let pair = format!("{user}:{password}");
            push(&pair);
            push(&base64_encode(pair.as_bytes()));
        }
        out
    }

    fn ureq_proxy(&self) -> Result<ureq::Proxy, String> {
        let url = match (&self.user, &self.password) {
            (Some(user), Some(password)) => {
                format!("http://{user}:{password}@{}:{}", self.host, self.port)
            }
            _ => format!("http://{}:{}", self.host, self.port),
        };
        // The error is deliberately generic: ureq's message must
        // never carry the credential-bearing URL into output.
        ureq::Proxy::new(url).map_err(|_| {
            format!(
                "proxy {}: cannot construct HTTP proxy client",
                self.display()
            )
        })
    }
}

/// Whether a provider call goes direct or through a proxy, and why.
/// The reason is shown in `provider check` so the egress path is
/// never a surprise.
#[derive(Clone)]
pub enum ProxyDecision {
    Direct(String),
    Via(Box<ResolvedProxy>),
}

impl std::fmt::Debug for ProxyDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyDecision::Direct(reason) => f.debug_tuple("Direct").field(reason).finish(),
            ProxyDecision::Via(proxy) => f.debug_tuple("Via").field(proxy).finish(),
        }
    }
}

impl ProxyDecision {
    pub fn is_proxied(&self) -> bool {
        matches!(self, ProxyDecision::Via(_))
    }

    /// One-line egress description, credential-free.
    pub fn display_line(&self) -> String {
        match self {
            ProxyDecision::Direct(reason) => format!("direct ({reason})"),
            ProxyDecision::Via(proxy) => format!("via HTTP proxy {}", proxy.display()),
        }
    }

    pub fn secrets(&self) -> Vec<String> {
        match self {
            ProxyDecision::Direct(_) => Vec::new(),
            ProxyDecision::Via(proxy) => proxy.secrets(),
        }
    }
}

/// Percent-decode userinfo. `+` is a literal plus in userinfo, not
/// a space. Invalid escapes or non-UTF-8 are refused.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Standard base64 (for the Basic proxy credential redaction form).
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Parse a proxy URL strictly. Only `http://` proxies exist here:
/// `https://` (TLS to the proxy) is not supported by ureq and is
/// refused explicitly rather than downgraded to cleartext, and
/// socks schemes are refused explicitly. An explicit port is
/// required in every source (no guessing 80 vs 8080 vs 3128).
/// Path (other than one trailing `/`), query, and fragment are
/// refused. Errors name the source and the problem, and NEVER echo
/// the configured value, which may contain credentials.
fn parse_proxy_url(
    value: &str,
    source: &str,
    allow_userinfo: bool,
    require_scheme: bool,
) -> Result<ResolvedProxy, String> {
    let err = |problem: &str| format!("proxy ({source}): {problem}");
    let value = value.trim();
    if value.is_empty() {
        return Err(err("value is empty"));
    }
    if value.len() > 2048 {
        return Err(err("value exceeds 2048 bytes; refusing"));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err(
            "value contains whitespace or control characters; refusing",
        ));
    }
    let rest = match value.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "http" => rest,
            "https" => {
                return Err(err(
                    "https:// proxy URLs (TLS to the proxy) are not supported; \
                         refusing rather than downgrading to cleartext — use an \
                         http:// proxy endpoint",
                ))
            }
            "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => {
                return Err(err(
                    "SOCKS proxies are not supported; use an http:// proxy endpoint",
                ))
            }
            _ => {
                return Err(err(
                    "unsupported proxy scheme; only http:// proxy endpoints are supported",
                ))
            }
        },
        None => {
            if require_scheme {
                return Err(err("must be an http://host:port URL with an explicit port"));
            }
            value
        }
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(err("query and fragment are not allowed in a proxy URL"));
    }
    let authority = match rest.split_once('/') {
        Some((authority, "")) => authority,
        Some(_) => return Err(err("a path is not allowed in a proxy URL")),
        None => rest,
    };
    let (raw_userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => {
            if !allow_userinfo {
                return Err(err("credentials must not be written in the config file; \
                     put the full proxy URL in an environment variable and \
                     name it with team.proxy_url_env"));
            }
            (Some(userinfo.to_string()), host_port)
        }
        None => (None, authority),
    };
    let (user, password) = match &raw_userinfo {
        Some(userinfo) => {
            if userinfo.is_empty() {
                return Err(err("empty userinfo before '@'"));
            }
            let (raw_user, raw_password) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                // `user@host` means that user with an empty password.
                None => (userinfo.as_str(), ""),
            };
            let user = percent_decode(raw_user)
                .ok_or_else(|| err("proxy username is not valid percent-encoded UTF-8"))?;
            let password = percent_decode(raw_password)
                .ok_or_else(|| err("proxy password is not valid percent-encoded UTF-8"))?;
            if user.is_empty() {
                return Err(err("proxy username must not be empty"));
            }
            if user.len() > 512 || password.len() > 512 {
                return Err(err("proxy credentials exceed 512 bytes; refusing"));
            }
            if user
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == ':')
            {
                return Err(err(
                    "proxy username contains characters the HTTP client cannot \
                     represent ('@', ':', whitespace, or control); refusing",
                ));
            }
            if password.chars().any(|c| c.is_control()) {
                return Err(err("proxy password contains control characters; refusing"));
            }
            (Some(user), Some(password))
        }
        None => (None, None),
    };
    if host_port.starts_with('[') {
        return Err(err(
            "IPv6-literal proxy hosts are not supported by the HTTP client; \
             use a hostname or IPv4 address for the proxy",
        ));
    }
    let (raw_host, raw_port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| err("an explicit proxy port is required (http://host:port)"))?;
    let port: u16 = raw_port
        .parse()
        .map_err(|_| err("proxy port is not a valid port number"))?;
    if port == 0 {
        return Err(err("proxy port must not be 0"));
    }
    let host = normalize_host(raw_host);
    if host.is_empty() || host.len() > 253 {
        return Err(err("proxy host is empty or too long"));
    }
    if !host.is_ascii()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(err("proxy host must be an ASCII hostname or IPv4 address \
             (use punycode for internationalized names)"));
    }
    if host.starts_with('.')
        || host.contains("..")
        || host
            .split('.')
            .any(|label| label.starts_with('-') || label.ends_with('-'))
    {
        return Err(err("proxy host is not a valid hostname"));
    }
    // A host made only of digits and dots must be a canonical IPv4
    // address; forms like 127.1 or 999.1.1.1 are refused instead of
    // being reinterpreted by a resolver.
    if host.chars().all(|c| c.is_ascii_digit() || c == '.')
        && host.parse::<std::net::Ipv4Addr>().is_err()
    {
        return Err(err(
            "proxy host looks like an IPv4 address but is not a canonical one",
        ));
    }
    Ok(ResolvedProxy {
        host,
        port,
        user,
        password,
        raw_userinfo,
        source: source.to_string(),
    })
}

/// Lowercase a host and strip brackets / one trailing dot, for
/// policy comparisons and resolver pinning.
fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

/// Best-effort credential extraction from a proxy value that may
/// itself be invalid (e.g. an https:// proxy that will be refused):
/// its password must still be redacted from any text. Never errors.
fn best_effort_proxy_secrets(value: &str) -> Vec<String> {
    let rest = value.split_once("://").map(|(_, r)| r).unwrap_or(value);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Some((userinfo, _)) = authority.rsplit_once('@') else {
        return Vec::new();
    };
    if userinfo.is_empty() {
        return Vec::new();
    }
    let (raw_user, raw_password) = match userinfo.split_once(':') {
        Some((u, p)) => (u, p),
        None => (userinfo, ""),
    };
    let user = percent_decode(raw_user).unwrap_or_else(|| raw_user.to_string());
    let password = percent_decode(raw_password).unwrap_or_else(|| raw_password.to_string());
    let mut out: Vec<String> = Vec::new();
    for form in [
        userinfo.to_string(),
        user.clone(),
        password.clone(),
        format!("{user}:{password}"),
        base64_encode(format!("{user}:{password}").as_bytes()),
    ] {
        if !form.is_empty() && !out.contains(&form) {
            out.push(form);
        }
    }
    out
}

/// Proxy credential forms from every configured source, for
/// redaction. Reads the environment only where the config opted
/// in (`proxy_url_env` / `use_env_proxy`); a credential-free
/// `proxy_url` contributes nothing, and ambient variables
/// contribute nothing without the opt-in.
fn proxy_secrets_from_config(config: &Config) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    if let Some(env_name) = &config.team.proxy_url_env {
        if let Ok(value) = std::env::var(env_name) {
            values.push(value);
        }
    }
    if config.team.use_env_proxy {
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            if let Ok(value) = std::env::var(name) {
                if !value.trim().is_empty() && !values.contains(&value) {
                    values.push(value);
                }
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for value in &values {
        for secret in best_effort_proxy_secrets(value) {
            if !out.contains(&secret) {
                out.push(secret);
            }
        }
    }
    out
}

/// NO_PROXY matching (only consulted under `use_env_proxy`):
/// comma/space-separated entries; `*` bypasses everything; a
/// domain entry matches that host and its subdomains (leading dot
/// optional); `host:port` also requires the target port; IP and
/// CIDR entries match IP-literal targets. Invalid entries are an
/// error (fail-closed), never silently ignored.
fn no_proxy_bypasses(value: &str, target_host: &str, target_port: u16) -> Result<bool, String> {
    let host = normalize_host(target_host);
    for entry in value.split([',', ' ', '\t']).filter(|e| !e.is_empty()) {
        let entry = entry.to_ascii_lowercase();
        if entry == "*" {
            return Ok(true);
        }
        if entry.contains("://") || entry.contains('@') {
            return Err(
                "NO_PROXY entry is not a host, domain, IP, or CIDR; refusing (entry not echoed)"
                    .to_string(),
            );
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            let network_ip: std::net::IpAddr = network.parse().map_err(|_| {
                "NO_PROXY entry is not a valid CIDR network; refusing (entry not echoed)"
                    .to_string()
            })?;
            let prefix: u32 = prefix.parse().map_err(|_| {
                "NO_PROXY entry is not a valid CIDR network; refusing (entry not echoed)"
                    .to_string()
            })?;
            if let Ok(target_ip) = host.parse::<std::net::IpAddr>() {
                if ip_in_cidr(&target_ip, &network_ip, prefix) {
                    return Ok(true);
                }
            }
            continue;
        }
        // Split an optional :port (bracketed IPv6 may carry one).
        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            match rest.split_once(']') {
                Some((h, "")) => (h.to_string(), None),
                Some((h, port_part)) => {
                    let port = port_part
                        .strip_prefix(':')
                        .and_then(|p| p.parse::<u16>().ok())
                        .ok_or_else(|| {
                            "NO_PROXY entry has an invalid port; refusing (entry not echoed)"
                                .to_string()
                        })?;
                    (h.to_string(), Some(port))
                }
                None => {
                    return Err(
                        "NO_PROXY entry is malformed; refusing (entry not echoed)".to_string()
                    )
                }
            }
        } else if entry.matches(':').count() == 1 {
            let (h, p) = entry.rsplit_once(':').unwrap_or((&entry, ""));
            match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => {
                    return Err(
                        "NO_PROXY entry has an invalid port; refusing (entry not echoed)"
                            .to_string(),
                    )
                }
            }
        } else {
            (entry.clone(), None)
        };
        if entry_port.map(|p| p != target_port).unwrap_or(false) {
            continue;
        }
        let entry_host = normalize_host(entry_host.trim_start_matches('.'));
        if entry_host.is_empty() {
            return Err("NO_PROXY entry is empty; refusing (entry not echoed)".to_string());
        }
        if let (Ok(target_ip), Ok(entry_ip)) = (
            host.parse::<std::net::IpAddr>(),
            entry_host.parse::<std::net::IpAddr>(),
        ) {
            if target_ip == entry_ip {
                return Ok(true);
            }
            continue;
        }
        if host == entry_host || host.ends_with(&format!(".{entry_host}")) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ip_in_cidr(ip: &std::net::IpAddr, network: &std::net::IpAddr, prefix: u32) -> bool {
    match (ip, network) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            let mask: u32 = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(*ip) & mask == u32::from(*net) & mask
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            let mask: u128 = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(*ip) & mask == u128::from(*net) & mask
        }
        _ => false,
    }
}

/// Resolve the proxy decision for one agent from the team config,
/// reading environment values through `env` (injectable for tests).
/// No configured source means direct, and ambient proxy variables
/// are not even consulted. A configured-but-broken source is an
/// error, never a silent direct fallback — except `use_env_proxy`
/// with no variable set, which is direct by definition (and says
/// so in the decision reason shown to the operator).
pub fn resolve_proxy_from(
    config: &Config,
    agent: &Agent,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<ProxyDecision, String> {
    if agent.provider != "openai" {
        return Ok(ProxyDecision::Direct(
            "mock provider, no network".to_string(),
        ));
    }
    if let Some(url) = &config.team.proxy_url {
        let proxy = parse_proxy_url(url, "team.proxy_url", false, true)?;
        return Ok(ProxyDecision::Via(Box::new(proxy)));
    }
    if let Some(env_name) = &config.team.proxy_url_env {
        let value = env(env_name)
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "team.proxy_url_env names environment variable {env_name}, but it \
                     is unset or empty; refusing to fall back to a direct connection"
                )
            })?;
        let proxy = parse_proxy_url(
            &value,
            &format!("env {env_name} (team.proxy_url_env)"),
            true,
            false,
        )?;
        return Ok(ProxyDecision::Via(Box::new(proxy)));
    }
    if config.team.use_env_proxy {
        let base = agent.base_url.as_deref().unwrap_or("");
        let scheme = if base.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        let candidates: &[&str] = if scheme == "https" {
            &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        } else {
            &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        };
        let mut selected: Option<(&str, String)> = None;
        for name in candidates {
            if let Some(value) = env(name).filter(|v| !v.trim().is_empty()) {
                selected = Some((name, value));
                break;
            }
        }
        let Some((name, value)) = selected else {
            return Ok(ProxyDecision::Direct(
                "use_env_proxy = true but no proxy environment variable is set".to_string(),
            ));
        };
        let no_proxy = ["NO_PROXY", "no_proxy"]
            .iter()
            .find_map(|n| env(n).filter(|v| !v.trim().is_empty()));
        if let Some(no_proxy) = no_proxy {
            let target = parse_target_endpoint(agent)?;
            if no_proxy_bypasses(&no_proxy, &target.host, target.port)? {
                return Ok(ProxyDecision::Direct(format!(
                    "NO_PROXY bypass for {}",
                    target.host
                )));
            }
        }
        let proxy = parse_proxy_url(&value, &format!("env {name}"), true, false)?;
        return Ok(ProxyDecision::Via(Box::new(proxy)));
    }
    Ok(ProxyDecision::Direct(
        "no proxy configured; ambient proxy environment ignored".to_string(),
    ))
}

/// [`resolve_proxy_from`] against the real process environment.
pub fn resolve_proxy(config: &Config, agent: &Agent) -> Result<ProxyDecision, String> {
    resolve_proxy_from(config, agent, &|name| std::env::var(name).ok())
}

/// Team-level proxy description for `status`: host:port and source
/// only, never credentials. `None` when no proxy is configured.
/// A configured source that cannot be resolved is reported as a
/// problem line instead of failing `status` outright.
pub fn proxy_status_line(config: &Config) -> Option<String> {
    if let Some(url) = &config.team.proxy_url {
        return Some(match parse_proxy_url(url, "team.proxy_url", false, true) {
            Ok(proxy) => format!("proxy: HTTP proxy {}", proxy.display()),
            Err(e) => format!("proxy: FAIL: {e}"),
        });
    }
    if let Some(env_name) = &config.team.proxy_url_env {
        return Some(match std::env::var(env_name) {
            Ok(value) if !value.trim().is_empty() => {
                match parse_proxy_url(
                    &value,
                    &format!("env {env_name} (team.proxy_url_env)"),
                    true,
                    false,
                ) {
                    Ok(proxy) => format!("proxy: HTTP proxy {}", proxy.display()),
                    Err(e) => format!("proxy: FAIL: {e}"),
                }
            }
            _ => format!(
                "proxy: FAIL: team.proxy_url_env names {env_name}, but it is unset or empty"
            ),
        });
    }
    if config.team.use_env_proxy {
        return Some(
            "proxy: use_env_proxy = true (per-target HTTPS_PROXY/HTTP_PROXY/ALL_PROXY, \
             NO_PROXY bypass; see `provider check` for the resolved egress)"
                .to_string(),
        );
    }
    None
}

/// Shared matcher work budget across every string/secret scanned
/// for one provider response: per-string budgets would let
/// thousands of individually-compliant near-misses multiply CPU.
/// Exhaustion fails safe (redact everything / refuse), never
/// passes an unchecked text. ALL scanning is charged: candidate
/// offsets, literal substring searches, JSON-escaped form
/// preparation, and percent-matcher visits. Secret properties
/// (JSON-escaped form, whether the needle contains '%') are
/// precomputed ONCE per response in `PreparedSecret`, never
/// re-scanned per candidate or per string.
struct ScanBudget {
    work: u64,
    budget: u64,
}

impl ScanBudget {
    fn for_bytes(total_bytes: usize) -> ScanBudget {
        ScanBudget {
            work: 0,
            budget: (total_bytes as u64)
                .saturating_mul(64)
                .saturating_add(1_000_000),
        }
    }

    /// Charge `amount` work units; false when the budget is spent.
    fn charge(&mut self, amount: u64) -> bool {
        self.work = self.work.saturating_add(amount);
        self.work <= self.budget
    }

    fn exhausted(&self) -> bool {
        self.work > self.budget
    }
}

/// A secret with its derived forms precomputed once: the raw value
/// and its JSON-escaped inner form (when different).
struct PreparedSecret {
    raw: String,
    json_inner: Option<String>,
    /// Whole-secret derived encodings an echoing peer may use:
    /// base64 (standard/urlsafe, padded/unpadded), hex, and the
    /// JSON unicode-escaped form of every character.
    forms: Vec<String>,
    /// Base64 of (prefix + secret) where the prefix length is not a
    /// multiple of 3 shifts the alignment: the first group then
    /// mixes prefix bits in, but the suffix from character 2
    /// (1-byte prefix) or 3 (2-byte prefix) is fully determined by
    /// the secret. Each entry is (suffix, prefix chars to also
    /// redact backwards). Standard and urlsafe alphabets.
    b64_shifted: Vec<(String, usize)>,
}

/// Prepare secrets once, charging the budget for the derivation
/// work. None on budget exhaustion (caller fails safe).
fn prepare_secrets(secrets: &[&str], budget: &mut ScanBudget) -> Option<Vec<PreparedSecret>> {
    let mut prepared = Vec::new();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        // JSON serialization scans/escapes the whole secret; charge
        // generously BEFORE doing it so repeated preparation can
        // never run uncharged.
        if !budget.charge((secret.len() as u64).saturating_mul(8).saturating_add(64)) {
            return None;
        }
        let json_inner = serde_json::to_string(secret)
            .ok()
            .map(|q| q.trim_start_matches('"').trim_end_matches('"').to_string())
            .filter(|inner| inner != secret && !inner.is_empty());
        // Derived encodings only for credential-sized secrets;
        // a giant needle must not burn the scan budget on forms.
        let b64 = if secret.len() <= 512 {
            base64_encode(secret.as_bytes())
        } else {
            String::new()
        };
        let b64url = b64.replace('+', "-").replace('/', "_");
        let mut forms = if secret.len() > 512 {
            Vec::new()
        } else {
            vec![
                b64.trim_end_matches('=').to_string(),
                b64url.trim_end_matches('=').to_string(),
                b64,
                b64url,
                secret.bytes().map(|b| format!("{b:02x}")).collect(),
                secret.bytes().map(|b| format!("{b:02X}")).collect(),
                secret
                    .chars()
                    .flat_map(|c| {
                        let mut buf = [0u16; 2];
                        c.encode_utf16(&mut buf)
                            .iter()
                            .map(|u| format!("\\u{u:04x}"))
                            .collect::<Vec<_>>()
                    })
                    .collect(),
            ]
        };
        forms.retain(|f| f.len() >= 8 && f != secret);
        forms.sort();
        forms.dedup();
        // Shifted-alignment base64 suffixes (see PreparedSecret).
        // The dummy prefix bytes only affect the dropped leading
        // characters, never the suffix. A minimum suffix length
        // keeps short secrets from matching random base64 text.
        let mut b64_shifted: Vec<(String, usize)> = Vec::new();
        if secret.len() <= 512 {
            for (prefix, drop) in [(&[0u8][..], 2usize), (&[0u8, 0][..], 3)] {
                let mut joined = prefix.to_vec();
                joined.extend_from_slice(secret.as_bytes());
                let encoded = base64_encode(&joined);
                let suffix = encoded[drop..].trim_end_matches('=').to_string();
                if suffix.len() >= 10 {
                    b64_shifted.push((suffix.clone(), drop));
                    let urlsafe = suffix.replace('+', "-").replace('/', "_");
                    if urlsafe != suffix {
                        b64_shifted.push((urlsafe, drop));
                    }
                }
            }
            b64_shifted.sort();
            b64_shifted.dedup();
        }
        prepared.push(PreparedSecret {
            raw: secret.to_string(),
            json_inner,
            forms,
            b64_shifted,
        });
    }
    Some(prepared)
}

/// Replace every occurrence of each secret value with `[redacted]`.
/// Applied to provider error bodies and any text that could echo a key.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut budget = ScanBudget::for_bytes(text.len());
    match prepare_secrets(secrets, &mut budget) {
        Some(prepared) => redact_prepared(text, &prepared, &mut budget),
        None => "[redacted]".to_string(),
    }
}

fn redact_prepared(text: &str, secrets: &[PreparedSecret], budget: &mut ScanBudget) -> String {
    // Output amplification cap: a tiny secret densely repeated
    // must not expand an 8 MiB response many-fold; fail safe to a
    // single redaction marker instead.
    let cap = text.len().saturating_mul(2).saturating_add(1024);
    let mut out = text.to_string();
    for secret in secrets {
        if !budget.charge((out.len() as u64).saturating_mul(3)) {
            return "[redacted]".to_string();
        }
        for form in std::iter::once(&secret.raw)
            .chain(secret.json_inner.iter())
            .chain(secret.forms.iter())
        {
            let occurrences = out.matches(form.as_str()).count();
            if occurrences > 0 {
                if !budget.charge(out.len() as u64) {
                    return "[redacted]".to_string();
                }
                let projected = out
                    .len()
                    .saturating_add(occurrences.saturating_mul("[redacted]".len()))
                    .saturating_sub(occurrences.saturating_mul(form.len()));
                if projected > cap {
                    return "[redacted]".to_string();
                }
                out = out.replace(form.as_str(), "[redacted]");
            }
        }
        out = percent_redact(&out, secret, budget, cap);
        if out == "[redacted]" {
            return out;
        }
        out = apply_span_redact(&out, cap, |on_span| {
            b64_shift_scan(&out, secret, budget, on_span)
        });
        if out == "[redacted]" {
            return out;
        }
    }
    out
}

/// If an HTML entity at `pos` spells byte `want`, return the end
/// offset. Numeric decimal/hex (semicolon optional, as browsers
/// accept) and named punctuation entities (semicolon required).
fn html_entity_at(text: &[u8], pos: usize, want: u8) -> Option<usize> {
    if text.get(pos) != Some(&b'&') {
        return None;
    }
    if text.get(pos + 1) == Some(&b'#') {
        let mut i = pos + 2;
        let radix = if matches!(text.get(i), Some(b'x') | Some(b'X')) {
            i += 1;
            16
        } else {
            10
        };
        let start = i;
        let mut value: u32 = 0;
        while i < text.len() && i - start < 10 {
            let digit = (text[i] as char).to_digit(radix)?;
            // A non-digit ends the entity; only fail outright when
            // no digit was seen at all.
            value = value.saturating_mul(radix).saturating_add(digit);
            i += 1;
            if i < text.len() && (text[i] as char).to_digit(radix).is_none() {
                break;
            }
        }
        if i == start || value != want as u32 {
            return None;
        }
        if text.get(i) == Some(&b';') {
            i += 1;
        }
        return Some(i);
    }
    let mut i = pos + 1;
    while i < text.len() && text[i].is_ascii_alphabetic() && i - pos <= 10 {
        i += 1;
    }
    if i == pos + 1 || text.get(i) != Some(&b';') {
        return None;
    }
    let name = std::str::from_utf8(&text[pos + 1..i]).ok()?;
    let byte = match name {
        "amp" => b'&',
        "lt" => b'<',
        "gt" => b'>',
        "quot" => b'"',
        "apos" => b'\'',
        "sol" => b'/',
        "bsol" => b'\\',
        "plus" => b'+',
        "equals" => b'=',
        "hyphen" | "dash" => b'-',
        "period" => b'.',
        "colon" => b':',
        "semi" => b';',
        "comma" => b',',
        "lpar" => b'(',
        "rpar" => b')',
        "lsqb" => b'[',
        "rsqb" => b']',
        "lcub" => b'{',
        "rcub" => b'}',
        "num" => b'#',
        "dollar" => b'$',
        "percnt" => b'%',
        "ast" => b'*',
        "commat" => b'@',
        "excl" => b'!',
        "quest" => b'?',
        "grave" => b'`',
        "hat" => b'^',
        "lowbar" => b'_',
        "verbar" => b'|',
        "tilde" => b'~',
        _ => return None,
    };
    (byte == want).then_some(i + 1)
}

/// Value of the two hex digits at `at`, arithmetic only: this is
/// the matcher's hottest check and must stay cheap on near-miss
/// text (long runs of hex-digit characters).
fn hex_pair_value(text: &[u8], at: usize) -> Option<u8> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    Some(digit(*text.get(at)?)? * 16 + digit(*text.get(at + 1)?)?)
}

/// Percent-encoded secret matching (M8): find spans of `text` that
/// encode `secret` with any mix of literal bytes and `%XX` escapes
/// (either hex case), starting at ANY offset. Decoding the whole
/// surrounding text first is wrong: a literal `%` (plus following
/// hex digits) immediately before an independently encoded secret
/// would be consumed as a different escape and the secret missed.
/// Spans are streamed to the caller, never retained: no per-byte
/// or per-match table is built, so an 8 MiB provider response
/// cannot amplify into hundreds of MiB of decoder state.
fn percent_match_at(
    text: &[u8],
    needle: &[u8],
    start: usize,
    budget: &mut ScanBudget,
) -> Option<Option<usize>> {
    // Returns Some(Some(end)) on match, Some(None) on no match,
    // None on budget exhaustion. Iterative (explicit stack), so a
    // very long secret cannot overflow the call stack. Several
    // encodings can spell the same byte (literal, percent layers,
    // HTML entity, hex pair), so branching can re-reach the same
    // (offset, needle index) state many times. A dead-state set
    // bounds that, but hashing every state would tax the common
    // single-path walk (a long near-miss needle) heavily, so the
    // set is enabled only once pops prove branching is actually
    // happening; states explored before that are re-visited at
    // most once more. Every visit is charged to the shared
    // budget, with extra charge while hashing.
    let mut dead: Option<std::collections::HashSet<(usize, usize)>> = None;
    let mut pops: usize = 0;
    let branch_threshold = 8 * (needle.len() + 16);
    let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
    while let Some((pos, idx)) = stack.pop() {
        if idx == needle.len() {
            return Some(Some(pos));
        }
        pops += 1;
        if dead.is_none() && pops > branch_threshold {
            dead = Some(std::collections::HashSet::new());
        }
        // Each pop checks every encoding branch; charge for that
        // work so the budget bounds real CPU, not just states.
        if !budget.charge(if dead.is_some() { 6 } else { 3 }) {
            return None;
        }
        if let Some(set) = &mut dead {
            if !set.insert((pos, idx)) {
                continue;
            }
        }
        let want = needle[idx];
        let literal = pos < text.len() && text[pos] == want;
        if literal {
            stack.push((pos + 1, idx + 1));
        }
        if pos + 2 < text.len() && text[pos] == b'%' {
            if hex_pair_value(text, pos + 1) == Some(want) {
                stack.push((pos + 3, idx + 1));
            }
            // Layered percent-encoding: byte b as %XX, then each
            // extra layer encodes '%' again, giving "%25XX"
            // (double), "%2525XX" (triple), "%252525XX"
            // (quadruple). Either hex case, mixed freely with
            // literal/single-encoded bytes.
            for layers in 1..=3usize {
                let hex_at = pos + 1 + 2 * layers;
                if hex_at + 1 >= text.len() {
                    continue;
                }
                if !(0..layers).all(|k| &text[pos + 1 + 2 * k..pos + 3 + 2 * k] == b"25") {
                    continue;
                }
                if !budget.charge(1) {
                    return None;
                }
                if hex_pair_value(text, hex_at) == Some(want) {
                    stack.push((hex_at + 2, idx + 1));
                }
            }
        }
        // HTML entities: decimal "&#115;", hex "&#x73;", and the
        // named punctuation forms ("&sol;" and friends), mixed
        // freely with literal bytes.
        if pos < text.len() && text[pos] == b'&' {
            if !budget.charge(1) {
                return None;
            }
            if let Some(end) = html_entity_at(text, pos, want) {
                stack.push((end, idx + 1));
            }
        }
        // Hex byte pairs, optionally 0x-prefixed and optionally
        // followed by one separator: "73", "73:6b", "73 6b",
        // "0x73,0x6b" all spell the same bytes as the plain hex
        // form. The separator is consumed only as its own branch,
        // so a trailing separator after the last byte is kept.
        // Fast path: when the literal byte matched, a plain hex
        // pair at the same offset can also spell it only for
        // want == b'3' ("33"), so the pair check is skipped on
        // the common near-miss walk.
        let pair_starts: [Option<usize>; 2] = [
            if !literal || want == b'3' {
                Some(pos)
            } else {
                None
            },
            if pos + 1 < text.len()
                && text[pos] == b'0'
                && (text[pos + 1] == b'x' || text[pos + 1] == b'X')
            {
                Some(pos + 2)
            } else {
                None
            },
        ];
        for pair_at in pair_starts.into_iter().flatten() {
            if pair_at + 1 < text.len() && hex_pair_value(text, pair_at) == Some(want) {
                if pair_at + 2 < text.len()
                    && matches!(
                        text[pair_at + 2],
                        b':' | b' ' | b'-' | b'_' | b'.' | b',' | b'|' | b'/' | b'\\'
                    )
                {
                    stack.push((pair_at + 3, idx + 1));
                }
                stack.push((pair_at + 2, idx + 1));
            }
        }
        // JSON escapes in raw (unparsed) text: \u00XX for an ASCII
        // byte, and backslash escapes (\/, \", \\, \n, ...).
        if pos + 5 < text.len()
            && text[pos] == b'\\'
            && text[pos + 1] == b'u'
            && text[pos + 2..pos + 6].iter().all(|b| b.is_ascii_hexdigit())
        {
            let hex = std::str::from_utf8(&text[pos + 2..pos + 6]).unwrap_or("0");
            if u16::from_str_radix(hex, 16).ok() == Some(want as u16) {
                stack.push((pos + 6, idx + 1));
            }
        }
        if pos + 1 < text.len() && text[pos] == b'\\' {
            let escaped = match text[pos + 1] {
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                b'b' => Some(0x08),
                b'f' => Some(0x0c),
                other => Some(other),
            };
            if escaped == Some(want) {
                stack.push((pos + 2, idx + 1));
            }
        }
    }
    Some(None)
}

/// Stream percent-encoded match spans to `on_span` (return false
/// to stop early, e.g. detection short-circuit). Err(()) on
/// shared-budget exhaustion.
fn percent_scan(
    text: &str,
    secret: &PreparedSecret,
    budget: &mut ScanBudget,
    on_span: &mut dyn FnMut(usize, usize) -> bool,
) -> Result<(), ()> {
    let bytes = text.as_bytes();
    let needle = secret.raw.as_bytes();
    if needle.is_empty() || bytes.is_empty() {
        return Ok(());
    }
    let mut i = 0usize;
    while i < bytes.len() {
        // Every candidate offset examined is charged.
        if !budget.charge(1) {
            return Err(());
        }
        // Candidate starts: the literal first byte, or an encoding
        // introducer ('%', '&', '\\'), or a hex pair (plain or
        // 0x-prefixed) spelling the first byte. The matcher itself
        // rejects introducers that do not decode to the needle.
        let hex_pair_at = |at: usize| hex_pair_value(bytes, at) == Some(needle[0]);
        let candidate = bytes[i] == needle[0]
            || matches!(bytes[i], b'\\' | b'%' | b'&')
            || hex_pair_at(i)
            || (bytes[i] == b'0'
                && i + 1 < bytes.len()
                && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
                && hex_pair_at(i + 2));
        if candidate {
            match percent_match_at(bytes, needle, i, budget) {
                Some(Some(end)) => {
                    if !on_span(i, end) {
                        return Ok(());
                    }
                    i = end.max(i + 1);
                    continue;
                }
                Some(None) => {}
                None => return Err(()),
            }
        }
        i += 1;
    }
    Ok(())
}

/// Stream shifted-alignment base64 spans (see PreparedSecret):
/// each deterministic suffix occurrence, extended backwards over
/// the mixed prefix characters and forwards over '=' padding, so
/// no character encoding secret bits survives redaction.
fn b64_shift_scan(
    text: &str,
    secret: &PreparedSecret,
    budget: &mut ScanBudget,
    on_span: &mut dyn FnMut(usize, usize) -> bool,
) -> Result<(), ()> {
    let bytes = text.as_bytes();
    // Variants are scanned one at a time, so spans are collected
    // and sorted before streaming: redaction consumes spans in
    // ascending order and must never skip an earlier occurrence
    // of a later variant. Occurrences are budget-charged and each
    // suffix is at least 10 chars, bounding the span count.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (suffix, back) in &secret.b64_shifted {
        if !budget.charge(text.len() as u64) {
            return Err(());
        }
        for (at, _) in text.match_indices(suffix.as_str()) {
            if !budget.charge(16) {
                return Err(());
            }
            let mut start = at;
            while start > 0
                && at - start < *back
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[start - 1], b'+' | b'/' | b'-' | b'_'))
            {
                start -= 1;
            }
            let mut end = at + suffix.len();
            while end < bytes.len() && end - (at + suffix.len()) < 2 && bytes[end] == b'=' {
                end += 1;
            }
            spans.push((start, end));
        }
    }
    spans.sort_unstable();
    let mut covered_until = 0usize;
    for (start, end) in spans {
        if end <= covered_until {
            continue;
        }
        let emit_from = start.max(covered_until);
        covered_until = end;
        if !on_span(emit_from, end) {
            return Ok(());
        }
    }
    Ok(())
}

fn percent_redact(
    text: &str,
    secret: &PreparedSecret,
    budget: &mut ScanBudget,
    cap: usize,
) -> String {
    apply_span_redact(text, cap, |on_span| {
        percent_scan(text, secret, budget, on_span)
    })
}

fn apply_span_redact(
    text: &str,
    cap: usize,
    scan: impl FnOnce(&mut dyn FnMut(usize, usize) -> bool) -> Result<(), ()>,
) -> String {
    // Streaming output: spans are consumed as found, retained
    // state is the output itself, capped against amplification.
    // Spans must arrive in ascending order; a span starting before
    // the cursor (overlap from a later suffix variant) is skipped,
    // which is safe only because the earlier span already covered
    // the secret bytes it encodes.
    let mut out = String::with_capacity(text.len().min(cap));
    let mut cursor = 0usize;
    let mut overflow = false;
    let result = scan(&mut |start, end| {
        if start >= cursor {
            out.push_str(&text[cursor..start]);
            out.push_str("[redacted]");
            cursor = end;
            if out.len() > cap {
                overflow = true;
                return false;
            }
        }
        true
    });
    if result.is_err() || overflow {
        return "[redacted]".to_string();
    }
    out.push_str(&text[cursor..]);
    if out.len() > cap {
        return "[redacted]".to_string();
    }
    out
}

/// True when text contains the secret literally, JSON-escaped, or
/// percent-encoded in any mix at any offset (M8). Budget exhaustion
/// fails closed (treated as present).
pub fn text_contains_secret_forms(text: &str, secret: &str) -> bool {
    let mut budget = ScanBudget::for_bytes(text.len());
    match prepare_secrets(&[secret], &mut budget) {
        Some(prepared) => match prepared.first() {
            Some(one) => text_contains_prepared(text, one, &mut budget),
            None => false,
        },
        None => true,
    }
}

fn text_contains_prepared(text: &str, secret: &PreparedSecret, budget: &mut ScanBudget) -> bool {
    if !budget.charge((text.len() as u64).saturating_mul(3)) {
        return true;
    }
    if text.contains(&secret.raw) {
        return true;
    }
    if let Some(inner) = &secret.json_inner {
        if text.contains(inner.as_str()) {
            return true;
        }
    }
    for form in &secret.forms {
        if text.contains(form.as_str()) {
            return true;
        }
    }
    let mut found = false;
    match percent_scan(text, secret, budget, &mut |_, _| {
        found = true;
        false // short-circuit on first match
    }) {
        Ok(()) => {}
        Err(()) => return true,
    }
    if found {
        return true;
    }
    match b64_shift_scan(text, secret, budget, &mut |_, _| {
        found = true;
        false
    }) {
        Ok(()) => found,
        Err(()) => true,
    }
}

fn value_string_bytes(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(text) => text.len(),
        serde_json::Value::Array(items) => items.iter().map(value_string_bytes).sum::<usize>(),
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(key, item)| key.len() + value_string_bytes(item))
            .sum::<usize>(),
        _ => 0,
    }
}

/// True when `value` contains `secret` in any string key or value,
/// recursively. Used to REFUSE tool calls echoing a credential
/// instead of redacting (and thereby altering) executable arguments.
/// One shared work budget covers the whole value.
pub fn value_contains_secret(value: &serde_json::Value, secret: &str) -> bool {
    let mut budget = ScanBudget::for_bytes(value_string_bytes(value));
    match prepare_secrets(&[secret], &mut budget) {
        Some(prepared) => match prepared.first() {
            Some(one) => {
                if value_contains_prepared(value, one, &mut budget) {
                    return true;
                }
                // Split-secret exfiltration: the credential cut
                // across sibling strings reconstructs by simple
                // concatenation in document order.
                let mut joined = String::new();
                collect_value_strings(value, &mut joined, false);
                if text_contains_prepared(&joined, one, &mut budget) {
                    return true;
                }
                let mut joined = String::new();
                collect_value_strings(value, &mut joined, true);
                text_contains_prepared(&joined, one, &mut budget)
            }
            None => false,
        },
        None => true,
    }
}

fn collect_value_strings(value: &serde_json::Value, out: &mut String, include_keys: bool) {
    match value {
        serde_json::Value::String(text) => out.push_str(text),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_value_strings(item, out, include_keys);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                if include_keys {
                    out.push_str(key);
                }
                collect_value_strings(item, out, include_keys);
            }
        }
        _ => {}
    }
}

fn value_contains_prepared(
    value: &serde_json::Value,
    secret: &PreparedSecret,
    budget: &mut ScanBudget,
) -> bool {
    match value {
        serde_json::Value::String(text) => text_contains_prepared(text, secret, budget),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| value_contains_prepared(item, secret, budget)),
        serde_json::Value::Object(map) => map.iter().any(|(key, item)| {
            text_contains_prepared(key, secret, budget)
                || value_contains_prepared(item, secret, budget)
        }),
        _ => false,
    }
}

/// Redact every string key and value of a parsed JSON body (provider
/// error bodies): keys are redacted too, unlike executable tool
/// arguments where any secret presence refuses the call instead.
/// One shared work budget covers the whole body.
pub fn redact_json_value(value: &serde_json::Value, secrets: &[&str]) -> serde_json::Value {
    let mut budget = ScanBudget::for_bytes(value_string_bytes(value));
    match prepare_secrets(secrets, &mut budget) {
        Some(prepared) => redact_json_prepared(value, &prepared, &mut budget),
        None => serde_json::Value::String("[redacted]".to_string()),
    }
}

fn redact_json_prepared(
    value: &serde_json::Value,
    secrets: &[PreparedSecret],
    budget: &mut ScanBudget,
) -> serde_json::Value {
    if budget.exhausted() {
        return serde_json::Value::String("[redacted]".to_string());
    }
    match value {
        serde_json::Value::String(text) => {
            serde_json::Value::String(redact_prepared(text, secrets, budget))
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| redact_json_prepared(item, secrets, budget))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(key, item)| {
                    (
                        redact_prepared(key, secrets, budget),
                        redact_json_prepared(item, secrets, budget),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Parse a USD decimal string exactly into integer micro-USD
/// (no floating point): "0.25" -> 250000, "5" -> 5000000.
pub fn parse_usd_to_micro(text: &str) -> Result<i64, String> {
    let text = text.trim().trim_start_matches('$');
    if text.is_empty() || text.starts_with('-') {
        return Err(format!("invalid USD amount: {text:?}"));
    }
    let (whole, frac) = match text.split_once('.') {
        Some((w, f)) => (w, f),
        None => (text, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err(format!("invalid USD amount: {text:?}"));
    }
    if !whole.chars().all(|c| c.is_ascii_digit())
        || !frac.chars().all(|c| c.is_ascii_digit())
        || frac.len() > 6
    {
        return Err(format!(
            "invalid USD amount: {text:?} (use at most 6 decimal places)"
        ));
    }
    let whole_micro: i64 = if whole.is_empty() {
        0
    } else {
        whole
            .parse::<i64>()
            .map_err(|_| format!("invalid USD amount: {text:?}"))?
            .checked_mul(1_000_000)
            .ok_or_else(|| format!("USD amount too large: {text:?}"))?
    };
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 6 {
        frac_padded.push('0');
    }
    let frac_micro: i64 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded.parse().unwrap_or(0)
    };
    whole_micro
        .checked_add(frac_micro)
        .ok_or_else(|| format!("USD amount too large: {text:?}"))
}

/// The budget invariant in one place: a new reservation fits iff
/// settled + reserved + call_started + unknown + new <= cap.
/// `used` is that four-way sum for the scope.
pub fn reservation_fits(used: i64, add: i64, cap: i64) -> bool {
    if add < 0 || cap < 0 || used < 0 {
        return false;
    }
    match used.checked_add(add) {
        Some(sum) => sum <= cap,
        None => false,
    }
}

/// u64 cap to i64 without wrapping (huge caps clamp, never go negative).
pub fn cap_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

/// Free bytes on the volume holding `path` (nearest existing ancestor),
/// via statvfs. None when it cannot be determined.
pub fn free_bytes(path: &Path) -> Option<u64> {
    let mut probe = path.to_path_buf();
    loop {
        if probe.exists() {
            break;
        }
        if !probe.pop() {
            return None;
        }
    }
    let cpath = std::ffi::CString::new(probe.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: statvfs fills our zeroed struct or returns -1.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
}

// ---------------------------------------------------------------- secrets

/// Read a secret from an env var or a 0600 file. Error messages name the
/// source only, never the value.
pub fn read_secret(env_name: Option<&str>, file: Option<&str>) -> Result<Option<String>, String> {
    if let Some(path) = file {
        let path = Path::new(path);
        let text = read_secret_file(path)?;
        let value = text.trim_end_matches(['\n', '\r']).to_string();
        if value.trim().is_empty() {
            return Err(format!("secret file {} is empty", path.display()));
        }
        return Ok(Some(value));
    }
    if let Some(name) = env_name {
        return match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(v)),
            _ => Err(format!("environment variable {name} is not set")),
        };
    }
    Ok(None)
}

/// Production bound on the descriptor ancestor walk below. A
/// cwd nested deeper than this is refused, never partially
/// validated (M9): exhaustion is a refusal, not success.
#[cfg(unix)]
const MAX_ANCESTOR_WALK_DEPTH: usize = 1024;

/// Walk ancestors above `start` (the held cwd descriptor) with
/// `openat("..")`, requiring every ancestor to be trusted, until
/// the root directory is reached (a directory whose parent is
/// itself). Descriptor-bound and FAILS CLOSED: open/stat errors
/// are refusals, and exhausting `max_depth` before reaching the
/// root is a refusal — the unvisited ancestors above the bound
/// were never validated, so proceeding would silently skip the
/// check. `max_depth` is a parameter only so tests can exercise
/// exhaustion without building a thousand-deep tree; production
/// always passes [`MAX_ANCESTOR_WALK_DEPTH`].
#[cfg(unix)]
fn validate_ancestor_chain(
    start: std::os::unix::io::OwnedFd,
    secret_path: &Path,
    max_depth: usize,
) -> Result<(), String> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    let mut ancestor = start;
    for _ in 0..max_depth {
        let dotdot = std::ffi::CString::new("..").expect("static");
        // SAFETY: openat("..") from the held directory fd.
        let parent_fd = unsafe {
            libc::openat(
                ancestor.as_raw_fd(),
                dotdot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if parent_fd < 0 {
            return Err(format!(
                "secret file {}: cannot open ancestor directory \
                 to validate it ({}); refusing",
                secret_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fresh owned descriptor.
        let parent = unsafe { OwnedFd::from_raw_fd(parent_fd) };
        let mut pstat: libc::stat = unsafe { std::mem::zeroed() };
        let mut astat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat on held directory fds.
        if unsafe { libc::fstat(parent.as_raw_fd(), &mut pstat) } != 0
            || unsafe { libc::fstat(ancestor.as_raw_fd(), &mut astat) } != 0
        {
            return Err(format!(
                "secret file {}: cannot stat ancestor directory \
                 ({}); refusing",
                secret_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        check_trusted_ancestor(Path::new(".."), pstat.st_mode as u32, pstat.st_uid as u32)
            .map_err(|e| format!("secret file {}: {e}", secret_path.display()))?;
        if pstat.st_dev == astat.st_dev && pstat.st_ino == astat.st_ino {
            return Ok(()); // reached the root directory
        }
        ancestor = parent;
    }
    Err(format!(
        "secret file {}: ancestor chain deeper than {max_depth} \
         directories and the root was not reached; refusing rather \
         than opening with unvalidated ancestors",
        secret_path.display()
    ))
}

/// Open a secret file exactly once with O_NOFOLLOW, validate type,
/// ownership, and mode on the opened descriptor (no check-then-open
/// pathname race), and read a bounded amount from that descriptor.
fn read_secret_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    // Fd-relative traversal: every ancestor component is opened
    // O_NOFOLLOW|O_DIRECTORY from the previous directory fd, so no
    // ancestor can be swapped for a symlink between check and open
    // (the previous pathname checks raced). The final component is
    // opened O_NOFOLLOW|O_NONBLOCK from its parent fd.
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
        // Parent traversal is refused outright: a reparented
        // intermediate directory could redirect `..` (M9).
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "secret file {} contains a parent-directory component; \
                 refusing (use a direct path)",
                path.display()
            ));
        }
        let components: Vec<std::ffi::OsString> = path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(name) => Some(name.to_os_string()),
                _ => None,
            })
            .collect();
        if components.is_empty() {
            return Err(format!(
                "secret file {} does not name a file",
                path.display()
            ));
        }
        let start = if path.is_absolute() { "/" } else { "." };
        let cstart = std::ffi::CString::new(start).expect("static");
        // SAFETY: open of "/" or "." as a directory.
        let start_fd = unsafe {
            libc::open(
                cstart.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if start_fd < 0 {
            return Err(format!(
                "cannot open secret file {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fresh owned descriptor.
        let mut dir = unsafe { OwnedFd::from_raw_fd(start_fd) };
        // The starting directory itself (cwd for a relative path)
        // must be trusted (M9): an attacker-owned or writable
        // non-sticky cwd lets another user rename an operator-owned
        // 0600 file onto the configured secret name.
        {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: fstat on the held directory fd.
            if unsafe { libc::fstat(dir.as_raw_fd(), &mut stat) } != 0 {
                return Err(format!(
                    "cannot stat secret file starting directory for {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            check_trusted_ancestor(Path::new(start), stat.st_mode as u32, stat.st_uid as u32)
                .map_err(|e| format!("secret file {}: {e}", path.display()))?;
            // Ancestors above cwd are part of the chain for a
            // relative secret path (M9): each must be trusted.
            // Validation is descriptor-bound and FAILS CLOSED:
            // current_dir/metadata errors are refusals, never
            // silently skipped, and ancestry is walked with
            // openat("..") from the held cwd descriptor so the
            // checked directories are the actual ancestors, not
            // pathname observations that can diverge.
            if !path.is_absolute() {
                std::env::current_dir().map_err(|e| {
                    format!(
                        "secret file {}: cannot determine current directory \
                         to validate its ancestors ({e}); refusing",
                        path.display()
                    )
                })?;
                let ancestor = dir
                    .try_clone()
                    .map_err(|e| format!("secret file {}: {e}", path.display()))?;
                // Depth exhaustion before the root is a refusal,
                // never a silent pass (M9).
                validate_ancestor_chain(ancestor, path, MAX_ANCESTOR_WALK_DEPTH)?;
            }
        }
        let mut opened: Option<std::fs::File> = None;
        for (i, comp) in components.iter().enumerate() {
            let last = i + 1 == components.len();
            let cname = std::ffi::CString::new(comp.as_bytes())
                .map_err(|_| format!("secret file {} contains a NUL byte", path.display()))?;
            let flags = if last {
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
            } else {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
            };
            // SAFETY: openat from the held parent fd; O_NOFOLLOW
            // refuses a symlink at this component.
            let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
            if fd < 0 {
                return Err(format!(
                    "cannot open secret file {} (symlinked ancestors and                      symlinked secret files are refused): {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            if last {
                // SAFETY: fresh owned descriptor.
                opened = Some(unsafe { std::fs::File::from_raw_fd(fd) });
            } else {
                // SAFETY: fresh owned descriptor.
                dir = unsafe { OwnedFd::from_raw_fd(fd) };
                // Every intermediate ancestor must be trusted
                // (M9): sticky writable owned by another user is
                // refused, because that owner can rename entries.
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: fstat on the held directory fd.
                if unsafe { libc::fstat(dir.as_raw_fd(), &mut stat) } != 0 {
                    return Err(format!(
                        "cannot stat secret file ancestor of {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                check_trusted_ancestor(Path::new(comp), stat.st_mode as u32, stat.st_uid as u32)
                    .map_err(|e| format!("secret file {}: {e}", path.display()))?;
            }
        }
        opened.expect("non-empty components")
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("cannot open secret file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat secret file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "secret file {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != current_uid() {
            return Err(format!(
                "secret file {} is owned by uid {}, not the current user; refusing",
                path.display(),
                meta.uid()
            ));
        }
        if meta.nlink() > 1 {
            return Err(format!(
                "secret file {} has link count {} > 1; refusing",
                path.display(),
                meta.nlink()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "secret file {} has mode {mode:03o}; it must be 0600",
                path.display()
            ));
        }
    }
    let mut text = String::new();
    std::io::Read::by_ref(&mut file)
        .take(65_536)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read secret file {}: {e}", path.display()))?;
    Ok(text)
}

pub fn agent_api_key(agent: &Agent) -> Result<String, String> {
    read_secret(agent.api_key_env.as_deref(), agent.api_key_file.as_deref())?
        .ok_or_else(|| "no api_key_env or api_key_file configured".to_string())
}

/// Every configured secret value: all agents' API
/// keys, not just the active agent's, plus the audit key.
/// Tool results are fed to whichever agent runs next, so a file
/// containing another agent's key must be redacted too.
/// Unreadable secret sources are skipped here (the owning
/// agent's own call fails closed on them separately).
pub fn configured_secrets(config: &Config, audit_key_value: Option<&[u8]>) -> Vec<String> {
    let mut secrets: Vec<String> = Vec::new();
    for agent in &config.agents {
        if agent.api_key_env.is_some() || agent.api_key_file.is_some() {
            if let Ok(Some(value)) =
                read_secret(agent.api_key_env.as_deref(), agent.api_key_file.as_deref())
            {
                let value = value.trim().to_string();
                if !value.is_empty() && !secrets.contains(&value) {
                    secrets.push(value);
                }
            }
        }
    }
    // The audit key is part of the set even when the caller did
    // not pass one: load it from the config so no call site can
    // accidentally redact provider/tool/audit content with a list
    // that is missing it. An unreadable audit key is skipped here
    // like other unreadable sources; the audit path itself fails
    // closed on it separately.
    let loaded_audit_key;
    let audit_key_value = match audit_key_value {
        Some(key) => Some(key),
        None => {
            loaded_audit_key = audit_key(config).ok().flatten();
            loaded_audit_key.as_deref()
        }
    };
    if let Some(key) = audit_key_value {
        let value = String::from_utf8_lossy(key).trim().to_string();
        if !value.is_empty() && !secrets.contains(&value) {
            secrets.push(value);
        }
    }
    // Proxy credentials: every textual form, from every
    // opted-in source, so an echoed proxy password is redacted
    // from tool results, audit text, and previews too.
    for secret in proxy_secrets_from_config(config) {
        if !secret.is_empty() && !secrets.contains(&secret) {
            secrets.push(secret);
        }
    }
    secrets
}

/// Redact every configured secret from `text`.
pub fn redact_configured_secrets(config: &Config, audit_key: Option<&[u8]>, text: &str) -> String {
    let secrets = configured_secrets(config, audit_key);
    let refs: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
    redact_secrets(text, &refs)
}

/// Human-readable secret source for status: names only, never values.
pub fn agent_secret_status(agent: &Agent) -> String {
    if agent.provider != "openai" {
        return "not needed (mock)".to_string();
    }
    if let Some(file) = &agent.api_key_file {
        let present = Path::new(file).exists();
        return format!(
            "api_key_file {file} ({})",
            if present { "present" } else { "missing" }
        );
    }
    if let Some(env_name) = &agent.api_key_env {
        let present = std::env::var(env_name)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        return format!(
            "api_key_env {env_name} ({})",
            if present { "present" } else { "missing" }
        );
    }
    "not configured".to_string()
}

/// Audit HMAC key: configured env/file wins; else `KANCIL_AUDIT_KEY` env
/// when set; else None and the chain is plain SHA-256.
pub fn audit_key(config: &Config) -> Result<Option<Vec<u8>>, String> {
    if config.team.audit_key_env.is_some() || config.team.audit_key_file.is_some() {
        let value = read_secret(
            config.team.audit_key_env.as_deref(),
            config.team.audit_key_file.as_deref(),
        )?
        .ok_or_else(|| "audit key configured but not available".to_string())?;
        return Ok(Some(value.into_bytes()));
    }
    match std::env::var("KANCIL_AUDIT_KEY") {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v.into_bytes())),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------- hash

/// SHA-256 (FIPS 180-4), implemented here to avoid another dependency.
/// Incremental so large files are hashed streaming, never whole-file.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total_len again: feed
        // through the buffer directly.
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.h, &block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Streaming SHA-256 of a file: (hex digest, byte count).
pub fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        total,
    ))
}

pub fn sha256_hex(data: &[u8]) -> String {
    sha256_bytes(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// HMAC-SHA256 (RFC 2104) over our SHA-256.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    sha256_hex(&outer)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Wall clock with a persisted high-water mark: approval expiry is
/// judged against max(now, highest time ever recorded), so a clock
/// rollback (NTP step, VM snapshot restore) cannot resurrect an
/// expired approval. The mark is bumped in `recover`.
fn effective_now(conn: &Connection) -> i64 {
    let now = now_unix() as i64;
    let high: i64 = conn
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key='clock_high_water'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    now.max(high)
}

fn bump_clock_high_water(tx: &Transaction) {
    let _ = tx.execute(
        "INSERT INTO meta(key,value) VALUES('clock_high_water',?1)          ON CONFLICT(key) DO UPDATE SET value=MAX(CAST(value AS INTEGER),?1)",
        params![now_unix() as i64],
    );
}

/// Strip terminal control characters (escape sequences etc.) from
/// untrusted text before it reaches the operator terminal. Newlines
/// and tabs survive; everything else control becomes U+FFFD.
pub fn sanitize_terminal(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' || c == '\t' || !c.is_control() {
                c
            } else {
                '\u{fffd}'
            }
        })
        .collect()
}

/// Collapse whitespace and truncate to `max_chars` characters.
/// Control characters are stripped first (terminal safety).
pub fn summarize(text: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal(text);
    let collapsed: String = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let mut out: String = collapsed.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

/// Local calendar date (YYYY-MM-DD) for the per-day budget guard.
pub fn local_date_string() -> String {
    // SAFETY: localtime_r writes into our zeroed tm struct; null check after.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return format!(
                "{:04}-{:02}-{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday
            );
        }
    }
    civil_date_string((now_unix() / 86_400) as i64)
}

/// Civil date (YYYY-MM-DD) for days since 1970-01-01 (UTC fallback).
pub fn civil_date_string(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Runner lease: liveness is proven by the runner flock
/// plus a heartbeat lease row, never by PID. PIDs are recorded for
/// operator information only; a reused PID (or PID 1 in a fresh
/// container) must never decide whether work is alive or dead.
pub const RUNNER_LEASE_SECS: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseState {
    Live,
    Expired,
    /// No lease row (legacy claim, or clean-exit cleanup). Only
    /// the runner flock can prove this owner is gone.
    Missing,
}

fn runner_lease_state(conn: &Connection, claim_runner: &str) -> Result<LeaseState, String> {
    if claim_runner.is_empty() {
        return Ok(LeaseState::Missing);
    }
    let expiry: Option<Option<i64>> = conn
        .query_row(
            "SELECT lease_expires_ts FROM runners WHERE runner_id=?1",
            params![claim_runner],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("runner lease lookup failed: {e}"))?;
    Ok(match expiry {
        Some(Some(ts)) if ts <= now_unix() as i64 => LeaseState::Expired,
        Some(_) => LeaseState::Live,
        None => LeaseState::Missing,
    })
}

/// Owner provably gone: an expired lease, or a
/// missing lease while we hold the runner flock. A LIVE lease is
/// never overridden by the flock — the flock has one holder, but
/// concurrent runners legitimately run without it.
fn owner_provably_dead(state: LeaseState, lock_held: bool) -> bool {
    state == LeaseState::Expired || (state == LeaseState::Missing && lock_held)
}

// ---------------------------------------------------------------- jobs/keys

/// One unit of work: either a CLI task that pipelines through all agents,
/// or a config task assigned to one agent.
#[derive(Debug, Clone)]
pub enum Job {
    Pipeline {
        id: String,
        prompt: String,
        dangerous: bool,
    },
    Assigned {
        task: TaskCfg,
    },
}

impl Job {
    pub fn id(&self) -> &str {
        match self {
            Job::Pipeline { id, .. } => id,
            Job::Assigned { task } => &task.id,
        }
    }
    pub fn prompt(&self) -> &str {
        match self {
            Job::Pipeline { prompt, .. } => prompt,
            Job::Assigned { task } => &task.prompt,
        }
    }
    pub fn flagged_dangerous(&self) -> bool {
        match self {
            Job::Pipeline { dangerous, .. } => *dangerous,
            Job::Assigned { task } => task.dangerous,
        }
    }
    fn task_token_limit(&self) -> Option<u64> {
        match self {
            Job::Pipeline { .. } => None,
            Job::Assigned { task } => task.max_tokens,
        }
    }
}

/// Normalized effective provider endpoint of one agent for
/// approval binding: scheme, host, port, and destination path
/// exactly as the HTTP client will use them (default ports made
/// explicit, host lowercased, trailing slashes dropped). An
/// approval granted for one endpoint must never authorize a
/// request to another. Unparseable values bind as their raw text
/// so distinct broken values still produce distinct fingerprints
/// (validation refuses them before any call anyway).
fn endpoint_identity(agent: &Agent) -> String {
    let Some(base) = agent.base_url.as_deref() else {
        return "none".to_string();
    };
    let base = base.trim();
    if base.is_empty() {
        return "none".to_string();
    }
    match parse_target_endpoint(agent) {
        Ok(target) => {
            let rest = base.split("://").nth(1).unwrap_or("");
            let path = match rest.find('/') {
                Some(idx) => rest[idx..].trim_end_matches('/'),
                None => "",
            };
            let path = if path.is_empty() { "/" } else { path };
            format!(
                "{}://{}:{}{}",
                target.scheme,
                normalize_host(&target.host),
                target.port,
                path
            )
        }
        Err(_) => format!("raw:{base}"),
    }
}

/// Approval fingerprint for a job: team + mode + involved agents
/// (name/provider/model/role/tools/limit/endpoint) + effective
/// security policy (file-write approval, tool size bounds) +
/// workspace + exact task text. This is the action hash approvals
/// bind to: changing the prompt, a model, a role, the provider
/// endpoint, or the write-approval policy changes it, so an
/// approval granted under one policy or for one endpoint can
/// never be consumed under a weaker one or sent elsewhere. It is
/// deliberately NOT the execution identity (see
/// `execution_key`): mutable policy must not hide unresolved
/// work or split per-task accounting. The v4 material adds the
/// endpoint, so approvals recorded under v3 simply never match
/// and a fresh approval is required after upgrade.
pub fn job_key(config: &Config, job: &Job) -> String {
    let (mode, agents): (&str, Vec<&Agent>) = match job {
        Job::Pipeline { .. } => ("pipeline", config.agents.iter().collect()),
        Job::Assigned { task } => ("assigned", config.agent(&task.agent).into_iter().collect()),
    };
    let agent_part = agents
        .iter()
        .map(|a| {
            format!(
                "{}/{}/{}/role={}/tools={}/limit={}/endpoint={}",
                a.name,
                a.provider,
                a.display_model(),
                &sha256_hex(a.role.as_bytes())[..12],
                a.tools.join("+"),
                a.token_limit(),
                endpoint_identity(a)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let material = format!(
        "kancil-job-v4\nteam={}\nmode={mode}\ntask={}\nworkspace={}\nagents={agent_part}\n\
         policy=file_write_requires_approval:{};delete_requires_approval:true;\
         max_read_bytes:{};max_write_bytes:{}\nprompt={}",
        config.team.name,
        job.id(),
        workspace_identity(config),
        config.team.file_write_requires_approval,
        config.tools.file.max_read_bytes(),
        config.tools.file.max_write_bytes(),
        job.prompt()
    );
    sha256_hex(material.as_bytes())
}

/// Stable execution identity of a job: team + mode + task id +
/// workspace + exact prompt (no agent names/order). Role, tools, limits,
/// provider/model, and approval policy are deliberately excluded:
/// changing any of them must never make an unknown charge, an
/// unreconciled mutating tool effect, a completed task, a
/// cancellation, or per-task budget accounting disappear under a
/// fresh key. Stored in the `job_key` columns of tasks/steps/
/// reservations/tool_intents/cancelled_tasks.
pub fn execution_key(config: &Config, job: &Job) -> String {
    // Agent names/order are excluded too: renaming, adding, or
    // reordering agents must not hide the same logical task's
    // unknown work or split its accounting (N2). The approval
    // fingerprint still binds the full agent configuration.
    let mode = match job {
        Job::Pipeline { .. } => "pipeline",
        Job::Assigned { .. } => "assigned",
    };
    let material = format!(
        "kancil-exec-v2\nteam={}\nmode={mode}\ntask={}\nworkspace={}\nprompt={}",
        config.team.name,
        job.id(),
        workspace_identity(config),
        job.prompt()
    );
    sha256_hex(material.as_bytes())
}

/// CLI task identity derived from the prompt itself:
/// `kancil run "B" "A"` and `kancil run "A" "B"` give prompt A the
/// same id, so an unknown/completed/cancelled hold recorded for A
/// can never be bypassed by reordering arguments or shifting
/// `--file` lines. `occurrence` (0-based) distinguishes the same
/// prompt deliberately listed more than once in one invocation.
pub fn cli_task_id(prompt: &str, occurrence: usize) -> String {
    let hash = sha256_hex(prompt.as_bytes());
    if occurrence == 0 {
        format!("task-{}", &hash[..12])
    } else {
        format!("task-{}-{}", &hash[..12], occurrence + 1)
    }
}

/// Stable identity of the configured workspace for approval binding:
/// canonical path when it exists, else the absolute normalized path.
/// An approval for one workspace can never match another.
pub fn workspace_identity(config: &Config) -> String {
    let workspace = config.workspace_path();
    if let Ok(canonical) = workspace.canonicalize() {
        return canonical.display().to_string();
    }
    let abs = if workspace.is_absolute() {
        workspace
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(workspace)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized.display().to_string()
}

/// Rename-stable identity of one agent for step/intent keys:
/// provider/model/role/tools, never the display name. Renaming an
/// agent must not change its step key and hide unknown work (N2);
/// reordering agents with different roles still changes identity.
pub fn agent_identity(agent: &Agent) -> String {
    sha256_hex(
        format!(
            "kancil-agent-v1\n{}/{}/role={}/tools={}",
            agent.provider,
            agent.display_model(),
            &sha256_hex(agent.role.as_bytes())[..16],
            agent.tools.join("+")
        )
        .as_bytes(),
    )
}

/// Key for one agent step inside a job, for crash resume. The
/// agent part is `agent_identity`, so a rename preserves the key.
pub fn step_key(job_key: &str, agent_identity: &str, slot: usize, step_prompt: &str) -> String {
    sha256_hex(
        format!("kancil-step-v3\n{job_key}\n{agent_identity}\nslot={slot}\n{step_prompt}")
            .as_bytes(),
    )
}

/// Stable identity of one mutating tool EFFECT (N2): execution
/// identity + workspace + tool + target + content hash. It
/// deliberately excludes the approval fingerprint, agent
/// name/role/model, and the target precondition, so changing an
/// agent's role/model (or the file having already been written,
/// which changes the precondition) can never make the same
/// requested write look like a new effect and execute twice.
/// Approval binding stays on the separate, stricter action hash.
///
/// The target enters the identity in the jail's canonical form
/// ([`jail::canonical_relative_path`], the same normalization
/// every jail write/delete/precondition applies), never as the
/// raw provider string: `note.txt/` mutates the same file as
/// `note.txt`, so it must carry the same effect identity or the
/// anti-replay guard could be bypassed by respelling the target.
/// Spellings the jail refuses (`./x`, `a//b`, `a/./b`, `..`,
/// absolute) fall back to the raw string here only because they
/// can never reach a mutation — the precondition check denies
/// write/delete before any effect. The `kancil-effect-v1`
/// framing is unchanged, so effect keys recorded for already
/// canonical paths stay identical across this fix.
pub fn tool_effect_key(
    job_key: &str,
    workspace: &str,
    tool: &str,
    path: &str,
    content_sha256: &str,
) -> String {
    let canonical = jail::canonical_relative_path(path).unwrap_or_else(|_| path.to_string());
    effect_key_for_target_string(job_key, workspace, tool, &canonical, content_sha256)
}

/// Effect key over an exact target string, without
/// canonicalization. Only for recognizing intents recorded
/// before canonicalization, whose stored `target` may be an
/// alias spelling (`note.txt/`) and whose effect key was hashed
/// from that raw spelling.
fn effect_key_for_target_string(
    job_key: &str,
    workspace: &str,
    tool: &str,
    target: &str,
    content_sha256: &str,
) -> String {
    sha256_hex(
        format!(
            "kancil-effect-v1\nexec={job_key}\nworkspace={workspace}\n\
             tool={tool}\npath={target}\ncontent_sha256={content_sha256}"
        )
        .as_bytes(),
    )
}

/// Short action hash shown to the human approver (12 hex chars).
pub fn action_hash_short(job_key: &str) -> String {
    job_key.chars().take(12).collect()
}

// ---------------------------------------------------------------- audit log

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    #[serde(default)]
    pub seq: i64,
    pub ts_unix: u64,
    pub event: String,
    pub team: String,
    pub agent: String,
    pub task_id: String,
    pub status: String,
    pub task_summary: String,
    pub result_summary: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micro: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hash: Option<String>,
    pub duration_ms: u64,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub hash_alg: String,
}

/// Fields of an audit event before sequence/hash assignment.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub event: String,
    pub team: String,
    pub agent: String,
    pub task_id: String,
    pub status: String,
    pub task_summary: String,
    pub result_summary: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_micro: Option<i64>,
    pub action_hash: Option<String>,
    pub duration_ms: u64,
}

impl AuditEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: &Config,
        event: &str,
        agent: &str,
        job: &Job,
        status: &str,
        result: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_micro: Option<i64>,
        action_hash: Option<String>,
        duration_ms: u64,
    ) -> AuditEvent {
        // Payload redaction (spec §4.4): hashes and lengths by default,
        // never full prompts/completions/file contents. Full summaries
        // only on explicit per-team opt-in (status warns).
        let redact = |text: &str, max: usize| audit_summary(config, text, max);
        AuditEvent {
            event: event.to_string(),
            team: config.team.name.clone(),
            agent: agent.to_string(),
            task_id: job.id().to_string(),
            status: status.to_string(),
            task_summary: redact(job.prompt(), 120),
            result_summary: redact(result, 200),
            prompt_tokens,
            completion_tokens,
            cost_micro,
            action_hash,
            duration_ms,
        }
    }
}

/// The one audit payload policy (hash+length by default, full summary
/// only on explicit opt-in). Every audit event goes through this,
/// including operator approval decisions and expiry.
pub fn audit_summary(config: &Config, text: &str, max: usize) -> String {
    if config.team.audit_full_content {
        // Full content still never carries a configured credential.
        let secrets = configured_secrets(config, None);
        let refs: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
        summarize(&redact_secrets(text, &refs), max)
    } else if text.is_empty() {
        String::new()
    } else {
        format!(
            "sha256:{} len={}",
            &sha256_hex(text.as_bytes())[..12],
            text.chars().count()
        )
    }
}

fn outbox_entry(conn: &Connection, seq: i64) -> Result<LogEntry, String> {
    conn.query_row(
        "SELECT seq, ts_unix, event, team, agent, task_id, status, task_summary, result_summary, prompt_tokens, completion_tokens, total_tokens, cost_micro, cost_usd, action_hash, duration_ms, prev_hash, hash, hash_alg FROM audit_outbox WHERE seq=?1",
        params![seq],
        |row| Ok(LogEntry {
            seq: row.get(0)?, ts_unix: row.get::<_, i64>(1)? as u64,
            event: row.get(2)?, team: row.get(3)?, agent: row.get(4)?,
            task_id: row.get(5)?, status: row.get(6)?, task_summary: row.get(7)?,
            result_summary: row.get(8)?, prompt_tokens: row.get::<_, i64>(9)? as u64,
            completion_tokens: row.get::<_, i64>(10)? as u64,
            total_tokens: row.get::<_, i64>(11)? as u64, cost_micro: row.get(12)?,
            cost_usd: row.get(13)?, action_hash: row.get(14)?,
            duration_ms: row.get::<_, i64>(15)? as u64, prev_hash: row.get(16)?,
            hash: row.get(17)?, hash_alg: row.get(18)?,
        }),
    ).map_err(|e| format!("audit verify FAILED: cannot read outbox row {seq}: {e}"))
}

fn canonical_entry(e: &LogEntry) -> String {
    format!(
        "kancil-audit-v1\nseq={}\nts={}\nevent={}\nteam={}\nagent={}\ntask={}\nstatus={}\n\
         task_summary={}\nresult_summary={}\nprompt_tokens={}\ncompletion_tokens={}\n\
         total_tokens={}\ncost_micro={}\ncost_usd={}\naction_hash={}\nduration_ms={}\n\
         prev_hash={}\nhash_alg={}",
        e.seq,
        e.ts_unix,
        e.event,
        e.team,
        e.agent,
        e.task_id,
        e.status,
        e.task_summary,
        e.result_summary,
        e.prompt_tokens,
        e.completion_tokens,
        e.total_tokens,
        e.cost_micro.map(|v| v.to_string()).unwrap_or_default(),
        e.cost_usd.map(|v| format!("{v:.6}")).unwrap_or_default(),
        e.action_hash.as_deref().unwrap_or(""),
        e.duration_ms,
        e.prev_hash,
        e.hash_alg
    )
}

fn is_hmac_alg(alg: &str) -> bool {
    matches!(alg, "hmac-sha256" | "hmac-sha256-v2")
}
fn is_plain_alg(alg: &str) -> bool {
    matches!(alg, "sha256" | "sha256-v2")
}
/// Length-prefixed canonical form (v2): field boundaries can never
/// be shifted by embedded newlines/labels, options are distinct
/// from empty, and cost_usd is bound by exact bit pattern.
fn canonical_entry_v2(e: &LogEntry) -> String {
    let fields: Vec<String> = vec![
        e.seq.to_string(),
        e.ts_unix.to_string(),
        e.event.clone(),
        e.team.clone(),
        e.agent.clone(),
        e.task_id.clone(),
        e.status.clone(),
        e.task_summary.clone(),
        e.result_summary.clone(),
        e.prompt_tokens.to_string(),
        e.completion_tokens.to_string(),
        e.total_tokens.to_string(),
        e.cost_micro
            .map(|v| format!("some:{v}"))
            .unwrap_or_else(|| "none".into()),
        e.cost_usd
            .map(|v| format!("some:{}", v.to_bits()))
            .unwrap_or_else(|| "none".into()),
        e.action_hash
            .as_ref()
            .map(|v| format!("some:{v}"))
            .unwrap_or_else(|| "none".into()),
        e.duration_ms.to_string(),
        e.prev_hash.clone(),
        e.hash_alg.clone(),
    ];
    let mut out = String::from("kancil-audit-v2");
    for field in fields {
        out.push_str(&format!("\n{}:", field.len()));
        out.push_str(&field);
    }
    out
}
fn hash_entry(e: &LogEntry, key: Option<&[u8]>) -> String {
    let canonical = if e.hash_alg.ends_with("-v2") {
        canonical_entry_v2(e)
    } else {
        canonical_entry(e)
    };
    match key {
        Some(k) => hmac_sha256_hex(k, canonical.as_bytes()),
        None => sha256_hex(canonical.as_bytes()),
    }
}

/// Open an audit log for reading without ever blocking on a FIFO or
/// special file planted at the log path (O_NONBLOCK + fstat).
pub fn open_log_readonly(path: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("missing audit log {}", path.display())
        } else {
            format!("cannot read log {}: {e}", path.display())
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat log {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "audit log {} is not a regular file; refusing",
            path.display()
        ));
    }
    Ok(file)
}

/// Stream log entries one at a time (bounded line length, nothing
/// retained). Missing file = no entries yet. Unparsable lines are
/// skipped here; `verify_log` is the strict checker.
pub fn for_each_log_entry(path: &Path, visit: &mut dyn FnMut(&LogEntry)) -> Result<usize, String> {
    use std::io::BufRead;
    let file = match open_log_readonly(path) {
        Ok(f) => f,
        Err(e) if e.contains("missing audit log") => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut reader = std::io::BufReader::new(file);
    let mut count = 0usize;
    loop {
        let mut line = String::new();
        use std::io::Read as _;
        let n = reader
            .by_ref()
            .take(1_048_578)
            .read_line(&mut line)
            .map_err(|e| format!("cannot read log {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        if line.len() > 1_048_576 {
            return Err(format!(
                "audit log {} has a line over 1 MiB; refusing to load it",
                path.display()
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<LogEntry>(trimmed) {
            visit(&entry);
            count += 1;
        }
    }
    Ok(count)
}

/// Last `limit` entries (optionally only one task), streaming: at
/// most `limit` entries are ever retained, however large the log.
pub fn read_log_tail(
    path: &Path,
    limit: usize,
    task_id: Option<&str>,
) -> Result<(Vec<LogEntry>, usize), String> {
    let mut tail: std::collections::VecDeque<LogEntry> = std::collections::VecDeque::new();
    let mut matched = 0usize;
    // Retained bytes are bounded too, not just entry count (M20):
    // legacy entries near 1 MiB cannot exhaust memory via --limit.
    const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;
    // Count EVERY retained string field plus fixed overhead (M20):
    // a near-1 MiB row concentrated in team/agent/task_id/status
    // must count against the bound exactly like a summary does.
    let entry_bytes = |e: &LogEntry| {
        e.event.len()
            + e.team.len()
            + e.agent.len()
            + e.task_id.len()
            + e.status.len()
            + e.task_summary.len()
            + e.result_summary.len()
            + e.action_hash.as_deref().map_or(0, str::len)
            + e.prev_hash.len()
            + e.hash.len()
            + e.hash_alg.len()
            + 1024
    };
    let mut retained = 0usize;
    for_each_log_entry(path, &mut |entry| {
        if task_id.map(|t| t == entry.task_id).unwrap_or(true) {
            matched += 1;
            if limit > 0 {
                while tail.len() >= limit || retained + entry_bytes(entry) > MAX_RETAINED_BYTES {
                    match tail.pop_front() {
                        Some(old) => retained -= entry_bytes(&old),
                        None => break,
                    }
                }
                retained += entry_bytes(entry);
                tail.push_back(entry.clone());
            }
        }
    })?;
    Ok((tail.into_iter().collect(), matched))
}

/// Aggregate log statistics for `status`, streaming.
#[derive(Debug, Default)]
pub struct LogStats {
    pub entries: usize,
    pub task_finished: usize,
    pub task_skipped: usize,
    pub agent_finished: usize,
    pub task_failed: usize,
    pub approval_denied: usize,
    pub budget_stop: usize,
    pub total_tokens: u64,
}

pub fn log_stats(path: &Path) -> Result<LogStats, String> {
    let mut stats = LogStats::default();
    for_each_log_entry(path, &mut |entry| {
        stats.entries += 1;
        match entry.event.as_str() {
            "task_finished" => stats.task_finished += 1,
            "task_skipped" => stats.task_skipped += 1,
            "agent_finished" => {
                stats.agent_finished += 1;
                stats.total_tokens = stats.total_tokens.saturating_add(entry.total_tokens);
            }
            "task_failed" => stats.task_failed += 1,
            "approval_denied" => stats.approval_denied += 1,
            "budget_stop" => {
                stats.budget_stop += 1;
                stats.total_tokens = stats.total_tokens.saturating_add(entry.total_tokens);
            }
            _ => {}
        }
    })?;
    Ok(stats)
}

/// Read all parseable log entries. Retained whole, so capped well
/// below memory exhaustion; CLI paths use the streaming helpers
/// above. Missing file = no entries yet.
pub fn read_log(path: &Path) -> Result<Vec<LogEntry>, String> {
    let mut entries = Vec::new();
    let mut overflow = false;
    let mut retained = 0usize;
    for_each_log_entry(path, &mut |entry| {
        retained += entry.event.len()
            + entry.team.len()
            + entry.agent.len()
            + entry.task_id.len()
            + entry.status.len()
            + entry.task_summary.len()
            + entry.result_summary.len()
            + entry.action_hash.as_deref().map_or(0, str::len)
            + entry.prev_hash.len()
            + entry.hash.len()
            + entry.hash_alg.len()
            + 1024;
        if entries.len() >= 100_000 || retained > 16 * 1024 * 1024 {
            overflow = true;
        } else {
            entries.push(entry.clone());
        }
    })?;
    if overflow {
        return Err(format!(
            "audit log {} exceeds the whole-load bound (100,000 entries / 16 MiB); refusing to load it whole \
             (use the streaming log/status commands)",
            path.display()
        ));
    }
    Ok(entries)
}

#[derive(Debug)]
pub struct VerifyReport {
    pub entries: usize,
    pub last_seq: i64,
    pub hash_alg: String,
    /// False when no state DB was supplied: tail truncation was NOT
    /// checked against the DB, only the chain (and anchor if given).
    pub db_checked: bool,
}

/// Verify the audit JSONL hash chain: sequence contiguity, prev-hash
/// linkage, and recomputed hashes. When the state DB is available, also
/// check the log tail against the DB outbox (truncation detection).
/// Honest limit: if both log and DB are altered consistently, only an
/// external anchor (e.g. publishing the last hash elsewhere) detects it.
/// A hash anchor: sequence + chain hash the operator copies off-host.
/// It is NOT a signature (HMAC with a host-held key proves nothing
/// against a host attacker); signed checkpoints are v1.1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub seq: i64,
    pub hash: String,
    pub hash_alg: String,
    pub ts_unix: u64,
    /// Always "hash-anchor-not-a-signature" so nobody mistakes it.
    pub kind: String,
}

impl AuditAnchor {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
    pub fn from_json(text: &str) -> Result<AuditAnchor, String> {
        serde_json::from_str(text).map_err(|e| format!("invalid anchor file: {e}"))
    }
}

pub fn verify_log(
    log_path: &Path,
    state_path: Option<&Path>,
    key: Option<&[u8]>,
) -> Result<VerifyReport, String> {
    verify_log_with_anchor(log_path, state_path, key, None)
}

/// Verify the chain, and when an anchor is given also that the entry at
/// the anchor sequence still has the anchored hash and the log was not
/// truncated below it (tail truncation is undetectable without one).
pub fn verify_log_with_anchor(
    log_path: &Path,
    state_path: Option<&Path>,
    key: Option<&[u8]>,
    anchor: Option<&AuditAnchor>,
) -> Result<VerifyReport, String> {
    verify_log_with_options(log_path, state_path, key, anchor, None)
}

/// Like [`verify_log_with_anchor`], plus an explicit legacy bound:
/// when an audit key is configured, entries chained with plain
/// sha256 are REJECTED (anyone can forge those without the key),
/// except a pre-key prefix at or below `allow_legacy_until_seq`
/// that the operator explicitly vouches for.
pub fn verify_log_with_options(
    log_path: &Path,
    state_path: Option<&Path>,
    key: Option<&[u8]>,
    anchor: Option<&AuditAnchor>,
    allow_legacy_until_seq: Option<i64>,
) -> Result<VerifyReport, String> {
    use std::io::{BufRead, Read as _};
    let file = open_log_readonly(log_path)?;
    let mut reader = std::io::BufReader::new(file);
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut expected_seq: i64 = 1;
    let mut count = 0usize;
    let mut alg = String::new();
    let mut seen_hmac = false;
    if let Some(a) = anchor {
        if a.seq <= 0
            || a.kind != "hash-anchor-not-a-signature"
            || !matches!(
                a.hash_alg.as_str(),
                "sha256" | "hmac-sha256" | "sha256-v2" | "hmac-sha256-v2"
            )
            || a.hash.len() != 64
            || !a.hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err("audit verify FAILED: invalid hash anchor".into());
        }
    }
    if let Some(cutoff) = allow_legacy_until_seq {
        if cutoff < 0 {
            return Err("audit verify FAILED: --allow-legacy-until must not be negative".into());
        }
    }
    let mut anchor_hash_seen: Option<String> = None;
    let mut anchor_alg_seen: Option<String> = None;
    let mut last_hash = String::new();
    // Per-entry (seq, prev_hash, hash, hash_alg) for full outbox
    // parity against the state DB: checking only the
    // tail let a rewritten middle entry pass when the tail matched.
    let mut parity: Vec<LogEntry> = Vec::new();
    // Streamed line by line with a pre-allocation bound; the whole
    // log is never retained.
    loop {
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(1_048_578)
            .read_line(&mut line)
            .map_err(|e| format!("cannot read log {}: {e}", log_path.display()))?;
        if n == 0 {
            break;
        }
        if line.len() > 1_048_576 {
            return Err("audit verify FAILED: a log line exceeds 1 MiB".to_string());
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let index = count;
        let entry: LogEntry = serde_json::from_str(line).map_err(|e| {
            format!(
                "audit verify FAILED at line {}: invalid JSON ({e})",
                index + 1
            )
        })?;
        if entry.seq != expected_seq {
            return Err(format!(
                "audit verify FAILED at line {}: expected seq {expected_seq}, found {} \
                 (entry deleted, duplicated, or reordered)",
                index + 1,
                entry.seq
            ));
        }
        if entry.prev_hash != prev_hash {
            return Err(format!(
                "audit verify FAILED at seq {}: prev_hash does not match previous entry",
                entry.seq
            ));
        }
        if !is_hmac_alg(&entry.hash_alg) && !is_plain_alg(&entry.hash_alg) {
            return Err(format!(
                "audit verify FAILED at seq {}: unknown hash algorithm {:?}",
                entry.seq, entry.hash_alg
            ));
        }
        if is_hmac_alg(&entry.hash_alg) {
            seen_hmac = true;
        }
        if key.is_some()
            && !is_hmac_alg(&entry.hash_alg)
            && (seen_hmac || entry.seq > allow_legacy_until_seq.unwrap_or(0))
        {
            return Err(format!(
                "audit verify FAILED at seq {}: entry is chained with {} but an \
                 audit key is configured; a plain-hash chain can be forged \
                 without the key and is not accepted. If this is a genuine \
                 pre-key prefix, re-run with --allow-legacy-until <seq> \
                 naming the last pre-key entry",
                entry.seq, entry.hash_alg
            ));
        }
        if is_hmac_alg(&entry.hash_alg) && key.is_none() {
            return Err(format!(
                "audit verify cannot check seq {}: entries are HMAC-chained; \
                 provide the audit key (KANCIL_AUDIT_KEY or config)",
                entry.seq
            ));
        }
        let entry_key = if is_hmac_alg(&entry.hash_alg) {
            key
        } else {
            None
        };
        if hash_entry(&entry, entry_key) != entry.hash {
            return Err(format!(
                "audit verify FAILED at seq {}: hash mismatch (entry was modified)",
                entry.seq
            ));
        }
        // Fields the canonical hash rounds (cost_usd to 6dp) or
        // derives (total_tokens) must still be exactly consistent:
        // sub-micro cost edits must not pass verification.
        let cost_ok = match (entry.cost_micro, entry.cost_usd) {
            (Some(micro), Some(usd)) => usd == micro as f64 / 1_000_000.0,
            (None, None) => true,
            _ => false,
        };
        if !cost_ok
            || entry.total_tokens != entry.prompt_tokens.saturating_add(entry.completion_tokens)
        {
            return Err(format!(
                "audit verify FAILED at seq {}: inconsistent derived fields \
                 (cost_usd/total_tokens were modified)",
                entry.seq
            ));
        }
        if let Some(a) = anchor {
            if entry.seq == a.seq {
                anchor_hash_seen = Some(entry.hash.clone());
                anchor_alg_seen = Some(entry.hash_alg.clone());
            }
        }
        parity.push(entry.clone());
        alg = entry.hash_alg.clone();
        last_hash = entry.hash.clone();
        prev_hash = entry.hash.clone();
        expected_seq += 1;
        count += 1;
    }
    let last_seq = expected_seq - 1;
    if let Some(a) = anchor {
        if last_seq < a.seq {
            return Err(format!(
                "audit verify FAILED against hash anchor: log ends at seq \
                 {last_seq} but the anchor is at seq {} (tail truncated)",
                a.seq
            ));
        }
        match &anchor_hash_seen {
            Some(h) if h == &a.hash && anchor_alg_seen.as_deref() == Some(a.hash_alg.as_str()) => {}
            _ => {
                return Err(format!(
                    "audit verify FAILED against hash anchor: entry at seq {} \
                     does not have the anchored hash (history rewritten)",
                    a.seq
                ))
            }
        }
    }
    if let Some(db_path) = state_path {
        if !db_path.exists() {
            return Err(format!(
                "audit verify FAILED: state DB {} does not exist; the DB tail \
                 check cannot be performed and is NOT skipped",
                db_path.display()
            ));
        }
        {
            check_regular_file(db_path, "state DB")?;
            let conn =
                Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(|e| format!("cannot open state {}: {e}", db_path.display()))?;
            let db_max: i64 = conn
                .query_row("SELECT COALESCE(MAX(seq),0) FROM audit_outbox", [], |row| {
                    row.get(0)
                })
                .map_err(|e| {
                    format!(
                        "audit verify FAILED: cannot read state DB outbox ({e}); \
                         the DB tail check could not be performed"
                    )
                })?;
            if last_seq > db_max {
                return Err(format!(
                    "audit verify FAILED: log ends at seq {last_seq} but state DB \
                     outbox ends at seq {db_max} (log is ahead of, or unrelated \
                     to, this state DB)"
                ));
            }
            if last_seq > 0 {
                let db_hash: Option<String> = conn
                    .query_row(
                        "SELECT hash FROM audit_outbox WHERE seq=?1",
                        params![last_seq],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| format!("audit verify FAILED: DB boundary read failed: {e}"))?;
                if db_hash.as_deref() != Some(last_hash.as_str()) {
                    return Err(format!(
                        "audit verify FAILED: log entry at seq {last_seq} does not \
                         match the state DB outbox entry (unrelated or rewritten log)"
                    ));
                }
            }
            // Full parity: every log entry must match the outbox
            // row at the same seq (prev_hash, hash, algorithm, and
            // exported flag), not only the tail.
            for log_entry in &parity {
                let (seq, prev_hash, hash, hash_alg) = (
                    &log_entry.seq,
                    &log_entry.prev_hash,
                    &log_entry.hash,
                    &log_entry.hash_alg,
                );
                let row: Option<(String, String, String, i64)> = conn
                    .query_row(
                        "SELECT prev_hash, hash, hash_alg, exported \
                         FROM audit_outbox WHERE seq=?1",
                        params![seq],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                    .map_err(|e| format!("audit verify FAILED: DB parity read failed: {e}"))?;
                match row {
                    Some((db_prev, db_hash, db_alg, exported))
                        if &db_prev == prev_hash
                            && &db_hash == hash
                            && &db_alg == hash_alg
                            && exported == 1 =>
                    {
                        let entry = outbox_entry(&conn, *seq)?;
                        if serde_json::to_string(&entry).ok()
                            != serde_json::to_string(log_entry).ok()
                        {
                            return Err(format!(
                                "audit verify FAILED: state DB outbox row {seq} was modified \
                                 (log content does not match)"
                            ));
                        }
                        let entry_key = if is_hmac_alg(hash_alg) { key } else { None };
                        if hash_entry(&entry, entry_key) != *hash {
                            return Err(format!(
                                "audit verify FAILED: state DB outbox row {seq} was modified"
                            ));
                        }
                    }
                    Some(_) => {
                        return Err(format!(
                            "audit verify FAILED: log entry at seq {seq} does not \
                             match the state DB outbox entry (prev_hash/hash/\
                             algorithm/exported parity; rewritten log or DB)"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "audit verify FAILED: log entry at seq {seq} has no \
                             state DB outbox entry (unrelated or rewritten log)"
                        ));
                    }
                }
            }
            if last_seq < db_max {
                return Err(format!(
                    "audit verify FAILED: log ends at seq {last_seq} but state DB \
                     outbox has seq {db_max} (log tail truncated or export pending; \
                     run any kancil command to re-export, or investigate)"
                ));
            }
        }
    }
    Ok(VerifyReport {
        entries: count,
        last_seq,
        db_checked: state_path.is_some(),
        hash_alg: if alg.is_empty() {
            "none (empty log)".to_string()
        } else {
            alg
        },
    })
}

// ---------------------------------------------------------------- store

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tasks (
    job_key TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    team TEXT NOT NULL,
    status TEXT NOT NULL,
    finished_ts INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    cost_micro INTEGER NOT NULL,
    result_summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS steps (
    step_key TEXT PRIMARY KEY,
    job_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    status TEXT NOT NULL,
    pid INTEGER NOT NULL,
    output TEXT NOT NULL DEFAULT '',
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_micro INTEGER,
    updated_ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reservations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    step_key TEXT NOT NULL,
    job_key TEXT NOT NULL,
    agent TEXT NOT NULL,
    agent_identity TEXT NOT NULL DEFAULT '',
    date TEXT NOT NULL,
    reserved_tokens INTEGER NOT NULL,
    reserved_micro INTEGER NOT NULL,
    settled_tokens INTEGER,
    settled_micro INTEGER,
    estimated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    pid INTEGER NOT NULL,
    created_ts INTEGER NOT NULL,
    settled_ts INTEGER
);
CREATE INDEX IF NOT EXISTS idx_reservations_job ON reservations(job_key);
CREATE INDEX IF NOT EXISTS idx_reservations_date ON reservations(date);
CREATE INDEX IF NOT EXISTS idx_reservations_agent_date ON reservations(agent, date);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_hash TEXT NOT NULL,
    task_id TEXT NOT NULL,
    team TEXT NOT NULL,
    prompt TEXT NOT NULL,
    agents TEXT NOT NULL,
    status TEXT NOT NULL,
    created_ts INTEGER NOT NULL,
    expires_ts INTEGER NOT NULL,
    decided_ts INTEGER
);
CREATE INDEX IF NOT EXISTS idx_approvals_hash ON approvals(action_hash, status);
CREATE TABLE IF NOT EXISTS audit_outbox (
    seq INTEGER PRIMARY KEY,
    ts_unix INTEGER NOT NULL,
    event TEXT NOT NULL,
    team TEXT NOT NULL,
    agent TEXT NOT NULL,
    task_id TEXT NOT NULL,
    status TEXT NOT NULL,
    task_summary TEXT NOT NULL,
    result_summary TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    cost_micro INTEGER,
    cost_usd REAL,
    action_hash TEXT,
    duration_ms INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    hash_alg TEXT NOT NULL,
    exported INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_anchors (
    seq INTEGER PRIMARY KEY,
    hash TEXT NOT NULL,
    hash_alg TEXT NOT NULL,
    ts_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_intents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    precondition TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_ts INTEGER NOT NULL,
    finished_ts INTEGER,
    step_key TEXT NOT NULL DEFAULT '',
    effect_key TEXT NOT NULL DEFAULT '',
    claim_runner TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS active_jobs (
    job_key TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    started_ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cancelled_tasks (
    job_key TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    operator TEXT NOT NULL DEFAULT '',
    ts_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS operator_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix INTEGER NOT NULL,
    operator TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runners (
    runner_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    lease_expires_ts INTEGER NOT NULL,
    started_ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_outbox_exported ON audit_outbox(exported, seq);
CREATE INDEX IF NOT EXISTS idx_steps_job_status ON steps(job_key, status);
CREATE INDEX IF NOT EXISTS idx_tool_intents_job_status ON tool_intents(job_key, status);
";

/// One approvals row as decide_approval reads it:
/// (id, action_hash, task_id, prompt, expires_ts, agents, kind,
/// precondition).
type ApprovalRow = (i64, String, String, String, i64, String, String, String);

#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub id: i64,
    pub action_hash: String,
    pub task_id: String,
    pub prompt: String,
    pub agents: String,
    pub expires_ts: u64,
    /// "task" or "tool" (legacy rows may be empty).
    pub kind: String,
    /// Approval-bound target precondition for tool actions.
    pub precondition: String,
}

#[derive(Debug, Clone)]
pub struct UnknownReservation {
    pub id: i64,
    pub agent: String,
    pub date: String,
    pub reserved_tokens: i64,
    pub reserved_micro: i64,
    pub created_ts: i64,
}

/// One reservation ledger record, for `budget export`.
#[derive(Debug, Clone, Serialize)]
pub struct ReservationRecord {
    pub id: i64,
    pub step_key: String,
    pub job_key: String,
    pub agent: String,
    pub date: String,
    pub status: String,
    pub reserved_tokens: i64,
    pub reserved_micro: i64,
    pub settled_tokens: Option<i64>,
    pub settled_micro: Option<i64>,
    pub estimated: bool,
    pub created_ts: i64,
    pub call_started_ts: Option<i64>,
    pub settled_ts: Option<i64>,
    pub resolved_reason: Option<String>,
    pub resolved_by: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct BudgetTotals {
    pub settled_tokens: i64,
    pub settled_micro: i64,
    pub reserved_tokens: i64,
    pub reserved_micro: i64,
    pub call_started_tokens: i64,
    pub call_started_micro: i64,
    pub unknown_tokens: i64,
    pub unknown_micro: i64,
}

/// One `task list` row: (task_id, status, tokens, micro, job_key).
pub type TaskListEntry = (String, String, i64, i64, String);

/// SQLite state store + audit outbox exporter. One per CLI process.
pub struct Store {
    conn: Connection,
    log_path: PathBuf,
    state_path: PathBuf,
    audit_key: Option<Vec<u8>>,
    /// True when this open created a brand-new state DB. Operator
    /// UID records may only be first recorded on a fresh DB or by
    /// deliberate `kancil init`, never silently on an existing one.
    created_fresh: bool,
    /// Legacy runner flock, held for a whole `run_jobs` call when
    /// available. Never overrides a live lease. All new runners also
    /// participate in shared restore exclusion and epoch fencing.
    runner_lock: Option<std::fs::File>,
    runner_id: Option<String>,
    runner_token: Option<RunnerToken>,
    participation: Option<std::fs::File>,
    /// (device, inode) of the state file at open. A restore
    /// installs by rename, replacing the inode; a Store opened
    /// before that must never write into the unlinked old file
    /// and report false success.
    state_identity: Option<(u64, u64)>,
}

#[derive(Clone)]
struct RunnerToken {
    id: String,
    epoch: i64,
    incarnation: i64,
    heartbeat_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Progress proof for the heartbeat: every successful fencing
    /// check (each admission/settlement transaction) ticks this.
    /// The heartbeat thread renews the lease only while progress
    /// is recent, so a hung main thread cannot keep its lease —
    /// and its budget/step holds — alive forever.
    progress_base: Instant,
    last_progress_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl RunnerToken {
    fn tick_progress(&self) {
        self.last_progress_ms.store(
            self.progress_base.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    fn progress_age(&self) -> Duration {
        let last = self
            .last_progress_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        self.progress_base
            .elapsed()
            .saturating_sub(Duration::from_millis(last))
    }
}

fn check_runner(conn: &Connection, token: &RunnerToken) -> Result<(), String> {
    if token
        .heartbeat_failed
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err("runner fenced: background heartbeat failed; stop and reconcile".into());
    }
    let valid: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM runners r JOIN runner_epochs e USING(runner_id) \
         WHERE r.runner_id=?1 AND e.epoch=?2 AND r.lease_expires_ts>?3 \
         AND (SELECT epoch FROM runtime_epoch WHERE id=1)=?4)",
            params![token.id, token.epoch, now_unix() as i64, token.incarnation],
            |r| r.get(0),
        )
        .map_err(|e| format!("runner fencing check failed: {e}"))?;
    if !valid {
        return Err("runner fenced: lease expired or epoch revoked; stop and reconcile".into());
    }
    token.tick_progress();
    Ok(())
}

fn begin_runner_tx<'a>(
    conn: &'a mut Connection,
    token: &Option<RunnerToken>,
) -> Result<Transaction<'a>, String> {
    let tx = begin_tx(conn)?;
    let token = token.as_ref().ok_or("runner fenced: missing token")?;
    check_runner(&tx, token)?;
    Ok(tx)
}

// Stable lock inodes are never renamed with the DB. Operations take a
// per-runner exclusive lock BEFORE opening their admission transaction;
// recovery takes the same lock before revoking that runner's epoch.
fn ensure_step_owned(conn: &Connection, step: &str, runner: &str) -> Result<(), String> {
    let owned: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM steps WHERE step_key=?1 AND claim_runner=?2 AND status='started')",
        params![step, runner], |r| r.get(0),
    ).map_err(|e| format!("step ownership lookup failed: {e}"))?;
    if !owned {
        return Err("runner fenced: lost step ownership; no further effect or settlement".into());
    }
    Ok(())
}

fn transition_owned_step(
    conn: &Connection,
    step: &str,
    runner: &str,
    status: &str,
) -> Result<(), String> {
    let changed = conn
        .execute(
            "UPDATE steps SET status=?1, updated_ts=?2 WHERE step_key=?3 \
         AND claim_runner=?4 AND status='started'",
            params![status, now_unix() as i64, step, runner],
        )
        .map_err(|e| format!("step transition failed: {e}"))?;
    if changed != 1 {
        return Err("runner fenced: step transition lost ownership/status".into());
    }
    Ok(())
}

fn operation_lock(state: &Path, id: &str) -> Result<Option<std::fs::File>, String> {
    let suffix = format!(".operation-{}", sha256_hex(id.as_bytes()));
    try_runner_lock(&sidecar_path(&canonical_file_path(state), &suffix))
}

fn acquire_operation_lock(state: &Path, id: &str) -> Result<std::fs::File, String> {
    // Recovery may briefly hold this lock while committing revocation;
    // a fork in a multithreaded library host may also inherit the fd
    // until exec closes CLOEXEC. Wait boundedly, THEN validate the token
    // in admission, instead of mistaking transient contention for loss.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(lock) = operation_lock(state, id)? {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            return Err("runner operation busy; no effect admitted".into());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn participation_lock(state: &Path, exclusive: bool) -> Result<Option<std::fs::File>, String> {
    let path = sidecar_path(&canonical_file_path(state), ".participation");
    try_state_lock(&path, !exclusive)
}

fn chmod_0600_checked(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot secure {} to 0600: {e}", path.display()))?;
    }
    Ok(())
}

/// fsync the parent directory; failures propagate (durability is
/// part of the guarantee, never silently assumed).
fn sync_parent_dir(path: &Path) -> Result<(), String> {
    let parent_owned;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => {
            parent_owned = PathBuf::from(".");
            &parent_owned
        }
    };
    {
        if true {
            let dir = std::fs::File::open(parent)
                .map_err(|e| format!("cannot open directory {} for sync: {e}", parent.display()))?;
            dir.sync_all()
                .map_err(|e| format!("cannot sync directory {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

/// Refuse a path that exists but is not a regular file (FIFO/device/
/// socket planted where state/log/config belongs must never block
/// or redirect us). Missing is fine; the caller decides.
pub fn check_regular_file(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!(
            "{label} {} is not a regular file; refusing",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat {label} {}: {e}", path.display())),
    }
}

/// Canonical identity of a file path, following a final-component
/// symlink chain as well as symlinked ancestors. Two aliases of one
/// state DB/log therefore share locks and restore journals.
pub fn canonical_file_path(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => match std::fs::read_link(&current) {
                Ok(target) => {
                    current = if target.is_absolute() {
                        target
                    } else {
                        match current.parent() {
                            Some(parent) if !parent.as_os_str().is_empty() => parent.join(target),
                            _ => target,
                        }
                    };
                }
                Err(_) => break,
            },
            _ => break,
        }
    }
    resolve_path_identity(&current)
}

/// Trusted-ancestor rule (M4/M9): an ancestor directory of private
/// state, a secret file, or a backup must be owned by root or the
/// current user, and must not be group/world-writable unless sticky
/// (sticky + trusted owner, e.g. root-owned /tmp, prevents others
/// renaming our entries; sticky + attacker owner does NOT, because
/// the owner can always rename entries in their own directory).
/// Unsafe ancestors are REFUSED, never silently chmodded: changing
/// permissions on a shared ancestor could disrupt unrelated
/// services. The operator fixes it deliberately, or chooses a
/// private path.
#[cfg(unix)]
pub fn check_trusted_ancestor(path: &Path, mode: u32, uid: u32) -> Result<(), String> {
    if uid != 0 && uid != current_uid() {
        return Err(format!(
            "ancestor directory {} is owned by uid {uid}, neither root nor the \
             current user; its owner could rename private entries inside it. \
             Refusing (choose a path under a root- or self-owned directory)",
            path.display()
        ));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(format!(
            "ancestor directory {} is group/world-writable without the sticky \
             bit; others could rename private entries inside it. Refusing \
             without changing its permissions (fix it deliberately: \
             chmod 0700 -- '{}', or choose a private path)",
            path.display(),
            shell_quote_path(path)
        ));
    }
    Ok(())
}

/// Single-quote a path for copy-paste into a shell command.
pub fn shell_quote_path(path: &Path) -> String {
    path.display().to_string().replace('\'', "'\\''")
}

/// Ensure a data directory exists privately: created 0700, existing
/// designated directory owned by the current user is repaired to
/// 0700, and every ANCESTOR must pass `check_trusted_ancestor`
/// (refused, never silently chmodded).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    // Relative paths live under the current directory: cwd and its
    // ancestors are part of the chain and get the same check (M4).
    #[cfg(unix)]
    if !dir.is_absolute() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Fail closed: an undeterminable cwd or unstatable
        // ancestor is a refusal, never a skipped check (M9).
        let cwd = std::env::current_dir().map_err(|e| {
            format!(
                "cannot determine current directory to validate ancestors \
                 of {} ({e}); refusing",
                dir.display()
            )
        })?;
        let mut prefix = PathBuf::new();
        for component in cwd.components() {
            prefix.push(component.as_os_str());
            let meta = std::fs::metadata(&prefix).map_err(|e| {
                format!(
                    "cannot stat ancestor {} of {} ({e}); refusing",
                    prefix.display(),
                    dir.display()
                )
            })?;
            check_trusted_ancestor(&prefix, meta.permissions().mode(), meta.uid())?;
        }
    }
    // Create missing components atomically at mode 0700 (no
    // create-then-chmod window), refusing symlinked components.
    // The FINAL component is the designated private directory;
    // every earlier component is an ancestor and must be trusted.
    let components: Vec<std::ffi::OsString> = dir
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut prefix = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        prefix.push(component);
        let is_final = index + 1 == components.len();
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "data directory component {} is a symlink; refusing",
                        prefix.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "data directory component {} is not a directory; refusing",
                        prefix.display()
                    ));
                }
                #[cfg(unix)]
                if !is_final {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    check_trusted_ancestor(&prefix, meta.permissions().mode(), meta.uid())?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Missing ancestor under a trusted parent: creating
                // it 0700 makes it self-owned and private.
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&prefix) {
                    Ok(()) => {
                        // Directory entry must survive power loss before
                        // any ledger/effect is recorded inside it.
                        sync_parent_dir(&prefix)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // Lost a creation race: re-validate what appeared.
                        let meta = std::fs::symlink_metadata(&prefix).map_err(|e| {
                            format!("cannot stat directory {}: {e}", prefix.display())
                        })?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(format!(
                                "data directory component {} appeared as a \
                                 symlink/non-directory; refusing",
                                prefix.display()
                            ));
                        }
                        #[cfg(unix)]
                        if !is_final {
                            use std::os::unix::fs::{MetadataExt, PermissionsExt};
                            check_trusted_ancestor(&prefix, meta.permissions().mode(), meta.uid())?;
                        }
                    }
                    Err(e) => {
                        return Err(format!("cannot create directory {}: {e}", prefix.display()))
                    }
                }
            }
            Err(e) => return Err(format!("cannot stat directory {}: {e}", prefix.display())),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(dir)
            .map_err(|e| format!("cannot stat directory {}: {e}", dir.display()))?;
        if meta.uid() != current_uid() {
            return Err(format!(
                "data directory {} is owned by uid {}, not the current user; refusing",
                dir.display(),
                meta.uid()
            ));
        }
        // An existing non-private designated directory is REFUSED,
        // never silently chmodded: selecting a state/log/workspace
        // file inside a shared directory does not authorize
        // changing that directory's permissions for other services.
        // Directories Kancil creates are 0700 from birth; the
        // operator chmods an existing directory deliberately.
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "data directory {} has mode {mode:03o}, not private 0700; \
                 refusing without changing its permissions (fix it \
                 deliberately: chmod 0700 -- '{}', or choose a private directory)",
                dir.display(),
                shell_quote_path(dir)
            ));
        }
    }
    Ok(())
}

/// True when both paths exist and name the same file (dev+inode):
/// catches hardlink aliases path resolution cannot see.
pub fn same_file_identity(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Exclusive cross-process locks for audit export / backup / restore
/// (flock, held across scan+append+mark). Keyed by the CANONICAL
/// state DB and the CANONICAL log file. ALL overlapping flock
/// roles — state export-lock, log export-lock, state open-lock,
/// and the log file itself — are opened first, deduplicated by
/// inode, and flocked in one common INODE identity order. That
/// ordering is process-independent, so hardlink aliases
/// cross-wired between two configurations (A's log = B's export
/// lock and vice versa, or open-lock hardlinked to export-lock)
/// serialize instead of deadlocking: every acquirer takes the
/// same inode set in the same order, and an aliased role is one
/// flock on the shared inode. Callers holding this set must not
/// re-acquire the open-lock (backup/restore pass the held set
/// into Store::open instead).
pub fn acquire_log_lock(state_path: &Path, log_path: &Path) -> Result<Vec<std::fs::File>, String> {
    let canonical_state = canonical_file_path(state_path);
    let canonical_log = canonical_file_path(log_path);
    // Identity conflicts with the DATA files are configuration
    // errors, refused before any flock: log/state aliasing each
    // other or any lock sidecar would corrupt a file. Lock roles
    // aliasing EACH OTHER are deduplicated by inode below.
    for (label, a, b) in [
        ("audit log", &canonical_log, &canonical_state),
        (
            "audit log",
            &canonical_log,
            &sidecar_path(&canonical_state, ".open-lock"),
        ),
        (
            "audit log",
            &canonical_log,
            &sidecar_path(&canonical_state, ".export-lock"),
        ),
        (
            "audit log",
            &canonical_log,
            &sidecar_path(&canonical_log, ".export-lock"),
        ),
        (
            "state DB",
            &canonical_state,
            &sidecar_path(&canonical_state, ".open-lock"),
        ),
        (
            "state DB",
            &canonical_state,
            &sidecar_path(&canonical_state, ".export-lock"),
        ),
        (
            "state DB",
            &canonical_state,
            &sidecar_path(&canonical_log, ".export-lock"),
        ),
    ] {
        if a == b || same_file_identity(a, b) {
            return Err(format!(
                "{label} {} aliases {}; refusing (choose distinct paths)",
                a.display(),
                b.display()
            ));
        }
    }
    // Every flock role in one set, including the log file itself
    // (hardlinked log aliases serialize on file identity, R5) and
    // the state open-lock (backup takes export then opens the
    // store; an open/export hardlink alias must not self-deadlock).
    let mut lock_paths = vec![
        sidecar_path(&canonical_state, ".export-lock"),
        sidecar_path(&canonical_log, ".export-lock"),
        sidecar_path(&canonical_state, ".open-lock"),
        canonical_log.clone(),
    ];
    lock_paths.sort();
    lock_paths.dedup();
    let mut opened: Vec<((u64, u64), PathBuf, std::fs::File)> = Vec::new();
    for lock_path in lock_paths {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_private_dir(parent)?;
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(&lock_path)
            .map_err(|e| format!("cannot open audit lock {}: {e}", lock_path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat audit lock {}: {e}", lock_path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "audit lock {} is not a regular file; refusing",
                lock_path.display()
            ));
        }
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let identity = (0u64, opened.len() as u64);
        if opened.iter().any(|(id, _, _)| *id == identity) {
            continue; // hardlink alias: one flock on the inode
        }
        opened.push((identity, lock_path, file));
    }
    opened.sort_by_key(|(identity, _, _)| *identity);
    let mut locks = Vec::new();
    for (_, lock_path, file) in opened {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on our owned fd; blocks until exclusive.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(format!(
                    "cannot lock audit export ({}): {}",
                    lock_path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        locks.push(file);
    }
    Ok(locks)
}

/// Exclusive lock serializing Store::open initialization.
fn acquire_open_lock(state_path: &Path) -> Result<std::fs::File, String> {
    let lock_path = sidecar_path(state_path, ".open-lock");
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(&lock_path)
        .map_err(|e| format!("cannot open state open-lock {}: {e}", lock_path.display()))?;
    if lock_path == state_path || same_file_identity(&lock_path, state_path) {
        return Err(format!(
            "state open-lock {} aliases the state DB {}; refusing",
            lock_path.display(),
            state_path.display()
        ));
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat state open-lock {}: {e}", lock_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "state open-lock {} is not a regular file; refusing",
            lock_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: flock on our owned fd; blocks until exclusive.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "cannot lock state open ({}): {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(file)
}

/// Non-blocking runner flock on `<state>.runner-lock`. Ok(true)
/// when acquired (no other runner alive), Ok(false) when another
/// runner holds it. The lock file is never unlinked (unlinking
/// would let two runners flock different inodes).
fn try_runner_lock(state_path: &Path) -> Result<Option<std::fs::File>, String> {
    try_state_lock(state_path, false)
}

fn try_state_lock(state_path: &Path, shared: bool) -> Result<Option<std::fs::File>, String> {
    let lock_path = sidecar_path(state_path, ".runner-lock");
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(&lock_path)
        .map_err(|e| format!("cannot open runner lock {}: {e}", lock_path.display()))?;
    if lock_path == state_path || same_file_identity(&lock_path, state_path) {
        return Err(format!(
            "runner lock {} aliases the state DB {}; refusing",
            lock_path.display(),
            state_path.display()
        ));
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat runner lock {}: {e}", lock_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "runner lock {} is not a regular file; refusing",
            lock_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: flock on our owned fd, non-blocking.
        let mode = if shared { libc::LOCK_SH } else { libc::LOCK_EX };
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(None);
            }
            return Err(format!(
                "cannot flock runner lock {}: {err}",
                lock_path.display()
            ));
        }
    }
    Ok(Some(file))
}

fn settled_turns(tx: &Transaction, step_key: &str) -> Result<i64, String> {
    tx.query_row(
        "SELECT COUNT(*) FROM reservations WHERE step_key=?1 AND status='settled'",
        params![step_key],
        |row| row.get(0),
    )
    .map_err(|e| format!("recovery settled query failed: {e}"))
}

fn begin_tx(conn: &mut Connection) -> Result<Transaction<'_>, String> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("state transaction failed: {e}"))
}

/// Insert an audit event into the outbox inside `tx`, hash-chained to the
/// previous entry. Called in the same transaction as the money/state
/// change it describes.
fn audit_tx(tx: &Transaction, event: &AuditEvent, key: Option<&[u8]>) -> Result<i64, String> {
    let (prev_hash, next_seq): (String, i64) = tx
        .query_row(
            "SELECT hash, seq FROM audit_outbox ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? + 1)),
        )
        .optional()
        .map_err(|e| format!("audit chain read failed: {e}"))?
        .unwrap_or_else(|| (GENESIS_HASH.to_string(), 1));
    if key.is_none() {
        // Never append a plain-hash entry after HMAC entries
        // Refuse inside the transaction, before the
        // outbox row exists, so a keyless process cannot pollute
        // an HMAC chain that a later keyed export would publish.
        let hmac_entries: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM audit_outbox WHERE hash_alg IN ('hmac-sha256','hmac-sha256-v2')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("audit chain read failed: {e}"))?;
        if hmac_entries > 0 {
            return Err("audit append refused: chain is HMAC-chained but no audit \
                 key is available; a plain-hash entry after HMAC entries \
                 would be forgeable"
                .to_string());
        }
    }
    let alg = if key.is_some() {
        "hmac-sha256-v2"
    } else {
        "sha256-v2"
    };
    // Bounded fields: a serialized audit entry can never approach
    // the reader's 1 MiB line cap, whatever a provider/config put
    // in a name or summary (N7).
    let cap = |text: &str, max: usize| -> String {
        if text.chars().count() <= max {
            text.to_string()
        } else {
            text.chars().take(max).collect()
        }
    };
    let mut entry = LogEntry {
        seq: next_seq,
        ts_unix: now_unix(),
        event: cap(&event.event, 128),
        team: cap(&event.team, 128),
        agent: cap(&event.agent, 128),
        task_id: cap(&event.task_id, 128),
        status: cap(&event.status, 128),
        task_summary: cap(&event.task_summary, 4096),
        result_summary: cap(&event.result_summary, 4096),
        prompt_tokens: event.prompt_tokens,
        completion_tokens: event.completion_tokens,
        total_tokens: event.prompt_tokens.saturating_add(event.completion_tokens),
        cost_micro: event.cost_micro,
        cost_usd: event.cost_micro.map(|m| m as f64 / 1_000_000.0),
        action_hash: event.action_hash.as_ref().map(|h| cap(h, 128)),
        duration_ms: event.duration_ms,
        prev_hash,
        hash: String::new(),
        hash_alg: alg.to_string(),
    };
    entry.hash = hash_entry(&entry, key);
    tx.execute(
        "INSERT INTO audit_outbox (seq, ts_unix, event, team, agent, task_id, status,
         task_summary, result_summary, prompt_tokens, completion_tokens, total_tokens,
         cost_micro, cost_usd, action_hash, duration_ms, prev_hash, hash, hash_alg, exported)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,0)",
        params![
            entry.seq,
            entry.ts_unix as i64,
            entry.event,
            entry.team,
            entry.agent,
            entry.task_id,
            entry.status,
            entry.task_summary,
            entry.result_summary,
            entry.prompt_tokens as i64,
            entry.completion_tokens as i64,
            entry.total_tokens as i64,
            entry.cost_micro,
            entry.cost_usd,
            entry.action_hash,
            entry.duration_ms as i64,
            entry.prev_hash,
            entry.hash,
            entry.hash_alg
        ],
    )
    .map_err(|e| format!("audit insert failed: {e}"))?;
    Ok(next_seq)
}

/// Complete required schema: every table and column the code uses,
/// including migration-added columns. Restore validates this on the
/// staged DB before install; Store::open validates a pre-existing
/// DB before CREATE TABLE IF NOT EXISTS could silently recreate a
/// dropped table empty and lose security state (H14).
pub const REQUIRED_SCHEMA: &[(&str, &[(&str, &str)])] = &[
    (
        "runner_epochs",
        &[("runner_id", "TEXT"), ("epoch", "INTEGER")],
    ),
    ("runtime_epoch", &[("id", "INTEGER"), ("epoch", "INTEGER")]),
    (
        "task_intents",
        &[
            ("action_hash", "TEXT"),
            ("job_key", "TEXT"),
            ("approval_id", "INTEGER"),
            ("status", "TEXT"),
        ],
    ),
    (
        "tasks",
        &[
            ("job_key", "TEXT"),
            ("task_id", "TEXT"),
            ("team", "TEXT"),
            ("status", "TEXT"),
            ("finished_ts", "INTEGER"),
            ("total_tokens", "INTEGER"),
            ("cost_micro", "INTEGER"),
            ("result_summary", "TEXT"),
        ],
    ),
    (
        "steps",
        &[
            ("step_key", "TEXT"),
            ("job_key", "TEXT"),
            ("task_id", "TEXT"),
            ("agent", "TEXT"),
            ("status", "TEXT"),
            ("pid", "INTEGER"),
            ("output", "TEXT"),
            ("total_tokens", "INTEGER"),
            ("cost_micro", "INTEGER"),
            ("updated_ts", "INTEGER"),
            ("tool_turn_json", "TEXT"),
            ("claim_runner", "TEXT"),
        ],
    ),
    (
        "reservations",
        &[
            ("id", "INTEGER"),
            ("step_key", "TEXT"),
            ("job_key", "TEXT"),
            ("agent", "TEXT"),
            ("agent_identity", "TEXT"),
            ("date", "TEXT"),
            ("reserved_tokens", "INTEGER"),
            ("reserved_micro", "INTEGER"),
            ("settled_tokens", "INTEGER"),
            ("settled_micro", "INTEGER"),
            ("estimated", "INTEGER"),
            ("status", "TEXT"),
            ("pid", "INTEGER"),
            ("created_ts", "INTEGER"),
            ("settled_ts", "INTEGER"),
            ("lease_expires_ts", "INTEGER"),
            ("call_started_ts", "INTEGER"),
            ("resolved_reason", "TEXT"),
            ("resolved_by", "TEXT"),
        ],
    ),
    (
        "approvals",
        &[
            ("id", "INTEGER"),
            ("action_hash", "TEXT"),
            ("task_id", "TEXT"),
            ("team", "TEXT"),
            ("prompt", "TEXT"),
            ("agents", "TEXT"),
            ("status", "TEXT"),
            ("created_ts", "INTEGER"),
            ("expires_ts", "INTEGER"),
            ("decided_ts", "INTEGER"),
            ("kind", "TEXT"),
            ("action_json", "TEXT"),
            ("precondition", "TEXT"),
            ("operator_uid", "INTEGER"),
            ("consumed_by_uid", "INTEGER"),
        ],
    ),
    (
        "audit_outbox",
        &[
            ("seq", "INTEGER"),
            ("ts_unix", "INTEGER"),
            ("event", "TEXT"),
            ("team", "TEXT"),
            ("agent", "TEXT"),
            ("task_id", "TEXT"),
            ("status", "TEXT"),
            ("task_summary", "TEXT"),
            ("result_summary", "TEXT"),
            ("prompt_tokens", "INTEGER"),
            ("completion_tokens", "INTEGER"),
            ("total_tokens", "INTEGER"),
            ("cost_micro", "INTEGER"),
            ("cost_usd", "REAL"),
            ("action_hash", "TEXT"),
            ("duration_ms", "INTEGER"),
            ("prev_hash", "TEXT"),
            ("hash", "TEXT"),
            ("hash_alg", "TEXT"),
            ("exported", "INTEGER"),
        ],
    ),
    (
        "audit_anchors",
        &[
            ("seq", "INTEGER"),
            ("hash", "TEXT"),
            ("hash_alg", "TEXT"),
            ("ts_unix", "INTEGER"),
        ],
    ),
    (
        "tool_intents",
        &[
            ("id", "INTEGER"),
            ("job_key", "TEXT"),
            ("task_id", "TEXT"),
            ("agent", "TEXT"),
            ("tool", "TEXT"),
            ("target", "TEXT"),
            ("action_hash", "TEXT"),
            ("precondition", "TEXT"),
            ("status", "TEXT"),
            ("detail", "TEXT"),
            ("created_ts", "INTEGER"),
            ("finished_ts", "INTEGER"),
            ("pid", "INTEGER"),
            ("step_key", "TEXT"),
            ("effect_key", "TEXT"),
            ("claim_runner", "TEXT"),
        ],
    ),
    (
        "runners",
        &[
            ("runner_id", "TEXT"),
            ("pid", "INTEGER"),
            ("lease_expires_ts", "INTEGER"),
            ("started_ts", "INTEGER"),
        ],
    ),
    (
        "active_jobs",
        &[
            ("job_key", "TEXT"),
            ("task_id", "TEXT"),
            ("pid", "INTEGER"),
            ("started_ts", "INTEGER"),
        ],
    ),
    (
        "cancelled_tasks",
        &[
            ("job_key", "TEXT"),
            ("task_id", "TEXT"),
            ("reason", "TEXT"),
            ("operator", "TEXT"),
            ("ts_unix", "INTEGER"),
        ],
    ),
    (
        "operator_actions",
        &[
            ("id", "INTEGER"),
            ("ts_unix", "INTEGER"),
            ("operator", "TEXT"),
            ("action", "TEXT"),
            ("detail", "TEXT"),
        ],
    ),
    ("meta", &[("key", "TEXT"), ("value", "TEXT")]),
    (
        "schema_migrations",
        &[("version", "INTEGER"), ("applied_ts", "INTEGER")],
    ),
];

/// Columns `migrate` can add to a pre-existing DB; everything else
/// must already be present in a DB that claims to be ours.
const MIGRATION_COLUMNS: &[(&str, &str)] = &[
    ("reservations", "agent_identity"),
    ("reservations", "lease_expires_ts"),
    ("reservations", "call_started_ts"),
    ("reservations", "resolved_reason"),
    ("reservations", "resolved_by"),
    ("approvals", "kind"),
    ("approvals", "action_json"),
    ("approvals", "precondition"),
    ("approvals", "operator_uid"),
    ("approvals", "consumed_by_uid"),
    ("tool_intents", "pid"),
    ("tool_intents", "step_key"),
    ("steps", "tool_turn_json"),
    ("steps", "claim_runner"),
    ("tool_intents", "effect_key"),
    ("tool_intents", "claim_runner"),
];

/// Tables `migrate`/schema creation can add to a pre-existing DB
/// (they hold no pre-existing security state to lose).
const MIGRATION_TABLES: &[&str] = &[
    "active_jobs",
    "runners",
    "runner_epochs",
    "runtime_epoch",
    "task_intents",
];

/// Primary keys the code relies on (ON CONFLICT targets, identity
/// uniqueness). A snapshot missing one is not usable (H14).
const REQUIRED_PKS: &[(&str, &str)] = &[
    ("runner_epochs", "runner_id"),
    ("runtime_epoch", "id"),
    ("task_intents", "action_hash"),
    ("tasks", "job_key"),
    ("steps", "step_key"),
    ("reservations", "id"),
    ("approvals", "id"),
    ("audit_outbox", "seq"),
    ("audit_anchors", "seq"),
    ("tool_intents", "id"),
    ("runners", "runner_id"),
    ("active_jobs", "job_key"),
    ("cancelled_tasks", "job_key"),
    ("operator_actions", "id"),
    ("meta", "key"),
    ("schema_migrations", "version"),
];

/// True only when `table.column` is declared as a genuine SQLite
/// rowid alias. `PRAGMA table_info` cannot distinguish
/// `INTEGER PRIMARY KEY` (alias: inserts generate id = rowid) from
/// `INTEGER PRIMARY KEY DESC` (NOT an alias: id stays NULL and
/// `last_insert_rowid()` names a different row, so a lifecycle
/// update by id can mutate an older reservation — H14). The
/// declared SQL in sqlite_master is parsed fail-closed: only
/// `INTEGER PRIMARY KEY [ASC] [AUTOINCREMENT] [NOT NULL]` as a
/// column constraint, or a table-level single-column
/// `PRIMARY KEY(column)` over an INTEGER column, counts.
/// WITHOUT ROWID tables have no rowid alias at all.
fn rowid_alias_declared(conn: &Connection, table: &str, column: &str) -> Result<bool, String> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
            params![table],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("schema check failed: {e}"))?;
    let Some(sql) = sql else {
        return Ok(false);
    };
    let upper = sql.to_ascii_uppercase();
    if upper.contains("WITHOUT ROWID") {
        return Ok(false);
    }
    // Body between the first '(' and its matching last ')'.
    let Some(open) = sql.find('(') else {
        return Ok(false);
    };
    let Some(close) = sql.rfind(')') else {
        return Ok(false);
    };
    if close <= open {
        return Ok(false);
    }
    let body = &sql[open + 1..close];
    // Split top-level commas (parenthesis depth 0, outside quotes).
    let mut parts: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in body.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '\'' | '"' | '`' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '(' => {
                    depth += 1;
                    current.push(ch);
                }
                ')' => {
                    depth -= 1;
                    current.push(ch);
                }
                ',' if depth == 0 => {
                    parts.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    let unquote = |token: &str| -> String {
        token
            .trim()
            .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
            .to_ascii_lowercase()
    };
    for part in &parts {
        let tokens: Vec<String> = part
            .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
            .filter(|t| !t.is_empty())
            .map(|t| t.to_ascii_uppercase())
            .collect();
        if tokens.is_empty() {
            continue;
        }
        // Table-level PRIMARY KEY(column [ASC|DESC]): SQLite makes
        // a single INTEGER column a rowid alias here too.
        if tokens[0] == "PRIMARY" && tokens.get(1).map(|t| t.as_str()) == Some("KEY") {
            let cols: Vec<&String> = tokens[2..]
                .iter()
                .filter(|t| t.as_str() != "ASC" && t.as_str() != "DESC")
                .collect();
            if cols.len() == 1 && unquote(cols[0]) == column {
                return Ok(true);
            }
            continue;
        }
        if unquote(&tokens[0]) != column {
            continue;
        }
        // Column definition: INTEGER PRIMARY KEY [ASC]
        // [AUTOINCREMENT] [NOT NULL] and nothing else (DESC or any
        // other trailing constraint fails closed).
        let rest: Vec<&str> = tokens[1..].iter().map(|t| t.as_str()).collect();
        let mut i = 0;
        let expect = |rest: &[&str], i: usize, word: &str| rest.get(i) == Some(&word);
        if !expect(&rest, i, "INTEGER") {
            return Ok(false);
        }
        i += 1;
        if !expect(&rest, i, "PRIMARY") || !expect(&rest, i + 1, "KEY") {
            return Ok(false);
        }
        i += 2;
        if expect(&rest, i, "ASC") {
            i += 1;
        }
        if expect(&rest, i, "AUTOINCREMENT") {
            i += 1;
        }
        if expect(&rest, i, "NOT") && expect(&rest, i + 1, "NULL") {
            i += 2;
        }
        return Ok(i == rest.len());
    }
    Ok(false)
}

pub fn validate_schema(conn: &Connection, allow_migration_columns: bool) -> Result<(), String> {
    for (table, columns) in REQUIRED_SCHEMA {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|e| format!("schema check failed: {e}"))?;
        let present: Vec<(String, String, i64)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(|e| format!("schema check failed: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("schema check failed: {e}"))?;
        drop(stmt);
        if present.is_empty() {
            let r11_table = ["runner_epochs", "runtime_epoch", "task_intents"].contains(table);
            let r11_installed = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM meta WHERE key='round11_schema')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false);
            if allow_migration_columns
                && MIGRATION_TABLES.contains(table)
                && !(r11_table && r11_installed)
            {
                continue;
            }
            return Err(format!(
                "database is missing table {table}; refusing (a dropped table \
                 must never be silently recreated empty)"
            ));
        }
        for (column, decl) in *columns {
            match present.iter().find(|(name, _, _)| name == column) {
                // A migration column may be absent (migrate adds it
                // with a safe default); if present its type is
                // still checked below.
                None if allow_migration_columns
                    && MIGRATION_COLUMNS.contains(&(*table, *column)) =>
                {
                    continue;
                }
                None => {
                    return Err(format!(
                        "database table {table} is missing column {column}; refusing"
                    ))
                }
                Some((_, actual, _)) if !actual.eq_ignore_ascii_case(decl) => {
                    return Err(format!(
                    "database column {table}.{column} has type {actual}, expected {decl}; refusing"
                ))
                }
                _ => {}
            }
        }
        if let Some((_, pk_column)) = REQUIRED_PKS.iter().find(|(t, _)| t == table) {
            // Single-column uniqueness is required (H14): the
            // column being merely one member of a COMPOSITE primary
            // key does not make ON CONFLICT(column) work and does
            // not enforce identity uniqueness. Accept exactly a
            // one-column PK on it, or a non-partial unique index on
            // exactly it.
            let pk_columns: Vec<&str> = present
                .iter()
                .filter(|(_, _, pk)| *pk > 0)
                .map(|(name, _, _)| name.as_str())
                .collect();
            // Generated-ID tables (inserts omit id and rely on
            // last_insert_rowid) require the actual INTEGER
            // PRIMARY KEY rowid alias: a nullable UNIQUE id column
            // would leave id NULL and break call_started updates.
            // INTEGER primary keys (generated id, audit seq,
            // migration version) must be true rowid aliases.
            let integer_pk = present
                .iter()
                .any(|(name, decl, _)| name == pk_column && decl.eq_ignore_ascii_case("INTEGER"));
            let generated_id = *pk_column == "id" || integer_pk;
            let mut unique_single = pk_columns == vec![*pk_column]
                && (!generated_id || (integer_pk && rowid_alias_declared(conn, table, pk_column)?));
            if !unique_single && !generated_id {
                let mut stmt = conn
                    .prepare(&format!("PRAGMA index_list({table})"))
                    .map_err(|e| format!("schema check failed: {e}"))?;
                let indexes: Vec<(String, i64, i64)> = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(4).unwrap_or(0),
                        ))
                    })
                    .map_err(|e| format!("schema check failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("schema check failed: {e}"))?;
                drop(stmt);
                for (index_name, is_unique, is_partial) in indexes {
                    if is_unique == 0 || is_partial != 0 {
                        continue;
                    }
                    let mut stmt = conn
                        .prepare(&format!("PRAGMA index_info({index_name})"))
                        .map_err(|e| format!("schema check failed: {e}"))?;
                    let cols: Vec<String> = stmt
                        .query_map([], |row| row.get::<_, String>(2))
                        .map_err(|e| format!("schema check failed: {e}"))?
                        .collect::<Result<_, _>>()
                        .map_err(|e| format!("schema check failed: {e}"))?;
                    drop(stmt);
                    if cols == vec![pk_column.to_string()] {
                        unique_single = true;
                        break;
                    }
                }
            }
            if unique_single && generated_id {
                // Existing rows must already satisfy id = rowid;
                // a NULL/divergent id means lifecycle updates by
                // id would name the wrong row (H14).
                let divergent: i64 = conn
                    .query_row(
                        &format!(
                            "SELECT COUNT(*) FROM {table} \
                             WHERE {pk_column} IS NULL OR {pk_column} != rowid"
                        ),
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| format!("schema check failed: {e}"))?;
                if divergent > 0 {
                    return Err(format!(
                        "database table {table} has {divergent} row(s) whose \
                         {pk_column} is NULL or differs from rowid (not a \
                         rowid-alias ledger); refusing"
                    ));
                }
            }
            if !unique_single {
                return Err(format!(
                    "database table {table} lacks single-column uniqueness \
                     on {pk_column} (a composite primary key containing it \
                     is not enough; generated-id tables require the \
                     actual INTEGER PRIMARY KEY rowid alias (INTEGER \
                     PRIMARY KEY DESC and WITHOUT ROWID are not rowid \
                     aliases; a nullable UNIQUE id is refused); refusing \
                     (constraints are part of the schema)"
                ));
            }
        }
    }
    Ok(())
}

/// Transactional schema migrations. Version 2 adds the call_started
/// lifecycle, approval precondition/kind, and resolution fields.
/// (Pre-migration backup is the operator's `kancil backup`; automatic
/// pre-migration backup is a stated remaining gap.)
fn migrate(conn: &Connection) -> Result<(), String> {
    let installed: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key='round11_schema')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("schema migration marker lookup failed: {e}"))?;
    if installed {
        let valid: bool = conn
            .query_row(
                "SELECT COUNT(*)=1 AND MIN(id)=1 AND MIN(epoch)>0 FROM runtime_epoch",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("runtime epoch validation failed: {e}"))?;
        if !valid {
            return Err("runtime epoch missing or invalid; refusing to reset fencing state".into());
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS runner_epochs(runner_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS runtime_epoch(id INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, CHECK(id=1));
        INSERT OR IGNORE INTO runtime_epoch VALUES(1,1);
        CREATE TABLE IF NOT EXISTS task_intents(action_hash TEXT PRIMARY KEY, job_key TEXT NOT NULL,
            approval_id INTEGER NOT NULL, status TEXT NOT NULL);
        INSERT OR IGNORE INTO meta(key,value) VALUES('round11_schema','1');
        COMMIT;").map_err(|e| format!("schema migration failed: {e}"))?;
    let columns = |table: &str| -> Result<Vec<String>, String> {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|e| format!("migration probe failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("migration probe failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("migration probe failed: {e}"))
    };
    let add = |table: &str, column: &str, decl: &str| -> Result<(), String> {
        if !columns(table)?.iter().any(|c| c == column) {
            // Concurrent processes may add the same column first.
            match conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}")) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column") => {}
                Err(e) => {
                    return Err(format!("migration failed adding {table}.{column}: {e}"));
                }
            }
        }
        Ok(())
    };
    add("reservations", "agent_identity", "TEXT NOT NULL DEFAULT ''")?;
    add("reservations", "lease_expires_ts", "INTEGER")?;
    add("reservations", "call_started_ts", "INTEGER")?;
    add("reservations", "resolved_reason", "TEXT")?;
    add("reservations", "resolved_by", "TEXT")?;
    add("approvals", "kind", "TEXT NOT NULL DEFAULT 'task'")?;
    add("approvals", "action_json", "TEXT NOT NULL DEFAULT ''")?;
    add("approvals", "precondition", "TEXT NOT NULL DEFAULT ''")?;
    add("approvals", "operator_uid", "INTEGER")?;
    add("approvals", "consumed_by_uid", "INTEGER")?;
    add("tool_intents", "pid", "INTEGER")?;
    add("steps", "tool_turn_json", "TEXT NOT NULL DEFAULT ''")?;
    add("steps", "claim_runner", "TEXT NOT NULL DEFAULT ''")?;
    add("tool_intents", "step_key", "TEXT NOT NULL DEFAULT ''")?;
    add("tool_intents", "effect_key", "TEXT NOT NULL DEFAULT ''")?;
    add("tool_intents", "claim_runner", "TEXT NOT NULL DEFAULT ''")?;
    // Identity fence (N2), transactional and crash/concurrency
    // safe: the first open of a ledger that already holds work
    // rows under pre-stable step identities (step keys changed when
    // agent names left the key, again when identical-agent slots
    // entered the v3 key, and tool effects gained a stable effect
    // identity; older ledgers also predate stable execution
    // identities) fences runs until the operator
    // reconciles and clears it explicitly. The marker is written
    // in the SAME transaction as the fence decision, so an
    // interrupted or concurrent migration can never skip fencing:
    // whichever process commits first decides, the rest see the
    // marker. Counts include call_started reservations and every
    // non-terminal/cancelled/completed row whose identity or
    // per-task accounting cannot be rekeyed automatically.
    {
        let fence_tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("migration fence transaction failed: {e}"))?;
        // The v4 marker is deliberately NEW: a ledger carrying
        // only the older v3 marker plus completed old-key steps
        // must be re-fenced, never silently trusted (N2).
        // BEGIN IMMEDIATE semantics via a write first: taking the
        // reserved lock before reading the marker serializes
        // concurrent migrators.
        fence_tx
            .execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_ts) \
                 VALUES (4, ?1)",
                params![now_unix() as i64],
            )
            .map_err(|e| format!("migration fence lock failed: {e}"))?;
        let marker: Option<String> = fence_tx
            .query_row(
                "SELECT value FROM meta WHERE key='identity_fence_checked_v4'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("migration fence probe failed: {e}"))?;
        if marker.is_none() {
            let prior: i64 = fence_tx
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM reservations) \
                          + (SELECT COUNT(*) FROM tool_intents) \
                          + (SELECT COUNT(*) FROM steps) \
                          + (SELECT COUNT(*) FROM cancelled_tasks) \
                          + (SELECT COUNT(*) FROM tasks)",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            if prior > 0 {
                fence_tx
                    .execute(
                        "INSERT OR IGNORE INTO meta (key, value) \
                         VALUES ('identity_fence', ?1)",
                        params![format!(
                            "ledger with {prior} pre-stable-identity row(s) \
                             (unknown/reserved/call_started charges, tool \
                             intents, cancellations, completed tasks whose \
                             step/per-task identity cannot be rekeyed \
                             automatically); reconcile them, then run \
                             `kancil identity-fence --clear --reason TEXT`"
                        )],
                    )
                    .map_err(|e| format!("migration fence record failed: {e}"))?;
            }
            fence_tx
                .execute(
                    "INSERT OR IGNORE INTO meta (key, value) \
                     VALUES ('identity_fence_checked_v4', ?1)",
                    params![now_unix().to_string()],
                )
                .map_err(|e| format!("migration fence marker failed: {e}"))?;
        }
        fence_tx
            .commit()
            .map_err(|e| format!("migration fence commit failed: {e}"))?;
    }
    add("cancelled_tasks", "job_key", "TEXT NOT NULL DEFAULT ''")?;
    // Legacy empty-key cancellations matched FUTURE jobs with that
    // task id; they are unsafe and are dropped, never honoured.
    let _ = conn.execute("DELETE FROM cancelled_tasks WHERE job_key=''", []);
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_ts) VALUES (2, ?1)",
        params![now_unix() as i64],
    )
    .map_err(|e| format!("migration record failed: {e}"))?;
    Ok(())
}

/// Verified audit-export checkpoint: the seq,
/// byte offset, and tip hash of the log prefix a full scan (or a
/// synced append) verified, plus the file identity at that
/// moment. A later export whose file still matches dev/ino/
/// size/mtime/ctime exactly — and whose checkpoint tip still
/// matches the outbox — skips the full scan. ANY difference
/// (truncated, replaced, modified, appended by a crashed
/// exporter) falls back to the full streaming verification, so
/// the checkpoint can only ever save work, never skip a check
/// that would have caught a changed file. ctime cannot be reset
/// by utimens, so same-size edits are caught too.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditCheckpoint {
    seq: i64,
    offset: u64,
    tip: String,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

fn audit_file_identity(path: &Path) -> Option<(u64, u64, u64, i64, i64, i64, i64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta.dev(),
            meta.ino(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn load_audit_checkpoint(conn: &Connection) -> Option<AuditCheckpoint> {
    let value: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key='audit_export_checkpoint_v1'",
            [],
            |row| row.get(0),
        )
        .optional()
        .ok()??;
    let mut parts = value.split(':');
    let seq: i64 = parts.next()?.parse().ok()?;
    let offset: u64 = parts.next()?.parse().ok()?;
    let tip = parts.next()?.to_string();
    let dev: u64 = parts.next()?.parse().ok()?;
    let ino: u64 = parts.next()?.parse().ok()?;
    let size: u64 = parts.next()?.parse().ok()?;
    let mtime: i64 = parts.next()?.parse().ok()?;
    let mtime_nsec: i64 = parts.next()?.parse().ok()?;
    let ctime: i64 = parts.next()?.parse().ok()?;
    let ctime_nsec: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || seq < 0 || tip.len() != 64 {
        return None;
    }
    Some(AuditCheckpoint {
        seq,
        offset,
        tip,
        dev,
        ino,
        size,
        mtime,
        mtime_nsec,
        ctime,
        ctime_nsec,
    })
}

fn store_audit_checkpoint(
    tx: &Transaction,
    checkpoint: Option<&AuditCheckpoint>,
) -> Result<(), String> {
    match checkpoint {
        Some(cp) => {
            let value = format!(
                "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                cp.seq,
                cp.offset,
                cp.tip,
                cp.dev,
                cp.ino,
                cp.size,
                cp.mtime,
                cp.mtime_nsec,
                cp.ctime,
                cp.ctime_nsec
            );
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('audit_export_checkpoint_v1', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value=?1",
                params![value],
            )
            .map_err(|e| format!("audit checkpoint store failed: {e}"))?;
        }
        None => {
            tx.execute(
                "DELETE FROM meta WHERE key='audit_export_checkpoint_v1'",
                [],
            )
            .map_err(|e| format!("audit checkpoint clear failed: {e}"))?;
        }
    }
    Ok(())
}

impl Store {
    pub fn open(
        state_path: &Path,
        log_path: &Path,
        audit_key: Option<Vec<u8>>,
    ) -> Result<Store, String> {
        Self::open_inner(state_path, log_path, audit_key, false, false)
    }

    fn open_inner(
        state_path: &Path,
        log_path: &Path,
        audit_key: Option<Vec<u8>>,
        allow_restore_journal: bool,
        // True when the caller already holds the ordered lock set
        // from acquire_log_lock, which includes the open-lock:
        // re-acquiring it would self-deadlock on an aliased inode.
        held_open_lock: bool,
    ) -> Result<Store, String> {
        // Canonical identities: symlink aliases of one DB/log share
        // the restore journal, export locks, and sidecars.
        let state_owned = canonical_file_path(state_path);
        let log_owned = canonical_file_path(log_path);
        let state_path = state_owned.as_path();
        let log_path = log_owned.as_path();
        if let Some(parent) = state_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_private_dir(parent)?;
            }
        }
        if let Some(parent) = log_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_private_dir(parent)?;
            }
        }
        check_regular_file(state_path, "state DB")?;
        check_regular_file(log_path, "audit log")?;
        // Distinct identities: state/log/open-lock/export-lock
        // aliasing one another is refused before any flock.
        for (a, b) in [
            (state_path, log_path),
            (state_path, &sidecar_path(state_path, ".open-lock")),
            (log_path, &sidecar_path(state_path, ".open-lock")),
            (log_path, &sidecar_path(state_path, ".export-lock")),
            (state_path, &sidecar_path(log_path, ".export-lock")),
        ] {
            if a == b || same_file_identity(a, b) {
                return Err(format!(
                    "{} aliases {}; refusing (choose distinct state/log paths)",
                    a.display(),
                    b.display()
                ));
            }
        }
        // Serialize open/schema/migrate across processes: two
        // concurrent first opens of a fresh DB must never see each
        // other's half-created schema. Held only for this open.
        let _open_lock = if held_open_lock {
            None
        } else {
            Some(acquire_open_lock(state_path)?)
        };
        // Only a nonexistent DB is fresh. An existing zero-byte file
        // is an unusable ledger with no UID history, not a blank
        // slate to record operators into silently (M17).
        let created_fresh = std::fs::metadata(state_path).is_err();
        let journal = sidecar_path(state_path, ".restore-journal");
        if journal.exists() && !allow_restore_journal {
            return Err(format!(
                "an interrupted restore journal exists ({}); re-run \
                 `kancil restore <backup-dir>` to complete it before any \
                 new effects",
                journal.display()
            ));
        }
        let conn = Connection::open(state_path)
            .map_err(|e| format!("cannot open state {}: {e}", state_path.display()))?;
        conn.busy_timeout(Duration::from_millis(10_000))
            .map_err(|e| format!("state busy_timeout failed: {e}"))?;
        // Concurrent processes opening a fresh DB can race the WAL switch;
        // retry briefly instead of failing the run.
        let mut pragma_attempt = 0;
        loop {
            match conn.execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
            ) {
                Ok(()) => break,
                Err(e) if e.to_string().contains("locked") && pragma_attempt < 50 => {
                    pragma_attempt += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(format!("state pragmas failed: {e}")),
            }
        }
        // Corruption: never silently reinitialize over a corrupt DB.
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap_or_else(|_| "unknown".to_string());
        if integrity != "ok" {
            return Err(format!(
                "state database {} failed integrity_check ({integrity}); \
                 refusing new effects. Restore from backup with \
                 `kancil restore <backup-dir>`; `kancil log --verify` still works.",
                state_path.display()
            ));
        }
        // A pre-existing DB that is partly ours must be wholly ours:
        // validate before CREATE TABLE IF NOT EXISTS could recreate
        // a dropped table empty (H14). A brand-new DB has no tables.
        {
            let existing_tables: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
                     AND name IN ('tasks','steps','reservations','approvals',\
                     'audit_outbox','audit_anchors','tool_intents',\
                     'cancelled_tasks','operator_actions','meta','schema_migrations')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| format!("state schema probe failed: {e}"))?;
            if existing_tables > 0 {
                validate_schema(&conn, true).map_err(|e| {
                    format!(
                        "state database {} has an incomplete schema ({e}); \
                         refusing new effects. Restore from backup with \
                         `kancil restore <backup-dir>`.",
                        state_path.display()
                    )
                })?;
            } else if !created_fresh {
                let any_tables: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| format!("state schema probe failed: {e}"))?;
                if any_tables > 0 {
                    return Err(format!(
                        "state database {} contains tables but none of Kancil's; \
                         refusing to adopt a foreign database",
                        state_path.display()
                    ));
                }
            }
        }
        let mut schema_attempt = 0;
        loop {
            match conn.execute_batch(SCHEMA) {
                Ok(()) => break,
                Err(e) if e.to_string().contains("locked") && schema_attempt < 50 => {
                    schema_attempt += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(format!("state schema failed: {e}")),
            }
        }
        let mut migrate_attempt = 0;
        loop {
            match migrate(&conn) {
                Ok(()) => break,
                Err(e) if e.contains("locked") && migrate_attempt < 50 => {
                    migrate_attempt += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
        // Status-domain validation: a corrupted/crafted status must
        // fail closed, never silently drop out of money accounting
        // or clear an unknown hold.
        for (table, allowed) in [
            (
                "reservations",
                &["reserved", "call_started", "settled", "unknown", "released"][..],
            ),
            (
                "tool_intents",
                &["started", "completed", "unknown", "failed", "resolved"][..],
            ),
            (
                "steps",
                &[
                    "started",
                    "completed",
                    "unknown",
                    "failed",
                    "parked",
                    "awaiting_approval",
                ][..],
            ),
            (
                "approvals",
                &[
                    "pending", "approved", "used", "rejected", "expired", "resolved",
                ][..],
            ),
        ] {
            let mut stmt = conn
                .prepare(&format!("SELECT DISTINCT status FROM {table}"))
                .map_err(|e| format!("status domain check failed: {e}"))?;
            let statuses: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .map_err(|e| format!("status domain check failed: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("status domain check failed: {e}"))?;
            drop(stmt);
            if let Some(bad) = statuses.iter().find(|st| !allowed.contains(&st.as_str())) {
                return Err(format!(
                    "state database {table} contains unrecognized status {bad:?}; \
                     refusing new effects (corrupt or crafted ledger; restore \
                     from backup)"
                ));
            }
        }
        if created_fresh {
            // DB/WAL/SHM directory entries durable before first effect.
            sync_parent_dir(state_path)?;
        }
        // Permissions are part of the guarantee: failures propagate.
        chmod_0600_checked(state_path)?;
        for suffix in ["-wal", "-shm"] {
            let sidecar = sidecar_path(state_path, suffix);
            if sidecar.exists() {
                chmod_0600_checked(&sidecar)?;
            }
        }
        if log_path.exists() {
            chmod_0600_checked(log_path)?;
        }
        Ok(Store {
            conn,
            log_path: log_path.to_path_buf(),
            state_path: state_path.to_path_buf(),
            audit_key,
            created_fresh,
            runner_lock: None,
            runner_id: None,
            runner_token: None,
            participation: None,
            state_identity: path_identity(state_path),
        })
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Restore fence, re-checked before effects: a process that was
    /// already open when a restore journal appeared must not start
    /// new work against the state being replaced (H15).
    /// Pre-stable-identity ledger fence (N2), set at migration when
    /// non-terminal rows keyed by old identities exist.
    pub fn check_identity_fence(&self) -> Result<(), String> {
        let fence: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='identity_fence'",
                [],
                |row| row.get(0),
            )
            .ok();
        match fence {
            Some(reason) => Err(format!(
                "identity fence: {reason}; runs are refused until reconciled"
            )),
            None => Ok(()),
        }
    }

    /// Audited operator clearing of the identity fence after manual
    /// reconciliation of old-identity unknown work (N2). Records
    /// the ACTUAL caller and their reason in operator_actions AND
    /// as a chained audit event, exported before returning.
    pub fn clear_identity_fence(
        &mut self,
        config: &Config,
        operator: &str,
        reason: &str,
    ) -> Result<bool, String> {
        if reason.trim().is_empty() {
            return Err("identity-fence --clear requires --reason TEXT (what was \
                 reconciled); refusing without it"
                .to_string());
        }
        self.check_restore_fence()?;
        let removed = {
            let tx = begin_tx(&mut self.conn)?;
            let removed = tx
                .execute("DELETE FROM meta WHERE key='identity_fence'", [])
                .map_err(|e| format!("identity fence clear failed: {e}"))?;
            if removed > 0 {
                let detail =
                    format!("identity fence cleared by {operator} after reconciliation: {reason}");
                // The chained audit event caps result_summary at
                // 4096 chars: a long reason must still be fully
                // represented in the chain via its SHA-256 digest
                // and length (full text stays in operator_actions).
                let audit_detail = if detail.chars().count() <= 4096 {
                    detail.clone()
                } else {
                    format!(
                        "identity fence cleared by {operator} after \
                         reconciliation: reason_sha256={} reason_chars={} \
                         reason_prefix={}",
                        sha256_hex(reason.as_bytes()),
                        reason.chars().count(),
                        reason.chars().take(512).collect::<String>()
                    )
                };
                tx.execute(
                    "INSERT INTO operator_actions (ts_unix, operator, action, detail) \
                     VALUES (?1, ?2, 'identity_fence_cleared', ?3)",
                    params![now_unix() as i64, operator, detail],
                )
                .map_err(|e| format!("identity fence audit failed: {e}"))?;
                audit_tx(
                    &tx,
                    &AuditEvent {
                        event: "identity_fence_cleared".to_string(),
                        team: config.team.name.clone(),
                        agent: "-".to_string(),
                        task_id: "-".to_string(),
                        status: "cleared".to_string(),
                        task_summary: String::new(),
                        result_summary: audit_detail,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        cost_micro: None,
                        action_hash: None,
                        duration_ms: 0,
                    },
                    self.audit_key.as_deref(),
                )?;
            }
            tx.commit()
                .map_err(|e| format!("identity fence clear commit failed: {e}"))?;
            removed
        };
        if removed > 0 {
            self.export_audit()?;
        }
        Ok(removed > 0)
    }

    pub fn check_restore_fence(&self) -> Result<(), String> {
        if let Some(opened) = self.state_identity {
            if path_identity(&self.state_path) != Some(opened) {
                return Err(
                    "state database was replaced (restore) since this process                      opened it; refusing to write into the old file — re-run                      the command"
                        .to_string(),
                );
            }
        }
        let journal = sidecar_path(&self.state_path, ".restore-journal");
        if journal.exists() {
            return Err(format!(
                "an interrupted restore journal exists ({}); re-run \
                 `kancil restore <backup-dir>` to complete it before any \
                 new effects",
                journal.display()
            ));
        }
        Ok(())
    }

    /// Export committed outbox entries to the JSONL log, in sequence
    /// order, fsyncing file and directory before marking rows exported.
    /// Recovery: a partial last line (crash mid-append) is truncated back
    /// to the last complete, contiguous entry before resuming, so its
    /// sequence is re-exported from the outbox with no gap and no
    /// duplicate; the recovery itself is recorded as a new audit event.
    /// A gap, or a file ahead of the outbox, halts export (fail closed)
    /// rather than skipping or renumbering.
    pub fn export_audit(&mut self) -> Result<(), String> {
        self.check_restore_fence()?;
        // Cross-process lock across scan + partial-tail recovery +
        // append + mark-exported: two exporters can never duplicate
        // or truncate each other's entries.
        let _lock = acquire_log_lock(&self.state_path, &self.log_path)?;
        self.export_audit_inner(true)
    }

    fn export_audit_inner(&mut self, record_recovery: bool) -> Result<(), String> {
        // Scan the existing file streaming: validate contiguity, the
        // hash chain contents, and find a partial tail. Caller holds
        // the cross-process export lock.
        let mut present_max: i64 = 0;
        let mut truncate_to: Option<u64> = None;
        let mut present_mismatch = false;
        let mut verified_offset: u64 = 0;
        let mut verified_tip = GENESIS_HASH.to_string();
        // Fast path (A5): an unchanged file whose checkpoint tip
        // still matches the outbox needs no scan. Anything else
        // falls through to full verification below.
        let mut checkpoint_hit = false;
        if let Some(cp) = load_audit_checkpoint(&self.conn) {
            let (db_max, exported_max, unexported, tip_ok): (i64, i64, i64, bool) = self
                .conn
                .query_row(
                    "SELECT COALESCE(MAX(seq),0), \
                            COALESCE(MAX(CASE WHEN exported=1 THEN seq END),0), \
                            COALESCE(SUM(exported=0),0), \
                            COALESCE((SELECT hash FROM audit_outbox WHERE seq=?1),'')=?2 \
                     FROM audit_outbox",
                    params![cp.seq, cp.tip],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(|e| format!("audit checkpoint query failed: {e}"))?;
            let tip_ok = tip_ok || (cp.seq == 0 && cp.tip == GENESIS_HASH);
            if tip_ok && exported_max <= cp.seq && cp.seq <= db_max && cp.offset == cp.size {
                if let Some((dev, ino, size, mtime, mtime_nsec, ctime, ctime_nsec)) =
                    audit_file_identity(&self.log_path)
                {
                    if (dev, ino, size, mtime, mtime_nsec, ctime, ctime_nsec)
                        == (
                            cp.dev,
                            cp.ino,
                            cp.size,
                            cp.mtime,
                            cp.mtime_nsec,
                            cp.ctime,
                            cp.ctime_nsec,
                        )
                    {
                        present_max = cp.seq;
                        verified_offset = cp.offset;
                        verified_tip = cp.tip.clone();
                        checkpoint_hit = true;
                        if present_max == db_max && unexported == 0 {
                            return Ok(());
                        }
                    }
                }
            }
        }
        if !checkpoint_hit {
            match open_log_readonly(&self.log_path) {
                Ok(file) => {
                    use std::io::BufRead;
                    let mut reader = std::io::BufReader::new(file);
                    let mut offset: u64 = 0;
                    let mut expected: i64 = 1;
                    let mut prev_hash = GENESIS_HASH.to_string();
                    loop {
                        let mut raw: Vec<u8> = Vec::new();
                        use std::io::Read as _;
                        let n = reader
                            .by_ref()
                            .take(1_048_578)
                            .read_until(b'\n', &mut raw)
                            .map_err(|e| {
                                format!("cannot read log {}: {e}", self.log_path.display())
                            })?;
                        if n == 0 {
                            break;
                        }
                        if raw.len() > 1_048_576 {
                            return Err(format!(
                                "audit export halted: log {} has a line over 1 MiB",
                                self.log_path.display()
                            ));
                        }
                        let terminated = raw.ends_with(b"\n");
                        let line: &[u8] = if terminated {
                            &raw[..raw.len() - 1]
                        } else {
                            &raw
                        };
                        let next_offset = offset + raw.len() as u64;
                        if line.iter().all(|b| b.is_ascii_whitespace()) {
                            offset = next_offset;
                            continue;
                        }
                        let parsed = std::str::from_utf8(line)
                            .ok()
                            .and_then(|t| serde_json::from_str::<LogEntry>(t).ok());
                        // Verify entry CONTENTS, not just seq/linkage: a
                        // modified entry with intact seq/prev_hash halts.
                        let content_ok = match &parsed {
                            Some(entry) => {
                                let entry_key =
                                    if is_hmac_alg(&entry.hash_alg) {
                                        match self.audit_key.as_deref() {
                                            Some(k) => Some(k),
                                            None => return Err(
                                                "audit export halted: entries are HMAC-chained \
                                             but no audit key is available to verify them"
                                                    .to_string(),
                                            ),
                                        }
                                    } else {
                                        None
                                    };
                                hash_entry(entry, entry_key) == entry.hash
                            }
                            None => false,
                        };
                        match parsed {
                            Some(entry)
                                if terminated
                                    && content_ok
                                    && entry.seq == expected
                                    && entry.prev_hash == prev_hash =>
                            {
                                // Compare against the DB outbox per entry
                                // (streaming; no retained hash list).
                                let db_entry = outbox_entry(&self.conn, entry.seq).ok();
                                if db_entry.as_ref().map(|e| serde_json::to_string(e).ok())
                                    != Some(serde_json::to_string(&entry).ok())
                                {
                                    present_mismatch = true;
                                }
                                prev_hash = entry.hash.clone();
                                present_max = entry.seq;
                                expected += 1;
                                offset = next_offset;
                            }
                            _ => {
                                // Partial/corrupt LAST line (no newline):
                                // truncate it; its sequence was never
                                // consumed and is re-exported. A corrupt
                                // terminated line is tampering: halt.
                                if !terminated {
                                    truncate_to = Some(offset);
                                    break;
                                }
                                return Err(format!(
                                    "audit export halted: log {} has a gap, corrupt, or \
                                 modified entry before the tail (expected seq {expected}); \
                                 refusing to skip or renumber. Investigate, or \
                                 restore from backup.",
                                    self.log_path.display()
                                ));
                            }
                        }
                    }
                    verified_offset = truncate_to.unwrap_or(offset);
                    verified_tip = prev_hash;
                }
                Err(e) if e.contains("missing audit log") => {}
                Err(e) => return Err(e),
            }
        } // end full scan (checkpoint miss)
        if let Some(len) = truncate_to {
            check_regular_file(&self.log_path, "audit log")?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let file = options
                .open(&self.log_path)
                .map_err(|e| format!("cannot open log {}: {e}", self.log_path.display()))?;
            file.set_len(len)
                .map_err(|e| format!("cannot truncate partial audit line: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("cannot sync log {}: {e}", self.log_path.display()))?;
        }
        let tx = begin_tx(&mut self.conn)?;
        let (db_max, exported_max): (i64, i64) = tx
            .query_row(
                "SELECT COALESCE(MAX(seq),0), \
                        COALESCE(MAX(CASE WHEN exported=1 THEN seq END),0) \
                 FROM audit_outbox",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| format!("audit export query failed: {e}"))?;
        // Rows already marked exported but missing
        // from the log file (log truncated/deleted/shortened)
        // are re-exported below AND recorded with an
        // audit_recovery event — never silently restored.
        let missing_exported = exported_max > present_max;
        if present_mismatch {
            return Err(format!(
                "audit export halted: log {} entries do not match the state DB \
                 outbox (modified or unrelated log); refusing to mark or append",
                self.log_path.display()
            ));
        }
        if present_max > db_max {
            return Err(format!(
                "audit export halted: log file is ahead of the state DB \
                 (file seq {present_max}, outbox seq {db_max}); refusing to \
                 renumber. Investigate, or restore from backup."
            ));
        }
        let mut stmt = tx
            .prepare(
                "SELECT seq, ts_unix, event, team, agent, task_id, status, task_summary,
                 result_summary, prompt_tokens, completion_tokens, total_tokens, cost_micro,
                 cost_usd, action_hash, duration_ms, prev_hash, hash, hash_alg
                 FROM audit_outbox WHERE seq > ?1 ORDER BY seq",
            )
            .map_err(|e| format!("audit export query failed: {e}"))?;
        let rows = stmt
            .query_map(params![present_max], |row| {
                Ok(LogEntry {
                    seq: row.get(0)?,
                    ts_unix: row.get::<_, i64>(1)? as u64,
                    event: row.get(2)?,
                    team: row.get(3)?,
                    agent: row.get(4)?,
                    task_id: row.get(5)?,
                    status: row.get(6)?,
                    task_summary: row.get(7)?,
                    result_summary: row.get(8)?,
                    prompt_tokens: row.get::<_, i64>(9)? as u64,
                    completion_tokens: row.get::<_, i64>(10)? as u64,
                    total_tokens: row.get::<_, i64>(11)? as u64,
                    cost_micro: row.get(12)?,
                    cost_usd: row.get(13)?,
                    action_hash: row.get(14)?,
                    duration_ms: row.get::<_, i64>(15)? as u64,
                    prev_hash: row.get(16)?,
                    hash: row.get(17)?,
                    hash_alg: row.get(18)?,
                })
            })
            .map_err(|e| format!("audit export query failed: {e}"))?;
        let mut suffix: Vec<LogEntry> = Vec::new();
        for row in rows {
            suffix.push(row.map_err(|e| format!("audit export row failed: {e}"))?);
        }
        drop(stmt);
        // Pre-validate the whole suffix before writing any bytes:
        // a forged/gapped/downgraded outbox row must halt export,
        // never be laundered into the log and checkpoint-masked.
        {
            let prefix_hmac: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM audit_outbox WHERE seq<=?1 \
                     AND hash_alg IN ('hmac-sha256','hmac-sha256-v2')",
                    params![present_max],
                    |row| row.get(0),
                )
                .map_err(|e| format!("audit export query failed: {e}"))?;
            let mut seen_hmac = prefix_hmac > 0;
            let mut expect_prev = verified_tip.clone();
            for (expect_seq, entry) in (present_max + 1..).zip(suffix.iter()) {
                let key = if is_hmac_alg(&entry.hash_alg) {
                    seen_hmac = true;
                    match self.audit_key.as_deref() {
                        Some(k) => Some(k),
                        None => {
                            return Err("audit export halted: suffix is HMAC-chained but no \
                                 audit key is available; refusing to append"
                                .to_string())
                        }
                    }
                } else if is_plain_alg(&entry.hash_alg) {
                    if seen_hmac {
                        return Err(format!(
                            "audit export halted: plain-hash entry at seq {} after \
                             HMAC entries; refusing to append a downgrade",
                            entry.seq
                        ));
                    }
                    None
                } else {
                    return Err(format!(
                        "audit export halted: unknown hash algorithm {:?} at seq {}; \
                         refusing to append",
                        entry.hash_alg, entry.seq
                    ));
                };
                if entry.seq != expect_seq
                    || entry.prev_hash != expect_prev
                    || hash_entry(entry, key) != entry.hash
                {
                    return Err(format!(
                        "audit export halted: outbox suffix entry seq {} is gapped, \
                         unlinked, or forged; refusing to append or checkpoint",
                        entry.seq
                    ));
                }
                expect_prev = entry.hash.clone();
            }
        }
        // Recovery evidence is created in THIS transaction and
        // appended in THIS export: a crash/failure can never heal
        // a truncation silently without its audit_recovery record.
        let mut recovery_reasons: Vec<String> = Vec::new();
        if truncate_to.is_some() {
            recovery_reasons.push(format!(
                "partial last audit line truncated to seq {present_max}; \
                 exporter resumed from the outbox with no gap"
            ));
        }
        if missing_exported {
            recovery_reasons.push(format!(
                "exported audit entries seq {}..={exported_max} were missing \
                 from the log file; re-exported from the outbox with no gap",
                present_max + 1
            ));
        }
        if !recovery_reasons.is_empty() && record_recovery {
            let event = AuditEvent {
                event: "audit_recovery".to_string(),
                team: String::new(),
                agent: "-".to_string(),
                task_id: "-".to_string(),
                status: "recovered".to_string(),
                task_summary: String::new(),
                result_summary: recovery_reasons.join("; "),
                prompt_tokens: 0,
                completion_tokens: 0,
                cost_micro: None,
                action_hash: None,
                duration_ms: 0,
            };
            let seq = audit_tx(&tx, &event, self.audit_key.as_deref())?;
            suffix.push(outbox_entry(&tx, seq)?);
        }
        let mut exported_up_to = present_max;
        let mut appended_bytes: u64 = 0;
        let mut appended_tip = verified_tip.clone();
        let mut out_file: Option<std::fs::File> = None;
        for entry in &suffix {
            if out_file.is_none() {
                let mut options = std::fs::OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                check_regular_file(&self.log_path, "audit log")?;
                out_file =
                    Some(options.open(&self.log_path).map_err(|e| {
                        format!("cannot open log {}: {e}", self.log_path.display())
                    })?);
            }
            let line = serde_json::to_string(&entry)
                .map_err(|e| format!("cannot serialize audit entry: {e}"))?;
            if line.len() + 1 > 1_048_576 {
                return Err("audit export halted: an entry exceeds the 1 MiB line cap; \
                     refusing to write a log our own reader would reject"
                    .to_string());
            }
            writeln!(out_file.as_mut().expect("opened above"), "{line}")
                .map_err(|e| format!("cannot write log {}: {e}", self.log_path.display()))?;
            appended_bytes += line.len() as u64 + 1;
            appended_tip = entry.hash.clone();
            exported_up_to = entry.seq;
        }
        if let Some(file) = out_file {
            file.sync_all()
                .map_err(|e| format!("cannot sync log {}: {e}", self.log_path.display()))?;
            drop(file);
            sync_parent_dir(&self.log_path)?;
        }
        tx.execute(
            "UPDATE audit_outbox SET exported=1 WHERE seq <= ?1",
            params![exported_up_to],
        )
        .map_err(|e| format!("audit export mark failed: {e}"))?;
        // Checkpoint the verified prefix in the same transaction
        // (A5). Offset = verified bytes + appended bytes; the
        // identity is statted after the append sync above.
        let new_offset = truncate_to.unwrap_or(verified_offset) + appended_bytes;
        let checkpoint = audit_file_identity(&self.log_path).and_then(
            |(dev, ino, size, mtime, mtime_nsec, ctime, ctime_nsec)| {
                if size == new_offset {
                    Some(AuditCheckpoint {
                        seq: exported_up_to,
                        offset: new_offset,
                        tip: appended_tip.clone(),
                        dev,
                        ino,
                        size,
                        mtime,
                        mtime_nsec,
                        ctime,
                        ctime_nsec,
                    })
                } else {
                    None
                }
            },
        );
        store_audit_checkpoint(&tx, checkpoint.as_ref())?;
        tx.commit()
            .map_err(|e| format!("audit export commit failed: {e}"))?;
        Ok(())
    }

    /// Audit-only transaction (no money/state change), then export.
    pub fn audit(&mut self, event: &AuditEvent) -> Result<(), String> {
        self.check_restore_fence()?;
        {
            let tx = begin_tx(&mut self.conn)?;
            audit_tx(&tx, event, self.audit_key.as_deref())?;
            tx.commit()
                .map_err(|e| format!("audit commit failed: {e}"))?;
        }
        self.export_audit()
    }

    /// Recovery scanner. A step left `started` by a dead process:
    /// - reservation still `reserved` (no `call_started` record): no
    ///   request bytes were ever sent, so the reservation is released
    ///   and the step may safely run again;
    /// - reservation `call_started`: the call may have been charged, so
    ///   it becomes `unknown`, held against caps, never auto-retried.
    ///
    /// Expired approvals are marked expired. Runs at the start of
    /// run/status/approve/reject and the operator commands.
    /// Acquire the runner flock for this Store (held until drop).
    /// Returns false when another runner already holds it; the
    /// caller may still run concurrently (step claims + heartbeat
    /// leases protect).
    pub fn acquire_runner_lock(&mut self, runner_id: &str) -> Result<bool, String> {
        self.participation = Some(
            participation_lock(&self.state_path, false)?
                .ok_or("restore busy: exclusive participation lock held")?,
        );
        self.check_restore_fence()?;
        self.runner_id = Some(runner_id.to_string());
        self.register_runner_lease(runner_id)?;
        if self.runner_lock.is_some() {
            return Ok(true);
        }
        match try_runner_lock(&self.state_path)? {
            Some(file) => {
                self.runner_lock = Some(file);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Insert-only registration: an identity cannot adopt an existing
    /// or fenced runner. Heartbeat renewal is a separate guarded UPDATE.
    pub fn register_runner_lease(&mut self, runner_id: &str) -> Result<(), String> {
        let now = now_unix() as i64;
        let tx = begin_tx(&mut self.conn)?;
        tx.execute(
            "INSERT INTO runners (runner_id, pid, lease_expires_ts, started_ts) \
                 VALUES (?1, ?2, ?3, ?4)",
            params![
                runner_id,
                std::process::id() as i64,
                now + RUNNER_LEASE_SECS,
                now
            ],
        )
        .map_err(|e| format!("runner lease registration failed: {e}"))?;
        tx.execute(
            "INSERT INTO runner_epochs(runner_id,epoch) VALUES (?1,1)",
            params![runner_id],
        )
        .map_err(|e| format!("runner epoch registration failed: {e}"))?;
        let incarnation = tx
            .query_row("SELECT epoch FROM runtime_epoch WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("runtime epoch lookup failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("runner registration commit failed: {e}"))?;
        self.runner_token = Some(RunnerToken {
            id: runner_id.into(),
            epoch: 1,
            incarnation,
            heartbeat_failed: Default::default(),
            progress_base: Instant::now(),
            last_progress_ms: Default::default(),
        });
        Ok(())
    }

    pub fn has_runner_lock(&self) -> bool {
        self.runner_lock.is_some()
    }

    pub fn recover(&mut self, team: &str) -> Result<usize, String> {
        self.check_restore_fence()?;
        // An expired lease permits revocation only after acquiring its
        // operation lock; it is not proof of process death. A healthy
        // foreign lease is never overridden by the legacy flock.
        let _temp_lock;
        let lock_held = if self.runner_lock.is_some() {
            _temp_lock = None;
            true
        } else {
            _temp_lock = try_runner_lock(&self.state_path)?;
            _temp_lock.is_some()
        };
        let my_runner = self.runner_id.clone();
        let mut recovered = 0usize;
        {
            let tx = begin_tx(&mut self.conn)?;
            bump_clock_high_water(&tx);
            // Keep operation locks until COMMIT: no suspended owner can
            // pass admission between revocation and recovery writes.
            let mut fenced_locks = std::collections::HashMap::new();
            let expired: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT r.runner_id FROM runners r                          LEFT JOIN runner_epochs e ON e.runner_id=r.runner_id                          WHERE r.lease_expires_ts<=?1 AND (COALESCE(e.epoch,1)<=1                            OR EXISTS(SELECT 1 FROM steps st WHERE st.claim_runner=r.runner_id AND st.status='started')                            OR EXISTS(SELECT 1 FROM tool_intents ti WHERE ti.claim_runner=r.runner_id AND ti.status='started'))",
                    )
                    .map_err(|e| format!("fence scan failed: {e}"))?;
                let rows = stmt
                    .query_map(params![now_unix() as i64], |r| r.get(0))
                    .map_err(|e| format!("fence scan failed: {e}"))?;
                rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
            };
            for id in expired {
                if let Some(lock) = operation_lock(&self.state_path, &id)? {
                    tx.execute(
                        "INSERT INTO runner_epochs(runner_id,epoch) VALUES(?1,2) \
                        ON CONFLICT(runner_id) DO UPDATE SET epoch=epoch+1",
                        params![id],
                    )
                    .map_err(|e| format!("runner fence failed: {e}"))?;
                    fenced_locks.insert(id, lock);
                }
            }
            let mut stmt = tx
                .prepare(
                    "SELECT step_key, task_id, agent, pid, claim_runner, tool_turn_json \
                     FROM steps WHERE status='started'",
                )
                .map_err(|e| format!("recovery query failed: {e}"))?;
            let started: Vec<(String, String, String, i64, String, String)> = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                })
                .map_err(|e| format!("recovery query failed: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("recovery row failed: {e}"))?;
            drop(stmt);
            for (step_key, task_id, agent, pid, claim_runner, tool_turn) in started {
                let owner_dead = my_runner.as_deref() != Some(claim_runner.as_str())
                    && owner_provably_dead(runner_lease_state(&tx, &claim_runner)?, lock_held);
                if !owner_dead {
                    continue;
                }
                if !fenced_locks.contains_key(&claim_runner) {
                    // Busy operation owners are not quiescent, even if
                    // their wall-clock lease expired while suspended.
                    let Some(lock) = operation_lock(&self.state_path, &claim_runner)? else {
                        continue;
                    };
                    tx.execute("INSERT INTO runner_epochs(runner_id,epoch) VALUES(?1,2) ON CONFLICT(runner_id) DO UPDATE SET epoch=epoch+1", params![claim_runner])
                        .map_err(|e| format!("runner fence failed: {e}"))?;
                    fenced_locks.insert(claim_runner.clone(), lock);
                }
                let call_started: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM reservations \
                         WHERE step_key=?1 AND status IN ('call_started','unknown')",
                        params![step_key],
                        |row| row.get(0),
                    )
                    .map_err(|e| format!("recovery reservation query failed: {e}"))?;
                if call_started > 0 {
                    tx.execute(
                        "UPDATE steps SET status='unknown', updated_ts=?1 WHERE step_key=?2",
                        params![now_unix() as i64, step_key],
                    )
                    .map_err(|e| format!("recovery update failed: {e}"))?;
                    tx.execute(
                        "UPDATE reservations SET status='unknown' \
                         WHERE step_key=?1 AND status='call_started'",
                        params![step_key],
                    )
                    .map_err(|e| format!("recovery reservation update failed: {e}"))?;
                    audit_tx(
                        &tx,
                        &AuditEvent {
                            event: "recovery_unknown".to_string(),
                            team: team.to_string(),
                            agent,
                            task_id,
                            status: "unknown".to_string(),
                            task_summary: String::new(),
                            result_summary: format!(
                                "process {pid} died after call_started; reservation \
                                 held as unknown, step will not be auto-retried"
                            ),
                            prompt_tokens: 0,
                            completion_tokens: 0,
                            cost_micro: None,
                            action_hash: None,
                            duration_ms: 0,
                        },
                        self.audit_key.as_deref(),
                    )?;
                } else if settled_turns(&tx, &step_key)? > 0 || !tool_turn.is_empty() {
                    // Earlier turns of this step were already paid
                    // and settled: the audit must not claim
                    // "died before call_started". Park the step; its
                    // persisted cursor (transcript + tool results +
                    // loop counts) resumes without re-paying.
                    tx.execute(
                        "UPDATE steps SET status='parked', updated_ts=?1 WHERE step_key=?2",
                        params![now_unix() as i64, step_key],
                    )
                    .map_err(|e| format!("recovery park update failed: {e}"))?;
                    tx.execute(
                        "UPDATE reservations SET status='released', settled_ts=?1 \
                         WHERE step_key=?2 AND status='reserved'",
                        params![now_unix() as i64, step_key],
                    )
                    .map_err(|e| format!("recovery reservation update failed: {e}"))?;
                    audit_tx(
                        &tx,
                        &AuditEvent {
                            event: "recovery_parked".to_string(),
                            team: team.to_string(),
                            agent,
                            task_id,
                            status: "parked".to_string(),
                            task_summary: String::new(),
                            result_summary: format!(
                                "process {pid} died after earlier turns of this \
                                 step were settled and paid; step parked with its \
                                 resume cursor, settled work is not re-paid"
                            ),
                            prompt_tokens: 0,
                            completion_tokens: 0,
                            cost_micro: None,
                            action_hash: None,
                            duration_ms: 0,
                        },
                        self.audit_key.as_deref(),
                    )?;
                } else {
                    // Provably never started: release and allow a re-run.
                    tx.execute(
                        "UPDATE steps SET status='failed', updated_ts=?1 WHERE step_key=?2",
                        params![now_unix() as i64, step_key],
                    )
                    .map_err(|e| format!("recovery update failed: {e}"))?;
                    tx.execute(
                        "UPDATE reservations SET status='released', settled_ts=?1 \
                         WHERE step_key=?2 AND status='reserved'",
                        params![now_unix() as i64, step_key],
                    )
                    .map_err(|e| format!("recovery reservation update failed: {e}"))?;
                    audit_tx(
                        &tx,
                        &AuditEvent {
                            event: "recovery_released".to_string(),
                            team: team.to_string(),
                            agent,
                            task_id,
                            status: "released".to_string(),
                            task_summary: String::new(),
                            result_summary: format!(
                                "process {pid} died before call_started; no request \
                                 bytes were sent, reservation released, step may re-run"
                            ),
                            prompt_tokens: 0,
                            completion_tokens: 0,
                            cost_micro: None,
                            action_hash: None,
                            duration_ms: 0,
                        },
                        self.audit_key.as_deref(),
                    )?;
                }
                recovered += 1;
            }
            // Tool intents left 'started' by a dead process: the effect
            // may or may not have happened. Mark unknown; a re-run is
            // blocked until the operator reconciles (never auto-replay).
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, task_id, agent, tool, target, claim_runner FROM tool_intents \
                         WHERE status='started'",
                    )
                    .map_err(|e| format!("tool intent recovery query failed: {e}"))?;
                let started: Vec<(i64, String, String, String, String, String)> = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                        ))
                    })
                    .map_err(|e| format!("tool intent recovery query failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("tool intent recovery row failed: {e}"))?;
                drop(stmt);
                for (id, task_id, agent, tool, target, claim_runner) in started {
                    let dead = my_runner.as_deref() != Some(claim_runner.as_str())
                        && owner_provably_dead(runner_lease_state(&tx, &claim_runner)?, lock_held);
                    if !dead {
                        continue;
                    }
                    if !fenced_locks.contains_key(&claim_runner) {
                        let Some(lock) = operation_lock(&self.state_path, &claim_runner)? else {
                            continue;
                        };
                        tx.execute("INSERT INTO runner_epochs(runner_id,epoch) VALUES(?1,2) ON CONFLICT(runner_id) DO UPDATE SET epoch=epoch+1", params![claim_runner])
                            .map_err(|e| format!("runner fence failed: {e}"))?;
                        fenced_locks.insert(claim_runner.clone(), lock);
                    }
                    tx.execute(
                        "UPDATE tool_intents SET status='unknown', finished_ts=?1 WHERE id=?2",
                        params![now_unix() as i64, id],
                    )
                    .map_err(|e| format!("tool intent recovery update failed: {e}"))?;
                    audit_tx(
                        &tx,
                        &AuditEvent {
                            event: "tool_intent_unknown".to_string(),
                            team: team.to_string(),
                            agent,
                            task_id,
                            status: "unknown".to_string(),
                            task_summary: String::new(),
                            result_summary: format!(
                                "tool intent {id} ({tool} {target}) was started by a \
                                 dead process; effect unknown, re-run blocked until \
                                 operator reconciliation"
                            ),
                            prompt_tokens: 0,
                            completion_tokens: 0,
                            cost_micro: None,
                            action_hash: None,
                            duration_ms: 0,
                        },
                        self.audit_key.as_deref(),
                    )?;
                    recovered += 1;
                }
            }
            // Release reservations whose lease expired before
            // call_started. The lease (team.reservation_lease_secs,
            // stamped at insert) bounds how long a merely-reserved
            // hold may pin the budget when its owner is suspended
            // or hung between reserving and calling: no provider
            // bytes were sent for a 'reserved' row, and the owner's
            // later call_started transition is a compare-and-swap
            // on status='reserved', so a released owner can never
            // proceed to call. call_started/unknown rows are never
            // touched here. Legacy rows without a stamped lease
            // fall back to the default lease from creation.
            {
                let now = effective_now(&tx);
                let mut stmt = tx
                    .prepare(
                        "SELECT r.id, r.agent, COALESCE(s.task_id,'') FROM reservations r \
                         LEFT JOIN steps s ON s.step_key=r.step_key \
                         WHERE r.status='reserved' \
                         AND COALESCE(r.lease_expires_ts, r.created_ts + 120) <= ?1 \
                         AND (?2 = '' OR COALESCE(s.claim_runner,'') <> ?2)",
                    )
                    .map_err(|e| format!("reservation lease query failed: {e}"))?;
                let expired: Vec<(i64, String, String)> = stmt
                    .query_map(params![now, my_runner.as_deref().unwrap_or("")], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .map_err(|e| format!("reservation lease query failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("reservation lease row failed: {e}"))?;
                drop(stmt);
                for (id, agent, task_id) in expired {
                    let changed = tx
                        .execute(
                            "UPDATE reservations SET status='released', settled_ts=?1 \
                             WHERE id=?2 AND status='reserved'",
                            params![now, id],
                        )
                        .map_err(|e| format!("reservation lease release failed: {e}"))?;
                    if changed == 1 {
                        audit_tx(
                            &tx,
                            &AuditEvent {
                                event: "reservation_lease_expired".to_string(),
                                team: team.to_string(),
                                agent,
                                task_id,
                                status: "released".to_string(),
                                task_summary: String::new(),
                                result_summary: format!(
                                    "reservation {id} lease expired before call_started; \
                                     no provider bytes were sent, hold released"
                                ),
                                prompt_tokens: 0,
                                completion_tokens: 0,
                                cost_micro: None,
                                action_hash: None,
                                duration_ms: 0,
                            },
                            self.audit_key.as_deref(),
                        )?;
                        recovered += 1;
                    }
                }
            }
            // Expire approvals whose window has passed.
            let now = now_unix() as i64;
            let mut stmt = tx
                .prepare(
                    "SELECT id, task_id, action_hash FROM approvals \
                     WHERE status IN ('pending','approved') AND expires_ts <= ?1",
                )
                .map_err(|e| format!("approval expiry query failed: {e}"))?;
            let expired: Vec<(i64, String, String)> = stmt
                .query_map(params![now], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| format!("approval expiry query failed: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("approval expiry row failed: {e}"))?;
            drop(stmt);
            for (id, task_id, action_hash) in expired {
                tx.execute(
                    "UPDATE approvals SET status='expired', decided_ts=?1 WHERE id=?2",
                    params![now, id],
                )
                .map_err(|e| format!("approval expiry update failed: {e}"))?;
                audit_tx(
                    &tx,
                    &AuditEvent {
                        event: "approval_expired".to_string(),
                        team: team.to_string(),
                        agent: "-".to_string(),
                        task_id,
                        status: "expired".to_string(),
                        task_summary: String::new(),
                        result_summary: format!("approval {id} expired unused; expiry means deny"),
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        cost_micro: None,
                        action_hash: Some(action_hash_short(&action_hash)),
                        duration_ms: 0,
                    },
                    self.audit_key.as_deref(),
                )?;
            }
            tx.commit()
                .map_err(|e| format!("recovery commit failed: {e}"))?;
        }
        self.export_audit()?;
        Ok(recovered)
    }

    /// Operator-facing preview of an approval's content: every
    /// configured secret redacted, terminal escapes stripped,
    /// length-bounded. Tool approvals store only the literal
    /// action (path + content hash/length + precondition), never
    /// file content, so the preview cannot leak content either.
    pub fn safe_preview(&self, config: &Config, text: &str) -> String {
        let redacted = redact_configured_secrets(config, self.audit_key.as_deref(), text);
        summarize(&sanitize_terminal(&redacted), 200)
    }

    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, action_hash, task_id, prompt, agents, expires_ts, \
                        COALESCE(kind,''), COALESCE(precondition,'') \
                 FROM approvals WHERE status='pending' ORDER BY id",
            )
            .map_err(|e| format!("pending approvals query failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PendingApproval {
                    id: row.get(0)?,
                    action_hash: row.get(1)?,
                    task_id: row.get(2)?,
                    prompt: row.get(3)?,
                    agents: row.get(4)?,
                    expires_ts: row.get::<_, i64>(5)? as u64,
                    kind: row.get(6)?,
                    precondition: row.get(7)?,
                })
            })
            .map_err(|e| format!("pending approvals query failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("pending approvals row failed: {e}"))
    }

    pub fn unknown_reservations(&self) -> Result<Vec<UnknownReservation>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, agent, date, reserved_tokens, reserved_micro, created_ts \
                 FROM reservations WHERE status='unknown' ORDER BY id",
            )
            .map_err(|e| format!("unknown reservations query failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(UnknownReservation {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    date: row.get(2)?,
                    reserved_tokens: row.get(3)?,
                    reserved_micro: row.get(4)?,
                    created_ts: row.get(5)?,
                })
            })
            .map_err(|e| format!("unknown reservations query failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("unknown reservations row failed: {e}"))
    }

    /// Settled/reserved/unknown totals, optionally for one date.
    pub fn budget_totals(&self, date: Option<&str>) -> Result<BudgetTotals, String> {
        // i128 accumulation with clamping (see scope_sums): huge
        // settled rows must saturate, never overflow-error status.
        let mut totals = BudgetTotals::default();
        let mut acc: std::collections::HashMap<String, (i128, i128)> =
            std::collections::HashMap::new();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT status,
                        CASE WHEN status='settled' THEN COALESCE(settled_tokens,0)
                             ELSE reserved_tokens END,
                        CASE WHEN status='settled' THEN COALESCE(settled_micro,0)
                             ELSE reserved_micro END
                 FROM reservations
                 WHERE status IN ('reserved','call_started','settled','unknown')
                   AND (?1 IS NULL OR date = ?1)",
            )
            .map_err(|e| format!("budget totals query failed: {e}"))?;
        let rows = stmt
            .query_map(params![date], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| format!("budget totals query failed: {e}"))?;
        for row in rows {
            let (status, tokens, micro) =
                row.map_err(|e| format!("budget totals row failed: {e}"))?;
            let entry = acc.entry(status).or_default();
            entry.0 += tokens.max(0) as i128;
            entry.1 += micro.max(0) as i128;
        }
        let clamp = |v: i128| v.min(i64::MAX as i128) as i64;
        for (status, (tokens, micro)) in acc {
            match status.as_str() {
                "settled" => {
                    totals.settled_tokens = clamp(tokens);
                    totals.settled_micro = clamp(micro);
                }
                "reserved" => {
                    totals.reserved_tokens = clamp(tokens);
                    totals.reserved_micro = clamp(micro);
                }
                "call_started" => {
                    totals.call_started_tokens = clamp(tokens);
                    totals.call_started_micro = clamp(micro);
                }
                "unknown" => {
                    totals.unknown_tokens = clamp(tokens);
                    totals.unknown_micro = clamp(micro);
                }
                _ => {}
            }
        }
        Ok(totals)
    }

    /// Record/verify operator username->uid pairs (spec §3.0 UID-reuse
    /// guard): first sight records the pair; a later different uid for
    /// the same username refuses startup until `kancil init` re-records.
    pub fn check_operator_uids(
        &mut self,
        resolved: &[(String, u32)],
        record: bool,
    ) -> Result<(), String> {
        for (name, uid) in resolved {
            let key = format!("operator:{name}");
            let existing: Option<String> = self
                .conn
                .query_row("SELECT value FROM meta WHERE key=?1", params![key], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|e| format!("operator record query failed: {e}"))?;
            match existing {
                None if !record && !self.created_fresh => {
                    return Err(format!(
                        "operator {name:?} has no recorded UID in this existing \
                         state database; approval authority is never recorded \
                         silently. Re-run `kancil init` to record it deliberately."
                    ));
                }
                Some(value) if value != uid.to_string() && !record => {
                    return Err(format!(
                        "operator {name:?} now resolves to uid {uid} but uid {value} \
                         was recorded at init (account deleted/recreated?); approval \
                         authority never silently transfers to a recycled UID. \
                         Re-run `kancil init` to re-record deliberately."
                    ));
                }
                _ => {
                    self.conn
                        .execute(
                            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
                             ON CONFLICT(key) DO UPDATE SET value=?2",
                            params![key, uid.to_string()],
                        )
                        .map_err(|e| format!("operator record failed: {e}"))?;
                }
            }
        }
        Ok(())
    }

    /// Unexported audit outbox rows (backlog bound input).
    pub fn audit_backlog(&self) -> Result<u64, String> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit_outbox WHERE exported=0",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("audit backlog query failed: {e}"))?;
        Ok(n.max(0) as u64)
    }

    /// Latest audit seq/hash, for anchors and status.
    pub fn audit_tip(&self) -> Result<Option<(i64, String, String)>, String> {
        self.conn
            .query_row(
                "SELECT seq, hash, hash_alg FROM audit_outbox ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("audit tip query failed: {e}"))
    }

    /// Create (and record) a hash anchor at the current audit tip.
    /// Export first so the anchor names an exported entry.
    pub fn create_anchor(&mut self) -> Result<AuditAnchor, String> {
        self.export_audit()?;
        // Anchor only an EXPORTED entry: a row committed after the
        // export must not be named by the anchor.
        let (seq, hash, hash_alg) = self
            .conn
            .query_row(
                "SELECT seq, hash, hash_alg FROM audit_outbox \
                 WHERE exported=1 ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("anchor tip query failed: {e}"))?
            .ok_or_else(|| "no exported audit entries yet; nothing to anchor".to_string())?;
        let anchor = AuditAnchor {
            seq,
            hash,
            hash_alg,
            ts_unix: now_unix(),
            kind: "hash-anchor-not-a-signature".to_string(),
        };
        self.conn
            .execute(
                "INSERT OR REPLACE INTO audit_anchors (seq, hash, hash_alg, ts_unix) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    anchor.seq,
                    anchor.hash,
                    anchor.hash_alg,
                    anchor.ts_unix as i64
                ],
            )
            .map_err(|e| format!("anchor record failed: {e}"))?;
        Ok(anchor)
    }

    pub fn latest_anchor(&self) -> Result<Option<AuditAnchor>, String> {
        self.conn
            .query_row(
                "SELECT seq, hash, hash_alg, ts_unix FROM audit_anchors \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    Ok(AuditAnchor {
                        seq: row.get(0)?,
                        hash: row.get(1)?,
                        hash_alg: row.get(2)?,
                        ts_unix: row.get::<_, i64>(3)? as u64,
                        kind: "hash-anchor-not-a-signature".to_string(),
                    })
                },
            )
            .optional()
            .map_err(|e| format!("anchor query failed: {e}"))
    }

    /// All reservation ledger records in creation order (`budget export`).
    pub fn reservation_records(&self) -> Result<Vec<ReservationRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, step_key, job_key, agent, date, status, reserved_tokens, \
                        reserved_micro, settled_tokens, settled_micro, estimated, \
                        created_ts, call_started_ts, settled_ts, resolved_reason, resolved_by \
                 FROM reservations ORDER BY id",
            )
            .map_err(|e| format!("budget export query failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ReservationRecord {
                    id: row.get(0)?,
                    step_key: row.get(1)?,
                    job_key: row.get(2)?,
                    agent: row.get(3)?,
                    date: row.get(4)?,
                    status: row.get(5)?,
                    reserved_tokens: row.get(6)?,
                    reserved_micro: row.get(7)?,
                    settled_tokens: row.get(8)?,
                    settled_micro: row.get(9)?,
                    estimated: row.get::<_, i64>(10)? != 0,
                    created_ts: row.get(11)?,
                    call_started_ts: row.get(12)?,
                    settled_ts: row.get(13)?,
                    resolved_reason: row.get(14)?,
                    resolved_by: row.get(15)?,
                })
            })
            .map_err(|e| format!("budget export query failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("budget export row failed: {e}"))
    }

    /// Operator resolution of an `unknown` reservation (spec §3.3):
    /// `--charged <amount>` settles at that amount, `--not-charged`
    /// releases it. A reason is mandatory; the resolution is audit-logged
    /// as an operator action. There is no automatic expiry.
    pub fn resolve_unknown(
        &mut self,
        config: &Config,
        id: i64,
        charged_micro: Option<i64>,
        reason: &str,
    ) -> Result<String, String> {
        if reason.trim().is_empty() {
            return Err(
                "budget resolve requires --reason \"...\" (why you believe this \
                 was or was not charged); refusing without it"
                    .to_string(),
            );
        }
        if let Some(amount) = charged_micro {
            if amount < 0 {
                return Err("--charged amount must not be negative".to_string());
            }
        }
        self.check_restore_fence()?;
        self.recover(&config.team.name)?;
        let operator = current_username();
        let description;
        {
            let tx = begin_tx(&mut self.conn)?;
            let row: Option<(String, String, i64, i64)> = tx
                .query_row(
                    "SELECT status, agent, reserved_tokens, reserved_micro \
                     FROM reservations WHERE id=?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| format!("reservation lookup failed: {e}"))?;
            let (status, agent, reserved_tokens, reserved_micro) =
                row.ok_or_else(|| format!("no reservation {id} (see `kancil status`)"))?;
            if status != "unknown" {
                return Err(format!(
                    "reservation {id} is {status}, not unknown; only unknown \
                     reservations can be resolved"
                ));
            }
            let now = now_unix() as i64;
            match charged_micro {
                Some(amount) => {
                    // Actual charge may exceed the reserved worst case
                    // (provider overrun then timeout): record the true
                    // amount so future admissions see real spend and
                    // block; refusing would undercount forever.
                    let _ = reserved_micro;
                    tx.execute(
                        "UPDATE reservations SET status='settled', settled_tokens=?1, \
                         settled_micro=?2, estimated=1, settled_ts=?3, \
                         resolved_reason=?4, resolved_by=?5 WHERE id=?6",
                        params![reserved_tokens, amount, now, reason, operator, id],
                    )
                    .map_err(|e| format!("resolution update failed: {e}"))?;
                    tx.execute(
                        "UPDATE steps SET status='failed', updated_ts=?1 \
                         WHERE step_key IN (SELECT step_key FROM reservations WHERE id=?2) \
                           AND status='unknown' \
                           AND NOT EXISTS (SELECT 1 FROM reservations r \
                                           WHERE r.step_key=steps.step_key \
                                             AND r.status='unknown')",
                        params![now, id],
                    )
                    .map_err(|e| format!("resolution step update failed: {e}"))?;
                    description = format!(
                        "reservation {id} resolved as charged ${:.6} by {operator}: {reason}",
                        amount as f64 / 1e6
                    );
                }
                None => {
                    tx.execute(
                        "UPDATE reservations SET status='released', settled_tokens=0, \
                         settled_micro=0, settled_ts=?1, resolved_reason=?2, \
                         resolved_by=?3 WHERE id=?4",
                        params![now, reason, operator, id],
                    )
                    .map_err(|e| format!("resolution update failed: {e}"))?;
                    // The step may safely re-run now: provably not charged.
                    tx.execute(
                        "UPDATE steps SET status='failed', updated_ts=?1 \
                         WHERE step_key IN (SELECT step_key FROM reservations WHERE id=?2) \
                           AND status='unknown' \
                           AND NOT EXISTS (SELECT 1 FROM reservations r \
                                           WHERE r.step_key=steps.step_key \
                                             AND r.status='unknown')",
                        params![now, id],
                    )
                    .map_err(|e| format!("resolution step update failed: {e}"))?;
                    description =
                        format!("reservation {id} resolved as not charged by {operator}: {reason}");
                }
            }
            tx.execute(
                "INSERT INTO operator_actions (ts_unix, operator, action, detail) \
                 VALUES (?1, ?2, 'budget_resolve', ?3)",
                params![now, operator, description],
            )
            .map_err(|e| format!("operator action record failed: {e}"))?;
            audit_tx(
                &tx,
                &AuditEvent {
                    event: "budget_resolved".to_string(),
                    team: config.team.name.clone(),
                    agent,
                    task_id: "-".to_string(),
                    status: if charged_micro.is_some() {
                        "settled".to_string()
                    } else {
                        "released".to_string()
                    },
                    task_summary: String::new(),
                    result_summary: description.clone(),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_micro: charged_micro,
                    action_hash: None,
                    duration_ms: 0,
                },
                self.audit_key.as_deref(),
            )?;
            tx.commit()
                .map_err(|e| format!("resolution commit failed: {e}"))?;
        }
        self.export_audit()?;
        Ok(description)
    }

    /// Operator cancellation (spec §3.8): no NEW provider calls or
    /// tool effects are admitted after cancel commits. An effect
    /// already in flight at that instant may still complete (it
    /// settles or goes unknown per the reservation/intent rules);
    /// the returned description says so when one is active.
    /// Cancellation targets one exact execution identity: a
    /// completed job with the same CLI id never blocks cancelling a
    /// live one, several live jobs need `--job <prefix>`, and a
    /// future CLI task can never be pre-cancelled by id alone.
    pub fn cancel_task(
        &mut self,
        config: &Config,
        task_id: &str,
        reason: &str,
    ) -> Result<String, String> {
        self.cancel_task_selected(config, task_id, reason, None)
    }

    pub fn cancel_task_selected(
        &mut self,
        config: &Config,
        task_id: &str,
        reason: &str,
        job_selector: Option<&str>,
    ) -> Result<String, String> {
        self.check_restore_fence()?;
        let operator = current_username();
        let now = now_unix() as i64;
        let description;
        {
            let tx = begin_tx(&mut self.conn)?;
            // Execution identities a pending task approval can
            // belong to (S4): the stored execution key when present
            // (written at approval creation), else reconstruction
            // for legacy rows — pipeline identity, plus the assigned
            // identity when a config task with this id and prompt
            // exists. Assigned approvals must never be recorded
            // under a pipeline key.
            let approval_keys = |prompt: &str, action_json: &str| -> Vec<String> {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(action_json) {
                    if let Some(key) = value
                        .get("execution_key")
                        .and_then(|v| v.as_str())
                        .filter(|k| !k.is_empty())
                    {
                        return vec![key.to_string()];
                    }
                }
                let mut keys = vec![execution_key(
                    config,
                    &Job::Pipeline {
                        id: task_id.to_string(),
                        prompt: prompt.to_string(),
                        dangerous: true,
                    },
                )];
                if let Some(task) = config
                    .tasks
                    .iter()
                    .find(|t| t.id == task_id && t.prompt == prompt)
                {
                    let assigned = execution_key(config, &Job::Assigned { task: task.clone() });
                    if !keys.contains(&assigned) {
                        keys.push(assigned);
                    }
                }
                keys
            };
            // Discover ALL candidate identities first — unfinished
            // jobs AND pending-approval jobs — and only then apply
            // the --job selector (S4). Filtering unfinished jobs
            // first made an initial pending approval unselectable
            // and let an unrelated unfinished job hide it.
            let mut job_keys: Vec<String> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT DISTINCT job_key FROM steps WHERE task_id=?1 \
                         AND status != 'completed' \
                         UNION SELECT DISTINCT job_key FROM tasks WHERE task_id=?1 \
                         AND status != 'completed' \
                         UNION SELECT DISTINCT job_key FROM active_jobs \
                         WHERE task_id=?1",
                    )
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                let rows: Vec<String> = stmt
                    .query_map(params![task_id], |row| row.get::<_, String>(0))
                    .map_err(|e| format!("task lookup failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                drop(stmt);
                for key in rows {
                    if !key.is_empty() && !job_keys.contains(&key) {
                        job_keys.push(key);
                    }
                }
            }
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT prompt, action_json, status FROM approvals \
                         WHERE task_id=?1 \
                         AND status IN ('pending','approved','used') AND kind='task'",
                    )
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                let rows: Vec<(String, String, String)> = stmt
                    .query_map(params![task_id], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| format!("task lookup failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                drop(stmt);
                for (prompt, action_json, status) in rows {
                    for key in approval_keys(&prompt, &action_json) {
                        // A `used` approval whose job already
                        // completed is history, not a live job:
                        // it must not make a completed task
                        // cancellable or mask a live one (S4).
                        if status == "used" {
                            let completed: i64 = tx
                                .query_row(
                                    "SELECT COUNT(*) FROM tasks \
                                     WHERE job_key=?1 AND status='completed'",
                                    params![key],
                                    |row| row.get(0),
                                )
                                .map_err(|e| format!("task lookup failed: {e}"))?;
                            if completed > 0 {
                                continue;
                            }
                        }
                        if !job_keys.contains(&key) {
                            job_keys.push(key);
                        }
                    }
                }
            }
            if let Some(selector) = job_selector {
                if selector.len() < 8 {
                    return Err(
                        "--job selector must be at least 8 characters of the job key \
                         (see `kancil task list`)"
                            .to_string(),
                    );
                }
                job_keys.retain(|k| k.starts_with(selector));
                if job_keys.is_empty() {
                    return Err(format!(
                        "no unfinished or pending-approval job for task \
                         {task_id} matches --job {selector}"
                    ));
                }
            }
            if job_keys.len() > 1 {
                let prefixes = job_keys
                    .iter()
                    .map(|k| k[..12.min(k.len())].to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "task id {task_id} matches {} distinct unfinished/\
                     pending-approval jobs ({prefixes}); select one with \
                     `kancil task cancel {task_id} --job <prefix>`",
                    job_keys.len()
                ));
            }
            let job_key = match job_keys.into_iter().next() {
                Some(k) => k,
                None => {
                    // A config task not yet run can be pre-cancelled
                    // by its exact execution identity. Anything else
                    // (a future CLI task-1) cannot: ids collide.
                    match config.tasks.iter().find(|t| t.id == task_id) {
                        Some(task) => {
                            let key = execution_key(config, &Job::Assigned { task: task.clone() });
                            if let Some(selector) = job_selector {
                                if !key.starts_with(selector) {
                                    return Err(format!(
                                        "no unfinished or pending-approval job \
                                         for task {task_id} matches --job {selector}"
                                    ));
                                }
                            }
                            key
                        }
                        None => {
                            let completed: i64 = tx
                                .query_row(
                                    "SELECT COUNT(*) FROM tasks WHERE task_id=?1 \
                                     AND status='completed'",
                                    params![task_id],
                                    |row| row.get(0),
                                )
                                .map_err(|e| format!("task lookup failed: {e}"))?;
                            if completed > 0 {
                                return Err(format!(
                                    "task {task_id} already completed and no unfinished \
                                     job has that id; nothing to cancel"
                                ));
                            }
                            return Err(format!(
                                "no recorded unfinished job for task {task_id}; \
                                 a future CLI task cannot be pre-cancelled by id \
                                 alone (CLI ids are prompt-derived; cancel needs a recorded job)"
                            ));
                        }
                    }
                }
            };
            let in_flight: i64 = tx
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM reservations WHERE job_key=?1 \
                             AND status='call_started') + \
                            (SELECT COUNT(*) FROM tool_intents WHERE job_key=?1 \
                             AND status='started')",
                    params![job_key],
                    |row| row.get(0),
                )
                .map_err(|e| format!("task lookup failed: {e}"))?;
            tx.execute(
                "INSERT INTO cancelled_tasks (job_key, task_id, reason, operator, ts_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(job_key) DO UPDATE SET task_id=?2, reason=?3, \
                 operator=?4, ts_unix=?5",
                params![job_key, task_id, reason, operator, now],
            )
            .map_err(|e| format!("cancel record failed: {e}"))?;
            {
                // Reject pending task approvals for exactly this job.
                let mut stmt = tx
                    .prepare(
                        "SELECT id, prompt, action_json FROM approvals \
                         WHERE task_id=?1 AND status IN ('pending','approved') \
                         AND kind='task'",
                    )
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                let pending: Vec<(i64, String, String)> = stmt
                    .query_map(params![task_id], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| format!("task lookup failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("task lookup failed: {e}"))?;
                drop(stmt);
                for (approval_id, prompt, action_json) in pending {
                    if approval_keys(&prompt, &action_json).contains(&job_key) {
                        tx.execute(
                            "UPDATE approvals SET status='rejected', decided_ts=?1 \
                             WHERE id=?2",
                            params![now, approval_id],
                        )
                        .map_err(|e| format!("approval reject failed: {e}"))?;
                    }
                }
            }
            tx.execute(
                "INSERT INTO operator_actions (ts_unix, operator, action, detail) \
                 VALUES (?1, ?2, 'task_cancel', ?3)",
                params![
                    now,
                    operator,
                    format!("task {task_id} job {}: {reason}", &job_key[..12])
                ],
            )
            .map_err(|e| format!("operator action record failed: {e}"))?;
            audit_tx(
                &tx,
                &AuditEvent {
                    event: "task_cancelled".to_string(),
                    team: config.team.name.clone(),
                    agent: "-".to_string(),
                    task_id: task_id.to_string(),
                    status: "cancelled".to_string(),
                    task_summary: String::new(),
                    result_summary: format!(
                        "cancelled by {operator}: {reason}; no new effects admitted{}",
                        if in_flight > 0 {
                            "; an effect was already in flight and may complete"
                        } else {
                            ""
                        }
                    ),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_micro: None,
                    action_hash: Some(job_key[..12].to_string()),
                    duration_ms: 0,
                },
                self.audit_key.as_deref(),
            )?;
            description = format!(
                "task {task_id} (job {}) cancelled by {operator}; no new provider \
                 calls or tool effects will be admitted{}",
                &job_key[..12],
                if in_flight > 0 {
                    "; an effect already in flight may still complete and will                      settle or go unknown per the reservation rules"
                } else {
                    ""
                }
            );
            tx.commit()
                .map_err(|e| format!("cancel commit failed: {e}"))?;
        }
        self.export_audit()?;
        Ok(description)
    }

    /// Audited operator reconciliation of an uncertain mutating
    /// tool effect (R6): after manually checking the workspace, the
    /// operator asserts the job is safe to re-run. Unknown intents
    /// for the exact job are marked resolved and its unknown steps
    /// become failed so a re-run is admitted; nothing is silently
    /// retried without this explicit, reasoned action.
    pub fn resolve_unknown_tool(
        &mut self,
        config: &Config,
        task_id: &str,
        job_selector: &str,
        reason: &str,
    ) -> Result<String, String> {
        if reason.trim().is_empty() {
            return Err(
                "task resolve-unknown requires --reason \"...\" (what you checked \
                 in the workspace); refusing without it"
                    .to_string(),
            );
        }
        if job_selector.len() < 8 {
            return Err("--job selector must be at least 8 characters".to_string());
        }
        self.check_restore_fence()?;
        let operator = current_username();
        let now = now_unix() as i64;
        let description;
        {
            let tx = begin_tx(&mut self.conn)?;
            let mut stmt = tx
                .prepare(
                    "SELECT job_key FROM tool_intents WHERE task_id=?1 AND status='unknown' \
                     UNION SELECT s.job_key FROM steps s WHERE s.task_id=?1 \
                     AND s.status='unknown' AND NOT EXISTS (SELECT 1 FROM reservations r \
                     WHERE r.job_key=s.job_key AND r.status='unknown')",
                )
                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
            let mut keys: Vec<String> = stmt
                .query_map(params![task_id], |row| row.get::<_, String>(0))
                .map_err(|e| format!("tool intent lookup failed: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
            drop(stmt);
            keys.retain(|k| k.starts_with(job_selector));
            if keys.len() != 1 {
                return Err(format!(
                    "expected exactly one unknown-tool job for task {task_id} \
                     matching --job {job_selector}, found {}",
                    keys.len()
                ));
            }
            let job_key = keys.into_iter().next().expect("one key");
            let intents = tx
                .execute(
                    "UPDATE tool_intents SET status='resolved', finished_ts=?1, \
                     detail=detail || ' [operator reconciled: ' || ?2 || ']' \
                     WHERE job_key=?3 AND status='unknown'",
                    params![now, reason, job_key],
                )
                .map_err(|e| format!("tool intent resolve failed: {e}"))?;
            // Scope strictly to tool-unknown steps: a step whose
            // unknown state is (also) a provider-unknown hold must
            // stay unknown until `budget resolve` decides that
            // reservation. Clearing it here would let a rerun make
            // another provider call over an unresolved charge.
            let steps = tx
                .execute(
                    "UPDATE steps SET status='failed', updated_ts=?1 \
                     WHERE job_key=?2 AND status='unknown' \
                       AND NOT EXISTS (SELECT 1 FROM reservations r \
                                       WHERE r.job_key=steps.job_key AND r.status='unknown')",
                    params![now, job_key],
                )
                .map_err(|e| format!("step resolve failed: {e}"))?;
            let provider_holds: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM reservations \
                     WHERE job_key=?1 AND status='unknown'",
                    params![job_key],
                    |row| row.get(0),
                )
                .map_err(|e| format!("provider hold lookup failed: {e}"))?;
            description = format!(
                "task {task_id} job {}: {intents} unknown tool intent(s) and \
                 {steps} unknown tool step(s) reconciled as safe-to-rerun by \
                 {operator}: {reason}{}",
                &job_key[..12],
                if provider_holds > 0 {
                    format!(
                        "; {provider_holds} provider-unknown reservation(s) for \
                         this job remain held and still block re-runs until \
                         `kancil budget resolve` decides them"
                    )
                } else {
                    String::new()
                }
            );
            tx.execute(
                "INSERT INTO operator_actions (ts_unix, operator, action, detail) \
                 VALUES (?1, ?2, 'tool_unknown_resolve', ?3)",
                params![now, operator, description],
            )
            .map_err(|e| format!("operator action record failed: {e}"))?;
            audit_tx(
                &tx,
                &AuditEvent {
                    event: "tool_unknown_resolved".to_string(),
                    team: config.team.name.clone(),
                    agent: "-".to_string(),
                    task_id: task_id.to_string(),
                    status: "resolved".to_string(),
                    task_summary: String::new(),
                    result_summary: description.clone(),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_micro: None,
                    action_hash: Some(job_key[..12].to_string()),
                    duration_ms: 0,
                },
                self.audit_key.as_deref(),
            )?;
            tx.commit()
                .map_err(|e| format!("tool resolve commit failed: {e}"))?;
        }
        self.export_audit()?;
        Ok(description)
    }

    /// Fail closed: a lookup error is an error, never "not cancelled".
    /// Exact execution identity only; legacy empty-key rows are
    /// deleted by migration and never match.
    pub fn is_cancelled(&self, _task_id: &str, job_key: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM cancelled_tasks WHERE job_key=?1",
                params![job_key],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(|e| format!("cancellation lookup failed: {e}"))
    }

    /// Recorded tasks for `kancil task list`:
    /// (task_id, status, tokens, micro, job_key prefix).
    pub fn task_list(&self) -> Result<Vec<TaskListEntry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT task_id, status, total_tokens, cost_micro, job_key \
                 FROM tasks ORDER BY finished_ts",
            )
            .map_err(|e| format!("task list query failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| format!("task list query failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("task list row failed: {e}"))
    }

    /// Operator decision from the CLI: approve or reject a pending
    /// approval by numeric id or action-hash prefix. Approval does not
    /// execute anything; the next `run` of that exact task consumes it
    /// exactly once.
    pub fn decide_approval(
        &mut self,
        config: &Config,
        selector: &str,
        approve: bool,
    ) -> Result<String, String> {
        self.check_restore_fence()?;
        self.recover(&config.team.name)?;
        let description;
        {
            let tx = begin_tx(&mut self.conn)?;
            let row: Option<ApprovalRow> = if let Ok(id) = selector.parse::<i64>() {
                tx.query_row(
                    "SELECT id, action_hash, task_id, prompt, expires_ts, \
                            COALESCE(agents,''), COALESCE(kind,''), \
                            COALESCE(precondition,'') FROM approvals \
                     WHERE id=?1 AND status='pending'",
                    params![id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| format!("approval lookup failed: {e}"))?
            } else {
                if selector.len() < 8 || !selector.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(
                            "approval selector must be a numeric id or at least 8 hex                              characters of the action hash"
                                .to_string(),
                        );
                }
                let mut stmt = tx
                    .prepare(
                        "SELECT id, action_hash, task_id, prompt, expires_ts, \
                                COALESCE(agents,''), COALESCE(kind,''), \
                                COALESCE(precondition,'') \
                             FROM approvals WHERE status='pending' \
                             AND action_hash LIKE ?1 ORDER BY id",
                    )
                    .map_err(|e| format!("approval lookup failed: {e}"))?;
                let matches: Vec<ApprovalRow> = stmt
                    .query_map(params![format!("{selector}%")], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    })
                    .map_err(|e| format!("approval lookup failed: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("approval lookup failed: {e}"))?;
                drop(stmt);
                if matches.len() > 1 {
                    return Err(format!(
                        "approval selector {selector} matches {} pending approvals; \
                             use the numeric id from `kancil status`",
                        matches.len()
                    ));
                }
                matches.into_iter().next()
            };
            let (id, action_hash, task_id, prompt, expires_ts, agents, kind, precondition) = row
                .ok_or_else(|| {
                    format!("no pending approval matches \"{selector}\" (see `kancil status`)")
                })?;
            if expires_ts <= effective_now(&tx) {
                tx.execute(
                    "UPDATE approvals SET status='expired', decided_ts=?1 WHERE id=?2",
                    params![now_unix() as i64, id],
                )
                .map_err(|e| format!("approval expiry update failed: {e}"))?;
                audit_tx(
                    &tx,
                    &AuditEvent {
                        event: "approval_expired".to_string(),
                        team: config.team.name.clone(),
                        agent: "-".to_string(),
                        task_id: task_id.clone(),
                        status: "expired".to_string(),
                        task_summary: audit_summary(config, &prompt, 120),
                        result_summary: format!(
                            "approval {id} had already expired; expiry means deny"
                        ),
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        cost_micro: None,
                        action_hash: Some(action_hash_short(&action_hash)),
                        duration_ms: 0,
                    },
                    self.audit_key.as_deref(),
                )?;
                tx.commit()
                    .map_err(|e| format!("approval commit failed: {e}"))?;
                self.export_audit()?;
                return Err(format!(
                    "approval {id} already expired; expiry means deny. \
                     Re-run the task to create a fresh approval request."
                ));
            }
            let new_status = if approve { "approved" } else { "rejected" };
            tx.execute(
                "UPDATE approvals SET status=?1, decided_ts=?2, operator_uid=?3 \
                 WHERE id=?4 AND status='pending'",
                params![new_status, now_unix() as i64, current_uid() as i64, id],
            )
            .map_err(|e| format!("approval update failed: {e}"))?;
            audit_tx(
                &tx,
                &AuditEvent {
                    event: if approve {
                        "approval_approved".to_string()
                    } else {
                        "approval_rejected".to_string()
                    },
                    team: config.team.name.clone(),
                    agent: "-".to_string(),
                    task_id: task_id.clone(),
                    status: new_status.to_string(),
                    task_summary: audit_summary(config, &prompt, 120),
                    result_summary: if approve {
                        format!(
                            "operator approved approval {id}; single-use, consumed by the \
                             next run of this exact task"
                        )
                    } else {
                        format!("operator rejected approval {id}")
                    },
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_micro: None,
                    action_hash: Some(action_hash_short(&action_hash)),
                    duration_ms: 0,
                },
                self.audit_key.as_deref(),
            )?;
            // Safe content preview: kind, agents,
            // expiry, redacted/sanitized action text, and the
            // bound precondition — never a secret, never file
            // content (tool approvals store hash/length only).
            let preview = {
                let redacted =
                    redact_configured_secrets(config, self.audit_key.as_deref(), &prompt);
                summarize(&sanitize_terminal(&redacted), 200)
            };
            description = format!(
                "approval {id} {new_status}: task {task_id}, action {}\n  \
                 kind: {}; agents: {}; expires unix {expires_ts}\n  \
                 preview: \"{preview}\"{}",
                action_hash_short(&action_hash),
                if kind.is_empty() { "task" } else { &kind },
                if agents.is_empty() { "-" } else { &agents },
                if precondition.is_empty() {
                    String::new()
                } else {
                    format!("\n  precondition: {precondition}")
                }
            );
            tx.commit()
                .map_err(|e| format!("approval commit failed: {e}"))?;
        }
        self.export_audit()?;
        Ok(description)
    }
}

// ---------------------------------------------------------------- backup

/// Backup manifest: file hashes so restore can verify before replacing
/// anything. Secrets are never included (they live in env/0600 files
/// outside the config, state, and log).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub created_ts: u64,
    pub kancil_version: String,
    pub audit_seq: i64,
    pub files: Vec<BackupFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFile {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Consistent snapshot into `dir`: under the audit export lock, export
/// to a sequence boundary, copy the DB via VACUUM INTO, copy exactly
/// the log prefix up to that boundary, and the config. Always exactly
/// three artifacts, directory 0700, files 0600. Refuses a non-empty
/// target unless `force`, and refuses a target aliasing live state.
/// NOTE: backups are SENSITIVE — the DB holds task prompts and
/// provider replies literally; secret FILES are not copied, but a
/// prompt/reply containing a credential would be in the backup.
#[allow(clippy::too_many_arguments)]
pub fn backup(
    config: &Config,
    pinned_config_text: &str,
    config_path: &Path,
    state_path: &Path,
    log_path: &Path,
    audit_key: Option<Vec<u8>>,
    dir: &Path,
    force: bool,
) -> Result<BackupManifest, String> {
    // The caller pins the config ONCE (load_pinned) and derives
    // operators, destinations, and the audit key from that same
    // parse; backup never re-reads the config file, so a concurrent
    // config/key-source change cannot produce a snapshot whose
    // stored config selects a different key than the one used.
    // Destination must not alias or contain live state/log/config,
    // and must not sit inside the workspace: the snapshot holds the
    // full DB, and jailed file tools must never be able to read it.
    let dir_id = resolve_path_identity(dir);
    let ws_id = resolve_path_identity(&config.workspace_path());
    if dir_id.starts_with(&ws_id)
        || ws_id.starts_with(&dir_id)
        || identity_contains(dir, &config.workspace_path())
        || identity_contains(&config.workspace_path(), dir)
    {
        return Err(format!(
            "backup dir {} overlaps the workspace {}; refusing (the \
             snapshot contains the full state DB and must stay out of \
             reach of the file tools)",
            dir.display(),
            config.workspace_path().display()
        ));
    }
    for (label, path) in [
        ("state DB", state_path),
        ("audit log", log_path),
        ("config", config_path),
    ] {
        let resolved = resolve_path_identity(path);
        if resolved.starts_with(&dir_id)
            || dir_id.starts_with(&resolved)
            || identity_contains(dir, path)
        {
            return Err(format!(
                "backup dir {} aliases or contains the live {label} {}; refusing",
                dir.display(),
                path.display()
            ));
        }
    }
    if !config_path.exists() {
        return Err(format!(
            "config {} does not exist; nothing to back up",
            config_path.display()
        ));
    }
    check_regular_file(config_path, "config")?;
    check_regular_file(state_path, "state DB")?;
    check_regular_file(log_path, "audit log")?;
    // The snapshot must be self-consistent: state/log destinations
    // are exactly where the backed-up config will look on restore.
    {
        let want_log = config.log_path(None);
        let want_state = config.state_path(None, &want_log);
        if canonical_file_path(&want_state) != canonical_file_path(state_path)
            || canonical_file_path(&want_log) != canonical_file_path(log_path)
        {
            return Err(format!(
                "backup destinations (state {}, log {}) do not match the config's \
                 own state/log ({}, {}); refusing an inconsistent snapshot \
                 (restore destinations always follow the backed-up config)",
                state_path.display(),
                log_path.display(),
                want_state.display(),
                want_log.display()
            ));
        }
    }
    if dir.exists() && !force {
        let mut entries = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot read backup dir {}: {e}", dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "backup dir {} already exists and is not empty (use --force to reuse)",
                dir.display()
            ));
        }
    }
    ensure_private_dir(dir)?;
    // Pin the backup directory by descriptor (M4/M5): artifacts
    // are addressed through this fd (/proc/self/fd/N/name, a Linux
    // procfs requirement documented in the README), so renaming
    // the directory path cannot redirect snapshot writes into an
    // attacker-substituted directory. Note SQLite resolves the
    // procfs path for its own sidecars, so the pin covers the
    // directory identity, not every SQLite-internal open.
    // Ancestors were already refused unless trusted.
    #[cfg(unix)]
    let backup_dir = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options
            .open(dir)
            .map_err(|e| format!("cannot open backup dir {}: {e}", dir.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat backup dir {}: {e}", dir.display()))?;
        if !meta.is_dir() || meta.uid() != current_uid() {
            return Err(format!(
                "backup dir {} is not a directory owned by the current user; refusing",
                dir.display()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "backup dir {} has mode {mode:03o}; refusing to place a \
                 sensitive snapshot in a non-private directory",
                dir.display()
            ));
        }
        file
    };
    // Address artifacts through the pinned descriptor where the
    // platform supports it.
    let artifact = |name: &str| -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            PathBuf::from(format!("/proc/self/fd/{}/{name}", backup_dir.as_raw_fd()))
        }
        #[cfg(not(unix))]
        {
            dir.join(name)
        }
    };
    // A failed backup must never leave a previous success
    // manifest behind to be mistaken for this snapshot.
    let _ = std::fs::remove_file(artifact("manifest.json"));
    // Hold the export lock across export + snapshot + log-prefix copy
    // so the three artifacts share one sequence boundary.
    let pinned_audit_key = audit_key.clone();
    let _lock = acquire_log_lock(state_path, log_path)?;
    let mut store = Store::open_inner(state_path, log_path, audit_key, false, true)?;
    store.export_audit_inner(true)?;
    let db_copy = artifact("state.db");
    let _ = std::fs::remove_file(&db_copy);
    // Pre-create 0600 so VACUUM INTO never exposes the snapshot
    // under permissive creation modes (M4).
    drop(create_private_file(&db_copy)?);
    store
        .conn
        .execute(
            "VACUUM INTO ?1",
            params![db_copy.to_string_lossy().to_string()],
        )
        .map_err(|e| format!("backup database copy failed: {e}"))?;
    drop(store);
    // Boundary = the SNAPSHOT's own outbox tip. The backup log is
    // generated from the snapshot outbox, so a writer committing
    // after export but before VACUUM can never put the DB ahead of
    // the log/manifest: all three share the snapshot boundary.
    let audit_seq: i64;
    {
        use std::io::Write;
        let snap =
            Connection::open_with_flags(&db_copy, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("cannot open backup snapshot: {e}"))?;
        audit_seq = snap
            .query_row("SELECT COALESCE(MAX(seq),0) FROM audit_outbox", [], |row| {
                row.get(0)
            })
            .map_err(|e| format!("backup boundary query failed: {e}"))?;
        let mut stmt = snap
            .prepare(
                "SELECT seq, ts_unix, event, team, agent, task_id, status, task_summary,
                 result_summary, prompt_tokens, completion_tokens, total_tokens, cost_micro,
                 cost_usd, action_hash, duration_ms, prev_hash, hash, hash_alg
                 FROM audit_outbox ORDER BY seq",
            )
            .map_err(|e| format!("backup log generation failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(LogEntry {
                    seq: row.get(0)?,
                    ts_unix: row.get::<_, i64>(1)? as u64,
                    event: row.get(2)?,
                    team: row.get(3)?,
                    agent: row.get(4)?,
                    task_id: row.get(5)?,
                    status: row.get(6)?,
                    task_summary: row.get(7)?,
                    result_summary: row.get(8)?,
                    prompt_tokens: row.get::<_, i64>(9)? as u64,
                    completion_tokens: row.get::<_, i64>(10)? as u64,
                    total_tokens: row.get::<_, i64>(11)? as u64,
                    cost_micro: row.get(12)?,
                    cost_usd: row.get(13)?,
                    action_hash: row.get(14)?,
                    duration_ms: row.get::<_, i64>(15)? as u64,
                    prev_hash: row.get(16)?,
                    hash: row.get(17)?,
                    hash_alg: row.get(18)?,
                })
            })
            .map_err(|e| format!("backup log generation failed: {e}"))?;
        let mut out = create_private_file(&artifact("log.jsonl"))?;
        // Verify the generated chain with the PINNED audit key
        // before reporting success: a concurrent writer with a
        // different effective key can commit an outbox event
        // between export and VACUUM, producing a mixed-key
        // snapshot restore would later reject. Backup must fail
        // here instead of reporting a false success.
        let expected_alg = if pinned_audit_key.is_some() {
            "hmac-sha256(-v2)"
        } else {
            "sha256(-v2)"
        };
        let mut expected_seq: i64 = 1;
        let mut prev_hash = GENESIS_HASH.to_string();
        for row in rows {
            let entry = row.map_err(|e| format!("backup log generation failed: {e}"))?;
            if entry.seq != expected_seq
                || entry.prev_hash != prev_hash
                || (pinned_audit_key.is_some() != is_hmac_alg(&entry.hash_alg))
                || !is_hmac_alg(&entry.hash_alg) && !is_plain_alg(&entry.hash_alg)
                || hash_entry(&entry, pinned_audit_key.as_deref()) != entry.hash
            {
                return Err(format!(
                    "backup audit chain verification failed at seq {} \
                     (mixed-key or corrupt snapshot: entry alg {}, expected \
                     {expected_alg} under the pinned audit key); refusing \
                     to report a successful backup — reconcile the audit \
                     key configuration and retry",
                    entry.seq, entry.hash_alg
                ));
            }
            prev_hash = entry.hash.clone();
            expected_seq += 1;
            let line = serde_json::to_string(&entry)
                .map_err(|e| format!("cannot serialize audit entry: {e}"))?;
            writeln!(out, "{line}").map_err(|e| format!("backup log write failed: {e}"))?;
        }
        if expected_seq - 1 != audit_seq {
            return Err(format!(
                "backup audit chain ends at seq {} but snapshot boundary \
                 is {audit_seq}; refusing to report a successful backup",
                expected_seq - 1
            ));
        }
        out.sync_all()
            .map_err(|e| format!("backup log sync failed: {e}"))?;
    }
    chmod_0600_checked(&db_copy)?;
    {
        use std::io::Write;
        let mut out = create_private_file(&artifact("kancil.toml"))?;
        out.write_all(pinned_config_text.as_bytes())
            .map_err(|e| format!("backup config write failed: {e}"))?;
        out.sync_all()
            .map_err(|e| format!("backup config sync failed: {e}"))?;
    }
    let mut files = Vec::new();
    for name in ["state.db", "log.jsonl", "kancil.toml"] {
        let (sha256, bytes) = sha256_file(&artifact(name))?;
        files.push(BackupFile {
            name: name.to_string(),
            sha256,
            bytes,
        });
    }
    let manifest = BackupManifest {
        created_ts: now_unix(),
        kancil_version: env!("CARGO_PKG_VERSION").to_string(),
        audit_seq,
        files,
    };
    {
        use std::io::Write;
        let mut out = create_private_file(&artifact("manifest.json"))?;
        out.write_all(
            serde_json::to_string_pretty(&manifest)
                .unwrap_or_default()
                .as_bytes(),
        )
        .map_err(|e| format!("cannot write backup manifest: {e}"))?;
        out.sync_all()
            .map_err(|e| format!("cannot sync backup manifest: {e}"))?;
    }
    sync_parent_dir(&artifact("manifest.json"))?;
    #[cfg(unix)]
    drop(backup_dir);
    Ok(manifest)
}

/// Create/truncate a file with mode 0600 (unix), refusing symlinks.
fn create_private_file(path: &Path) -> Result<std::fs::File, String> {
    // Unlink first: truncating in place would write through a
    // hardlink alias into the aliased live file.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot replace {}: {e}", path.display())),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot secure {}: {e}", path.display()))?;
    }
    Ok(file)
}

/// Restore a backup. Verifies the manifest names EXACTLY the three
/// expected artifacts, checksums and DB integrity/boundary on staged
/// copies, requires quiescence (no live runner), then installs via
/// staged temp + rename under a recovery journal. Pending/approved
/// approvals in the restored DB are invalidated (never resurrected)
/// and the restore itself is audit-logged. Restoring rolls the
/// ledger back to the snapshot: charges/effects after the snapshot
/// are NOT in the restored record — the operator must reconcile
/// them; this is stated in the CLI output and README.
pub fn restore(
    dir: &Path,
    config_path: &Path,
    state_path: &Path,
    log_path: &Path,
    force: bool,
) -> Result<BackupManifest, String> {
    restore_fenced(dir, config_path, state_path, log_path, force, &[])
}

/// Quiescence for one fenced state: proven by the
/// runner flock plus heartbeat leases, never by recorded PIDs.
/// Quiescent means we can take the runner flock (previous holder
/// gone), no runner lease is live, and no started/call_started
/// work is owned by a runner whose lease is live or unknown
/// (legacy rows without a lease are unverifiable and refuse
/// without --force). Unverifiable state refuses without --force
/// (H15).
fn check_one_quiescence(state_path: &Path, force: bool) -> Result<(), String> {
    if !state_path.exists() {
        return Ok(());
    }
    let _flock = match try_runner_lock(state_path) {
        Ok(lock) => lock,
        Err(e) if !force => {
            return Err(format!(
                "cannot verify quiescence of live state {} ({e}); refusing \
                 restore without --force (explicit operator acknowledgement \
                 that no runner is active)",
                state_path.display()
            ));
        }
        Err(_) => return Ok(()),
    };
    let conn = Connection::open_with_flags(state_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
    match conn {
        Ok(conn) => {
            let now = now_unix() as i64;
            // A live lease anywhere means a runner may still write,
            // even if it does not hold the flock (concurrent runs).
            let live_leases: Result<i64, _> = conn.query_row(
                "SELECT COUNT(*) FROM runners WHERE lease_expires_ts > ?1",
                params![now],
                |row| row.get(0),
            );
            // Started work whose owner lease is live or unknown
            // (empty/legacy claim, or no lease row) is unverifiable.
            let unverifiable: Result<i64, _> = conn.query_row(
                "SELECT (SELECT COUNT(*) FROM steps s WHERE s.status='started' \
                          AND NOT EXISTS (SELECT 1 FROM runners r \
                                          WHERE r.runner_id=s.claim_runner \
                                            AND r.lease_expires_ts <= ?1)) \
                      + (SELECT COUNT(*) FROM tool_intents t WHERE t.status='started' \
                          AND NOT EXISTS (SELECT 1 FROM runners r \
                                          WHERE r.runner_id=t.claim_runner \
                                            AND r.lease_expires_ts <= ?1)) \
                      + (SELECT COUNT(*) FROM reservations v \
                          WHERE v.status='call_started' \
                            AND NOT EXISTS (SELECT 1 FROM steps s2 \
                                            JOIN runners r \
                                              ON r.runner_id=s2.claim_runner \
                                            WHERE s2.step_key=v.step_key \
                                              AND r.lease_expires_ts <= ?1))",
                params![now],
                |row| row.get(0),
            );
            if _flock.is_none() {
                // --force never bypasses a held runner flock.
                return Err(format!(
                    "a kancil runner is actively running against state {} \
                     (runner flock held); restore requires quiescence — \
                     wait for it to finish",
                    state_path.display()
                ));
            }
            match (live_leases, unverifiable) {
                (Ok(live), Ok(unverifiable)) => {
                    if live > 0 {
                        return Err(format!(
                            "a kancil runner is actively running against state {} \
                             (runner flock/lease live); restore requires \
                             quiescence — wait for it to finish",
                            state_path.display()
                        ));
                    }
                    if unverifiable > 0 && !force {
                        return Err(format!(
                            "state {} has {unverifiable} started step/intent row(s) \
                             with no expired runner lease to prove the owner is \
                             gone; refusing restore without --force (explicit \
                             operator acknowledgement that no runner is active)",
                            state_path.display()
                        ));
                    }
                    Ok(())
                }
                (Err(e), _) | (_, Err(e)) if !force => Err(format!(
                    "cannot verify quiescence of live state {} ({e}); refusing \
                     restore without --force (explicit operator acknowledgement \
                     that no runner is active)",
                    state_path.display()
                )),
                _ => Ok(()),
            }
        }
        Err(e) if !force => Err(format!(
            "cannot open live state {} to verify quiescence ({e}); refusing \
             restore without --force",
            state_path.display()
        )),
        Err(_) => Ok(()),
    }
}

/// Paid/completed history captured from the live ledger before a
/// restore installs a snapshot over it. Restoring must never make
/// a logical operation that already reached a provider (or a
/// mutating tool effect that already completed) eligible to run
/// again, and must not reset budget accounting: the rows below
/// are merged back into the restored ledger, so replay guards
/// and money brakes keep seeing them. Only rows the snapshot
/// does not already carry are inserted.
#[derive(Default)]
struct PreservedHistory {
    reservations: Vec<PreservedReservation>,
    tasks: Vec<PreservedTask>,
    steps: Vec<PreservedStep>,
    intents: Vec<PreservedIntent>,
    cancelled: Vec<PreservedCancellation>,
    clock_high_water: i64,
    /// Live ledger existed but its history could not be read;
    /// only reachable with --force (explicit acknowledgement).
    unreadable: bool,
}

struct PreservedTask {
    job_key: String,
    task_id: String,
    team: String,
    status: String,
    finished_ts: i64,
    total_tokens: i64,
    cost_micro: i64,
    result_summary: String,
}

struct PreservedCancellation {
    job_key: String,
    task_id: String,
    reason: String,
    operator: String,
    ts_unix: i64,
}

struct PreservedReservation {
    step_key: String,
    job_key: String,
    agent: String,
    agent_identity: String,
    date: String,
    reserved_tokens: i64,
    reserved_micro: i64,
    settled_tokens: Option<i64>,
    settled_micro: Option<i64>,
    estimated: i64,
    status: String,
    pid: i64,
    created_ts: i64,
    settled_ts: Option<i64>,
    lease_expires_ts: Option<i64>,
    call_started_ts: Option<i64>,
}

struct PreservedStep {
    step_key: String,
    job_key: String,
    task_id: String,
    agent: String,
    status: String,
    pid: i64,
    output: String,
    total_tokens: i64,
    cost_micro: Option<i64>,
    updated_ts: i64,
    tool_turn_json: String,
}

struct PreservedIntent {
    job_key: String,
    task_id: String,
    agent: String,
    tool: String,
    target: String,
    action_hash: String,
    precondition: String,
    status: String,
    detail: String,
    created_ts: i64,
    finished_ts: Option<i64>,
    pid: Option<i64>,
    step_key: String,
    effect_key: String,
}

fn ledger_has_column(conn: &Connection, table: &str, column: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return false;
    };
    let names: Vec<String> = rows.filter_map(|r| r.ok()).collect();
    names.iter().any(|name| name == column)
}

/// Read the paid/completed history of the live ledger at
/// `state_path`. A missing/empty ledger has no history to lose.
/// An unreadable non-empty ledger refuses the restore unless
/// --force explicitly acknowledges that its history may be lost.
fn capture_preserved_history(state_path: &Path, force: bool) -> Result<PreservedHistory, String> {
    let empty = match std::fs::metadata(state_path) {
        Ok(meta) => meta.len() == 0,
        Err(_) => true,
    };
    if empty {
        return Ok(PreservedHistory::default());
    }
    let read = |conn: &Connection| -> Result<PreservedHistory, String> {
        let mut history = PreservedHistory::default();
        let identity_expr = if ledger_has_column(conn, "reservations", "agent_identity") {
            "agent_identity"
        } else {
            "''"
        };
        let lease_expr = if ledger_has_column(conn, "reservations", "lease_expires_ts") {
            "lease_expires_ts"
        } else {
            "NULL"
        };
        let started_expr = if ledger_has_column(conn, "reservations", "call_started_ts") {
            "call_started_ts"
        } else {
            "NULL"
        };
        {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT step_key, job_key, agent, {identity_expr}, date, \
                     reserved_tokens, reserved_micro, settled_tokens, settled_micro, \
                     estimated, status, pid, created_ts, settled_ts, {lease_expr}, \
                     {started_expr} FROM reservations \
                     WHERE status IN ('settled','call_started','unknown')"
                ))
                .map_err(|e| format!("paid-call history read failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(PreservedReservation {
                        step_key: row.get(0)?,
                        job_key: row.get(1)?,
                        agent: row.get(2)?,
                        agent_identity: row.get(3)?,
                        date: row.get(4)?,
                        reserved_tokens: row.get(5)?,
                        reserved_micro: row.get(6)?,
                        settled_tokens: row.get(7)?,
                        settled_micro: row.get(8)?,
                        estimated: row.get(9)?,
                        status: row.get(10)?,
                        pid: row.get(11)?,
                        created_ts: row.get(12)?,
                        settled_ts: row.get(13)?,
                        lease_expires_ts: row.get(14)?,
                        call_started_ts: row.get(15)?,
                    })
                })
                .map_err(|e| format!("paid-call history read failed: {e}"))?;
            for row in rows {
                history
                    .reservations
                    .push(row.map_err(|e| format!("paid-call history read failed: {e}"))?);
            }
        }
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_key, task_id, team, status, finished_ts, \
                     total_tokens, cost_micro, result_summary FROM tasks \
                     WHERE status='completed'",
                )
                .map_err(|e| format!("completed-task history read failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(PreservedTask {
                        job_key: row.get(0)?,
                        task_id: row.get(1)?,
                        team: row.get(2)?,
                        status: row.get(3)?,
                        finished_ts: row.get(4)?,
                        total_tokens: row.get(5)?,
                        cost_micro: row.get(6)?,
                        result_summary: row.get(7)?,
                    })
                })
                .map_err(|e| format!("completed-task history read failed: {e}"))?;
            for row in rows {
                history
                    .tasks
                    .push(row.map_err(|e| format!("completed-task history read failed: {e}"))?);
            }
        }
        {
            let cursor_expr = if ledger_has_column(conn, "steps", "tool_turn_json") {
                "tool_turn_json"
            } else {
                "''"
            };
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT step_key, job_key, task_id, agent, status, pid, output, \
                     total_tokens, cost_micro, updated_ts, {cursor_expr} FROM steps \
                     WHERE status IN ('completed','unknown')"
                ))
                .map_err(|e| format!("step history read failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(PreservedStep {
                        step_key: row.get(0)?,
                        job_key: row.get(1)?,
                        task_id: row.get(2)?,
                        agent: row.get(3)?,
                        status: row.get(4)?,
                        pid: row.get(5)?,
                        output: row.get(6)?,
                        total_tokens: row.get(7)?,
                        cost_micro: row.get(8)?,
                        updated_ts: row.get(9)?,
                        tool_turn_json: row.get(10)?,
                    })
                })
                .map_err(|e| format!("step history read failed: {e}"))?;
            for row in rows {
                history
                    .steps
                    .push(row.map_err(|e| format!("step history read failed: {e}"))?);
            }
        }
        {
            let pid_expr = if ledger_has_column(conn, "tool_intents", "pid") {
                "pid"
            } else {
                "NULL"
            };
            let step_expr = if ledger_has_column(conn, "tool_intents", "step_key") {
                "step_key"
            } else {
                "''"
            };
            let effect_expr = if ledger_has_column(conn, "tool_intents", "effect_key") {
                "effect_key"
            } else {
                "''"
            };
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT job_key, task_id, agent, tool, target, action_hash, \
                     precondition, status, detail, created_ts, finished_ts, \
                     {pid_expr}, {step_expr}, {effect_expr} FROM tool_intents \
                     WHERE status IN ('completed','unknown')"
                ))
                .map_err(|e| format!("tool-effect history read failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(PreservedIntent {
                        job_key: row.get(0)?,
                        task_id: row.get(1)?,
                        agent: row.get(2)?,
                        tool: row.get(3)?,
                        target: row.get(4)?,
                        action_hash: row.get(5)?,
                        precondition: row.get(6)?,
                        status: row.get(7)?,
                        detail: row.get(8)?,
                        created_ts: row.get(9)?,
                        finished_ts: row.get(10)?,
                        pid: row.get(11)?,
                        step_key: row.get(12)?,
                        effect_key: row.get(13)?,
                    })
                })
                .map_err(|e| format!("tool-effect history read failed: {e}"))?;
            for row in rows {
                history
                    .intents
                    .push(row.map_err(|e| format!("tool-effect history read failed: {e}"))?);
            }
        }
        {
            let mut stmt = conn
                .prepare(
                    "SELECT job_key, task_id, reason, operator, ts_unix \
                     FROM cancelled_tasks",
                )
                .map_err(|e| format!("cancellation history read failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(PreservedCancellation {
                        job_key: row.get(0)?,
                        task_id: row.get(1)?,
                        reason: row.get(2)?,
                        operator: row.get(3)?,
                        ts_unix: row.get(4)?,
                    })
                })
                .map_err(|e| format!("cancellation history read failed: {e}"))?;
            for row in rows {
                history
                    .cancelled
                    .push(row.map_err(|e| format!("cancellation history read failed: {e}"))?);
            }
        }
        history.clock_high_water = conn
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM meta \
                 WHERE key='clock_high_water'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        Ok(history)
    };
    let result =
        Connection::open_with_flags(state_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("cannot open live ledger: {e}"))
            .and_then(|conn| read(&conn));
    match result {
        Ok(history) => Ok(history),
        Err(_e) if force => Ok(PreservedHistory {
            unreadable: true,
            ..PreservedHistory::default()
        }),
        Err(e) => Err(format!(
            "cannot read paid-call history of live state {} ({e}); refusing restore \
             without --force, because installing the snapshot could erase that history \
             and admit a replayed paid call (--force explicitly acknowledges the loss \
             and the need to reconcile)",
            state_path.display()
        )),
    }
}

/// Merge captured live history into the restored ledger inside
/// the restore transaction. Returns how many rows were carried
/// over that the snapshot did not already have.
fn merge_preserved_history(tx: &Transaction, history: &PreservedHistory) -> Result<usize, String> {
    let mut carried = 0usize;
    for r in &history.reservations {
        let present: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM reservations WHERE step_key=?1 AND job_key=?2 \
                 AND agent=?3 AND agent_identity=?4 AND date=?5 \
                 AND reserved_tokens=?6 AND reserved_micro=?7 \
                 AND settled_tokens IS ?8 AND settled_micro IS ?9 \
                 AND status=?10 AND created_ts=?11 AND settled_ts IS ?12",
                params![
                    r.step_key,
                    r.job_key,
                    r.agent,
                    r.agent_identity,
                    r.date,
                    r.reserved_tokens,
                    r.reserved_micro,
                    r.settled_tokens,
                    r.settled_micro,
                    r.status,
                    r.created_ts,
                    r.settled_ts
                ],
                |row| row.get(0),
            )
            .map_err(|e| format!("restore history merge failed: {e}"))?;
        // Identical tuples can legitimately repeat (same step
        // charged twice in one second); carry over only the
        // excess over what the snapshot already holds, counted
        // as rows are inserted.
        let captured_same = history
            .reservations
            .iter()
            .take_while(|other| !std::ptr::eq(*other, r))
            .filter(|other| {
                other.step_key == r.step_key
                    && other.job_key == r.job_key
                    && other.agent == r.agent
                    && other.agent_identity == r.agent_identity
                    && other.date == r.date
                    && other.reserved_tokens == r.reserved_tokens
                    && other.reserved_micro == r.reserved_micro
                    && other.settled_tokens == r.settled_tokens
                    && other.settled_micro == r.settled_micro
                    && other.status == r.status
                    && other.created_ts == r.created_ts
                    && other.settled_ts == r.settled_ts
            })
            .count() as i64;
        if present > captured_same {
            continue;
        }
        tx.execute(
            "INSERT INTO reservations (step_key, job_key, agent, agent_identity, \
             date, reserved_tokens, reserved_micro, settled_tokens, settled_micro, \
             estimated, status, pid, created_ts, settled_ts, lease_expires_ts, \
             call_started_ts) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                r.step_key,
                r.job_key,
                r.agent,
                r.agent_identity,
                r.date,
                r.reserved_tokens,
                r.reserved_micro,
                r.settled_tokens,
                r.settled_micro,
                r.estimated,
                r.status,
                r.pid,
                r.created_ts,
                r.settled_ts,
                r.lease_expires_ts,
                r.call_started_ts
            ],
        )
        .map_err(|e| format!("restore history merge failed: {e}"))?;
        carried += 1;
    }
    for task in &history.tasks {
        carried += tx
            .execute(
                "INSERT OR IGNORE INTO tasks (job_key, task_id, team, status, \
                 finished_ts, total_tokens, cost_micro, result_summary) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    task.job_key,
                    task.task_id,
                    task.team,
                    task.status,
                    task.finished_ts,
                    task.total_tokens,
                    task.cost_micro,
                    task.result_summary
                ],
            )
            .map_err(|e| format!("restore history merge failed: {e}"))?;
    }
    for s in &history.steps {
        // A completed/unknown live step replaces a weaker snapshot
        // row for the same step; an equally strong snapshot row
        // is kept as-is.
        let existing: Option<String> = tx
            .query_row(
                "SELECT status FROM steps WHERE step_key=?1",
                params![s.step_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("restore history merge failed: {e}"))?;
        match existing.as_deref() {
            Some("completed") | Some("unknown") => continue,
            _ => {}
        }
        tx.execute(
            "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, total_tokens, cost_micro, updated_ts, tool_turn_json, \
             claim_runner) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'') \
             ON CONFLICT(step_key) DO UPDATE SET job_key=?2, task_id=?3, agent=?4, \
             status=?5, pid=?6, output=?7, total_tokens=?8, cost_micro=?9, \
             updated_ts=?10, tool_turn_json=?11, claim_runner=''",
            params![
                s.step_key,
                s.job_key,
                s.task_id,
                s.agent,
                s.status,
                s.pid,
                s.output,
                s.total_tokens,
                s.cost_micro,
                s.updated_ts,
                s.tool_turn_json
            ],
        )
        .map_err(|e| format!("restore history merge failed: {e}"))?;
        carried += 1;
    }
    for i in &history.intents {
        let present: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM tool_intents WHERE job_key=?1 AND tool=?2 \
                 AND target=?3 AND action_hash=?4 AND status=?5 AND created_ts=?6 \
                 AND effect_key=?7",
                params![
                    i.job_key,
                    i.tool,
                    i.target,
                    i.action_hash,
                    i.status,
                    i.created_ts,
                    i.effect_key
                ],
                |row| row.get(0),
            )
            .map_err(|e| format!("restore history merge failed: {e}"))?;
        // Same excess-over-snapshot counting as reservations:
        // identical intents can legitimately repeat.
        let captured_same = history
            .intents
            .iter()
            .take_while(|other| !std::ptr::eq(*other, i))
            .filter(|other| {
                other.job_key == i.job_key
                    && other.tool == i.tool
                    && other.target == i.target
                    && other.action_hash == i.action_hash
                    && other.status == i.status
                    && other.created_ts == i.created_ts
                    && other.effect_key == i.effect_key
            })
            .count() as i64;
        if present > captured_same {
            continue;
        }
        tx.execute(
            "INSERT INTO tool_intents (job_key, task_id, agent, tool, target, \
             action_hash, precondition, status, detail, created_ts, finished_ts, \
             pid, step_key, effect_key, claim_runner) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'')",
            params![
                i.job_key,
                i.task_id,
                i.agent,
                i.tool,
                i.target,
                i.action_hash,
                i.precondition,
                i.status,
                i.detail,
                i.created_ts,
                i.finished_ts,
                i.pid,
                i.step_key,
                i.effect_key
            ],
        )
        .map_err(|e| format!("restore history merge failed: {e}"))?;
        carried += 1;
    }
    for cancelled in &history.cancelled {
        carried += tx
            .execute(
                "INSERT OR IGNORE INTO cancelled_tasks \
                 (job_key, task_id, reason, operator, ts_unix) VALUES (?1,?2,?3,?4,?5)",
                params![
                    cancelled.job_key,
                    cancelled.task_id,
                    cancelled.reason,
                    cancelled.operator,
                    cancelled.ts_unix
                ],
            )
            .map_err(|e| format!("restore history merge failed: {e}"))?;
    }
    if history.clock_high_water > 0 {
        // The clock high-water mark never rolls back either: an
        // approval that had expired before the restore must not
        // become live again in the restored ledger.
        tx.execute(
            "INSERT INTO meta(key,value) VALUES('clock_high_water',?1) \
             ON CONFLICT(key) DO UPDATE SET \
             value=MAX(CAST(value AS INTEGER),?1)",
            params![history.clock_high_water],
        )
        .map_err(|e| format!("restore history merge failed: {e}"))?;
    }
    Ok(carried)
}

/// Restore with additional state DBs to fence for the duration
/// (e.g. the current config's state when a forced restore installs
/// to the backed-up config's different destinations, H15).
pub fn restore_fenced(
    dir: &Path,
    config_path: &Path,
    state_path: &Path,
    log_path: &Path,
    force: bool,
    extra_fence_states: &[PathBuf],
) -> Result<BackupManifest, String> {
    use std::io::Read;
    // Install through canonical identities so a symlinked state/log
    // path is restored in place, not replaced by a regular file
    // while the old target survives elsewhere.
    let state_owned = canonical_file_path(state_path);
    let log_owned = canonical_file_path(log_path);
    let state_path = state_owned.as_path();
    let log_path = log_owned.as_path();
    // Bounded manifest read.
    let manifest_text = {
        // O_NOFOLLOW|O_NONBLOCK + fstat: a FIFO/symlink manifest can
        // never block or redirect restore.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(dir.join("manifest.json"))
            .map_err(|e| format!("cannot read backup manifest in {}: {e}", dir.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat backup manifest: {e}"))?;
        if !meta.is_file() {
            return Err("backup manifest is not a regular file; refusing".to_string());
        }
        let mut text = String::new();
        file.take(65_537)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read backup manifest: {e}"))?;
        if text.len() > 65_536 {
            return Err("backup manifest exceeds 64 KiB; refusing".to_string());
        }
        text
    };
    let manifest: BackupManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| format!("invalid backup manifest: {e}"))?;
    // Exactly the expected artifacts, each once, sane sizes.
    let expected = ["state.db", "log.jsonl", "kancil.toml"];
    if manifest.files.len() != expected.len() {
        return Err(format!(
            "backup manifest must list exactly {} artifacts (state.db, log.jsonl, \
             kancil.toml); found {} — refusing an incomplete backup",
            expected.len(),
            manifest.files.len()
        ));
    }
    for name in expected {
        let count = manifest.files.iter().filter(|f| f.name == name).count();
        if count != 1 {
            return Err(format!(
                "backup manifest must list {name} exactly once (found {count}); refusing"
            ));
        }
    }
    for file in &manifest.files {
        let cap: u64 = if file.name == "kancil.toml" {
            1_048_576
        } else {
            2 * 1024 * 1024 * 1024
        };
        if file.bytes > cap {
            return Err(format!(
                "backup file {} is {} bytes, over the {cap} cap; refusing",
                file.name, file.bytes
            ));
        }
        // Source must be a regular file, not a symlink/special file.
        let meta = std::fs::symlink_metadata(dir.join(&file.name))
            .map_err(|e| format!("backup file {} unreadable: {e}", file.name))?;
        if !meta.is_file() {
            return Err(format!(
                "backup file {} is not a regular file; refusing",
                file.name
            ));
        }
    }
    // Quiescence + export lock: no live runner may hold state.
    if let Some(parent) = log_path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Some(parent) = state_path.parent() {
        ensure_private_dir(parent)?;
    }
    let _lock = acquire_log_lock(state_path, log_path)?;
    // Recovery journals FIRST: from here on Store::open in any other
    // process refuses effects against these states (fencing), until
    // restore completes or is refused before install. A PRE-EXISTING
    // journal (interrupted earlier restore) is preserved, never
    // unlinked by a retry: if this attempt is refused, the old fence
    // stays up over the partially installed state (N1).
    let journal = sidecar_path(&canonical_file_path(state_path), ".restore-journal");
    let mut journals: Vec<(PathBuf, bool)> = Vec::new(); // (path, pre_existing)
    let mut fence_states: Vec<PathBuf> = vec![canonical_file_path(state_path)];
    {
        for extra in extra_fence_states {
            let canonical = canonical_file_path(extra);
            if !fence_states.contains(&canonical) {
                fence_states.push(canonical);
            }
        }
        // Recover the complete fence set persisted in any existing
        // journal (R3): after a crash mid cross-destination restore,
        // the installed config no longer names the old state, but
        // the journal does, so its fence is reconciled, not stranded.
        let mut queue: Vec<PathBuf> = fence_states.clone();
        while let Some(state) = queue.pop() {
            let path = sidecar_path(&state, ".restore-journal");
            // Bytes + lossy decode: a crash tail with invalid
            // UTF-8 must not hide the complete records before it.
            // Discovery accepts ONLY newline-terminated complete
            // records (journal_fence_paths): an unterminated tail
            // is a possible crash prefix — even a valid-hex one
            // decoding to a plausible path — and is never
            // promoted into a fence state. Framing repair below
            // invalidates the tail before re-appending the
            // complete fence set.
            if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                for fenced_path in journal_fence_paths(&text) {
                    let canonical = canonical_file_path(&fenced_path);
                    if !fence_states.contains(&canonical) {
                        fence_states.push(canonical.clone());
                        queue.push(canonical);
                    }
                }
            }
        }
        for fence_state in &fence_states {
            if let Some(parent) = fence_state.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_private_dir(parent)?;
                }
            }
            let path = sidecar_path(fence_state, ".restore-journal");
            let pre_existing = path.exists();
            if !pre_existing {
                use std::io::Write;
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let mut out = match options.open(&path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        journals.push((path, true));
                        continue;
                    }
                    Err(e) => {
                        for (created, was_pre) in &journals {
                            if !was_pre {
                                let _ = std::fs::remove_file(created);
                            }
                        }
                        return Err(format!(
                            "cannot create restore journal {}: {e}",
                            path.display()
                        ));
                    }
                };
                writeln!(
                    out,
                    "restore in progress from {} at unix {}; re-run `kancil restore` \
                     to complete if interrupted",
                    dir.display(),
                    now_unix()
                )
                .map_err(|e| format!("cannot write restore journal: {e}"))?;
                for fenced in &fence_states {
                    writeln!(out, "fence_hex={}", encode_hex_path(fenced))
                        .map_err(|e| format!("cannot write restore journal: {e}"))?;
                }
                out.sync_all()
                    .map_err(|e| format!("cannot sync restore journal: {e}"))?;
                sync_parent_dir(&path)?;
            }
            if pre_existing {
                // Ensure a pre-existing journal also names the
                // complete current fence set (R3), so whichever
                // journal survives a crash can rediscover all.
                // Persistence errors are fatal, never ignored: a
                // fence set that failed to persist must not be
                // treated as recorded.
                let existing = std::fs::read(&path)
                    .map_err(|e| format!("cannot read restore journal {}: {e}", path.display()))?;
                // Crash framing repair: a crash mid-append can
                // leave an unterminated partial final record.
                // Appending the next record directly would
                // concatenate them into one unparsable line and
                // the fence could become undiscoverable.
                // Terminating the tail with a bare newline is NOT
                // enough: a valid-hex prefix (e.g. the hex of
                // `/home` cut from a longer path) would then look
                // like a complete record and be promoted into a
                // false fence on the next retry. The tail is
                // terminated with JOURNAL_PARTIAL_MARKER instead,
                // which discovery always rejects, and the complete
                // fence set is re-appended below. Even a tail that
                // happens to be a whole record missing only its
                // newline is discarded and re-appended: from the
                // bytes alone it is indistinguishable from a
                // prefix, and the re-append restores it if real.
                let needs_termination = !existing.is_empty() && !existing.ends_with(b"\n");
                let existing_text = String::from_utf8_lossy(&existing);
                // Only newline-terminated lines count as present;
                // the unterminated tail never does.
                let complete_lines: Vec<&str> = terminated_journal_lines(&existing_text);
                let missing: Vec<&PathBuf> = fence_states
                    .iter()
                    .filter(|fenced| {
                        let hex_line = format!("fence_hex={}", encode_hex_path(fenced));
                        let legacy_line = format!("fence={}", fenced.display());
                        !complete_lines
                            .iter()
                            .any(|line| *line == hex_line || *line == legacy_line)
                    })
                    .collect();
                {
                    // Always open + sync the reconciled journal,
                    // even when no record is missing: a previous
                    // attempt may have failed sync_all after its
                    // writes became readable, and retry must not
                    // skip the durability step.
                    use std::io::Write;
                    let append_result = (|| -> Result<(), String> {
                        let mut options = std::fs::OpenOptions::new();
                        options.append(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            options.custom_flags(libc::O_NOFOLLOW);
                        }
                        let mut out = options.open(&path).map_err(|e| {
                            format!("cannot append restore journal {}: {e}", path.display())
                        })?;
                        if needs_termination {
                            out.write_all(JOURNAL_PARTIAL_MARKER.as_bytes())
                                .and_then(|()| out.write_all(b"\n"))
                                .map_err(|e| format!("cannot repair restore journal: {e}"))?;
                        }
                        for fenced in &missing {
                            writeln!(out, "fence_hex={}", encode_hex_path(fenced))
                                .map_err(|e| format!("cannot write restore journal: {e}"))?;
                        }
                        out.sync_all()
                            .map_err(|e| format!("cannot sync restore journal: {e}"))?;
                        sync_parent_dir(&path)?;
                        Ok(())
                    })();
                    if let Err(e) = append_result {
                        for (created, was_pre) in &journals {
                            if !was_pre {
                                let _ = std::fs::remove_file(created);
                            }
                        }
                        return Err(e);
                    }
                }
            }
            journals.push((path, pre_existing));
        }
    }
    let refuse = |message: String| -> String {
        // Only journals THIS attempt created are removed on refusal;
        // a pre-existing fence is preserved (N1). Removal order is
        // extra/old fences first and the primary (installed-config)
        // journal LAST (R3): a crash mid-cleanup leaves the primary
        // journal, whose fence= lines name the complete set, so a
        // retry can always rediscover every fence.
        for (path, pre_existing) in journals.iter().rev() {
            if !pre_existing {
                let _ = std::fs::remove_file(path);
            }
        }
        message
    };
    let check_quiescence = |fence_states: &[PathBuf]| -> Result<(), String> {
        for state_path in fence_states {
            check_one_quiescence(state_path, force)?;
        }
        Ok(())
    };
    let mut participation_guards = Vec::new();
    let mut previous_epoch = 0i64;
    for state in &fence_states {
        let guard = participation_lock(state, true)
            .map_err(refuse)?
            .ok_or_else(|| refuse("restore busy: runner participation lock held (even an expired/suspended runner); stop runners first".into()))?;
        participation_guards.push(guard);
        if state.exists() {
            let conn =
                Connection::open_with_flags(state, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(|e| refuse(format!("cannot read runtime epoch: {e}")))?;
            let epoch: i64 = conn
                .query_row("SELECT epoch FROM runtime_epoch WHERE id=1", [], |r| {
                    r.get(0)
                })
                .unwrap_or(0);
            previous_epoch = previous_epoch.max(epoch);
        }
    }
    if let Err(e) = check_quiescence(&fence_states) {
        return Err(refuse(e));
    }
    // Stage each artifact beside its target: exclusive private temp,
    // streaming copy, fsync, checksum of the STAGED bytes.
    let stage = |name: &str, target: &Path| -> Result<PathBuf, String> {
        if let Some(parent) = target.parent() {
            ensure_private_dir(parent)?;
        }
        let entry = manifest
            .files
            .iter()
            .find(|f| f.name == name)
            .expect("validated above");
        let mut attempt = 0u32;
        let (temp, mut out) = loop {
            let temp = sidecar_path(
                target,
                &format!(".restore-tmp-{}-{attempt}", std::process::id()),
            );
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match options.open(&temp) {
                Ok(file) => break (temp, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => return Err(format!("cannot stage restore temp {}: {e}", temp.display())),
            }
        };
        let staged = (|| -> Result<(), String> {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let mut input = options
                .open(dir.join(name))
                .map_err(|e| format!("backup file {name} unreadable: {e}"))?;
            let meta = input
                .metadata()
                .map_err(|e| format!("backup file {name} unreadable: {e}"))?;
            if !meta.is_file() {
                return Err(format!(
                    "backup file {name} is not a regular file; refusing"
                ));
            }
            let mut buf = [0u8; 65_536];
            let mut total: u64 = 0;
            loop {
                let n = input
                    .read(&mut buf)
                    .map_err(|e| format!("backup file {name} unreadable: {e}"))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > entry.bytes {
                    return Err(format!(
                        "backup file {name} is larger than its manifest size; refusing"
                    ));
                }
                out.write_all(&buf[..n])
                    .map_err(|e| format!("restore staging of {name} failed: {e}"))?;
            }
            out.sync_all()
                .map_err(|e| format!("restore staging sync of {name} failed: {e}"))?;
            Ok(())
        })();
        if let Err(e) = staged {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
        drop(out);
        let (sha256, bytes) = sha256_file(&temp)?;
        if bytes != entry.bytes || sha256 != entry.sha256 {
            let _ = std::fs::remove_file(&temp);
            return Err(format!(
                "backup file {name} failed its SHA-256 checksum; refusing to restore"
            ));
        }
        Ok(temp)
    };
    let staged_db = match stage("state.db", state_path) {
        Ok(p) => p,
        Err(e) => return Err(refuse(e)),
    };
    let staged_log = match stage("log.jsonl", log_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_db);
            return Err(refuse(e));
        }
    };
    let staged_config = match stage("kancil.toml", config_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_db);
            let _ = std::fs::remove_file(&staged_log);
            return Err(refuse(e));
        }
    };
    let cleanup_staged = |paths: &[&PathBuf]| {
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
    };
    // Validate staged DB (read-only) + log boundary before installing.
    let validation = (|| -> Result<(), String> {
        let conn =
            Connection::open_with_flags(&staged_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("cannot open backup database: {e}"))?;
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| format!("backup database integrity_check failed: {e}"))?;
        if integrity != "ok" {
            return Err(format!(
                "backup database failed integrity_check ({integrity}); refusing to restore"
            ));
        }
        // COMPLETE schema (every table/column, incl. decided_ts and
        // migration columns) before install: nothing may be
        // recreated empty after replacement (H14).
        validate_schema(&conn, true)
            .map_err(|e| format!("backup database schema incomplete: {e}; refusing to restore"))?;
        let db_max: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq),0) FROM audit_outbox", [], |row| {
                row.get(0)
            })
            .map_err(|e| format!("backup boundary check failed: {e}"))?;
        if db_max != manifest.audit_seq {
            return Err(format!(
                "backup DB outbox ends at seq {db_max} but manifest audit_seq is {}; \
                 refusing a mismatched backup",
                manifest.audit_seq
            ));
        }
        // Full staged log vs outbox comparison BEFORE install
        // (R2): every log entry must equal its outbox row field for
        // field, not only the tip. An altered intermediate entry
        // (or outbox row) with an unchanged final hash is refused
        // here, while live files are still untouched.
        let mut expected_seq: i64 = 1;
        let mut last_hash = String::new();
        let mut last_seq: i64 = 0;
        let mut gap = false;
        let mut mismatch: Option<i64> = None;
        // Outbox row count must equal the manifest boundary exactly
        // (no extra negative/duplicate-seq rows hiding outside).
        let outbox_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_outbox", [], |row| row.get(0))
            .map_err(|e| format!("backup outbox count failed: {e}"))?;
        if outbox_count != manifest.audit_seq {
            return Err(format!(
                "backup DB outbox has {outbox_count} rows but manifest \
                 audit_seq is {}; refusing a mismatched backup",
                manifest.audit_seq
            ));
        }
        for_each_log_entry(&staged_log, &mut |entry| {
            if entry.seq != expected_seq {
                gap = true;
            }
            expected_seq = entry.seq + 1;
            last_seq = entry.seq;
            last_hash = entry.hash.clone();
            if mismatch.is_some() {
                return;
            }
            // Strict per-row conversion: any type error in the
            // staged outbox is a mismatch, never a default value.
            let row: Result<Option<LogEntry>, rusqlite::Error> = conn
                .query_row(
                    "SELECT seq, ts_unix, event, team, agent, task_id, status, \
                     task_summary, result_summary, prompt_tokens, \
                     completion_tokens, total_tokens, cost_micro, cost_usd, \
                     action_hash, duration_ms, prev_hash, hash, hash_alg \
                     FROM audit_outbox WHERE seq=?1",
                    params![entry.seq],
                    |row| {
                        Ok(LogEntry {
                            seq: row.get(0)?,
                            ts_unix: row.get::<_, i64>(1)? as u64,
                            event: row.get(2)?,
                            team: row.get(3)?,
                            agent: row.get(4)?,
                            task_id: row.get(5)?,
                            status: row.get(6)?,
                            task_summary: row.get(7)?,
                            result_summary: row.get(8)?,
                            prompt_tokens: row.get::<_, i64>(9)? as u64,
                            completion_tokens: row.get::<_, i64>(10)? as u64,
                            total_tokens: row.get::<_, i64>(11)? as u64,
                            cost_micro: row.get(12)?,
                            cost_usd: row.get(13)?,
                            action_hash: row.get(14)?,
                            duration_ms: row.get::<_, i64>(15)? as u64,
                            prev_hash: row.get(16)?,
                            hash: row.get(17)?,
                            hash_alg: row.get(18)?,
                        })
                    },
                )
                .optional();
            match row {
                Ok(Some(row))
                    if serde_json::to_string(&row).ok() == serde_json::to_string(entry).ok() => {}
                _ => mismatch = Some(entry.seq),
            }
        })?;
        if let Some(seq) = mismatch {
            return Err(format!(
                "backup log entry at seq {seq} does not match the backup DB \
                 outbox; refusing before install"
            ));
        }
        if gap {
            return Err("backup log has a sequence gap or reordering; refusing".to_string());
        }
        if last_seq != manifest.audit_seq {
            return Err(format!(
                "backup log ends at seq {last_seq} but manifest audit_seq is {}; \
                 refusing a mismatched backup",
                manifest.audit_seq
            ));
        }
        if manifest.audit_seq > 0 {
            let db_hash: Option<String> = conn
                .query_row(
                    "SELECT hash FROM audit_outbox WHERE seq=?1",
                    params![manifest.audit_seq],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("backup boundary check failed: {e}"))?;
            if db_hash.as_deref() != Some(last_hash.as_str()) {
                return Err(
                    "backup log tip does not match the backup DB outbox; refusing".to_string(),
                );
            }
        }
        // Staged config must parse, name THIS operator, and point at
        // exactly the destinations being installed to — a backup
        // config swapped between destination selection and staging
        // (N3) or an override destination (S2/M18) is refused here.
        let config_text = std::fs::read_to_string(&staged_config)
            .map_err(|e| format!("cannot read backed-up config: {e}"))?;
        let staged =
            Config::parse(&config_text).map_err(|e| format!("backed-up config is invalid: {e}"))?;
        let operators = staged
            .validate_operators()
            .map_err(|e| format!("backed-up config operators invalid: {e}"))?;
        let want_log = staged.log_path(None);
        let want_state = staged.state_path(None, &want_log);
        if canonical_file_path(&want_state) != canonical_file_path(state_path)
            || canonical_file_path(&want_log) != canonical_file_path(log_path)
        {
            return Err(format!(
                "backed-up config points at state {} / log {} but restore \
                 destinations are {} / {}; refusing an inconsistent restore \
                 (destinations always follow the backed-up config; \
                 --state/--log overrides are not accepted for restore)",
                want_state.display(),
                want_log.display(),
                state_path.display(),
                log_path.display()
            ));
        }
        // Full staged-log chain + required audit key validated
        // BEFORE installation (R2): predictable failures must not
        // surface after live files are replaced.
        let staged_key = audit_key(&staged).map_err(|e| {
            format!("backed-up config audit key unavailable: {e}; refusing before install")
        })?;
        verify_log(&staged_log, None, staged_key.as_deref())
            .map_err(|e| format!("backup log chain invalid: {e}; refusing before install"))?;
        // Operator UID records in the snapshot must match, or the
        // operator must explicitly acknowledge with --force and
        // re-record via `kancil init` afterwards (M17).
        for (name, uid) in &operators {
            let recorded: Option<String> = conn
                .query_row(
                    "SELECT value FROM meta WHERE key=?1",
                    params![format!("operator:{name}")],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("backup operator record check failed: {e}"))?;
            if recorded.as_deref() != Some(uid.to_string().as_str()) && !force {
                return Err(format!(
                    "backup has no matching recorded UID for operator {name:?} \
                     (recorded: {}); refusing without --force (explicit \
                     acknowledgement; re-run `kancil init` after restore to \
                     re-record deliberately)",
                    recorded.as_deref().unwrap_or("none")
                ));
            }
        }
        Ok(())
    })();
    if let Err(e) = validation {
        cleanup_staged(&[&staged_db, &staged_log, &staged_config]);
        return Err(refuse(e));
    }
    // Quiescence rechecked through installation (H15): a runner
    // that started against any fenced state during staging stops us.
    if let Err(e) = check_quiescence(&fence_states) {
        cleanup_staged(&[&staged_db, &staged_log, &staged_config]);
        return Err(refuse(e));
    }
    // Capture the live ledger's paid/completed history before it
    // is replaced: it is merged back after install so a restore
    // can never erase the record of a paid call or a completed
    // effect and admit a replay. Unreadable history refuses
    // without --force.
    let preserved = match capture_preserved_history(state_path, force) {
        Ok(history) => history,
        Err(e) => {
            cleanup_staged(&[&staged_db, &staged_log, &staged_config]);
            return Err(refuse(e));
        }
    };
    // Renames under the journal created before staging. A crash
    // mid-install leaves the journal; Store::open refuses effects
    // until restore is re-run.
    let install = |staged: &Path, target: &Path, name: &str| -> Result<(), String> {
        // Re-verify the staged bytes immediately before rename: a
        // swap after validation (symlink or replacement file) must
        // never install unvalidated content.
        let meta = std::fs::symlink_metadata(staged)
            .map_err(|e| format!("restore staged {name} vanished before install: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "restore staged {name} is no longer a regular file; refusing install"
            ));
        }
        let entry = manifest
            .files
            .iter()
            .find(|f| f.name == name)
            .expect("validated above");
        let (sha, bytes) = sha256_file(staged)?;
        if sha != entry.sha256 || bytes != entry.bytes {
            return Err(format!(
                "restore staged {name} changed after validation; refusing install"
            ));
        }
        std::fs::rename(staged, target).map_err(|e| {
            format!(
                "restore install of {} failed: {e} (journal {} remains; re-run restore)",
                target.display(),
                journal.display()
            )
        })?;
        sync_parent_dir(target)
    };
    install(&staged_db, state_path, "state.db")?;
    // Stale sidecars beside a restored DB would corrupt the picture;
    // deletion failure is fatal (journal remains for re-run).
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(state_path, suffix);
        match std::fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot remove stale sidecar {}: {e} (journal remains; re-run restore)",
                    sidecar.display()
                ))
            }
        }
    }
    chmod_0600_checked(state_path)?;
    install(&staged_log, log_path, "log.jsonl")?;
    chmod_0600_checked(log_path)?;
    install(&staged_config, config_path, "kancil.toml")?;
    // Invalidate approvals from the snapshot and audit the restore.
    {
        let config_text = std::fs::read_to_string(config_path)
            .map_err(|e| format!("cannot read restored config: {e}"))?;
        let config = Config::parse(&config_text)?;
        let key = audit_key(&config)?;
        let mut store = Store::open_inner(state_path, log_path, key, true, true)?;
        let invalidated = {
            let tx = begin_tx(&mut store.conn)?;
            tx.execute(
                "UPDATE runtime_epoch SET epoch=MAX(epoch,?1)+1 WHERE id=1",
                params![previous_epoch],
            )
            .map_err(|e| format!("restore epoch advance failed: {e}"))?;
            tx.execute("UPDATE runner_epochs SET epoch=epoch+1", [])
                .map_err(|e| format!("restore runner fencing failed: {e}"))?;
            tx.execute("UPDATE runners SET lease_expires_ts=0", [])
                .map_err(|e| format!("restore lease invalidation failed: {e}"))?;
            tx.execute("UPDATE task_intents SET status='expired'", [])
                .map_err(|e| format!("restore task intent invalidation failed: {e}"))?;
            let changed = tx
                .execute(
                    "UPDATE approvals SET status='expired', decided_ts=?1 \
                     WHERE status IN ('pending','approved')",
                    params![now_unix() as i64],
                )
                .map_err(|e| format!("approval invalidation failed: {e}"))?;
            // Carry the live ledger's paid/completed history over
            // the snapshot in the same transaction: replay guards
            // and budget brakes must keep seeing post-snapshot
            // paid calls and completed effects.
            let carried = merge_preserved_history(&tx, &preserved)?;
            let history_note = if preserved.unreadable {
                "live paid-call history was unreadable and --force acknowledged \
                 its possible loss; reconcile post-snapshot charges/effects \
                 before resuming"
                    .to_string()
            } else {
                format!(
                    "{carried} post-snapshot paid/completed history row(s) \
                     carried over the snapshot so no paid call or completed \
                     effect can replay"
                )
            };
            tx.execute(
                "INSERT INTO operator_actions (ts_unix, operator, action, detail) \
                 VALUES (?1, ?2, 'restore', ?3)",
                params![
                    now_unix() as i64,
                    current_username(),
                    format!(
                        "restored backup {} audit_seq {}; {changed} approval(s) \
                         invalidated; {history_note}",
                        dir.display(),
                        manifest.audit_seq
                    )
                ],
            )
            .map_err(|e| format!("operator action record failed: {e}"))?;
            audit_tx(
                &tx,
                &AuditEvent {
                    event: "restore_completed".to_string(),
                    team: config.team.name.clone(),
                    agent: "-".to_string(),
                    task_id: "-".to_string(),
                    status: "restored".to_string(),
                    task_summary: String::new(),
                    result_summary: format!(
                        "restored backup to audit seq {}; {changed} pending/approved \
                         approval(s) invalidated; {history_note}",
                        manifest.audit_seq
                    ),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_micro: None,
                    action_hash: None,
                    duration_ms: 0,
                },
                store.audit_key.as_deref(),
            )?;
            tx.commit()
                .map_err(|e| format!("restore record commit failed: {e}"))?;
            changed
        };
        let _ = invalidated;
        store.export_audit_inner(true)?;
    }
    // Old/extra fences first, primary journal last (R3): a crash
    // between removals leaves the primary journal naming the full
    // fence set, never only an undiscoverable old-state journal.
    for (path, _) in journals.iter().rev() {
        std::fs::remove_file(path)
            .map_err(|e| format!("cannot remove restore journal {}: {e}", path.display()))?;
        sync_parent_dir(path)?;
    }
    Ok(manifest)
}

// ---------------------------------------------------------------- provider

/// One tool call requested by the provider.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// One chat message in the provider contract subset.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    pub tool_call_id: Option<String>,
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    pub fn new(role: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: role.to_string(),
            content: content.to_string(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }
    pub fn tool_result(tool_call_id: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: "tool".to_string(),
            content: content.to_string(),
            tool_call_id: Some(tool_call_id.to_string()),
            tool_calls: Vec::new(),
        }
    }
    fn to_json(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "role": self.role,
            "content": self.content,
        });
        if let Some(id) = &self.tool_call_id {
            value["tool_call_id"] = serde_json::json!(id);
        }
        if !self.tool_calls.is_empty() {
            value["tool_calls"] = serde_json::Value::Array(
                self.tool_calls
                    .iter()
                    .map(|call| {
                        serde_json::json!({
                            "id": call.id,
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": call.arguments.to_string(),
                            }
                        })
                    })
                    .collect(),
            );
        }
        value
    }
}

/// Serialize a transcript for the resume cursor: the
/// full message history of a step, so a resumed run continues the
/// same conversation instead of restarting from the task prompt.
fn messages_to_json(messages: &[ChatMessage]) -> serde_json::Value {
    serde_json::Value::Array(
        messages
            .iter()
            .map(|m| {
                serde_json::json!({
                    "role": m.role,
                    "content": m.content,
                    "tool_call_id": m.tool_call_id,
                    "tool_calls": m.tool_calls.iter().map(|c| serde_json::json!({
                        "id": c.id, "name": c.name, "arguments": c.arguments,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

fn messages_from_json(value: &serde_json::Value) -> Vec<ChatMessage> {
    let mut out = Vec::new();
    if let Some(items) = value.as_array() {
        for item in items {
            let mut msg = ChatMessage::new(
                item.get("role").and_then(|v| v.as_str()).unwrap_or("user"),
                item.get("content").and_then(|v| v.as_str()).unwrap_or(""),
            );
            msg.tool_call_id = item
                .get("tool_call_id")
                .and_then(|v| v.as_str())
                .map(|v| v.to_string());
            if let Some(calls) = item.get("tool_calls").and_then(|v| v.as_array()) {
                for call in calls {
                    msg.tool_calls.push(ToolCall {
                        id: call
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        name: call
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        arguments: call
                            .get("arguments")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({})),
                    });
                }
            }
            out.push(msg);
        }
    }
    out
}

/// Context truncation (spec §3.8): oldest tool-call/tool-result pairs
/// first, then oldest turns; the system prompt and the task statement
/// (first user message) are never truncated. Pairs are removed whole so
/// no orphan tool result or dangling tool call remains. Returns
/// (messages, estimated tokens before, estimated tokens after).
/// Conservative input estimate for one message: byte length of its
/// full serialized form (role, content, tool_call_id, and every tool
/// call id/name/arguments) plus per-message overhead.
pub fn message_estimate_tokens(message: &ChatMessage) -> u64 {
    let serialized = serde_json::to_string(&message.to_json()).unwrap_or_default();
    estimate_input_tokens(&serialized).saturating_add(16)
}

pub fn truncate_messages(
    messages: &[ChatMessage],
    max_tokens: u64,
) -> (Vec<ChatMessage>, u64, u64) {
    let estimate = |msgs: &[ChatMessage]| -> u64 { msgs.iter().map(message_estimate_tokens).sum() };
    let before = estimate(messages);
    if before <= max_tokens {
        return (messages.to_vec(), before, before);
    }
    // Protected prefix: leading system messages + first user message.
    let mut protected = 0usize;
    for (i, m) in messages.iter().enumerate() {
        if m.role == "system" {
            protected = i + 1;
        } else if m.role == "user" {
            protected = i + 1;
            break;
        } else {
            break;
        }
    }
    // Unit boundaries after the protected prefix: an assistant
    // tool-call turn plus its tool results is one unit; anything
    // else is a unit of one (consecutive tool results group).
    let units = |msgs: &[ChatMessage]| -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut i = protected;
        while i < msgs.len() {
            let mut n = 1usize;
            if !msgs[i].tool_calls.is_empty() || msgs[i].role == "tool" {
                while i + n < msgs.len() && msgs[i + n].role == "tool" {
                    n += 1;
                }
            }
            out.push((i, n));
            i += n;
        }
        out
    };
    let mut out: Vec<ChatMessage> = messages.to_vec();
    // Remove oldest removable units, but NEVER the newest unit:
    // dropping the latest tool pair makes the model re-issue the
    // same tool call (and re-pay the provider) forever.
    loop {
        if estimate(&out) <= max_tokens {
            break;
        }
        let us = units(&out);
        if us.len() <= 1 {
            break;
        }
        let (idx, remove) = us[0];
        out.drain(idx..idx + remove);
    }
    // Still over: shrink tool-result contents (oldest first, newest
    // last) with an explicit marker instead of dropping the pair.
    // The model sees that the result was cut and how much, so it
    // can ask for a narrower read instead of repeating the call.
    if estimate(&out) > max_tokens {
        let tool_idxs: Vec<usize> = (protected..out.len())
            .filter(|&i| out[i].role == "tool")
            .collect();
        for &i in &tool_idxs {
            // Repeat: the marker itself adds bytes, so one pass may
            // still leave the transcript over the bound.
            for _ in 0..4 {
                if estimate(&out) <= max_tokens {
                    break;
                }
                let over = estimate(&out) - max_tokens;
                let content = out[i].content.clone();
                if content.len() as u64 <= over {
                    out[i].content = format!(
                        "[tool result truncated by kancil: {} bytes omitted to fit \
                     the context bound; request a narrower read if needed]",
                        content.len()
                    );
                } else {
                    // Reserve room for the marker itself.
                    let keep = content.len().saturating_sub(over as usize + 192);
                    let mut cut = keep.min(content.len());
                    while cut > 0 && !content.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    out[i].content = format!(
                        "{}\n[tool result truncated by kancil: {} of {} bytes \
                     omitted to fit the context bound; request a narrower \
                     read if needed]",
                        &content[..cut],
                        content.len() - cut,
                        content.len()
                    );
                }
            }
        }
    }
    let after = estimate(&out);
    (out, before, after)
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub content: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cached_tokens: u64,
    pub reasoning_tokens: u64,
    pub tool_calls: Vec<ToolCall>,
    /// False when the provider returned no usage; settlement then uses
    /// the reserved worst case and flags the record estimated.
    pub usage_reported: bool,
}

/// Provider failure classification drives reservation handling and retry
/// (spec §3.7 — no automatic retry may double-charge):
/// - `Failed`: provably not charged, terminal (4xx validation/auth,
///   private endpoint refused before sending). Reservation released.
/// - `Retryable`: provably not charged (DNS/connect refused before
///   sending, or a status the profile documents as
///   rejection-before-processing). Reservation released; a fresh
///   reservation is taken for the retry, `Retry-After` honored.
/// - `Unknown`: ambiguous — timeout after sending, connection drop
///   mid-response, undocumented 5xx, malformed success. Reservation
///   held as unknown, never auto-retried.
#[derive(Debug)]
pub enum ProviderError {
    Failed(String),
    Retryable(String, Option<Duration>),
    Unknown(String),
}

impl ProviderError {
    pub fn message(&self) -> &str {
        match self {
            ProviderError::Failed(m)
            | ProviderError::Retryable(m, _)
            | ProviderError::Unknown(m) => m,
        }
    }
}

/// Classify an HTTP error status by the profile's documented
/// rejection-before-processing list. Undeclared means ambiguous.
pub fn classify_http_status(code: u16, documented: &[u16]) -> &'static str {
    if documented.contains(&code) {
        "retryable"
    } else {
        // No undocumented status is proof of non-charge (a gateway can
        // return any 4xx after billable upstream work). Fail closed:
        // unknown, held, operator resolves. Only statuses the
        // provider profile documents as rejection-before-processing
        // are ever released/retried.
        "unknown"
    }
}

/// Classify a transport error message. Only failures that provably
/// happen before request bytes are sent are retryable; everything else
/// (timeout, drop mid-response, reset) is ambiguous.
pub fn classify_transport(message: &str) -> &'static str {
    let lower = message.to_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "unknown"
    } else if lower.contains("failed to lookup address information")
        || lower.contains("name or service not known")
        || lower.contains("connection refused")
    {
        "retryable"
    } else {
        "unknown"
    }
}

/// Rough token estimate for mock usage reporting only.
pub fn estimate_tokens(text: &str) -> u64 {
    let chars = text.chars().count() as u64;
    chars.div_ceil(4).max(1)
}

/// Conservative worst-case input estimate for reservations (spec §3.3):
/// UTF-8 byte count of the serialized request plus per-message overhead.
/// Never understates a byte-pair tokenizer's count for the same text.
pub fn estimate_input_tokens(text: &str) -> u64 {
    (text.len() as u64).max(1)
}

/// Deterministic offline reply: same agent + same prompt, same output.
pub fn mock_reply(agent: &Agent, prompt: &str) -> Reply {
    let content = format!("[mock:{}] {}", agent.name, summarize(prompt, 160));
    let prompt_tokens = estimate_tokens(prompt);
    let completion_tokens = estimate_tokens(&content);
    Reply {
        content,
        prompt_tokens,
        completion_tokens,
        total_tokens: prompt_tokens + completion_tokens,
        cached_tokens: 0,
        reasoning_tokens: 0,
        tool_calls: Vec::new(),
        usage_reported: true,
    }
}

/// The target endpoint parsed out of an agent's `base_url`:
/// exactly the scheme/host/port the HTTP client will use.
struct TargetEndpoint {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_target_endpoint(agent: &Agent) -> Result<TargetEndpoint, String> {
    let base = agent.base_url.as_deref().unwrap_or("");
    let scheme = if base.starts_with("https://") {
        "https"
    } else if base.starts_with("http://") {
        "http"
    } else {
        return Err(format!(
            "agent {}: base_url must be a valid http:// or https:// URL",
            agent.name
        ));
    };
    let host =
        base_url_host(base).ok_or_else(|| format!("agent {}: base_url has no host", agent.name))?;
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("agent {}: base_url has no valid host", agent.name));
    }
    let authority = base
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    let port_text: Option<&str> =
        if let Some(rest) = authority.strip_prefix('[') {
            match rest.split_once(']') {
                Some((_, "")) => None,
                Some((_, tail)) => Some(tail.strip_prefix(':').ok_or_else(|| {
                    format!("agent {}: base_url authority is malformed", agent.name)
                })?),
                None => {
                    return Err(format!(
                        "agent {}: base_url authority is malformed",
                        agent.name
                    ))
                }
            }
        } else {
            authority.rsplit_once(':').map(|(_, p)| p)
        };
    let port: u16 = match port_text {
        Some(text) => text
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("agent {}: base_url port is invalid", agent.name))?,
        None => {
            if scheme == "https" {
                443
            } else {
                80
            }
        }
    };
    Ok(TargetEndpoint {
        scheme: scheme.to_string(),
        host,
        port,
    })
}

/// Hostnames that name a local/internal target rather than a
/// public provider. With a proxy the target name is resolved by
/// the proxy, so these must be refused locally (unless the
/// operator opted into private endpoints) — CONNECT to
/// `metadata.google.internal` through a cloud egress proxy is
/// exactly the SSRF shape the direct IP policy exists to stop.
fn hostname_is_local_or_internal(host: &str) -> Option<&'static str> {
    let host = normalize_host(host);
    if host == "localhost" || host.ends_with(".localhost") {
        return Some("a localhost name");
    }
    if host.ends_with(".local") {
        return Some("an mDNS .local name");
    }
    if host.ends_with(".internal") {
        return Some("an .internal name");
    }
    if host.ends_with(".home.arpa") {
        return Some("a .home.arpa name");
    }
    if host == "metadata" || host.starts_with("metadata.") {
        return Some("a metadata-service name");
    }
    if host == "broadcasthost" {
        return Some("a broadcast host name");
    }
    if host.split('.').any(|label| label.is_empty()) {
        return Some("a hostname with an empty label");
    }
    for suffix in [
        ".lan",
        ".home",
        ".corp",
        ".cluster",
        ".onion",
        ".sslip.io",
        ".nip.io",
    ] {
        if host.ends_with(suffix) {
            return Some("a local/wildcard-DNS name");
        }
    }
    if host == "lvh.me"
        || host.ends_with(".lvh.me")
        || host == "localtest.me"
        || host.ends_with(".localtest.me")
    {
        return Some("a wildcard-DNS loopback name");
    }
    if !host.contains('.') {
        return Some("a single-label (intranet-style) hostname");
    }
    if host.contains('_') {
        return Some("a hostname with an underscore (not a public DNS name)");
    }
    None
}

/// Non-canonical numeric IP forms (`2130706433`, `0x7f000001`,
/// `0177.0.0.1`, `127.1`) that some resolvers reinterpret as
/// addresses. Through a proxy the proxy's resolver decides what
/// they mean, so they are refused as target hosts outright;
/// canonical IP literals are judged by the IP policy instead.
fn hostname_is_numeric_ip_form(host: &str) -> bool {
    let host = normalize_host(host);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    !host.is_empty()
        && host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && (label.chars().all(|c| c.is_ascii_digit())
                    || (label.len() > 2
                        && (label.starts_with("0x") || label.starts_with("0X"))
                        && label[2..].chars().all(|c| c.is_ascii_hexdigit())))
        })
}

/// Target policy shared by direct and proxied calls. `proxied`
/// adds the hostname rules: direct calls resolve locally and pin
/// validated addresses (the pre-proxy behaviour, unchanged), but
/// a proxied call hands the hostname to the proxy, so dangerous
/// names and numeric-IP disguises are refused before CONNECT.
fn check_target_policy(
    agent: &Agent,
    target: &TargetEndpoint,
    proxied: bool,
) -> Result<(), String> {
    if target.scheme == "http" && !agent.allow_private_endpoint {
        return Err(format!(
            "agent {}: base_url must use https:// (http:// is only allowed with \
             allow_private_endpoint = true for local inference, so API keys \
             never travel in cleartext{})",
            agent.name,
            if proxied {
                ", including to a proxy"
            } else {
                ""
            }
        ));
    }
    if target.host.contains('%') {
        return Err(format!(
            "agent {}: base_url host contains '%'; percent-encoded or \
             zone-scoped hosts are refused",
            agent.name
        ));
    }
    // A trailing dot must not disguise an IP literal: resolvers
    // (including a proxy's) treat `127.0.0.1.` as loopback.
    let policy_host = normalize_host(&target.host);
    if let Ok(ip) = policy_host.parse::<std::net::IpAddr>() {
        if !agent.allow_private_endpoint && ip_is_private_or_metadata(&ip) {
            return Err(format!(
                "agent {}: base_url host {} is a private/loopback/link-local/\
                 metadata address; refusing{} (set allow_private_endpoint = true \
                 only for local inference)",
                agent.name,
                target.host,
                if proxied {
                    " before any proxy connection"
                } else {
                    ""
                }
            ));
        }
        return Ok(());
    }
    if proxied {
        if hostname_is_numeric_ip_form(&policy_host) {
            return Err(format!(
                "agent {}: base_url host {} is a non-canonical numeric IP form; \
                 refusing (use a canonical IP address or a DNS name)",
                agent.name, target.host
            ));
        }
        if !agent.allow_private_endpoint {
            if let Some(kind) = hostname_is_local_or_internal(&policy_host) {
                return Err(format!(
                    "agent {}: base_url host {} is {kind}; refusing to ask a \
                     proxy to connect to it (set allow_private_endpoint = true \
                     only for local inference)",
                    agent.name, target.host
                ));
            }
        }
    }
    Ok(())
}

fn resolve_host_addrs(host: &str, port: u16, what: &str) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![ip]);
    }
    let addrs: Vec<std::net::IpAddr> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| format!("{what}: cannot resolve {host}: {e}"))?
        .map(|a| a.ip())
        .collect();
    if addrs.is_empty() {
        return Err(format!("{what}: {host} resolved to no addresses"));
    }
    Ok(addrs)
}

/// Validate a provider endpoint at connect time (spec §3.7), direct
/// connection: resolve the host and refuse private/loopback/
/// link-local/metadata addresses unless the operator opted in for
/// local inference. The validated addresses are then PINNED into
/// the HTTP client's resolver ([`pinned_http_agent`]), so the
/// connection can only go to an address that passed this check --
/// a DNS answer that changes between validation and connect
/// (rebinding) is never used. This is the pre-proxy behaviour,
/// unchanged; see [`validate_endpoint_with_config`] for the
/// proxy-aware plan used by real calls.
pub fn validate_endpoint(agent: &Agent) -> Result<Vec<std::net::IpAddr>, String> {
    let target = parse_target_endpoint(agent)?;
    check_target_policy(agent, &target, false)?;
    let addrs = resolve_host_addrs(&target.host, target.port, &format!("agent {}", agent.name))?;
    if !agent.allow_private_endpoint {
        for ip in &addrs {
            if ip_is_private_or_metadata(ip) {
                return Err(format!(
                    "agent {}: base_url host {} resolves to {ip}, a \
                     private/loopback/link-local/metadata address; refusing \
                     (set allow_private_endpoint = true only for local inference)",
                    agent.name, target.host
                ));
            }
        }
    }
    Ok(addrs)
}

/// A validated egress plan for one provider call: either a direct
/// connection to pinned target addresses, or a connection to a
/// pinned proxy address which is then asked for exactly the
/// configured target host:port. The proxy host itself may be
/// private/loopback (a local egress proxy is legitimate) and may
/// resolve through fake-IP DNS; only the proxy host is resolved
/// and pinned locally, never the target.
pub struct EndpointPlan {
    decision: ProxyDecision,
    target_scheme: String,
    target_host: String,
    target_port: u16,
    /// Host the resolver is pinned to (target direct, proxy via).
    pinned_host: String,
    pinned_port: u16,
    /// Port actually connected to (proxy port when proxied).
    connect_port: u16,
    pinned_addrs: Vec<std::net::IpAddr>,
}

impl std::fmt::Debug for EndpointPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointPlan")
            .field("decision", &self.decision)
            .field("pinned_host", &self.pinned_host)
            .field("pinned_port", &self.pinned_port)
            .field("pinned_addrs", &self.pinned_addrs)
            .finish()
    }
}

impl EndpointPlan {
    pub fn is_proxied(&self) -> bool {
        self.decision.is_proxied()
    }

    /// Credential-free egress description for operator output.
    pub fn display_line(&self) -> String {
        self.decision.display_line()
    }

    pub fn secrets(&self) -> Vec<String> {
        self.decision.secrets()
    }

    /// Number of pinned addresses (target direct, proxy via).
    pub fn pinned_addr_count(&self) -> usize {
        self.pinned_addrs.len()
    }
}

/// Proxy-aware endpoint validation. Direct decisions
/// (no proxy configured, NO_PROXY bypass, use_env_proxy with no
/// variable set) keep the exact direct policy and pinning. Via a
/// proxy, the target hostname is NOT resolved locally — local DNS
/// may answer with fake-IP benchmarking addresses that say
/// nothing about the real target — but IP-literal and dangerous-
/// hostname targets are still refused locally, and the proxy host
/// is resolved once and pinned.
pub fn validate_endpoint_with_config(
    config: &Config,
    agent: &Agent,
) -> Result<EndpointPlan, String> {
    let decision = resolve_proxy(config, agent)?;
    let target = parse_target_endpoint(agent)?;
    match decision {
        ProxyDecision::Direct(_) => {
            let addrs = validate_endpoint(agent)?;
            Ok(EndpointPlan {
                target_scheme: target.scheme.clone(),
                target_host: target.host.clone(),
                target_port: target.port,
                decision,
                pinned_host: normalize_host(&target.host),
                pinned_port: target.port,
                connect_port: target.port,
                pinned_addrs: addrs,
            })
        }
        ProxyDecision::Via(ref proxy) => {
            check_target_policy(agent, &target, true)?;
            let proxy_addrs = resolve_host_addrs(
                proxy.host(),
                proxy.port(),
                &format!("agent {} proxy {}", agent.name, proxy.display()),
            )?;
            // https: CONNECT is done by our TlsConnector, so ureq
            // resolves the TARGET host:port; the resolver must
            // accept exactly that and return the pinned PROXY
            // addresses. Plain http: ureq's own proxy handling
            // resolves the proxy host:port.
            let (pinned_host, pinned_port) = if target.scheme == "https" {
                (normalize_host(&target.host), target.port)
            } else {
                (normalize_host(proxy.host()), proxy.port())
            };
            Ok(EndpointPlan {
                target_scheme: target.scheme.clone(),
                target_host: target.host.clone(),
                target_port: target.port,
                pinned_host,
                pinned_port,
                connect_port: proxy.port(),
                pinned_addrs: proxy_addrs,
                decision,
            })
        }
    }
}

/// HTTP agent whose resolver returns ONLY the pinned addresses
/// from the validated plan, for exactly the pinned host:port
/// (target direct, proxy via). DNS rebinding between validation
/// and connect cannot redirect the connection. Redirects are
/// never followed. TLS SNI and certificate verification still use
/// the target URL hostname, including through a CONNECT tunnel.
/// Ambient proxy environment variables are explicitly disabled in
/// ureq; the only proxy ever used is the validated plan's.
/// TLS client config: webpki roots PLUS the system CA store
/// A corporate/egress proxy that terminates TLS
/// re-signs with a CA the operator installed in the system store
/// (SSL_CERT_FILE / platform store); webpki-only roots reject it
/// as UnknownIssuer even though curl/python accept it. The union
/// never removes a webpki root, so a host with an empty system
/// store keeps working, and certificate/hostname verification is
/// unchanged — only the trust-anchor set grows to what the
/// operator's OS already trusts.
fn tls_client_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let native = rustls_native_certs::load_native_certs();
            let _ = roots.add_parsable_certificates(native.certs);
            #[allow(deprecated)]
            let mut config = rustls::ClientConfig::builder_with_provider(
                rustls::crypto::ring::default_provider().into(),
            )
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .expect("ring provider supports TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            std::sync::Arc::new(config)
        })
        .clone()
}

/// CONNECT-then-TLS connector for https targets through a proxy
/// ureq's built-in HTTP proxy sends the request line
/// in absolute-URI form even inside a CONNECT tunnel
/// (`GET https://host/path`), which real servers/proxies close
/// on; the correct form inside the tunnel is origin-form
/// (`GET /path`). So for https we do CONNECT ourselves here and
/// let ureq believe the connection is direct: resolver pinned to
/// the proxy address, CONNECT to exactly the validated target
/// host:port, then rustls with SNI/certificate verification
/// against the target hostname. Plain-http targets keep ureq's
/// proxy handling, where absolute-URI is correct.
///
/// Error markers: ureq::Error cannot be constructed with a typed
/// kind from outside the crate, so CONNECT refusals and TLS-init
/// failures carry an exact marker prefix in the io error message
/// and the caller classifies those (provably before any provider
/// HTTP bytes) as pre-send retryable. Proxy response bodies are
/// never read into the error, so an echoing proxy cannot leak
/// the credential back through it.
struct ProxyConnectTls {
    proxy: ResolvedProxy,
    target_host: String,
    target_port: u16,
}

const PROXY_CONNECT_REFUSED_MARKER: &str = "kancil-proxy-connect-refused";
const TLS_INIT_FAILED_MARKER: &str = "kancil-tls-init-failed";

/// rustls stream over the CONNECT tunnel, as a ureq ReadWrite.
struct ProxyTlsStream(rustls::StreamOwned<rustls::ClientConnection, Box<dyn ureq::ReadWrite>>);

impl std::fmt::Debug for ProxyTlsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyTlsStream")
    }
}

impl std::io::Read for ProxyTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.0, buf)
    }
}

impl std::io::Write for ProxyTlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(&mut self.0, buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.0)
    }
}

impl ureq::ReadWrite for ProxyTlsStream {
    fn socket(&self) -> Option<&std::net::TcpStream> {
        self.0.get_ref().socket()
    }
}

impl ureq::TlsConnector for ProxyConnectTls {
    fn connect(
        &self,
        dns_name: &str,
        mut io: Box<dyn ureq::ReadWrite>,
    ) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        use std::io::{Read, Write};
        if normalize_host(dns_name) != normalize_host(&self.target_host) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{PROXY_CONNECT_REFUSED_MARKER}: TLS name does not match the \
                     validated target host; refusing"
                ),
            )
            .into());
        }
        let authority = if self.target_host.contains(':') {
            format!("[{}]:{}", self.target_host, self.target_port)
        } else {
            format!("{}:{}", self.target_host, self.target_port)
        };
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\
             User-Agent: kancil\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let (Some(user), Some(password)) = (&self.proxy.user, &self.proxy.password) {
            request.push_str(&format!(
                "Proxy-Authorization: basic {}\r\n",
                base64_encode(format!("{user}:{password}").as_bytes())
            ));
        }
        request.push_str("\r\n");
        io.write_all(request.as_bytes()).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("{PROXY_CONNECT_REFUSED_MARKER}: cannot write CONNECT: {e}"),
            )
        })?;
        io.flush().map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("{PROXY_CONNECT_REFUSED_MARKER}: cannot flush CONNECT: {e}"),
            )
        })?;
        // Read the CONNECT response head byte-by-byte (bounded), so
        // no TLS bytes can be swallowed by a buffered reader.
        let mut head: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if head.len() > 16_384 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{PROXY_CONNECT_REFUSED_MARKER}: proxy CONNECT response \
                         head exceeds 16 KiB; refusing"
                    ),
                )
                .into());
            }
            match io.read(&mut byte) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!(
                            "{PROXY_CONNECT_REFUSED_MARKER}: proxy closed the \
                             connection during CONNECT"
                        ),
                    )
                    .into())
                }
                Ok(_) => {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
                        break;
                    }
                }
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "{PROXY_CONNECT_REFUSED_MARKER}: cannot read CONNECT \
                             response: {e}"
                        ),
                    )
                    .into())
                }
            }
        }
        let status_line = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!(
                    "{PROXY_CONNECT_REFUSED_MARKER}: proxy refused CONNECT to \
                     {authority} with HTTP {status} (response body not read)"
                ),
            )
            .into());
        }
        // TLS to the target inside the tunnel.
        let server_name =
            rustls::pki_types::ServerName::try_from(self.target_host.trim_matches(['[', ']']))
                .map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{TLS_INIT_FAILED_MARKER}: invalid TLS server name: {e}"),
                    )
                })?
                .to_owned();
        let mut connection = rustls::ClientConnection::new(tls_client_config(), server_name)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{TLS_INIT_FAILED_MARKER}: {e}"),
                )
            })?;
        connection
            .complete_io(&mut io)
            .map_err(|e| std::io::Error::new(e.kind(), format!("{TLS_INIT_FAILED_MARKER}: {e}")))?;
        Ok(Box::new(ProxyTlsStream(rustls::StreamOwned::new(
            connection, io,
        ))))
    }
}

fn pinned_http_agent(plan: &EndpointPlan, timeout: Duration) -> Result<ureq::Agent, String> {
    let pinned_host = plan.pinned_host.clone();
    let pinned_port = plan.pinned_port;
    let pinned_addrs = plan.pinned_addrs.clone();
    let connect_port = plan.connect_port;
    let mut builder = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .tls_config(tls_client_config())
        .try_proxy_from_env(false)
        .resolver(move |addr: &str| {
            // ureq passes "host:port" (host may be [ipv6]).
            let (req_host, req_port) = match addr.rsplit_once(':') {
                Some((h, p)) => (normalize_host(h), p.parse::<u16>().unwrap_or(0)),
                None => (normalize_host(addr), 0),
            };
            if req_host != pinned_host || req_port != pinned_port {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "resolver pinned to {pinned_host}:{pinned_port}; \
                         refusing {req_host}:{req_port}"
                    ),
                ));
            }
            Ok(pinned_addrs
                .iter()
                .map(|ip| std::net::SocketAddr::new(*ip, connect_port))
                .collect())
        });
    if let ProxyDecision::Via(proxy) = &plan.decision {
        if plan.target_scheme == "https" {
            // CONNECT + TLS ourselves (origin-form request line);
            // see ProxyConnectTls. ureq must not also proxy.
            builder = builder.tls_connector(std::sync::Arc::new(ProxyConnectTls {
                proxy: (**proxy).clone(),
                target_host: plan.target_host.clone(),
                target_port: plan.target_port,
            }));
        } else {
            builder = builder.proxy(proxy.ureq_proxy()?);
        }
    }
    Ok(builder.build())
}

/// Function schemas for the file tools an agent may call.
pub fn tool_schemas(tools: &[String]) -> Vec<serde_json::Value> {
    tools
        .iter()
        .map(|tool| {
            let (description, properties, required): (&str, serde_json::Value, Vec<&str>) =
                match tool.as_str() {
                    "file_list" => (
                        "List a workspace directory (symlinks marked, never followed)",
                        serde_json::json!({"path": {"type": "string"}}),
                        vec![],
                    ),
                    "file_read" => (
                        "Read a regular file inside the workspace jail",
                        serde_json::json!({"path": {"type": "string"}}),
                        vec!["path"],
                    ),
                    "file_write" => (
                        "Atomically write a regular file inside the workspace jail",
                        serde_json::json!({
                            "path": {"type": "string"},
                            "content": {"type": "string"}
                        }),
                        vec!["path", "content"],
                    ),
                    "file_delete" => (
                        "Delete one regular file in the workspace (always needs human approval)",
                        serde_json::json!({"path": {"type": "string"}}),
                        vec!["path"],
                    ),
                    _ => ("unknown tool", serde_json::json!({}), vec![]),
                };
            serde_json::json!({
                "type": "function",
                "function": {
                    "name": tool,
                    "description": description,
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    }
                }
            })
        })
        .collect()
}

#[cfg(feature = "mock-test-behaviours")]
fn mock_call(
    agent: &Agent,
    messages: &[ChatMessage],
    prompt: &str,
) -> Result<Reply, ProviderError> {
    if let Some(delay) = agent.mock_delay_ms {
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
    }
    if agent.mock_timeout {
        return Err(ProviderError::Unknown(
            "mock provider timeout after a possible charge (simulated)".to_string(),
        ));
    }
    if let Some(status) = agent.mock_http_status {
        let failures = agent.mock_failures_before_success.unwrap_or(u64::MAX);
        // In-process counter so a retry sequence can succeed; keyed by
        // agent name + status. Test/demo behaviour only.
        static MOCK_FAILURES: std::sync::Mutex<Option<std::collections::HashMap<String, u64>>> =
            std::sync::Mutex::new(None);
        let key = format!("{}:{status}", agent.name);
        let count = {
            let mut guard = MOCK_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
            let map = guard.get_or_insert_with(std::collections::HashMap::new);
            let entry = map.entry(key).or_insert(0);
            *entry += 1;
            *entry
        };
        if count <= failures {
            let message = format!("mock provider returned HTTP {status} (simulated)");
            return Err(
                match classify_http_status(status, &agent.rejection_before_processing_statuses) {
                    "retryable" => {
                        ProviderError::Retryable(message, Some(Duration::from_millis(10)))
                    }
                    "unknown" => ProviderError::Unknown(message),
                    _ => ProviderError::Failed(message),
                },
            );
        }
    }
    if agent.mock_malformed {
        return Err(ProviderError::Unknown(
            "mock provider returned a malformed success body after a possible \
             charge (simulated)"
                .to_string(),
        ));
    }
    let has_tool_result = messages.iter().any(|m| m.role == "tool");
    let tool_results = messages.iter().filter(|m| m.role == "tool").count();
    if let Some(spec) = agent.mock_tool_calls.get(tool_results) {
        let parsed: serde_json::Value = serde_json::from_str(spec).map_err(|e| {
            ProviderError::Failed(format!(
                "agent {}: mock_tool_calls[{tool_results}] is not JSON: {e}",
                agent.name
            ))
        })?;
        return Ok(Reply {
            content: String::new(),
            prompt_tokens: estimate_tokens(prompt),
            completion_tokens: 8,
            total_tokens: estimate_tokens(prompt) + 8,
            cached_tokens: 0,
            reasoning_tokens: 0,
            tool_calls: vec![ToolCall {
                id: format!("mock-call-{}", tool_results + 1),
                name: parsed
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                arguments: parsed
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({})),
            }],
            usage_reported: !agent.mock_no_usage,
        });
    }
    if let Some(spec) = &agent.mock_tool_call {
        if agent.mock_tool_call_always || !has_tool_result {
            let parsed: serde_json::Value = serde_json::from_str(spec).map_err(|e| {
                ProviderError::Failed(format!(
                    "agent {}: mock_tool_call is not JSON: {e}",
                    agent.name
                ))
            })?;
            let name = parsed
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = parsed
                .get("arguments")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            let prompt_tokens = estimate_tokens(prompt);
            return Ok(Reply {
                content: String::new(),
                prompt_tokens,
                completion_tokens: 8,
                total_tokens: prompt_tokens + 8,
                cached_tokens: 0,
                reasoning_tokens: 0,
                tool_calls: vec![ToolCall {
                    id: "mock-call-1".to_string(),
                    name,
                    arguments,
                }],
                usage_reported: !agent.mock_no_usage,
            });
        }
    }
    let mut reply = mock_reply(agent, prompt);
    if agent.mock_no_usage {
        reply.usage_reported = false;
        reply.prompt_tokens = 0;
        reply.completion_tokens = 0;
        reply.total_tokens = 0;
    }
    Ok(reply)
}

/// Call an agent with a full message list (tool loop), direct
/// connection only (no team config, so no proxy; ambient proxy
/// environment variables are ignored). `idempotency_key` is sent
/// in the configured header where the provider declares support.
pub fn call_agent_messages(
    agent: &Agent,
    messages: &[ChatMessage],
    max_tokens: u64,
    timeout: Duration,
    idempotency_key: Option<&str>,
) -> Result<Reply, ProviderError> {
    call_agent_messages_inner(None, agent, messages, max_tokens, timeout, idempotency_key)
}

/// [`call_agent_messages`] with the team config, so the configured
/// proxy source (if any) decides the egress path. The runner uses
/// this; the config-less form stays direct for compatibility.
pub fn call_agent_messages_with_config(
    config: &Config,
    agent: &Agent,
    messages: &[ChatMessage],
    max_tokens: u64,
    timeout: Duration,
    idempotency_key: Option<&str>,
) -> Result<Reply, ProviderError> {
    call_agent_messages_inner(
        Some(config),
        agent,
        messages,
        max_tokens,
        timeout,
        idempotency_key,
    )
}

fn call_agent_messages_inner(
    config: Option<&Config>,
    agent: &Agent,
    messages: &[ChatMessage],
    max_tokens: u64,
    timeout: Duration,
    idempotency_key: Option<&str>,
) -> Result<Reply, ProviderError> {
    let prompt = messages
        .iter()
        .rev()
        .find(|m| m.role == "user" || m.role == "tool")
        .map(|m| m.content.clone())
        .unwrap_or_default();
    match agent.provider.as_str() {
        "mock" => mock_call(agent, messages, &prompt),
        "openai" => call_openai_compatible(
            config,
            agent,
            messages,
            max_tokens,
            timeout,
            idempotency_key,
        ),
        other => Err(ProviderError::Failed(format!(
            "unknown provider \"{other}\""
        ))),
    }
}

#[cfg(not(feature = "mock-test-behaviours"))]
fn mock_call(
    agent: &Agent,
    _messages: &[ChatMessage],
    prompt: &str,
) -> Result<Reply, ProviderError> {
    Ok(mock_reply(agent, prompt))
}

pub fn call_agent(
    agent: &Agent,
    prompt: &str,
    max_tokens: u64,
    timeout: Duration,
) -> Result<Reply, ProviderError> {
    let mut messages = Vec::new();
    if !agent.role.trim().is_empty() {
        messages.push(ChatMessage::new("system", &agent.role));
    }
    messages.push(ChatMessage::new("user", prompt));
    call_agent_messages(agent, &messages, max_tokens, timeout, None)
}

/// OpenAI-compatible subset (exact contract, spec §3.7):
/// POST {base_url}/chat/completions with {model, messages, tools,
/// tool_choice, max_tokens}; success = choices[0].message content and/or
/// tool_calls + usage.*_tokens (cached/reasoning detail when present).
/// Redirects are not followed for API calls.
fn call_openai_compatible(
    config: Option<&Config>,
    agent: &Agent,
    messages: &[ChatMessage],
    max_tokens: u64,
    timeout: Duration,
    idempotency_key: Option<&str>,
) -> Result<Reply, ProviderError> {
    // Connect-time endpoint policy + resolver pinning (direct or
    // via the configured proxy), before any bytes are sent.
    let plan = match config {
        Some(config) => validate_endpoint_with_config(config, agent),
        None => validate_endpoint(agent).and_then(|addrs| {
            let target = parse_target_endpoint(agent)?;
            Ok(EndpointPlan {
                target_scheme: target.scheme.clone(),
                target_host: target.host.clone(),
                target_port: target.port,
                decision: ProxyDecision::Direct(
                    "no team config; ambient proxy environment ignored".to_string(),
                ),
                pinned_host: normalize_host(&target.host),
                pinned_port: target.port,
                connect_port: target.port,
                pinned_addrs: addrs,
            })
        }),
    }
    .map_err(ProviderError::Failed)?;
    let http = pinned_http_agent(&plan, timeout).map_err(ProviderError::Failed)?;
    let api_key = agent_api_key(agent)
        .map_err(|e| ProviderError::Failed(format!("agent {}: {e}", agent.name)))?;
    // Every secret this call carries: the API key plus all textual
    // forms of the proxy credential. All of them are redacted from
    // error bodies, transport errors, and the response content,
    // and a tool call echoing any of them is refused.
    let mut secret_values: Vec<String> = vec![api_key.clone()];
    if let Some(config) = config {
        for secret in configured_secrets(config, None) {
            if !secret_values.contains(&secret) {
                secret_values.push(secret);
            }
        }
    }
    for secret in plan.secrets() {
        if !secret_values.contains(&secret) {
            secret_values.push(secret);
        }
    }
    let proxied = plan.is_proxied();
    let base = agent
        .base_url
        .as_deref()
        .unwrap_or("")
        .trim_end_matches('/');
    let url = if base.ends_with("/chat/completions") {
        base.to_string()
    } else {
        format!("{base}/chat/completions")
    };
    let mut body = serde_json::json!({
        "model": agent.model,
        "messages": messages.iter().map(|m| m.to_json()).collect::<Vec<_>>(),
        "max_tokens": max_tokens,
    });
    if !agent.tools.is_empty() {
        body["tools"] = serde_json::Value::Array(tool_schemas(&agent.tools));
        body["tool_choice"] = serde_json::json!("auto");
    }
    let mut request = http
        .post(&url)
        .set("Authorization", &format!("Bearer {api_key}"))
        .set("Content-Type", "application/json");
    if let (Some(header), Some(key)) = (&agent.idempotency_header, idempotency_key) {
        request = request.set(header, key);
    }
    let response = request.send_json(body).map_err(|e| match e {
        ureq::Error::Status(code, resp) => {
            let retry_after = resp
                .header("Retry-After")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            let detail = {
                use std::io::Read;
                let mut buf = Vec::new();
                let _ = resp.into_reader().take(65_536).read_to_end(&mut buf);
                let text = String::from_utf8_lossy(&buf);
                // JSON bodies: redact keys and values structurally
                // (escaped forms cannot slip through). Plain text:
                // raw + JSON-escaped + percent-encoded variants.
                let refs: Vec<&str> = secret_values.iter().map(|s| s.as_str()).collect();
                let redacted = match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(value) => redact_json_value(&value, &refs).to_string(),
                    Err(_) => redact_secrets(&text, &refs),
                };
                summarize(&redacted, 200)
            };
            // NOTE: a plain-http 407 through a proxy is NOT
            // classified pre-send. The absolute-URI request (API
            // key + body) was already sent to the proxy, which
            // could have forwarded it before answering 407, and a
            // provider could spoof Proxy-Authenticate. Only a
            // CONNECT refusal (https, typed ProxyUnauthorized /
            // ProxyConnect below) provably precedes provider bytes.
            let _ = proxied;
            let message = format!("provider returned HTTP {code}: {detail}");
            match classify_http_status(code, &agent.rejection_before_processing_statuses) {
                "retryable" => ProviderError::Retryable(message, retry_after),
                "unknown" => ProviderError::Unknown(format!(
                    "{message}; status not documented as rejection-before-processing, \
                     charge state unknown"
                )),
                _ => ProviderError::Failed(message),
            }
        }
        ureq::Error::Transport(t) => {
            let refs: Vec<&str> = secret_values.iter().map(|s| s.as_str()).collect();
            let text = redact_secrets(&t.to_string(), &refs);
            // Typed pre-send states only: DNS failure, connection
            // failure (incl. TLS handshake, before HTTP bytes), a
            // URL rejected locally, or a proxy CONNECT refusal
            // (407/401 ProxyUnauthorized, other non-200
            // ProxyConnect): in every case no provider bytes were
            // sent, so the failure is provably not charged.
            // Anything else is ambiguous.
            let pre_send = text.contains(PROXY_CONNECT_REFUSED_MARKER)
                || text.contains(TLS_INIT_FAILED_MARKER)
                || matches!(
                    t.kind(),
                    ureq::ErrorKind::Dns
                        | ureq::ErrorKind::ConnectionFailed
                        | ureq::ErrorKind::InvalidUrl
                        | ureq::ErrorKind::UnknownScheme
                        | ureq::ErrorKind::InsecureRequestHttpsOnly
                        | ureq::ErrorKind::ProxyUnauthorized
                        | ureq::ErrorKind::ProxyConnect
                        | ureq::ErrorKind::InvalidProxyUrl
                );
            match if pre_send { "retryable" } else { "unknown" } {
                "retryable" => ProviderError::Retryable(
                    format!(
                        "provider request failed before sending: {}",
                        summarize(&text, 200)
                    ),
                    None,
                ),
                _ => ProviderError::Unknown(format!(
                    "provider connection failed after request may have been sent: {}",
                    summarize(&text, 200)
                )),
            }
        }
    })?;
    // Explicit status guard: redirects are not
    // followed, but ureq returns 3xx as a response; a 302 carrying
    // a valid completion body must never settle as success.
    if response.status() != 200 {
        return Err(ProviderError::Unknown(format!(
            "provider returned HTTP {} (redirects are not followed; \
             charge state unknown)",
            response.status()
        )));
    }
    let value: serde_json::Value = {
        use std::io::Read;
        let mut buf = Vec::new();
        response
            .into_reader()
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                ProviderError::Unknown(format!(
                    "provider response body unreadable after a possible charge: {e}"
                ))
            })?;
        if buf.len() > 8 * 1024 * 1024 {
            return Err(ProviderError::Unknown(
                "provider response body exceeds 8 MiB; charge state unknown".to_string(),
            ));
        }
        serde_json::from_slice(&buf).map_err(|e| {
            ProviderError::Unknown(format!(
                "provider returned invalid JSON after a possible charge: {e}"
            ))
        })?
    };
    let mut reply = parse_completion(&value, agent.reasoning_included())?;
    // An echoed key must not reach output, persistence, or backups.
    // Content is display text: redact it. Tool calls are EXECUTABLE:
    // redacting an argument would silently change the bytes written
    // or the destination path, so a tool call containing the key
    // anywhere (id, name, argument keys or values) is refused as
    // unknown — charged, held, never executed altered (S1).
    // ONE shared matcher budget over the ENTIRE response (content
    // plus every tool-call id, name, and arguments): per-string
    // budgets let thousands of individually-compliant near-miss
    // ids multiply CPU and delay settlement after a chargeable
    // call. Secret forms are prepared once; exhaustion fails
    // closed (content fully redacted, tool calls refused).
    let response_bytes = reply.content.len()
        + reply
            .tool_calls
            .iter()
            .map(|c| c.id.len() + c.name.len() + value_string_bytes(&c.arguments))
            .sum::<usize>();
    let mut budget = ScanBudget::for_bytes(response_bytes);
    let secret_refs: Vec<&str> = secret_values.iter().map(|s| s.as_str()).collect();
    let prepared = match prepare_secrets(&secret_refs, &mut budget) {
        Some(prepared) => prepared,
        None => {
            return Err(ProviderError::Unknown(
                "provider response secret scan budget exhausted before checking; \
                 charge state unknown, reservation held"
                    .to_string(),
            ))
        }
    };
    reply.content = redact_prepared(&reply.content, &prepared, &mut budget);
    for secret in &prepared {
        for call in &reply.tool_calls {
            if text_contains_prepared(&call.id, secret, &mut budget)
                || text_contains_prepared(&call.name, secret, &mut budget)
                || value_contains_prepared(&call.arguments, secret, &mut budget)
            {
                return Err(ProviderError::Unknown(
                    "provider echoed a configured secret (API key or proxy \
                     credential) inside a tool call; refusing to execute \
                     altered arguments, charge state unknown, reservation held"
                        .to_string(),
                ));
            }
        }
    }
    Ok(reply)
}

/// Parse a chat-completion success body. Malformed shapes are Unknown
/// (the call may have been charged), never silently degraded.
pub fn parse_completion(
    value: &serde_json::Value,
    reasoning_included: bool,
) -> Result<Reply, ProviderError> {
    let message = value.pointer("/choices/0/message").ok_or_else(|| {
        ProviderError::Unknown(
            "provider response has no choices[0].message; charge state unknown".to_string(),
        )
    })?;
    let content = message
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut tool_calls = Vec::new();
    if let Some(calls) = message.get("tool_calls") {
        let calls = calls.as_array().ok_or_else(|| {
            ProviderError::Unknown(
                "provider tool_calls is not an array; charge state unknown".to_string(),
            )
        })?;
        // Bound the call count at parse time (config max_tool_calls
        // ceilings at 500): thousands of calls in one response must
        // not multiply secret-scan/settlement work before the
        // later per-task bound check.
        if calls.len() > 512 {
            return Err(ProviderError::Unknown(format!(
                "provider returned {} tool calls in one response (bound 512); \
                 charge state unknown, reservation held",
                calls.len()
            )));
        }
        let mut call_ids = std::collections::HashSet::new();
        for call in calls {
            let id = call
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ProviderError::Unknown(
                        "provider tool_call has no id; charge state unknown".to_string(),
                    )
                })?
                .to_string();
            let function = call.get("function").ok_or_else(|| {
                ProviderError::Unknown(
                    "provider tool_call has no function; charge state unknown".to_string(),
                )
            })?;
            if id.is_empty() || !call_ids.insert(id.clone()) {
                return Err(ProviderError::Unknown(
                    "provider tool_call ids must be nonempty and unique within a turn; charge state unknown".into(),
                ));
            }
            let name = function
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ProviderError::Unknown(
                        "provider tool_call has no function name; charge state unknown".to_string(),
                    )
                })?
                .to_string();
            let arguments = match function.get("arguments") {
                Some(serde_json::Value::String(text)) => {
                    serde_json::from_str(text).map_err(|e| {
                        ProviderError::Unknown(format!(
                            "provider tool_call arguments are not valid JSON ({e}); \
                             charge state unknown"
                        ))
                    })?
                }
                Some(other) => other.clone(),
                None => serde_json::json!({}),
            };
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
    }
    if content.is_empty() && tool_calls.is_empty() {
        return Err(ProviderError::Unknown(
            "provider response has neither content nor tool_calls; charge state unknown"
                .to_string(),
        ));
    }
    let usage = value.get("usage");
    // Usage present but malformed/partial is unknown, never settled
    // at the estimate below a reported total (N4). Only a wholly
    // absent usage object settles estimated at the reserved worst
    // case.
    if let Some(u) = usage {
        let malformed = !u.is_object()
            || u.as_object().map(|o| o.is_empty()).unwrap_or(true)
            || ["prompt_tokens", "completion_tokens", "total_tokens"]
                .iter()
                .any(|key| u.get(key).map(|v| v.as_u64().is_none()).unwrap_or(false))
            || u.get("prompt_tokens").is_none()
            || u.get("completion_tokens").is_none()
            || u.get("total_tokens").is_none();
        if malformed {
            return Err(ProviderError::Unknown(
                "provider usage is present but malformed or partial; charge \
                 state unknown, reservation held"
                    .to_string(),
            ));
        }
    }
    let get_u64 = |key: &str| usage.and_then(|u| u.get(key)).and_then(|v| v.as_u64());
    // Optional detail fields, when present, must be valid counts;
    // malformed details are unknown, never silently zero.
    let detail = |pointer: &str| -> Result<u64, ProviderError> {
        match usage.and_then(|u| u.pointer(pointer)) {
            None => Ok(0),
            Some(v) => v.as_u64().ok_or_else(|| {
                ProviderError::Unknown(
                    "provider usage detail is malformed; charge state unknown".to_string(),
                )
            }),
        }
    };
    // Present detail containers must be objects (N4): a non-object
    // container makes pointer lookup miss and would settle as zero.
    if let Some(u) = usage {
        for key in ["prompt_tokens_details", "completion_tokens_details"] {
            if let Some(container) = u.get(key) {
                if !container.is_object() {
                    return Err(ProviderError::Unknown(
                        "provider usage detail container is malformed; charge \
                         state unknown, reservation held"
                            .to_string(),
                    ));
                }
            }
        }
    }
    let cached_tokens = detail("/prompt_tokens_details/cached_tokens")?;
    let reasoning_tokens = detail("/completion_tokens_details/reasoning_tokens")?;
    let (prompt_tokens, completion_tokens, total_tokens, usage_reported) = match (
        get_u64("prompt_tokens"),
        get_u64("completion_tokens"),
        get_u64("total_tokens"),
    ) {
        (Some(p), Some(c), total) => {
            // Malformed usage must never undercount the ledger: checked
            // bounds, total consistent with components (total may add
            // separately reported reasoning, nothing else).
            let sane = p <= (i64::MAX / 2) as u64
                && c <= (i64::MAX / 2) as u64
                && cached_tokens <= p
                && reasoning_tokens <= (i64::MAX / 2) as u64
                && (!reasoning_included || reasoning_tokens <= c);
            let components = p.checked_add(c);
            // Exact total relationship (N4): reasoning included
            // in completion means total == prompt + completion,
            // nothing more. Separately reported reasoning may be
            // added by the provider total, or omitted.
            let total_ok = match (total, components) {
                (None, Some(_)) => true,
                (Some(t), Some(sum)) => {
                    t <= i64::MAX as u64
                        && if reasoning_included {
                            t == sum
                        } else {
                            t == sum || t == sum.saturating_add(reasoning_tokens)
                        }
                }
                _ => false,
            };
            if !sane || !total_ok {
                return Err(ProviderError::Unknown(
                    "provider usage is malformed/inconsistent; charge state                      unknown, reservation held"
                        .to_string(),
                ));
            }
            let sum = components.unwrap_or(0);
            // Settled token total includes separately billed reasoning
            // even when the provider total omits it.
            let settled_total = if reasoning_included {
                total.unwrap_or(sum).max(sum)
            } else {
                total
                    .unwrap_or(sum)
                    .max(sum.saturating_add(reasoning_tokens))
            };
            if settled_total > i64::MAX as u64 {
                return Err(ProviderError::Unknown(
                    "provider usage total exceeds representable bounds; \
                     charge state unknown"
                        .to_string(),
                ));
            }
            (p, c, settled_total, true)
        }
        _ => (0, 0, 0, false),
    };
    Ok(Reply {
        content,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        cached_tokens,
        reasoning_tokens,
        tool_calls,
        usage_reported,
    })
}

/// `provider check` probe (spec §3.7): validates config, pricing
/// completeness, secret presence (name only), connect-time address
/// policy, TLS and authentication via a non-billable endpoint (model
/// list). It makes NO billable completion call and needs no reservation.
/// Returns report lines; Err only when the agent itself is unknown.
pub fn provider_check(config: &Config, agent: &Agent) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "agent {} [{} / {}]",
        agent.name,
        agent.provider,
        agent.display_model()
    ));
    match agent.pricing() {
        Some(p) => lines.push(format!(
            "pricing: complete (input {} output {} cached {} reasoning {} \
             micro-USD/1k, per-request {} micro, version {})",
            p.input,
            p.output,
            p.cached_input,
            p.reasoning,
            p.per_request,
            agent.price_version.as_deref().unwrap_or("unrecorded")
        )),
        None => lines.push(
            "pricing: INCOMPLETE (money caps will refuse this agent, fail-closed)".to_string(),
        ),
    }
    lines.push(format!(
        "max output tokens per call: {} (bounded)",
        agent.token_limit()
    ));
    if !agent.reasoning_included() {
        lines.push(
            "reasoning: FAIL: reasoning_included_in_completion = false has no \
             enforceable bound; runs are refused in every mode (fail-closed)"
                .to_string(),
        );
    }
    if agent.provider == "mock" {
        lines.push("probe: mock provider, deterministic, no network, no charge".to_string());
        lines.push(
            "not tested without --live-completion: real endpoint TLS/auth/usage shape".to_string(),
        );
        return lines;
    }
    lines.push(format!("secret: {}", agent_secret_status(agent)));
    let plan = match validate_endpoint_with_config(config, agent) {
        Ok(plan) => {
            lines.push(format!("egress: {}", plan.display_line()));
            lines.push(if plan.is_proxied() {
                format!(
                    "endpoint policy: target checked locally (IP-literal and \
                     local-hostname rules{}); target DNS is resolved by the \
                     trusted proxy, proxy host pinned to {} address(es)",
                    if agent.allow_private_endpoint {
                        ", allow_private_endpoint = true"
                    } else {
                        ""
                    },
                    plan.pinned_addr_count()
                )
            } else {
                format!(
                    "endpoint policy: base_url resolves to {} address(es), all allowed{}",
                    plan.pinned_addr_count(),
                    if agent.allow_private_endpoint {
                        " (allow_private_endpoint = true)"
                    } else {
                        ""
                    }
                )
            });
            plan
        }
        Err(e) => {
            // Even a failed egress resolution must not leak a
            // proxy credential into the report.
            let secrets = configured_secrets(config, None);
            let refs: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
            lines.push(format!(
                "endpoint policy: FAIL: {}",
                redact_secrets(&e, &refs)
            ));
            return lines;
        }
    };
    // Non-billable probe: GET {base_url}/models.
    let api_key = match agent_api_key(agent) {
        Ok(key) => key,
        Err(e) => {
            lines.push(format!("auth probe: FAIL: agent {}: {e}", agent.name));
            return lines;
        }
    };
    let base = agent
        .base_url
        .as_deref()
        .unwrap_or("")
        .trim_end_matches('/')
        .trim_end_matches("/chat/completions");
    let url = format!("{base}/models");
    let http = match pinned_http_agent(&plan, config.timeout()) {
        Ok(http) => http,
        Err(e) => {
            lines.push(format!("endpoint policy: FAIL: {e}"));
            return lines;
        }
    };
    let mut secret_values: Vec<String> = vec![api_key.clone()];
    for secret in plan.secrets() {
        if !secret_values.contains(&secret) {
            secret_values.push(secret);
        }
    }
    for secret in configured_secrets(config, None) {
        if !secret_values.contains(&secret) {
            secret_values.push(secret);
        }
    }
    match http
        .get(&url)
        .set("Authorization", &format!("Bearer {api_key}"))
        .call()
    {
        Ok(resp) if resp.status() == 200 => lines.push(format!(
            "auth/TLS probe: GET /models -> HTTP {} (non-billable, no reservation taken)",
            resp.status()
        )),
        Ok(resp) => lines.push(format!(
            "auth/TLS probe: FAIL: GET /models -> HTTP {} (redirects are \
             not followed; auth not proven)",
            resp.status()
        )),
        Err(ureq::Error::Status(code, resp)) => {
            let proxy_auth_refusal =
                plan.is_proxied() && code == 407 && resp.header("Proxy-Authenticate").is_some();
            lines.push(format!(
                "auth/TLS probe: GET /models -> HTTP {code} ({} )",
                if proxy_auth_refusal {
                    "proxy authentication refused"
                } else if code == 401 || code == 403 {
                    "endpoint answered; authentication rejected"
                } else if code == 404 {
                    "endpoint answered; model list not offered by this provider; auth not proven"
                } else {
                    "endpoint answered; see provider docs"
                }
            ))
        }
        Err(ureq::Error::Transport(t)) => {
            let refs: Vec<&str> = secret_values.iter().map(|s| s.as_str()).collect();
            lines.push(format!(
                "auth/TLS probe: FAIL: {}",
                summarize(&redact_secrets(&t.to_string(), &refs), 200)
            ))
        }
    }
    lines.push(
        "not tested without --live-completion: completion shape, usage reporting, \
         tool-call shape"
            .to_string(),
    );
    lines
}

// ---------------------------------------------------------------- runner

#[derive(Debug, Default, Clone)]
pub struct RunReport {
    pub jobs_completed: usize,
    pub jobs_skipped: usize,
    pub steps_completed: usize,
    pub steps_skipped: usize,
    pub jobs_failed: usize,
    pub jobs_denied: usize,
    pub jobs_unknown: usize,
    pub jobs_cancelled: usize,
    /// Jobs blocked because another runner holds the step (or an
    /// unreconciled cursor was claimed elsewhere). Blocked is NOT
    /// success: the work did not run.
    pub jobs_blocked: usize,
    pub tool_calls_executed: usize,
    pub budget_exceeded: bool,
    pub total_tokens: u64,
    pub total_cost_micro: i64,
    pub outputs: Vec<(String, String)>,
}

impl RunReport {
    pub fn success(&self) -> bool {
        self.jobs_failed == 0
            && self.jobs_denied == 0
            && self.jobs_unknown == 0
            && self.jobs_cancelled == 0
            && self.jobs_blocked == 0
            && !self.budget_exceeded
    }
}

pub struct RunOptions {
    /// Actual config file path, for workspace separation (the jail
    /// must never reach the config, whatever it is named).
    pub config_path: Option<PathBuf>,
    /// Operator explicitly approved dangerous tasks for this run.
    /// Never bypasses file_delete approval (always exact-action).
    pub approve_dangerous: bool,
    /// Never prompt; dangerous tasks need a recorded approval.
    pub non_interactive: bool,
    /// Repeat tasks/steps already recorded complete (never bypasses an
    /// unknown reservation).
    pub force_rerun: bool,
}

/// What the human approver is shown: the exact action, bound by hash.
pub struct ApprovalRequest<'a> {
    pub task_id: &'a str,
    pub prompt: &'a str,
    pub action_hash_short: &'a str,
    pub agents: Vec<&'a str>,
    pub approval_id: i64,
}

struct CapScope {
    label: String,
    token_cap: Option<i64>,
    micro_cap: Option<i64>,
    used_tokens: i64,
    used_micro: i64,
}

/// Sums of settled(actual)+reserved+call_started+unknown for one scope.
fn scope_sums(
    tx: &Transaction,
    filter_sql: &str,
    filter_params: &[&dyn rusqlite::ToSql],
) -> Result<(i64, i64), String> {
    // Accumulate in i128 and clamp: SQLite SUM() raises integer
    // overflow on huge settled rows, which would roll back a
    // recorded settlement and poison every later admission.
    // Negative row contributions (tampered/restored ledger) are
    // clamped to zero so they can never offset real spend.
    let sql = format!(
        "SELECT CASE WHEN status='settled' THEN COALESCE(settled_tokens,0) \
                      ELSE reserved_tokens END, \
                CASE WHEN status='settled' THEN COALESCE(settled_micro,0) \
                      ELSE reserved_micro END \
         FROM reservations WHERE status IN ('reserved','call_started','settled','unknown') {filter_sql}"
    );
    let mut stmt = tx
        .prepare(&sql)
        .map_err(|e| format!("budget scope query failed: {e}"))?;
    let rows = stmt
        .query_map(filter_params, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|e| format!("budget scope query failed: {e}"))?;
    let (mut tokens, mut micro) = (0i128, 0i128);
    for row in rows {
        let (t, m) = row.map_err(|e| format!("budget scope query failed: {e}"))?;
        tokens += (t.max(0)) as i128;
        micro += (m.max(0)) as i128;
    }
    Ok((
        tokens.min(i64::MAX as i128) as i64,
        micro.min(i64::MAX as i128) as i64,
    ))
}

fn cap_scopes(
    config: &Config,
    agent: &Agent,
    job_key: &str,
    today: &str,
    tx: &Transaction,
) -> Result<Vec<CapScope>, String> {
    let mut scopes = Vec::new();
    let (t, m) = scope_sums(tx, "AND job_key=?1", &[&job_key])?;
    scopes.push(CapScope {
        label: "per-task".to_string(),
        token_cap: config.team.max_tokens_per_task.map(cap_i64),
        micro_cap: config.team.max_cost_usd_per_task.map(usd_to_micro),
        used_tokens: t,
        used_micro: m,
    });
    // Per-agent daily accounting keys on the rename-stable agent
    // identity, never the display name: renaming an agent must
    // not reset its daily money/token brake. Rows recorded
    // before the identity column existed carry an empty identity
    // and are mapped by their recorded name; a legacy row whose
    // name matches no configured agent cannot be mapped safely
    // (it may be this agent before a rename), so when a per-day
    // cap is at stake the reservation is refused instead of
    // silently undercounting.
    let identity = agent_identity(agent);
    if agent.max_tokens_per_day.is_some() || agent.max_cost_usd_per_day.is_some() {
        let names: Vec<&str> = config.agents.iter().map(|a| a.name.as_str()).collect();
        let mut stmt = tx
            .prepare(
                "SELECT DISTINCT agent FROM reservations \
                 WHERE date=?1 AND (agent_identity='' OR agent_identity IS NULL) \
                   AND status IN ('reserved','call_started','settled','unknown')",
            )
            .map_err(|e| format!("legacy reservation check failed: {e}"))?;
        let legacy_names: Vec<String> = stmt
            .query_map(params![today], |row| row.get(0))
            .map_err(|e| format!("legacy reservation check failed: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("legacy reservation check failed: {e}"))?;
        drop(stmt);
        if let Some(unmapped) = legacy_names.iter().find(|n| !names.contains(&n.as_str())) {
            return Err(format!(
                "today's reservations include legacy rows for agent {unmapped:?} with no \
                 stable identity and no configured agent of that name; refusing to reserve \
                 because the per-agent daily cap for {} cannot be accounted safely \
                 (rename/removal must not reset the brake) — reconcile the ledger or \
                 restore the agent name for today",
                agent.name
            ));
        }
    }
    let (t, m) = scope_sums(
        tx,
        "AND date=?1 AND (agent_identity=?2 \
         OR ((agent_identity='' OR agent_identity IS NULL) AND agent=?3))",
        &[&today, &identity, &agent.name],
    )?;
    scopes.push(CapScope {
        label: format!("agent {} per-day", agent.name),
        token_cap: agent.max_tokens_per_day.map(cap_i64),
        micro_cap: agent.max_cost_usd_per_day.map(usd_to_micro),
        used_tokens: t,
        used_micro: m,
    });
    let (t, m) = scope_sums(tx, "AND date=?1", &[&today])?;
    scopes.push(CapScope {
        label: "per-day".to_string(),
        token_cap: config.team.max_tokens_per_day.map(cap_i64),
        micro_cap: config.team.max_cost_usd_per_day.map(usd_to_micro),
        used_tokens: t,
        used_micro: m,
    });
    let (t, m) = scope_sums(tx, "", &[])?;
    scopes.push(CapScope {
        label: "global".to_string(),
        token_cap: config.team.max_total_tokens.map(cap_i64),
        micro_cap: config.team.max_cost_usd.map(usd_to_micro),
        used_tokens: t,
        used_micro: m,
    });
    Ok(scopes)
}

/// First scope that `add_tokens`/`add_micro` would push over its cap.
/// Invariant: settled + reserved + call_started + unknown <= cap.
fn cap_violation(scopes: &[CapScope], add_tokens: i64, add_micro: i64) -> Option<String> {
    for scope in scopes {
        if let Some(cap) = scope.token_cap {
            if !reservation_fits(scope.used_tokens, add_tokens, cap) {
                return Some(format!(
                    "{} token cap would be exceeded (settled+reserved+call_started+unknown {} + \
                     new reservation {add_tokens} > cap {cap})",
                    scope.label, scope.used_tokens
                ));
            }
        }
        if let Some(cap) = scope.micro_cap {
            if !reservation_fits(scope.used_micro, add_micro, cap) {
                return Some(format!(
                    "{} money cap would be exceeded (settled+reserved+call_started+unknown \
                     ${:.6} + new reservation ${:.6} > cap ${:.6})",
                    scope.label,
                    scope.used_micro as f64 / 1e6,
                    add_micro as f64 / 1e6,
                    cap as f64 / 1e6
                ));
            }
        }
    }
    None
}

/// Persistent budget halt re-derived at reuse/resume: a step whose
/// provider report settled over its reservation (or whose scopes
/// are now over cap) must not report success or execute tool
/// effects on rerun merely because the halt was in-memory.
fn persistent_budget_block(
    tx: &Transaction,
    config: &Config,
    agent: &Agent,
    jkey: &str,
    skey: &str,
) -> Result<Option<String>, String> {
    let over_reserve: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM reservations WHERE step_key=?1 \
             AND status='settled' AND (COALESCE(settled_tokens,0) > reserved_tokens \
             OR COALESCE(settled_micro,0) > reserved_micro)",
            params![skey],
            |row| row.get(0),
        )
        .map_err(|e| format!("over-reservation check failed: {e}"))?;
    if over_reserve > 0 {
        return Ok(Some(
            "provider report previously settled over the reserved worst case; \
             budget halt persists until the operator reconciles or deliberately \
             uses --force-rerun"
                .to_string(),
        ));
    }
    let scopes = cap_scopes(config, agent, jkey, &config.budget_date(), tx)?;
    Ok(cap_violation(&scopes, 0, 0))
}

enum StepGate {
    Reuse(String, u64, u64),
    /// Resume a settled tool-call turn from its persisted cursor:
    /// no new provider call for that turn.
    ReuseTurn(String),
    Blocked(String),
    Unknown(String),
    Reserved {
        reservation_id: i64,
        date: String,
    },
    BudgetStop(String),
    Cancelled(String),
}

/// Outcome of one tool call inside the agent loop.
enum ToolOutcome {
    /// Result text fed back to the model (errors included, so the model
    /// can recover; denials are audit-logged either way).
    Result(String),
    /// Exact-action approval is pending; the job parks until the
    /// operator approves and the task is re-run.
    ApprovalPending(i64),
    Cancelled,
    /// A mutating tool effect is uncertain: park the whole job.
    /// The model must not be handed an ordinary tool error it can
    /// simply retry in the same run (S3).
    UnknownMutation(String),
}

// Match only the jail's exact post-effect diagnostics, not arbitrary
// substrings in user-controlled filenames or OS errors.
fn mutation_outcome_uncertain(tool: &str, path: &str, error: &str) -> bool {
    if tool == "file_write" {
        if let Some(detail) = error.strip_prefix(&format!("write to {path} ")) {
            return detail == "may have been substituted during rename; outcome uncertain, inspect the workspace"
                || (detail.starts_with("renamed but verification stat failed (")
                    && detail.ends_with("); outcome uncertain, inspect the workspace"))
                || (detail.starts_with("completed but ")
                    && detail.ends_with("; outcome uncertain, inspect the workspace"));
        }
        error.starts_with(&format!("wrote {path} but directory fsync failed ("))
            && error.ends_with("); durability uncertain")
    } else if tool == "file_delete" {
        error.starts_with(&format!("deleted {path} but directory fsync failed ("))
            && error.ends_with("); durability uncertain")
    } else {
        false
    }
}

/// Refuse a workspace that overlaps the data directory: the jail must
/// never be able to name the state DB, audit log, or config.
/// Resolve a path's identity: canonicalize the longest existing
/// ancestor (following symlinks there) and append the remaining
/// components normalized. A symlinked ancestor cannot hide a
/// protected file inside the workspace from the separation check.
pub fn resolve_path_identity(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = abs.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canonical) = existing.canonicalize() {
            let mut out = canonical;
            for comp in suffix.iter().rev() {
                if comp == ".." {
                    out.pop();
                } else if comp != "." {
                    out.push(comp);
                }
            }
            return out;
        }
        match existing.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    abs
}

/// (device, inode) identity of an existing path, following symlinks.
/// A bind mount preserves the source directory's identity, so this
/// sees through mount aliases that canonical paths cannot.
#[cfg(unix)]
fn path_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn path_identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// True when `container` is `path` itself or one of its ancestors
/// BY IDENTITY: some ancestor of `path` (or `path` itself) has the
/// same (device, inode) as `container`. Catches a workspace that is
/// a bind mount of a directory containing protected files, where
/// canonical-path prefix checks see unrelated strings.
pub fn identity_contains(container: &Path, path: &Path) -> bool {
    let Some(want) = path_identity(container) else {
        return false;
    };
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut cur: Option<&Path> = Some(abs.as_path());
    while let Some(p) = cur {
        if path_identity(p) == Some(want) {
            return true;
        }
        cur = p.parent();
    }
    false
}

/// Refuse a workspace that overlaps protected files: the jail must
/// never be able to name the state DB (or its WAL/SHM sidecars), the
/// audit log, or any configured secret file.
/// Public entry point so every CLI command can reject a workspace
/// that overlaps state, audit, config, or secrets before doing
/// anything — not just `run`. Pure path check: creates nothing.
pub fn validate_workspace_separation(
    config: &Config,
    state_path: &Path,
    log_path: &Path,
    config_path: Option<&Path>,
) -> Result<(), String> {
    check_workspace_separation(config, state_path, log_path, config_path)
}

fn check_workspace_separation(
    config: &Config,
    state_path: &Path,
    log_path: &Path,
    config_path: Option<&Path>,
) -> Result<(), String> {
    let workspace = config.workspace_path();
    let ws = resolve_path_identity(&workspace);
    let mut protected: Vec<(String, PathBuf)> = vec![
        ("state DB".to_string(), state_path.to_path_buf()),
        ("state DB WAL".to_string(), sidecar_path(state_path, "-wal")),
        ("state DB SHM".to_string(), sidecar_path(state_path, "-shm")),
        ("audit log".to_string(), log_path.to_path_buf()),
    ];
    if let Some(path) = config_path {
        protected.push(("config".to_string(), path.to_path_buf()));
    }
    for agent in &config.agents {
        if let Some(file) = &agent.api_key_file {
            protected.push((
                format!("api_key_file of agent {}", agent.name),
                PathBuf::from(file),
            ));
        }
    }
    if let Some(file) = &config.team.audit_key_file {
        protected.push(("audit_key_file".to_string(), PathBuf::from(file)));
    }
    for (label, path) in &protected {
        let resolved = resolve_path_identity(path);
        if resolved.starts_with(&ws) || identity_contains(&workspace, path) {
            return Err(format!(
                "workspace {} contains the {label} {}; refusing to start \
                 (the file jail must never reach state, audit, config, or secrets)",
                ws.display(),
                resolved.display()
            ));
        }
    }
    Ok(())
}

/// Lossless hex encoding of a path's raw Unix bytes for journal
/// persistence (whitespace/non-UTF8 names round-trip exactly).
fn encode_hex_path(path: &Path) -> String {
    #[cfg(unix)]
    let bytes: Vec<u8> = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes: Vec<u8> = path.to_string_lossy().into_owned().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex_path(hex: &str) -> Option<PathBuf> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    for pair in raw.chunks(2) {
        let text = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(text, 16).ok()?);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

/// Marker appended when repair terminates an unterminated crash
/// tail in a restore journal. A line ending in this marker is a
/// discarded partial record, never a fence — for `fence_hex=`
/// the marker also breaks hex decoding, and for legacy `fence=`
/// lines the parser rejects the marker explicitly, so a partial
/// tail can never be promoted into a fence on a later retry
/// merely because repair terminated it.
const JOURNAL_PARTIAL_MARKER: &str = " [partial record discarded]";

/// Lines of a restore journal that are COMPLETE records: only
/// lines terminated by `\n`. The final unterminated segment —
/// however well-formed it looks — is a possible crash-truncated
/// prefix (a hex prefix ending on a byte boundary still decodes
/// to a plausible path) and is never a record. Records are
/// appended with `writeln!`, whose newline is the last byte, so
/// a terminated line was written whole.
fn terminated_journal_lines(text: &str) -> Vec<&str> {
    let mut segments: Vec<&str> = text.split('\n').collect();
    // Drop the segment after the last newline: it is either the
    // empty remainder of a fully terminated journal or the
    // unterminated crash tail.
    segments.pop();
    segments
        .into_iter()
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// Fence states named by COMPLETE records in a restore journal
/// (R3). Unterminated tails and discarded partials name nothing.
/// `fence_hex=` is lossless (hex of the raw Unix path bytes): a
/// state filename ending in whitespace round-trips exactly.
/// Legacy `fence=` lines are read WITHOUT trimming.
fn journal_fence_paths(text: &str) -> Vec<PathBuf> {
    terminated_journal_lines(text)
        .into_iter()
        .filter(|line| !line.ends_with(JOURNAL_PARTIAL_MARKER))
        .filter_map(|line| {
            if let Some(hex) = line.strip_prefix("fence_hex=") {
                decode_hex_path(hex)
            } else if let Some(path) = line.strip_prefix("fence=") {
                if path.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(path))
                }
            } else {
                None
            }
        })
        .filter(|path| !path.as_os_str().is_empty())
        .filter(|path| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                !path.as_os_str().as_bytes().contains(&0)
            }
            #[cfg(not(unix))]
            {
                !path.to_string_lossy().contains('\0')
            }
        })
        .collect()
}

/// SQLite sidecar path: suffix appended to the WHOLE filename
/// (`state.sqlite` -> `state.sqlite-wal`, never `state.db-wal`).
pub fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Persist a discoverable active identity for a job (S4): written
/// before/at approval consumption, so a cancellation in the window
/// between approval consumption (`used`) and the first step row
/// still finds exactly this job instead of failing or selecting an
/// unrelated configured job. Removed when the job completes;
/// parked/failed/crashed jobs stay discoverable for cancellation.
fn insert_active_job(tx: &Transaction, job_key: &str, task_id: &str) -> Result<(), String> {
    tx.execute(
        "INSERT INTO active_jobs (job_key, task_id, pid, started_ts) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(job_key) DO UPDATE SET task_id=?2, pid=?3, started_ts=?4",
        params![
            job_key,
            task_id,
            std::process::id() as i64,
            now_unix() as i64
        ],
    )
    .map_err(|e| format!("active job record failed: {e}"))?;
    Ok(())
}

/// Exact-action approval gate for a tool call (delete always; write when
/// configured). Binds tool, target, normalized arguments, agent/task,
/// expiry, and precondition state; single-use; precondition rechecked at
/// execution. Returns Ok(true) when execution may proceed.
#[allow(clippy::too_many_arguments)]
fn approve_tool_action(
    store: &mut Store,
    config: &Config,
    job: &Job,
    ekey: &str,
    agent: &Agent,
    action_hash: &str,
    literal_action: &str,
    display_action: &str,
    precondition: &str,
    options: &RunOptions,
    approver: &dyn Fn(&ApprovalRequest) -> bool,
    progress: &mut dyn FnMut(&str),
) -> Result<Result<i64, i64>, String> {
    let hash_short = action_hash_short(action_hash);
    // Expiry below is judged on effective_now (wall clock floored
    // by the persisted high-water mark), never raw wall time, at
    // lookup, consumption, and the last check before the effect:
    // a clock rollback must not revive an expired approval.
    // Consume a recorded approval for this exact hash, exactly once.
    // The precondition is part of the hash, so a changed target produces
    // a different hash and this lookup simply does not match.
    let approved = {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        bump_clock_high_water(&tx);
        let now = effective_now(&tx);
        let approved_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM approvals WHERE action_hash=?1 AND status='approved' \
                 AND expires_ts > ?2 ORDER BY id DESC LIMIT 1",
                params![action_hash, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("approval lookup failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("approval commit failed: {e}"))?;
        approved_id
    };
    store.export_audit()?;
    if let Some(id) = approved {
        return Ok(Ok(id));
    }
    // Create (or reuse) a pending approval for the operator.
    let approval_id = {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        bump_clock_high_water(&tx);
        let now = effective_now(&tx);
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM approvals WHERE action_hash=?1 AND status='pending' \
                 AND expires_ts > ?2 ORDER BY id DESC LIMIT 1",
                params![action_hash, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("pending approval lookup failed: {e}"))?;
        let id = match existing {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT INTO approvals (action_hash, task_id, team, prompt, agents, \
                     status, created_ts, expires_ts, kind, action_json, precondition) \
                     VALUES (?1,?2,?3,?4,?5,'pending',?6,?7,'tool',?8,?9)",
                    params![
                        action_hash,
                        job.id(),
                        config.team.name,
                        literal_action,
                        agent.name,
                        now,
                        now + config.approval_ttl_secs() as i64,
                        literal_action,
                        precondition
                    ],
                )
                .map_err(|e| format!("approval insert failed: {e}"))?;
                let id = tx.last_insert_rowid();
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "approval_pending",
                        &agent.name,
                        job,
                        "pending",
                        &format!(
                            "tool action awaiting operator approval {id}: \
                             {literal_action} (precondition {precondition}, \
                             expires in {}s)",
                            config.approval_ttl_secs()
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                id
            }
        };
        tx.commit()
            .map_err(|e| format!("approval commit failed: {e}"))?;
        id
    };
    store.export_audit()?;
    if !options.non_interactive && std::io::stdin().is_terminal() {
        let yes = approver(&ApprovalRequest {
            task_id: job.id(),
            prompt: display_action,
            action_hash_short: &hash_short,
            agents: vec![&agent.name],
            approval_id,
        });
        if yes && !store.is_cancelled(job.id(), &execution_key(config, job))? {
            // Atomically consume only a still-pending, unexpired
            // approval: expiry or a concurrent rejection while the
            // prompt was open must deny, never proceed.
            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
            let changed = tx
                .execute(
                    "UPDATE approvals SET status='approved', decided_ts=?1, \
                     operator_uid=?2 \
                     WHERE id=?3 AND status='pending' AND expires_ts > ?1",
                    params![effective_now(&tx), current_uid() as i64, approval_id],
                )
                .map_err(|e| format!("approval consume failed: {e}"))?;
            if changed != 1 {
                tx.commit()
                    .map_err(|e| format!("approval commit failed: {e}"))?;
                store.export_audit()?;
                progress(&format!(
                    "denied: approval {approval_id} expired or was decided \
                     concurrently while prompting; expiry/concurrent decision means deny"
                ));
            } else {
                insert_active_job(&tx, ekey, job.id())?;
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "approval_granted",
                        &agent.name,
                        job,
                        "approved",
                        &format!(
                            "human approved this exact tool action interactively \
                         (approval {approval_id}, single-use): {literal_action}"
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                tx.commit()
                    .map_err(|e| format!("approval commit failed: {e}"))?;
                store.export_audit()?;
                return Ok(Ok(approval_id));
            }
        }
    }
    progress(&format!(
        "denied: tool action needs approval {approval_id}: {literal_action} \
         (action {hash_short}); run `kancil approve {approval_id}` then re-run the task"
    ));
    Ok(Err(approval_id))
}

/// Job-wide unresolved unknown work: unknown provider
/// reservations, unknown tool intents, and unknown steps under
/// this execution identity (excluding the caller's own step /
/// reservation where given). Every admission point — reservation,
/// call-start, settled-cursor resume, and tool effect — rechecks
/// this inside its serialized transaction, so an unknown recorded
/// by a concurrent runner after the job-start gate still blocks
/// new chargeable calls and effects.
fn job_unknown_count(
    conn: &Connection,
    job_key: &str,
    exclude_step: Option<&str>,
    exclude_reservation: Option<i64>,
) -> Result<i64, String> {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM reservations \
                  WHERE job_key=?1 AND status='unknown' AND id != ?3) \
              + (SELECT COUNT(*) FROM tool_intents \
                  WHERE job_key=?1 AND status='unknown') \
              + (SELECT COUNT(*) FROM steps \
                  WHERE job_key=?1 AND status='unknown' \
                    AND step_key != ?2)",
        params![
            job_key,
            exclude_step.unwrap_or(""),
            exclude_reservation.unwrap_or(-1)
        ],
        |row| row.get(0),
    )
    .map_err(|e| format!("unknown-work lookup failed: {e}"))
}

/// In-flight work under this job identity owned by
/// ANOTHER runner. The step key embeds the agent identity
/// (role/model/tools), so changing the role after a kill -9 or a
/// SIGSTOP used to mint a fresh step key and pay a second time
/// while the first reservation was still `reserved`/`call_started`
/// or its step still `started`. This gate keys on the stable job
/// identity instead and runs at job start AND inside every
/// reservation transaction.
enum ForeignGate {
    Clear,
    Blocked(String),
    Unknown(String),
}

#[allow(clippy::too_many_arguments)]
fn foreign_inflight_gate(
    tx: &Transaction,
    state_path: &Path,
    config: &Config,
    job: &Job,
    agent_label: &str,
    hash_short: &str,
    keys: &[String],
    my_runner: &str,
    exclude_step: Option<&str>,
    force_rerun: bool,
    legacy_dead: bool,
    audit_key: Option<&[u8]>,
) -> Result<(ForeignGate, Vec<std::fs::File>), String> {
    let placeholders = keys
        .iter()
        .enumerate()
        .map(|(i, _)| format!("?{}", i + 1))
        .collect::<Vec<_>>()
        .join(",");
    let mine = my_runner.to_string();
    let bind = |tx: &Transaction, sql: &str| -> Result<Vec<Vec<String>>, String> {
        let mut stmt = tx
            .prepare(sql)
            .map_err(|e| format!("foreign-work lookup failed: {e}"))?;
        let cols = stmt.column_count();
        let rows = stmt
            .query_map(
                rusqlite::params_from_iter(keys.iter().chain(std::iter::once(&mine))),
                |row| {
                    let mut out = Vec::new();
                    for i in 0..cols {
                        out.push(row.get::<_, String>(i)?);
                    }
                    Ok(out)
                },
            )
            .map_err(|e| format!("foreign-work lookup failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("foreign-work row failed: {e}"))
    };
    // (step_key, claim_runner, tool_turn_json)
    let steps = bind(
        tx,
        &format!(
            "SELECT step_key, claim_runner, tool_turn_json FROM steps \
             WHERE job_key IN ({placeholders}) AND status='started' \
               AND claim_runner != ?{}",
            keys.len() + 1
        ),
    )?;
    // (id, step_key, status, claim_runner)
    let reservations = bind(
        tx,
        &format!(
            "SELECT CAST(r.id AS TEXT), r.step_key, r.status, \
                    COALESCE(s.claim_runner,'') \
             FROM reservations r LEFT JOIN steps s ON s.step_key=r.step_key \
             WHERE r.job_key IN ({placeholders}) \
               AND r.status IN ('reserved','call_started') \
               AND COALESCE(s.claim_runner,'') != ?{}",
            keys.len() + 1
        ),
    )?;
    // (id, claim_runner)
    let intents = bind(
        tx,
        &format!(
            "SELECT CAST(id AS TEXT), claim_runner FROM tool_intents \
             WHERE job_key IN ({placeholders}) AND status='started' \
               AND claim_runner != ?{}",
            keys.len() + 1
        ),
    )?;
    if steps.is_empty() && reservations.is_empty() && intents.is_empty() {
        return Ok((ForeignGate::Clear, Vec::new()));
    }
    let mut claims: Vec<String> = Vec::new();
    for claim in steps
        .iter()
        .map(|r| &r[1])
        .chain(reservations.iter().map(|r| &r[3]))
        .chain(intents.iter().map(|r| &r[1]))
    {
        if !claims.contains(claim) {
            claims.push(claim.clone());
        }
    }
    let audit = |tx: &Transaction, event: &str, status: &str, text: &str| {
        audit_tx(
            tx,
            &AuditEvent::new(
                config,
                event,
                agent_label,
                job,
                status,
                text,
                0,
                0,
                None,
                Some(hash_short.to_string()),
                0,
            ),
            audit_key,
        )
    };
    // Liveness per owner: a live lease always blocks; an expired
    // or missing lease blocks while its operation lock is held
    // (SIGSTOP inside an operation: it may resume and its call
    // may already be charged). Only expired/missing + operation
    // lock acquired proves the owner quiescent; fence its epoch
    // so a resumed owner can never admit another effect.
    let mut locks = Vec::new();
    let mut legacy_unknown_only = false;
    for claim in &claims {
        if claim.is_empty() {
            if legacy_dead {
                continue;
            }
            // Legacy owner with no runner identity: a possible
            // charge/effect becomes an unknown hold; a merely
            // reserved/started claim blocks (recovery under the
            // runner flock reconciles it).
            legacy_unknown_only =
                reservations.iter().any(|r| r[2] == "call_started") || !intents.is_empty();
            if !legacy_unknown_only {
                let reason = "in-flight work under this job identity has no \
                              runner identity; provider not called again until \
                              recovery reconciles it"
                    .to_string();
                audit(tx, "step_unknown_held", "unknown", &reason)?;
                return Ok((ForeignGate::Blocked(reason), locks));
            }
            continue;
        }
        if runner_lease_state(tx, claim)? == LeaseState::Live {
            let reason = format!(
                "another runner ({claim}) is already running this job \
                 (lease live); provider not called again"
            );
            audit(tx, "step_unknown_held", "blocked", &reason)?;
            return Ok((ForeignGate::Blocked(reason), locks));
        }
        match operation_lock(state_path, claim)? {
            Some(lock) => {
                tx.execute(
                    "INSERT INTO runner_epochs(runner_id,epoch) VALUES(?1,2) \
                     ON CONFLICT(runner_id) DO UPDATE SET epoch=epoch+1",
                    params![claim],
                )
                .map_err(|e| format!("runner fence failed: {e}"))?;
                locks.push(lock);
            }
            None => {
                let reason = format!(
                    "another runner ({claim}) holds this job in-flight \
                     (lease expired but operation in progress or suspended); \
                     provider not called again until it finishes or is killed \
                     and reconciled"
                );
                audit(tx, "step_unknown_held", "blocked", &reason)?;
                return Ok((ForeignGate::Blocked(reason), locks));
            }
        }
    }
    let _ = legacy_unknown_only;
    // Every owner is provably quiescent/dead. A call_started
    // reservation or a started tool intent may already have been
    // charged/performed: unknown hold, never a second call.
    let call_started: Vec<&Vec<String>> = reservations
        .iter()
        .filter(|r| r[2] == "call_started")
        .collect();
    if !call_started.is_empty() || !intents.is_empty() {
        for r in &call_started {
            tx.execute(
                "UPDATE reservations SET status='unknown' WHERE id=?1 AND status='call_started'",
                params![r[0].parse::<i64>().unwrap_or(-1)],
            )
            .map_err(|e| format!("foreign reservation unknown failed: {e}"))?;
            tx.execute(
                "UPDATE steps SET status='unknown', updated_ts=?1 \
                 WHERE step_key=?2 AND status='started'",
                params![now_unix() as i64, r[1]],
            )
            .map_err(|e| format!("foreign step unknown failed: {e}"))?;
        }
        for intent in &intents {
            tx.execute(
                "UPDATE tool_intents SET status='unknown', finished_ts=?1 \
                 WHERE id=?2 AND status='started'",
                params![now_unix() as i64, intent[0].parse::<i64>().unwrap_or(-1)],
            )
            .map_err(|e| format!("foreign intent unknown failed: {e}"))?;
        }
        // Any other started foreign step of this job parks/fails
        // with its merely-reserved reservations released, exactly
        // like recovery, so no started claim is left behind.
        for r in reservations.iter().filter(|r| r[2] == "reserved") {
            tx.execute(
                "UPDATE reservations SET status='released', settled_ts=?1 \
                 WHERE id=?2 AND status='reserved'",
                params![now_unix() as i64, r[0].parse::<i64>().unwrap_or(-1)],
            )
            .map_err(|e| format!("foreign reservation release failed: {e}"))?;
        }
        for step in &steps {
            let settled = settled_turns(tx, &step[0])?;
            let next = if settled > 0 || !step[2].is_empty() {
                "parked"
            } else {
                "failed"
            };
            tx.execute(
                "UPDATE steps SET status=?1, updated_ts=?2 \
                 WHERE step_key=?3 AND status='started'",
                params![next, now_unix() as i64, step[0]],
            )
            .map_err(|e| format!("foreign step reconcile failed: {e}"))?;
        }
        let reason = format!(
            "previous runner died/suspended past its lease with {} \
             call_started reservation(s) and {} started tool intent(s) \
             under this job identity; held as unknown, provider not \
             called again. Reconcile with `kancil budget resolve` / \
             `kancil task resolve-unknown` first",
            call_started.len(),
            intents.len()
        );
        audit(tx, "recovery_unknown", "unknown", &reason)?;
        return Ok((ForeignGate::Unknown(reason), locks));
    }
    // Only reserved/started claims from dead owners: provably no
    // provider bytes for the reserved calls. Release them and
    // park/fail their steps like recovery. A parked step with
    // settled turns or a cursor under a DIFFERENT step key (role
    // changed) must not be silently re-paid: block for operator
    // inspection / deliberate --force-rerun. The same step key
    // resumes its cursor normally.
    for r in &reservations {
        tx.execute(
            "UPDATE reservations SET status='released', settled_ts=?1 \
             WHERE id=?2 AND status='reserved'",
            params![now_unix() as i64, r[0].parse::<i64>().unwrap_or(-1)],
        )
        .map_err(|e| format!("foreign reservation release failed: {e}"))?;
    }
    let mut unreconciled = 0usize;
    for step in &steps {
        let settled = settled_turns(tx, &step[0])?;
        let has_cursor = !step[2].is_empty();
        let next = if settled > 0 || has_cursor {
            "parked"
        } else {
            "failed"
        };
        tx.execute(
            "UPDATE steps SET status=?1, updated_ts=?2 \
             WHERE step_key=?3 AND status='started'",
            params![next, now_unix() as i64, step[0]],
        )
        .map_err(|e| format!("foreign step reconcile failed: {e}"))?;
        if next == "parked" && exclude_step != Some(step[0].as_str()) {
            unreconciled += 1;
        }
    }
    if unreconciled > 0 && !force_rerun {
        let reason = format!(
            "{unreconciled} interrupted step(s) under this job identity \
             have settled turns or a resume cursor under a different \
             step identity (agent role/model/tools changed); provider \
             not called again. Re-run unchanged to resume, or inspect \
             and use --force-rerun deliberately"
        );
        audit(tx, "tool_replay_blocked", "unknown", &reason)?;
        return Ok((ForeignGate::Unknown(reason), locks));
    }
    audit(
        tx,
        "recovery_released",
        "released",
        "dead runner's reserved (never call_started) work under this job \
         identity released; no provider bytes were sent for it",
    )?;
    Ok((ForeignGate::Clear, locks))
}

/// Execute one file-tool call through the jail, with intent journaling
/// before the effect and audit after it.
#[allow(clippy::too_many_arguments)]
fn execute_tool(
    store: &mut Store,
    config: &Config,
    jail: &Jail,
    job: &Job,
    jkey: &str,
    skey: &str,
    agent: &Agent,
    call: &ToolCall,
    options: &RunOptions,
    approver: &dyn Fn(&ApprovalRequest) -> bool,
    progress: &mut dyn FnMut(&str),
) -> Result<ToolOutcome, String> {
    fn deny(
        store: &mut Store,
        config: &Config,
        agent: &Agent,
        job: &Job,
        call: &ToolCall,
        progress: &mut dyn FnMut(&str),
        reason: String,
    ) -> Result<ToolOutcome, String> {
        store.audit(&AuditEvent::new(
            config,
            "tool_denied",
            &agent.name,
            job,
            "denied",
            &format!("{} refused: {reason}", call.name),
            0,
            0,
            None,
            None,
            0,
        ))?;
        progress(&format!(
            "tool denied: {} by {}: {reason}",
            call.name, agent.name
        ));
        Ok(ToolOutcome::Result(format!("error: {reason}")))
    }
    store.check_restore_fence()?;
    if store.is_cancelled(job.id(), jkey)? {
        return Ok(ToolOutcome::Cancelled);
    }
    if !agent.tools.iter().any(|t| t == &call.name) {
        return deny(
            store,
            config,
            agent,
            job,
            call,
            progress,
            format!(
                "agent {} is not allowed to call {} (tools are deny-by-default)",
                agent.name, call.name
            ),
        );
    }
    let path = call
        .arguments
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if path.split('/').any(|c| {
        c.starts_with(".kancil-tmp-")
            || c == "state.db"
            || c == "log.jsonl"
            || c == "kancil.toml"
            || c.ends_with(".db")
            || c.ends_with(".db-wal")
            || c.ends_with(".db-shm")
            || c.ends_with("-wal")
            || c.ends_with("-shm")
    }) {
        return deny(
            store,
            config,
            agent,
            job,
            call,
            progress,
            format!("path {path:?} names a protected file; refused"),
        );
    }
    let content = call
        .arguments
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // Precondition state for approval binding (write/delete).
    let needs_approval = call.name == "file_delete"
        || (call.name == "file_write" && config.team.file_write_requires_approval);
    let precondition = if call.name == "file_write" || call.name == "file_delete" {
        match jail.precondition(&path, &|bytes| sha256_hex(bytes)) {
            Ok(p) => p,
            Err(e) => return deny(store, config, agent, job, call, progress, e),
        }
    } else {
        String::new()
    };
    let literal_action = match call.name.as_str() {
        "file_write" => format!(
            "file_write path={path:?} content_sha256={} content_len={} precondition={precondition}",
            &sha256_hex(content.as_bytes())[..12],
            content.len()
        ),
        "file_delete" => format!("file_delete path={path:?} precondition={precondition}"),
        _ => format!("{} path={path:?}", call.name),
    };
    let action_hash = sha256_hex(
        format!(
            "kancil-tool-v3
exec={jkey}
approval_fingerprint={}
task={}
workspace={}
agent={}
tool={}
path={path}
content_sha256={}
precondition={precondition}
policy=file_write_requires_approval:{}",
            job_key(config, job),
            job.id(),
            workspace_identity(config),
            agent.name,
            call.name,
            sha256_hex(content.as_bytes()),
            config.team.file_write_requires_approval
        )
        .as_bytes(),
    );
    // Canonical target identity, shared with the jail: the
    // anti-replay guard and the recorded intent target use this,
    // never the raw provider spelling (`note.txt/` == `note.txt`).
    // A spelling the jail refuses keeps the raw string; write/
    // delete were already denied at the precondition above, so it
    // can never name a mutation.
    let canonical_target = jail::canonical_relative_path(&path).unwrap_or_else(|_| path.clone());
    let workspace_id = workspace_identity(config);
    let content_sha256 = sha256_hex(content.as_bytes());
    let effect_key = tool_effect_key(
        jkey,
        &workspace_id,
        &call.name,
        &canonical_target,
        &content_sha256,
    );
    // Job-wide unknown hold blocks tool effects too, checked
    // before an approval is consumed and again atomically in the
    // intent transaction below (concurrent unknown admission).
    if job_unknown_count(&store.conn, jkey, Some(skey), None)? > 0 {
        return Ok(ToolOutcome::UnknownMutation(format!(
            "{} {path}: unresolved unknown work under this job identity; \
             effect not admitted, inspect and reconcile first",
            call.name
        )));
    }
    let mut approval_to_consume = None;
    // Harmless repeat must be recognized BEFORE asking for another
    // approval (especially delete of an already absent target).
    let already_desired = (call.name == "file_write"
        && precondition == format!("sha256:{content_sha256}"))
        || (call.name == "file_delete" && precondition == "absent");
    if already_desired && !options.force_rerun {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        let done: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tool_intents WHERE job_key=?1 AND tool=?2 \
             AND effect_key=?3 AND status='completed')",
                params![jkey, call.name, effect_key],
                |r| r.get(0),
            )
            .map_err(|e| format!("completed effect lookup failed: {e}"))?;
        if done {
            audit_tx(
                &tx,
                &AuditEvent::new(
                    config,
                    "tool_already_applied",
                    &agent.name,
                    job,
                    "completed",
                    &literal_action,
                    0,
                    0,
                    None,
                    Some(action_hash_short(&action_hash)),
                    0,
                ),
                store.audit_key.as_deref(),
            )?;
            tx.commit()
                .map_err(|e| format!("already-applied commit failed: {e}"))?;
            store.export_audit()?;
            return Ok(ToolOutcome::Result(format!(
                "{} {path}: already applied; nothing changed",
                call.name
            )));
        }
    }
    if !already_desired
        && !options.force_rerun
        && matches!(call.name.as_str(), "file_write" | "file_delete")
    {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        let drift: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tool_intents ti WHERE ti.job_key=?1 \
             AND ti.step_key=?2 AND ti.tool=?3 AND ti.effect_key=?4 AND ti.status='completed' \
             AND ti.id=(SELECT MAX(id) FROM tool_intents WHERE job_key=?1 AND tool=?3 \
                        AND target=?5 AND status='completed'))",
                params![jkey, skey, call.name, effect_key, canonical_target],
                |r| r.get(0),
            )
            .map_err(|e| format!("completed target drift lookup failed: {e}"))?;
        if drift {
            audit_tx(
                &tx,
                &AuditEvent::new(
                    config,
                    "tool_replay_conflict",
                    &agent.name,
                    job,
                    "denied",
                    &literal_action,
                    0,
                    0,
                    None,
                    Some(action_hash_short(&action_hash)),
                    0,
                ),
                store.audit_key.as_deref(),
            )?;
            tx.commit()
                .map_err(|e| format!("replay conflict commit failed: {e}"))?;
            store.export_audit()?;
            return Ok(ToolOutcome::Result(format!(
                "error: {} {path} already completed but target now differs; no effect repeated",
                call.name
            )));
        }
    }
    if needs_approval {
        match approve_tool_action(
            store,
            config,
            job,
            jkey,
            agent,
            &action_hash,
            &literal_action,
            // Interactive prompt only: a content preview
            // for the human deciding. Never stored or audited, so
            // file content stays out of the audit log.
            &if call.name == "file_write" {
                format!(
                    "{literal_action}\ncontent preview (first 200 chars): {:?}",
                    summarize(&content, 200)
                )
            } else {
                literal_action.clone()
            },
            &precondition,
            options,
            approver,
            progress,
        )? {
            Ok(id) => approval_to_consume = Some(id),
            Err(approval_id) => return Ok(ToolOutcome::ApprovalPending(approval_id)),
        }
        // Recheck the precondition at execution: if the target changed
        // after approval, refuse and require a fresh approval.
        let now_precondition = match jail.precondition(&path, &|bytes| sha256_hex(bytes)) {
            Ok(p) => p,
            Err(e) => return deny(store, config, agent, job, call, progress, e),
        };
        if now_precondition != precondition {
            store.audit(&AuditEvent::new(
                config,
                "approval_precondition_mismatch",
                &agent.name,
                job,
                "denied",
                &format!(
                    "{literal_action} refused: target changed after approval \
                     (precondition {precondition} -> {now_precondition}); \
                     fresh approval required"
                ),
                0,
                0,
                None,
                Some(action_hash_short(&action_hash)),
                0,
            ))?;
            return Ok(ToolOutcome::Result(
                "error: target changed after approval; execution refused, \
                 fresh approval required"
                    .to_string(),
            ));
        }
    }
    // Intent before effect, in the same transaction as its audit event.
    let owner = store
        .runner_id
        .clone()
        .ok_or("tool admission missing runner")?;
    let _operation = acquire_operation_lock(&store.state_path, &owner)?;
    let intent_id = {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        ensure_step_owned(&tx, skey, &owner)?;
        let cancelled_now: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM cancelled_tasks WHERE job_key=?1",
                params![jkey],
                |row| row.get(0),
            )
            .map_err(|e| format!("cancellation lookup failed: {e}"))?;
        if cancelled_now > 0 {
            return Ok(ToolOutcome::Cancelled);
        }
        if job_unknown_count(&tx, jkey, Some(skey), None)? > 0 {
            return Ok(ToolOutcome::UnknownMutation(format!(
                "{} {path}: unresolved unknown work under this job \
                 identity recorded by a concurrent runner; effect not \
                 admitted, inspect and reconcile first",
                call.name
            )));
        }
        // The same mutating action already uncertain or in flight
        // under this execution identity must never be admitted
        // again in this or any run without reconciliation (S3/H8).
        if call.name == "file_write" || call.name == "file_delete" {
            // Prior intents for this tool under this job, matched
            // against the CANONICAL target identity. Three ways a
            // stored intent is the same effect:
            // 1. its effect_key equals the canonical effect key;
            // 2. it predates canonicalization and its effect_key
            //    was hashed from the raw alias spelling stored in
            //    `target` (e.g. `note.txt/`) with this content;
            // 3. it has no effect_key at all (legacy): same tool
            //    and same canonical target, any content
            //    (conservative: their content hash was never
            //    recorded separately).
            let mut stmt = tx
                .prepare(
                    "SELECT status, pid, target, effect_key FROM tool_intents \
                     WHERE job_key=?1 AND tool=?2 \
                     AND status IN ('unknown','started','completed') ORDER BY id",
                )
                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
            let stored: Vec<(String, Option<i64>, String, String)> = stmt
                .query_map(params![jkey, call.name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| format!("tool intent lookup failed: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
            drop(stmt);
            let same_effect = |target: &str, stored_effect_key: &str| -> bool {
                if stored_effect_key.is_empty() {
                    jail::canonical_relative_path(target)
                        .map(|canonical| canonical == canonical_target)
                        .unwrap_or(false)
                } else {
                    stored_effect_key == effect_key
                        || stored_effect_key
                            == effect_key_for_target_string(
                                jkey,
                                &workspace_id,
                                &call.name,
                                target,
                                &content_sha256,
                            )
                }
            };
            let prior: Vec<&(String, Option<i64>, String, String)> = stored
                .iter()
                .filter(|(status, _, target, stored_effect_key)| {
                    status != "completed" && same_effect(target, stored_effect_key)
                })
                .collect();
            // A completed identical mutating EFFECT under this job
            // is never repeated without deliberate --force-rerun,
            // whatever agent role/model/name, precondition, or
            // target spelling change happened since (N2): the
            // guard keys on the stable canonical effect identity,
            // not the approval fingerprint or the raw path string.
            let completed_same = !options.force_rerun
                && stored.iter().any(|(status, _, target, stored_effect_key)| {
                    status == "completed" && same_effect(target, stored_effect_key)
                });
            if completed_same {
                let already_desired = (call.name == "file_write"
                    && precondition == format!("sha256:{content_sha256}"))
                    || (call.name == "file_delete" && precondition == "absent");
                if already_desired {
                    audit_tx(
                        &tx,
                        &AuditEvent::new(
                            config,
                            "tool_already_applied",
                            &agent.name,
                            job,
                            "completed",
                            &literal_action,
                            0,
                            0,
                            None,
                            Some(action_hash_short(&action_hash)),
                            0,
                        ),
                        store.audit_key.as_deref(),
                    )?;
                    tx.commit()
                        .map_err(|e| format!("already-applied commit failed: {e}"))?;
                    store.export_audit()?;
                    return Ok(ToolOutcome::Result(format!(
                        "{} {path}: already applied; nothing changed",
                        call.name
                    )));
                }
                // External target drift is an ordinary conflict; A-B-A
                // would undo a later intentional effect and stays held.
                let latest = stored.iter().rev().find(|(status, _, target, _)| {
                    status == "completed"
                        && jail::canonical_relative_path(target)
                            .map(|p| p == canonical_target)
                            .unwrap_or(false)
                });
                let same_step: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM tool_intents WHERE job_key=?1 AND step_key=?2 \
                     AND tool=?3 AND effect_key=?4 AND status='completed')",
                    params![jkey, skey, call.name, effect_key], |r| r.get(0),
                ).map_err(|e| format!("completed step effect lookup failed: {e}"))?;
                if same_step
                    && latest
                        .map(|(_, _, target, key)| same_effect(target, key))
                        .unwrap_or(false)
                {
                    return Ok(ToolOutcome::Result(format!(
                        "error: {} {path} already completed but target now differs; no effect repeated", call.name
                    )));
                }
                return Ok(ToolOutcome::UnknownMutation(format!(
                    "{} {path} already completed under this job identity; \
                     repeating it requires operator inspection and \
                     deliberate --force-rerun",
                    call.name
                )));
            }
            // Any prior started/unknown intent for the same effect
            // blocks, whatever its recorded PID: a dead owner's
            // intent is reconciled by recovery to unknown (still
            // blocking), never silently replayed.
            if prior
                .iter()
                .any(|(status, _, _, _)| status == "unknown" || status == "started")
            {
                return Ok(ToolOutcome::UnknownMutation(format!(
                    "{} {path} already has an uncertain or in-flight intent; \
                     inspect the workspace and reconcile before any repeat",
                    call.name
                )));
            }
        }
        if let Some(id) = approval_to_consume {
            let changed = tx
                .execute(
                    "UPDATE approvals SET status='used',consumed_by_uid=?1 WHERE id=?2 \
                 AND action_hash=?3 AND status='approved' AND expires_ts>?4",
                    params![current_uid() as i64, id, action_hash, effective_now(&tx)],
                )
                .map_err(|e| format!("approval consume failed: {e}"))?;
            if changed != 1 {
                return Err(
                    "tool approval lost or expired before intent; no effect admitted".into(),
                );
            }
            audit_tx(
                &tx,
                &AuditEvent::new(
                    config,
                    "approval_granted",
                    &agent.name,
                    job,
                    "approved",
                    &format!("consumed single-use tool approval {id}: {literal_action}"),
                    0,
                    0,
                    None,
                    Some(action_hash_short(&action_hash)),
                    0,
                ),
                store.audit_key.as_deref(),
            )?;
        }
        tx.execute(
            "INSERT INTO tool_intents (job_key, task_id, agent, tool, target, \
             action_hash, precondition, status, created_ts, pid, step_key, effect_key, \
             claim_runner) VALUES (?1,?2,?3,?4,?5,?6,?7,'started',?8,?9,?10,?11,?12)",
            params![
                jkey,
                job.id(),
                agent.name,
                call.name,
                canonical_target,
                action_hash,
                precondition,
                now_unix() as i64,
                std::process::id() as i64,
                skey,
                effect_key,
                store.runner_id.clone().unwrap_or_default()
            ],
        )
        .map_err(|e| format!("tool intent insert failed: {e}"))?;
        let id = tx.last_insert_rowid();
        audit_tx(
            &tx,
            &AuditEvent::new(
                config,
                "tool_intent",
                &agent.name,
                job,
                "started",
                &literal_action,
                0,
                0,
                None,
                Some(action_hash_short(&action_hash)),
                0,
            ),
            store.audit_key.as_deref(),
        )?;
        tx.commit()
            .map_err(|e| format!("tool intent commit failed: {e}"))?;
        id
    };
    store.export_audit()?;
    // Last admission check immediately before the effect: a cancel
    // or restore fence that committed after intent admission stops
    // this effect; only a cancel racing the effect itself can miss.
    if store.check_restore_fence().is_err() || store.is_cancelled(job.id(), jkey)? {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        tx.execute(
            "UPDATE tool_intents SET status='failed', detail='cancelled before effect', \
             finished_ts=?1 WHERE id=?2",
            params![now_unix() as i64, intent_id],
        )
        .map_err(|e| format!("tool intent update failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("tool outcome commit failed: {e}"))?;
        return Ok(ToolOutcome::Cancelled);
    }
    check_runner(
        &store.conn,
        store.runner_token.as_ref().ok_or("missing runner token")?,
    )?;
    ensure_step_owned(&store.conn, skey, &owner)?;
    if let Some(id) = approval_to_consume {
        let live: bool = store
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1 AND expires_ts > ?2)",
                params![id, effective_now(&store.conn)],
                |r| r.get(0),
            )
            .map_err(|e| format!("tool approval liveness lookup failed: {e}"))?;
        if !live {
            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
            tx.execute(
                "UPDATE tool_intents SET status='failed',                  detail='approval expired before effect', finished_ts=?1 WHERE id=?2",
                params![now_unix() as i64, intent_id],
            )
            .map_err(|e| format!("tool intent update failed: {e}"))?;
            tx.commit()
                .map_err(|e| format!("tool outcome commit failed: {e}"))?;
            return Ok(ToolOutcome::Result(
                "error: tool approval expired before the effect; execution refused,                  fresh approval required"
                    .to_string(),
            ));
        }
    }
    let result: Result<String, String> = match call.name.as_str() {
        "file_list" => jail.list(&path).map(|(entries, truncated)| {
            let mut out = entries
                .iter()
                .map(|e| {
                    if e.addressable {
                        // JSON-quoted: the exact path component to
                        // pass back, backslashes unambiguous.
                        format!(
                            "{} {} {}",
                            e.kind,
                            serde_json::to_string(&e.name).unwrap_or_default(),
                            e.size
                        )
                    } else {
                        format!(
                            "{} non-utf8-name:{} {} (not addressable by file tools in v1)",
                            e.kind, e.name, e.size
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(
                    "
",
                );
            if truncated {
                out.push_str(
                    "
[truncated at max_list_entries]",
                );
            }
            if out.is_empty() {
                out = "(empty directory)".to_string();
            }
            out
        }),
        "file_read" => jail
            .read(&path)
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string()),
        // Approval-bound writes/deletes re-verify the target
        // hash inside the jail immediately before rename/unlink
        // (TOCTOU narrowing); unchecked writes still preserve
        // the existing file's mode.
        "file_write" => jail
            .write_checked(
                &path,
                content.as_bytes(),
                needs_approval.then_some(precondition.as_str()),
                &|bytes| sha256_hex(bytes),
            )
            .map(|n| {
                format!(
                    "wrote {n} bytes to {path} sha256:{}",
                    &sha256_hex(content.as_bytes())[..12]
                )
            }),
        "file_delete" => jail
            .delete_checked(
                &path,
                needs_approval.then_some(precondition.as_str()),
                &|bytes| sha256_hex(bytes),
            )
            .map(|_| format!("deleted {path}")),
        other => Err(format!("unknown tool {other}")),
    };
    let mutating = call.name == "file_write" || call.name == "file_delete";
    let (status, detail) = match &result {
        // Post-effect uncertainty (fsync/substitution/stat-after-
        // rename) is unknown, never ordinary failure: the replay
        // guard must hold it and the job parks (S3/M12).
        Err(e) if mutating && mutation_outcome_uncertain(&call.name, &path, e) => {
            ("unknown", format!("{} uncertain: {e}", call.name))
        }
        Ok(text) => (
            "completed",
            format!(
                "{} ok: sha256:{} len={}",
                call.name,
                &sha256_hex(text.as_bytes())[..12],
                text.len()
            ),
        ),
        Err(e) => ("failed", format!("{} failed: {e}", call.name)),
    };
    {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        ensure_step_owned(&tx, skey, &owner)?;
        let changed = tx
            .execute(
                "UPDATE tool_intents SET status=?1, detail=?2, finished_ts=?3 WHERE id=?4 \
             AND status='started' AND claim_runner=?5",
                params![status, detail, now_unix() as i64, intent_id, owner],
            )
            .map_err(|e| format!("tool intent update failed: {e}"))?;
        if changed != 1 {
            return Err("runner fenced: tool intent ownership/status changed".into());
        }
        audit_tx(
            &tx,
            &AuditEvent::new(
                config,
                if status == "completed" {
                    "tool_finished"
                } else {
                    "tool_failed"
                },
                &agent.name,
                job,
                status,
                &detail,
                0,
                0,
                None,
                Some(action_hash_short(&action_hash)),
                0,
            ),
            store.audit_key.as_deref(),
        )?;
        tx.commit()
            .map_err(|e| format!("tool outcome commit failed: {e}"))?;
    }
    store.export_audit()?;
    match result {
        Ok(text) => {
            progress(&format!(
                "tool: {} {} by {} ok",
                call.name, path, agent.name
            ));
            // Tool results are display data fed to the model: an
            // echoed credential in file content is redacted before
            // it can reach the provider or persistence — every
            // configured agent key plus the audit key, not only
            // the active agent's.
            let text = redact_configured_secrets(config, store.audit_key.as_deref(), &text);
            Ok(ToolOutcome::Result(text))
        }
        Err(e) if status == "unknown" => Ok(ToolOutcome::UnknownMutation(format!(
            "{} {path}: {e}; effect uncertain, job parked for operator \
             reconciliation, not retried",
            call.name
        ))),
        Err(e) => Ok(ToolOutcome::Result(format!("error: {e}"))),
    }
}

/// Run jobs sequentially. See the crate docs for the guarantees.
/// `approver` is only called interactively (TTY); approval applies to
/// that exact action hash only and is consumed once.
#[allow(clippy::too_many_arguments)]
/// Execution keys this CLI prompt may have under the legacy positional scheme
/// positional ids (`task-1`, `task-2`, ...), plus same-prompt
/// family occurrence keys. Distinct ids actually present in the
/// ledger are reconstructed with this exact prompt, so an
/// unknown/cancelled hold recorded under a positional or family
/// id still binds the same prompt after the identity change
/// (migration). The second vector is the subset that
/// also binds completion (`done_aliases`): legacy positional ids
/// only — a task completed earlier under
/// `task-1` must not run (and be paid for) again under its new
/// hash identity. Family occurrence keys are never done aliases:
/// the same prompt deliberately listed twice is two jobs.
fn legacy_cli_alias_keys(
    store: &Store,
    config: &Config,
    job: &Job,
) -> Result<(Vec<String>, Vec<String>), String> {
    let (prompt, dangerous) = match job {
        Job::Pipeline {
            prompt, dangerous, ..
        } => (prompt, *dangerous),
        Job::Assigned { .. } => return Ok((Vec::new(), Vec::new())),
    };
    let mut stmt = store
        .conn
        .prepare(
            "SELECT DISTINCT task_id FROM (\
                 SELECT task_id FROM steps \
                 UNION SELECT task_id FROM tasks \
                 UNION SELECT task_id FROM cancelled_tasks \
                 UNION SELECT task_id FROM active_jobs \
                 UNION SELECT task_id FROM tool_intents)",
        )
        .map_err(|e| format!("legacy identity lookup failed: {e}"))?;
    let ids: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("legacy identity lookup failed: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("legacy identity row failed: {e}"))?;
    let mut keys = Vec::new();
    let mut done_aliases = Vec::new();
    let family_base = cli_task_id(prompt, 0);
    for id in ids {
        // Legacy positional id: `task-` + digits only, shorter
        // than today's 12-hex hash suffix — an all-digit current
        // hash id (`task-123456789012`) is not a legacy id and
        // must not be mistaken for one.
        let legacy = id
            .strip_prefix("task-")
            .map(|rest| {
                !rest.is_empty() && rest.len() < 12 && rest.chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or(false);
        // Same prompt, another occurrence instance: holds bind the
        // whole prompt family, so a duplicate listing cannot open
        // a fresh identity past an unknown/cancelled hold.
        let family = id == family_base
            || id
                .strip_prefix(&format!("{family_base}-"))
                .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false);
        if (legacy || family) && id != job.id() {
            let key = execution_key(
                config,
                &Job::Pipeline {
                    id,
                    prompt: prompt.clone(),
                    dangerous,
                },
            );
            if legacy {
                done_aliases.push(key.clone());
            }
            keys.push(key);
        }
    }
    Ok((keys, done_aliases))
}

/// Background lease refresher for one runner. Stops on drop;
/// a crashed process simply stops heartbeating and its lease
/// expires, which is exactly the liveness signal recovery uses.
struct RunnerHeartbeat {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    thread: std::thread::Thread,
    state_path: PathBuf,
    runner_id: String,
}

fn renew_runner(conn: &Connection, token: &RunnerToken) -> Result<(), String> {
    let now = now_unix() as i64;
    let changed = conn
        .execute(
            "UPDATE runners SET lease_expires_ts=?1 WHERE runner_id=?2 AND lease_expires_ts>?3 \
         AND EXISTS(SELECT 1 FROM runner_epochs WHERE runner_id=?2 AND epoch=?4) \
         AND (SELECT epoch FROM runtime_epoch WHERE id=1)=?5",
            params![
                now + RUNNER_LEASE_SECS,
                token.id,
                now,
                token.epoch,
                token.incarnation
            ],
        )
        .map_err(|e| format!("runner heartbeat failed: {e}"))?;
    if changed != 1 {
        return Err("runner fenced: heartbeat cannot resurrect expired/revoked lease".into());
    }
    Ok(())
}

impl RunnerHeartbeat {
    fn spawn(state_path: &Path, token: &RunnerToken, stall_limit: Duration) -> Self {
        Self::spawn_with_interval(state_path, token, stall_limit, Duration::from_secs(2))
    }

    fn spawn_with_interval(
        state_path: &Path,
        token: &RunnerToken,
        stall_limit: Duration,
        interval: Duration,
    ) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let path = state_path.to_path_buf();
        let token_owned = token.clone();
        let handle = std::thread::spawn(move || {
            // Any error (including a panic) is latched permanently so
            // a still-valid DB lease cannot hide a dead refresher.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let conn = Connection::open(&path).map_err(|e| e.to_string())?;
                conn.busy_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                // Park, never sleep: Drop unparks
                // us, so a finished run exits at once instead of
                // waiting out a 2 s sleep. Spurious wakeups only
                // re-park for the remainder of the interval.
                let mut next = Instant::now() + interval;
                while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    let wait = next.saturating_duration_since(Instant::now());
                    if !wait.is_zero() {
                        std::thread::park_timeout(wait);
                    }
                    if flag.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    if Instant::now() < next {
                        continue;
                    }
                    // No progress, no renewal: a hung main thread
                    // must not keep its lease (and its holds) alive
                    // forever. Renewal resumes if progress ticks
                    // again before the lease lapses; after it
                    // lapses renew_runner refuses resurrection and
                    // the failure latches, fencing the runner.
                    if token_owned.progress_age() > stall_limit {
                        next = Instant::now() + interval;
                        continue;
                    }
                    // Transient lock contention (another runner
                    // stopped inside a write tx) must not latch a
                    // healthy runner permanently: retry busy/locked
                    // errors inside the lease window. Fencing and
                    // other errors latch at once.
                    let deadline = Instant::now() + Duration::from_secs(12);
                    loop {
                        match renew_runner(&conn, &token_owned) {
                            Ok(()) => break,
                            Err(e)
                                if (e.contains("locked") || e.contains("busy"))
                                    && Instant::now() < deadline
                                    && !flag.load(std::sync::atomic::Ordering::SeqCst) =>
                            {
                                std::thread::sleep(Duration::from_millis(250));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    next = Instant::now() + interval;
                }
                Ok::<(), String>(())
            }));
            if !matches!(outcome, Ok(Ok(()))) {
                token_owned
                    .heartbeat_failed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let thread = handle.thread().clone();
        Self {
            stop,
            handle: Some(handle),
            thread,
            state_path: state_path.to_path_buf(),
            runner_id: token.id.clone(),
        }
    }
}

impl Drop for RunnerHeartbeat {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.thread.unpark();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        // Retain a stopped tombstone: deleting ownership evidence
        // would make unfinished claims indistinguishable from legacy.
        if let Ok(conn) = Connection::open(&self.state_path) {
            let _ = conn.busy_timeout(Duration::from_secs(5));
            let _ = conn.execute(
                "UPDATE runners SET lease_expires_ts=0 WHERE runner_id=?1",
                params![self.runner_id],
            );
        }
    }
}

pub fn run_jobs(
    config: &Config,
    jobs: &[Job],
    log_path: &Path,
    state_path: &Path,
    options: &RunOptions,
    approver: &dyn Fn(&ApprovalRequest) -> bool,
    progress: &mut dyn FnMut(&str),
) -> Result<RunReport, String> {
    // Fail closed before any effect: complete pricing in money mode,
    // secrets present for used openai agents, workspace separation.
    let used: Vec<&str> = config.agents.iter().map(|a| a.name.as_str()).collect();
    config.check_secrets_and_prices(&used)?;
    for agent in &config.agents {
        if agent.provider == "openai" {
            // Proxy-aware: a broken proxy source or a target the
            // proxy must never be asked for fails before any
            // reservation or effect.
            validate_endpoint_with_config(config, agent)?;
        }
    }
    // Separation is a config validity rule, not a tools-only rule:
    // a workspace over the data directory is refused even when no
    // agent has file tools today.
    check_workspace_separation(config, state_path, log_path, options.config_path.as_deref())?;
    let any_tools = config.agents.iter().any(|a| !a.tools.is_empty());
    let jail = if any_tools {
        ensure_private_dir(&config.workspace_path())?;
        Some(Jail::open(
            &config.workspace_path(),
            config.tools.file.max_read_bytes(),
            config.tools.file.max_write_bytes(),
            config.tools.file.max_list_entries(),
        )?)
    } else {
        None
    };
    let key = audit_key(config)?;
    let mut store = Store::open(state_path, log_path, key)?;
    store.check_identity_fence()?;
    let my_pid = std::process::id() as i64;
    // Unique per invocation: distinguishes concurrent runners even
    // inside one process (library use) for cursor/step claims (H8).
    static RUNNER_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // Random instance id: pid+second+counter
    // collides across containers (two PID 1s starting the same
    // second), which would merge two runners' leases.
    let runner_id = {
        let mut bytes = [0u8; 16];
        let random_ok = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| {
                use std::io::Read as _;
                f.read_exact(&mut bytes)
            })
            .is_ok();
        if random_ok {
            format!(
                "r-{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )
        } else {
            format!(
                "{}-{}-{}",
                my_pid,
                now_unix(),
                RUNNER_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            )
        }
    };
    // Runner flock before recovery (rounds 9-10): holding it
    // proves the previous holder is gone; a live heartbeat lease
    // is never overridden by it (concurrent runners run without
    // the flock). PIDs decide nothing.
    store.acquire_runner_lock(&runner_id)?;
    // Heartbeat lease: a side connection refreshes the
    // lease while this runner works, so concurrent recovery can
    // tell a live runner from a crashed one without trusting PIDs.
    // Renewal requires recent progress (fencing checks tick it):
    // the stall limit exceeds every legitimate single blocking
    // wait — provider timeout, approval prompt TTL, task
    // deadline — plus margin, so only a genuinely hung runner
    // stops renewing and lets its lease lapse for recovery.
    let stall_limit = config
        .deadline()
        .max(Duration::from_secs(config.approval_ttl_secs()))
        .max(config.timeout())
        + Duration::from_secs(300);
    let _heartbeat = RunnerHeartbeat::spawn(
        state_path,
        store.runner_token.as_ref().ok_or("missing runner token")?,
        stall_limit,
    );
    store.recover(&config.team.name)?;
    let mut report = RunReport::default();
    let mut halted = false;

    for job in jobs {
        if halted {
            progress(&format!(
                "stopped: budget limit reached, task {} not run",
                job.id()
            ));
            break;
        }
        // Execution identity (stable) for idempotency, accounting,
        // cancellation and replay guards; approval fingerprint
        // (policy-bound) for dangerous-task approvals (N2/H7).
        let jkey = execution_key(config, job);
        // Pre-positional identities for this exact prompt:
        // their holds still bind (migration).
        let (alias_keys, done_aliases) = legacy_cli_alias_keys(&store, config, job)?;
        let fingerprint = job_key(config, job);
        let hash_short = action_hash_short(&fingerprint);
        let job_started = Instant::now();

        if store.is_cancelled(job.id(), &jkey)?
            || alias_keys
                .iter()
                .map(|k| store.is_cancelled(job.id(), k))
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|c| *c)
        {
            report.jobs_cancelled += 1;
            progress(&format!(
                "cancelled: task {} was cancelled by the operator; not run",
                job.id()
            ));
            continue;
        }

        // Job-identity unknown gate (N2/HIGH): ANY unresolved
        // provider charge or unknown step/intent under this stable
        // execution identity blocks the job, whatever agent rename
        // or step-key change happened since. --force-rerun never
        // bypasses an unknown reservation; reconciliation is
        // `budget resolve` / `task resolve-unknown`.
        {
            let mut all_keys = vec![jkey.clone()];
            all_keys.extend(alias_keys.iter().cloned());
            let placeholders = all_keys
                .iter()
                .enumerate()
                .map(|(i, _)| format!("?{}", i + 1))
                .collect::<Vec<_>>()
                .join(",");
            let (unknown_reservations, unknown_steps, unknown_intents): (i64, i64, i64) = store
                .conn
                .query_row(
                    &format!(
                        "SELECT (SELECT COUNT(*) FROM reservations \
                                  WHERE job_key IN ({placeholders}) AND status='unknown'), \
                                (SELECT COUNT(*) FROM steps \
                                  WHERE job_key IN ({placeholders}) AND status='unknown'), \
                                (SELECT COUNT(*) FROM tool_intents \
                                  WHERE job_key IN ({placeholders}) AND status='unknown')"
                    ),
                    rusqlite::params_from_iter(all_keys.iter()),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|e| format!("unknown-work lookup failed: {e}"))?;
            if unknown_reservations > 0 || unknown_steps > 0 || unknown_intents > 0 {
                report.jobs_unknown += 1;
                store.audit(&AuditEvent::new(
                    config,
                    "step_unknown_held",
                    "-",
                    job,
                    "unknown",
                    &format!(
                        "unresolved unknown work under this job identity \
                         ({unknown_reservations} provider reservation(s), \
                         {unknown_steps} step(s), {unknown_intents} tool \
                         intent(s)); provider not called again. Reconcile \
                         with `kancil budget resolve` / \
                         `kancil task resolve-unknown` first"
                    ),
                    0,
                    0,
                    None,
                    Some(hash_short.clone()),
                    0,
                ))?;
                progress(&format!(
                    "held: task {} has unresolved unknown work; reconcile \
                     before re-running",
                    job.id()
                ));
                continue;
            }
        }

        // Foreign in-flight gate: another runner's
        // reserved/call_started reservation or started step under
        // this job identity (any step key — role changes mint new
        // step keys) blocks before approval consumption or any
        // provider call. Dead owners are reconciled in the same
        // transaction: call_started becomes unknown, merely
        // reserved is released.
        {
            let mut all_keys = vec![jkey.clone()];
            all_keys.extend(alias_keys.iter().cloned());
            let (foreign, _locks) = {
                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                let outcome = foreign_inflight_gate(
                    &tx,
                    state_path,
                    config,
                    job,
                    "-",
                    &hash_short,
                    &all_keys,
                    &runner_id,
                    None,
                    options.force_rerun,
                    store.runner_lock.is_some(),
                    store.audit_key.as_deref(),
                )?;
                tx.commit()
                    .map_err(|e| format!("foreign-work gate commit failed: {e}"))?;
                outcome
            };
            store.export_audit()?;
            match foreign {
                ForeignGate::Clear => {}
                ForeignGate::Blocked(reason) => {
                    report.jobs_blocked += 1;
                    progress(&format!("blocked: task {}: {reason}", job.id()));
                    continue;
                }
                ForeignGate::Unknown(reason) => {
                    report.jobs_unknown += 1;
                    progress(&format!("held: task {}: {reason}", job.id()));
                    continue;
                }
            }
        }

        // Idempotency: a completed task is never run (or paid for)
        // again. This job's own execution key counts, plus legacy
        // positional aliases: a task completed
        // earlier under `task-1` stays completed under its
        // new hash identity. Family occurrence keys bind unknown
        // and cancelled holds, never completion — the same prompt
        // deliberately listed twice in one run is two jobs and
        // both run.
        if !options.force_rerun {
            let mut done_keys = vec![jkey.clone()];
            done_keys.extend(done_aliases.iter().cloned());
            let placeholders = done_keys
                .iter()
                .enumerate()
                .map(|(i, _)| format!("?{}", i + 1))
                .collect::<Vec<_>>()
                .join(",");
            let done: Option<(i64, String)> = store
                .conn
                .query_row(
                    &format!(
                        "SELECT finished_ts, result_summary FROM tasks \
                         WHERE job_key IN ({placeholders}) \
                         AND status='completed' \
                         ORDER BY finished_ts DESC LIMIT 1"
                    ),
                    rusqlite::params_from_iter(done_keys.iter()),
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()
                .map_err(|e| format!("task lookup failed: {e}"))?;
            if let Some((finished_ts, result_summary)) = done {
                report.jobs_skipped += 1;
                store.audit(&AuditEvent::new(
                    config,
                    "task_skipped",
                    "-",
                    job,
                    "skipped",
                    &format!(
                        "already completed at unix {finished_ts}; not run again \
                         (use --force-rerun to repeat)"
                    ),
                    0,
                    0,
                    None,
                    Some(hash_short.clone()),
                    0,
                ))?;
                progress(&format!(
                    "skipped: task {} already completed (action {hash_short}), \
                     agents not called again",
                    job.id()
                ));
                report.outputs.push((job.id().to_string(), result_summary));
                continue;
            }
        }

        let steps: Vec<&Agent> = match job {
            Job::Pipeline { .. } => config.agents.iter().collect(),
            Job::Assigned { task } => match config.agent(&task.agent) {
                Some(a) => vec![a],
                None => {
                    return Err(format!(
                        "task {}: unknown agent \"{}\"",
                        task.id, task.agent
                    ))
                }
            },
        };

        {
            // Discoverable active identity from job start (S4),
            // before approval consumption or any step row.
            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
            insert_active_job(&tx, &jkey, job.id())?;
            tx.commit()
                .map_err(|e| format!("active job commit failed: {e}"))?;
        }
        store.audit(&AuditEvent::new(
            config,
            "task_started",
            "-",
            job,
            "started",
            job.prompt(),
            0,
            0,
            None,
            Some(hash_short.clone()),
            0,
        ))?;

        // Delegation bound: supervisor + at most max_delegations workers,
        // depth 1 only (workers are pipeline steps; they cannot delegate).
        if steps.len() as u64 > config.max_delegations() + 1 {
            store.audit(&AuditEvent::new(
                config,
                "bound_hit",
                "-",
                job,
                "awaiting_operator",
                &format!(
                    "max_delegations {} exceeded by {} pipeline agents; task parked",
                    config.max_delegations(),
                    steps.len()
                ),
                0,
                0,
                None,
                Some(hash_short.clone()),
                0,
            ))?;
            report.jobs_failed += 1;
            progress(&format!(
                "bound hit: task {} needs {} delegations, max_delegations is {}; parked",
                job.id(),
                steps.len() - 1,
                config.max_delegations()
            ));
            continue;
        }

        // Dangerous-task approval, bound to this exact action hash.
        if config.is_dangerous(job.prompt(), job.flagged_dangerous()) {
            let approved = approve_dangerous(
                &mut store,
                config,
                job,
                &fingerprint,
                &jkey,
                &hash_short,
                &steps,
                options,
                approver,
                progress,
            )?;
            if !approved {
                report.jobs_denied += 1;
                continue;
            }
        }

        // Mutating-effect replay guard by stable job identity
        // (N2): a completed/started mutating intent whose step
        // never completed (crash, park, later failure, or an
        // agent model/role/tools change that changed the step
        // key) blocks a normal re-run; repeating requires the
        // operator's deliberate --force-rerun after inspection.
        // A completed step resumes normally (its effect is part
        // of the recorded step). Unknown intents already held
        // above.
        if !options.force_rerun {
            let unreconciled: i64 = store
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM tool_intents ti \
                     WHERE ti.job_key=?1 \
                       AND ti.tool IN ('file_write','file_delete') \
                       AND ti.status IN ('started','completed') \
                       AND NOT EXISTS (SELECT 1 FROM steps st \
                                       WHERE st.status='completed' \
                                         AND ((ti.step_key != '' \
                                               AND st.step_key = ti.step_key) \
                                              OR (ti.step_key = '' \
                                                  AND st.agent = ti.agent \
                                                  AND st.job_key = ti.job_key))) \
                       AND NOT EXISTS (SELECT 1 FROM steps st2 \
                                       WHERE ti.step_key != '' \
                                         AND st2.step_key = ti.step_key \
                                         AND st2.tool_turn_json != '' \
                                         AND st2.status IN \
                                             ('awaiting_approval','parked','failed','started'))",
                    params![jkey],
                    |row| row.get(0),
                )
                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
            if unreconciled > 0 {
                report.jobs_unknown += 1;
                store.audit(&AuditEvent::new(
                    config,
                    "tool_replay_blocked",
                    "-",
                    job,
                    "unknown",
                    &format!(
                        "{unreconciled} mutating tool effect(s) from an \
                         interrupted/parked run are unreconciled under this \
                         job identity; provider not called again. Inspect \
                         the workspace, then re-run with --force-rerun only \
                         if repeating is intended"
                    ),
                    0,
                    0,
                    None,
                    Some(hash_short.clone()),
                    0,
                ))?;
                progress(&format!(
                    "held: task {} has unreconciled mutating tool effects; \
                     inspect the workspace, then --force-rerun deliberately",
                    job.id()
                ));
                continue;
            }
        }

        let mut input = job.prompt().to_string();
        let mut job_ok = true;
        let mut job_tokens: i64 = 0;
        let mut job_micro: i64 = 0;
        let mut job_turns: u64 = 0;
        let mut job_tool_calls: u64 = 0;

        for (index, agent) in steps.iter().enumerate() {
            if !job_ok {
                break;
            }
            let step_prompt = if index == 0 {
                input.clone()
            } else {
                format!(
                    "Original task: {}

Previous agent result:
{}

\
                     Continue and complete the task.",
                    job.prompt(),
                    input
                )
            };
            let skey = step_key(&jkey, &agent_identity(agent), index, &step_prompt);
            let per_task_limit = agent
                .token_limit()
                .min(job.task_token_limit().unwrap_or(u64::MAX));
            let pricing = agent.pricing();
            let mut messages: Vec<ChatMessage> = Vec::new();
            if !agent.role.trim().is_empty() {
                messages.push(ChatMessage::new("system", &agent.role));
            }
            messages.push(ChatMessage::new("user", &step_prompt));
            let mut turn: u64 = 0;
            // Tool results already executed in a previous run of
            // this settled turn: reused, never re-run.
            let mut resumed_results: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();

            loop {
                // Liveness bounds + cancellation, checked before every
                // provider call and tool effect.
                if store.is_cancelled(job.id(), &jkey)? {
                    report.jobs_cancelled += 1;
                    job_ok = false;
                    progress(&format!(
                        "cancelled: task {} cancelled by the operator; \
                         no new provider calls or tool effects",
                        job.id()
                    ));
                    break;
                }
                if config.is_dangerous(job.prompt(), job.flagged_dangerous())
                    && !options.approve_dangerous
                    && !task_approval_live(&store, &fingerprint, &jkey)?
                {
                    report.jobs_denied += 1;
                    job_ok = false;
                    progress(&format!(
                        "denied: task {} approval expired during the run;                          no further provider calls or tool effects, fresh approval required",
                        job.id()
                    ));
                    break;
                }
                if job_started.elapsed() > config.deadline() {
                    store.audit(&AuditEvent::new(
                        config,
                        "bound_hit",
                        &agent.name,
                        job,
                        "awaiting_operator",
                        &format!(
                            "deadline_secs {} exceeded; task parked",
                            config.team.deadline_secs.unwrap_or(1800)
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ))?;
                    report.jobs_failed += 1;
                    job_ok = false;
                    progress(&format!(
                        "bound hit: task {} exceeded its deadline; parked",
                        job.id()
                    ));
                    break;
                }
                if job_turns >= config.max_steps(Some(agent)) {
                    store.audit(&AuditEvent::new(
                        config,
                        "bound_hit",
                        &agent.name,
                        job,
                        "awaiting_operator",
                        &format!(
                            "max_steps {} exceeded; task parked",
                            config.max_steps(Some(agent))
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ))?;
                    let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                    tx.execute(
                        "UPDATE steps SET status='parked', updated_ts=?1 \
                         WHERE step_key=?2 AND status IN ('started','awaiting_approval') AND claim_runner=?3",
                        params![now_unix() as i64, skey, runner_id],
                    )
                    .map_err(|e| format!("step park failed: {e}"))?;
                    tx.commit()
                        .map_err(|e| format!("step park commit failed: {e}"))?;
                    report.jobs_failed += 1;
                    job_ok = false;
                    progress(&format!(
                        "bound hit: task {} exceeded max_steps {}; parked",
                        job.id(),
                        config.max_steps(Some(agent))
                    ));
                    break;
                }
                // Context truncation preserving tool-call/tool-result pairs.
                // Tool schemas share the same input bound.
                let schema_reserve: u64 = if agent.tools.is_empty() {
                    0
                } else {
                    serde_json::to_string(&tool_schemas(&agent.tools))
                        .map(|s| s.len() as u64)
                        .unwrap_or(0)
                };
                let context_bound = config.context_max_tokens().saturating_sub(schema_reserve);
                let (truncated, before, after) = truncate_messages(&messages, context_bound);
                if after > context_bound {
                    // Even the protected prefix / newest tool pair
                    // minimum does not fit: park BEFORE reserving or
                    // calling the provider.
                    store.audit(&AuditEvent::new(
                        config,
                        "bound_hit",
                        &agent.name,
                        job,
                        "awaiting_operator",
                        &format!(
                            "context {after} estimated tokens exceeds bound \
                             {context_bound} even after truncation; task parked, \
                             provider not called"
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ))?;
                    let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                    tx.execute(
                        "UPDATE steps SET status='parked', updated_ts=?1 \
                         WHERE step_key=?2 AND status IN ('started','awaiting_approval') AND claim_runner=?3",
                        params![now_unix() as i64, skey, runner_id],
                    )
                    .map_err(|e| format!("step park failed: {e}"))?;
                    tx.commit()
                        .map_err(|e| format!("step park commit failed: {e}"))?;
                    report.jobs_failed += 1;
                    job_ok = false;
                    progress(&format!(
                        "bound hit: task {} context exceeds bound after \
                         truncation; parked, provider not called",
                        job.id()
                    ));
                    break;
                }
                if after < before {
                    store.audit(&AuditEvent::new(
                        config,
                        "context_truncated",
                        &agent.name,
                        job,
                        "truncated",
                        &format!(
                            "context truncated {before} -> {after} estimated tokens \
                             (oldest tool pairs first; system and task kept)"
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ))?;
                    messages = truncated;
                }

                // Worst-case reservation for this turn.
                let schema_bytes: u64 = if agent.tools.is_empty() {
                    0
                } else {
                    serde_json::to_string(&tool_schemas(&agent.tools))
                        .map(|s| s.len() as u64)
                        .unwrap_or(0)
                };
                let estimate_input: i64 = cap_i64(
                    messages
                        .iter()
                        .map(message_estimate_tokens)
                        .sum::<u64>()
                        .saturating_add(schema_bytes),
                );
                // Separately billed reasoning is refused upstream
                // (no enforceable bound, H2); output bound is the
                // per-task limit. Checked arithmetic: a reservation
                // that cannot be represented never saturates into
                // fitting under a huge cap (M1).
                let reserve_micro_overflow = match pricing {
                    Some(p) => {
                        p.worst_case_micro_exact(
                            estimate_input,
                            cap_i64(per_task_limit),
                            agent.reasoning_included(),
                        ) > i64::MAX as i128
                    }
                    None => agent.price_micro_per_1k().is_some_and(|price| {
                        price > 0
                            && (price as i128
                                * estimate_input
                                    .checked_add(cap_i64(per_task_limit))
                                    .unwrap_or(i64::MAX) as i128
                                + 999)
                                / 1000
                                > i64::MAX as i128
                    }),
                };
                let reserve_overflow = estimate_input
                    .checked_add(cap_i64(per_task_limit))
                    .is_none()
                    || reserve_micro_overflow;
                let reserve_tokens = estimate_input
                    .checked_add(cap_i64(per_task_limit))
                    .unwrap_or(i64::MAX);
                let reserve_micro = match pricing {
                    Some(p) => p.worst_case_micro(
                        estimate_input,
                        per_task_limit as i64,
                        agent.reasoning_included(),
                    ),
                    None => agent
                        .price_micro_per_1k()
                        .map(|p| cost_micro(p, reserve_tokens))
                        .unwrap_or(0),
                };

                // One turn, with retries only for provably-not-charged
                // failures. Each attempt takes a fresh reservation and
                // commits call_started before any provider bytes.
                store.check_restore_fence()?;
                let mut attempt: u64 = 0;
                let reply = loop {
                    let _operation = acquire_operation_lock(state_path, &runner_id)?;
                    let mut existing_step: Option<(String, String, i64, String, String)> = None;
                    let gate = {
                        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                        if turn > 0 || attempt > 0 {
                            ensure_step_owned(&tx, &skey, &runner_id)?;
                        }
                        // A1 inside the admission transaction: a
                        // concurrent runner's in-flight work under
                        // this job identity (any step key) blocks
                        // this reservation atomically; our own
                        // claim/retry/resume is excluded by runner.
                        let mut all_keys = vec![jkey.clone()];
                        all_keys.extend(alias_keys.iter().cloned());
                        let (foreign, _foreign_locks) = foreign_inflight_gate(
                            &tx,
                            state_path,
                            config,
                            job,
                            &agent.name,
                            &hash_short,
                            &all_keys,
                            &runner_id,
                            Some(&skey),
                            options.force_rerun,
                            store.runner_lock.is_some(),
                            store.audit_key.as_deref(),
                        )?;
                        let mut gate = match foreign {
                            ForeignGate::Clear => None,
                            ForeignGate::Blocked(reason) => Some(StepGate::Blocked(reason)),
                            ForeignGate::Unknown(reason) => Some(StepGate::Unknown(reason)),
                        };
                        if gate.is_none() && turn == 0 && attempt == 0 {
                            existing_step = tx
                                .query_row(
                                    "SELECT status, output, pid, tool_turn_json, claim_runner \
                                     FROM steps WHERE step_key=?1",
                                    params![skey],
                                    |row| {
                                        Ok((
                                            row.get::<_, String>(0)?,
                                            row.get::<_, String>(1)?,
                                            row.get::<_, i64>(2)?,
                                            row.get::<_, String>(3)?,
                                            row.get::<_, String>(4)?,
                                        ))
                                    },
                                )
                                .optional()
                                .map_err(|e| format!("step lookup failed: {e}"))?;
                            if let Some((status, output, pid, tool_turn, claim_runner)) =
                                &existing_step
                            {
                                match status.as_str() {
                                    "completed" if !options.force_rerun => {
                                        if let Some(reason) = persistent_budget_block(
                                            &tx, config, agent, &jkey, &skey,
                                        )? {
                                            audit_tx(
                                                &tx,
                                                &AuditEvent::new(
                                                    config,
                                                    "budget_stop",
                                                    &agent.name,
                                                    job,
                                                    "budget_exceeded",
                                                    &reason,
                                                    0,
                                                    0,
                                                    None,
                                                    Some(hash_short.clone()),
                                                    0,
                                                ),
                                                store.audit_key.as_deref(),
                                            )?;
                                            gate = Some(StepGate::BudgetStop(reason));
                                        } else {
                                            audit_tx(
                                                &tx,
                                                &AuditEvent::new(
                                                    config,
                                                    "agent_skipped",
                                                    &agent.name,
                                                    job,
                                                    "skipped",
                                                    output,
                                                    0,
                                                    0,
                                                    None,
                                                    Some(hash_short.clone()),
                                                    0,
                                                ),
                                                store.audit_key.as_deref(),
                                            )?;
                                            let counts: serde_json::Value =
                                                serde_json::from_str(tool_turn)
                                                    .unwrap_or(serde_json::Value::Null);
                                            let (turns, tools): (u64, u64) = tx.query_row(
                                            "SELECT (SELECT COUNT(*) FROM reservations WHERE step_key=?1), \
                                             (SELECT COUNT(*) FROM tool_intents WHERE step_key=?1)",
                                            params![skey], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
                                        ).map_err(|e| format!("completed step counts failed: {e}"))?;
                                            gate = Some(StepGate::Reuse(
                                                output.clone(),
                                                counts
                                                    .get("turns_used")
                                                    .and_then(|v| v.as_u64())
                                                    .unwrap_or(job_turns.saturating_add(turns)),
                                                counts
                                                    .get("tool_calls_used")
                                                    .and_then(|v| v.as_u64())
                                                    .unwrap_or(
                                                        job_tool_calls.saturating_add(tools),
                                                    ),
                                            ));
                                        }
                                    }
                                    "unknown" => {
                                        audit_tx(
                                            &tx,
                                            &AuditEvent::new(
                                                config,
                                                "step_unknown_held",
                                                &agent.name,
                                                job,
                                                "unknown",
                                                "step outcome unknown after a possible charge; \
                                                 reservation held, provider not called again",
                                                0,
                                                0,
                                                None,
                                                Some(hash_short.clone()),
                                                0,
                                            ),
                                            store.audit_key.as_deref(),
                                        )?;
                                        gate = Some(StepGate::Unknown(
                                            "unknown outcome held".to_string(),
                                        ));
                                    }
                                    "started" if claim_runner != &runner_id => {
                                        gate = Some(StepGate::Blocked(format!(
                                            "already running in process {pid} \
                                             (runner lease still live)"
                                        )));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        // H8: a previous run of this step already
                        // performed (or may have performed) a mutating
                        // tool effect but never completed the step.
                        // Re-running would repeat paid calls/effects:
                        // block until the operator reconciles and
                        // deliberately uses --force-rerun.
                        if gate.is_none()
                            && turn == 0
                            && attempt == 0
                            && !options.force_rerun
                            && existing_step
                                .as_ref()
                                .map(|(_, _, _, tool_turn, _)| tool_turn.is_empty())
                                .unwrap_or(true)
                        {
                            let mutating: i64 = tx
                                .query_row(
                                    "SELECT COUNT(*) FROM tool_intents WHERE job_key=?1 \
                                     AND (step_key=?2 OR (step_key='' AND agent=?3)) \
                                     AND tool IN ('file_write','file_delete') \
                                     AND status IN ('started','completed','unknown')",
                                    params![jkey, skey, agent.name],
                                    |row| row.get(0),
                                )
                                .map_err(|e| format!("tool intent lookup failed: {e}"))?;
                            if mutating > 0 {
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        "tool_replay_blocked",
                                        &agent.name,
                                        job,
                                        "unknown",
                                        &format!(
                                            "{mutating} mutating tool effect(s) from an \
                                             interrupted/parked run are unreconciled; \
                                             provider not called again. Inspect the \
                                             workspace, then re-run with --force-rerun \
                                             only if repeating is intended"
                                        ),
                                        0,
                                        0,
                                        None,
                                        Some(hash_short.clone()),
                                        0,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                gate = Some(StepGate::Unknown(
                                    "unreconciled tool effects from an interrupted run; \
                                     inspect the workspace, then --force-rerun deliberately"
                                        .to_string(),
                                ));
                            }
                        }
                        if gate.is_none()
                            && turn == 0
                            && attempt == 0
                            && job_unknown_count(&tx, &jkey, Some(&skey), None)? > 0
                        {
                            // A concurrent runner recorded unknown
                            // work after the job-start gate: the
                            // settled cursor must not be claimed and
                            // its tool effects must not run.
                            audit_tx(
                                &tx,
                                &AuditEvent::new(
                                    config,
                                    "step_unknown_held",
                                    &agent.name,
                                    job,
                                    "unknown",
                                    "unresolved unknown work under this job \
                                     identity; settled tool-turn cursor not \
                                     claimed, no tool effects admitted",
                                    0,
                                    0,
                                    None,
                                    Some(hash_short.clone()),
                                    0,
                                ),
                                store.audit_key.as_deref(),
                            )?;
                            gate = Some(StepGate::Unknown("unknown outcome held".to_string()));
                        }
                        if gate.is_none() && turn == 0 && attempt == 0 && !options.force_rerun {
                            if let Some((status, _, pid, tool_turn, claim_runner)) = &existing_step
                            {
                                if !tool_turn.is_empty()
                                    && matches!(
                                        status.as_str(),
                                        "awaiting_approval" | "started" | "failed" | "parked"
                                    )
                                {
                                    // Claim the cursor atomically in
                                    // this BEGIN IMMEDIATE transaction:
                                    // a concurrent runner selecting the
                                    // same cursor afterwards sees a
                                    // live started step and blocks, so
                                    // the settled tool turn (and any
                                    // unapproved write in it) executes
                                    // at most once (H8).
                                    let claimable =
                                        status != "started" || claim_runner == &runner_id;
                                    if claimable
                                        && persistent_budget_block(
                                            &tx, config, agent, &jkey, &skey,
                                        )?
                                        .is_some()
                                    {
                                        gate = Some(StepGate::BudgetStop(
                                            persistent_budget_block(
                                                &tx, config, agent, &jkey, &skey,
                                            )?
                                            .unwrap_or_default(),
                                        ));
                                    } else if claimable {
                                        let changed = tx
                                            .execute(
                                                "UPDATE steps SET status='started', \
                                                 pid=?1, updated_ts=?2, claim_runner=?5 \
                                                 WHERE step_key=?3 AND status=?4",
                                                params![
                                                    my_pid,
                                                    now_unix() as i64,
                                                    skey,
                                                    status,
                                                    runner_id
                                                ],
                                            )
                                            .map_err(|e| format!("cursor claim failed: {e}"))?;
                                        if changed == 1 {
                                            gate = Some(StepGate::ReuseTurn(tool_turn.clone()));
                                        } else {
                                            gate = Some(StepGate::Blocked(
                                                "tool-turn cursor was claimed by \
                                                 another runner"
                                                    .to_string(),
                                            ));
                                        }
                                    } else {
                                        gate = Some(StepGate::Blocked(format!(
                                            "already running in process {pid} \
                                             (runner lease still live)"
                                        )));
                                    }
                                }
                            }
                        }
                        let gate = match gate {
                            Some(g) => g,
                            None => {
                                // Disk-full / audit-backlog pause: nothing
                                // runs unaudited or without room to record.
                                let backlog: i64 = tx
                                    .query_row(
                                        "SELECT COUNT(*) FROM audit_outbox WHERE exported=0",
                                        [],
                                        |row| row.get(0),
                                    )
                                    .unwrap_or(0);
                                let free = free_bytes(state_path);
                                let pause_reason = if backlog as u64 > config.max_audit_backlog() {
                                    Some(format!(
                                        "audit export backlog {backlog} exceeds bound {}; \
                                         new effects paused",
                                        config.max_audit_backlog()
                                    ))
                                } else if free.map(|f| f < config.min_free_bytes()).unwrap_or(false)
                                {
                                    Some(format!(
                                        "free space {} bytes is below the floor {} bytes; \
                                         new effects paused (awaiting_operator)",
                                        free.unwrap_or(0),
                                        config.min_free_bytes()
                                    ))
                                } else {
                                    None
                                };
                                // Day boundary evaluated inside this
                                // reservation transaction, never cached
                                // from process start (midnight race).
                                let today = config.budget_date();
                                // Job-wide unknown hold rechecked
                                // inside this serialized admission
                                // transaction: a concurrent runner
                                // that recorded an unknown charge
                                // after our job-start check blocks
                                // this admission (atomicity).
                                let unknown_hold =
                                    job_unknown_count(&tx, &jkey, Some(&skey), None)?;
                                if unknown_hold > 0 {
                                    audit_tx(
                                        &tx,
                                        &AuditEvent::new(
                                            config,
                                            "step_unknown_held",
                                            &agent.name,
                                            job,
                                            "unknown",
                                            "unresolved unknown work under this \
                                             job identity recorded by a \
                                             concurrent runner; provider not \
                                             called again",
                                            0,
                                            0,
                                            None,
                                            Some(hash_short.clone()),
                                            0,
                                        ),
                                        store.audit_key.as_deref(),
                                    )?;
                                    StepGate::Unknown("unknown outcome held".to_string())
                                } else {
                                    let cancelled: i64 = tx
                                        .query_row(
                                            "SELECT COUNT(*) FROM cancelled_tasks \
                                         WHERE job_key=?1",
                                            params![jkey],
                                            |row| row.get(0),
                                        )
                                        .map_err(|e| format!("cancellation lookup failed: {e}"))?;
                                    let scopes = cap_scopes(config, agent, &jkey, &today, &tx)?;
                                    let violation = if reserve_overflow {
                                        Some(
                                            "reservation exceeds representable bounds; \
                                         provider not called"
                                                .to_string(),
                                        )
                                    } else if cancelled > 0 {
                                        Some(format!(
                                            "cancelled: task {} cancelled by the operator",
                                            job.id()
                                        ))
                                    } else {
                                        pause_reason.or_else(|| {
                                            cap_violation(&scopes, reserve_tokens, reserve_micro)
                                        })
                                    };
                                    if let Some(reason) = violation {
                                        audit_tx(
                                            &tx,
                                            &AuditEvent::new(
                                                config,
                                                if cancelled > 0 {
                                                    "task_cancelled"
                                                } else {
                                                    "budget_stop"
                                                },
                                                &agent.name,
                                                job,
                                                if cancelled > 0 {
                                                    "cancelled"
                                                } else {
                                                    "budget_exceeded"
                                                },
                                                &format!("{reason}; provider not called"),
                                                0,
                                                0,
                                                None,
                                                Some(hash_short.clone()),
                                                0,
                                            ),
                                            store.audit_key.as_deref(),
                                        )?;
                                        if cancelled > 0 {
                                            StepGate::Cancelled(reason)
                                        } else {
                                            StepGate::BudgetStop(reason)
                                        }
                                    } else {
                                        // a fresh admission
                                        // (turn 0, attempt 0 — incl.
                                        // --force-rerun) clears any stale
                                        // resume cursor/output/counts from
                                        // a previous life of this step, so
                                        // a later failure can never leave
                                        // a corrupt cursor for the next
                                        // run to resume. Later turns and
                                        // retries keep the live cursor.
                                        let fresh = turn == 0 && attempt == 0;
                                        tx.execute(
                                        if fresh {
                                            "INSERT INTO steps (step_key, job_key, task_id, agent, \
                                             status, pid, output, updated_ts, claim_runner, tool_turn_json) \
                                             VALUES (?1,?2,?3,?4,'started',?5,'',?6,?7,'') \
                                             ON CONFLICT(step_key) DO UPDATE SET status='started', \
                                             pid=?5, updated_ts=?6, claim_runner=?7, tool_turn_json='', \
                                             output='', total_tokens=0, cost_micro=NULL"
                                        } else {
                                            "INSERT INTO steps (step_key, job_key, task_id, agent, \
                                             status, pid, output, updated_ts, claim_runner) \
                                             VALUES (?1,?2,?3,?4,'started',?5,'',?6,?7) \
                                             ON CONFLICT(step_key) DO UPDATE SET status='started', \
                                             pid=?5, updated_ts=?6, claim_runner=?7"
                                        },
                                        params![
                                            skey,
                                            jkey,
                                            job.id(),
                                            agent.name,
                                            my_pid,
                                            now_unix() as i64,
                                            runner_id
                                        ],
                                    )
                                    .map_err(|e| format!("intent insert failed: {e}"))?;
                                        tx.execute(
                                            "INSERT INTO reservations (step_key, job_key, agent, \
                                         agent_identity, date, \
                                         reserved_tokens, reserved_micro, status, pid, created_ts, \
                                         lease_expires_ts) \
                                         VALUES (?1,?2,?3,?4,?5,?6,?7,'reserved',?8,?9,?10)",
                                            params![
                                                skey,
                                                jkey,
                                                agent.name,
                                                agent_identity(agent),
                                                today,
                                                reserve_tokens,
                                                reserve_micro,
                                                my_pid,
                                                now_unix() as i64,
                                                now_unix() as i64
                                                    + config.reservation_lease_secs() as i64
                                            ],
                                        )
                                        .map_err(|e| format!("reservation insert failed: {e}"))?;
                                        let reservation_id = tx.last_insert_rowid();
                                        audit_tx(
                                        &tx,
                                        &AuditEvent::new(
                                            config,
                                            "agent_started",
                                            &agent.name,
                                            job,
                                            "started",
                                            &format!(
                                                "reserved {reserve_tokens} tokens / ${:.6} worst case \
                                                 (turn {}, attempt {})",
                                                reserve_micro as f64 / 1e6,
                                                turn + 1,
                                                attempt + 1
                                            ),
                                            0,
                                            0,
                                            Some(reserve_micro),
                                            Some(hash_short.clone()),
                                            0,
                                        ),
                                        store.audit_key.as_deref(),
                                    )?;
                                        StepGate::Reserved {
                                            reservation_id,
                                            date: today,
                                        }
                                    }
                                }
                            }
                        };
                        tx.commit()
                            .map_err(|e| format!("reservation commit failed: {e}"))?;
                        gate
                    };
                    store.export_audit()?;

                    let (reservation_id, reservation_date) = match gate {
                        StepGate::Reuse(output, turns, tools) => {
                            job_turns = job_turns.max(turns);
                            job_tool_calls = job_tool_calls.max(tools);
                            report.steps_skipped += 1;
                            progress(&format!(
                                "skipped step: task {} agent {} already recorded, \
                                 provider not called again",
                                job.id(),
                                agent.name
                            ));
                            input = output;
                            break None;
                        }
                        StepGate::ReuseTurn(tool_turn_json) => {
                            let parsed: serde_json::Value =
                                match serde_json::from_str::<serde_json::Value>(&tool_turn_json) {
                                    Ok(v)
                                        if v.get("tool_calls")
                                            .map(|c| c.is_array())
                                            .unwrap_or(false) =>
                                    {
                                        v
                                    }
                                    _ => {
                                        // Corrupt cursor must never become
                                        // an empty reply or a replay
                                        // bypass: fail closed.
                                        report.jobs_blocked += 1;
                                        job_ok = false;
                                        progress(&format!(
                                            "blocked: task {} agent {} resume \
                                             cursor is corrupt; operator \
                                             reconciliation required, no \
                                             effects run",
                                            job.id(),
                                            agent.name
                                        ));
                                        break None;
                                    }
                                };
                            let content = parsed
                                .get("content")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let mut tool_calls = Vec::new();
                            if let Some(calls) = parsed.get("tool_calls").and_then(|v| v.as_array())
                            {
                                for call in calls {
                                    tool_calls.push(ToolCall {
                                        id: call
                                            .get("id")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string(),
                                        name: call
                                            .get("name")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string(),
                                        arguments: call
                                            .get("arguments")
                                            .cloned()
                                            .unwrap_or_else(|| serde_json::json!({})),
                                    });
                                }
                            }
                            // Restore the full transcript and loop
                            // counts from the cursor:
                            // earlier turns stay in context and the
                            // loop bounds do not reset per run.
                            if let Some(snapshot) = parsed.get("messages") {
                                let restored = messages_from_json(snapshot);
                                if !restored.is_empty() {
                                    messages = restored;
                                }
                            }
                            if let Some(results) = parsed.get("results").and_then(|v| v.as_object())
                            {
                                for (id, text) in results {
                                    if let Some(text) = text.as_str() {
                                        resumed_results.insert(id.clone(), text.to_string());
                                    }
                                }
                            }
                            if let Some(used) = parsed.get("turns_used").and_then(|v| v.as_u64()) {
                                job_turns = job_turns.max(used);
                                turn = turn.max(used);
                            }
                            if let Some(used) =
                                parsed.get("tool_calls_used").and_then(|v| v.as_u64())
                            {
                                job_tool_calls = job_tool_calls.max(used);
                            }
                            progress(&format!(
                                "resumed: task {} agent {} settled tool-call turn \
                                 restored from cursor, provider not called again",
                                job.id(),
                                agent.name
                            ));
                            break Some(Reply {
                                content,
                                prompt_tokens: 0,
                                completion_tokens: 0,
                                total_tokens: 0,
                                cached_tokens: 0,
                                reasoning_tokens: 0,
                                tool_calls,
                                usage_reported: true,
                            });
                        }
                        StepGate::Blocked(ref reason) | StepGate::Unknown(ref reason) => {
                            if matches!(gate, StepGate::Unknown(_)) {
                                report.jobs_unknown += 1;
                            } else {
                                report.jobs_blocked += 1;
                            }
                            progress(&format!(
                                "blocked: task {} agent {}: {reason}; provider not called",
                                job.id(),
                                agent.name
                            ));
                            job_ok = false;
                            break None;
                        }
                        StepGate::BudgetStop(reason) => {
                            report.budget_exceeded = true;
                            halted = true;
                            job_ok = false;
                            progress(&format!("budget stop: {reason}; stopping"));
                            break None;
                        }
                        StepGate::Cancelled(reason) => {
                            report.jobs_cancelled += 1;
                            job_ok = false;
                            progress(&format!("{reason}; provider not called"));
                            break None;
                        }
                        StepGate::Reserved {
                            reservation_id,
                            date,
                        } => (reservation_id, date),
                    };

                    // call_started commits BEFORE any provider bytes.
                    {
                        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                        let cancelled_now: i64 = tx
                            .query_row(
                                "SELECT COUNT(*) FROM cancelled_tasks WHERE job_key=?1",
                                params![jkey],
                                |row| row.get(0),
                            )
                            .map_err(|e| format!("cancellation lookup failed: {e}"))?;
                        // A concurrent runner's unknown hold for
                        // this job — reservation, tool intent, or
                        // step — recorded after admission, still
                        // blocks provider bytes (atomicity).
                        let other_unknown =
                            job_unknown_count(&tx, &jkey, Some(&skey), Some(reservation_id))?;
                        if cancelled_now > 0 || other_unknown > 0 {
                            tx.execute(
                                "UPDATE reservations SET status='released', settled_ts=?1 \
                                 WHERE id=?2 AND step_key=?3 AND job_key=?4",
                                params![now_unix() as i64, reservation_id, skey, jkey],
                            )
                            .map_err(|e| format!("reservation release failed: {e}"))?;
                            audit_tx(
                                &tx,
                                &AuditEvent::new(
                                    config,
                                    "reservation_released",
                                    &agent.name,
                                    job,
                                    "released",
                                    &format!(
                                        "reservation {reservation_id} released before \
                                         call_started (cancelled or unknown hold); \
                                         no provider bytes sent"
                                    ),
                                    0,
                                    0,
                                    Some(reserve_micro),
                                    Some(hash_short.clone()),
                                    0,
                                ),
                                store.audit_key.as_deref(),
                            )?;
                            tx.commit()
                                .map_err(|e| format!("cancel commit failed: {e}"))?;
                            store.export_audit()?;
                            if cancelled_now > 0 {
                                report.jobs_cancelled += 1;
                                progress(&format!(
                                    "cancelled: task {} cancelled before provider \
                                     bytes; reservation released, no call made",
                                    job.id()
                                ));
                            } else {
                                report.jobs_unknown += 1;
                                progress(&format!(
                                    "held: task {} has unresolved unknown work \
                                     from a concurrent runner; provider not \
                                     called, reservation released",
                                    job.id()
                                ));
                            }
                            job_ok = false;
                            break None;
                        }
                        let changed = tx
                            .execute(
                                "UPDATE reservations SET status='call_started', \
                                 call_started_ts=?1 WHERE id=?2 AND status='reserved' \
                                 AND step_key=?3 AND job_key=?4",
                                params![now_unix() as i64, reservation_id, skey, jkey],
                            )
                            .map_err(|e| format!("call_started update failed: {e}"))?;
                        if changed != 1 {
                            return Err(format!(
                                "call_started update affected {changed} rows for \
                                 reservation {reservation_id}; refusing to call \
                                 the provider without a recorded call_started"
                            ));
                        }
                        audit_tx(
                            &tx,
                            &AuditEvent::new(
                                config,
                                "call_started",
                                &agent.name,
                                job,
                                "call_started",
                                &format!(
                                    "reservation {reservation_id} call_started committed \
                                     before provider bytes"
                                ),
                                0,
                                0,
                                Some(reserve_micro),
                                Some(hash_short.clone()),
                                0,
                            ),
                            store.audit_key.as_deref(),
                        )?;
                        tx.commit()
                            .map_err(|e| format!("call_started commit failed: {e}"))?;
                    }
                    store.export_audit()?;
                    // Last admission check immediately before
                    // provider bytes (M19/H15).
                    let fence_active = store.check_restore_fence().is_err();
                    if fence_active || store.is_cancelled(job.id(), &jkey)? {
                        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                        tx.execute(
                            "UPDATE reservations SET status='released', settled_ts=?1 \
                             WHERE id=?2 AND status='call_started' \
                             AND step_key=?3 AND job_key=?4",
                            params![now_unix() as i64, reservation_id, skey, jkey],
                        )
                        .map_err(|e| format!("reservation release failed: {e}"))?;
                        audit_tx(
                            &tx,
                            &AuditEvent::new(
                                config,
                                "reservation_released",
                                &agent.name,
                                job,
                                "released",
                                &format!(
                                    "reservation {reservation_id} released after \
                                     call_started but before provider bytes \
                                     (cancelled or restore fence); no call made"
                                ),
                                0,
                                0,
                                Some(reserve_micro),
                                Some(hash_short.clone()),
                                0,
                            ),
                            store.audit_key.as_deref(),
                        )?;
                        tx.commit()
                            .map_err(|e| format!("cancel commit failed: {e}"))?;
                        store.export_audit()?;
                        if fence_active {
                            report.jobs_blocked += 1;
                        } else {
                            report.jobs_cancelled += 1;
                        }
                        job_ok = false;
                        progress(&format!(
                            "{}: task {} stopped before provider bytes; \
                             no call made",
                            if fence_active { "blocked" } else { "cancelled" },
                            job.id()
                        ));
                        break None;
                    }
                    check_runner(
                        &store.conn,
                        store.runner_token.as_ref().ok_or("missing runner token")?,
                    )?;
                    ensure_step_owned(&store.conn, &skey, &runner_id)?;
                    job_turns += 1;

                    let started = Instant::now();
                    let outcome = call_agent_messages_with_config(
                        config,
                        agent,
                        &messages,
                        per_task_limit,
                        config.timeout(),
                        Some(&format!("{skey}:{turn}:{attempt}")),
                    );
                    let duration_ms = started.elapsed().as_millis() as u64;

                    match outcome {
                        Ok(reply) => {
                            let (settled_tokens, settled_micro, estimated) = if reply.usage_reported
                            {
                                let micro = match pricing {
                                    Some(p) => p.settle_micro(
                                        reply.prompt_tokens as i64,
                                        reply.cached_tokens as i64,
                                        reply.completion_tokens as i64,
                                        reply.reasoning_tokens as i64,
                                        agent.reasoning_included(),
                                    ),
                                    None => agent
                                        .price_micro_per_1k()
                                        .map(|p| cost_micro(p, reply.total_tokens as i64))
                                        .unwrap_or(0),
                                };
                                (reply.total_tokens as i64, micro, false)
                            } else {
                                (reserve_tokens, reserve_micro, true)
                            };
                            report.total_tokens =
                                report.total_tokens.saturating_add(settled_tokens as u64);
                            report.total_cost_micro =
                                report.total_cost_micro.saturating_add(settled_micro);
                            job_tokens = job_tokens.saturating_add(settled_tokens);
                            job_micro = job_micro.saturating_add(settled_micro);
                            let is_final = reply.tool_calls.is_empty();
                            let over_reason = {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                ensure_step_owned(&tx, &skey, &runner_id)?;
                                let changed = tx
                                    .execute(
                                        "UPDATE reservations SET status='settled', \
                                         settled_tokens=?1, settled_micro=?2, \
                                         estimated=?3, settled_ts=?4 WHERE id=?5 \
                                         AND step_key=?6 AND job_key=?7 AND status='call_started'",
                                        params![
                                            settled_tokens,
                                            settled_micro,
                                            estimated as i64,
                                            now_unix() as i64,
                                            reservation_id,
                                            skey,
                                            jkey
                                        ],
                                    )
                                    .map_err(|e| format!("settlement update failed: {e}"))?;
                                if changed != 1 {
                                    return Err(format!(
                                        "settlement update affected {changed} rows \
                                         for reservation {reservation_id}; ledger \
                                         inconsistency, halting"
                                    ));
                                }
                                if !is_final {
                                    // Persist the settled tool-call turn
                                    // as a resume cursor in the same
                                    // transaction as settlement.
                                    let tool_turn_json = serde_json::json!({
                                        "messages": messages_to_json(&messages),
                                        "results": {},
                                        "turns_used": job_turns,
                                        "tool_calls_used": job_tool_calls,
                                        "content": reply.content,
                                        "tool_calls": reply.tool_calls.iter().map(|c| {
                                            serde_json::json!({
                                                "id": c.id,
                                                "name": c.name,
                                                "arguments": c.arguments,
                                            })
                                        }).collect::<Vec<_>>(),
                                    })
                                    .to_string();
                                    let changed = tx.execute(
                                        "UPDATE steps SET tool_turn_json=?1, updated_ts=?2 \
                                         WHERE step_key=?3 AND claim_runner=?4 AND status='started'",
                                        params![tool_turn_json, now_unix() as i64, skey, runner_id],
                                    )
                                    .map_err(|e| format!("tool turn cursor update failed: {e}"))?;
                                    if changed != 1 {
                                        return Err(
                                            "runner fenced: lost step while saving turn".into()
                                        );
                                    }
                                }
                                if is_final {
                                    let changed = tx.execute(
                                        "UPDATE steps SET status='completed', output=?1, \
                                         tool_turn_json=?6, \
                                         total_tokens=?2, cost_micro=?3, updated_ts=?4 \
                                         WHERE step_key=?5 AND claim_runner=?7 AND status='started'",
                                        params![
                                            reply.content,
                                            settled_tokens,
                                            settled_micro,
                                            now_unix() as i64,
                                            skey,
                                            serde_json::json!({"turns_used": job_turns,
                                                "tool_calls_used": job_tool_calls})
                                            .to_string(),
                                            runner_id
                                        ],
                                    )
                                    .map_err(|e| format!("step completion update failed: {e}"))?;
                                    if changed != 1 {
                                        return Err(
                                            "runner fenced: lost step while completing".into()
                                        );
                                    }
                                }
                                let scopes =
                                    cap_scopes(config, agent, &jkey, &reservation_date, &tx)?;
                                let mut over = cap_violation(&scopes, 0, 0);
                                if reply.usage_reported
                                    && reply.completion_tokens > per_task_limit
                                    && over.is_none()
                                {
                                    over = Some(format!(
                                        "per-task output token limit exceeded by provider \
                                         report ({}/{per_task_limit})",
                                        reply.completion_tokens
                                    ));
                                }
                                // Reasoning overrun is itself a budget
                                // stop, not only aggregate caps (H2).
                                if reply.usage_reported
                                    && reply.reasoning_tokens > per_task_limit
                                    && over.is_none()
                                {
                                    over = Some(format!(
                                        "reasoning token limit exceeded by provider \
                                         report ({}/{per_task_limit})",
                                        reply.reasoning_tokens
                                    ));
                                }
                                if reply.usage_reported
                                    && (settled_tokens > reserve_tokens
                                        || settled_micro > reserve_micro)
                                    && over.is_none()
                                {
                                    over = Some(format!(
                                        "provider report exceeds the reserved worst \
                                         case ({settled_tokens}/{reserve_tokens} tokens, \
                                         ${:.6}/${:.6}); recorded and halted",
                                        settled_micro as f64 / 1e6,
                                        reserve_micro as f64 / 1e6
                                    ));
                                }
                                let (event, status, result) = match &over {
                                    Some(reason) => (
                                        "budget_stop",
                                        "budget_exceeded",
                                        format!("{reason}; result recorded"),
                                    ),
                                    None => (
                                        "agent_finished",
                                        "completed",
                                        if estimated {
                                            "completed [usage not reported; settled at \
                                             reserved worst case, estimated]"
                                                .to_string()
                                        } else {
                                            format!(
                                                "completed turn {} ({} tool call(s))",
                                                turn + 1,
                                                reply.tool_calls.len()
                                            )
                                        },
                                    ),
                                };
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        event,
                                        &agent.name,
                                        job,
                                        status,
                                        &result,
                                        reply.prompt_tokens,
                                        reply.completion_tokens,
                                        Some(settled_micro),
                                        Some(hash_short.clone()),
                                        duration_ms,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                tx.commit()
                                    .map_err(|e| format!("settlement commit failed: {e}"))?;
                                over
                            };
                            store.export_audit()?;
                            if let Some(reason) = over_reason {
                                report.budget_exceeded = true;
                                halted = true;
                                job_ok = false;
                                progress(&format!(
                                    "budget stop: task {} at agent {}: {reason}; stopping",
                                    job.id(),
                                    agent.name
                                ));
                                break None;
                            }
                            progress(&format!(
                                "done: task {} agent {} turn {} ({} tokens, ${:.6})",
                                job.id(),
                                agent.name,
                                turn + 1,
                                settled_tokens,
                                settled_micro as f64 / 1e6
                            ));
                            break Some(reply);
                        }
                        Err(ProviderError::Retryable(message, retry_after)) => {
                            {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                ensure_step_owned(&tx, &skey, &runner_id)?;
                                let changed = tx
                                    .execute(
                                        "UPDATE reservations SET status='released', settled_ts=?1 \
                                     WHERE id=?2 AND status='call_started'",
                                        params![now_unix() as i64, reservation_id],
                                    )
                                    .map_err(|e| format!("reservation release failed: {e}"))?;
                                if changed != 1 {
                                    return Err(
                                        "runner fenced: reservation changed before retry".into()
                                    );
                                }
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        "provider_retry",
                                        &agent.name,
                                        job,
                                        "retryable",
                                        &format!(
                                            "{message}; provably not charged, reservation \
                                             released (attempt {})",
                                            attempt + 1
                                        ),
                                        0,
                                        0,
                                        None,
                                        Some(hash_short.clone()),
                                        duration_ms,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                tx.commit()
                                    .map_err(|e| format!("retry commit failed: {e}"))?;
                            }
                            store.export_audit()?;
                            if job_turns >= config.max_steps(Some(agent)) {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                transition_owned_step(&tx, &skey, &runner_id, "parked")?;
                                tx.commit()
                                    .map_err(|e| format!("step park commit failed: {e}"))?;
                                report.jobs_failed += 1;
                                job_ok = false;
                                progress(&format!(
                                    "bound hit: task {} exceeded max_steps {}; \
                                     parked, retry not admitted",
                                    job.id(),
                                    config.max_steps(Some(agent))
                                ));
                                break None;
                            }
                            if attempt < config.max_provider_retries() {
                                attempt += 1;
                                let wait = retry_after
                                    .unwrap_or(Duration::from_millis(200))
                                    .min(Duration::from_secs(30));
                                progress(&format!(
                                    "retry: task {} agent {}: {}; retrying with a fresh \
                                     reservation after {:?}",
                                    job.id(),
                                    agent.name,
                                    summarize(&message, 120),
                                    wait
                                ));
                                std::thread::sleep(wait);
                                if store.is_cancelled(job.id(), &jkey)? {
                                    report.jobs_cancelled += 1;
                                    job_ok = false;
                                    progress(&format!(
                                        "cancelled: task {} cancelled during retry wait; \
                                         no new provider attempt",
                                        job.id()
                                    ));
                                    break None;
                                }
                                continue;
                            }
                            {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                transition_owned_step(&tx, &skey, &runner_id, "failed")?;
                                // Definitive failure closes the
                                // continuing-approval intent (A2):
                                // a re-run needs a fresh approval.
                                tx.execute(
                                    "UPDATE task_intents SET status='failed' \
                                     WHERE job_key=?1 AND status='started'",
                                    params![jkey],
                                )
                                .map_err(|e| format!("task intent close failed: {e}"))?;
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        "task_failed",
                                        &agent.name,
                                        job,
                                        "failed",
                                        &format!("{message}; retries exhausted"),
                                        0,
                                        0,
                                        None,
                                        Some(hash_short.clone()),
                                        duration_ms,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                tx.commit()
                                    .map_err(|e| format!("failure commit failed: {e}"))?;
                            }
                            store.export_audit()?;
                            report.jobs_failed += 1;
                            job_ok = false;
                            progress(&format!(
                                "failed: task {} at agent {}: {}",
                                job.id(),
                                agent.name,
                                summarize(&message, 160)
                            ));
                            break None;
                        }
                        Err(ProviderError::Failed(message)) => {
                            {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                ensure_step_owned(&tx, &skey, &runner_id)?;
                                let changed = tx
                                    .execute(
                                        "UPDATE reservations SET status='released', settled_ts=?1 \
                                     WHERE id=?2 AND status='call_started'",
                                        params![now_unix() as i64, reservation_id],
                                    )
                                    .map_err(|e| format!("reservation release failed: {e}"))?;
                                if changed != 1 {
                                    return Err(
                                        "runner fenced: reservation changed before failure".into(),
                                    );
                                }
                                transition_owned_step(&tx, &skey, &runner_id, "failed")?;
                                // Definitive failure closes the
                                // continuing-approval intent (A2):
                                // a re-run needs a fresh approval.
                                tx.execute(
                                    "UPDATE task_intents SET status='failed' \
                                     WHERE job_key=?1 AND status='started'",
                                    params![jkey],
                                )
                                .map_err(|e| format!("task intent close failed: {e}"))?;
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        "task_failed",
                                        &agent.name,
                                        job,
                                        "failed",
                                        &message,
                                        0,
                                        0,
                                        None,
                                        Some(hash_short.clone()),
                                        duration_ms,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                tx.commit()
                                    .map_err(|e| format!("failure commit failed: {e}"))?;
                            }
                            store.export_audit()?;
                            report.jobs_failed += 1;
                            job_ok = false;
                            progress(&format!(
                                "failed: task {} at agent {}: {}",
                                job.id(),
                                agent.name,
                                summarize(&message, 160)
                            ));
                            break None;
                        }
                        Err(ProviderError::Unknown(message)) => {
                            {
                                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                ensure_step_owned(&tx, &skey, &runner_id)?;
                                let changed = tx.execute(
                                    "UPDATE reservations SET status='unknown' WHERE id=?1 AND status='call_started'",
                                    params![reservation_id],
                                )
                                .map_err(|e| format!("reservation unknown update failed: {e}"))?;
                                if changed != 1 {
                                    return Err(
                                        "runner fenced: reservation changed before unknown".into(),
                                    );
                                }
                                transition_owned_step(&tx, &skey, &runner_id, "unknown")?;
                                audit_tx(
                                    &tx,
                                    &AuditEvent::new(
                                        config,
                                        "provider_unknown",
                                        &agent.name,
                                        job,
                                        "unknown",
                                        &format!(
                                            "{message}; reservation {reservation_id} held as \
                                             unknown ({reserve_tokens} tokens / ${:.6}), \
                                             not auto-retried; resolve with \
                                             `kancil budget resolve {reservation_id} \
                                             --charged <usd>|--not-charged --reason \"...\"`",
                                            reserve_micro as f64 / 1e6
                                        ),
                                        0,
                                        0,
                                        Some(reserve_micro),
                                        Some(hash_short.clone()),
                                        duration_ms,
                                    ),
                                    store.audit_key.as_deref(),
                                )?;
                                tx.commit()
                                    .map_err(|e| format!("unknown commit failed: {e}"))?;
                            }
                            store.export_audit()?;
                            report.jobs_unknown += 1;
                            job_ok = false;
                            progress(&format!(
                                "unknown: task {} at agent {}: {}; reservation {reservation_id} \
                                 held, see `kancil status`",
                                job.id(),
                                agent.name,
                                summarize(&message, 160)
                            ));
                            break None;
                        }
                    }
                };

                let reply = match reply {
                    Some(reply) => reply,
                    None => break,
                };
                turn += 1;
                if reply.tool_calls.is_empty() {
                    report.steps_completed += 1;
                    input = reply.content;
                    break;
                }
                // Tool calls: bounded, policy-checked, intent-journaled.
                let new_tool_calls = reply
                    .tool_calls
                    .iter()
                    .filter(|call| !resumed_results.contains_key(&call.id))
                    .count() as u64;
                if job_tool_calls + new_tool_calls > config.max_tool_calls(Some(agent)) {
                    store.audit(&AuditEvent::new(
                        config,
                        "bound_hit",
                        &agent.name,
                        job,
                        "awaiting_operator",
                        &format!(
                            "max_tool_calls {} exceeded; task parked",
                            config.max_tool_calls(Some(agent))
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.clone()),
                        0,
                    ))?;
                    let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                    transition_owned_step(&tx, &skey, &runner_id, "parked")?;
                    tx.commit()
                        .map_err(|e| format!("step park commit failed: {e}"))?;
                    report.jobs_failed += 1;
                    job_ok = false;
                    progress(&format!(
                        "bound hit: task {} exceeded max_tool_calls {}; parked",
                        job.id(),
                        config.max_tool_calls(Some(agent))
                    ));
                    break;
                }
                let mut assistant = ChatMessage::new("assistant", &reply.content);
                assistant.tool_calls = reply.tool_calls.clone();
                messages.push(assistant);
                let jail_ref = match &jail {
                    Some(j) => j,
                    None => {
                        // Agent requested tools but none are configured:
                        // deny each call in-band, audit-logged.
                        for call in &reply.tool_calls {
                            job_tool_calls += 1;
                            store.audit(&AuditEvent::new(
                                config,
                                "tool_denied",
                                &agent.name,
                                job,
                                "denied",
                                &format!(
                                    "{} refused: no tools configured for this team",
                                    call.name
                                ),
                                0,
                                0,
                                None,
                                None,
                                0,
                            ))?;
                            messages.push(ChatMessage::tool_result(
                                &call.id,
                                "error: no tools are configured for this agent",
                            ));
                        }
                        continue;
                    }
                };
                // Split-secret across calls: halves in separate tool
                // calls reconstruct by concatenation; refuse the batch.
                {
                    let joined: String = reply
                        .tool_calls
                        .iter()
                        .map(|c| c.arguments.to_string())
                        .collect();
                    let secrets = configured_secrets(config, store.audit_key.as_deref());
                    if secrets
                        .iter()
                        .any(|secret| text_contains_secret_forms(&joined, secret))
                    {
                        for call in &reply.tool_calls {
                            job_tool_calls += 1;
                            messages.push(ChatMessage::tool_result(
                                &call.id,
                                "error: tool calls echo a configured credential; refused",
                            ));
                        }
                        continue;
                    }
                }
                let mut approval_pending = false;
                for call in &reply.tool_calls {
                    if store.is_cancelled(job.id(), &jkey)? {
                        report.jobs_cancelled += 1;
                        job_ok = false;
                        approval_pending = true; // stop the step either way
                        progress(&format!(
                            "cancelled: task {} cancelled; no new tool effects",
                            job.id()
                        ));
                        break;
                    }
                    if let Some(stored) = resumed_results.remove(&call.id) {
                        // Already executed before the park/crash and
                        // already counted then: feed the stored
                        // result once, do not re-run or re-count it
                        // (rounds 9-10; removing it also stops a
                        // later turn reusing the call id from
                        // receiving this stale result).
                        messages.push(ChatMessage::tool_result(&call.id, &stored));
                        continue;
                    }
                    if config.is_dangerous(job.prompt(), job.flagged_dangerous())
                        && !options.approve_dangerous
                        && !task_approval_live(&store, &fingerprint, &jkey)?
                    {
                        report.jobs_denied += 1;
                        job_ok = false;
                        approval_pending = true;
                        progress(&format!(
                            "denied: task {} approval expired during the run;                              no tool effect admitted, fresh approval required",
                            job.id()
                        ));
                        break;
                    }
                    job_tool_calls += 1;
                    match execute_tool(
                        &mut store, config, jail_ref, job, &jkey, &skey, agent, call, options,
                        approver, progress,
                    )? {
                        ToolOutcome::Result(text) => {
                            report.tool_calls_executed += 1;
                            // Persist the result into the cursor
                            // immediately, so a park/crash on a
                            // later call in this turn resumes with
                            // this result instead of re-executing.
                            {
                                let current: Option<String> = store
                                    .conn
                                    .query_row(
                                        "SELECT tool_turn_json FROM steps WHERE step_key=?1",
                                        params![skey],
                                        |row| row.get(0),
                                    )
                                    .optional()
                                    .map_err(|e| format!("cursor lookup failed: {e}"))?;
                                if let Some(current) = current {
                                    if !current.is_empty() {
                                        let mut cursor: serde_json::Value =
                                            serde_json::from_str(&current)
                                                .unwrap_or_else(|_| serde_json::json!({}));
                                        if cursor.get("results").is_none() {
                                            cursor["results"] = serde_json::json!({});
                                        }
                                        cursor["results"][&call.id] = serde_json::json!(text);
                                        cursor["tool_calls_used"] =
                                            serde_json::json!(job_tool_calls);
                                        let tx =
                                            begin_runner_tx(&mut store.conn, &store.runner_token)?;
                                        let changed = tx.execute(
                                            "UPDATE steps SET tool_turn_json=?1, \
                                                 updated_ts=?2 WHERE step_key=?3 AND claim_runner=?4 AND status='started'",
                                            params![cursor.to_string(), now_unix() as i64, skey, runner_id],
                                        )
                                        .map_err(|e| format!("cursor result update failed: {e}"))?;
                                        if changed != 1 {
                                            return Err(
                                                "runner fenced: lost step while saving result"
                                                    .into(),
                                            );
                                        }
                                        tx.commit().map_err(|e| {
                                            format!("cursor result commit failed: {e}")
                                        })?;
                                    }
                                }
                            }
                            messages.push(ChatMessage::tool_result(&call.id, &text));
                        }
                        ToolOutcome::Cancelled => {
                            report.jobs_cancelled += 1;
                            job_ok = false;
                            approval_pending = true;
                            progress(&format!(
                                "cancelled: task {} cancelled; no new tool effects",
                                job.id()
                            ));
                            break;
                        }
                        ToolOutcome::UnknownMutation(reason) => {
                            // Park the whole job: the model never
                            // gets a retryable tool error for an
                            // uncertain mutation (S3).
                            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                            transition_owned_step(&tx, &skey, &runner_id, "unknown")?;
                            tx.commit()
                                .map_err(|e| format!("step park commit failed: {e}"))?;
                            store.export_audit()?;
                            report.jobs_unknown += 1;
                            job_ok = false;
                            approval_pending = true;
                            progress(&format!("unknown: task {} parked: {reason}", job.id()));
                            break;
                        }
                        ToolOutcome::ApprovalPending(approval_id) => {
                            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                            transition_owned_step(&tx, &skey, &runner_id, "awaiting_approval")?;
                            tx.commit()
                                .map_err(|e| format!("step park commit failed: {e}"))?;
                            store.export_audit()?;
                            report.jobs_denied += 1;
                            job_ok = false;
                            approval_pending = true;
                            progress(&format!(
                                "awaiting approval: task {} parked at approval \
                                 {approval_id}; approve it, then re-run the task",
                                job.id()
                            ));
                            break;
                        }
                    }
                }
                if approval_pending || !job_ok {
                    break;
                }
            }
        }

        if job_ok {
            {
                let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
                tx.execute(
                    "INSERT INTO tasks (job_key, task_id, team, status, finished_ts, \
                     total_tokens, cost_micro, result_summary) \
                     VALUES (?1,?2,?3,'completed',?4,?5,?6,?7) \
                     ON CONFLICT(job_key) DO UPDATE SET finished_ts=?4, \
                     total_tokens=?5, cost_micro=?6, result_summary=?7",
                    params![
                        jkey,
                        job.id(),
                        config.team.name,
                        now_unix() as i64,
                        job_tokens,
                        job_micro,
                        summarize(&input, 200)
                    ],
                )
                .map_err(|e| format!("task completion insert failed: {e}"))?;
                tx.execute("DELETE FROM active_jobs WHERE job_key=?1", params![jkey])
                    .map_err(|e| format!("active job clear failed: {e}"))?;
                tx.execute(
                    "UPDATE task_intents SET status='completed' WHERE job_key=?1",
                    params![jkey],
                )
                .map_err(|e| format!("task intent completion failed: {e}"))?;
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "task_finished",
                        "-",
                        job,
                        "finished",
                        &format!("[{job_tokens} tokens, ${:.6}]", job_micro as f64 / 1e6),
                        0,
                        0,
                        Some(job_micro),
                        Some(hash_short.clone()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                tx.commit()
                    .map_err(|e| format!("task completion commit failed: {e}"))?;
            }
            store.export_audit()?;
            report.jobs_completed += 1;
            report.outputs.push((job.id().to_string(), input));
        }
    }
    Ok(report)
}

/// Dangerous-task gate. Returns true only when this exact action hash has
/// a valid single-use approval (recorded, interactive, or operator
/// pre-approval for the run). Otherwise records a pending approval for
/// the operator CLI and returns false.
/// Live dangerous-task approval for this exact action, rechecked at
/// every admission point (provider turn, tool effect): an approval
/// consumed at the gate authorizes nothing after its TTL passes,
/// even inside one long run.
fn task_approval_live(store: &Store, fingerprint: &str, jkey: &str) -> Result<bool, String> {
    store
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM task_intents ti              JOIN approvals a ON a.id=ti.approval_id              WHERE ti.action_hash=?1 AND ti.job_key=?2 AND ti.status='started'                AND a.expires_ts > ?3)",
            params![fingerprint, jkey, effective_now(&store.conn)],
            |r| r.get(0),
        )
        .map_err(|e| format!("task approval liveness lookup failed: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn approve_dangerous(
    store: &mut Store,
    config: &Config,
    job: &Job,
    jkey: &str,
    ekey: &str,
    hash_short: &str,
    steps: &[&Agent],
    options: &RunOptions,
    approver: &dyn Fn(&ApprovalRequest) -> bool,
    progress: &mut dyn FnMut(&str),
) -> Result<bool, String> {
    if options.approve_dangerous {
        store.audit(&AuditEvent::new(
            config,
            "approval_granted",
            "-",
            job,
            "approved",
            "operator pre-approved dangerous tasks for this run (--approve-dangerous)",
            0,
            0,
            None,
            Some(hash_short.to_string()),
            0,
        ))?;
        return Ok(true);
    }
    // Continuation of an already-authorized task intent, not
    // re-use of an approval — but only inside the original
    // approval's TTL: a started intent whose
    // approval has expired authorizes nothing; it is closed and
    // a fresh approval is requested below. Completion, definitive
    // failure, and restore also close this capability.
    let continuing: bool = store
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM task_intents ti \
         JOIN approvals a ON a.id=ti.approval_id \
         WHERE ti.action_hash=?1 AND ti.job_key=?2 AND ti.status='started' \
           AND a.expires_ts > ?3)",
            params![jkey, ekey, effective_now(&store.conn)],
            |r| r.get(0),
        )
        .map_err(|e| format!("task intent lookup failed: {e}"))?;
    if continuing {
        return Ok(true);
    }
    {
        // Close any expired continuation intent so it can never be
        // revived by a later approval row reusing the hash.
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        let closed = tx
            .execute(
                "UPDATE task_intents SET status='expired' \
             WHERE action_hash=?1 AND job_key=?2 AND status='started' \
               AND NOT EXISTS (SELECT 1 FROM approvals a \
                               WHERE a.id=task_intents.approval_id \
                                 AND a.expires_ts > ?3)",
                params![jkey, ekey, effective_now(&tx)],
            )
            .map_err(|e| format!("task intent expiry failed: {e}"))?;
        if closed > 0 {
            audit_tx(&tx, &AuditEvent::new(config, "approval_expired", "-", job,
                "expired",
                "continuing task approval passed its TTL; intent closed, fresh approval required",
                0, 0, None, Some(hash_short.to_string()), 0),
                store.audit_key.as_deref())?;
        }
        tx.commit()
            .map_err(|e| format!("task intent expiry commit failed: {e}"))?;
    }
    store.export_audit()?;
    let consumed = {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        bump_clock_high_water(&tx);
        let now = effective_now(&tx);
        let approved_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM approvals WHERE action_hash=?1 AND status='approved' \
                 AND expires_ts > ?2 ORDER BY id DESC LIMIT 1",
                params![jkey, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("approval lookup failed: {e}"))?;
        let mut consumed = false;
        if let Some(id) = approved_id {
            let changed = tx
                .execute(
                    "UPDATE approvals SET status='used', consumed_by_uid=?2 \
                     WHERE id=?3 AND status='approved' AND expires_ts > ?1",
                    params![now, current_uid() as i64, id],
                )
                .map_err(|e| format!("approval consume failed: {e}"))?;
            if changed == 1 {
                // Atomically with consumption (S4): the job is
                // discoverable for cancellation from this instant,
                // before any step row exists.
                insert_active_job(&tx, ekey, job.id())?;
                task_approval_intent(&tx, jkey, ekey, id)?;
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "approval_granted",
                        "-",
                        job,
                        "approved",
                        &format!("consumed single-use approval {id} for this exact action"),
                        0,
                        0,
                        None,
                        Some(hash_short.to_string()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                consumed = true;
            }
        }
        tx.commit()
            .map_err(|e| format!("approval commit failed: {e}"))?;
        consumed
    };
    store.export_audit()?;
    if consumed {
        return Ok(true);
    }
    let approval_id = {
        let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
        bump_clock_high_water(&tx);
        let now = effective_now(&tx);
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM approvals WHERE action_hash=?1 AND status='pending' \
                 AND expires_ts > ?2 ORDER BY id DESC LIMIT 1",
                params![jkey, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("pending approval lookup failed: {e}"))?;
        let id = match existing {
            Some(id) => {
                // Backfill the execution identity on a legacy
                // pending row so cancellation targets exactly.
                let _ = tx.execute(
                    "UPDATE approvals SET action_json=?1 \
                     WHERE id=?2 AND (action_json='' OR action_json IS NULL)",
                    params![serde_json::json!({ "execution_key": ekey }).to_string(), id],
                );
                id
            }
            None => {
                tx.execute(
                    "INSERT INTO approvals (action_hash, task_id, team, prompt, agents, \
                     status, created_ts, expires_ts, kind, action_json) \
                     VALUES (?1,?2,?3,?4,?5,'pending',?6,?7,'task',?8)",
                    params![
                        jkey,
                        job.id(),
                        config.team.name,
                        job.prompt(),
                        steps
                            .iter()
                            .map(|a| a.name.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                        now,
                        now + config.approval_ttl_secs() as i64,
                        // Exact execution identity for cancellation
                        // (S4): assigned jobs must not be mistaken
                        // for pipeline jobs.
                        serde_json::json!({ "execution_key": ekey }).to_string()
                    ],
                )
                .map_err(|e| format!("approval insert failed: {e}"))?;
                let id = tx.last_insert_rowid();
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "approval_pending",
                        "-",
                        job,
                        "pending",
                        &format!(
                            "dangerous task awaiting operator approval {id} \
                             (expires in {}s)",
                            config.approval_ttl_secs()
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.to_string()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                id
            }
        };
        tx.commit()
            .map_err(|e| format!("approval commit failed: {e}"))?;
        id
    };
    store.export_audit()?;
    if !options.non_interactive && std::io::stdin().is_terminal() {
        let yes = approver(&ApprovalRequest {
            task_id: job.id(),
            prompt: job.prompt(),
            action_hash_short: hash_short,
            agents: steps.iter().map(|a| a.name.as_str()).collect(),
            approval_id,
        });
        if yes && !store.is_cancelled(job.id(), ekey)? {
            // Atomically consume only a still-pending, unexpired
            // approval: expiry or a concurrent rejection while the
            // prompt was open must deny, never proceed.
            let tx = begin_runner_tx(&mut store.conn, &store.runner_token)?;
            let changed = tx
                .execute(
                    "UPDATE approvals SET status='used', decided_ts=?1, \
                     operator_uid=?2, consumed_by_uid=?2 \
                     WHERE id=?3 AND status='pending' AND expires_ts > ?1",
                    params![effective_now(&tx), current_uid() as i64, approval_id],
                )
                .map_err(|e| format!("approval consume failed: {e}"))?;
            if changed != 1 {
                tx.commit()
                    .map_err(|e| format!("approval commit failed: {e}"))?;
                store.export_audit()?;
                progress(&format!(
                    "denied: approval {approval_id} expired or was decided \
                     concurrently while prompting; expiry/concurrent decision means deny"
                ));
            } else {
                insert_active_job(&tx, ekey, job.id())?;
                task_approval_intent(&tx, jkey, ekey, approval_id)?;
                audit_tx(
                    &tx,
                    &AuditEvent::new(
                        config,
                        "approval_granted",
                        "-",
                        job,
                        "approved",
                        &format!(
                            "human approved this exact action interactively \
                         (approval {approval_id}, single-use)"
                        ),
                        0,
                        0,
                        None,
                        Some(hash_short.to_string()),
                        0,
                    ),
                    store.audit_key.as_deref(),
                )?;
                tx.commit()
                    .map_err(|e| format!("approval commit failed: {e}"))?;
                store.export_audit()?;
                return Ok(true);
            }
        }
    }
    store.audit(&AuditEvent::new(
        config,
        "approval_denied",
        "-",
        job,
        "denied",
        &format!(
            "dangerous task denied: no valid approval for this exact action; \
             pending approval {approval_id} awaits `kancil approve {approval_id}`"
        ),
        0,
        0,
        None,
        Some(hash_short.to_string()),
        0,
    ))?;
    progress(&format!(
        "denied: task {} (action {hash_short}) needs approval; \
         run `kancil approve {approval_id}` then re-run, or `kancil reject {approval_id}`",
        job.id()
    ));
    Ok(false)
}

// ---------------------------------------------------------------- tests

fn task_approval_intent(
    tx: &Transaction,
    hash: &str,
    job: &str,
    approval: i64,
) -> Result<(), String> {
    tx.execute("INSERT INTO task_intents(action_hash,job_key,approval_id,status) VALUES(?1,?2,?3,'started') \
        ON CONFLICT(action_hash) DO UPDATE SET job_key=?2,approval_id=?3,status='started'",
        params![hash,job,approval]).map_err(|e| format!("task approval intent failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fencing_background_heartbeat_failure_is_latched_with_live_lease() {
        let (state, log) = fresh("fencing-thread-failed");
        let mut store = Store::open(&state, &log, None).unwrap();
        store.acquire_runner_lock("thread-failed").unwrap();
        let token = store.runner_token.clone().unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_heartbeat BEFORE UPDATE ON runners
            BEGIN SELECT RAISE(ABORT,'injected heartbeat error'); END;",
            )
            .unwrap();
        let heartbeat = RunnerHeartbeat::spawn(&state, &token, Duration::from_secs(3600));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !token
            .heartbeat_failed
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            assert!(
                Instant::now() < deadline,
                "heartbeat failure was not reported"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        store
            .conn
            .execute_batch("DROP TRIGGER reject_heartbeat")
            .unwrap();
        // Remove the injection; failure remains latched despite a live lease.
        renew_runner(&store.conn, &token).unwrap();
        assert!(begin_runner_tx(&mut store.conn, &store.runner_token)
            .err()
            .unwrap()
            .contains("background heartbeat failed"));
        drop(heartbeat);
    }

    #[test]
    fn fencing_heartbeat_stops_renewing_without_progress() {
        let (state, log) = fresh("fencing-heartbeat-stall");
        let mut store = Store::open(&state, &log, None).unwrap();
        store.acquire_runner_lock("stall").unwrap();
        let token = store.runner_token.clone().unwrap();
        // Shorten the lease so a renewal would be visible at once.
        let short_lease = now_unix() as i64 + 1;
        store
            .conn
            .execute(
                "UPDATE runners SET lease_expires_ts=?1 WHERE runner_id='stall'",
                params![short_lease],
            )
            .unwrap();
        // No progress ticks after registration: with a 50 ms stall
        // limit the heartbeat must not renew, and the lease lapses.
        let heartbeat = RunnerHeartbeat::spawn_with_interval(
            &state,
            &token,
            Duration::from_millis(50),
            Duration::from_millis(50),
        );
        std::thread::sleep(Duration::from_millis(1300));
        let lease: i64 = store
            .conn
            .query_row(
                "SELECT lease_expires_ts FROM runners WHERE runner_id='stall'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(lease, short_lease, "stalled heartbeat renewed the lease");
        drop(heartbeat);
    }

    #[test]
    fn fencing_heartbeat_renews_while_progress_ticks() {
        let (state, log) = fresh("fencing-heartbeat-progress");
        let mut store = Store::open(&state, &log, None).unwrap();
        store.acquire_runner_lock("progress").unwrap();
        let token = store.runner_token.clone().unwrap();
        let short_lease = now_unix() as i64 + 2;
        store
            .conn
            .execute(
                "UPDATE runners SET lease_expires_ts=?1 WHERE runner_id='progress'",
                params![short_lease],
            )
            .unwrap();
        let heartbeat = RunnerHeartbeat::spawn_with_interval(
            &state,
            &token,
            Duration::from_millis(500),
            Duration::from_millis(50),
        );
        for _ in 0..10 {
            token.tick_progress();
            std::thread::sleep(Duration::from_millis(50));
        }
        let lease: i64 = store
            .conn
            .query_row(
                "SELECT lease_expires_ts FROM runners WHERE runner_id='progress'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(lease > short_lease, "progressing heartbeat did not renew");
        drop(heartbeat);
    }

    #[test]
    fn fencing_mutation_classification_ignores_user_path_words() {
        let path = "outcome uncertain may have been substituted";
        assert!(!mutation_outcome_uncertain(
            "file_write",
            path,
            &format!("cannot rename temp file onto {path}: no such file")
        ));
        assert!(!mutation_outcome_uncertain(
            "file_write",
            path,
            &format!("refusing to write {path}: temp file was substituted before rename")
        ));
        assert!(mutation_outcome_uncertain("file_write", path,
            &format!("write to {path} renamed but verification stat failed (io); outcome uncertain, inspect the workspace")));
        assert!(mutation_outcome_uncertain(
            "file_delete",
            path,
            &format!("deleted {path} but directory fsync failed (io); durability uncertain")
        ));
    }

    #[test]
    fn fencing_expired_runner_is_fenced_for_effects_settlement_and_heartbeat() {
        let (state, log) = fresh("fencing-fencing");
        let mut old = Store::open(&state, &log, None).unwrap();
        old.acquire_runner_lock("suspended").unwrap();
        old.conn.execute_batch("INSERT INTO steps(step_key,job_key,task_id,agent,status,pid,output,updated_ts,claim_runner)
            VALUES('s','j','t','a','started',1,'',0,'suspended');
            INSERT INTO reservations(step_key,job_key,agent,date,reserved_tokens,reserved_micro,status,pid,created_ts)
            VALUES('s','j','a','2026-12-23',10,10,'call_started',1,0);
            INSERT INTO tool_intents(job_key,task_id,agent,tool,target,action_hash,precondition,status,created_ts,pid,claim_runner)
            VALUES('j','t','a','file_write','x','h','','started',0,1,'suspended');
            UPDATE runners SET lease_expires_ts=0;").unwrap();
        let mut recovery = Store::open(&state, &log, None).unwrap();
        assert_eq!(recovery.recover("t").unwrap(), 2);
        let token = old.runner_token.clone().unwrap();
        assert_eq!(
            old.conn
                .query_row(
                    "SELECT epoch FROM runner_epochs WHERE runner_id='suspended'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        // The exact transaction constructor used by call_started, tool
        // intent, settlement, cursor and completion must all fail closed.
        assert!(begin_runner_tx(&mut old.conn, &old.runner_token)
            .err()
            .unwrap()
            .contains("runner fenced"));
        assert!(renew_runner(&old.conn, &token)
            .unwrap_err()
            .contains("cannot resurrect"));
        // Even a mistaken/manual lease extension cannot revive epoch 1.
        old.conn
            .execute(
                "UPDATE runners SET lease_expires_ts=?1",
                params![now_unix() as i64 + 60],
            )
            .unwrap();
        assert!(check_runner(&old.conn, &token).is_err());
        assert!(renew_runner(&old.conn, &token).is_err());
        assert_eq!(
            old.conn
                .query_row("SELECT status FROM reservations", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "unknown"
        );
        assert_eq!(
            old.conn
                .query_row("SELECT status FROM tool_intents", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "unknown"
        );
        let c = Config::parse(EXAMPLE_CONFIG).unwrap();
        let workspace = state.parent().unwrap().join("ws");
        ensure_private_dir(&workspace).unwrap();
        let jail = Jail::open(&workspace, 1024, 1024, 100).unwrap();
        let call = ToolCall {
            id: "late".into(),
            name: "file_write".into(),
            arguments: serde_json::json!({"path":"late","content":"must not happen"}),
        };
        let job = pipeline_job("late");
        let error = execute_tool(
            &mut old,
            &c,
            &jail,
            &job[0],
            "other-job",
            "other-step",
            &c.agents[0],
            &call,
            &RunOptions {
                config_path: None,
                approve_dangerous: false,
                non_interactive: true,
                force_rerun: false,
            },
            &|_| false,
            &mut |_| {},
        )
        .err()
        .unwrap();
        assert!(error.contains("runner fenced"), "{error}");
        assert!(!workspace.join("late").exists());
        old.conn
            .execute("UPDATE reservations SET status='released'", [])
            .unwrap();
        assert!(begin_runner_tx(&mut old.conn, &old.runner_token).is_err());
        assert_eq!(
            old.conn
                .query_row("SELECT status FROM reservations", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "released"
        );
    }

    #[test]
    fn fencing_operation_lock_prevents_recovery_between_check_and_effect() {
        let (state, log) = fresh("fencing-operation");
        let mut old = Store::open(&state, &log, None).unwrap();
        old.acquire_runner_lock("in-effect").unwrap();
        let guard = operation_lock(&state, "in-effect").unwrap().unwrap();
        old.conn.execute_batch("UPDATE runners SET lease_expires_ts=0;
            INSERT INTO steps(step_key,job_key,task_id,agent,status,pid,output,updated_ts,claim_runner)
            VALUES('s','j','t','a','started',1,'',0,'in-effect');").unwrap();
        let mut recovery = Store::open(&state, &log, None).unwrap();
        assert_eq!(recovery.recover("t").unwrap(), 0);
        assert_eq!(
            old.conn
                .query_row("SELECT epoch FROM runner_epochs", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert!(participation_lock(&state, true).unwrap().is_none());
        drop(guard);
        assert_eq!(recovery.recover("t").unwrap(), 1);
        assert!(begin_runner_tx(&mut old.conn, &old.runner_token).is_err());
    }

    #[test]
    fn fencing_heartbeat_rejects_expiry_even_without_recovery() {
        let (state, log) = fresh("fencing-heartbeat");
        let mut store = Store::open(&state, &log, None).unwrap();
        store.acquire_runner_lock("heartbeat").unwrap();
        let token = store.runner_token.clone().unwrap();
        renew_runner(&store.conn, &token).unwrap();
        store
            .conn
            .execute("UPDATE runners SET lease_expires_ts=0", [])
            .unwrap();
        assert!(renew_runner(&store.conn, &token).is_err());
        assert!(store.register_runner_lease("heartbeat").is_err());
    }

    fn fresh(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kancil-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        (dir.join("log.jsonl"), dir.join("state.db"))
    }

    fn options() -> RunOptions {
        RunOptions {
            config_path: None,
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: false,
        }
    }

    const TWO_AGENTS: &str = r#"
[team]
name = "t"
max_total_tokens = 100000
dangerous_keywords = ["drop database"]

[[agents]]
name = "researcher"
role = "research"
provider = "mock"
model = "mock-1"
max_tokens_per_task = 1000
price_per_1k_tokens_usd = 0.001

[[agents]]
name = "writer"
role = "write"
provider = "mock"
model = "mock-1"
max_tokens_per_task = 1000
price_per_1k_tokens_usd = 0.001
"#;

    fn pipeline_job(prompt: &str) -> Vec<Job> {
        vec![Job::Pipeline {
            id: "task-1".to_string(),
            prompt: prompt.to_string(),
            dangerous: false,
        }]
    }

    #[test]
    fn example_config_is_valid() {
        let cfg = Config::parse(EXAMPLE_CONFIG).expect("example config parses");
        assert_eq!(cfg.agents.len(), 2);
        assert_eq!(cfg.tasks.len(), 2);
        assert!(cfg.agents.iter().all(|a| a.pricing().is_some()));
    }

    #[test]
    fn config_validation_rejects_bad_input() {
        assert!(Config::parse(&TWO_AGENTS.replace("writer", "researcher")).is_err());
        assert!(Config::parse("agents=[]\n[team]\nname=\"t\"\n").is_err());
        assert!(Config::parse(
            &TWO_AGENTS.replace("max_total_tokens = 100000", "max_total_tokens = 0")
        )
        .is_err());
        assert!(Config::parse(
            &TWO_AGENTS.replace("max_tokens_per_task = 1000", "max_tokens_per_task = 0")
        )
        .is_err());
        assert!(
            Config::parse(&TWO_AGENTS.replace("provider = \"mock\"", "provider = \"nope\""))
                .is_err()
        );
        let bad_url = TWO_AGENTS.replace(
            "provider = \"mock\"\nmodel = \"mock-1\"",
            "provider = \"openai\"\nmodel = \"m\"\nbase_url = \"ftp://x\"\napi_key_env = \"K\"",
        );
        assert!(Config::parse(&bad_url).is_err());
        // openai without any secret source is refused.
        let no_secret = TWO_AGENTS.replace(
            "provider = \"mock\"\nmodel = \"mock-1\"",
            "provider = \"openai\"\nmodel = \"m\"\nbase_url = \"https://example.com/v1\"",
        );
        assert!(Config::parse(&no_secret).is_err());
        let bad_task =
            format!("{TWO_AGENTS}\n[[tasks]]\nid=\"x\"\nagent=\"ghost\"\nprompt=\"hi\"\n");
        assert!(Config::parse(&bad_task).is_err());
        assert!(Config::parse("this is not toml = =").is_err());
    }

    #[test]
    fn hash_and_date_primitives() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 test case 1.
        assert_eq!(
            hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(civil_date_string(0), "1970-01-01");
        assert_eq!(civil_date_string(20_000), "2024-10-04");
        assert_eq!(local_date_string().len(), 10);
        assert_eq!(usd_to_micro(0.01), 10_000);
        assert_eq!(cost_micro(10_000_000, 1010), 10_100_000);
    }

    #[test]
    fn pipeline_two_agents_and_audit_chain_verifies() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("pipeline");
        let report = run_jobs(
            &cfg,
            &pipeline_job("Plan a picnic"),
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(report.success());
        assert_eq!(report.jobs_completed, 1);
        assert_eq!(report.steps_completed, 2);
        assert!(report.outputs[0].1.contains("[mock:writer]"));
        assert!(report.outputs[0].1.contains("[mock:researcher]"));

        let entries = read_log(&log).expect("log");
        let events: Vec<&str> = entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            events,
            vec![
                "task_started",
                "agent_started",
                "call_started",
                "agent_finished",
                "agent_started",
                "call_started",
                "agent_finished",
                "task_finished"
            ]
        );
        assert!(entries.iter().all(|e| e.hash_alg == "sha256-v2"));
        let verified = verify_log(&log, Some(&state), None).expect("verify");
        assert_eq!(verified.entries, 8);
        assert_eq!(verified.last_seq, 8);
    }

    #[test]
    fn audit_tamper_is_detected() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("tamper");
        run_jobs(
            &cfg,
            &pipeline_job("Plan a picnic"),
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        let original = std::fs::read_to_string(&log).expect("log text");

        // Flip content in a middle entry.
        let tampered = original.replacen("researcher", "research3r", 1);
        std::fs::write(&log, &tampered).expect("write tampered");
        assert!(verify_log(&log, Some(&state), None).is_err());

        // Delete a middle line.
        let lines: Vec<&str> = original.lines().collect();
        let deleted = lines
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 2)
            .map(|(_, l)| *l)
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&log, format!("{deleted}\n")).expect("write deleted");
        assert!(verify_log(&log, Some(&state), None).is_err());

        // Truncate the tail: detected against the DB outbox.
        let truncated = lines[..4].join("\n");
        std::fs::write(&log, format!("{truncated}\n")).expect("write truncated");
        assert!(verify_log(&log, Some(&state), None).is_err());

        // Restored log verifies again.
        std::fs::write(&log, &original).expect("restore");
        assert!(verify_log(&log, Some(&state), None).is_ok());
    }

    #[test]
    fn token_budget_reservation_stops_before_call() {
        let text = TWO_AGENTS.replace("max_total_tokens = 100000", "max_total_tokens = 5");
        let cfg = Config::parse(&text).expect("config");
        let (log, state) = fresh("budget-token");
        let jobs = vec![
            Job::Pipeline {
                id: "task-1".to_string(),
                prompt: "First task".to_string(),
                dangerous: false,
            },
            Job::Pipeline {
                id: "task-2".to_string(),
                prompt: "Second task must never run".to_string(),
                dangerous: false,
            },
        ];
        let report = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(report.budget_exceeded);
        assert_eq!(report.jobs_completed, 0);
        assert_eq!(report.steps_completed, 0);
        let entries = read_log(&log).expect("log");
        assert!(entries.iter().any(|e| e.event == "budget_stop"));
        assert!(
            entries.iter().all(|e| e.event != "agent_started"),
            "reservation must stop the run before any provider call"
        );
        assert!(entries.iter().all(|e| e.task_id != "task-2"));
    }

    #[test]
    fn money_budget_per_task_and_per_day() {
        let priced = TWO_AGENTS
            .replace(
                "price_per_1k_tokens_usd = 0.001",
                "price_input_micro_per_1k = 10000000\nprice_output_micro_per_1k = 10000000\nprice_cached_input_micro_per_1k = 10000000\nprice_reasoning_micro_per_1k = 10000000\nprice_per_request_micro = 0",
            )
            .replace(
                "max_total_tokens = 100000",
                "max_total_tokens = 100000\nmax_cost_usd_per_task = 0.01",
            );
        let cfg = Config::parse(&priced).expect("config");
        let (log, state) = fresh("money-task");
        let report = run_jobs(
            &cfg,
            &pipeline_job("A task that costs more than a cent"),
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(report.budget_exceeded);
        assert_eq!(report.steps_completed, 0);
        let entries = read_log(&log).expect("log");
        // Audit payloads are hash+length by default; the reason is in
        // progress output, the event proves the stop.
        assert!(entries.iter().any(|e| e.event == "budget_stop"));

        let daily = TWO_AGENTS
            .replace(
                "price_per_1k_tokens_usd = 0.001",
                "price_input_micro_per_1k = 10000000\nprice_output_micro_per_1k = 10000000\nprice_cached_input_micro_per_1k = 10000000\nprice_reasoning_micro_per_1k = 10000000\nprice_per_request_micro = 0",
            )
            .replace(
                "max_total_tokens = 100000",
                "max_total_tokens = 100000\nmax_cost_usd_per_day = 0.01",
            );
        let cfg = Config::parse(&daily).expect("config");
        let (log, state) = fresh("money-day");
        let report = run_jobs(
            &cfg,
            &pipeline_job("Daily cap task"),
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(report.budget_exceeded);
        let entries = read_log(&log).expect("log");
        assert!(entries.iter().any(|e| e.event == "budget_stop"));
        assert!(entries.iter().all(|e| e.event != "agent_started"));

        // Fail-closed: money cap with an unpriced agent is refused.
        let unpriced = TWO_AGENTS
            .replace("price_per_1k_tokens_usd = 0.001\n", "")
            .replace(
                "max_total_tokens = 100000",
                "max_total_tokens = 100000\nmax_cost_usd_per_day = 1.00",
            );
        let cfg = Config::parse(&unpriced).expect("config");
        assert!(cfg
            .check_secrets_and_prices(&["researcher", "writer"])
            .is_err());
    }

    #[test]
    fn dangerous_approval_lifecycle() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("approval");
        let jobs = pipeline_job("Please drop database now");

        // Non-interactive, no approval: denied, pending queued.
        let denied = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| true,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(denied.jobs_denied, 1);
        assert_eq!(denied.jobs_completed, 0);
        let mut store = Store::open(&state, &log, None).expect("store");
        let pending = store.pending_approvals().expect("pending");
        assert_eq!(pending.len(), 1);
        let approval_id = pending[0].id;

        // A different dangerous action does not match that approval.
        let other = run_jobs(
            &cfg,
            &pipeline_job("drop database please, different wording"),
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(other.jobs_denied, 1);

        // Operator approves the exact action; next run consumes it once.
        store
            .decide_approval(&cfg, &approval_id.to_string(), true)
            .expect("approve");
        drop(store);
        let approved = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(approved.success());
        assert_eq!(approved.jobs_completed, 1);

        // Replay: force-rerun needs a fresh approval; the used one is dead.
        let replay = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &RunOptions {
                config_path: None,
                approve_dangerous: false,
                non_interactive: true,
                force_rerun: true,
            },
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(replay.jobs_denied, 1);
        assert_eq!(replay.jobs_completed, 0);
    }

    #[test]
    fn approval_reject_and_expiry_deny() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("approval-reject");
        let jobs = pipeline_job("Please drop database now");
        let denied = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(denied.jobs_denied, 1);
        let mut store = Store::open(&state, &log, None).expect("store");
        let id = store.pending_approvals().expect("pending")[0].id;
        store
            .decide_approval(&cfg, &id.to_string(), false)
            .expect("reject");
        drop(store);
        let again = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(again.jobs_denied, 1);
        assert_eq!(again.jobs_completed, 0);

        // TTL 0: approval expires immediately, expiry means deny.
        let expiring = TWO_AGENTS.replace(
            "dangerous_keywords",
            "approval_ttl_secs = 0\ndangerous_keywords",
        );
        let cfg = Config::parse(&expiring).expect("config");
        let (log, state) = fresh("approval-expire");
        let denied = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(denied.jobs_denied, 1);
        let mut store = Store::open(&state, &log, None).expect("store");
        assert!(store.decide_approval(&cfg, "1", true).is_err());
    }

    #[test]
    fn rerun_same_task_is_idempotent() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("idempotent");
        let jobs = pipeline_job("Plan a picnic");
        let first = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("first");
        assert_eq!(first.jobs_completed, 1);
        let second = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("second");
        assert!(second.success());
        assert_eq!(second.jobs_skipped, 1);
        assert_eq!(second.steps_completed, 0);
        assert_eq!(second.total_tokens, 0);
        let entries = read_log(&log).expect("log");
        assert_eq!(
            entries.last().map(|e| e.event.as_str()),
            Some("task_skipped")
        );
    }

    #[test]
    fn crash_resume_reuses_recorded_step() {
        // Seed a completed researcher step, as if a crash happened after
        // it was paid and recorded but before the task finished.
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("resume");
        let job = Job::Pipeline {
            id: "task-1".to_string(),
            prompt: "Plan a picnic".to_string(),
            dangerous: false,
        };
        let jkey = execution_key(&cfg, &job);
        let skey = step_key(&jkey, &agent_identity(&cfg.agents[0]), 0, "Plan a picnic");
        {
            let store = Store::open(&state, &log, None).expect("store");
            store
                .conn
                .execute(
                    "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
                     output, total_tokens, updated_ts) \
                     VALUES (?1,?2,'task-1','researcher','completed',?3,?4,10,?5)",
                    params![
                        skey,
                        jkey,
                        std::process::id() as i64,
                        "[mock:researcher] seeded result",
                        now_unix() as i64
                    ],
                )
                .expect("seed step");
        }
        let report = run_jobs(
            &cfg,
            &[job],
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("resume");
        assert!(report.success());
        assert_eq!(report.steps_skipped, 1);
        assert_eq!(report.steps_completed, 1);
        assert!(report.outputs[0].1.contains("seeded result"));
        let entries = read_log(&log).expect("log");
        assert!(entries
            .iter()
            .all(|e| !(e.event == "agent_started" && e.agent == "researcher")));
    }

    #[test]
    fn mock_timeout_holds_unknown_and_never_retries() {
        let text = TWO_AGENTS.replace(
            "price_per_1k_tokens_usd = 0.001\n\n[[agents]]\nname = \"writer\"",
            "price_per_1k_tokens_usd = 0.001\nmock_timeout = true\n\n[[agents]]\nname = \"writer\"",
        );
        let cfg = Config::parse(&text).expect("config");
        let (log, state) = fresh("unknown");
        let jobs = pipeline_job("Charge me maybe");
        let first = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert_eq!(first.jobs_unknown, 1);
        assert!(!first.success());
        let store = Store::open(&state, &log, None).expect("store");
        let unknown = store.unknown_reservations().expect("unknown");
        assert_eq!(unknown.len(), 1);
        assert!(unknown[0].reserved_tokens > 1000);
        drop(store);

        // Re-run: held unknown, provider not called again.
        let second = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("rerun");
        assert_eq!(second.jobs_unknown, 1);
        assert_eq!(second.steps_completed, 0);
        let entries = read_log(&log).expect("log");
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.event == "agent_started")
                .count(),
            1,
            "unknown step must not be auto-retried"
        );
        assert!(entries.iter().any(|e| e.event == "provider_unknown"));
        assert!(entries.iter().any(|e| e.event == "step_unknown_held"));
    }

    #[test]
    fn response_wide_matcher_budget_is_shared() {
        // Thousands of near-miss tool-call ids, each individually
        // compliant, must exhaust ONE shared budget and fail
        // closed instead of multiplying CPU per string.
        let secret = format!("{}b", "a".repeat(1000));
        let id = "a".repeat(1400);
        let total_bytes = id.len() * 5000;
        let mut budget = ScanBudget::for_bytes(total_bytes);
        let prepared = prepare_secrets(&[secret.as_str()], &mut budget).expect("prepared");
        let one = &prepared[0];
        let mut checked = 0usize;
        let mut failed_closed = false;
        for _ in 0..5000 {
            checked += 1;
            if text_contains_prepared(&id, one, &mut budget) {
                failed_closed = true;
                break;
            }
        }
        assert!(failed_closed, "shared budget must exhaust and fail closed");
        assert!(
            checked < 500,
            "exhausted after {checked} ids, not thousands"
        );
        assert!(budget.work <= budget.budget + id.len() as u64 + 100_000);
    }

    #[test]
    fn journal_fence_discovery_requires_terminated_records() {
        // A crash tail that is a valid-hex prefix of a longer
        // record (`/home` cut from `/home/operator/.../state.db`)
        // decodes to a plausible path, but without its terminating
        // newline it is NOT a record and must name no fence.
        let real = Path::new("/home/operator/private/state.db");
        let text = format!(
            "restore in progress\nfence_hex={}\nfence_hex=2f686f6d65",
            encode_hex_path(real)
        );
        assert_eq!(journal_fence_paths(&text), vec![real.to_path_buf()]);
        // The same tail after framing repair (marker-terminated)
        // stays discarded on every later retry, for both record
        // forms.
        let repaired = format!(
            "fence_hex=2f686f6d65{JOURNAL_PARTIAL_MARKER}\n\
             fence=/home/opera{JOURNAL_PARTIAL_MARKER}\n\
             fence_hex={}\n",
            encode_hex_path(real)
        );
        assert_eq!(journal_fence_paths(&repaired), vec![real.to_path_buf()]);
        // Unterminated legacy tail, empty hex, and a journal that
        // is only a tail: no fence is invented.
        assert!(journal_fence_paths("fence=/home/operator/state.db").is_empty());
        assert!(journal_fence_paths("fence_hex=\n").is_empty());
        assert!(journal_fence_paths("fence_hex=2f686f6d65").is_empty());
        assert!(journal_fence_paths("").is_empty());
        // Terminated legacy records still round-trip untrimmed.
        assert_eq!(
            journal_fence_paths("fence=/home/operator/state.db \n"),
            vec![PathBuf::from("/home/operator/state.db ")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_depth_exhaustion_refuses() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::FromRawFd;
        // A real nested tree, walked with an injected small bound
        // (production bound is MAX_ANCESTOR_WALK_DEPTH): the root
        // cannot be reached within 2 steps, so the walk must
        // refuse instead of proceeding with unvalidated ancestors.
        let base =
            std::env::temp_dir().join(format!("kancil-ancestor-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let deep = base.join("a/b/c/d/e");
        std::fs::create_dir_all(&deep).expect("nested dirs");
        for dir in [
            &base,
            &base.join("a"),
            &base.join("a/b"),
            &base.join("a/b/c"),
            &base.join("a/b/c/d"),
            &deep,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let open_deep = || {
            let cpath = std::ffi::CString::new(deep.to_str().unwrap()).unwrap();
            // SAFETY: open of the test directory just created.
            let fd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(fd >= 0, "open deep dir");
            // SAFETY: fresh owned descriptor.
            unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) }
        };
        let err = validate_ancestor_chain(open_deep(), Path::new("key.txt"), 2)
            .expect_err("depth exhaustion must refuse");
        assert!(err.contains("root was not reached"), "{err}");
        // With a bound that reaches the root, the same trusted
        // chain validates.
        validate_ancestor_chain(open_deep(), Path::new("key.txt"), 1024)
            .expect("trusted chain to root must pass");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parallel_reservations_never_break_daily_cap() {
        // Two concurrent runs (separate Store connections, as separate
        // processes would have) against one daily token cap. Each step
        // reserves ~1010 tokens worst case; cap 1500 admits only one
        // in-flight reservation at a time.
        let text = TWO_AGENTS
            .replace(
                "max_total_tokens = 100000",
                "max_total_tokens = 100000\nmax_tokens_per_day = 1500",
            )
            .replace(
                "price_per_1k_tokens_usd = 0.001",
                "price_per_1k_tokens_usd = 0.001\nmock_delay_ms = 2000",
            );
        let cfg = Config::parse(&text).expect("config");
        let (log, state) = fresh("parallel");
        let mut handles = Vec::new();
        for prompt in ["Parallel task alpha", "Parallel task beta"] {
            let cfg = cfg.clone();
            let log = log.clone();
            let state = state.clone();
            handles.push(std::thread::spawn(move || {
                run_jobs(
                    &cfg,
                    &pipeline_job(prompt),
                    &log,
                    &state,
                    &options(),
                    &|_| false,
                    &mut |_| {},
                )
            }));
        }
        let mut budget_stops = 0;
        for handle in handles {
            let report = handle.join().expect("thread").expect("run");
            if report.budget_exceeded {
                budget_stops += 1;
            }
        }
        assert_eq!(budget_stops, 1, "exactly one run must hit the cap");
        let store = Store::open(&state, &log, None).expect("store");
        let totals = store
            .budget_totals(Some(&local_date_string()))
            .expect("totals");
        let held = totals.settled_tokens
            + totals.reserved_tokens
            + totals.call_started_tokens
            + totals.unknown_tokens;
        assert!(held <= 1500, "invariant broken: held {held} > cap 1500");
        assert!(verify_log(&log, Some(&state), None).is_ok());
    }

    #[test]
    fn recovery_releases_reserved_but_holds_call_started() {
        let cfg = Config::parse(TWO_AGENTS).expect("config");
        let (log, state) = fresh("recovery-states");
        // Two steps left by a dead pid: one merely reserved (provably
        // never sent), one call_started (may have been charged).
        {
            let mut store = Store::open(&state, &log, None).expect("store");
            for (step, status) in [("step-a", "reserved"), ("step-b", "call_started")] {
                store
                    .conn
                    .execute(
                        "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid,                          output, updated_ts) VALUES (?1,'job','task-1','researcher','started',                         999999,'',0)",
                        params![step],
                    )
                    .unwrap();
                store
                    .conn
                    .execute(
                        "INSERT INTO reservations (step_key, job_key, agent, date,                          reserved_tokens, reserved_micro, status, pid, created_ts)                          VALUES (?1,'job','researcher','2026-12-22',100,100,?2,999999,0)",
                        params![step, status],
                    )
                    .unwrap();
            }
            store.recover(&cfg.team.name).expect("recover");
            let records = store.reservation_records().expect("records");
            assert_eq!(records[0].status, "released");
            assert_eq!(records[1].status, "unknown");
            let totals = store.budget_totals(None).expect("totals");
            assert_eq!(totals.unknown_tokens, 100);
            assert_eq!(totals.reserved_tokens, 0);
            assert_eq!(totals.call_started_tokens, 0);
        }
        let entries = read_log(&log).expect("log");
        assert!(entries.iter().any(|e| e.event == "recovery_released"));
        assert!(entries.iter().any(|e| e.event == "recovery_unknown"));
    }

    #[test]
    fn estimator_is_conservative_bytes() {
        // Worst-case input estimate never understates byte count.
        assert!(estimate_input_tokens("hello") >= 5);
        assert!(estimate_input_tokens("héllo") >= 6);
        assert_eq!(estimate_input_tokens(""), 1);
    }

    #[test]
    fn audit_fixes_hold() {
        // H2: cached priced above plain input is reserved at cached.
        let pricing = Pricing {
            input: 1000,
            output: 2000,
            cached_input: 5000,
            reasoning: 2000,
            per_request: 0,
        };
        assert!(pricing.worst_case_micro(1000, 0, true) >= 5000);
        // Separately billed reasoning reserves its own bound.
        assert!(pricing.worst_case_micro(0, 1000, false) > pricing.worst_case_micro(0, 1000, true));
        // M1: huge price x tokens saturates, never negative.
        assert_eq!(cost_micro(i64::MAX, i64::MAX), i64::MAX);
        assert!(!reservation_fits(0, -1, 100));
        // H1: tool-call arguments count in the input estimate.
        let mut msg = ChatMessage::new("assistant", "ok");
        msg.tool_calls = vec![ToolCall {
            id: "c1".to_string(),
            name: "file_write".to_string(),
            arguments: serde_json::json!({"path": "a.txt", "content": "x".repeat(5000)}),
        }];
        assert!(message_estimate_tokens(&msg) >= 5000);
        // H3: inconsistent usage is unknown, never settled small.
        let bad = serde_json::json!({
            "choices": [{"message": {"content": "hi"}}],
            "usage": {"prompt_tokens": 500, "completion_tokens": 500, "total_tokens": 1}
        });
        assert!(matches!(
            parse_completion(&bad, true),
            Err(ProviderError::Unknown(_))
        ));
        // M6: query/userinfo tricks in base_url are refused.
        assert!(!valid_base_url("https://10.0.0.1?@example.com/v1"));
        assert!(!valid_base_url("https://user@example.com/v1"));
        assert!(valid_base_url("https://example.com/v1"));
        assert_eq!(
            base_url_host("https://10.0.0.1?@example.com").as_deref(),
            Some("10.0.0.1")
        );
        // M8: even short secrets are redacted.
        assert_eq!(redact_secrets("key=abc!", &["abc"]), "key=[redacted]!");
        // M7: terminal escapes stripped by summarize/sanitize.
        assert!(!summarize("a\u{1b}[31mred", 50).contains('\u{1b}'));
        assert!(!sanitize_terminal("x\u{7}y").contains('\u{7}'));
    }

    #[test]
    fn assigned_tasks_go_to_their_agent() {
        let text =
            format!("{TWO_AGENTS}\n[[tasks]]\nid=\"a\"\nagent=\"writer\"\nprompt=\"Write hi\"\n");
        let cfg = Config::parse(&text).expect("config");
        let (log, state) = fresh("assigned");
        let jobs: Vec<Job> = cfg
            .tasks
            .iter()
            .cloned()
            .map(|task| Job::Assigned { task })
            .collect();
        let report = run_jobs(
            &cfg,
            &jobs,
            &log,
            &state,
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .expect("run");
        assert!(report.success());
        assert_eq!(report.steps_completed, 1);
        let entries = read_log(&log).expect("log");
        let finished: Vec<&LogEntry> = entries
            .iter()
            .filter(|e| e.event == "agent_finished")
            .collect();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].agent, "writer");
    }
}
