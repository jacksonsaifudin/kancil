//! Kancil CLI: init, run, status, log, approve, reject, task, budget,
//! provider check, backup, restore, version. Short-lived processes
//! only; there is no daemon (see the README limits). Operators are validated at every start: an empty operator
//! list, an unknown username, or a current user who is not a listed
//! operator refuses startup.
//!
//! Exit codes: 0 = success, 1 = a task failed / was denied / hit the
//! budget guard / outcome unknown / audit verify failed,
//! 2 = usage or config error.

use kancil::{
    agent_secret_status, audit_key, cli_task_id, current_username, ensure_private_dir, log_stats,
    parse_usd_to_micro, provider_check, proxy_status_line, read_log_tail, resolve_path_identity,
    run_jobs, sanitize_terminal, sidecar_path, validate_workspace_separation,
    verify_log_with_options, AuditAnchor, Config, Job, RunOptions, Store, DEFAULT_CONFIG_PATH,
    DEFAULT_LOG_PATH, EXAMPLE_CONFIG,
};

/// Bounded read of a regular file only (FIFO/special files refused
/// without blocking).
fn read_regular_bounded(path: &str, max: u64) -> Result<String, (String, u8)> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|e| (format!("cannot read {path}: {e}"), 2))?;
    let meta = file
        .metadata()
        .map_err(|e| (format!("cannot stat {path}: {e}"), 2))?;
    if !meta.is_file() {
        return Err((format!("{path} is not a regular file; refusing"), 2));
    }
    let mut text = String::new();
    file.take(max + 1)
        .read_to_string(&mut text)
        .map_err(|e| (format!("cannot read {path}: {e}"), 2))?;
    if text.len() as u64 > max {
        return Err((format!("{path} exceeds {max} bytes; refusing"), 2));
    }
    Ok(text)
}

/// Refuse an output destination that aliases live config/state/log
/// (including sidecars and symlinked ancestors).
fn reject_output_alias(
    out: &str,
    config_path: &std::path::Path,
    state_path: &std::path::Path,
    log_path: &std::path::Path,
) -> Result<(), (String, u8)> {
    let out_id = resolve_path_identity(std::path::Path::new(out));
    for (label, path) in [
        ("config", config_path.to_path_buf()),
        ("state DB", state_path.to_path_buf()),
        ("state DB WAL", sidecar_path(state_path, "-wal")),
        ("state DB SHM", sidecar_path(state_path, "-shm")),
        ("audit log", log_path.to_path_buf()),
        ("audit lock", sidecar_path(state_path, ".export-lock")),
    ] {
        if out_id == resolve_path_identity(&path)
            || kancil::same_file_identity(std::path::Path::new(out), &path)
        {
            return Err((
                format!(
                    "output {out} aliases the live {label} {}; refusing to overwrite it",
                    path.display()
                ),
                2,
            ));
        }
    }
    Ok(())
}
/// Write output via exclusive temp + rename: never truncates an
/// existing (possibly hardlink-aliased) destination in place.
fn write_output_atomic(out: &str, text: &str) -> Result<(), (String, u8)> {
    use std::io::Write as _;
    let target = std::path::Path::new(out);
    let temp = sidecar_path(target, &format!(".tmp-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|e| (format!("cannot write {out}: {e}"), 2))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| (format!("cannot write {out}: {e}"), 2))?;
    drop(file);
    std::fs::rename(&temp, target).map_err(|e| (format!("cannot write {out}: {e}"), 2))?;
    Ok(())
}
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
Kancil - a single-binary runtime for multi-agent teams on a cheap VPS,
with a hard budget guard, exact-action approval, workspace-jailed file
tools, and a tamper-evident audit log. Short-lived CLI processes; no daemon.

USAGE:
    kancil <command> [options]

COMMANDS:
    init                 Write an example kancil.toml (mock agents, no key
                         needed) and create the workspace. Idempotent:
                         re-running detects existing state, repairs
                         directories/permissions, never overwrites config,
                         secrets, database, or audit log (--force rewrites
                         only the config)
    run [TASK ...]       Run tasks. With TASK arguments (or --file), each task
                         pipelines through every agent in config order.
                         Without tasks, [[tasks]] from the config run in order.
                         Completed tasks are not repeated (see --force-rerun)
    status               Short summary: team, agents, today's spend and
                         held money, caps, approvals waiting, uncertain
                         charges held, audit entries
    status --verbose     Full detail: operators, loop bounds, per-agent
                         secrets, settled/reserved/call_started/unknown
                         totals, approval preconditions, audit anchor
    log                  Show recent audit entries in sequence order
    log --verify         Verify the audit hash chain (tamper detection)
    log --verify --anchor FILE [--allow-legacy-until SEQ]
                         With an audit key, plain-hash entries are refused;
                         --allow-legacy-until vouches for a pre-key prefix
                         Also verify against a hash anchor copied off-host
                         (detects tail truncation; an anchor is not a signature)
    log --anchor-out FILE
                         Write a hash anchor (seq + chain hash) to FILE
    log --replay TASKID  Replay one task's audit timeline in order
    approve ID           Approve a pending exact-action approval (single-use;
                         consumed by the next run of that exact action)
    reject ID            Reject a pending approval
    task list            Recorded tasks
    task cancel ID       Cancel a task: no new provider calls or tool effects
    task resolve-unknown ID --job PREFIX --reason TEXT
                         Reconcile an uncertain tool effect as safe-to-rerun
    identity-fence --clear --reason TEXT
                         Clear the pre-stable-identity fence after reconciliation
    budget export        Reservation ledger as JSON (caps + every record)
    budget resolve ID (--charged USD | --not-charged) --reason TEXT
                         Resolve an unknown reservation as an operator.
                         --reason is mandatory; no automatic expiry exists
    provider check       Probe-only check: config, pricing, endpoint policy,
                         TLS/auth via a non-billable endpoint. Makes no
                         billable completion call and takes no reservation
    provider check --live-completion
                         Explicit opt-in minimal completion through the
                         normal reservation/settlement path
    backup [DIR]         Consistent snapshot (state DB + audit log + config,
                         checksummed manifest; secret files are not copied, but
                         the snapshot itself is sensitive)
    restore DIR          Verify checksums + DB integrity, then restore
    version              Print version

OPTIONS:
    --config PATH        Config file (default: kancil.toml)
    --log PATH           Audit log file (default: from config, else .kancil/log.jsonl)
    --state PATH         State DB (default: from config, else state.db beside log)
    --file PATH          run: read tasks from a file, one per line (# = comment)
    --dangerous          run: mark CLI tasks as dangerous (needs approval)
    --approve-dangerous  run: operator pre-approval for dangerous tasks (alias
                         --yes; never bypasses file_delete approval)
    --non-interactive    run: never prompt; approvals must be recorded
    --force-rerun        run: repeat tasks already recorded complete
                         (never bypasses an unknown reservation)
    --verbose            status: full detail instead of the short summary
    --limit N            log: entries to show (default: 20)
    --task ID            log: only entries for this task id
    --agent NAME         provider check: only this agent
    --job PREFIX         task cancel: select one job by key prefix
    --out PATH           budget export: write JSON to PATH instead of stdout
    --reason TEXT        budget resolve / task cancel: why (mandatory there)
    --force              init: overwrite config; backup: reuse non-empty dir
    -h, --help           Show this help
    -V, --version        Print version

EXIT CODES:
    0 success, 1 task failed/denied/budget/unknown or verify failed,
    2 usage or config error
";

#[derive(Default)]
struct Args {
    config: Option<String>,
    log: Option<String>,
    state: Option<String>,
    file: Option<String>,
    limit: Option<usize>,
    task_filter: Option<String>,
    replay: Option<String>,
    anchor: Option<String>,
    allow_legacy_until: Option<i64>,
    anchor_out: Option<String>,
    out: Option<String>,
    agent: Option<String>,
    job: Option<String>,
    reason: Option<String>,
    charged: Option<String>,
    not_charged: bool,
    live_completion: bool,
    verify: bool,
    dangerous: bool,
    approve_dangerous: bool,
    non_interactive: bool,
    force: bool,
    force_rerun: bool,
    clear: bool,
    verbose: bool,
    positional: Vec<String>,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut i = 0;
    while i < rest.len() {
        let arg = &rest[i];
        let mut take_value = |name: &str| -> Result<String, String> {
            i += 1;
            rest.get(i)
                .cloned()
                .ok_or_else(|| format!("option {name} needs a value"))
        };
        match arg.as_str() {
            "--config" => args.config = Some(take_value("--config")?),
            "--log" => args.log = Some(take_value("--log")?),
            "--state" => args.state = Some(take_value("--state")?),
            "--file" => args.file = Some(take_value("--file")?),
            "--task" => args.task_filter = Some(take_value("--task")?),
            "--replay" => args.replay = Some(take_value("--replay")?),
            "--anchor" => args.anchor = Some(take_value("--anchor")?),
            "--allow-legacy-until" => {
                let value = take_value("--allow-legacy-until")?;
                args.allow_legacy_until = Some(value.parse::<i64>().map_err(|_| {
                    format!("--allow-legacy-until must be a seq number, got \"{value}\"")
                })?);
            }
            "--anchor-out" => args.anchor_out = Some(take_value("--anchor-out")?),
            "--out" => args.out = Some(take_value("--out")?),
            "--agent" => args.agent = Some(take_value("--agent")?),
            "--job" => args.job = Some(take_value("--job")?),
            "--reason" => args.reason = Some(take_value("--reason")?),
            "--charged" => args.charged = Some(take_value("--charged")?),
            "--not-charged" => args.not_charged = true,
            "--live-completion" => args.live_completion = true,
            "--verify" => args.verify = true,
            "--limit" => {
                let value = take_value("--limit")?;
                args.limit = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| format!("--limit must be a number, got \"{value}\""))?,
                );
            }
            "--dangerous" => args.dangerous = true,
            "--approve-dangerous" | "--yes" => args.approve_dangerous = true,
            "--non-interactive" => args.non_interactive = true,
            "--force" => args.force = true,
            "--force-rerun" => args.force_rerun = true,
            "--clear" => args.clear = true,
            "--verbose" => args.verbose = true,
            "-h" | "--help" => args.positional.push("--help".to_string()),
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other} (see `kancil --help`)"));
            }
            other => args.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(args)
}

fn config_path(args: &Args) -> PathBuf {
    PathBuf::from(args.config.as_deref().unwrap_or(DEFAULT_CONFIG_PATH))
}

/// Load config and validate operators at every start. Returns the config
/// plus resolved (username, uid) pairs for the UID-reuse record check.
type LoadedConfig = (Config, Vec<(String, u32)>);

fn load_config(args: &Args) -> Result<LoadedConfig, (String, u8)> {
    let config = Config::load(&config_path(args)).map_err(|e| (e, 2))?;
    let operators = config.validate_operators().map_err(|e| (e, 2))?;
    // A workspace overlapping state/audit/config/secrets is a config
    // error for every command, not just `run`: `status` must not
    // bless a config that `run` would refuse.
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    validate_workspace_separation(&config, &state_path, &log_path, Some(&config_path(args)))
        .map_err(|e| (e, 2))?;
    Ok((config, operators))
}

fn open_store(
    args: &Args,
    config: &Config,
    operators: &[(String, u32)],
) -> Result<(Store, PathBuf, PathBuf), (String, u8)> {
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    let key = audit_key(config).map_err(|e| (e, 2))?;
    let mut store = Store::open(&state_path, &log_path, key).map_err(|e| (e, 2))?;
    store
        .check_operator_uids(operators, false)
        .map_err(|e| (e, 2))?;
    Ok((store, log_path, state_path))
}

fn cmd_init(args: &Args) -> Result<(), (String, u8)> {
    let path = config_path(args);
    let user = current_username();
    if path.exists() && !args.force {
        // Idempotent re-init: detect existing state, validate operators,
        // repair directories, re-record operator UIDs deliberately,
        // never overwrite config/secrets/database/audit log.
        let config = Config::load(&path).map_err(|e| (e, 2))?;
        let operators = config.validate_operators().map_err(|e| (e, 2))?;
        let workspace = config.workspace_path();
        let log_path = config.log_path(args.log.as_deref());
        let state_path = config.state_path(args.state.as_deref(), &log_path);
        validate_workspace_separation(&config, &state_path, &log_path, Some(&path))
            .map_err(|e| (e, 2))?;
        ensure_private_dir(&workspace).map_err(|e| (e, 2))?;
        let key = audit_key(&config).map_err(|e| (e, 2))?;
        let mut store = Store::open(&state_path, &log_path, key).map_err(|e| (e, 2))?;
        store
            .check_operator_uids(&operators, true)
            .map_err(|e| (e, 2))?;
        store.export_audit().map_err(|e| (e, 2))?;
        println!(
            "already initialized: {} exists and was NOT overwritten",
            path.display()
        );
        println!("operators: {:?}", config.team.operators);
        println!("workspace: {}", workspace.display());
        println!("state: {}", state_path.display());
        println!("log: {}", log_path.display());
        println!("try: kancil status");
        return Ok(());
    }
    let text = EXAMPLE_CONFIG.replace("\"alice\"", &format!("\"{user}\""));
    // Atomic private write: never truncates a hardlink/symlink
    // alias in place, mode 0600, errors propagate.
    write_output_atomic(&path.to_string_lossy(), &text)?;
    let config = Config::load(&path).map_err(|e| (e, 2))?;
    let operators = config.validate_operators().map_err(|e| (e, 2))?;
    let workspace = config.workspace_path();
    ensure_private_dir(&workspace).map_err(|e| (e, 2))?;
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    let key = audit_key(&config).map_err(|e| (e, 2))?;
    let mut store = Store::open(&state_path, &log_path, key).map_err(|e| (e, 2))?;
    store
        .check_operator_uids(&operators, true)
        .map_err(|e| (e, 2))?;
    println!(
        "wrote {} (mock agents, no API key needed, operator: {user})",
        path.display()
    );
    println!("workspace: {}", workspace.display());
    println!("try: kancil run \"Plan a launch checklist\"");
    println!("secrets go in environment variables or 0600 files, never in the config");
    Ok(())
}

fn cmd_run(args: &Args) -> Result<bool, (String, u8)> {
    let (config, operators) = load_config(args)?;
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    // Operator UID-reuse check before any effect.
    {
        let key = audit_key(&config).map_err(|e| (e, 2))?;
        let mut store = Store::open(&state_path, &log_path, key).map_err(|e| (e, 2))?;
        store
            .check_operator_uids(&operators, false)
            .map_err(|e| (e, 2))?;
    }

    let mut cli_tasks: Vec<String> = args.positional.clone();
    if let Some(file) = &args.file {
        let text = read_regular_bounded(file, 16 * 1024 * 1024)?;
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                cli_tasks.push(line.to_string());
            }
        }
    }

    let jobs: Vec<Job> = if !cli_tasks.is_empty() {
        // Identity from the prompt, never from argument position
        // Reordering arguments or shifting --file lines
        // must not move a prompt to a fresh execution identity and
        // bypass an unknown/completed/cancelled hold.
        let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        cli_tasks
            .into_iter()
            .map(|prompt| {
                let occurrence = {
                    let n = seen.entry(prompt.clone()).or_insert(0);
                    let occurrence = *n;
                    *n += 1;
                    occurrence
                };
                Job::Pipeline {
                    id: cli_task_id(&prompt, occurrence),
                    prompt,
                    dangerous: args.dangerous,
                }
            })
            .collect()
    } else if !config.tasks.is_empty() {
        config
            .tasks
            .iter()
            .cloned()
            .map(|task| Job::Assigned { task })
            .collect()
    } else {
        return Err((
            "no tasks: pass task arguments, --file PATH, or define [[tasks]] in the config"
                .to_string(),
            2,
        ));
    };

    let options = RunOptions {
        config_path: Some(config_path(args)),
        approve_dangerous: args.approve_dangerous,
        non_interactive: args.non_interactive,
        force_rerun: args.force_rerun,
    };
    let approver = |request: &kancil::ApprovalRequest| -> bool {
        eprintln!(
            "Approval needed for task {} (pending approval {}).",
            request.task_id, request.approval_id
        );
        eprintln!("Exact action: {}", sanitize_terminal(request.prompt));
        eprintln!("Agents: {}", request.agents.join(", "));
        eprintln!("Action hash: {}", request.action_hash_short);
        eprint!("Approve this exact action? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() {
            return false;
        }
        matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
    };

    let report = run_jobs(
        &config,
        &jobs,
        &log_path,
        &state_path,
        &options,
        &approver,
        &mut |line| println!("{}", sanitize_terminal(line)),
    )
    .map_err(|e| (e, 2))?;

    for (task_id, output) in &report.outputs {
        println!("--- result {task_id} ---");
        println!("{}", sanitize_terminal(output));
    }
    println!(
        "summary: {} job(s) completed, {} skipped (already done), {} step(s), \
         {} tool call(s), {} failed, {} denied, {} unknown, {} cancelled, \
         {} blocked, \
         budget_exceeded={}, {} tokens, ${:.6} estimated cost",
        report.jobs_completed,
        report.jobs_skipped,
        report.steps_completed,
        report.tool_calls_executed,
        report.jobs_failed,
        report.jobs_denied,
        report.jobs_unknown,
        report.jobs_cancelled,
        report.jobs_blocked,
        report.budget_exceeded,
        report.total_tokens,
        report.total_cost_micro as f64 / 1_000_000.0
    );
    println!("log: {}", log_path.display());
    println!("state: {}", state_path.display());
    Ok(report.success())
}

/// USD with up to 6 decimals, trailing zeros trimmed (min 2):
/// a sub-cent cap must never display as $0.00.
fn fmt_usd(value: f64) -> String {
    let text = format!("{value:.6}");
    let trimmed = text.trim_end_matches('0');
    let trimmed = trimmed.trim_end_matches('.');
    match trimmed.split('.').nth(1) {
        Some(frac) if frac.len() >= 2 => trimmed.to_string(),
        Some(frac) => format!("{trimmed}{}", "0".repeat(2 - frac.len())),
        None => format!("{trimmed}.00"),
    }
}

fn cmd_status(args: &Args) -> Result<(), (String, u8)> {
    let (config, operators) = load_config(args)?;
    let (mut store, log_path, state_path) = open_store(args, &config, &operators)?;
    store.recover(&config.team.name).map_err(|e| (e, 2))?;
    let stats = log_stats(&log_path).map_err(|e| (e, 2))?;
    if !args.verbose {
        // Short, plain-language summary for a first-time operator.
        // `--verbose` keeps every detail line below.
        let today = config.budget_date();
        let day = store.budget_totals(Some(&today)).map_err(|e| (e, 2))?;
        let pending = store.pending_approvals().map_err(|e| (e, 2))?;
        let unknown = store.unknown_reservations().map_err(|e| (e, 2))?;
        let held_micro = day
            .reserved_micro
            .saturating_add(day.call_started_micro)
            .saturating_add(day.unknown_micro);
        println!("team: {}", sanitize_terminal(&config.team.name));
        println!(
            "agents: {}",
            config
                .agents
                .iter()
                .map(|a| sanitize_terminal(&a.name))
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "spent today ({today}): ${:.6} ({} tokens, settled = final charge)",
            day.settled_micro as f64 / 1e6,
            day.settled_tokens
        );
        println!(
            "held today: ${:.6} (reserved before calls + uncertain charges; \
             held money still counts against your caps)",
            held_micro as f64 / 1e6
        );
        match config.team.max_cost_usd_per_day {
            Some(max) => println!("daily money cap: ${}", fmt_usd(max)),
            None => println!("daily money cap: none set (set max_cost_usd_per_day)"),
        }
        if let Some(max) = config.team.max_cost_usd {
            println!("global money cap: ${}", fmt_usd(max));
        }
        println!("pending approvals: {}", pending.len());
        for approval in &pending {
            println!(
                "  - approval {} task {}: \"{}\" (kancil approve {} / kancil reject {})",
                approval.id,
                approval.task_id,
                store.safe_preview(&config, &approval.prompt),
                approval.id,
                approval.id
            );
        }
        println!("unknown reservations held: {}", unknown.len());
        for reservation in &unknown {
            println!(
                "  - reservation {} agent {}: ${:.6} possibly charged, not \
                 retried automatically (resolve: kancil budget resolve {} \
                 --charged <usd>|--not-charged --reason \"...\")",
                reservation.id,
                sanitize_terminal(&reservation.agent),
                reservation.reserved_micro as f64 / 1e6,
                reservation.id
            );
        }
        println!(
            "audit entries: {} (kancil log --verify to check)",
            stats.entries
        );
        println!("total tokens recorded: {}", stats.total_tokens);
        println!("workspace: {}", config.workspace_path().display());
        println!("full detail: kancil status --verbose");
        return Ok(());
    }

    println!(
        "warning: single-user CLI mode (no daemon, no OS-user separation yet); \
         anyone running as this OS user can read the state — see README \
         \"Honest v1 limits\""
    );
    println!("team: {}", sanitize_terminal(&config.team.name));
    println!(
        "operators: {}",
        operators
            .iter()
            .map(|(name, uid)| format!("{name} (uid {uid})"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let workspace = config.workspace_path();
    println!("workspace: {}", workspace.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&workspace) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o022 != 0 {
                println!(
                    "warning: workspace mode {mode:03o} is group/world-writable; \
                     file-jail hardlink residual risk applies (see README)"
                );
            }
        }
    }
    if config.team.audit_full_content {
        println!(
            "warning: audit_full_content is ON; audit payloads carry prompt/result \
             summaries instead of hash+length"
        );
    }
    println!(
        "loop bounds: max_steps {}, max_tool_calls {}, deadline {}s, max_delegations {}",
        config.max_steps(None),
        config.max_tool_calls(None),
        config.team.deadline_secs.unwrap_or(1800),
        config.max_delegations()
    );
    if let Some(line) = proxy_status_line(&config) {
        println!("{line}");
    }
    println!("agents ({}):", config.agents.len());
    for agent in &config.agents {
        println!(
            "  - {} [{} / {}] max {} tokens/task, tools [{}], secret: {}{}",
            agent.name,
            agent.provider,
            agent.display_model(),
            agent.token_limit(),
            agent.tools.join(", "),
            agent_secret_status(agent),
            if agent.allow_private_endpoint {
                ", allow_private_endpoint = true"
            } else {
                ""
            }
        );
    }

    let today = config.budget_date();
    let day = store.budget_totals(Some(&today)).map_err(|e| (e, 2))?;
    let global = store.budget_totals(None).map_err(|e| (e, 2))?;
    let fmt_totals = |label: &str, t: &kancil::BudgetTotals| {
        println!(
            "{label}: settled {} tokens/${:.6}, reserved {} tokens/${:.6}, \
             call_started {} tokens/${:.6}, unknown {} tokens/${:.6}",
            t.settled_tokens,
            t.settled_micro as f64 / 1e6,
            t.reserved_tokens,
            t.reserved_micro as f64 / 1e6,
            t.call_started_tokens,
            t.call_started_micro as f64 / 1e6,
            t.unknown_tokens,
            t.unknown_micro as f64 / 1e6
        );
    };
    fmt_totals(&format!("budget today ({today})"), &day);
    fmt_totals("budget global", &global);
    if let Some(max) = config.team.max_total_tokens {
        println!("global token cap: {max}");
    }
    if let Some(max) = config.team.max_cost_usd {
        println!("global money cap: ${max:.6}");
    }
    if let Some(max) = config.team.max_tokens_per_day {
        println!("daily token cap: {max}");
    }
    if let Some(max) = config.team.max_cost_usd_per_day {
        println!("daily money cap: ${max:.6}");
    }

    let pending = store.pending_approvals().map_err(|e| (e, 2))?;
    println!("pending approvals: {}", pending.len());
    for approval in &pending {
        println!(
            "  - approval {} task {} action {} kind {} expires unix {}: \"{}\"{} \
             (kancil approve {} / kancil reject {})",
            approval.id,
            approval.task_id,
            kancil::action_hash_short(&approval.action_hash),
            if approval.kind.is_empty() {
                "task"
            } else {
                &approval.kind
            },
            approval.expires_ts,
            store.safe_preview(&config, &approval.prompt),
            if approval.precondition.is_empty() {
                String::new()
            } else {
                format!(" precondition {}", approval.precondition)
            },
            approval.id,
            approval.id
        );
    }
    let unknown = store.unknown_reservations().map_err(|e| (e, 2))?;
    println!("unknown reservations held: {}", unknown.len());
    let now = kancil::now_unix() as i64;
    for reservation in &unknown {
        println!(
            "  - reservation {} agent {} date {}: {} tokens / ${:.6} held, \
             age {}s (possible charge, not auto-retried; resolve with \
             `kancil budget resolve {} --charged <usd>|--not-charged --reason \"...\"`)",
            reservation.id,
            reservation.agent,
            reservation.date,
            reservation.reserved_tokens,
            reservation.reserved_micro as f64 / 1e6,
            (now - reservation.created_ts).max(0),
            reservation.id
        );
    }

    let backlog = store.audit_backlog().map_err(|e| (e, 2))?;
    println!("audit export backlog: {backlog} unexported entr(ies)");
    match store.latest_anchor().map_err(|e| (e, 2))? {
        Some(anchor) => println!(
            "latest hash anchor: seq {} {} (not a signature; copy it off-host)",
            anchor.seq,
            &anchor.hash[..12.min(anchor.hash.len())]
        ),
        None => println!(
            "latest hash anchor: none (run `kancil log --anchor-out anchor.json` \
             and copy it off-host)"
        ),
    }
    println!("log: {}", log_path.display());
    println!("state: {}", state_path.display());
    println!("recorded entries: {}", stats.entries);
    println!(
        "tasks finished: {}, tasks skipped: {}, completed steps: {}, \
         failed: {}, denied: {}, budget stops: {}",
        stats.task_finished,
        stats.task_skipped,
        stats.agent_finished,
        stats.task_failed,
        stats.approval_denied,
        stats.budget_stop
    );
    println!("total tokens recorded: {}", stats.total_tokens);
    Ok(())
}

fn cmd_log(args: &Args) -> Result<bool, (String, u8)> {
    let cfg_path = config_path(args);
    let (log_path, state_path, config) = if cfg_path.exists() {
        let (config, operators) = load_config(args)?;
        let log_path = config.log_path(args.log.as_deref());
        let state_path = config.state_path(args.state.as_deref(), &log_path);
        // Anchor creation needs the store (and operator validation).
        if let Some(out) = &args.anchor_out {
            reject_output_alias(out, &cfg_path, &state_path, &log_path)?;
            let (mut store, _, _) = open_store(args, &config, &operators)?;
            let anchor = store.create_anchor().map_err(|e| (e, 2))?;
            write_output_atomic(out, &anchor.to_json())?;
            println!(
                "hash anchor written to {out}: seq {} {} (not a signature; \
                 copy it off-host)",
                anchor.seq,
                &anchor.hash[..12.min(anchor.hash.len())]
            );
            return Ok(true);
        }
        (log_path, Some(state_path), Some(config))
    } else {
        if args.anchor_out.is_some() {
            return Err((
                "log --anchor-out needs a config (run `kancil init` first)".to_string(),
                2,
            ));
        }
        (
            PathBuf::from(args.log.as_deref().unwrap_or(DEFAULT_LOG_PATH)),
            args.state.as_ref().map(PathBuf::from),
            None,
        )
    };

    if args.verify {
        let key = match &config {
            Some(config) => audit_key(config).map_err(|e| (e, 2))?,
            None => match std::env::var("KANCIL_AUDIT_KEY") {
                Ok(v) if !v.trim().is_empty() => Some(v.into_bytes()),
                _ => None,
            },
        };
        let anchor = match &args.anchor {
            Some(path) => {
                let text = read_regular_bounded(path, 65_536)?;
                Some(AuditAnchor::from_json(&text).map_err(|e| (e, 2))?)
            }
            None => None,
        };
        return match verify_log_with_options(
            &log_path,
            state_path.as_deref(),
            key.as_deref(),
            anchor.as_ref(),
            args.allow_legacy_until,
        ) {
            Ok(report) => {
                println!(
                    "audit verify OK: {} entries, last seq {}, chain {}",
                    report.entries, report.last_seq, report.hash_alg
                );
                if anchor.is_some() {
                    println!("verified against hash anchor (not a signature)");
                }
                if report.db_checked {
                    println!(
                        "note: tail truncation checked against the state DB; \
                         a hash anchor copied off-host (`log --anchor-out`) \
                         detects changes to both"
                    );
                } else {
                    println!(
                        "WARNING: no state DB was supplied (no config and no \
                         --state), so tail truncation was NOT checked against \
                         the DB; only the hash chain{} was verified",
                        if anchor.is_some() { " and anchor" } else { "" }
                    );
                }
                Ok(true)
            }
            Err(message) => {
                eprintln!("{message}");
                Ok(false)
            }
        };
    }

    let filter = args.replay.as_ref().or(args.task_filter.as_ref());
    // Streaming tail: at most `limit` entries retained (M20).
    let limit = if args.replay.is_some() {
        args.limit.unwrap_or(10_000).min(10_000)
    } else {
        args.limit.unwrap_or(20).min(10_000)
    };
    let (entries, matched) =
        read_log_tail(&log_path, limit, filter.map(|s| s.as_str())).map_err(|e| (e, 2))?;
    if entries.is_empty() {
        println!("no log entries yet ({})", log_path.display());
        return Ok(true);
    }
    for entry in &entries {
        println!(
            "#{} {} {:<18} agent={:<12} task={:<10} {:<16} {} tokens  {}",
            entry.seq,
            entry.ts_unix,
            entry.event,
            entry.agent,
            entry.task_id,
            entry.status,
            entry.total_tokens,
            kancil::summarize(&entry.result_summary, 80)
        );
    }
    println!(
        "({} of {} entries, {})",
        entries.len(),
        matched,
        log_path.display()
    );
    Ok(true)
}

fn cmd_decide(args: &Args, approve: bool) -> Result<bool, (String, u8)> {
    let selector = args.positional.first().ok_or_else(|| {
        (
            format!(
                "usage: kancil {} <approval-id> (see `kancil status`)",
                if approve { "approve" } else { "reject" }
            ),
            2,
        )
    })?;
    let (config, operators) = load_config(args)?;
    let (mut store, _, _) = open_store(args, &config, &operators)?;
    match store.decide_approval(&config, selector, approve) {
        Ok(description) => {
            println!("{description}");
            if approve {
                println!("re-run the exact task to consume this approval once");
            }
            Ok(true)
        }
        Err(message) => {
            eprintln!("error: {message}");
            Ok(false)
        }
    }
}

fn cmd_task(args: &Args) -> Result<bool, (String, u8)> {
    let sub = args.positional.first().map(|s| s.as_str()).unwrap_or("");
    let (config, operators) = load_config(args)?;
    let (mut store, _, _) = open_store(args, &config, &operators)?;
    match sub {
        "list" => {
            store.recover(&config.team.name).map_err(|e| (e, 2))?;
            let tasks = store.task_list().map_err(|e| (e, 2))?;
            if tasks.is_empty() {
                println!("no recorded tasks yet");
            }
            for (task_id, status, tokens, micro, job_key) in tasks {
                println!(
                    "{task_id} {status} {tokens} tokens ${:.6} job {}",
                    micro as f64 / 1e6,
                    &job_key[..12.min(job_key.len())]
                );
            }
            let pending = store.pending_approvals().map_err(|e| (e, 2))?;
            for approval in &pending {
                println!(
                    "{} awaiting_approval (approval {})",
                    approval.task_id, approval.id
                );
            }
            Ok(true)
        }
        "cancel" => {
            let task_id = args.positional.get(1).ok_or_else(|| {
                (
                    "usage: kancil task cancel <task-id> [--reason TEXT]".to_string(),
                    2,
                )
            })?;
            let reason = args.reason.as_deref().unwrap_or("operator cancel");
            match store.cancel_task_selected(&config, task_id, reason, args.job.as_deref()) {
                Ok(description) => {
                    println!("{description}");
                    Ok(true)
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    Ok(false)
                }
            }
        }
        "resolve-unknown" => {
            let task_id = args.positional.get(1).ok_or_else(|| {
                (
                    "usage: kancil task resolve-unknown <task-id> --job PREFIX --reason TEXT"
                        .to_string(),
                    2,
                )
            })?;
            let job = args
                .job
                .as_deref()
                .ok_or_else(|| ("task resolve-unknown requires --job PREFIX".to_string(), 2))?;
            let reason = args.reason.as_deref().unwrap_or("");
            match store.resolve_unknown_tool(&config, task_id, job, reason) {
                Ok(description) => {
                    println!("{description}");
                    Ok(true)
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    Ok(false)
                }
            }
        }
        _ => Err((
            "usage: kancil task list | kancil task cancel <task-id> | \
             kancil task resolve-unknown <task-id> --job PREFIX --reason TEXT"
                .to_string(),
            2,
        )),
    }
}

fn cmd_identity_fence(args: &Args) -> Result<bool, (String, u8)> {
    if !args.clear {
        return Err((
            "usage: kancil identity-fence --clear --reason TEXT".to_string(),
            2,
        ));
    }
    if args.reason.as_deref().unwrap_or("").trim().is_empty() {
        return Err((
            "identity-fence --clear requires --reason TEXT (what was reconciled)".to_string(),
            2,
        ));
    }
    let (config, operators) = load_config(args)?;
    let (mut store, _, _) = open_store(args, &config, &operators)?;
    // Record the ACTUAL caller (validate_operators already proved
    // the current user is a listed operator), never operators[0].
    let caller = current_username();
    let reason = args.reason.as_deref().unwrap_or("");
    match store.clear_identity_fence(&config, &caller, reason) {
        Ok(true) => {
            println!("identity fence cleared; runs are admitted again");
            Ok(true)
        }
        Ok(false) => {
            println!("no identity fence is set");
            Ok(true)
        }
        Err(e) => Err((e, 2)),
    }
}

fn cmd_budget(args: &Args) -> Result<bool, (String, u8)> {
    let sub = args.positional.first().map(|s| s.as_str()).unwrap_or("");
    let (config, operators) = load_config(args)?;
    let (mut store, log_path, state_path) = open_store(args, &config, &operators)?;
    match sub {
        "export" => {
            if let Some(out) = &args.out {
                reject_output_alias(out, &config_path(args), &state_path, &log_path)?;
            }
            store.recover(&config.team.name).map_err(|e| (e, 2))?;
            let records = store.reservation_records().map_err(|e| (e, 2))?;
            let today = config.budget_date();
            let day = store.budget_totals(Some(&today)).map_err(|e| (e, 2))?;
            let global = store.budget_totals(None).map_err(|e| (e, 2))?;
            let totals = |t: &kancil::BudgetTotals| {
                serde_json::json!({
                    "settled_tokens": t.settled_tokens,
                    "settled_micro": t.settled_micro,
                    "reserved_tokens": t.reserved_tokens,
                    "reserved_micro": t.reserved_micro,
                    "call_started_tokens": t.call_started_tokens,
                    "call_started_micro": t.call_started_micro,
                    "unknown_tokens": t.unknown_tokens,
                    "unknown_micro": t.unknown_micro,
                })
            };
            let export = serde_json::json!({
                "team": config.team.name,
                "date": today,
                "caps": {
                    "global_tokens": config.team.max_total_tokens,
                    "global_micro": config.team.max_cost_usd.map(kancil::usd_to_micro),
                    "per_day_tokens": config.team.max_tokens_per_day,
                    "per_day_micro": config.team.max_cost_usd_per_day.map(kancil::usd_to_micro),
                    "per_task_tokens": config.team.max_tokens_per_task,
                    "per_task_micro": config.team.max_cost_usd_per_task.map(kancil::usd_to_micro),
                },
                "totals_today": totals(&day),
                "totals_global": totals(&global),
                "invariant": "admission: settled + reserved + call_started + unknown + worst case <= cap in every scope; provider overruns settle at the true amount and halt",
                "reservations": records,
            });
            let text = serde_json::to_string_pretty(&export).unwrap_or_default();
            match &args.out {
                Some(path) => {
                    write_output_atomic(path, &text)?;
                    println!(
                        "budget ledger exported to {path} ({} reservations)",
                        records.len()
                    );
                }
                None => println!("{text}"),
            }
            Ok(true)
        }
        "resolve" => {
            let id_text = args.positional.get(1).ok_or_else(|| {
                (
                    "usage: kancil budget resolve <reservation-id> \
                     (--charged USD | --not-charged) --reason TEXT"
                        .to_string(),
                    2,
                )
            })?;
            let id: i64 = id_text.parse().map_err(|_| {
                (
                    format!("reservation id must be a number, got {id_text:?}"),
                    2,
                )
            })?;
            let reason = args.reason.as_deref().ok_or_else(|| {
                (
                    "budget resolve requires --reason \"...\" (mandatory)".to_string(),
                    2,
                )
            })?;
            let charged = match (&args.charged, args.not_charged) {
                (Some(amount), false) => Some(parse_usd_to_micro(amount).map_err(|e| (e, 2))?),
                (None, true) => None,
                _ => {
                    return Err((
                        "budget resolve needs exactly one of --charged USD or --not-charged"
                            .to_string(),
                        2,
                    ))
                }
            };
            match store.resolve_unknown(&config, id, charged, reason) {
                Ok(description) => {
                    println!("{description}");
                    Ok(true)
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    Ok(false)
                }
            }
        }
        _ => Err((
            "usage: kancil budget export | kancil budget resolve <id> \
             (--charged USD | --not-charged) --reason TEXT"
                .to_string(),
            2,
        )),
    }
}

fn cmd_provider(args: &Args) -> Result<bool, (String, u8)> {
    let sub = args.positional.first().map(|s| s.as_str()).unwrap_or("");
    if sub != "check" {
        return Err((
            "usage: kancil provider check [--agent NAME] [--live-completion]".to_string(),
            2,
        ));
    }
    let (config, operators) = load_config(args)?;
    let agents: Vec<&kancil::Agent> = match &args.agent {
        Some(name) => vec![config
            .agent(name)
            .ok_or_else(|| (format!("unknown agent {name:?}"), 2))?],
        None => config.agents.iter().collect(),
    };
    if !args.live_completion {
        println!("provider check (probe-only: no billable call, no reservation)");
        for agent in agents {
            for line in provider_check(&config, agent) {
                println!("{line}");
            }
        }
        return Ok(true);
    }
    // Explicit opt-in: minimal completion through reservation/settlement.
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    {
        let key = audit_key(&config).map_err(|e| (e, 2))?;
        let mut store = Store::open(&state_path, &log_path, key).map_err(|e| (e, 2))?;
        store
            .check_operator_uids(&operators, false)
            .map_err(|e| (e, 2))?;
    }
    let mut all_ok = true;
    for agent in agents {
        let mut single = config.clone();
        let mut probe_agent = (*agent).clone();
        probe_agent.max_tokens_per_task = Some(16);
        probe_agent.tools = Vec::new();
        #[cfg(feature = "mock-test-behaviours")]
        {
            probe_agent.mock_tool_call = None;
        }
        single.agents = vec![probe_agent];
        single.tasks = Vec::new();
        let jobs = vec![Job::Pipeline {
            id: format!("provider-check-{}", agent.name),
            prompt: format!(
                "Reply with the single word: ok (probe {})",
                kancil::now_unix()
            ),
            dangerous: false,
        }];
        let options = RunOptions {
            config_path: Some(config_path(args)),
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: true,
        };
        println!(
            "provider check --live-completion for agent {} (through reservation/caps)",
            agent.name
        );
        let report = run_jobs(
            &single,
            &jobs,
            &log_path,
            &state_path,
            &options,
            &|_| false,
            &mut |line| println!("{line}"),
        )
        .map_err(|e| (e, 2))?;
        all_ok = all_ok && report.success();
    }
    Ok(all_ok)
}

fn cmd_backup(args: &Args) -> Result<bool, (String, u8)> {
    if args.state.is_some() || args.log.is_some() {
        return Err((
            "backup does not accept --state/--log overrides: the snapshot must \
             match the config's own state/log so restore is consistent"
                .to_string(),
            2,
        ));
    }
    // Pin the config ONCE: operators, destinations, audit key, and
    // the stored snapshot config all come from this single parse,
    // so a concurrent config/key-source change cannot split them.
    let cfg_path = config_path(args);
    let (config, pinned_text) = Config::load_pinned(&cfg_path).map_err(|e| (e, 2))?;
    let operators = config.validate_operators().map_err(|e| (e, 2))?;
    let log_path = config.log_path(args.log.as_deref());
    let state_path = config.state_path(args.state.as_deref(), &log_path);
    validate_workspace_separation(&config, &state_path, &log_path, Some(&cfg_path))
        .map_err(|e| (e, 2))?;
    let key = audit_key(&config).map_err(|e| (e, 2))?;
    {
        let mut store = Store::open(&state_path, &log_path, key.clone()).map_err(|e| (e, 2))?;
        store
            .check_operator_uids(&operators, false)
            .map_err(|e| (e, 2))?;
    }
    let dir = args
        .positional
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!(".kancil/backup-{}", kancil::now_unix())));
    let manifest = kancil::backup(
        &config,
        &pinned_text,
        &cfg_path,
        &state_path,
        &log_path,
        key,
        &dir,
        args.force,
    )
    .map_err(|e| (e, 2))?;
    println!(
        "backup written to {} (audit seq {}, {} files; SENSITIVE: contains task \
         prompts/replies from the DB — secret files are not copied, store it privately)",
        dir.display(),
        manifest.audit_seq,
        manifest.files.len()
    );
    for file in &manifest.files {
        println!(
            "  {} {} bytes sha256:{}",
            file.name,
            file.bytes,
            &file.sha256[..12]
        );
    }
    Ok(true)
}

fn cmd_restore(args: &Args) -> Result<bool, (String, u8)> {
    if args.state.is_some() || args.log.is_some() {
        return Err((
            "restore does not accept --state/--log overrides: destinations \
             always follow the backed-up config, so the installed config, \
             state, log and recovery journal can never disagree"
                .to_string(),
            2,
        ));
    }
    let dir = args.positional.first().ok_or_else(|| {
        (
            "usage: kancil restore <backup-dir> [--force]".to_string(),
            2,
        )
    })?;
    let cfg_path = config_path(args);
    // Destinations ALWAYS come from the backed-up config, so the
    // installed state/log are where the restored config looks.
    let backed_config_path = PathBuf::from(dir).join("kancil.toml");
    let backed = Config::load(&backed_config_path).map_err(|e| {
        (
            format!("cannot load backed-up config for restore destinations: {e}"),
            2,
        )
    })?;
    backed.validate_operators().map_err(|e| (e, 2))?;
    let log_path = backed.log_path(None);
    let state_path = backed.state_path(None, &log_path);
    validate_workspace_separation(&backed, &state_path, &log_path, Some(&cfg_path))
        .map_err(|e| (e, 2))?;
    // A backup inside the workspace was reachable by jailed file
    // tools; its manifest is unsigned, so refuse to restore from
    // there rather than trusting possibly agent-tampered bytes.
    // Check the CURRENT config's workspace too: the backed config
    // is itself untrusted, so its workspace field alone proves
    // nothing about where the backup sat.
    if cfg_path.exists() {
        let (current, _) = load_config(args)?;
        let dir_id = resolve_path_identity(&PathBuf::from(dir));
        let ws_id = resolve_path_identity(&current.workspace_path());
        if dir_id.starts_with(&ws_id)
            || kancil::identity_contains(&current.workspace_path(), &PathBuf::from(dir))
        {
            return Err((
                format!(
                    "backup dir {dir} is inside the current workspace {}; \
                     refusing to restore from a location file tools could reach",
                    current.workspace_path().display()
                ),
                2,
            ));
        }
    }
    {
        let dir_id = resolve_path_identity(&PathBuf::from(dir));
        let ws_id = resolve_path_identity(&backed.workspace_path());
        if dir_id.starts_with(&ws_id)
            || kancil::identity_contains(&backed.workspace_path(), &PathBuf::from(dir))
        {
            return Err((
                format!(
                    "backup dir {dir} is inside the workspace {}; refusing \
                     to restore from a location file tools could reach",
                    backed.workspace_path().display()
                ),
                2,
            ));
        }
    }
    let mut extra_fences: Vec<PathBuf> = Vec::new();
    if cfg_path.exists() {
        let (config, operators) = load_config(args)?;
        let current_log = config.log_path(None);
        let current_state = config.state_path(None, &current_log);
        // Fence the current state too when destinations differ, so
        // an already-open process on it cannot start new work
        // during a forced restore (H15).
        if kancil::canonical_file_path(&current_state) != kancil::canonical_file_path(&state_path) {
            extra_fences.push(current_state.clone());
        }
        let state_missing_or_empty = std::fs::metadata(&current_state)
            .map(|m| m.len() == 0)
            .unwrap_or(true);
        if state_missing_or_empty && !args.force {
            return Err((
                format!(
                    "current config exists but its state DB {} is missing; \
                     refusing restore without --force (explicit acknowledgement \
                     of recovery into a missing ledger; operator UID records \
                     cannot be checked against a missing DB)",
                    current_state.display()
                ),
                2,
            ));
        }
        if (kancil::resolve_path_identity(&current_state)
            != kancil::resolve_path_identity(&state_path)
            || kancil::resolve_path_identity(&current_log)
                != kancil::resolve_path_identity(&log_path))
            && !args.force
        {
            return Err((
                format!(
                    "current config points at state {} / log {} but the backed-up \
                     config points at {} / {}; refusing an inconsistent restore \
                     without --force (destinations always follow the backed-up config)",
                    current_state.display(),
                    current_log.display(),
                    state_path.display(),
                    log_path.display()
                ),
                2,
            ));
        }
        // Operator/UID validation against live state. A live state
        // that cannot be opened bypasses the UID-reuse check ONLY
        // with explicit --force acknowledgement. A missing/empty
        // ledger has no UID history to check: with --force it is
        // acknowledged and skipped WITHOUT opening it (opening a
        // zero-byte file would initialize a schema into it and
        // then fail the UID check, a dead end).
        // An interrupted-restore journal for the current or
        // destination state means THIS restore command is the
        // recovery path: opening live state would refuse on its
        // own fence and strand the restore forever. Skip the live
        // UID open; restore_fenced re-fences, validates the staged
        // snapshot (including operator UID records) before install.
        let journal_exists = sidecar_path(
            &kancil::canonical_file_path(&current_state),
            ".restore-journal",
        )
        .exists()
            || sidecar_path(
                &kancil::canonical_file_path(&state_path),
                ".restore-journal",
            )
            .exists();
        if journal_exists && !args.force {
            return Err((
                "an interrupted restore journal exists; completing it \
                 skips the live operator-UID check, so re-run restore \
                 with --force to acknowledge explicitly"
                    .to_string(),
                2,
            ));
        }
        if (state_missing_or_empty && args.force) || journal_exists {
            if journal_exists {
                eprintln!(
                    "warning: an interrupted restore journal exists; \
                     proceeding with recovery restore to complete it"
                );
            } else {
                eprintln!(
                    "warning: current state DB {} is missing/empty; --force \
                     given, proceeding with recovery restore (no recorded \
                     operator UID history exists to check; re-run `kancil \
                     init` after restore to re-record deliberately)",
                    current_state.display()
                );
            }
            let manifest = kancil::restore_fenced(
                &PathBuf::from(dir),
                &cfg_path,
                &state_path,
                &log_path,
                args.force,
                &extra_fences,
            )
            .map_err(|e| (e, 2))?;
            println!(
                "restored from {dir} (audit seq {}, {} files; checksums and DB \
                 integrity verified before replacing anything; pending/approved \
                 approvals invalidated; post-snapshot paid/completed history \
                 carried over the snapshot so no paid call can replay)",
                manifest.audit_seq,
                manifest.files.len()
            );
            println!("try: kancil init && kancil status && kancil log --verify");
            return Ok(true);
        }
        let key = audit_key(&config).map_err(|e| (e, 2))?;
        match Store::open(&current_state, &current_log, key) {
            Ok(mut store) => {
                store
                    .check_operator_uids(&operators, false)
                    .map_err(|e| (e, 2))?;
            }
            Err(e) if args.force => {
                eprintln!(
                    "warning: live state cannot be opened ({e}); --force given, \
                     proceeding with recovery restore (UID-reuse check bypassed \
                     by explicit operator acknowledgement)"
                );
            }
            Err(e) => {
                return Err((
                    format!(
                        "live state cannot be opened ({e}); refusing recovery \
                         restore without --force (the UID-reuse check cannot run)"
                    ),
                    2,
                ));
            }
        }
    }
    let manifest = kancil::restore_fenced(
        &PathBuf::from(dir),
        &cfg_path,
        &state_path,
        &log_path,
        args.force,
        &extra_fences,
    )
    .map_err(|e| (e, 2))?;
    println!(
        "restored from {dir} (audit seq {}, {} files; checksums and DB \
         integrity verified before replacing anything; pending/approved \
         approvals invalidated; post-snapshot paid/completed history \
         carried over the snapshot so no paid call can replay)",
        manifest.audit_seq,
        manifest.files.len()
    );
    println!("try: kancil status && kancil log --verify");
    Ok(true)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = argv.first().map(|s| s.as_str()).unwrap_or("--help");

    let result: Result<bool, (String, u8)> = match command {
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            Ok(true)
        }
        "-V" | "--version" | "version" => {
            println!("kancil {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        "init" | "run" | "status" | "log" | "approve" | "reject" | "task" | "budget"
        | "identity-fence" | "provider" | "backup" | "restore" => match parse_args(&argv[1..]) {
            Err(e) => Err((e, 2)),
            Ok(args) => {
                if args.positional.iter().any(|p| p == "--help") && command != "run" {
                    print!("{HELP}");
                    Ok(true)
                } else {
                    match command {
                        "init" => cmd_init(&args).map(|_| true),
                        "run" => cmd_run(&args),
                        "status" => cmd_status(&args).map(|_| true),
                        "log" => cmd_log(&args),
                        "approve" => cmd_decide(&args, true),
                        "reject" => cmd_decide(&args, false),
                        "task" => cmd_task(&args),
                        "budget" => cmd_budget(&args),
                        "provider" => cmd_provider(&args),
                        "backup" => cmd_backup(&args),
                        "identity-fence" => cmd_identity_fence(&args),
                        _ => cmd_restore(&args),
                    }
                }
            }
        },
        other => Err((format!("unknown command: {other} (see `kancil --help`)"), 2)),
    };

    match result {
        Ok(true) => ExitCode::from(0),
        Ok(false) => ExitCode::from(1),
        Err((message, code)) => {
            eprintln!("error: {message}");
            ExitCode::from(code)
        }
    }
}
