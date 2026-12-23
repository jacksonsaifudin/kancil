//! Guarantee tests: file jail, approvals, budget, audit, backup.

use kancil::{
    classify_http_status, classify_transport, parse_usd_to_micro, read_log, run_jobs,
    truncate_messages, verify_log_with_anchor, ChatMessage, Config, Job, Pricing, RunOptions,
    Store, ToolCall,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kancil-v1-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn current_user() -> String {
    let out = Command::new("id").arg("-un").output().expect("id -un");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn kancil(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kancil"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run kancil")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// One mock agent config with absolute workspace inside `dir`.
fn config(dir: &Path, team_extra: &str, agent_extra: &str) -> Config {
    let text = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\nmax_total_tokens = 1000000\n{team_extra}\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n{agent_extra}\n",
        current_user(),
        dir.join("ws").display()
    );
    Config::parse(&text).expect("config parses")
}

fn options() -> RunOptions {
    RunOptions {
        config_path: None,
        approve_dangerous: false,
        non_interactive: true,
        force_rerun: false,
    }
}

fn job(prompt: &str) -> Vec<Job> {
    vec![Job::Pipeline {
        id: "task-1".to_string(),
        prompt: prompt.to_string(),
        dangerous: false,
    }]
}

fn run(cfg: &Config, dir: &Path, prompt: &str) -> kancil::RunReport {
    run_jobs(
        cfg,
        &job(prompt),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run_jobs")
}

#[test]
fn file_write_tool_loop_and_readback() {
    let dir = workdir("tool-write");
    let cfg = config(
        &dir,
        "",
        "tools = [\"file_write\", \"file_read\", \"file_list\"]\n\
         mock_tool_call = '{\"name\":\"file_write\",\"arguments\":{\"path\":\"notes.txt\",\"content\":\"hello jail\"}}'",
    );
    let report = run(&cfg, &dir, "write the note");
    assert!(report.success(), "{report:?}");
    assert_eq!(report.tool_calls_executed, 1);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/notes.txt")).unwrap(),
        "hello jail"
    );
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().any(|e| e.event == "tool_intent"));
    assert!(entries.iter().any(|e| e.event == "tool_finished"));
    // Audit payloads are hash+length: file content never appears.
    let log_text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(!log_text.contains("hello jail"), "{log_text}");
}

#[test]
fn file_delete_needs_approval_bound_to_precondition() {
    let dir = workdir("tool-delete");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    std::fs::set_permissions(
        dir.join("ws"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(dir.join("ws/victim.txt"), "original").unwrap();
    let cfg = config(
        &dir,
        "",
        "tools = [\"file_delete\"]\n\
         mock_tool_call = '{\"name\":\"file_delete\",\"arguments\":{\"path\":\"victim.txt\"}}'",
    );
    // No approval: denied, file untouched, pending approval queued.
    let report = run(&cfg, &dir, "delete victim");
    assert_eq!(report.jobs_denied, 1);
    assert!(dir.join("ws/victim.txt").exists());
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    let first_id = pending[0].id;
    store
        .decide_approval(&cfg, &first_id.to_string(), true)
        .unwrap();
    drop(store);
    // Target changed after approval: precondition mismatch, still refused,
    // a fresh approval is required.
    std::fs::write(dir.join("ws/victim.txt"), "changed!").unwrap();
    let report = run(&cfg, &dir, "delete victim");
    assert_eq!(report.jobs_denied, 1, "{report:?}");
    assert!(dir.join("ws/victim.txt").exists());
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(
        entries.iter().any(|e| e.event == "approval_pending"),
        "fresh approval must be queued"
    );
    // Approve the fresh (exact, current-precondition) request and re-run:
    // deletes exactly once.
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    store
        .decide_approval(&cfg, &pending[0].id.to_string(), true)
        .unwrap();
    drop(store);
    let report = run(&cfg, &dir, "delete victim");
    assert!(report.success(), "{report:?}");
    assert!(!dir.join("ws/victim.txt").exists());
}

#[test]
fn tool_not_in_policy_is_denied_and_audited() {
    let dir = workdir("tool-denied");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    std::fs::set_permissions(
        dir.join("ws"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(dir.join("ws/secret.txt"), "s").unwrap();
    // Agent may only list; mock tries to read.
    let cfg = config(
        &dir,
        "",
        "tools = [\"file_list\"]\n\
         mock_tool_call = '{\"name\":\"file_read\",\"arguments\":{\"path\":\"secret.txt\"}}'",
    );
    let report = run(&cfg, &dir, "read secret");
    assert!(report.success(), "{report:?}");
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().any(|e| e.event == "tool_denied"));
}

#[test]
fn loop_bounds_park_the_task() {
    let dir = workdir("bounds");
    let cfg = config(
        &dir,
        "max_tool_calls = 2\n",
        "tools = [\"file_list\"]\nmock_tool_call_always = true\n\
         mock_tool_call = '{\"name\":\"file_list\",\"arguments\":{\"path\":\"\"}}'",
    );
    let report = run(&cfg, &dir, "list forever");
    assert_eq!(report.jobs_failed, 1);
    assert_eq!(report.tool_calls_executed, 2);
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().any(|e| e.event == "bound_hit"));
}

#[test]
fn retry_classification_never_double_charges() {
    assert_eq!(classify_http_status(429, &[429, 503]), "retryable");
    assert_eq!(classify_http_status(503, &[429, 503]), "retryable");
    assert_eq!(classify_http_status(500, &[429, 503]), "unknown");
    assert_eq!(classify_http_status(503, &[]), "unknown");
    assert_eq!(classify_http_status(400, &[429]), "unknown");
    assert_eq!(classify_transport("request timed out"), "unknown");
    assert_eq!(classify_http_status(408, &[]), "unknown");
    assert_eq!(classify_http_status(429, &[]), "unknown");
    assert_eq!(
        classify_transport("failed to lookup address information"),
        "retryable"
    );
    assert_eq!(classify_transport("dns error in url"), "unknown");
    assert_eq!(classify_transport("connection reset by peer"), "unknown");

    // Documented 429 once, then success: fresh reservation per attempt.
    let dir = workdir("retry-429");
    let cfg = config(
        &dir,
        "",
        "mock_http_status = 429\nmock_failures_before_success = 1\n\
         rejection_before_processing_statuses = [429, 503]",
    );
    let report = run(&cfg, &dir, "retry me");
    assert!(report.success(), "{report:?}");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let records = store.reservation_records().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].status, "released");
    assert_eq!(records[1].status, "settled");
    assert!(records.iter().all(|r| r.call_started_ts.is_some()));

    // Undocumented 503: ambiguous -> unknown, held, no auto-retry.
    let dir = workdir("unknown-503");
    let cfg = config(
        &dir,
        "",
        "mock_http_status = 503\nmock_failures_before_success = 1",
    );
    let report = run(&cfg, &dir, "maybe charged");
    assert_eq!(report.jobs_unknown, 1);
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let unknown = store.unknown_reservations().unwrap();
    assert_eq!(unknown.len(), 1);
    // Reason is mandatory.
    assert!(store
        .resolve_unknown(&cfg, unknown[0].id, None, "  ")
        .is_err());
    // Resolve not-charged with a reason; the step may then re-run.
    store
        .resolve_unknown(
            &cfg,
            unknown[0].id,
            None,
            "provider dashboard shows no charge",
        )
        .unwrap();
    assert!(store.unknown_reservations().unwrap().is_empty());
    drop(store);
    let report = run(&cfg, &dir, "maybe charged");
    assert!(report.success(), "{report:?}");
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().any(|e| e.event == "budget_resolved"));
}

#[test]
fn malformed_and_missing_usage_fail_closed() {
    let dir = workdir("malformed");
    let cfg = config(&dir, "", "mock_malformed = true");
    let report = run(&cfg, &dir, "garble");
    assert_eq!(report.jobs_unknown, 1);

    let dir = workdir("no-usage");
    let cfg = config(&dir, "", "mock_no_usage = true");
    let report = run(&cfg, &dir, "no usage");
    assert!(report.success(), "{report:?}");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let records = store.reservation_records().unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].estimated);
    assert_eq!(
        records[0].settled_micro,
        Some(records[0].reserved_micro),
        "absent usage settles at the reserved worst case"
    );
}

#[test]
fn pricing_settlement_never_double_counts() {
    let pricing = Pricing {
        input: 1000,
        output: 2000,
        cached_input: 100,
        reasoning: 3000,
        per_request: 50,
    };
    // prompt 1000 (400 cached), completion 500 (200 reasoning, included):
    // 600*1 + 400*0.1 + 300*2 + 200*3 + 0.05 USD-thousandths in micro:
    // 600 + 40 + 600 + 600 + 50 = 1890 micro.
    assert_eq!(pricing.settle_micro(1000, 400, 500, 200, true), 1890);
    // Reasoning separate: 600 + 40 + 1000 + 600 + 50 = 2290.
    assert_eq!(pricing.settle_micro(1000, 400, 500, 200, false), 2290);
    assert_eq!(parse_usd_to_micro("0.25").unwrap(), 250_000);
    assert_eq!(parse_usd_to_micro("5").unwrap(), 5_000_000);
    assert!(parse_usd_to_micro("1.1234567").is_err());
    assert!(parse_usd_to_micro("-1").is_err());
}

#[test]
fn truncation_preserves_tool_pairs() {
    let mut messages = vec![
        ChatMessage::new("system", "sys"),
        ChatMessage::new("user", "the task statement"),
    ];
    for i in 0..6 {
        let mut assistant = ChatMessage::new("assistant", &"x".repeat(200));
        assistant.tool_calls = vec![ToolCall {
            id: format!("call-{i}"),
            name: "file_read".to_string(),
            arguments: serde_json::json!({"path": "a.txt"}),
        }];
        messages.push(assistant);
        messages.push(ChatMessage::tool_result(
            &format!("call-{i}"),
            &"y".repeat(200),
        ));
    }
    messages.push(ChatMessage::new("user", "continue"));
    let (out, before, after) = truncate_messages(&messages, 600);
    assert!(after < before);
    assert_eq!(out[0].role, "system");
    assert_eq!(out[1].content, "the task statement");
    // No orphan tool results, no dangling tool calls.
    for (i, m) in out.iter().enumerate() {
        if m.role == "tool" {
            assert!(
                i > 0 && !out[i - 1].tool_calls.is_empty(),
                "orphan tool result at {i}"
            );
        }
        if !m.tool_calls.is_empty() {
            assert!(
                i + 1 < out.len() && out[i + 1].role == "tool",
                "dangling tool call at {i}"
            );
        }
    }
}

#[test]
fn anchor_detects_truncation_and_partial_line_recovers() {
    let dir = workdir("anchor");
    let cfg = config(&dir, "", "");
    let report = run(&cfg, &dir, "anchor me");
    assert!(report.success());
    let log = dir.join("log.jsonl");
    let state = dir.join("state.db");
    let mut store = Store::open(&state, &log, None).unwrap();
    let anchor = store.create_anchor().unwrap();
    assert_eq!(anchor.kind, "hash-anchor-not-a-signature");
    drop(store);
    // Intact log verifies against the anchor.
    verify_log_with_anchor(&log, Some(&state), None, Some(&anchor)).unwrap();
    // Truncated tail fails against the anchor.
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&log, format!("{}\n", lines[..lines.len() - 1].join("\n"))).unwrap();
    assert!(verify_log_with_anchor(&log, None, None, Some(&anchor)).is_err());
    // Exporter rebuilds the tail from the outbox (no gap, no duplicate).
    let mut store = Store::open(&state, &log, None).unwrap();
    store.export_audit().unwrap();
    verify_log_with_anchor(&log, Some(&state), None, Some(&anchor)).unwrap();
    // Partial last line (crash mid-append) is truncated and re-exported.
    let mut bytes = std::fs::read(&log).unwrap();
    bytes.extend_from_slice(b"{\"seq\":999,\"eve");
    std::fs::write(&log, &bytes).unwrap();
    store.export_audit().unwrap();
    let verified = verify_log_with_anchor(&log, Some(&state), None, Some(&anchor)).unwrap();
    assert!(verified.entries >= lines.len());
    let entries = read_log(&log).unwrap();
    assert!(entries.iter().any(|e| e.event == "audit_recovery"));
    // Sequences contiguous from 1.
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(e.seq, i as i64 + 1);
    }
}

#[test]
fn cancel_blocks_new_effects() {
    let dir = workdir("cancel");
    // A config task can be pre-cancelled by exact execution identity;
    // a future CLI task-1 cannot (ids collide across invocations, S4).
    let mut cfg = config(&dir, "", "");
    cfg.tasks.push(kancil::TaskCfg {
        id: "cfg-1".to_string(),
        agent: "a".to_string(),
        prompt: "do not run".to_string(),
        dangerous: false,
        max_tokens: None,
    });
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert!(
        store
            .cancel_task(&cfg, "task-1", "future cli task")
            .is_err(),
        "pre-cancelling a future CLI task by id alone must be refused"
    );
    store
        .cancel_task(&cfg, "cfg-1", "operator changed their mind")
        .unwrap();
    drop(store);
    let jobs = vec![Job::Assigned {
        task: cfg.tasks[0].clone(),
    }];
    let report = run_jobs(
        &cfg,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run_jobs");
    assert_eq!(report.jobs_cancelled, 1);
    assert_eq!(report.jobs_completed, 0);
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().any(|e| e.event == "task_cancelled"));
    assert!(entries.iter().all(|e| e.event != "agent_started"));
    // The same CLI id with a different prompt is NOT cancelled.
    let report = run(&cfg, &dir, "a different task entirely");
    assert_eq!(report.jobs_completed, 1);
}

#[test]
fn disk_floor_pauses_effects() {
    let dir = workdir("disk-floor");
    let cfg = config(&dir, "min_free_bytes = 999999999999999\n", "");
    let report = run(&cfg, &dir, "no room");
    assert!(report.budget_exceeded);
    let entries = read_log(&dir.join("log.jsonl")).unwrap();
    assert!(entries.iter().all(|e| e.event != "agent_started"));
    assert!(entries.iter().any(|e| e.event == "budget_stop"));
}

#[test]
fn audit_redacts_prompt_secrets() {
    let dir = workdir("redact");
    let cfg = config(&dir, "", "");
    let report = run(&cfg, &dir, "my secret is hunter2secretvalue");
    assert!(report.success());
    let log_text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(!log_text.contains("hunter2secretvalue"), "{log_text}");
}

#[test]
fn cli_operators_provider_check_budget_and_backup() {
    let dir = workdir("cli");
    assert!(kancil(&dir, &["init"]).status.success());
    // Provider check is probe-only: no reservation is taken.
    let out = kancil(&dir, &["provider", "check"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("probe-only"), "{}", stdout(&out));
    let out = kancil(&dir, &["budget", "export"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let export: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(export["reservations"].as_array().unwrap().len(), 0);

    assert!(kancil(&dir, &["run", "Plan a launch checklist"])
        .status
        .success());
    // Anchor out + verify against it.
    let out = kancil(&dir, &["log", "--anchor-out", "anchor.json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = kancil(&dir, &["log", "--verify", "--anchor", "anchor.json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("hash anchor"), "{}", stdout(&out));

    // Backup, wipe state+config, restore, verify.
    let out = kancil(&dir, &["backup", "backup1"]);
    assert!(out.status.success(), "{}", stderr(&out));
    std::fs::remove_dir_all(dir.join(".kancil")).unwrap();
    std::fs::remove_file(dir.join("kancil.toml")).unwrap();
    let out = kancil(&dir, &["restore", "backup1"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = kancil(&dir, &["log", "--verify"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = kancil(&dir, &["status", "--verbose"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("tasks finished: 1"),
        "{}",
        stdout(&out)
    );

    // Empty operator list refuses to start; unknown operator too.
    let cfg_text = std::fs::read_to_string(dir.join("kancil.toml")).unwrap();
    let user = current_user();
    std::fs::write(
        dir.join("kancil.toml"),
        cfg_text.replace(&format!("operators = [\"{user}\"]"), "operators = []"),
    )
    .unwrap();
    let out = kancil(&dir, &["status"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("operators is empty"),
        "{}",
        stderr(&out)
    );
    std::fs::write(
        dir.join("kancil.toml"),
        cfg_text.replace(
            &format!("operators = [\"{user}\"]"),
            "operators = [\"no-such-user-kancil-test\"]",
        ),
    )
    .unwrap();
    let out = kancil(&dir, &["status"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("unknown username"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn cli_budget_resolve_requires_reason() {
    let dir = workdir("cli-resolve");
    let config = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nmax_total_tokens = 100000\n\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\nmock_timeout = true\n",
        current_user()
    );
    std::fs::write(dir.join("kancil.toml"), config).unwrap();
    let out = kancil(&dir, &["run", "Charge me maybe"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    // No --reason: usage error.
    let out = kancil(&dir, &["budget", "resolve", "1", "--not-charged"]);
    assert_eq!(out.status.code(), Some(2));
    // Charged resolution with reason.
    let out = kancil(
        &dir,
        &[
            "budget",
            "resolve",
            "1",
            "--charged",
            "0.000100",
            "--reason",
            "provider dashboard confirms the charge",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = kancil(&dir, &["status"]);
    assert!(
        stdout(&out).contains("unknown reservations held: 0"),
        "{}",
        stdout(&out)
    );
    // Resolving again is refused (no longer unknown).
    let out = kancil(
        &dir,
        &[
            "budget",
            "resolve",
            "1",
            "--not-charged",
            "--reason",
            "again",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cli_private_endpoint_refused_without_opt_in() {
    let dir = workdir("cli-private");
    let config = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\n\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\nmodel = \"m\"\n\
         base_url = \"https://127.0.0.1:9/v1\"\napi_key_env = \"KANCIL_TEST_KEY\"\n",
        current_user()
    );
    std::fs::write(dir.join("kancil.toml"), config).unwrap();
    // Refused at config load (fail-closed before any probe).
    let out = kancil(&dir, &["provider", "check"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("private"), "{}", stderr(&out));
}
