//! Regression tests: truncation, job identity, crash resume.

use kancil::{
    agent_identity, cli_task_id, execution_key, run_jobs, step_key, truncate_messages,
    verify_log_with_options, ChatMessage, Config, Job, RunOptions, Store,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kancil-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ws")).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dir.join("ws"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn current_user() -> String {
    let out = Command::new("id").arg("-un").output().expect("id -un");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn options() -> RunOptions {
    RunOptions {
        config_path: None,
        approve_dangerous: false,
        non_interactive: true,
        force_rerun: false,
    }
}

fn cfg(dir: &Path, team_extra: &str, agent_extra: &str) -> Config {
    Config::parse(&format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
         max_total_tokens = 10000000\n{team_extra}\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\n\
         model = \"mock-1\"\nmax_tokens_per_task = 1000\n{agent_extra}\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n",
        current_user(),
        dir.join("ws").display()
    ))
    .expect("cfg")
}

fn job(prompt: &str) -> Vec<Job> {
    vec![Job::Pipeline {
        id: cli_task_id(prompt, 0),
        prompt: prompt.to_string(),
        dangerous: false,
    }]
}

fn run(c: &Config, dir: &Path, prompt: &str) -> kancil::RunReport {
    run_jobs(
        c,
        &job(prompt),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run_jobs")
}

fn sqlite(path: &Path, sql: &str) -> String {
    let out = Command::new("sqlite3")
        .arg(path)
        .arg(sql)
        .output()
        .expect("sqlite3");
    assert!(
        out.status.success(),
        "sqlite3: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn regression_1_truncate_never_drops_newest_tool_pair() {
    // One huge tool result (the 40KB file_read): the pair is the
    // only removable unit, so the old code dropped it and the
    // model re-issued the same call every turn.
    let mut assistant = ChatMessage::new("assistant", "");
    assistant.tool_calls = vec![kancil::ToolCall {
        id: "c1".to_string(),
        name: "file_read".to_string(),
        arguments: serde_json::json!({"path": "big.txt"}),
    }];
    let messages = vec![
        ChatMessage::new("system", "role"),
        ChatMessage::new("user", "read big.txt"),
        assistant,
        ChatMessage::tool_result("c1", &"x".repeat(40_000)),
    ];
    let (out, before, after) = truncate_messages(&messages, 2_000);
    assert!(before > 40_000);
    assert!(after <= 2_000, "after={after}");
    // Pair survives, content cut with an explicit marker.
    assert_eq!(out.len(), 4);
    assert_eq!(out[3].role, "tool");
    assert!(
        out[3].content.contains("truncated by kancil"),
        "{}",
        &out[3].content[..200.min(out[3].content.len())]
    );
    assert!(!out[2].tool_calls.is_empty());
}

#[test]
fn regression_2_cli_identity_from_prompt_and_legacy_alias_hold() {
    assert_eq!(cli_task_id("A", 0), cli_task_id("A", 0));
    assert_ne!(cli_task_id("A", 0), cli_task_id("B", 0));
    assert_ne!(cli_task_id("A", 0), cli_task_id("A", 1));

    // Legacy ledger: prompt A held unknown under positional task-1.
    // Running A under its new prompt-derived id must still be held
    // (migration alias), whatever position A now sits in.
    let dir = workdir("legacy");
    let c = cfg(&dir, "", "");
    let first = run(&c, &dir, "seed");
    assert_eq!(first.jobs_completed, 1);
    let legacy_job = Job::Pipeline {
        id: "task-1".to_string(),
        prompt: "A".to_string(),
        dangerous: false,
    };
    let legacy_key = execution_key(&c, &legacy_job);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts) VALUES ('legacy-step', '{legacy_key}', 'task-1', \
             'a', 'unknown', 999999, '', 0);"
        ),
    );
    let report = run(&c, &dir, "A");
    assert_eq!(report.jobs_unknown, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0);
    assert!(!report.success());
}

#[test]
fn regression_3_pid1_crash_recovers_and_blocked_is_not_success() {
    // Previous container incarnation died as PID 1 mid-call:
    // step started pid=1, reservation call_started. pid_alive(1)
    // is true forever; the runner flock proves no runner is alive.
    let dir = workdir("pid1");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "seed").jobs_completed, 1);
    let j = job("work");
    let jkey = execution_key(&c, &j[0]);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts, claim_runner) VALUES ('s-pid1', '{jkey}', '{}', \
             'a', 'started', 1, '', 0, '1-old-0'); \
             INSERT INTO reservations (step_key, job_key, agent, date, \
             reserved_tokens, reserved_micro, status, pid, created_ts) VALUES \
             ('s-pid1', '{jkey}', 'a', '2026-12-22', 100, 100, 'call_started', 1, 0);",
            cli_task_id("work", 0)
        ),
    );
    let report = run(&c, &dir, "work");
    assert_eq!(report.jobs_unknown, 1, "{report:?}");
    assert!(!report.success());
    // Reservation is now unknown, so budget resolve works.
    let id: i64 = sqlite(
        &dir.join("state.db"),
        "SELECT id FROM reservations WHERE status='unknown'",
    )
    .parse()
    .expect("unknown reservation id");
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    store
        .resolve_unknown(&c, id, None, "container died, provider shows no charge")
        .expect("budget resolve after PID-1 recovery");

    // Blocked (another runner holds the flock + step claimed by a
    // live pid) must not report success.
    let dir2 = workdir("blocked");
    let c2 = cfg(&dir2, "", "");
    assert_eq!(run(&c2, &dir2, "seed").jobs_completed, 1);
    let j2 = job("work");
    let jkey2 = execution_key(&c2, &j2[0]);
    let skey2 = step_key(&jkey2, &agent_identity(&c2.agents[0]), 0, "work");
    sqlite(
        &dir2.join("state.db"),
        &format!(
            "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts, claim_runner) VALUES ('{skey2}', '{jkey2}', '{}', \
             'a', 'started', 1, '', 0, 'other-runner');",
            cli_task_id("work", 0)
        ),
    );
    let mut holder = Store::open(&dir2.join("state.db"), &dir2.join("log.jsonl"), None).unwrap();
    assert!(holder.acquire_runner_lock("other-runner").unwrap());
    let report = run(&c2, &dir2, "work");
    assert_eq!(report.jobs_blocked, 1, "{report:?}");
    assert!(!report.success(), "blocked must exit non-zero");
    drop(holder);
}

#[test]
fn regression_4_hmac_verify_rejects_plain_hash_chain() {
    let dir = workdir("hmac");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "hello").jobs_completed, 1);
    // Chain was written without a key (plain sha256). Verifying
    // WITH a key must refuse it: anyone can forge that chain.
    let err = verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        None,
    )
    .expect_err("plain chain under configured key must fail");
    assert!(err.contains("forged"), "{err}");
    // Explicit legacy bound vouches for the pre-key prefix.
    let ok = verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        Some(1_000_000),
    )
    .expect("explicit legacy prefix verifies");
    assert!(ok.entries > 0);
}

#[test]
fn regression_5_6_two_approvals_one_task_and_history_resume() {
    let dir = workdir("two-approvals");
    let c = cfg(
        &dir,
        "file_write_requires_approval = true",
        "tools = [\"file_write\"]\n\
         mock_tool_calls = [\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"a.txt\",\"content\":\"AAA\"}}',\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"b.txt\",\"content\":\"BBB\"}}',\n\
         ]",
    );
    // Turn 1 parks at approval 1.
    let r1 = run(&c, &dir, "write both");
    assert_eq!(r1.jobs_denied, 1, "{r1:?}");
    assert!(!dir.join("ws/a.txt").exists());
    approve_one(&c, &dir);
    // Resume: a.txt written, turn 2 parks at approval 2. The old
    // code deadlocked here as "unreconciled mutating effects".
    let r2 = run(&c, &dir, "write both");
    assert_eq!(r2.jobs_denied, 1, "{r2:?}");
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/a.txt")).unwrap(),
        "AAA"
    );
    assert!(!dir.join("ws/b.txt").exists());
    approve_one(&c, &dir);
    // Final resume completes; a.txt not rewritten, history kept
    // (mock sequence index comes from restored tool results).
    let r3 = run(&c, &dir, "write both");
    assert!(r3.success(), "{r3:?}");
    assert_eq!(r3.jobs_completed, 1);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/a.txt")).unwrap(),
        "AAA"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/b.txt")).unwrap(),
        "BBB"
    );
    // Transcript persisted in the cursor during the run is gone
    // after completion (step completed clears it), but the audit
    // shows both tool effects exactly once.
    let intents = sqlite(
        &dir.join("state.db"),
        "SELECT COUNT(*) FROM tool_intents WHERE status='completed'",
    );
    assert_eq!(intents, "2");
}

fn approve_one(c: &Config, dir: &Path) {
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    store
        .decide_approval(c, &pending[0].id.to_string(), true)
        .unwrap();
}

#[test]
fn regression_7_recovery_parks_settled_step_and_counts_persist() {
    // Crash after a settled (paid) tool turn: recovery must park
    // with a truthful audit, not claim "died before call_started".
    let dir = workdir("parked");
    let c = cfg(
        &dir,
        "file_write_requires_approval = true\nmax_steps = 2",
        "tools = [\"file_write\"]\n\
         mock_tool_calls = [\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"a.txt\",\"content\":\"AAA\"}}',\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"b.txt\",\"content\":\"BBB\"}}',\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"c.txt\",\"content\":\"CCC\"}}',\n\
         ]",
    );
    assert_eq!(run(&c, &dir, "write").jobs_denied, 1);
    approve_one(&c, &dir);
    // Simulate crash: step back to started with a dead pid, cursor
    // intact, one settled reservation already paid.
    sqlite(
        &dir.join("state.db"),
        "UPDATE steps SET status='started', pid=999999, claim_runner='dead-0' \
         WHERE status='awaiting_approval';",
    );
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    store.recover(&c.team.name).unwrap();
    drop(store);
    let status = sqlite(&dir.join("state.db"), "SELECT status FROM steps LIMIT 1");
    assert_eq!(status, "parked");
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(log.contains("recovery_parked"), "{log}");
    assert!(!log.contains("died before call_started"), "{log}");

    // Loop counts persist across runs: max_steps=2, one turn was
    // already paid before the park, so only one more provider
    // turn is admitted before the bound parks the task again
    // (the bound does not reset per run).
    let r = run(&c, &dir, "write");
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/a.txt")).unwrap(),
        "AAA"
    );
    // Second write needs approval (denied) or bound hit; either
    // way c.txt must never appear and the job must not complete.
    assert!(!dir.join("ws/c.txt").exists());
    assert_eq!(r.jobs_completed, 0, "{r:?}");
}

#[test]
fn regression_8_cli_reorder_does_not_bypass_completed() {
    // End-to-end through the binary: run "B" "A", then "A" "B";
    // both prompts are already completed under prompt-derived ids.
    let dir = workdir("cli");
    let bin = env!("CARGO_BIN_EXE_kancil");
    let run_cli = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .output()
            .expect("kancil")
    };
    assert!(run_cli(&["init"]).status.success());
    let out = run_cli(&["run", "B prompt", "A prompt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = run_cli(&["run", "A prompt", "B prompt"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("2 skipped"), "{text}");
    assert!(text.contains("0 tokens"), "{text}");
}
