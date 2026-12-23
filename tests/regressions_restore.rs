//! Regression tests: restore, journal recovery, ancestor checks.

use kancil::{
    agent_identity, check_trusted_ancestor, ensure_private_dir, execution_key, parse_completion,
    read_log_tail, read_secret, redact_secrets, run_jobs, sha256_file, step_key,
    text_contains_secret_forms, Config, Job, ProviderError, RunOptions, Store,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kancil-test-{}-{name}", std::process::id()));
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

fn kancil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kancil"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run kancil")
}

fn sqlite(path: &Path, sql: &str) {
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
}

fn config_text(dir: &Path, agent_name: &str, extra_team: &str) -> String {
    format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\nmax_total_tokens = 1000000\n{extra_team}\
         [[agents]]\nname = \"{agent_name}\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n",
        current_user(),
        dir.join("ws").display()
    )
}

fn options() -> RunOptions {
    RunOptions {
        config_path: None,
        approve_dangerous: false,
        non_interactive: true,
        force_rerun: false,
    }
}

fn pipeline(prompt: &str) -> Vec<Job> {
    vec![Job::Pipeline {
        id: "task-1".to_string(),
        prompt: prompt.to_string(),
        dangerous: false,
    }]
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn h14_composite_primary_key_refused_unique_index_accepted() {
    let dir = workdir("h14");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Composite PK(key,value): key alone is not unique.
    sqlite(
        &dir.join("state.db"),
        "ALTER TABLE meta RENAME TO meta_old; \
         CREATE TABLE meta (key TEXT, value TEXT, PRIMARY KEY(key, value)); \
         INSERT INTO meta SELECT * FROM meta_old; DROP TABLE meta_old;",
    );
    let err = match Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None) {
        Ok(_) => panic!("composite PK must be refused"),
        Err(e) => e,
    };
    assert!(err.contains("single-column uniqueness"), "{err}");
    // A non-partial unique index on exactly key restores uniqueness.
    sqlite(
        &dir.join("state.db"),
        "CREATE UNIQUE INDEX meta_key_unique ON meta(key);",
    );
    Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None)
        .expect("unique single-column index accepted");
}

#[test]
fn m8_percent_substring_after_literal_percent() {
    // A literal '%' immediately before the secret: whole-text
    // decoding would consume "%ab" as one escape and miss "abc123".
    let secret = "abc123";
    assert!(text_contains_secret_forms("x=%abc123;", secret));
    assert_eq!(redact_secrets("x=%abc123;", &[secret]), "x=%[redacted];");
    // Encoded form after a literal percent + hex digits.
    let secret2 = "sk-xyz";
    assert!(text_contains_secret_forms("a%2sk%2Dxyz", secret2));
    assert_eq!(redact_secrets("a%2sk%2Dxyz", &[secret2]), "a%2[redacted]");
    // Secret containing '%' itself, encoded and literal.
    assert!(text_contains_secret_forms("k=a%25b", "a%b"));
    assert!(text_contains_secret_forms("k=a%b", "a%b"));
}

#[test]
fn m8_large_text_redaction_is_bounded() {
    // 8 MiB of near-miss text: no per-byte span table is built and
    // the secret at the end is still redacted (or the whole text
    // fails safe to [redacted] on budget exhaustion — never a leak).
    let secret = "sk-secret-value-1234567890";
    let mut text = "a".repeat(8 * 1024 * 1024);
    text.push_str(secret);
    let out = redact_secrets(&text, &[secret]);
    assert!(!out.contains(secret));
    assert!(out.len() <= text.len());
}

#[test]
fn m20_retained_bytes_count_all_fields() {
    let dir = workdir("m20");
    let log = dir.join("log.jsonl");
    // 30 entries with ~900 KiB concentrated in `team` (a field the
    // old estimate omitted): retained tail must stay bounded.
    let big = "x".repeat(900_000);
    let mut text = String::new();
    for seq in 1..=30 {
        text.push_str(&format!(
            "{{\"seq\":{seq},\"ts_unix\":1,\"event\":\"e\",\"team\":\"{big}\",\"agent\":\"a\",\"task_id\":\"t\",\"status\":\"s\",\"task_summary\":\"\",\"result_summary\":\"\",\"prompt_tokens\":0,\"completion_tokens\":0,\"total_tokens\":0,\"duration_ms\":0}}\n"
        ));
    }
    std::fs::write(&log, text).unwrap();
    let (tail, matched) = read_log_tail(&log, 100, None).expect("tail");
    assert_eq!(matched, 30);
    let retained: usize = tail.iter().map(|e| e.team.len()).sum();
    assert!(
        retained <= 16 * 1024 * 1024,
        "retained team bytes {retained} exceed bound"
    );
    assert!(tail.len() < 30, "tail must evict to stay bounded");
}

#[test]
fn n4_reasoning_included_total_must_equal_components() {
    let body = |total: u64| {
        serde_json::json!({
            "choices": [{"message": {"content": "hi"}}],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "total_tokens": total,
                "completion_tokens_details": {"reasoning_tokens": 3}
            }
        })
    };
    // Reasoning included in completion: total 18 (> 10+5) is
    // inconsistent even though it is within +reasoning.
    match parse_completion(&body(18), true) {
        Err(ProviderError::Unknown(_)) => {}
        other => panic!("expected Unknown, got {other:?}"),
    }
    assert!(parse_completion(&body(15), true).is_ok());
    // Separately reported reasoning: total may add it.
    assert!(parse_completion(&body(18), false).is_ok());
    assert!(parse_completion(&body(15), false).is_ok());
    match parse_completion(&body(16), false) {
        Err(ProviderError::Unknown(_)) => {}
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn n2_step_key_and_unknown_gate_survive_agent_rename() {
    let dir = workdir("n2");
    let cfg_a = Config::parse(&config_text(&dir, "alpha", "")).expect("cfg a");
    let cfg_b = Config::parse(&config_text(&dir, "beta", "")).expect("cfg b");
    assert_eq!(
        agent_identity(&cfg_a.agents[0]),
        agent_identity(&cfg_b.agents[0])
    );
    let jobs = pipeline("hi");
    let ekey = execution_key(&cfg_a, &jobs[0]);
    assert_eq!(
        step_key(&ekey, &agent_identity(&cfg_a.agents[0]), 0, "hi"),
        step_key(&ekey, &agent_identity(&cfg_b.agents[0]), 0, "hi")
    );
    // Seed an unknown provider reservation under the job identity,
    // then run with the renamed agent: the job gate must hold.
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO reservations (step_key, job_key, agent, date, reserved_tokens, \
             reserved_micro, status, pid, created_ts) VALUES \
             ('s','{ekey}','alpha','2026-12-22',100,100,'unknown',999999,0);"
        ),
    );
    let report = run_jobs(
        &cfg_b,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run renamed");
    assert_eq!(report.jobs_unknown, 1);
    assert_eq!(report.jobs_completed, 0);
}

#[test]
fn n2_migration_fence_counts_call_started_and_is_transactional() {
    let dir = workdir("n2fence");
    let cfg = Config::parse(&config_text(&dir, "a", "")).expect("cfg");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Simulate a pre-v3 ledger: no marker, a call_started row.
    sqlite(
        &dir.join("state.db"),
        "DELETE FROM meta WHERE key IN ('identity_fence_checked_v3','identity_fence_checked_v4'); \
         INSERT INTO reservations (step_key, job_key, agent, date, reserved_tokens, \
         reserved_micro, status, pid, created_ts) VALUES \
         ('s','j','a','2026-12-22',100,100,'call_started',999999,0);",
    );
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("reopen");
    let err = store.check_identity_fence().unwrap_err();
    assert!(err.contains("identity fence"), "{err}");
    // Clearing records actual operator + reason in the audit chain.
    let mut store = store;
    assert!(store
        .clear_identity_fence(&cfg, &current_user(), "reconciled call_started row by hand")
        .expect("clear"));
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(log.contains("identity_fence_cleared"), "{log}");
    assert!(log.contains("reconciled call_started row by hand"), "{log}");
    assert!(log.contains(&current_user()), "{log}");
}

#[test]
fn resolver_tool_preserves_provider_unknown_hold() {
    let dir = workdir("resolver");
    let cfg = Config::parse(&config_text(&dir, "a", "")).expect("cfg");
    let jobs = pipeline("hi");
    let key = execution_key(&cfg, &jobs[0]);
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    // Unknown read intent + unknown step + later provider-unknown
    // reservation on the same step/job.
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO tool_intents (job_key, task_id, agent, tool, target, action_hash, \
             precondition, status, detail, created_ts, step_key) VALUES \
             ('{key}','task-1','a','file_read','x.txt','h','','unknown','uncertain',0,'s1'); \
             INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, \
             updated_ts) VALUES ('s1','{key}','task-1','a','unknown',999999,'',0); \
             INSERT INTO reservations (step_key, job_key, agent, date, reserved_tokens, \
             reserved_micro, status, pid, created_ts) VALUES \
             ('s1','{key}','a','2026-12-22',100,100,'unknown',999999,0);"
        ),
    );
    let description = store
        .resolve_unknown_tool(&cfg, "task-1", &key[..12], "checked workspace")
        .expect("resolve tool");
    assert!(description.contains("provider-unknown"), "{description}");
    drop(store);
    // Re-run must still be held by the provider reservation.
    let report = run_jobs(
        &cfg,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("rerun");
    assert_eq!(report.jobs_unknown, 1);
    assert_eq!(report.jobs_completed, 0);
}

#[test]
fn s4_cancel_selector_finds_pending_approval_and_assigned_identity() {
    let dir = workdir("s4");
    // Assigned dangerous task in config.
    let text = format!(
        "{}\n[[tasks]]\nid = \"job-1\"\nagent = \"a\"\nprompt = \"wipe it\"\ndangerous = true\n",
        config_text(&dir, "a", "")
    );
    let cfg = Config::parse(&text).expect("cfg");
    let assigned = vec![Job::Assigned {
        task: cfg.tasks[0].clone(),
    }];
    let assigned_key = execution_key(&cfg, &assigned[0]);
    // Park at pending approval.
    let report = run_jobs(
        &cfg,
        &assigned,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("park");
    assert_eq!(report.jobs_denied, 1);
    // An unrelated unfinished job with the same task id must not
    // hide the pending approval from --job selection.
    sqlite(
        &dir.join("state.db"),
        "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, \
         updated_ts) VALUES ('sx','ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',\
         'job-1','a','started',999999,'',0);",
    );
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    let description = store
        .cancel_task_selected(&cfg, "job-1", "no longer wanted", Some(&assigned_key[..12]))
        .expect("cancel by selector");
    assert!(description.contains("cancelled"), "{description}");
    drop(store);
    // Cancellation recorded under the ASSIGNED identity, and a
    // later assigned run is cancelled (not re-approved).
    let report = run_jobs(
        &cfg,
        &assigned,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| true,
        &mut |_| {},
    )
    .expect("rerun assigned");
    assert_eq!(report.jobs_cancelled, 1);
    assert_eq!(report.jobs_completed, 0);
}

#[cfg(unix)]
#[test]
fn m4_m9_trusted_ancestor_rules() {
    let dir = workdir("ancestors");
    let me = unsafe { libc_getuid() };
    // Sticky + root (like /tmp) passes; sticky + attacker owner fails.
    assert!(check_trusted_ancestor(&dir, 0o1777, 0).is_ok());
    assert!(check_trusted_ancestor(&dir, 0o1777, me).is_ok());
    assert!(check_trusted_ancestor(&dir, 0o1777, 99999).is_err());
    // Writable non-sticky fails even when self-owned; other-owned
    // fails even when not writable.
    assert!(check_trusted_ancestor(&dir, 0o0777, me).is_err());
    assert!(check_trusted_ancestor(&dir, 0o0755, 99999).is_err());
    assert!(check_trusted_ancestor(&dir, 0o0755, me).is_ok());

    // ensure_private_dir refuses a writable ancestor WITHOUT
    // changing its permissions.
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    chmod(&shared, 0o777);
    let err = ensure_private_dir(&shared.join("private")).unwrap_err();
    assert!(err.contains("Refusing"), "{err}");
    assert_eq!(mode_of(&shared), 0o777, "ancestor mode must be untouched");

    // Secret file under a writable ancestor is refused; under a
    // sticky self-owned ancestor it is accepted.
    let key = shared.join("key.txt");
    std::fs::write(&key, "secret-value\n").unwrap();
    chmod(&key, 0o600);
    let err = read_secret(None, Some(key.to_str().unwrap())).unwrap_err();
    assert!(err.contains("ancestor"), "{err}");
    chmod(&shared, 0o1777);
    let value = read_secret(None, Some(key.to_str().unwrap()))
        .expect("sticky self-owned ancestor accepted")
        .expect("value");
    assert_eq!(value, "secret-value");
}

#[cfg(unix)]
unsafe fn libc_getuid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(first) = rest.split_whitespace().next() {
                return first.parse().unwrap_or(0);
            }
        }
    }
    0
}

#[test]
fn r2_restore_refuses_altered_intermediate_outbox_before_install() {
    let dir = workdir("r2");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Alter an intermediate outbox hash in the backup DB and fix
    // the manifest checksum so only log-vs-outbox comparison can
    // catch it (tip unchanged).
    sqlite(
        &dir.join("b1/state.db"),
        "UPDATE audit_outbox SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=1;",
    );
    let (sha, bytes) = sha256_file(&dir.join("b1/state.db")).unwrap();
    let manifest_path = dir.join("b1/manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    for file in manifest["files"].as_array_mut().unwrap() {
        if file["name"] == "state.db" {
            file["sha256"] = serde_json::json!(sha);
            file["bytes"] = serde_json::json!(bytes);
        }
    }
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let out = kancil(&dir, &["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(text.contains("does not match"), "{text}");
    // Live files untouched, no journal stranded.
    assert!(kancil(&dir, &["log", "--verify"]).status.success());
    assert!(!dir.join(".kancil/state.db.restore-journal").exists());
}

#[test]
fn r3_preexisting_journal_gains_fence_lines_on_retry() {
    let dir = workdir("r3");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    let journal = dir.join(".kancil/state.db.restore-journal");
    std::fs::write(&journal, "interrupted restore fence\n").unwrap();
    std::fs::write(dir.join("b1/log.jsonl"), b"corrupt\n").unwrap();
    let out = kancil(&dir, &["restore", "b1", "--force"]);
    assert_eq!(out.status.code(), Some(2));
    let text = std::fs::read_to_string(&journal).unwrap();
    assert!(text.contains("fence_hex="), "{text}");
}

#[test]
fn forced_restore_over_empty_ledger_succeeds() {
    let dir = workdir("empty-restore");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Zero-byte live ledger: without --force refuse, with --force
    // restore (no dead end in the UID check).
    std::fs::write(dir.join(".kancil/state.db"), b"").unwrap();
    let out = kancil(&dir, &["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2));
    let out = kancil(&dir, &["restore", "b1", "--force"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "forced empty restore: {text}");
    assert!(kancil(&dir, &["log", "--verify"]).status.success());
}

#[cfg(unix)]
#[test]
fn lock_alias_log_sidecar_refused_not_deadlocked() {
    let dir = workdir("lockalias");
    let state = dir.join("state.db");
    // Log path IS the state's export-lock sidecar.
    let log = dir.join("state.db.export-lock");
    let err = kancil::acquire_log_lock(&state, &log).unwrap_err();
    assert!(err.contains("aliases"), "{err}");
}

#[cfg(unix)]
#[test]
fn backup_under_writable_ancestor_refused_mode_untouched() {
    let dir = workdir("backup-ancestor");
    assert!(kancil(&dir, &["init"]).status.success());
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    chmod(&shared, 0o777);
    let out = kancil(&dir, &["backup", "shared/b1"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(mode_of(&shared), 0o777);
}
