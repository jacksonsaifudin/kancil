//! Regression tests: generated IDs, cancel, replay fencing.

use kancil::{
    agent_identity, ensure_private_dir, execution_key, parse_completion, redact_secrets, run_jobs,
    step_key, Config, Job, ProviderError, RunOptions, Store,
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

fn config_text(dir: &Path) -> String {
    format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\nmax_total_tokens = 1000000\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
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

#[test]
fn h14_nullable_unique_generated_id_refused() {
    let dir = workdir("h14gen");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // reservations.id as nullable UNIQUE (not INTEGER PRIMARY KEY):
    // inserts ignoring id would use a different rowid.
    sqlite(
        &dir.join("state.db"),
        "ALTER TABLE reservations RENAME TO reservations_old; \
         CREATE TABLE reservations (id INTEGER UNIQUE, step_key TEXT, job_key TEXT, \
         agent TEXT, agent_identity TEXT, date TEXT, reserved_tokens INTEGER, reserved_micro INTEGER, \
         settled_tokens INTEGER, settled_micro INTEGER, estimated INTEGER, \
         status TEXT, pid INTEGER, created_ts INTEGER, settled_ts INTEGER, lease_expires_ts INTEGER, call_started_ts INTEGER, resolved_reason TEXT, resolved_by TEXT); \
         INSERT INTO reservations SELECT * FROM reservations_old; \
         DROP TABLE reservations_old;",
    );
    let err = match Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None) {
        Ok(_) => panic!("nullable unique generated id must be refused"),
        Err(e) => e,
    };
    assert!(err.contains("INTEGER PRIMARY KEY"), "{err}");
}

#[test]
fn identical_agents_distinct_slots_rename_stable() {
    let dir = workdir("slots");
    let cfg = Config::parse(&config_text(&dir)).expect("cfg");
    let identity = agent_identity(&cfg.agents[0]);
    assert_ne!(
        step_key("job", &identity, 1, "hi"),
        step_key("job", &identity, 2, "hi"),
        "identical agents in distinct slots must not share a step"
    );
    assert_eq!(
        step_key("job", &identity, 1, "hi"),
        step_key("job", &identity, 1, "hi")
    );
}

#[test]
fn n2_fence_counts_completed_history_only_ledger() {
    let dir = workdir("n2hist");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Legacy ledger whose ONLY history is a completed step.
    sqlite(
        &dir.join("state.db"),
        "DELETE FROM meta WHERE key IN ('identity_fence_checked_v3','identity_fence_checked_v4'); \
         INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, updated_ts) \
         VALUES ('s','j','t','a','completed',1,'done',0);",
    );
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("reopen");
    let err = store.check_identity_fence().unwrap_err();
    assert!(err.contains("identity fence"), "{err}");
}

#[test]
fn usage_without_total_is_unknown() {
    let body = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    });
    match parse_completion(&body, true) {
        Err(ProviderError::Unknown(_)) => {}
        other => panic!("expected Unknown for missing total, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn existing_shared_parent_refused_mode_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let dir = workdir("parent");
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).unwrap();
    let err = ensure_private_dir(&shared).unwrap_err();
    assert!(err.contains("not private"), "{err}");
    let mode = std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o770, "existing directory mode must be untouched");
}

#[cfg(unix)]
#[test]
fn log_aliasing_open_lock_refused_not_deadlocked() {
    let dir = workdir("openalias");
    let state = dir.join("state.db");
    let log = dir.join("state.db.open-lock");
    let err = kancil::acquire_log_lock(&state, &log).unwrap_err();
    assert!(err.contains("aliases"), "{err}");
}

#[test]
fn percent_dense_matches_stream_and_cap_output() {
    // 1-byte secret, dense percent form: output would amplify
    // ~3.3x; fail safe to a single marker, never retain spans.
    let text = "%61".repeat(200_000);
    let out = redact_secrets(&text, &["a"]);
    assert_eq!(out, "[redacted]");
    // Literal dense short secret likewise capped.
    let text = "a".repeat(200_000);
    let out = redact_secrets(&text, &["a"]);
    assert_eq!(out, "[redacted]");
    // Ordinary redaction still precise.
    assert_eq!(redact_secrets("k=%61bc", &["abc"]), "k=[redacted]");
}

#[test]
fn journal_restore_without_force_refused() {
    let dir = workdir("jforce");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    let journal = dir.join(".kancil/state.db.restore-journal");
    std::fs::write(&journal, "interrupted\n").unwrap();
    let out = kancil(&dir, &["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(text.contains("--force"), "{text}");
    // With --force the recovery restore proceeds.
    let out = kancil(&dir, &["restore", "b1", "--force"]);
    assert!(
        out.status.success(),
        "forced journal restore: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn r2_outbox_type_error_in_backup_refused() {
    let dir = workdir("r2type");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Corrupt an intermediate outbox row's type: cost_micro text
    // where the log has null must not default-match.
    sqlite(
        &dir.join("b1/state.db"),
        "UPDATE audit_outbox SET cost_micro='not-a-number' WHERE seq=2;",
    );
    // Refresh manifest checksum so only the type error remains.
    let manifest_path = dir.join("b1/manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let (hash, _size) = kancil::sha256_file(&dir.join("b1/state.db")).unwrap();
    if let Some(files) = manifest.get_mut("files").and_then(|f| f.as_array_mut()) {
        for file in files.iter_mut() {
            if file.get("name").and_then(|n| n.as_str()) == Some("state.db") {
                file["sha256"] = serde_json::Value::String(hash.clone());
            }
        }
    }
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let out = kancil(&dir, &["restore", "b1", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "type-corrupt outbox must refuse"
    );
}

#[test]
fn concurrent_unknown_admission_held_at_call_start() {
    // Seed an unknown reservation for the job, then run: admission
    // recheck must hold instead of calling the provider.
    let dir = workdir("admission");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("ws"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cfg = Config::parse(&config_text(&dir)).expect("cfg");
    let jobs = vec![Job::Pipeline {
        id: "task-1".to_string(),
        prompt: "hi".to_string(),
        dangerous: false,
    }];
    let ekey = execution_key(&cfg, &jobs[0]);
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO reservations (step_key, job_key, agent, date, reserved_tokens, \
             reserved_micro, status, pid, created_ts) VALUES \
             ('other-step','{ekey}','a','2026-12-22',100,100,'unknown',999999,0);"
        ),
    );
    let report = run_jobs(
        &cfg,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run");
    assert_eq!(report.jobs_unknown, 1);
    assert_eq!(report.jobs_completed, 0);
}
