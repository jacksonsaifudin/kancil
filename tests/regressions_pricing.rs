//! Regression tests: pricing, policy-bound approvals, stable identity.

use kancil::{
    canonical_file_path, execution_key, job_key, parse_completion, read_log, redact_json_value,
    run_jobs, value_contains_secret, verify_log, Config, Job, ProviderError, RunOptions, Store,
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

fn config_text(dir: &Path, team_extra: &str, agent_extra: &str) -> String {
    format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\nmax_total_tokens = 1000000\n{team_extra}\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n{agent_extra}\n",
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

#[test]
fn h2_separate_reasoning_refused_in_token_only_mode() {
    let dir = workdir("h2");
    // No money cap anywhere: token-only mode.
    let cfg = Config::parse(&config_text(
        &dir,
        "",
        "reasoning_included_in_completion = false\n",
    ))
    .expect("config parses");
    assert!(!cfg.money_mode());
    let err = cfg.check_secrets_and_prices(&["a"]).unwrap_err();
    assert!(err.contains("reasoning"), "{err}");
    // And a run refuses before any provider call.
    let report = run_jobs(
        &cfg,
        &pipeline("hi"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    );
    assert!(report.is_err());
}

#[test]
fn h7_policy_bound_fingerprint_n2_stable_identity() {
    let dir = workdir("h7n2");
    let base = Config::parse(&config_text(&dir, "", "")).unwrap();
    let write_approval = Config::parse(&config_text(
        &dir,
        "file_write_requires_approval = true\n",
        "",
    ))
    .unwrap();
    let mut role_changed = base.clone();
    role_changed.agents[0].role = "a completely different role".to_string();
    role_changed.agents[0].max_tokens_per_task = Some(5000);
    let job = &pipeline("do the thing")[0];
    // Approval fingerprint changes with policy and role/limit...
    assert_ne!(job_key(&base, job), job_key(&write_approval, job));
    assert_ne!(job_key(&base, job), job_key(&role_changed, job));
    // ...execution identity does not.
    assert_eq!(
        execution_key(&base, job),
        execution_key(&write_approval, job)
    );
    assert_eq!(execution_key(&base, job), execution_key(&role_changed, job));
}

#[test]
fn n2_unknown_survives_role_change() {
    let dir = workdir("n2unknown");
    let cfg = Config::parse(&config_text(&dir, "", "mock_timeout = true\n")).unwrap();
    let report = run_jobs(
        &cfg,
        &pipeline("charge me maybe"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.jobs_unknown, 1);
    // Change role + limit: the unknown must still block, with no new
    // reservation (per-task accounting cannot be split by policy).
    let mut changed = cfg.clone();
    changed.agents[0].role = "new role".to_string();
    changed.agents[0].max_tokens_per_task = Some(5000);
    changed.agents[0].mock_timeout = false;
    let report = run_jobs(
        &changed,
        &pipeline("charge me maybe"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.jobs_completed, 0);
    assert_eq!(report.jobs_unknown, 1);
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert_eq!(store.reservation_records().unwrap().len(), 1);
}

#[test]
fn n4_partial_usage_is_unknown_absent_is_estimated() {
    let partial = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}],
        "usage": {"total_tokens": 99999}
    });
    assert!(matches!(
        parse_completion(&partial, true),
        Err(ProviderError::Unknown(_))
    ));
    let bad_total = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": "lots"}
    });
    assert!(matches!(
        parse_completion(&bad_total, true),
        Err(ProviderError::Unknown(_))
    ));
    let empty_usage = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}],
        "usage": {}
    });
    assert!(matches!(
        parse_completion(&empty_usage, true),
        Err(ProviderError::Unknown(_))
    ));
    let absent = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}]
    });
    let reply = parse_completion(&absent, true).unwrap();
    assert!(!reply.usage_reported);
}

#[test]
fn s1_m8_secret_detection_covers_keys() {
    let args = serde_json::json!({"path": "a.txt", "sk-test-key": "x"});
    assert!(value_contains_secret(&args, "sk-test-key"));
    let nested = serde_json::json!({"a": [{"b": "prefix sk-test-key suffix"}]});
    assert!(value_contains_secret(&nested, "sk-test-key"));
    assert!(!value_contains_secret(&nested, "other"));
    // Error-body redaction covers keys and escaped forms.
    let body = serde_json::json!({"sk-test-key": "value sk-test-key"});
    let redacted = redact_json_value(&body, &["sk-test-key"]).to_string();
    assert!(!redacted.contains("sk-test-key"), "{redacted}");
    assert_eq!(
        kancil::redact_secrets("{\"k\":\"a\\\"b\"}", &["a\"b"]),
        "{\"k\":\"[redacted]\"}"
    );
}

#[test]
fn m1_extreme_config_ceilings() {
    let dir = workdir("m1");
    let huge_cap = config_text(&dir, "", "").replace(
        "max_total_tokens = 1000000",
        "max_total_tokens = 18446744073709551615",
    );
    assert!(Config::parse(&huge_cap).is_err());
    let huge_limit = config_text(&dir, "", "").replace(
        "max_tokens_per_task = 1000",
        "max_tokens_per_task = 18446744073709551615",
    );
    assert!(Config::parse(&huge_limit).is_err());
    // Long team name (N7 audit line cap) refused.
    let long_name = config_text(&dir, "", "")
        .replace("name = \"t\"", &format!("name = \"{}\"", "x".repeat(500)));
    assert!(Config::parse(&long_name).is_err());
}

#[test]
fn h10_symlink_alias_canonical_identity() {
    let dir = workdir("h10");
    std::fs::create_dir_all(dir.join("real")).unwrap();
    std::fs::set_permissions(
        dir.join("real"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(dir.join("real/state.db"), b"x").unwrap();
    std::os::unix::fs::symlink(dir.join("real/state.db"), dir.join("alias.db")).unwrap();
    assert_eq!(
        canonical_file_path(&dir.join("alias.db")),
        canonical_file_path(&dir.join("real/state.db"))
    );
    // Export locks for both aliases are the same files.
    let locks_a = kancil::acquire_log_lock(&dir.join("alias.db"), &dir.join("log.jsonl")).unwrap();
    drop(locks_a);
    assert!(dir.join("real/state.db.export-lock").exists());
}

#[test]
fn m13_verify_without_db_reports_not_checked() {
    let dir = workdir("m13");
    let cfg = Config::parse(&config_text(&dir, "", "")).unwrap();
    run_jobs(
        &cfg,
        &pipeline("hello"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    let report = verify_log(&dir.join("log.jsonl"), None, None).unwrap();
    assert!(!report.db_checked);
    let report = verify_log(&dir.join("log.jsonl"), Some(&dir.join("state.db")), None).unwrap();
    assert!(report.db_checked);
}

#[test]
fn n5_n6_fifo_never_blocks() {
    let dir = workdir("fifo");
    for name in ["kancil.toml", "log.jsonl"] {
        let status = Command::new("mkfifo")
            .arg(dir.join(name))
            .status()
            .expect("mkfifo");
        assert!(status.success());
    }
    assert!(Config::load(&dir.join("kancil.toml")).is_err());
    assert!(read_log(&dir.join("log.jsonl")).is_err());
    assert!(verify_log(&dir.join("log.jsonl"), None, None).is_err());
}

#[test]
fn s2_m18_restore_and_backup_reject_overrides() {
    let dir = workdir("overrides");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    let out = kancil(&dir, &["restore", "b1", "--state", "elsewhere.db"]);
    assert_eq!(out.status.code(), Some(2));
    let out = kancil(&dir, &["restore", "b1", "--log", "elsewhere.jsonl"]);
    assert_eq!(out.status.code(), Some(2));
    let out = kancil(&dir, &["backup", "b2", "--state", "elsewhere.db"]);
    assert_eq!(out.status.code(), Some(2));
    // Plain restore still works.
    assert!(kancil(&dir, &["restore", "b1"]).status.success());
}

#[test]
fn h14_restore_missing_column_refused_before_install() {
    let dir = workdir("h14");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello world"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Drop approvals.decided_ts from the backup DB and fix the
    // manifest so checksums pass: schema validation must refuse.
    let script = format!(
        "import sqlite3, hashlib, json, pathlib\n\
         db = pathlib.Path({:?})\n\
         conn = sqlite3.connect(db)\n\
         conn.execute('ALTER TABLE approvals DROP COLUMN decided_ts')\n\
         conn.commit(); conn.close()\n\
         data = db.read_bytes()\n\
         manifest_path = pathlib.Path({:?})\n\
         manifest = json.loads(manifest_path.read_text())\n\
         for f in manifest['files']:\n\
         \x20   if f['name'] == 'state.db':\n\
         \x20       f['sha256'] = hashlib.sha256(data).hexdigest()\n\
         \x20       f['bytes'] = len(data)\n\
         manifest_path.write_text(json.dumps(manifest))\n",
        dir.join("b1/state.db").to_string_lossy(),
        dir.join("b1/manifest.json").to_string_lossy()
    );
    let out = Command::new("python3")
        .args(["-c", &script])
        .output()
        .expect("python3");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = kancil(&dir, &["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("decided_ts"), "{stderr}");
    // Live state untouched and still verifies.
    assert!(kancil(&dir, &["log", "--verify"]).status.success());
}

#[test]
fn n1_preexisting_journal_preserved_on_refused_restore() {
    let dir = workdir("n1");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Simulate an interrupted restore fence.
    let journal = dir.join(".kancil/state.db.restore-journal");
    std::fs::write(&journal, "interrupted restore fence\n").unwrap();
    // Corrupt the backup so restore is refused during staging.
    std::fs::write(dir.join("b1/log.jsonl"), b"corrupt\n").unwrap();
    let out = kancil(&dir, &["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        journal.exists(),
        "pre-existing restore fence must survive a refused retry"
    );
}

#[test]
fn h8_cursor_claimed_once_across_runners() {
    let dir = workdir("h8");
    let cfg = Config::parse(&config_text(&dir, "", "tools = [\"file_write\"]\n")).unwrap();
    // Seed a settled tool-call turn cursor on a failed step, as after
    // a crash before the first tool intent.
    let job = pipeline("write the note")[0].clone();
    let ekey = execution_key(&cfg, &job);
    let skey = kancil::step_key(
        &ekey,
        &kancil::agent_identity(&cfg.agents[0]),
        0,
        "write the note",
    );
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    std::fs::set_permissions(
        dir.join("ws"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    {
        let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
        drop(store);
        let script = format!(
            "import sqlite3, json\n\
             conn = sqlite3.connect({:?})\n\
             turn = json.dumps({{'content': '', 'tool_calls': [{{'id': 'c1', 'name': 'file_write', 'arguments': {{'path': 'note.txt', 'content': 'once'}}}}]}})\n\
             conn.execute(\"INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, updated_ts, tool_turn_json) VALUES (?, ?, 'task-1', 'a', 'failed', 999999, '', 0, ?)\", ({:?}, {:?}, turn))\n\
             conn.commit(); conn.close()\n",
            dir.join("state.db").to_string_lossy(),
            skey,
            ekey
        );
        let out = Command::new("python3")
            .args(["-c", &script])
            .output()
            .expect("python3");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Two concurrent runners resume the same cursor: exactly one
    // executes the write; the other blocks on the claim.
    let cfg2 = cfg.clone();
    let dir2 = dir.clone();
    let handle = std::thread::spawn(move || {
        run_jobs(
            &cfg2,
            &pipeline("write the note"),
            &dir2.join("log.jsonl"),
            &dir2.join("state.db"),
            &options(),
            &|_| false,
            &mut |_| {},
        )
    });
    let first = run_jobs(
        &cfg,
        &pipeline("write the note"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    let second = handle.join().unwrap().unwrap();
    let executed = first.tool_calls_executed + second.tool_calls_executed;
    assert_eq!(executed, 1, "first={first:?} second={second:?}");
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/note.txt")).unwrap(),
        "once"
    );
}
