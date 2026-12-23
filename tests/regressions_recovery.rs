//! Regression tests: crash recovery, migration, lock handling.

use kancil::{
    agent_identity, execution_key, parse_completion, redact_secrets, run_jobs, sha256_hex,
    step_key, Config, Jail, Job, ProviderError, RunOptions, Store,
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

#[test]
fn h14_integer_primary_key_desc_refused() {
    let dir = workdir("h14desc");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // INTEGER PRIMARY KEY DESC is NOT a rowid alias: inserts omitting
    // id leave id NULL while last_insert_rowid() names another row.
    sqlite(
        &dir.join("state.db"),
        "ALTER TABLE reservations RENAME TO reservations_old; \
         CREATE TABLE reservations (id INTEGER PRIMARY KEY DESC, step_key TEXT, job_key TEXT, \
         agent TEXT, agent_identity TEXT, date TEXT, reserved_tokens INTEGER, reserved_micro INTEGER, \
         settled_tokens INTEGER, settled_micro INTEGER, estimated INTEGER, \
         status TEXT, pid INTEGER, created_ts INTEGER, settled_ts INTEGER, \
         lease_expires_ts INTEGER, call_started_ts INTEGER, resolved_reason TEXT, resolved_by TEXT); \
         INSERT INTO reservations SELECT * FROM reservations_old; \
         DROP TABLE reservations_old;",
    );
    let err = match Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None) {
        Ok(_) => panic!("INTEGER PRIMARY KEY DESC must be refused"),
        Err(e) => e,
    };
    assert!(err.contains("rowid"), "{err}");
}

#[test]
fn s4_used_approval_and_active_job_cancellable() {
    let dir = workdir("s4used");
    let cfg = Config::parse(&config_text(&dir)).expect("cfg");
    let jobs = pipeline("drop database now");
    let ekey = execution_key(&cfg, &jobs[0]);
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Consumption window: approval already `used`, no step/task row yet.
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO approvals (action_hash, task_id, team, prompt, agents, status, \
             created_ts, expires_ts, kind, action_json) VALUES \
             ('fp','task-1','t','drop database now','a','used',0,9999999999,'task',\
             '{{\"execution_key\":\"{ekey}\"}}');"
        ),
    );
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("reopen");
    let desc = store
        .cancel_task(&cfg, "task-1", "stop it")
        .expect("used-approval job must be cancellable");
    assert!(desc.contains("cancelled"), "{desc}");
    assert!(store.is_cancelled("task-1", &ekey).unwrap());
}

#[test]
fn n2_old_v3_marker_ledger_fenced_again() {
    let dir = workdir("n2marker");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Older ledger: v3 marker present, no v4 marker, completed
    // old-key step history. Must be re-fenced, not trusted.
    sqlite(
        &dir.join("state.db"),
        "DELETE FROM meta WHERE key='identity_fence_checked_v4'; \
         INSERT OR REPLACE INTO meta (key, value) \
         VALUES ('identity_fence_checked_v3','1'); \
         INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, updated_ts) \
         VALUES ('old-step','j','t','a','completed',1,'done',0);",
    );
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("reopen");
    let err = store.check_identity_fence().unwrap_err();
    assert!(err.contains("identity fence"), "{err}");
}

#[test]
fn n2_mutation_replay_blocked_after_role_change() {
    let dir = workdir("n2replay");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    chmod(&dir.join("ws"), 0o700);
    let make_cfg = |role: &str| {
        Config::parse(&format!(
            "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
             max_total_tokens = 1000000\nmax_provider_retries = 1\n\
             [[agents]]\nname = \"writer\"\nrole = \"{role}\"\nprovider = \"mock\"\n\
             model = \"mock-1\"\nmax_tokens_per_task = 1000\n\
             tools = [\"file_write\"]\n\
             mock_tool_call = '{{\"name\":\"file_write\",\"arguments\":\
             {{\"path\":\"note.txt\",\"content\":\"once\"}}}}'\n\
             price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
             price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
             price_per_request_micro = 0\n\
             [[agents]]\nname = \"flaky\"\nrole = \"f\"\nprovider = \"mock\"\n\
             model = \"mock-1\"\nmax_tokens_per_task = 1000\n\
             mock_http_status = 400\nrejection_before_processing_statuses = [400]\n\
             price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
             price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
             price_per_request_micro = 0\n",
            current_user(),
            dir.join("ws").display()
        ))
        .expect("cfg")
    };
    let jobs = pipeline("hi");
    let first = run_jobs(
        &make_cfg("write v1"),
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("first run");
    assert_eq!(first.tool_calls_executed, 1);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/note.txt")).unwrap(),
        "once"
    );
    // The write landed; the file then changed. A rerun after a
    // role change (new step key, missed completed step) must not
    // execute the same write again over the changed file.
    std::fs::write(dir.join("ws/note.txt"), "tampered").unwrap();
    let second = run_jobs(
        &make_cfg("write v2 changed role"),
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("second run");
    assert_eq!(second.jobs_unknown, 1, "replay must park as unknown");
    assert_eq!(second.tool_calls_executed, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/note.txt")).unwrap(),
        "tampered",
        "completed effect must not execute again after role change"
    );
}

#[test]
fn r3_partial_journal_fence_repaired_on_retry() {
    let dir = workdir("r3partial");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    // Corrupt the backup so restore refuses AFTER journal
    // reconciliation, preserving the pre-existing journal.
    std::fs::write(dir.join("b1/log.jsonl"), "corrupt\n").unwrap();
    let journal = dir.join(".kancil/state.db.restore-journal");
    // Crash mid-append: unterminated partial fence record.
    std::fs::write(&journal, "restore in progress\nfence_hex=abcd").unwrap();
    let out = kancil(&dir, &["restore", "b1", "--force"]);
    assert_eq!(out.status.code(), Some(2), "corrupt backup must refuse");
    let text = std::fs::read_to_string(&journal).unwrap();
    // The partial tail must be invalidated,
    // not merely terminated — `abcd` is valid hex, so a bare
    // newline would promote it into a false fence record on the
    // next retry. It must not survive as a complete record, and
    // must not be concatenated with the next record either.
    assert!(
        !text.lines().any(|l| l == "fence_hex=abcd"),
        "partial tail must not become a complete record: {text:?}"
    );
    assert!(
        text.lines()
            .any(|l| l.starts_with("fence_hex=abcd") && l.contains("partial record discarded")),
        "partial tail must be marked discarded on its own line: {text:?}"
    );
    assert!(
        text.lines()
            .any(|l| l.starts_with("fence_hex=") && l.len() > 40 && !l.contains(' ')),
        "complete fence record must be appended on its own line: {text:?}"
    );
}

#[cfg(unix)]
#[test]
fn lock_open_export_hardlink_backup_not_deadlocked() {
    let dir = workdir("lockalias");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    let state = dir.join(".kancil/state.db");
    let open_lock = dir.join(".kancil/state.db.open-lock");
    let export_lock = dir.join(".kancil/state.db.export-lock");
    // Ensure both exist, then hardlink export onto open.
    let _ = kancil::acquire_log_lock(&state, &dir.join(".kancil/log.jsonl")).unwrap();
    std::fs::remove_file(&export_lock).unwrap();
    std::fs::hard_link(&open_lock, &export_lock).unwrap();
    // Backup takes export then opens the store: must not deadlock.
    let mut child = Command::new(env!("CARGO_BIN_EXE_kancil"))
        .args(["backup", "b1"])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn backup");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                assert!(status.success(), "backup with aliased locks must succeed");
                break;
            }
            None if std::time::Instant::now() > deadline => {
                let _ = child.kill();
                panic!("backup deadlocked on open/export lock alias");
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

#[cfg(unix)]
#[test]
fn lock_cross_wired_configs_serialize_not_deadlock() {
    // A's log is B's state export-lock inode and vice versa.
    let dir = workdir("lockcross");
    let state_a = dir.join("a.db");
    let state_b = dir.join("b.db");
    let log_a = dir.join("a.log");
    let log_b = dir.join("b.log");
    for p in [&state_a, &state_b, &log_a, &log_b] {
        std::fs::write(p, "").unwrap();
    }
    std::fs::hard_link(&log_a, dir.join("b.db.export-lock")).unwrap();
    std::fs::hard_link(&log_b, dir.join("a.db.export-lock")).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for (state, log) in [(state_a, log_a), (state_b, log_b)] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                let locks = kancil::acquire_log_lock(&state, &log).expect("acquire");
                std::thread::sleep(std::time::Duration::from_millis(2));
                drop(locks);
            }
            let _ = tx.send(());
        });
    }
    drop(tx);
    for _ in 0..2 {
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .expect("cross-wired lock acquirers deadlocked");
    }
}

#[test]
fn concurrent_unknown_blocks_reuse_turn_cursor() {
    let dir = workdir("reuseunknown");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    chmod(&dir.join("ws"), 0o700);
    let cfg_text = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
         max_total_tokens = 1000000\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\ntools = [\"file_write\"]\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n",
        current_user(),
        dir.join("ws").display()
    );
    let cfg = Config::parse(&cfg_text).expect("cfg");
    let jobs = pipeline("hi");
    let ekey = execution_key(&cfg, &jobs[0]);
    let skey = step_key(&ekey, &agent_identity(&cfg.agents[0]), 0, "hi");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Settled tool-turn cursor awaiting approval, plus a concurrent
    // unknown intent recorded after the job-start gate would pass.
    // (Seeded together: admission must refuse the cursor claim.)
    let turn = serde_json::json!({
        "content": "",
        "tool_calls": [{"id": "c1", "name": "file_write",
                        "arguments": {"path": "x.txt", "content": "hi"}}]
    })
    .to_string();
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, output, \
             updated_ts, tool_turn_json) VALUES \
             ('{skey}','{ekey}','task-1','a','awaiting_approval',999999,'',0,'{turn}'); \
             INSERT INTO tool_intents (job_key, task_id, agent, tool, target, action_hash, \
             precondition, status, created_ts) VALUES \
             ('{ekey}','task-1','a','file_write','other.txt','h','','unknown',0);"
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
    assert_eq!(report.tool_calls_executed, 0);
    assert!(
        !dir.join("ws/x.txt").exists(),
        "resumed write must not execute over unknown work"
    );
}

#[test]
fn matcher_tool_call_count_bounded_at_parse() {
    let calls: Vec<serde_json::Value> = (0..513)
        .map(|i| {
            serde_json::json!({"id": format!("c{i}"), "name": "file_list",
                               "function": {"name": "file_list", "arguments": "{}"}})
        })
        .collect();
    let body = serde_json::json!({
        "choices": [{"message": {"content": "", "tool_calls": calls}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    });
    match parse_completion(&body, true) {
        Err(ProviderError::Unknown(msg)) => assert!(msg.contains("512"), "{msg}"),
        other => panic!("expected Unknown for 513 tool calls, got {other:?}"),
    }
}

#[test]
fn matcher_long_needle_scan_is_charged_and_precomputed() {
    // Needle 'a' + 65535 'z': every 'a' candidate fails at the
    // second byte. Scanning the needle for '%' per candidate was
    // ~61 GiB uncharged work; precomputed it is linear.
    let secret = format!("a{}", "z".repeat(65_535));
    let text = "a".repeat(200_000);
    let started = std::time::Instant::now();
    let out = redact_secrets(&text, &[&secret]);
    assert_eq!(out, text, "no match, text unchanged");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "matcher took {:?}; uncharged needle scan regressed",
        started.elapsed()
    );
    // Percent form still detected with a long needle.
    let secret2 = format!("{}b", "a".repeat(1000));
    let encoded = format!("{}%62", "a".repeat(1000));
    assert_eq!(redact_secrets(&encoded, &[&secret2]), "[redacted]");
}

#[cfg(unix)]
#[test]
fn m9_cwd_ancestor_validation_fails_closed() {
    let dir = workdir("m9ancestor");
    let inner = dir.join("a/b");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    chmod(&dir.join("ws"), 0o700);
    std::fs::write(inner.join("key.txt"), "test-key-value").unwrap();
    chmod(&inner.join("key.txt"), 0o600);
    let cfg_path = dir.join("kancil.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
             log_path = \"{}\"\nstate_path = \"{}\"\nmax_total_tokens = 1000000\n\
             [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\n\
             model = \"m\"\nbase_url = \"https://example.com/v1\"\n\
             api_key_file = \"key.txt\"\nmax_tokens_per_task = 1000\n\
             price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
             price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
             price_per_request_micro = 0\n",
            current_user(),
            dir.join("ws").display(),
            dir.join("log.jsonl").display(),
            dir.join("state.db").display()
        ),
    )
    .unwrap();
    chmod(&inner, 0o700);
    // Untrusted ancestor above cwd (group/world-writable, no
    // sticky): descriptor ancestry walk must refuse.
    chmod(&dir.join("a"), 0o777);
    let out = Command::new(env!("CARGO_BIN_EXE_kancil"))
        .args([
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--non-interactive",
            "hi",
        ])
        .current_dir(&inner)
        .stdin(Stdio::null())
        .output()
        .expect("run kancil");
    chmod(&dir.join("a"), 0o700);
    assert!(!out.status.success(), "untrusted ancestor must refuse");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("ancestor"), "{stderr}");

    // Deleted cwd: current_dir() fails; that error must fail
    // closed, never be ignored while relative access proceeds.
    let gone = dir.join("gone");
    std::fs::create_dir_all(&gone).unwrap();
    chmod(&gone, 0o700);
    let script = format!(
        "cd '{}' && rmdir '{}' && exec '{}' run --config '{}' --non-interactive hi",
        gone.display(),
        gone.display(),
        env!("CARGO_BIN_EXE_kancil"),
        cfg_path.display()
    );
    let out = Command::new("sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .output()
        .expect("run sh");
    assert!(
        !out.status.success(),
        "deleted cwd must fail closed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("current directory") || stderr.contains("ancestor"),
        "status={:?} stdout={} stderr={stderr}",
        out.status,
        String::from_utf8_lossy(&out.stdout)
    );
}

#[cfg(unix)]
#[test]
fn shared_workspace_refused_mode_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let dir = workdir("sharedws");
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    chmod(&shared, 0o755);
    let err = match Jail::open(&shared, 1024, 1024, 16) {
        Ok(_) => panic!("shared workspace must be refused"),
        Err(e) => e,
    };
    assert!(err.contains("not private"), "{err}");
    let mode = std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "shared workspace mode must be untouched");
}

#[test]
fn mixed_key_backup_refused_not_false_success() {
    let dir = workdir("mixedkey");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    chmod(&dir.join("ws"), 0o700);
    let env_name = format!("KANCIL_TEST_MIXED_KEY_{}", std::process::id());
    let cfg_text = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
         log_path = \"{}\"\nstate_path = \"{}\"\naudit_key_env = \"{env_name}\"\n\
         max_total_tokens = 1000000\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n",
        current_user(),
        dir.join("ws").display(),
        dir.join("log.jsonl").display(),
        dir.join("state.db").display()
    );
    let cfg_path = dir.join("kancil.toml");
    std::fs::write(&cfg_path, &cfg_text).unwrap();
    let cfg = Config::parse(&cfg_text).expect("cfg");
    // First run chained under key A, second under key B.
    std::env::set_var(&env_name, "key-alpha");
    run_jobs(
        &cfg,
        &pipeline("first"),
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("run A");
    std::env::remove_var(&env_name);
    // A concurrent already-open writer with a different effective
    // key commits one outbox event chained under key B (its export
    // then blocks/fails, but the row is in the snapshot).
    let entries = kancil::read_log(&dir.join("log.jsonl")).expect("log");
    let last = entries.last().expect("entries");
    let seq = last.seq + 1;
    let canonical = format!(
        "kancil-audit-v1\\nseq={seq}\\nts=0\\nevent=task_started\\nteam=t\\nagent=-\\n\
         task=task-1\\nstatus=started\\ntask_summary=\\nresult_summary=\\n\
         prompt_tokens=0\\ncompletion_tokens=0\\ntotal_tokens=0\\ncost_micro=\\n\
         cost_usd=\\naction_hash=\\nduration_ms=0\\nprev_hash={}\\nhash_alg=hmac-sha256",
        last.hash
    );
    let hash_b = kancil::hmac_sha256_hex(b"key-beta", canonical.as_bytes());
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO audit_outbox (seq, ts_unix, event, team, agent, task_id, status, \
             task_summary, result_summary, prompt_tokens, completion_tokens, total_tokens, \
             cost_micro, cost_usd, action_hash, duration_ms, prev_hash, hash, hash_alg, exported) \
             VALUES ({seq},0,'task_started','t','-','task-1','started','','',0,0,0,\
             NULL,NULL,NULL,0,'{}','{hash_b}','hmac-sha256',0);",
            last.hash
        ),
    );
    // Backup pinned to key A must refuse the mixed-key snapshot.
    let err = kancil::backup(
        &cfg,
        &cfg_text,
        &cfg_path,
        &dir.join("state.db"),
        &dir.join("log.jsonl"),
        Some(b"key-alpha".to_vec()),
        &dir.join("b1"),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("mixed-key") || err.contains("chain verification") || err.contains("forged"),
        "{err}"
    );
    assert!(
        !dir.join("b1/manifest.json").exists(),
        "failed backup must not leave a success manifest"
    );
}

#[test]
fn fence_clear_long_reason_chained_by_digest() {
    let dir = workdir("fencereason");
    let cfg = Config::parse(&config_text(&dir)).expect("cfg");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    sqlite(
        &dir.join("state.db"),
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('identity_fence','test fence');",
    );
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("reopen");
    let reason = format!("{}reconciled every row by hand", " ".repeat(5000));
    assert!(store
        .clear_identity_fence(&cfg, &current_user(), &reason)
        .expect("clear"));
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(
        log.contains(&sha256_hex(reason.as_bytes())),
        "chained audit event must carry the full-reason digest"
    );
    assert!(log.contains("reason_sha256="), "{log}");
}
