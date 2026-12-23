//! Regression tests: in-flight gate, approval TTL, IP filter.

use kancil::{cli_task_id, run_jobs, Config, Job, RunOptions, Store};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("kancil-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join("ws")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&path, &path.join("ws")] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    path
}

fn config_role(path: &Path, role: &str, extra: &str) -> Config {
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    Config::parse(&format!(
        "[team]\nname='r12'\noperators=['{}']\nworkspace='{}'\n\
         dangerous_keywords=['danger']\nmax_total_tokens=1000000\n\
         [[agents]]\nname='a'\nrole='{role}'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=1000\n{extra}\n",
        String::from_utf8_lossy(&user.stdout).trim(),
        path.join("ws").display()
    ))
    .unwrap()
}

fn config(path: &Path, extra: &str) -> Config {
    config_role(path, "r", extra)
}

fn options(force: bool) -> RunOptions {
    RunOptions {
        config_path: None,
        approve_dangerous: false,
        non_interactive: true,
        force_rerun: force,
    }
}

fn job(prompt: &str, occurrence: usize) -> Job {
    Job::Pipeline {
        id: cli_task_id(prompt, occurrence),
        prompt: prompt.into(),
        dangerous: false,
    }
}

fn run_jobs_at(
    c: &Config,
    path: &Path,
    jobs: &[Job],
    force: bool,
) -> Result<kancil::RunReport, String> {
    run_jobs(
        c,
        jobs,
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &options(force),
        &|_| false,
        &mut |_| {},
    )
}

fn run(c: &Config, path: &Path, prompt: &str) -> Result<kancil::RunReport, String> {
    run_jobs_at(c, path, &[job(prompt, 0)], false)
}

fn scalar(conn: &Connection, sql: &str) -> String {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Seed a foreign runner's in-flight step+reservation for `prompt`
/// under the OLD role's step key, as a kill -9 / SIGSTOP leaves it.
fn seed_foreign(path: &Path, old: &Config, prompt: &str, status: &str, lease: i64) {
    // Create schema through the real store first.
    drop(Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap());
    let j = job(prompt, 0);
    let jkey = kancil::execution_key(old, &j);
    let skey = kancil::step_key(&jkey, &kancil::agent_identity(&old.agents[0]), 0, prompt);
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute(
        "INSERT INTO runners (runner_id,pid,lease_expires_ts,started_ts) \
         VALUES ('foreign-r',4242,?1,1)",
        params![lease],
    )
    .unwrap();
    db.execute(
        "INSERT INTO runner_epochs (runner_id,epoch) VALUES ('foreign-r',1)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO steps (step_key,job_key,task_id,agent,status,pid,output,\
         updated_ts,tool_turn_json,claim_runner) \
         VALUES (?1,?2,?3,'a','started',4242,'',1,'','foreign-r')",
        params![skey, jkey, j.id()],
    )
    .unwrap();
    if !status.is_empty() {
        db.execute(
            "INSERT INTO reservations (step_key,job_key,agent,date,reserved_tokens,\
             reserved_micro,status,pid,created_ts,lease_expires_ts) \
             VALUES (?1,?2,'a','2026-12-23',10,0,?3,4242,1,9999999999)",
            params![skey, jkey, status],
        )
        .unwrap();
    }
}

#[test]
fn a1_live_lease_foreign_call_started_blocks_role_change() {
    // Kill -9 inside the provider call: lease still live, step key
    // changes with the role. No second call may be admitted.
    let path = dir("a1-live");
    let old = config_role(&path, "old-role", "");
    seed_foreign(
        &path,
        &old,
        "work",
        "call_started",
        kancil::now_unix() as i64 + 3600,
    );
    let new = config_role(&path, "new-role", "");
    let report = run(&new, &path, "work").unwrap();
    assert_eq!(report.jobs_blocked, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(count(&db, "reservations"), 1, "second reservation admitted");
    assert_eq!(
        scalar(&db, "SELECT status FROM reservations"),
        "call_started"
    );
    // --force-rerun never bypasses it either.
    let report = run_jobs_at(&new, &path, &[job("work", 0)], true).unwrap();
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(count(&db, "reservations"), 1);
}

#[test]
fn a1_expired_lease_suspended_owner_blocks_then_unknown_hold() {
    // SIGSTOP past the lease while holding the operation lock:
    // blocked. After it is killed (lock free), the call_started
    // reservation becomes an unknown hold, never a second call.
    let path = dir("a1-stop");
    let old = config_role(&path, "old-role", "");
    seed_foreign(&path, &old, "work", "call_started", 1);
    let state = std::fs::canonicalize(path.join("state.db")).unwrap();
    let lock_path = PathBuf::from(format!(
        "{}.operation-{}.runner-lock",
        state.display(),
        kancil::sha256_hex(b"foreign-r")
    ));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        assert_eq!(
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) },
            0
        );
    }
    let new = config_role(&path, "new-role", "");
    let report = run(&new, &path, "work").unwrap();
    assert_eq!(report.jobs_blocked, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(count(&db, "reservations"), 1);
    drop(lock_file);
    let report = run(&new, &path, "work").unwrap();
    assert_eq!(report.jobs_unknown, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(count(&db, "reservations"), 1, "second call after kill");
    assert_eq!(scalar(&db, "SELECT status FROM reservations"), "unknown");
}

#[test]
fn a1_dead_reserved_releases_and_step_only_live_blocks() {
    // Merely reserved (provably never sent) from a dead runner:
    // released, the job runs — legitimate resume is not blocked.
    let path = dir("a1-reserved");
    let old = config_role(&path, "old-role", "");
    seed_foreign(&path, &old, "work", "reserved", 1);
    let new = config_role(&path, "new-role", "");
    let report = run(&new, &path, "work").unwrap();
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(
        scalar(&db, "SELECT status FROM reservations ORDER BY id LIMIT 1"),
        "released"
    );

    // Started step alone (between reservation and call) under a
    // live lease also blocks a role-changed re-run.
    let path = dir("a1-step");
    let old = config_role(&path, "old-role", "");
    seed_foreign(&path, &old, "work", "", kancil::now_unix() as i64 + 3600);
    let new = config_role(&path, "new-role", "");
    let report = run(&new, &path, "work").unwrap();
    assert_eq!(report.jobs_blocked, 1, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(count(&db, "reservations"), 0);
}

#[test]
fn a2_continuing_approval_past_ttl_needs_fresh_approval() {
    let path = dir("a2-ttl");
    let c = config(&path, "");
    assert_eq!(run(&c, &path, "danger work").unwrap().jobs_denied, 1);
    let db = Connection::open(path.join("state.db")).unwrap();
    // Approval consumed, intent started, then TTL passes.
    db.execute("UPDATE approvals SET status='used', expires_ts=1", [])
        .unwrap();
    let j = job("danger work", 0);
    db.execute(
        "INSERT INTO task_intents SELECT action_hash,?1,id,'started' FROM approvals",
        params![kancil::execution_key(&c, &j)],
    )
    .unwrap();
    let report = run(&c, &path, "danger work").unwrap();
    assert_eq!(report.jobs_denied, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(scalar(&db, "SELECT status FROM task_intents"), "expired");
    assert_eq!(
        scalar(
            &db,
            "SELECT CAST(COUNT(*) AS TEXT) FROM approvals WHERE status='pending'"
        ),
        "1",
        "fresh approval must be requested"
    );
    assert_eq!(count(&db, "reservations"), 0);
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn a2_definitive_failure_closes_continuing_intent() {
    let path = dir("a2-fail");
    let c = config(&path, "");
    assert_eq!(run(&c, &path, "danger work").unwrap().jobs_denied, 1);
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute("UPDATE approvals SET status='approved'", [])
        .unwrap();
    let failing = config(
        &path,
        "mock_http_status=400\nrejection_before_processing_statuses=[400]",
    );
    let report = run(&failing, &path, "danger work").unwrap();
    assert_eq!(report.jobs_failed, 1, "{report:?}");
    assert_eq!(scalar(&db, "SELECT status FROM task_intents"), "failed");
    // Re-run needs a fresh approval, not the closed intent.
    let report = run(&c, &path, "danger work").unwrap();
    assert_eq!(report.jobs_denied, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn a3_force_rerun_clears_stale_cursor() {
    let path = dir("a3");
    let writer = config(
        &path,
        "tools=['file_write']\nmock_tool_calls=['{\"name\":\"file_write\",\"arguments\":{\"path\":\"a.txt\",\"content\":\"AAA\"}}']",
    );
    assert_eq!(run(&writer, &path, "write").unwrap().jobs_completed, 1);
    let db = Connection::open(path.join("state.db")).unwrap();
    assert!(!scalar(&db, "SELECT tool_turn_json FROM steps").is_empty());
    // Force-rerun that fails definitively must not leave the old
    // cursor behind for the next run to resume.
    let failing = config(
        &path,
        "tools=['file_write']\nmock_http_status=400\nrejection_before_processing_statuses=[400]",
    );
    let report = run_jobs_at(&failing, &path, &[job("write", 0)], true).unwrap();
    assert_eq!(report.jobs_failed, 1, "{report:?}");
    assert_eq!(scalar(&db, "SELECT status FROM steps"), "failed");
    assert_eq!(scalar(&db, "SELECT tool_turn_json FROM steps"), "");
    assert_eq!(scalar(&db, "SELECT output FROM steps"), "");
    // Next normal run does not resume/replay the stale turn.
    let before = count(&db, "reservations");
    let report = run(&writer, &path, "write").unwrap();
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(count(&db, "reservations"), before);
    assert_eq!(
        std::fs::read_to_string(path.join("ws/a.txt")).unwrap(),
        "AAA"
    );
}

#[test]
fn a4_duplicate_prompts_both_run() {
    let path = dir("a4");
    let c = config(&path, "");
    let jobs = [job("same prompt", 0), job("same prompt", 1)];
    let report = run_jobs_at(&c, &path, &jobs, false).unwrap();
    assert_eq!(report.jobs_completed, 2, "{report:?}");
    assert_eq!(report.outputs.len(), 2, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(count(&db, "reservations"), 2);
    // Each occurrence is then idempotent on its own identity.
    let report = run_jobs_at(&c, &path, &jobs, false).unwrap();
    assert_eq!(report.jobs_skipped, 2, "{report:?}");
    assert_eq!(count(&db, "reservations"), 2);
}

#[test]
fn a4_legacy_completed_positional_id_does_not_run_again() {
    // Completed earlier under the positional id `task-1`:
    // the same prompt under its new hash identity is skipped,
    // not run (and paid for) again.
    let path = dir("a4-legacy-done");
    let c = config(&path, "");
    drop(Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap());
    let legacy = Job::Pipeline {
        id: "task-1".into(),
        prompt: "legacy work".into(),
        dangerous: false,
    };
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute(
        "INSERT INTO tasks (job_key,task_id,team,status,finished_ts,\
         total_tokens,cost_micro,result_summary) \
         VALUES (?1,'task-1','r12','completed',1,10,0,'legacy result')",
        params![kancil::execution_key(&c, &legacy)],
    )
    .unwrap();
    let report = run(&c, &path, "legacy work").unwrap();
    assert_eq!(report.jobs_skipped, 1, "{report:?}");
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(report.outputs[0].1, "legacy result", "{report:?}");
    assert_eq!(count(&db, "reservations"), 0, "legacy task paid again");
    // --force-rerun remains the deliberate escape hatch.
    let report = run_jobs_at(&c, &path, &[job("legacy work", 0)], true).unwrap();
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    assert_eq!(count(&db, "reservations"), 1);

    // An all-digit CURRENT hash id (12 digits) is not a legacy
    // positional id: its completion must not bind another prompt.
    let path = dir("a4-digit-hash");
    let c = config(&path, "");
    drop(Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap());
    let digit_hash = Job::Pipeline {
        id: "task-123456789012".into(),
        prompt: "legacy work".into(),
        dangerous: false,
    };
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute(
        "INSERT INTO tasks (job_key,task_id,team,status,finished_ts,\
         total_tokens,cost_micro,result_summary) \
         VALUES (?1,'task-123456789012','r12','completed',1,10,0,'other')",
        params![kancil::execution_key(&c, &digit_hash)],
    )
    .unwrap();
    let report = run(&c, &path, "legacy work").unwrap();
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    assert_eq!(report.jobs_skipped, 0, "{report:?}");
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn a4_duplicate_unknown_hold_still_binds_family() {
    let path = dir("a4-unknown");
    let c = config(&path, "mock_timeout=true");
    let jobs = [job("same prompt", 0), job("same prompt", 1)];
    let report = run_jobs_at(&c, &path, &jobs, false).unwrap();
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(report.jobs_unknown, 2, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(count(&db, "reservations"), 1, "family hold bypassed");
}

#[test]
fn a5_run_does_not_wait_out_heartbeat_and_checkpoint_works() {
    let path = dir("a5");
    let c = config(&path, "");
    let started = std::time::Instant::now();
    assert_eq!(run(&c, &path, "quick").unwrap().jobs_completed, 1);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(1500),
        "run took {:?} (heartbeat sleep?)",
        started.elapsed()
    );
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(
        scalar(
            &db,
            "SELECT CAST(COUNT(*) AS TEXT) FROM meta \
             WHERE key='audit_export_checkpoint_v1'"
        ),
        "1"
    );
    // Fast-path append still exports and verifies.
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    store.export_audit().unwrap();
    store.export_audit().unwrap();
    kancil::verify_log(&path.join("log.jsonl"), Some(&path.join("state.db")), None).unwrap();
    // Same-size modification defeats the checkpoint (ctime) and
    // the full scan halts.
    let log = path.join("log.jsonl");
    let mut bytes = std::fs::read(&log).unwrap();
    let pos = bytes.iter().position(|b| *b == b'q').unwrap();
    bytes[pos] = b'z';
    std::fs::write(&log, &bytes).unwrap();
    let err = store.export_audit().unwrap_err();
    assert!(err.contains("halted"), "{err}");
}

#[test]
fn a6_missing_exported_rows_reexport_with_recovery_event() {
    for name in ["a6-truncate", "a6-delete"] {
        let path = dir(name);
        let c = config(&path, "");
        assert_eq!(run(&c, &path, "audit me").unwrap().jobs_completed, 1);
        let log = path.join("log.jsonl");
        let original = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        assert!(lines.len() > 2);
        if name.ends_with("truncate") {
            std::fs::write(&log, format!("{}\n", lines[0])).unwrap();
        } else {
            std::fs::remove_file(&log).unwrap();
        }
        let mut store = Store::open(&path.join("state.db"), &log, None).unwrap();
        store.export_audit().unwrap();
        let restored = std::fs::read_to_string(&log).unwrap();
        assert!(
            restored.contains("\"event\":\"audit_recovery\""),
            "{name}: no audit_recovery event in {restored}"
        );
        assert!(
            restored.contains("were missing from the log file"),
            "{name}"
        );
        // All original entries are back, chain verifies, and a
        // second export adds no further recovery event.
        for line in &lines {
            assert!(restored.contains(line), "{name}: missing {line}");
        }
        kancil::verify_log(&log, Some(&path.join("state.db")), None).unwrap();
        store.export_audit().unwrap();
        let again = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            again.matches("audit_recovery").count(),
            1,
            "{name}: recovery repeated"
        );
    }
}

#[test]
fn a7_ip_filter_translation_and_special_ranges() {
    use std::net::IpAddr;
    let blocked = [
        "0.1.2.3", // 0.0.0.0/8 "this host"
        "0.0.0.1",
        "192.0.0.192",
        "192.0.0.1",
        "198.18.0.1",
        "198.19.255.1",
        "64:ff9b::a9fe:a9fe", // NAT64 -> 169.254.169.254
        "64:ff9b::7f00:1",    // NAT64 -> 127.0.0.1
        "64:ff9b::808:808",   // NAT64 prefix itself
        "64:ff9b:1::a9fe:a9fe",
        "2002:7f00:1::1",    // 6to4 -> 127.0.0.1
        "2002:a9fe:a9fe::1", // 6to4 -> metadata
        "2002:c0a8:101::1",  // 6to4 -> 192.168.1.1
        "2002:c612:1::1",    // 6to4 -> 198.18.0.1
        "2002:0001:0203::1", // 6to4 -> 0.1.2.3
    ];
    for ip in blocked {
        assert!(
            kancil::ip_is_private_or_metadata(&ip.parse::<IpAddr>().unwrap()),
            "{ip} must be blocked"
        );
    }
    let allowed = [
        "8.8.8.8",
        "192.0.1.1",
        "198.20.0.1",
        "2002:808:808::1",
        "2606:4700:4700::1111",
    ];
    for ip in allowed {
        assert!(
            !kancil::ip_is_private_or_metadata(&ip.parse::<IpAddr>().unwrap()),
            "{ip} must stay allowed"
        );
    }
}

#[test]
fn jail_checked_write_delete_and_mode_preserved() {
    let path = dir("jail-checked");
    let ws = path.join("ws");
    std::fs::write(ws.join("run.sh"), "old").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(ws.join("run.sh"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let jail = kancil::Jail::open(&ws, 1_000_000, 1_000_000, 100).unwrap();
    let hash = |b: &[u8]| kancil::sha256_hex(b);
    // Wrong precondition: refused, content untouched.
    let err = jail
        .write_checked("run.sh", b"new", Some("sha256:deadbeef"), &hash)
        .unwrap_err();
    assert!(err.contains("changed after approval"), "{err}");
    assert_eq!(std::fs::read_to_string(ws.join("run.sh")).unwrap(), "old");
    // Correct precondition: writes and preserves 0755.
    let precondition = jail.precondition("run.sh", &hash).unwrap();
    jail.write_checked("run.sh", b"new", Some(&precondition), &hash)
        .unwrap();
    assert_eq!(std::fs::read_to_string(ws.join("run.sh")).unwrap(), "new");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ws.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "mode not preserved");
    }
    // Unchecked write preserves mode too; delete checks hash.
    jail.write("run.sh", b"newer").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ws.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
    assert!(jail
        .delete_checked("run.sh", Some("absent"), &hash)
        .is_err());
    assert!(ws.join("run.sh").exists());
    let precondition = jail.precondition("run.sh", &hash).unwrap();
    jail.delete_checked("run.sh", Some(&precondition), &hash)
        .unwrap();
    assert!(!ws.join("run.sh").exists());
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn tool_results_redact_all_agents_secrets() {
    let path = dir("secrets");
    std::env::set_var("KANCIL_R12_KEY_A", "secret-alpha-123456");
    std::env::set_var("KANCIL_R12_KEY_B", "secret-beta-123456");
    std::env::set_var("KANCIL_R12_AUDIT", "secret-audit-123456");
    std::fs::write(
        path.join("ws/note.txt"),
        "a=secret-alpha-123456 b=secret-beta-123456 k=secret-audit-123456",
    )
    .unwrap();
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    let c = Config::parse(&format!(
        "[team]\nname='r12'\noperators=['{}']\nworkspace='{}'\n\
         audit_key_env='KANCIL_R12_AUDIT'\nmax_total_tokens=1000000\n\
         [[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         api_key_env='KANCIL_R12_KEY_A'\ntools=['file_read']\n\
         mock_tool_call='{{\"name\":\"file_read\",\"arguments\":{{\"path\":\"note.txt\"}}}}'\n\
         [[agents]]\nname='b'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         api_key_env='KANCIL_R12_KEY_B'\n",
        String::from_utf8_lossy(&user.stdout).trim(),
        path.join("ws").display()
    ))
    .unwrap();
    // Audit key is configured, so the store must use it.
    let key = kancil::audit_key(&c).unwrap();
    let report = run_jobs(
        &c,
        &[job("read note", 0)],
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &options(false),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    let cursor = scalar(&db, "SELECT GROUP_CONCAT(tool_turn_json) FROM steps");
    let log = std::fs::read_to_string(path.join("log.jsonl")).unwrap();
    for secret in [
        "secret-alpha-123456",
        "secret-beta-123456",
        "secret-audit-123456",
    ] {
        assert!(!cursor.contains(secret), "cursor leaks {secret}");
        assert!(!log.contains(secret), "audit log leaks {secret}");
        assert!(
            !report.outputs[0].1.contains(secret),
            "output leaks {secret}"
        );
    }
    let _ = key;
}

#[test]
fn approve_preview_is_safe_and_informative() {
    let path = dir("preview");
    std::env::set_var("KANCIL_R12_KEY_P", "secret-preview-123456");
    let c = config(&path, "api_key_env='KANCIL_R12_KEY_P'");
    assert_eq!(
        run(&c, &path, "danger secret-preview-123456")
            .unwrap()
            .jobs_denied,
        1
    );
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kind, "task");
    let description = store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap();
    assert!(description.contains("preview:"), "{description}");
    assert!(description.contains("kind: task"), "{description}");
    assert!(description.contains("[redacted]"), "{description}");
    assert!(
        !description.contains("secret-preview-123456"),
        "preview leaks secret: {description}"
    );
}
