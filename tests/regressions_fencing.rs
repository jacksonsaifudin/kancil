//! Regression tests: runner fencing and crash-safe approval.

use kancil::{cli_task_id, run_jobs, Config, Job, RunOptions, Store};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("kancil-test-{}-{name}", std::process::id()));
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

fn config(path: &Path, extra: &str) -> Config {
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    Config::parse(&format!(
        "[team]\nname='r11'\noperators=['{}']\nworkspace='{}'\n\
         dangerous_keywords=['danger']\nmax_total_tokens=1000000\n\
         [[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=1000\n{extra}\n",
        String::from_utf8_lossy(&user.stdout).trim(),
        path.join("ws").display()
    ))
    .unwrap()
}

fn run(c: &Config, path: &Path, prompt: &str) -> Result<kancil::RunReport, String> {
    run_jobs(
        c,
        &[Job::Pipeline {
            id: cli_task_id(prompt, 0),
            prompt: prompt.into(),
            dangerous: false,
        }],
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &RunOptions {
            config_path: None,
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: false,
        },
        &|_| false,
        &mut |_| {},
    )
}

fn scalar(conn: &Connection, sql: &str) -> String {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[cfg(feature = "mock-test-behaviours")]
fn writer(path: &Path, contents: &[&str]) -> Config {
    let calls = contents
        .iter()
        .map(|content| {
            format!(
                "'{}'",
                serde_json::json!({"name":"file_write", "arguments":{
            "path":"a.txt", "content":content}})
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    config(
        path,
        &format!("tools=['file_write']\nmock_tool_calls=[{calls}]"),
    )
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn repeated_write_already_desired_is_done_and_aba_requires_reconciliation() {
    for (name, contents, unknown) in [
        ("repeat", vec!["AAA", "AAA"], false),
        ("aba", vec!["AAA", "BBB", "AAA"], true),
    ] {
        let path = dir(name);
        let c = writer(&path, &contents);
        let report = run(&c, &path, "write").unwrap();
        assert_eq!(report.jobs_unknown, usize::from(unknown), "{report:?}");
        assert_eq!(report.jobs_completed, usize::from(!unknown), "{report:?}");
        let db = Connection::open(path.join("state.db")).unwrap();
        assert_eq!(
            scalar(
                &db,
                "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents WHERE status='completed'"
            ),
            if unknown { "2" } else { "1" }
        );
        if unknown {
            assert_eq!(
                std::fs::read_to_string(path.join("ws/a.txt")).unwrap(),
                "BBB"
            );
            let j = Job::Pipeline {
                id: cli_task_id("write", 0),
                prompt: "write".into(),
                dangerous: false,
            };
            let key = kancil::execution_key(&c, &j);
            let mut store =
                Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
            assert!(store
                .resolve_unknown_tool(&c, j.id(), &key[..12], "")
                .is_err());
            store
                .resolve_unknown_tool(&c, j.id(), &key[..12], "inspected BBB")
                .unwrap();
            assert_eq!(scalar(&db, "SELECT status FROM steps"), "failed");
            drop(store);
            let report = run_jobs(
                &c,
                &[j],
                &path.join("log.jsonl"),
                &path.join("state.db"),
                &RunOptions {
                    config_path: None,
                    approve_dangerous: false,
                    non_interactive: true,
                    force_rerun: true,
                },
                &|_| false,
                &mut |_| {},
            )
            .unwrap();
            assert_eq!(report.jobs_completed, 1, "{report:?}");
        }
    }
}

#[test]
fn verify_rejects_modified_outbox_content_without_hash_changes() {
    let path = dir("outbox-content");
    let c = config(&path, "");
    run(&c, &path, "audit").unwrap();
    let state = path.join("state.db");
    let log = path.join("log.jsonl");
    kancil::verify_log_with_anchor(&log, Some(&state), None, None).unwrap();
    let db = Connection::open(&state).unwrap();
    db.execute(
        "UPDATE audit_outbox SET result_summary='tampered' WHERE seq=1",
        [],
    )
    .unwrap();
    let error = kancil::verify_log_with_anchor(&log, Some(&state), None, None).unwrap_err();
    assert!(error.contains("outbox row 1 was modified"), "{error}");
}

#[test]
fn provider_duplicate_or_empty_tool_ids_cannot_alias_resume_results() {
    for ids in [["same", "same"], ["", "other"]] {
        let calls = ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "id":id,"type":"function","function":{"name":"file_write", "arguments":"{}"}
                })
            })
            .collect::<Vec<_>>();
        let response =
            serde_json::json!({"choices":[{"message":{"content":null,"tool_calls":calls}}]});
        match kancil::parse_completion(&response, true) {
            Err(kancil::ProviderError::Unknown(error)) => {
                assert!(error.contains("nonempty and unique"), "{error}")
            }
            other => panic!("ambiguous ids accepted: {other:?}"),
        }
    }
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn uncertainty_words_in_filename_are_ordinary_tool_errors() {
    let path = dir("filename-classification");
    let c = config(&path, "tools=['file_write']\nmock_tool_call='{\"name\":\"file_write\",\"arguments\":{\"path\":\"missing/outcome uncertain.txt\",\"content\":\"a\"}}'");
    let report = run(&c, &path, "write").unwrap();
    assert_eq!(report.jobs_unknown, 0, "{report:?}");
    assert_eq!(report.jobs_completed, 1, "{report:?}");
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn completed_step_restores_loop_budget_before_next_agent() {
    let path = dir("completed-counts");
    std::fs::write(path.join("ws/a.txt"), "read me").unwrap();
    let mut c = config(&path, "tools=['file_read']\nmock_tool_call='{\"name\":\"file_read\",\"arguments\":{\"path\":\"a.txt\"}}'");
    c.team.max_steps = Some(2);
    let mut second = c.agents[0].clone();
    second.name = "b".into();
    second.tools.clear();
    second.mock_tool_call = None;
    c.agents.push(second);
    let first = run(&c, &path, "read").unwrap();
    assert_eq!(first.jobs_completed, 0, "{first:?}");
    let db = Connection::open(path.join("state.db")).unwrap();
    let before = scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM reservations");
    assert_eq!(before, "2");
    let next = run(&c, &path, "read").unwrap();
    assert_eq!(next.jobs_completed, 0, "{next:?}");
    assert_eq!(next.steps_skipped, 1, "{next:?}");
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM reservations"),
        before
    );
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn repeated_delete_absent_needs_no_second_approval() {
    let path = dir("delete-repeat");
    std::fs::write(path.join("ws/a.txt"), "delete me").unwrap();
    let c = config(&path, "tools=['file_delete']\nmock_tool_calls=['{\"name\":\"file_delete\",\"arguments\":{\"path\":\"a.txt\"}}','{\"name\":\"file_delete\",\"arguments\":{\"path\":\"a.txt\"}}']");
    assert_eq!(run(&c, &path, "delete").unwrap().jobs_denied, 1);
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap();
    drop(store);
    let next = run(&c, &path, "delete").unwrap();
    assert_eq!(next.jobs_completed, 1, "{next:?}");
    assert!(!path.join("ws/a.txt").exists());
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM approvals"),
        "1"
    );
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents"),
        "1"
    );
}

#[test]
fn step_only_resolver_waits_for_all_job_reservations() {
    let path = dir("step-only-resolve");
    let c = config(&path, "");
    run(&c, &path, "seed").unwrap();
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute_batch("UPDATE steps SET status='unknown';
        INSERT INTO reservations(step_key,job_key,agent,date,reserved_tokens,reserved_micro,status,pid,created_ts)
        SELECT 'other-step',job_key,agent,'2026-12-23',10,0,'unknown',1,0 FROM steps;").unwrap();
    let j = Job::Pipeline {
        id: cli_task_id("seed", 0),
        prompt: "seed".into(),
        dangerous: false,
    };
    let key = kancil::execution_key(&c, &j);
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    assert!(store
        .resolve_unknown_tool(&c, j.id(), &key[..12], "inspect")
        .is_err());
    let id: i64 = db
        .query_row(
            "SELECT id FROM reservations WHERE status='unknown'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    store
        .resolve_unknown(&c, id, None, "statement checked")
        .unwrap();
    store
        .resolve_unknown_tool(&c, j.id(), &key[..12], "inspect")
        .unwrap();
    assert_eq!(scalar(&db, "SELECT status FROM steps"), "failed");
    assert_eq!(scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM operator_actions WHERE action='tool_unknown_resolve'"), "1");
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn repeated_write_external_drift_is_error_without_unknown_or_rewrite() {
    let path = dir("repeat-drift");
    let c = writer(&path, &["AAA", "AAA"]);
    let j = Job::Pipeline {
        id: cli_task_id("write", 0),
        prompt: "write".into(),
        dangerous: false,
    };
    let mut changed = false;
    let report = run_jobs(
        &c,
        &[j],
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &RunOptions {
            config_path: None,
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: false,
        },
        &|_| false,
        &mut |text| {
            if !changed && text.starts_with("tool: file_write") {
                std::fs::write(path.join("ws/a.txt"), "external").unwrap();
                changed = true;
            }
        },
    )
    .unwrap();
    assert!(changed);
    assert_eq!(report.jobs_unknown, 0, "{report:?}");
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    assert_eq!(
        std::fs::read_to_string(path.join("ws/a.txt")).unwrap(),
        "external"
    );
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents"),
        "1"
    );
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn completed_effect_before_cursor_crash_resumes_without_new_intent() {
    let path = dir("completed-before-cursor");
    let c = writer(&path, &["AAA"]);
    drop(Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap());
    let db = Connection::open(path.join("state.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER crash_cursor BEFORE UPDATE OF tool_turn_json ON steps
        WHEN EXISTS(SELECT 1 FROM tool_intents WHERE status='completed')
        BEGIN SELECT RAISE(ABORT,'crash before result cursor'); END;",
    )
    .unwrap();
    let error = run(&c, &path, "write").unwrap_err();
    assert!(error.contains("crash before result cursor"), "{error}");
    assert_eq!(
        std::fs::read_to_string(path.join("ws/a.txt")).unwrap(),
        "AAA"
    );
    assert_eq!(scalar(&db, "SELECT status FROM tool_intents"), "completed");
    db.execute_batch("DROP TRIGGER crash_cursor").unwrap();
    let report = run(&c, &path, "write").unwrap();
    assert_eq!(report.jobs_completed, 1, "{report:?}");
    assert_eq!(report.jobs_unknown, 0, "{report:?}");
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents"),
        "1"
    );
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM reservations"),
        "2"
    );
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn live_runner_with_lost_step_cannot_admit_tool_effect() {
    let path = dir("lost-step");
    let c = writer(&path, &["AAA"]);
    let j = Job::Pipeline {
        id: cli_task_id("write", 0),
        prompt: "write".into(),
        dangerous: false,
    };
    let error = run_jobs(
        &c,
        &[j],
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &RunOptions {
            config_path: None,
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: false,
        },
        &|_| false,
        &mut |text| {
            if text.starts_with("done:") {
                let db = Connection::open(path.join("state.db")).unwrap();
                db.execute("UPDATE steps SET claim_runner='new-owner'", [])
                    .unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(error.contains("lost step ownership"), "{error}");
    assert!(!path.join("ws/a.txt").exists());
    let db = Connection::open(path.join("state.db")).unwrap();
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents"),
        "0"
    );
    assert_eq!(scalar(&db, "SELECT claim_runner FROM steps"), "new-owner");
}

#[test]
fn task_approval_before_commit_rolls_back_and_after_commit_resumes_intent() {
    for after_commit in [false, true] {
        let path = dir(if after_commit {
            "task-after"
        } else {
            "task-before"
        });
        let c = config(&path, "");
        assert_eq!(run(&c, &path, "danger").unwrap().jobs_denied, 1);
        let db = Connection::open(path.join("state.db")).unwrap();
        db.execute("UPDATE approvals SET status='approved'", [])
            .unwrap();
        if after_commit {
            let j = Job::Pipeline {
                id: cli_task_id("danger", 0),
                prompt: "danger".into(),
                dangerous: false,
            };
            // Crash immediately AFTER consumption+durable task-intent
            // commit, but BEFORE the first provider step exists.
            db.execute_batch("BEGIN IMMEDIATE; UPDATE approvals SET status='used';")
                .unwrap();
            db.execute(
                "INSERT INTO task_intents SELECT action_hash,?1,id,'started' FROM approvals",
                params![kancil::execution_key(&c, &j)],
            )
            .unwrap();
            db.execute_batch("COMMIT").unwrap();
        } else {
            // Fail the real production transaction after it consumes
            // approval, while creating its intent: both must roll back.
            db.execute_batch(
                "CREATE TRIGGER crash_task BEFORE INSERT ON task_intents
                BEGIN SELECT RAISE(ABORT,'simulated crash before commit'); END;",
            )
            .unwrap();
            assert!(run(&c, &path, "danger")
                .unwrap_err()
                .contains("simulated crash"));
            assert_eq!(scalar(&db, "SELECT status FROM approvals"), "approved");
            assert_eq!(
                scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM task_intents"),
                "0"
            );
            db.execute_batch("DROP TRIGGER crash_task").unwrap();
        }
        assert_eq!(run(&c, &path, "danger").unwrap().jobs_completed, 1);
        assert_eq!(scalar(&db, "SELECT status FROM approvals"), "used");
        assert_eq!(scalar(&db, "SELECT status FROM task_intents"), "completed");
        assert_eq!(
            scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM reservations"),
            "1"
        );
        assert_eq!(run(&c, &path, "danger").unwrap().jobs_skipped, 1);
    }
}

#[cfg(feature = "mock-test-behaviours")]
#[test]
fn tool_approval_before_commit_rolls_back_after_commit_is_held_not_replayed() {
    for after_commit in [false, true] {
        let path = dir(if after_commit {
            "tool-after"
        } else {
            "tool-before"
        });
        std::fs::write(path.join("ws/victim"), "keep until approved").unwrap();
        let c = config(&path, "tools=['file_delete']\nmock_tool_call='{\"name\":\"file_delete\",\"arguments\":{\"path\":\"victim\"}}'");
        assert_eq!(run(&c, &path, "work").unwrap().jobs_denied, 1);
        let db = Connection::open(path.join("state.db")).unwrap();
        db.execute("UPDATE approvals SET status='approved'", [])
            .unwrap();
        if after_commit {
            // Simulate a crash after atomic consume+intent, before
            // filesystem effect. Ambiguous intents require inspection,
            // never automatic replay or a second approval consumption.
            db.execute_batch("BEGIN IMMEDIATE;
                UPDATE approvals SET status='used';
                INSERT INTO runners VALUES('crashed',1,0,0);
                INSERT INTO runner_epochs VALUES('crashed',1);
                INSERT INTO tool_intents(job_key,task_id,agent,tool,target,action_hash,precondition,status,created_ts,pid,step_key,claim_runner)
                SELECT s.job_key,s.task_id,s.agent,'file_delete','victim',a.action_hash,a.precondition,'started',0,1,s.step_key,'crashed'
                FROM steps s JOIN approvals a;
                COMMIT;").unwrap();
            assert_eq!(run(&c, &path, "work").unwrap().jobs_unknown, 1);
            assert!(path.join("ws/victim").exists());
            assert_eq!(scalar(&db, "SELECT status FROM tool_intents"), "unknown");
            assert_eq!(
                scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM approvals"),
                "1"
            );
        } else {
            db.execute_batch(
                "CREATE TRIGGER crash_tool BEFORE INSERT ON tool_intents
                BEGIN SELECT RAISE(ABORT,'simulated crash before commit'); END;",
            )
            .unwrap();
            assert!(run(&c, &path, "work")
                .unwrap_err()
                .contains("simulated crash"));
            assert_eq!(scalar(&db, "SELECT status FROM approvals"), "approved");
            assert!(path.join("ws/victim").exists());
            assert_eq!(
                scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM tool_intents"),
                "0"
            );
            db.execute_batch("DROP TRIGGER crash_tool").unwrap();
            assert_eq!(run(&c, &path, "work").unwrap().jobs_completed, 1);
            assert!(!path.join("ws/victim").exists());
            assert_eq!(scalar(&db, "SELECT status FROM tool_intents"), "completed");
        }
        assert_eq!(scalar(&db, "SELECT status FROM approvals"), "used");
        // The paid tool turn is reused across the crash; never re-paid.
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, if after_commit { 1 } else { 2 });
    }
}

#[test]
fn migration_is_idempotent_and_missing_new_security_tables_fail_closed() {
    let path = dir("schema");
    let state = path.join("state.db");
    let log = path.join("log.jsonl");
    drop(Store::open(&state, &log, None).unwrap());
    let db = Connection::open(&state).unwrap();
    // Simulate r10, without modifying existing tables/rows.
    db.execute_batch(
        "DROP TABLE runner_epochs; DROP TABLE runtime_epoch; DROP TABLE task_intents;
        DELETE FROM meta WHERE key='round11_schema';",
    )
    .unwrap();
    drop(Store::open(&state, &log, None).unwrap());
    drop(Store::open(&state, &log, None).unwrap());
    db.execute_batch("DROP TABLE runner_epochs").unwrap();
    assert!(Store::open(&state, &log, None)
        .err()
        .unwrap()
        .contains("missing table runner_epochs"));
}

#[cfg(all(unix, feature = "mock-test-behaviours"))]
#[test]
fn suspended_process_cannot_settle_or_be_overtaken_by_restore() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            // Never leave a stopped child (or wait indefinitely on it),
            // including assertion failures before the normal SIGCONT.
            let _ = unsafe { libc::kill(self.0.id() as i32, libc::SIGCONT) };
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let path = dir("sigstop");
    let bin = env!("CARGO_BIN_EXE_kancil");
    let cli = |args: &[&str]| {
        Command::new("timeout")
            .args(["--signal=KILL", "15s", bin])
            .args(args)
            .current_dir(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    assert!(cli(&["init"]).status.success());
    assert!(cli(&["backup", "snapshot"]).status.success());
    let cfg_path = path.join("kancil.toml");
    let text = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(
        &cfg_path,
        text.replacen(
            "provider = \"mock\"",
            "provider = \"mock\"\nmock_delay_ms = 1500",
            1,
        ),
    )
    .unwrap();
    let mut child = ChildGuard(
        Command::new(bin)
            .args(["run", "suspend me"])
            .current_dir(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let state = path.join(".kancil/state.db");
    let db = Connection::open(&state).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let started: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM reservations WHERE status='call_started'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if started == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "provider never admitted");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Stop the ENTIRE process, including heartbeat. Expiring the DB
    // lease makes the test deterministic without a real 15-second wait.
    // Own the writer slot BEFORE stopping all threads; otherwise we
    // can freeze heartbeat halfway through an SQLite write transaction.
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGSTOP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.0.id())).unwrap();
        if status
            .lines()
            .any(|line| line.starts_with("State:") && line.contains('T'))
        {
            break;
        }
        assert!(Instant::now() < deadline, "child never stopped");
        std::thread::sleep(Duration::from_millis(10));
    }
    db.execute("UPDATE runners SET lease_expires_ts=0", [])
        .unwrap();
    db.execute_batch("COMMIT").unwrap();
    let mut recovery = Store::open(&state, &path.join(".kancil/log.jsonl"), None).unwrap();
    assert_eq!(
        recovery.recover("demo-team").unwrap(),
        0,
        "admitted operation still holds its lock"
    );
    assert_eq!(
        scalar(&db, "SELECT status FROM reservations"),
        "call_started"
    );
    let old_epoch = scalar(&db, "SELECT CAST(epoch AS TEXT) FROM runtime_epoch");
    let out = cli(&["restore", "snapshot", "--force"]);
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("participation lock"), "{text}");
    assert_eq!(
        scalar(&db, "SELECT CAST(epoch AS TEXT) FROM runtime_epoch"),
        old_epoch
    );
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGCONT) }, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "resumed child timed out");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        !status.success(),
        "expired runner must reject late settlement"
    );
    assert_eq!(
        scalar(&db, "SELECT status FROM reservations"),
        "call_started"
    );
    assert_eq!(recovery.recover("demo-team").unwrap(), 1);
    assert_eq!(scalar(&db, "SELECT status FROM reservations"), "unknown");
    assert_eq!(
        scalar(&db, "SELECT CAST(COUNT(*) AS TEXT) FROM reservations"),
        "1"
    );
    drop(recovery);
    drop(db);
    // With participation gone restore succeeds and advances incarnation,
    // even though the snapshot predates registration of this runner.
    let out = cli(&["restore", "snapshot", "--force"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let restored = Connection::open(state).unwrap();
    let epoch: i64 = restored
        .query_row("SELECT epoch FROM runtime_epoch", [], |r| r.get(0))
        .unwrap();
    assert!(epoch > old_epoch.parse::<i64>().unwrap());
}

#[cfg(not(feature = "mock-test-behaviours"))]
#[test]
fn official_config_rejects_every_test_field_even_false_or_empty() {
    let path = dir("no-feature");
    let c = config(&path, "");
    assert_eq!(
        run(&c, &path, "basic mock remains usable")
            .unwrap()
            .jobs_completed,
        1
    );
    for field in [
        "mock_delay_ms=0",
        "mock_timeout=false",
        "mock_http_status=200",
        "mock_failures_before_success=0",
        "mock_malformed=false",
        "mock_no_usage=false",
        "mock_tool_call=''",
        "mock_tool_call_always=false",
        "mock_tool_calls=[]",
    ] {
        let text = format!("[team]\nname='t'\noperators=['root']\n[[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n{field}");
        let error = Config::parse(&text).unwrap_err();
        assert!(
            error.contains("requires feature mock-test-behaviours"),
            "{field}: {error}"
        );
    }
}
