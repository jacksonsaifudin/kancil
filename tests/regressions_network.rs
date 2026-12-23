//! Regression tests: endpoint policy, leases, audit parity.

use kancil::{
    agent_identity, call_agent, cli_task_id, execution_key, run_jobs, step_key, validate_endpoint,
    verify_log_with_options, AuditEvent, Config, Job, ProviderError, RunOptions, Store,
};
use std::io::{Read, Write};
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

fn now() -> i64 {
    kancil::now_unix() as i64
}

#[test]
fn r10_1_lease_not_pid_decides_recovery_and_claim() {
    // PID 1 (always "alive") + expired lease + another runner
    // holding the flock: recovery must still treat the owner as
    // dead. The old fallback consulted pid_alive and never did.
    let dir = workdir("lease-dead");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "seed").jobs_completed, 1);
    let j = job("work");
    let jkey = execution_key(&c, &j[0]);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO runners VALUES ('dead-runner', 1, {}, 0); \
             INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts, claim_runner) VALUES ('s1', '{jkey}', '{}', \
             'a', 'started', 1, '', 0, 'dead-runner'); \
             INSERT INTO reservations (step_key, job_key, agent, date, \
             reserved_tokens, reserved_micro, status, pid, created_ts) VALUES \
             ('s1', '{jkey}', 'a', '2026-12-22', 100, 100, 'call_started', 1, 0);",
            now() - 60,
            cli_task_id("work", 0)
        ),
    );
    let mut holder = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert!(holder.acquire_runner_lock("holder").unwrap());
    let report = run(&c, &dir, "work");
    assert_eq!(report.jobs_unknown, 1, "{report:?}");
    assert_eq!(
        sqlite(
            &dir.join("state.db"),
            "SELECT status FROM reservations WHERE step_key='s1'"
        ),
        "unknown"
    );
    drop(holder);

    // Same PID 1, but a LIVE lease: blocked, never recovered, even
    // though the flock holder is a third runner.
    let dir2 = workdir("lease-live");
    let c2 = cfg(&dir2, "", "");
    assert_eq!(run(&c2, &dir2, "seed").jobs_completed, 1);
    let j2 = job("work");
    let jkey2 = execution_key(&c2, &j2[0]);
    let skey2 = step_key(&jkey2, &agent_identity(&c2.agents[0]), 0, "work");
    sqlite(
        &dir2.join("state.db"),
        &format!(
            "INSERT INTO runners VALUES ('live-runner', 1, {}, 0); \
             INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts, claim_runner) VALUES ('{skey2}', '{jkey2}', '{}', \
             'a', 'started', 1, '', 0, 'live-runner');",
            now() + 3600,
            cli_task_id("work", 0)
        ),
    );
    let mut holder2 = Store::open(&dir2.join("state.db"), &dir2.join("log.jsonl"), None).unwrap();
    assert!(holder2.acquire_runner_lock("holder2").unwrap());
    let report = run(&c2, &dir2, "work");
    assert_eq!(report.jobs_blocked, 1, "{report:?}");
    assert!(!report.success());
    assert_eq!(
        sqlite(
            &dir2.join("state.db"),
            &format!("SELECT status FROM steps WHERE step_key='{skey2}'")
        ),
        "started",
        "live lease must not be recovered away"
    );
    drop(holder2);
}

#[test]
fn r10_1b_restore_quiescence_uses_flock_and_lease_not_pid() {
    let dir = workdir("quiescence");
    let bin = env!("CARGO_BIN_EXE_kancil");
    let cli = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .output()
            .expect("kancil")
    };
    assert!(cli(&["init"]).status.success());
    assert!(cli(&["run", "hello"]).status.success());
    assert!(cli(&["backup", "b1"]).status.success());
    let state = dir.join(".kancil/state.db");
    // Legacy started row, pid=1, no lease: unverifiable, refuse
    // without --force (the old code asked pid_alive(1) forever).
    sqlite(
        &state,
        "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
         output, updated_ts, claim_runner) VALUES ('sx','jx','task-x','a',\
         'started',1,'',0,'');",
    );
    let out = cli(&["restore", "b1"]);
    assert_eq!(out.status.code(), Some(2), "legacy started row must refuse");
    // Give it an expired lease: owner provably gone, restore runs.
    sqlite(
        &state,
        &format!(
            "INSERT INTO runners VALUES ('gone', 1, {}, 0); \
             UPDATE steps SET claim_runner='gone' WHERE step_key='sx';",
            now() - 60
        ),
    );
    let out = cli(&["restore", "b1"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "expired lease restore: {text}");
}

#[test]
fn r10_2_redirect_not_followed_and_private_refused() {
    // Local server answering 302 to the metadata address: the
    // client must not follow it (redirects(0) + pinned resolver),
    // and the 302 classifies unknown, never retryable.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = requests.clone();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    // 302 carrying a VALID completion body: must
                    // still never settle as success ().
                    let body = "{\"choices\":[{\"message\":{\"content\":\"ok\"}}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}";
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
    });
    let dir = workdir("redirect");
    std::env::set_var("KANCIL_R10_TEST_KEY", "test-key-not-real");
    let c = Config::parse(&format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
         max_total_tokens = 10000000\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\n\
         model = \"m\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\n\
         api_key_env = \"KANCIL_R10_TEST_KEY\"\nallow_private_endpoint = true\n\
         max_tokens_per_task = 100\n",
        current_user(),
        dir.join("ws").display()
    ))
    .expect("cfg");
    let err = call_agent(&c.agents[0], "hi", 10, std::time::Duration::from_secs(3))
        .expect_err("302 must not succeed");
    assert!(
        matches!(err, ProviderError::Unknown(_)),
        "302 is unknown, got: {}",
        err.message()
    );
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "redirect target must never be requested"
    );
    drop(server);

    // Without the explicit opt-in, a private/metadata endpoint is
    // refused at validation, before any connection.
    let mut agent = c.agents[0].clone();
    agent.allow_private_endpoint = false;
    agent.base_url = Some("https://169.254.169.254/latest".to_string());
    assert!(validate_endpoint(&agent).is_err());
    agent.base_url = Some("https://127.0.0.1/v1".to_string());
    assert!(validate_endpoint(&agent).is_err());
}

#[test]
fn r10_3_claim_crash_awaiting_approval_and_double_approve() {
    let dir = workdir("claim-crash");
    let c = cfg(
        &dir,
        "file_write_requires_approval = true",
        "tools = [\"file_write\"]\n\
         mock_tool_calls = [\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"a.txt\",\"content\":\"AAA\"}}',\n\
           '{\"name\":\"file_write\",\"arguments\":{\"path\":\"b.txt\",\"content\":\"BBB\"}}',\n\
         ]",
    );
    assert_eq!(run(&c, &dir, "write both").jobs_denied, 1);
    // Crash while awaiting approval: step claimed by a runner whose
    // lease then expires; a third runner holds the flock meanwhile.
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO runners VALUES ('crashed', 1, {}, 0); \
             UPDATE steps SET status='started', pid=1, claim_runner='crashed' \
             WHERE status='awaiting_approval';",
            now() - 60
        ),
    );
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap();
    // Double approval of the same id is refused.
    assert!(store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .is_err());
    drop(store);
    let mut holder = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert!(holder.acquire_runner_lock("holder").unwrap());
    let r2 = run(&c, &dir, "write both");
    assert_eq!(r2.jobs_denied, 1, "{r2:?}");
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/a.txt")).unwrap(),
        "AAA",
        "crashed claim must resume exactly once"
    );
    drop(holder);
    // Approve the second write and finish; each effect once.
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap();
    drop(store);
    let r3 = run(&c, &dir, "write both");
    assert!(r3.success(), "{r3:?}");
    assert_eq!(
        sqlite(
            &dir.join("state.db"),
            "SELECT COUNT(*) FROM tool_intents WHERE status='completed'"
        ),
        "2"
    );
}

#[test]
fn r10_4_legacy_boundary_mixed_alg_and_outbox_parity() {
    let dir = workdir("legacy");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "hello").jobs_completed, 1);
    let plain_last: i64 = sqlite(&dir.join("state.db"), "SELECT MAX(seq) FROM audit_outbox")
        .parse()
        .unwrap();
    assert!(plain_last > 1);
    // Boundary is inclusive: cutoff == last plain seq verifies,
    // cutoff one below refuses.
    verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        Some(plain_last),
    )
    .expect("inclusive legacy boundary");
    assert!(verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        Some(plain_last - 1),
    )
    .is_err());
    // Mixed chain: append HMAC entries after the plain prefix.
    {
        let mut store = Store::open(
            &dir.join("state.db"),
            &dir.join("log.jsonl"),
            Some(b"secret-key".to_vec()),
        )
        .unwrap();
        store
            .audit(&AuditEvent {
                event: "probe_event".to_string(),
                team: "t".to_string(),
                agent: "a".to_string(),
                task_id: "task-probe".to_string(),
                status: "ok".to_string(),
                task_summary: String::new(),
                result_summary: "hmac after legacy".to_string(),
                prompt_tokens: 0,
                completion_tokens: 0,
                cost_micro: None,
                action_hash: None,
                duration_ms: 0,
            })
            .unwrap();
    }
    verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        Some(plain_last),
    )
    .expect("mixed plain-prefix + HMAC verifies with exact bound");
    // A plain entry after HMAC cannot even be appended: a keyless
    // store refuses to export onto an HMAC chain.
    {
        let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
        let forged = store.audit(&AuditEvent {
            event: "forge_event".to_string(),
            team: "t".to_string(),
            agent: "a".to_string(),
            task_id: "task-probe".to_string(),
            status: "ok".to_string(),
            task_summary: String::new(),
            result_summary: "plain after hmac".to_string(),
            prompt_tokens: 0,
            completion_tokens: 0,
            cost_micro: None,
            action_hash: None,
            duration_ms: 0,
        });
        assert!(forged.is_err(), "keyless append onto HMAC chain refused");
    }
    verify_log_with_options(
        &dir.join("log.jsonl"),
        Some(&dir.join("state.db")),
        Some(b"secret-key"),
        None,
        Some(plain_last),
    )
    .expect("chain unchanged after refused forge");

    // Outbox parity: rewrite a MIDDLE outbox hash (tail untouched)
    // on a fresh chain; verify must catch it now.
    let dir2 = workdir("parity");
    let c2 = cfg(&dir2, "", "");
    assert_eq!(run(&c2, &dir2, "hello").jobs_completed, 1);
    verify_log_with_options(
        &dir2.join("log.jsonl"),
        Some(&dir2.join("state.db")),
        None,
        None,
        None,
    )
    .expect("clean chain");
    sqlite(
        &dir2.join("state.db"),
        "UPDATE audit_outbox SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=2;",
    );
    let err = verify_log_with_options(
        &dir2.join("log.jsonl"),
        Some(&dir2.join("state.db")),
        None,
        None,
        None,
    )
    .expect_err("middle outbox rewrite must fail parity");
    assert!(err.contains("parity"), "{err}");
}

#[test]
fn r10_5_counts_survive_park_and_budget_resolve() {
    // Unknown charge after settled turns: budget resolve (both
    // ways) must keep step/cursor/audit consistent and never reset
    // the loop counts.
    for charged in [true, false] {
        let dir = workdir(if charged {
            "resolve-charged"
        } else {
            "resolve-free"
        });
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
        let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
        let pending = store.pending_approvals().unwrap();
        store
            .decide_approval(&c, &pending[0].id.to_string(), true)
            .unwrap();
        drop(store);
        // Crash mid next call: unknown reservation on the step.
        sqlite(
            &dir.join("state.db"),
            "UPDATE steps SET status='unknown' WHERE status='awaiting_approval'; \
             INSERT INTO reservations (step_key, job_key, agent, date, \
             reserved_tokens, reserved_micro, status, pid, created_ts) \
             SELECT step_key, job_key, 'a', '2026-12-22', 100, 100, 'unknown', 1, 0 \
             FROM steps LIMIT 1;",
        );
        let id: i64 = sqlite(
            &dir.join("state.db"),
            "SELECT id FROM reservations WHERE status='unknown'",
        )
        .parse()
        .unwrap();
        let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
        store
            .resolve_unknown(
                &c,
                id,
                if charged { Some(50) } else { None },
                "provider statement checked",
            )
            .unwrap();
        drop(store);
        // Audit parity still verifies after resolution.
        verify_log_with_options(
            &dir.join("log.jsonl"),
            Some(&dir.join("state.db")),
            None,
            None,
            None,
        )
        .expect("audit parity after budget resolve");
        // Resume: a.txt written once, bound (max_steps=2, one turn
        // already used) still binds, c.txt never appears.
        let r = run(&c, &dir, "write");
        assert_eq!(
            std::fs::read_to_string(dir.join("ws/a.txt")).unwrap(),
            "AAA"
        );
        assert!(
            !dir.join("ws/c.txt").exists(),
            "counts reset (charged={charged})"
        );
        assert_eq!(r.jobs_completed, 0, "{r:?}");
    }
}

#[test]
fn r10_6_hardlink_delete_repeated_and_outside_untouched() {
    let dir = workdir("hardlink");
    let c = cfg(
        &dir,
        "",
        "tools = [\"file_delete\"]\n\
         mock_tool_calls = [\n\
           '{\"name\":\"file_delete\",\"arguments\":{\"path\":\"hard.txt\"}}',\n\
           '{\"name\":\"file_delete\",\"arguments\":{\"path\":\"hard.txt\"}}',\n\
         ]",
    );
    std::fs::write(dir.join("outside.txt"), b"secret").unwrap();
    std::fs::hard_link(dir.join("outside.txt"), dir.join("ws/hard.txt")).unwrap();
    // Delete needs approval; approver denies in run(), so the
    // effect never happens. Approve via store between parks.
    for _ in 0..2 {
        let _r = run(&c, &dir, "delete it");
        let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
        if let Some(p) = store.pending_approvals().unwrap().first() {
            let id = p.id.to_string();
            store.decide_approval(&c, &id, true).unwrap();
        }
    }
    let _ = run(&c, &dir, "delete it");
    assert_eq!(
        std::fs::read(dir.join("outside.txt")).unwrap(),
        b"secret",
        "hardlink target outside the jail must survive repeated deletes"
    );
    assert!(dir.join("ws/hard.txt").exists(), "hardlink delete refused");
}

#[test]
fn r10_7_crash_transitions_and_real_kill9() {
    // Every reservation transition left by a dead owner.
    let dir = workdir("transitions");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "seed").jobs_completed, 1);
    for (step, status) in [
        ("t-reserved", "reserved"),
        ("t-started", "call_started"),
        ("t-unknown", "unknown"),
        ("t-settled", "settled"),
        ("t-released", "released"),
    ] {
        sqlite(
            &dir.join("state.db"),
            &format!(
                "INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
                 output, updated_ts, claim_runner) VALUES ('{step}','j-{step}','task-x',\
                 'a','started',1,'',0,'gone'); \
                 INSERT INTO reservations (step_key, job_key, agent, date, \
                 reserved_tokens, reserved_micro, status, pid, created_ts) VALUES \
                 ('{step}','j-{step}','a','2026-12-22',100,100,'{status}',1,0);"
            ),
        );
    }
    sqlite(
        &dir.join("state.db"),
        &format!("INSERT INTO runners VALUES ('gone', 1, {}, 0);", now() - 60),
    );
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    store.recover(&c.team.name).unwrap();
    drop(store);
    let got = sqlite(
        &dir.join("state.db"),
        "SELECT step_key || '=' || status FROM reservations \
         WHERE step_key LIKE 't-%' ORDER BY step_key",
    );
    assert_eq!(
        got,
        "t-released=released\nt-reserved=released\nt-settled=settled\n\
         t-started=unknown\nt-unknown=unknown",
        "{got}"
    );

    // Real kill -9 during a provider call (mock delay): the
    // reservation is call_started, recovery holds it unknown, and
    // a re-run never pays again.
    let dir2 = workdir("kill9");
    let bin = env!("CARGO_BIN_EXE_kancil");
    let cli = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .current_dir(&dir2)
            .stdin(Stdio::null())
            .output()
            .expect("kancil")
    };
    assert!(cli(&["init"]).status.success());
    let cfg_path = dir2.join("kancil.toml");
    let text = std::fs::read_to_string(&cfg_path).unwrap();
    let text = text.replacen(
        "provider = \"mock\"",
        "provider = \"mock\"\nmock_delay_ms = 8000",
        1,
    );
    std::fs::write(&cfg_path, text).unwrap();
    let mut child = Command::new(bin)
        .args(["run", "slow task"])
        .current_dir(&dir2)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn run");
    let state = dir2.join(".kancil/state.db");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if state.exists()
            && sqlite(
                &state,
                "SELECT COUNT(*) FROM reservations WHERE status='call_started'",
            ) == "1"
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "call_started never recorded"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.kill().expect("kill -9");
    let _ = child.wait();
    // Remove the delay so the re-run would complete if (wrongly)
    // admitted; it must instead be held unknown.
    let text = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(&cfg_path, text.replace("mock_delay_ms = 8000\n", "")).unwrap();
    // Immediately after kill -9 the lease is still live: the
    // re-run is blocked (never admitted), and only once the
    // lease expires does recovery hold it unknown.
    let out = cli(&["run", "slow task"]);
    assert!(!out.status.success(), "live lease must block re-run");
    assert_eq!(
        sqlite(&state, "SELECT COUNT(*) FROM reservations"),
        "1",
        "no second reservation while lease live"
    );
    sqlite(
        &state,
        &format!("UPDATE runners SET lease_expires_ts={};", now() - 60),
    );
    let out = cli(&["run", "slow task"]);
    assert!(!out.status.success(), "held unknown must exit non-zero");
    assert_eq!(
        sqlite(
            &state,
            "SELECT COUNT(*) FROM reservations WHERE status='unknown'"
        ),
        "1"
    );
    assert_eq!(
        sqlite(&state, "SELECT COUNT(*) FROM reservations"),
        "1",
        "no second reservation: never re-paid after kill -9"
    );
}

#[test]
fn r10_1c_flock_never_overrides_live_lease() {
    // : a healthy concurrent runner B (live lease, not the
    // flock holder) must not be recovered away by the flock
    // holder, nor after the holder exits and an operator takes
    // the temporary flock in recover().
    let dir = workdir("h1");
    let c = cfg(&dir, "", "");
    assert_eq!(run(&c, &dir, "seed").jobs_completed, 1);
    let j = job("work");
    let jkey = execution_key(&c, &j[0]);
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO runners VALUES ('runner-b', 1, {}, 0); \
             INSERT INTO steps (step_key, job_key, task_id, agent, status, pid, \
             output, updated_ts, claim_runner) VALUES ('sb', '{jkey}', '{}', \
             'a', 'started', 1, '', 0, 'runner-b'); \
             INSERT INTO reservations (step_key, job_key, agent, date, \
             reserved_tokens, reserved_micro, status, pid, created_ts) VALUES \
             ('sb', '{jkey}', 'a', '2026-12-22', 100, 100, 'call_started', 1, 0); \
             INSERT INTO tool_intents (job_key, task_id, agent, tool, target, \
             action_hash, precondition, status, created_ts, pid, step_key, \
             effect_key, claim_runner) VALUES ('{jkey}', '{}', 'a', 'file_write', \
             'x.txt', 'h', 'absent', 'started', 0, 1, 'sb', 'e', 'runner-b');",
            now() + 3600,
            cli_task_id("work", 0),
            cli_task_id("work", 0)
        ),
    );
    // Flock holder recovers: nothing may change.
    let mut holder = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert!(holder.acquire_runner_lock("holder").unwrap());
    assert_eq!(holder.recover(&c.team.name).unwrap(), 0);
    drop(holder);
    // Operator recover() taking the temp flock: still nothing.
    let mut store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).unwrap();
    assert_eq!(store.recover(&c.team.name).unwrap(), 0);
    drop(store);
    assert_eq!(
        sqlite(
            &dir.join("state.db"),
            "SELECT status FROM steps WHERE step_key='sb'"
        ),
        "started"
    );
    assert_eq!(
        sqlite(
            &dir.join("state.db"),
            "SELECT status FROM reservations WHERE step_key='sb'"
        ),
        "call_started"
    );
    assert_eq!(
        sqlite(&dir.join("state.db"), "SELECT status FROM tool_intents"),
        "started"
    );
}
