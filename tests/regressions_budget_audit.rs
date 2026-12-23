//! Adversarial PoC regressions: overflow, over-reservation, audit tamper.
use kancil::{run_jobs, verify_log, Config, Job, RunOptions, Store};
use rusqlite::{params, Connection};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

struct Workspace(PathBuf);
impl Workspace {
    fn new(name: &str) -> Self {
        let path = PathBuf::from("/tmp").join(format!(
            "kancil-adversarial-{}-{name}-{}",
            std::process::id(),
            kancil::now_unix()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        kancil::ensure_private_dir(&path.join("ws")).unwrap();
        Self(path)
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn config(path: &Path, team: &str, agent: &str) -> Config {
    Config::parse(&format!(
        "[team]\nname='team'\noperators=['{}']\nworkspace='{}'\nmin_free_bytes=0\n{team}\n\
         [[agents]]\nname='a'\nrole='assistant'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=100\nprice_input_micro_per_1k=0\n\
         price_output_micro_per_1k=0\nprice_cached_input_micro_per_1k=0\n\
         price_reasoning_micro_per_1k=0\nprice_per_request_micro=1000\n{agent}\n",
        kancil::current_username(),
        path.join("ws").display()
    ))
    .unwrap()
}
fn job(prompt: &str) -> Job {
    Job::Pipeline {
        id: kancil::cli_task_id(prompt, 0),
        prompt: prompt.into(),
        dangerous: false,
    }
}
fn run(c: &Config, path: &Path, j: &Job) -> kancil::RunReport {
    run_jobs(
        c,
        std::slice::from_ref(j),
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
    .unwrap()
}

#[test]
fn huge_settled_rows_saturate_instead_of_poisoning_ledger() {
    let ws = Workspace::new("overflow");
    let c = config(&ws.0, "", "");
    assert_eq!(run(&c, &ws.0, &job("first")).steps_completed, 1);
    let conn = Connection::open(ws.0.join("state.db")).unwrap();
    for i in 0..2 {
        conn.execute(
            "INSERT INTO reservations(step_key,job_key,agent,agent_identity,date,\
             reserved_tokens,reserved_micro,settled_tokens,settled_micro,status,\
             pid,created_ts,settled_ts) VALUES(?1,?2,'a','','2026-01-01',0,0,?3,?3,\
             'settled',0,0,0)",
            params![format!("seed-step-{i}"), format!("seed-job-{i}"), i64::MAX],
        )
        .unwrap();
    }
    drop(conn);
    // Admission + settlement must not die on SQL SUM overflow.
    let report = run(&c, &ws.0, &job("second"));
    assert_eq!(report.steps_completed, 1);
    let store = Store::open(
        &ws.0.join("state.db"),
        &ws.0.join("log.jsonl"),
        kancil::audit_key(&c).unwrap(),
    )
    .unwrap();
    let totals = store.budget_totals(None).unwrap();
    assert_eq!(totals.settled_micro, i64::MAX);
    assert_eq!(totals.settled_tokens, i64::MAX);
}

#[test]
fn resolve_charged_above_reservation_records_true_spend() {
    let ws = Workspace::new("resolve-over");
    let c = config(&ws.0, "", "");
    assert_eq!(run(&c, &ws.0, &job("seed")).steps_completed, 1);
    let conn = Connection::open(ws.0.join("state.db")).unwrap();
    conn.execute(
        "INSERT INTO reservations(step_key,job_key,agent,agent_identity,date,\
         reserved_tokens,reserved_micro,status,pid,created_ts) \
         VALUES('s','j','a','',?1,100,1000,'unknown',0,0)",
        params![c.budget_date()],
    )
    .unwrap();
    let id = conn.last_insert_rowid();
    drop(conn);
    let mut store = Store::open(
        &ws.0.join("state.db"),
        &ws.0.join("log.jsonl"),
        kancil::audit_key(&c).unwrap(),
    )
    .unwrap();
    store
        .resolve_unknown(&c, id, Some(5000), "provider statement shows overrun")
        .unwrap();
    let totals = store.budget_totals(None).unwrap();
    assert!(totals.settled_micro >= 5000);
}

#[test]
fn money_config_ceilings_and_cap_floor() {
    assert_eq!(kancil::usd_to_micro(0.0000019), 1);
    let ws = Workspace::new("ceilings");
    for agent in [
        "max_cost_usd_per_day=10000000000000.0",
        "price_per_1k_tokens_usd=10000000000000.0",
        "max_cost_usd_per_day=0.0000001",
    ] {
        let text = format!(
            "[team]\nname='t'\noperators=['{}']\nworkspace='{}'\n\
             [[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n{agent}\n",
            kancil::current_username(),
            ws.0.join("ws").display()
        );
        assert!(Config::parse(&text).is_err(), "must reject: {agent}");
    }
}

#[test]
fn audit_unknown_field_and_submicro_cost_tamper_rejected() {
    let ws = Workspace::new("audit-tamper");
    let c = config(&ws.0, "", "");
    assert_eq!(run(&c, &ws.0, &job("audit")).steps_completed, 1);
    let log = ws.0.join("log.jsonl");
    let original = std::fs::read_to_string(&log).unwrap();
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_ok());
    // Unknown field injection.
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    let mut value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    value["operator_note"] = serde_json::json!("approved");
    lines[0] = value.to_string();
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_err());
    // Sub-micro cost_usd edit (canonical hash rounds to 6dp).
    std::fs::write(&log, &original).unwrap();
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    let idx = lines
        .iter()
        .position(|l| l.contains("\"cost_usd\":0.001"))
        .expect("settled entry with cost");
    lines[idx] = lines[idx].replace("\"cost_usd\":0.001", "\"cost_usd\":0.0010004");
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_err());
}

#[test]
fn over_reservation_halt_persists_across_rerun() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let counter = calls.clone();
    let stopping = stop.clone();
    let thread = std::thread::spawn(move || {
        while !stopping.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut buf = [0u8; 8192];
                    let _ = stream.read(&mut buf);
                    counter.fetch_add(1, Ordering::SeqCst);
                    let body = "{\"choices\":[{\"message\":{\"content\":\"ok\"}}],\
                        \"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1000,\
                        \"total_tokens\":1001}}";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::park_timeout(Duration::from_millis(5));
                }
                Err(e) => panic!("listener: {e}"),
            }
        }
    });
    let ws = Workspace::new("halt-persists");
    let key = ws.0.join("api-key");
    std::fs::write(&key, "<redacted>").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut c = config(&ws.0, "max_cost_usd=100.0", "");
    c.agents[0].provider = "openai".into();
    c.agents[0].base_url = Some(url);
    c.agents[0].allow_private_endpoint = true;
    c.agents[0].api_key_file = Some(key.to_string_lossy().into_owned());
    c.validate().unwrap();
    let j = job("overrun");
    let first = run(&c, &ws.0, &j);
    assert!(first.budget_exceeded);
    assert_eq!(first.steps_completed, 0);
    let second = run(&c, &ws.0, &j);
    assert!(second.budget_exceeded, "halt must persist: {second:?}");
    assert_eq!(second.steps_completed, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();
}

#[test]
fn redirect_307_308_never_followed_with_authorization() {
    for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counter = calls.clone();
        let stopping = stop.clone();
        let status = status.to_string();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut buf = [0u8; 8192];
                        let _ = stream.read(&mut buf);
                        counter.fetch_add(1, Ordering::SeqCst);
                        let body = "{\"choices\":[{\"message\":{\"content\":\"ok\"}}],\
                            \"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\
                            \"total_tokens\":2}}";
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\nLocation: http://169.254.169.254/latest\r\n\
                             Content-Type: application/json\r\nContent-Length: {}\r\n\
                             Connection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(5));
                    }
                    Err(e) => panic!("listener: {e}"),
                }
            }
        });
        let ws = Workspace::new("redirect");
        let key = ws.0.join("api-key");
        std::fs::write(&key, "<redacted>").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut c = config(&ws.0, "", "");
        c.agents[0].provider = "openai".into();
        c.agents[0].base_url = Some(url);
        c.agents[0].allow_private_endpoint = true;
        c.agents[0].api_key_file = Some(key.to_string_lossy().into_owned());
        c.validate().unwrap();
        let err = kancil::call_agent(&c.agents[0], "hi", 10, Duration::from_secs(3))
            .expect_err("redirect must not succeed");
        assert!(matches!(err, kancil::ProviderError::Unknown(_)));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "redirect target requested");
        stop.store(true, Ordering::SeqCst);
        thread.join().unwrap();
    }
}

#[test]
fn ssrf_parser_corpus_refused_direct() {
    let ws = Workspace::new("ssrf");
    let c = config(&ws.0, "", "");
    for bad in [
        "https://127.1/v1",
        "https://0x7f000001/v1",
        "https://2130706433/v1",
        "https://0177.0.0.1/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://[0:0:0:0:0:ffff:7f00:1]/v1",
        "https://[fe80::1%25eth0]/v1",
        "https://user@127.0.0.1/v1",
        "https://127.0.0.1%09/v1",
        "https://%31%32%37.0.0.1/v1",
        "https://127.0.0.1./v1",
        "https://0.0.0.0/v1",
        "https://[::]/v1",
    ] {
        let mut agent = c.agents[0].clone();
        agent.base_url = Some(bad.to_string());
        assert!(
            kancil::validate_endpoint(&agent).is_err(),
            "must refuse: {bad}"
        );
    }
}

#[test]
fn audit_boundary_shift_and_duplicate_key_rejected() {
    let ws = Workspace::new("boundary");
    let c = config(&ws.0, "audit_full_content=true", "");
    assert_eq!(run(&c, &ws.0, &job("hello world")).steps_completed, 1);
    let log = ws.0.join("log.jsonl");
    let original = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    let mut value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    value["task_summary"] = serde_json::json!("x");
    value["result_summary"] = serde_json::json!("forged\nresult_summary=real");
    lines[0] = value.to_string();
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_err());
    // Duplicate JSON key.
    std::fs::write(&log, &original).unwrap();
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    lines[0] = lines[0].replacen("\"seq\":1", "\"seq\":1,\"seq\":1", 1);
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_err());
}

#[test]
fn audit_recovery_record_atomic_with_repair() {
    let ws = Workspace::new("recovery-atomic");
    let c = config(&ws.0, "", "");
    assert_eq!(run(&c, &ws.0, &job("one")).steps_completed, 1);
    assert_eq!(run(&c, &ws.0, &job("two")).steps_completed, 1);
    let log = ws.0.join("log.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    let first = text.lines().next().unwrap().to_string();
    std::fs::write(&log, first + "\n").unwrap();
    // Failure injected at recovery-event insert: repair must roll
    // back with it, never heal silently.
    let conn = Connection::open(ws.0.join("state.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_recovery BEFORE INSERT ON audit_outbox \
         WHEN NEW.event='audit_recovery' BEGIN SELECT RAISE(ABORT,'boom'); END;",
    )
    .unwrap();
    drop(conn);
    let mut store =
        Store::open(&ws.0.join("state.db"), &log, kancil::audit_key(&c).unwrap()).unwrap();
    assert!(store.export_audit().is_err());
    let conn = Connection::open(ws.0.join("state.db")).unwrap();
    conn.execute_batch("DROP TRIGGER fail_recovery").unwrap();
    drop(conn);
    store.export_audit().unwrap();
    let healed = std::fs::read_to_string(&log).unwrap();
    assert!(healed.contains("audit_recovery"), "recovery evidence lost");
    assert!(verify_log(&log, Some(&ws.0.join("state.db")), None).is_ok());
}

#[test]
fn export_refuses_forged_or_gapped_suffix() {
    for forged_seq in [2i64, 3] {
        let ws = Workspace::new("forged-suffix");
        let c = config(&ws.0, "", "");
        assert_eq!(run(&c, &ws.0, &job("seed")).steps_completed, 1);
        let log = ws.0.join("log.jsonl");
        let before = std::fs::read(&log).unwrap();
        let lines = before.iter().filter(|b| **b == b'\n').count() as i64;
        let conn = Connection::open(ws.0.join("state.db")).unwrap();
        conn.execute(
            "INSERT INTO audit_outbox(seq,ts_unix,event,team,agent,task_id,status,\
             task_summary,result_summary,prompt_tokens,completion_tokens,total_tokens,\
             cost_micro,cost_usd,action_hash,duration_ms,prev_hash,hash,hash_alg,exported) \
             VALUES(?1,0,'forged','t','a','x','ok','','',0,0,0,NULL,NULL,NULL,0,'genesis',\
             '0000000000000000000000000000000000000000000000000000000000000000',\
             'sha256-v2',0)",
            params![lines + forged_seq - 1],
        )
        .unwrap();
        drop(conn);
        let mut store =
            Store::open(&ws.0.join("state.db"), &log, kancil::audit_key(&c).unwrap()).unwrap();
        assert!(store.export_audit().is_err(), "forged suffix appended");
        assert_eq!(std::fs::read(&log).unwrap(), before, "log mutated");
    }
}

#[test]
fn bogus_reservation_status_fails_closed() {
    let ws = Workspace::new("bogus-status");
    let c = config(&ws.0, "", "");
    assert_eq!(run(&c, &ws.0, &job("seed")).steps_completed, 1);
    let conn = Connection::open(ws.0.join("state.db")).unwrap();
    conn.execute("UPDATE reservations SET status='bogus'", [])
        .unwrap();
    drop(conn);
    assert!(Store::open(
        &ws.0.join("state.db"),
        &ws.0.join("log.jsonl"),
        kancil::audit_key(&c).unwrap(),
    )
    .is_err());
}
