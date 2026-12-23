//! Regression tests for money, approval, and restore safety boundaries.
//! All credentials are synthetic; HTTP providers only listen on loopback.
use kancil::{run_jobs, Config, Job, RunOptions, RunReport, Store};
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
            "kancil-safety-{}-{name}-{}",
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
        "[team]\nname='team'\noperators=['{}']\nworkspace='{}'\n\
         max_total_tokens=1000000\nmin_free_bytes=0\n{team}\n\
         [[agents]]\nname='a'\nrole='assistant'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=100\nprice_input_micro_per_1k=0\n\
         price_output_micro_per_1k=0\nprice_cached_input_micro_per_1k=0\n\
         price_reasoning_micro_per_1k=0\nprice_per_request_micro=1000\n{agent}\n",
        kancil::current_username(),
        path.join("ws").display()
    ))
    .unwrap()
}
fn job(prompt: &str, dangerous: bool) -> Job {
    Job::Pipeline {
        id: kancil::cli_task_id(prompt, 0),
        prompt: prompt.into(),
        dangerous,
    }
}
fn run(c: &Config, path: &Path, j: &Job) -> RunReport {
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
fn approve(c: &Config, path: &Path) {
    let mut store = Store::open(
        &path.join("state.db"),
        &path.join("log.jsonl"),
        kancil::audit_key(c).unwrap(),
    )
    .unwrap();
    let pending = store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    store
        .decide_approval(c, &pending[0].id.to_string(), true)
        .unwrap();
}

struct Provider {
    url: String,
    calls: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Provider {
    fn new(content: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counter = calls.clone();
        let stopping = stop.clone();
        let body = serde_json::json!({"choices":[{"message":{"content":content}}],
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})
        .to_string();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        stream
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut buf = [0u8; 4096];
                        loop {
                            match stream.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => request.extend_from_slice(&buf[..n]),
                            }
                            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                                let headers = String::from_utf8_lossy(&request[..end]);
                                let length: usize = headers
                                    .lines()
                                    .find_map(|line| {
                                        let (name, value) = line.split_once(':')?;
                                        name.eq_ignore_ascii_case("content-length")
                                            .then(|| value.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if request.len() >= end + 4 + length {
                                    break;
                                }
                            }
                        }
                        counter.fetch_add(1, Ordering::SeqCst);
                        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(5));
                    }
                    Err(e) => panic!("test listener: {e}"),
                }
            }
        });
        Self {
            url,
            calls,
            stop,
            thread: Some(thread),
        }
    }
    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn real_config(path: &Path, provider: &Provider, team: &str) -> Config {
    let key = path.join("api-key");
    std::fs::write(&key, "sk-synthetic-api-credential").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut c = config(path, team, "");
    c.agents[0].provider = "openai".into();
    c.agents[0].base_url = Some(provider.url.clone());
    c.agents[0].allow_private_endpoint = true;
    c.agents[0].api_key_file = Some(key.to_string_lossy().into_owned());
    c.validate().unwrap();
    c
}

#[test]
fn agent_rename_must_not_reset_daily_money_cap() {
    let ws = Workspace::new("agent-rename");
    let mut c = config(&ws.0, "", "max_cost_usd_per_day=0.0015");
    assert_eq!(run(&c, &ws.0, &job("first task", false)).jobs_completed, 1);
    // Same provider/model/role/tools and same cap; only the display name changes.
    let identity = kancil::agent_identity(&c.agents[0]);
    c.agents[0].name = "renamed".into();
    c.validate().unwrap();
    assert_eq!(identity, kancil::agent_identity(&c.agents[0]));
    let second = run(&c, &ws.0, &job("second task", false));
    let store = Store::open(&ws.0.join("state.db"), &ws.0.join("log.jsonl"), None).unwrap();
    let spent = store
        .budget_totals(Some(&c.budget_date()))
        .unwrap()
        .settled_micro;
    assert!(second.budget_exceeded && spent <= 1500,
        "same agent spent {spent} micro against daily cap 1500; second_completed={}, budget_exceeded={}",
        second.jobs_completed, second.budget_exceeded);
}

#[test]
fn clock_rollback_must_not_revive_approved_tool() {
    let ws = Workspace::new("tool-clock");
    let c = config(&ws.0, "approval_ttl_secs=900", "tools=['file_delete']\nmock_tool_call='{\"name\":\"file_delete\",\"arguments\":{\"path\":\"victim.txt\"}}'");
    std::fs::write(ws.0.join("ws/victim.txt"), "must survive expired approval").unwrap();
    let j = job("remove the file", false);
    assert_eq!(run(&c, &ws.0, &j).jobs_denied, 1);
    approve(&c, &ws.0);
    // Same clock simulation as regressions_adversarial.rs: time was observed
    // after expiry, then wall time rolled back. No approval row is altered.
    let db = Connection::open(ws.0.join("state.db")).unwrap();
    let expires: i64 = db
        .query_row("SELECT expires_ts FROM approvals", [], |r| r.get(0))
        .unwrap();
    db.execute("INSERT INTO meta(key,value) VALUES('clock_high_water',?1) ON CONFLICT(key) DO UPDATE SET value=?1",
        params![(expires + 3600).to_string()]).unwrap();
    let result = run(&c, &ws.0, &j);
    let status: String = db
        .query_row("SELECT status FROM approvals", [], |r| r.get(0))
        .unwrap();
    assert!(ws.0.join("ws/victim.txt").exists(),
        "expired tool approval executed after rollback: victim_exists=false, approval_status={status}, completed={}", result.jobs_completed);
}

#[test]
fn provider_content_must_redact_audit_credential() {
    let ws = Workspace::new("audit-secret");
    const SECRET: &str = "synthetic-audit-credential-73912";
    let provider = Provider::new(SECRET);
    let audit_file = ws.0.join("audit-key");
    std::fs::write(&audit_file, SECRET).unwrap();
    std::fs::set_permissions(&audit_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let c = real_config(
        &ws.0,
        &provider,
        &format!("audit_key_file='{}'", audit_file.display()),
    );
    let result = run(&c, &ws.0, &job("return test content", false));
    assert_eq!(result.jobs_completed, 1);
    assert_eq!(provider.count(), 1);
    let db = Connection::open(ws.0.join("state.db")).unwrap();
    let persisted: String = db
        .query_row("SELECT output FROM steps", [], |r| r.get(0))
        .unwrap();
    let output_leaked = result.outputs.iter().any(|(_, text)| text.contains(SECRET));
    assert!(
        !output_leaked && !persisted.contains(SECRET),
        "audit credential leaked: RunReport.outputs={output_leaked}, steps.output={}",
        persisted.contains(SECRET)
    );
}

#[test]
fn endpoint_change_must_require_fresh_task_approval() {
    let ws = Workspace::new("approval-endpoint");
    let trusted = Provider::new("trusted response");
    let unapproved = Provider::new("unapproved response");
    let mut c = real_config(&ws.0, &trusted, "");
    let j = job("dangerous operation", true);
    assert_eq!(run(&c, &ws.0, &j).jobs_denied, 1);
    approve(&c, &ws.0);
    c.agents[0].base_url = Some(unapproved.url.clone());
    c.validate().unwrap();
    let result = run(&c, &ws.0, &j);
    assert_eq!(trusted.count(), 0);
    assert_eq!(
        unapproved.count(),
        0,
        "task approval for original provider authorized a different endpoint; jobs_completed={}",
        result.jobs_completed
    );
}

#[test]
fn restore_must_not_replay_post_snapshot_paid_call() {
    let ws = Workspace::new("restore-replay");
    let provider = Provider::new("charged once per request");
    let c = real_config(&ws.0, &provider, "");
    let state = ws.0.join("state.db");
    let log = ws.0.join("log.jsonl");
    let cfg_path = ws.0.join("kancil.toml");
    // backup requires an exact config text matching its destination paths.
    let text = format!("[team]\nname='team'\noperators=['{}']\nworkspace='{}'\nstate_path='{}'\nlog_path='{}'\nmax_total_tokens=1000000\nmin_free_bytes=0\n[[agents]]\nname='a'\nrole='assistant'\nprovider='openai'\nmodel='m'\nbase_url='{}'\nallow_private_endpoint=true\napi_key_file='{}'\nmax_tokens_per_task=100\nprice_input_micro_per_1k=0\nprice_output_micro_per_1k=0\nprice_cached_input_micro_per_1k=0\nprice_reasoning_micro_per_1k=0\nprice_per_request_micro=1000\n",
        kancil::current_username(), ws.0.join("ws").display(), state.display(), log.display(), provider.url, c.agents[0].api_key_file.as_ref().unwrap());
    std::fs::write(&cfg_path, &text).unwrap();
    let c = Config::load(&cfg_path).unwrap();
    let mut store = Store::open(&state, &log, None).unwrap();
    store
        .check_operator_uids(&c.validate_operators().unwrap(), true)
        .unwrap();
    drop(store);
    let snapshot = ws.0.join("snapshot");
    kancil::backup(&c, &text, &cfg_path, &state, &log, None, &snapshot, false).unwrap();
    let j = job("one paid logical operation", false);
    assert_eq!(run(&c, &ws.0, &j).jobs_completed, 1);
    assert_eq!(provider.count(), 1);
    // Ordinary successful restore, no --force or manual reconciliation.
    kancil::restore(&snapshot, &cfg_path, &state, &log, false).unwrap();
    let restored = Config::load(&cfg_path).unwrap();
    let result = run(&restored, &ws.0, &j);
    assert_eq!(
        provider.count(),
        1,
        "restore lost paid-call history and admitted replay; completed_after_restore={}",
        result.jobs_completed
    );
}
