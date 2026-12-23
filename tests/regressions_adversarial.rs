//! Regression tests: adversarial encodings, approval TTL inside a
//! run, clock rollback, and state-file replacement.

use kancil::{
    cli_task_id, redact_secrets, run_jobs, text_contains_secret_forms, value_contains_secret,
    Config, Job, RunOptions, Store,
};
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

fn user() -> String {
    let out = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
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

#[test]
fn secret_double_encoded_and_derived_forms_redacted() {
    let secret = "sk-AbC/123+xyz=";
    for text in [
        "sk%252dAbC%252f123%252bxyz%253d",
        "%2573k-AbC/123+xyz=",
        r"sk\u002dAbC\u002f123\u002bxyz\u003d",
        r"sk-AbC\/123+xyz=",
        "c2stQWJDLzEyMyt4eXo9",
        "736b2d4162432f3132332b78797a3d",
        // Triple percent-encoding.
        "sk%25252dAbC%25252f123%25252bxyz%25253d",
        // Base64 of a prefixed secret (alignment shifted by 1 or 2).
        "eHNrLUFiQy8xMjMreHl6PQ==",
        "eHhzay1BYkMvMTIzK3h5ej0=",
        // Hex byte pairs with separators.
        "73:6b:2d:41:62:43:2f:31:32:33:2b:78:79:7a:3d",
        "73 6b 2d 41 62 43 2f 31 32 33 2b 78 79 7a 3d",
        "0x73,0x6b,0x2d,0x41,0x62,0x43,0x2f,0x31,0x32,0x33,0x2b,0x78,0x79,0x7a,0x3d",
        // HTML entities, numeric and mixed with literals.
        "&#115;&#107;&#45;&#65;&#98;&#67;&#47;&#49;&#50;&#51;&#43;&#120;&#121;&#122;&#61;",
        "&#x73;&#x6b;&#x2d;&#x41;&#x62;&#x43;&#x2f;&#x31;&#x32;&#x33;&#x2b;&#x78;&#x79;&#x7a;&#x3d;",
        "sk&#45;AbC&sol;123&plus;xyz&equals;",
    ] {
        assert!(text_contains_secret_forms(text, secret), "{text}");
        assert_eq!(redact_secrets(text, &[secret]), "[redacted]", "{text}");
    }
    // A longer known-word prefix keeps only the prefix's own
    // base64 characters; every character encoding secret bits is
    // redacted.
    let bearer = "QmVhcmVyIHNrLUFiQy8xMjMreHl6PQ==";
    assert!(text_contains_secret_forms(bearer, secret));
    assert_eq!(redact_secrets(bearer, &[secret]), "QmVhcmVy[redacted]");
    assert!(!text_contains_secret_forms("ordinary prose 12345", secret));
    // Split across sibling JSON strings reconstructs by concatenation.
    let split = serde_json::json!({"a": "sk-AbC/", "b": "123+xyz="});
    assert!(value_contains_secret(&split, secret));
}

fn two_agent_config(path: &Path) -> Config {
    Config::parse(&format!(
        "[team]\nname='t'\noperators=['{}']\nworkspace='{}'\n\
         dangerous_keywords=['danger']\napproval_ttl_secs=2\nmax_total_tokens=1000000\n\
         [[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=1000\nmock_delay_ms=3000\n\
         [[agents]]\nname='b'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         max_tokens_per_task=1000\n",
        user(),
        path.join("ws").display()
    ))
    .unwrap()
}

#[test]
fn approval_ttl_rechecked_inside_long_run() {
    let path = dir("ttl-mid-run");
    let c = two_agent_config(&path);
    let jobs = vec![Job::Pipeline {
        id: cli_task_id("danger go", 0),
        prompt: "danger go".into(),
        dangerous: false,
    }];
    let run = |c: &Config| {
        run_jobs(
            c,
            &jobs,
            &path.join("log.jsonl"),
            &path.join("state.db"),
            &options(),
            &|_| false,
            &mut |_| {},
        )
        .unwrap()
    };
    assert_eq!(run(&c).jobs_denied, 1);
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap();
    drop(store);
    // Agent a takes 3s > 2s TTL: agent b must never be admitted.
    let report = run(&c);
    assert_eq!(report.jobs_completed, 0, "{report:?}");
    assert_eq!(report.jobs_denied, 1, "{report:?}");
    let db = rusqlite::Connection::open(path.join("state.db")).unwrap();
    let reservations: i64 = db
        .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(reservations, 1);
}

#[test]
fn clock_rollback_cannot_resurrect_expired_approval() {
    let path = dir("clock-rollback");
    let c = two_agent_config(&path);
    let jobs = vec![Job::Pipeline {
        id: cli_task_id("danger go", 0),
        prompt: "danger go".into(),
        dangerous: false,
    }];
    run_jobs(
        &c,
        &jobs,
        &path.join("log.jsonl"),
        &path.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .unwrap();
    // Simulate: real time advanced past expiry (high-water recorded),
    // then the wall clock rolled back so expires_ts looks future.
    let db = rusqlite::Connection::open(path.join("state.db")).unwrap();
    let expires: i64 = db
        .query_row("SELECT expires_ts FROM approvals", [], |r| r.get(0))
        .unwrap();
    db.execute(
        "INSERT INTO meta(key,value) VALUES('clock_high_water',?1) \
         ON CONFLICT(key) DO UPDATE SET value=?1",
        rusqlite::params![(expires + 3600).to_string()],
    )
    .unwrap();
    drop(db);
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    let pending = store.pending_approvals().unwrap();
    let err = store
        .decide_approval(&c, &pending[0].id.to_string(), true)
        .unwrap_err();
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn store_opened_before_state_replacement_refuses_writes() {
    let path = dir("state-replaced");
    let store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    // Restore installs by rename: a new inode at the same path.
    let staging = path.join("staging.db");
    std::fs::copy(path.join("state.db"), &staging).unwrap();
    std::fs::rename(&staging, path.join("state.db")).unwrap();
    let err = store.check_restore_fence().unwrap_err();
    assert!(err.contains("replaced"), "{err}");
}

#[test]
fn reservation_lease_expiry_releases_only_reserved() {
    let path = dir("reservation-lease");
    let mut store = Store::open(&path.join("state.db"), &path.join("log.jsonl"), None).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = rusqlite::Connection::open(path.join("state.db")).unwrap();
    for (step, status, lease) in [
        ("expired-reserved", "reserved", now - 10),
        ("live-reserved", "reserved", now + 3600),
        ("expired-started", "call_started", now - 10),
    ] {
        db.execute(
            "INSERT INTO reservations (step_key, job_key, agent, date, reserved_tokens, \
             reserved_micro, status, pid, created_ts, lease_expires_ts) \
             VALUES (?1,'job','a','2026-12-23',100,100,?2,999999,?3,?4)",
            rusqlite::params![step, status, now - 7200, lease],
        )
        .unwrap();
    }
    drop(db);
    store.recover("t").unwrap();
    let db = rusqlite::Connection::open(path.join("state.db")).unwrap();
    let status = |step: &str| -> String {
        db.query_row(
            "SELECT status FROM reservations WHERE step_key=?1",
            [step],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(status("expired-reserved"), "released");
    assert_eq!(status("live-reserved"), "reserved");
    assert_eq!(status("expired-started"), "call_started");
}

#[test]
fn audit_full_content_still_redacts_secrets() {
    let path = dir("audit-full");
    std::env::set_var("KANCIL_ADV_KEY", "sk-fullcontent-123456");
    let c = Config::parse(&format!(
        "[team]\nname='t'\noperators=['{}']\nworkspace='{}'\naudit_full_content=true\n\
         [[agents]]\nname='a'\nrole='r'\nprovider='mock'\nmodel='m'\n\
         api_key_env='KANCIL_ADV_KEY'\nmax_tokens_per_task=1000\n",
        user(),
        path.join("ws").display()
    ))
    .unwrap();
    let out = kancil::audit_summary(&c, "key is sk-fullcontent-123456 ok", 200);
    assert!(!out.contains("sk-fullcontent-123456"), "{out}");
    assert!(out.contains("[redacted]"), "{out}");
}

#[test]
fn special_purpose_ips_refused_and_clean_large_text_survives() {
    for ip in [
        "224.0.0.1",
        "240.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
    ] {
        assert!(
            kancil::ip_is_private_or_metadata(&ip.parse().unwrap()),
            "{ip}"
        );
    }
    for ip in ["ff02::1", "2001:db8::1", "2001::1", "::127.0.0.1"] {
        assert!(
            kancil::ip_is_private_or_metadata(&ip.parse().unwrap()),
            "{ip}"
        );
    }
    let clean = "a".repeat(100_000);
    let secrets = [
        "sk-alpha-123456",
        "proxy-user",
        "proxy-pass-123",
        "proxy-user:proxy-pass-123",
        "cHJveHktdXNlcjpwcm94eS1wYXNzLTEyMw==",
        "sk-beta-123456",
    ];
    assert_eq!(redact_secrets(&clean, &secrets), clean);
}
