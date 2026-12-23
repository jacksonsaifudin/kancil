//! Regression tests: secret redaction, usage parsing, identity stability.

use kancil::{
    execution_key, parse_completion, redact_secrets, run_jobs, text_contains_secret_forms,
    value_contains_secret, Config, Job, ProviderError, RunOptions, Store,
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

fn config_text(dir: &Path, agent_name: &str) -> String {
    format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\nmax_total_tokens = 1000000\n\
         [[agents]]\nname = \"{agent_name}\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
         max_tokens_per_task = 1000\n\
         price_input_micro_per_1k = 1000\nprice_output_micro_per_1k = 2000\n\
         price_cached_input_micro_per_1k = 100\nprice_reasoning_micro_per_1k = 2000\n\
         price_per_request_micro = 0\n",
        current_user(),
        dir.join("ws").display()
    )
}

#[test]
fn m8_percent_encoded_secret_forms_detected_and_redacted() {
    let secret = "sk-AbC/123";
    // Mixed encoded/unencoded, lowercase hex, unchanged mixed case.
    let echo = "key=sk%2dAbC%2f123 end";
    assert!(text_contains_secret_forms(echo, secret));
    assert_eq!(redact_secrets(echo, &[secret]), "key=[redacted] end");
    let value = serde_json::json!({"path": "sk%2DAbC/123"});
    assert!(value_contains_secret(&value, secret));
    assert!(!text_contains_secret_forms("nothing here", secret));
}

#[test]
fn n4_non_object_usage_detail_container_is_unknown() {
    let body = serde_json::json!({
        "choices": [{"message": {"content": "hi"}}],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15,
            "prompt_tokens_details": "bogus"
        }
    });
    match parse_completion(&body, true) {
        Err(ProviderError::Unknown(msg)) => assert!(msg.contains("detail"), "{msg}"),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn n2_execution_key_stable_across_agent_rename() {
    let dir = workdir("n2");
    let job = Job::Pipeline {
        id: "task-1".to_string(),
        prompt: "hi".to_string(),
        dangerous: false,
    };
    let a = Config::parse(&config_text(&dir, "alpha")).expect("config a");
    let b = Config::parse(&config_text(&dir, "beta")).expect("config b");
    assert_eq!(execution_key(&a, &job), execution_key(&b, &job));
}

#[test]
fn m17_zero_byte_state_db_is_not_fresh() {
    let dir = workdir("m17");
    std::fs::write(dir.join("state.db"), b"").unwrap();
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store opens");
    let operators = vec![(current_user(), unsafe { libc_getuid() })];
    let err = store.check_operator_uids(&operators, false).unwrap_err();
    assert!(err.contains("init"), "{err}");
}

// Avoid a libc dev-dependency: read the uid from /proc.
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
fn h14_schema_without_primary_key_refused() {
    let dir = workdir("h14");
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    drop(store);
    // Rebuild meta without its primary key, keeping columns/types.
    sqlite(
        &dir.join("state.db"),
        "ALTER TABLE meta RENAME TO meta_old; \
         CREATE TABLE meta (key TEXT, value TEXT); \
         INSERT INTO meta SELECT * FROM meta_old; \
         DROP TABLE meta_old;",
    );
    let store = Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None);
    let err = match store {
        Ok(_) => panic!("store must refuse a schema without the meta primary key"),
        Err(e) => e,
    };
    assert!(err.contains("primary key"), "{err}");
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

#[test]
fn s4_pending_dangerous_approval_is_cancellable() {
    let dir = workdir("s4");
    let out = kancil(&dir, &["init"]);
    assert!(out.status.success());
    // Dangerous task without approval parks at pending approval.
    let out = kancil(
        &dir,
        &["run", "--dangerous", "--non-interactive", "wipe it"],
    );
    assert!(!out.status.success() || String::from_utf8_lossy(&out.stdout).contains("approval"));
    let cancel_id = kancil::cli_task_id("wipe it", 0);
    let out = kancil(&dir, &["task", "cancel", &cancel_id]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "cancel pending approval: {text}");
    assert!(text.contains("cancelled"), "{text}");
}

#[test]
fn r6_unknown_tool_intent_resolvable_by_operator() {
    let dir = workdir("r6");
    let cfg = Config::parse(&config_text(&dir, "a")).expect("config");
    let jobs = vec![Job::Pipeline {
        id: "task-1".to_string(),
        prompt: "hi".to_string(),
        dangerous: false,
    }];
    let key = execution_key(&cfg, &jobs[0]);
    let mut store =
        Store::open(&dir.join("state.db"), &dir.join("log.jsonl"), None).expect("store");
    // Seed an unknown mutating intent + unknown step for the job.
    sqlite(
        &dir.join("state.db"),
        &format!(
            "INSERT INTO tool_intents (job_key, task_id, agent, tool, target, action_hash, \
             precondition, status, detail, created_ts) VALUES ('{key}','task-1','a',\
             'file_write','x.txt','h','','unknown','uncertain',0);"
        ),
    );
    let err = store
        .resolve_unknown_tool(&cfg, "task-1", &key[..12], "")
        .unwrap_err();
    assert!(err.contains("reason"), "{err}");
    let description = store
        .resolve_unknown_tool(&cfg, "task-1", &key[..12], "checked workspace by hand")
        .expect("resolve");
    assert!(description.contains("reconciled"), "{description}");
    // A re-run is admitted after reconciliation.
    let report = run_jobs(
        &cfg,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &RunOptions {
            config_path: None,
            approve_dangerous: false,
            non_interactive: true,
            force_rerun: false,
        },
        &|_| false,
        &mut |_| {},
    )
    .expect("run after resolve");
    assert_eq!(report.jobs_completed, 1);
}
