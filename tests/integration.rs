//! End-to-end tests driving the real `kancil` binary in a temp directory.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kancil-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn kancil(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kancil"))
        .args(args)
        .current_dir(dir)
        // stdin is not a TTY here: dangerous tasks need a recorded approval.
        .stdin(Stdio::null())
        .output()
        .expect("run kancil")
}

fn current_user() -> String {
    let out = Command::new("id").arg("-un").output().expect("id -un");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn init_run_status_log_verify_flow() {
    let dir = workdir("flow");
    let out = kancil(&dir, &["init"]);
    assert!(out.status.success(), "init: {}", stdout(&out));
    assert!(dir.join("kancil.toml").exists());
    // Init is idempotent: re-running succeeds and never overwrites.
    let before = std::fs::read_to_string(dir.join("kancil.toml")).unwrap();
    let out = kancil(&dir, &["init"]);
    assert!(out.status.success(), "re-init: {}", stdout(&out));
    assert!(
        stdout(&out).contains("already initialized"),
        "{}",
        stdout(&out)
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("kancil.toml")).unwrap(),
        before
    );

    let out = kancil(&dir, &["run", "Plan a launch checklist"]);
    assert!(out.status.success(), "run: {}", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("agent researcher"), "{text}");
    assert!(text.contains("[mock:writer]"), "{text}");
    assert!(dir.join(".kancil/state.db").exists());

    let log_text = std::fs::read_to_string(dir.join(".kancil/log.jsonl")).expect("log file");
    let events: Vec<String> = log_text
        .lines()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).expect("JSONL line");
            assert!(value["seq"].as_i64().unwrap_or(0) > 0);
            assert_eq!(value["hash"].as_str().map(|h| h.len()), Some(64));
            value["event"].as_str().unwrap_or("").to_string()
        })
        .collect();
    assert_eq!(
        events,
        vec![
            "task_started",
            "agent_started",
            "call_started",
            "agent_finished",
            "agent_started",
            "call_started",
            "agent_finished",
            "task_finished"
        ]
    );

    // Idempotent re-run: skipped, no new tokens.
    let out = kancil(&dir, &["run", "Plan a launch checklist"]);
    assert!(out.status.success(), "rerun: {}", stdout(&out));
    assert!(stdout(&out).contains("skipped"), "{}", stdout(&out));
    assert!(stdout(&out).contains("0 tokens"), "{}", stdout(&out));

    let out = kancil(&dir, &["status"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("team: demo-team"), "{text}");
    assert!(text.contains("pending approvals: 0"), "{text}");
    assert!(text.contains("unknown reservations held: 0"), "{text}");
    assert!(text.contains("total tokens recorded:"), "{text}");

    let out = kancil(&dir, &["log", "--verify"]);
    assert!(out.status.success(), "verify: {}", stdout(&out));
    assert!(stdout(&out).contains("audit verify OK"), "{}", stdout(&out));

    let replay_id = kancil::cli_task_id("Plan a launch checklist", 0);
    let out = kancil(&dir, &["log", "--replay", &replay_id]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("task_finished"), "{}", stdout(&out));
}

#[test]
fn config_tasks_run_without_arguments() {
    let dir = workdir("cfgtasks");
    assert!(kancil(&dir, &["init"]).status.success());
    let out = kancil(&dir, &["run"]);
    assert!(out.status.success(), "run: {}", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("research-1"), "{text}");
    assert!(text.contains("write-1"), "{text}");
}

#[test]
fn dangerous_task_needs_recorded_approval() {
    let dir = workdir("dangerous");
    assert!(kancil(&dir, &["init"]).status.success());

    // Denied without approval; a pending approval is queued.
    let out = kancil(&dir, &["run", "--dangerous", "Rotate the keys"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("denied"), "{}", stdout(&out));
    let out = kancil(&dir, &["status"]);
    assert!(
        stdout(&out).contains("pending approvals: 1"),
        "{}",
        stdout(&out)
    );

    // Operator approves; the exact task now runs and consumes it once.
    let out = kancil(&dir, &["approve", "1"]);
    assert!(out.status.success(), "approve: {}", stdout(&out));
    let out = kancil(&dir, &["run", "--dangerous", "Rotate the keys"]);
    assert!(out.status.success(), "run: {}", stdout(&out));

    // Replay with --force-rerun: the used approval no longer works.
    let out = kancil(
        &dir,
        &["run", "--dangerous", "--force-rerun", "Rotate the keys"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));

    // Reject path.
    let dir = workdir("reject");
    assert!(kancil(&dir, &["init"]).status.success());
    assert_eq!(
        kancil(&dir, &["run", "--dangerous", "Rotate the keys"])
            .status
            .code(),
        Some(1)
    );
    assert!(kancil(&dir, &["reject", "1"]).status.success());
    assert_eq!(
        kancil(&dir, &["run", "--dangerous", "Rotate the keys"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn budget_guard_stops_before_any_call() {
    let dir = workdir("budget");
    let config = format!(
        "[team]\nname = \"tight\"\noperators = [\"{}\" ]\nmax_total_tokens = 5\n\n\
[[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\n\
[[agents]]\nname = \"b\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n",
        current_user()
    );
    std::fs::write(dir.join("kancil.toml"), config).expect("write config");
    let out = kancil(
        &dir,
        &["run", "First task here", "Second task must not run"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("budget stop"), "{}", stdout(&out));
    let log_text = std::fs::read_to_string(dir.join(".kancil/log.jsonl")).expect("log");
    assert!(log_text.contains("budget_stop"), "{log_text}");
    assert!(!log_text.contains("agent_started"), "{log_text}");
    assert!(!log_text.contains("task-2"), "{log_text}");
}

#[test]
fn audit_tamper_fails_verify() {
    let dir = workdir("tamper");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "Plan a launch checklist"])
        .status
        .success());
    assert!(kancil(&dir, &["log", "--verify"]).status.success());

    let log_path = dir.join(".kancil/log.jsonl");
    let original = std::fs::read_to_string(&log_path).expect("log");
    std::fs::write(&log_path, original.replacen("researcher", "research3r", 1)).expect("tamper");
    assert_eq!(kancil(&dir, &["log", "--verify"]).status.code(), Some(1));

    let lines: Vec<&str> = original.lines().collect();
    std::fs::write(&log_path, format!("{}\n", lines[..4].join("\n"))).expect("truncate");
    assert_eq!(kancil(&dir, &["log", "--verify"]).status.code(), Some(1));
}

#[test]
fn mock_timeout_unknown_is_held() {
    let dir = workdir("unknown");
    let config = format!(
        "[team]\nname = \"t\"\noperators = [\"{}\" ]\nmax_total_tokens = 100000\n\n\
[[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"mock\"\nmodel = \"mock-1\"\n\
price_per_1k_tokens_usd = 0.001\nmock_timeout = true\n",
        current_user()
    );
    std::fs::write(dir.join("kancil.toml"), config).expect("write config");
    let out = kancil(&dir, &["run", "Charge me maybe"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("unknown"), "{}", stdout(&out));
    let out = kancil(&dir, &["status"]);
    assert!(
        stdout(&out).contains("unknown reservations held: 1"),
        "{}",
        stdout(&out)
    );
    // Re-run does not call the provider again.
    let out = kancil(&dir, &["run", "Charge me maybe"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let log_text = std::fs::read_to_string(dir.join(".kancil/log.jsonl")).expect("log");
    assert_eq!(log_text.matches("agent_started").count(), 1, "{log_text}");
}

#[test]
fn invalid_config_is_a_clean_error() {
    let dir = workdir("badcfg");
    std::fs::write(dir.join("kancil.toml"), "agents=[]\n[team]\nname=\"t\"\n")
        .expect("write config");
    let out = kancil(&dir, &["run", "hi"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("at least one"), "{stderr}");
}

#[test]
fn workspace_over_data_dir_is_refused_by_every_command() {
    // Regression: workspace = ".kancil" (the data directory itself)
    // was refused by `run` but blessed by `status`. Every command
    // that loads the config must refuse it the same way.
    let dir = workdir("ws-overlap");
    assert!(kancil(&dir, &["init"]).status.success());
    let config = std::fs::read_to_string(dir.join("kancil.toml")).unwrap();
    let broken = config.replace("workspace = \"workspace\"", "workspace = \".kancil\"");
    assert_ne!(config, broken, "example config workspace line changed");
    std::fs::write(dir.join("kancil.toml"), broken).unwrap();
    for args in [
        vec!["status"],
        vec!["status", "--verbose"],
        vec!["run", "hello"],
        vec!["init"],
        vec!["task", "list"],
        vec!["budget", "export"],
        vec!["provider", "check"],
        vec!["backup"],
        vec!["log"],
    ] {
        let out = kancil(&dir, &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must refuse workspace=.kancil: {} {}",
            stdout(&out),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn status_is_short_by_default_and_detailed_with_verbose() {
    let dir = workdir("status-short");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "Plan a launch checklist"])
        .status
        .success());
    let short = stdout(&kancil(&dir, &["status"]));
    assert!(short.contains("spent today"), "{short}");
    assert!(short.contains("held today"), "{short}");
    assert!(short.contains("kancil status --verbose"), "{short}");
    assert!(!short.contains("precondition"), "{short}");
    let verbose = stdout(&kancil(&dir, &["status", "--verbose"]));
    assert!(verbose.contains("loop bounds"), "{verbose}");
    assert!(
        short.lines().count() < verbose.lines().count(),
        "short {} lines vs verbose {} lines",
        short.lines().count(),
        verbose.lines().count()
    );
}

#[test]
fn backup_into_workspace_is_refused() {
    // The snapshot holds the full state DB; placing it inside the
    // workspace would hand it to the jailed file tools.
    let dir = workdir("backup-ws");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    let out = kancil(&dir, &["backup", "workspace/bak"]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(!dir.join("workspace/bak/state.db").exists());
    // A backup outside the workspace still works.
    let out = kancil(&dir, &["backup", "bak-outside"]);
    assert!(out.status.success(), "{}", stdout(&out));
}

#[test]
fn restore_from_workspace_is_refused_even_if_backup_config_lies() {
    // The backed config is untrusted: editing its workspace field
    // must not launder a backup that sat inside the real workspace.
    let dir = workdir("restore-ws");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["run", "hello"]).status.success());
    assert!(kancil(&dir, &["backup", "bak"]).status.success());
    // Move the backup into the workspace and lie in its config.
    std::fs::rename(dir.join("bak"), dir.join("workspace/bak")).unwrap();
    let backed = dir.join("workspace/bak/kancil.toml");
    let text = std::fs::read_to_string(&backed).unwrap();
    std::fs::write(
        &backed,
        text.replace("workspace = \"workspace\"", "workspace = \"elsewhere\""),
    )
    .unwrap();
    let out = kancil(&dir, &["restore", "workspace/bak", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
}
