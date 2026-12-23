//! Regression tests: mutation replay and journal recovery.

use kancil::{
    execution_key, run_jobs, sha256_hex, tool_effect_key, workspace_identity, Config, Job,
    RunOptions,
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

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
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

/// Writer agent (mock tool call to `path`) plus a second agent
/// that fails provably uncharged, so the pipeline stays
/// unfinished and a rerun re-attempts the writer step.
fn make_cfg(dir: &Path, role: &str, model: &str, path: &str) -> Config {
    Config::parse(&format!(
        "[team]\nname = \"t\"\noperators = [\"{}\"]\nworkspace = \"{}\"\n\
         max_total_tokens = 1000000\nmax_provider_retries = 1\n\
         [[agents]]\nname = \"writer\"\nrole = \"{role}\"\nprovider = \"mock\"\n\
         model = \"{model}\"\nmax_tokens_per_task = 1000\n\
         tools = [\"file_write\"]\n\
         mock_tool_call = '{{\"name\":\"file_write\",\"arguments\":\
         {{\"path\":\"{path}\",\"content\":\"once\"}}}}'\n\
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
}

#[test]
fn n2_trailing_slash_replay_blocked_after_role_and_model_change() {
    // Effect identity itself must not distinguish alias spellings
    // the jail treats as one file.
    let content_hash = sha256_hex(b"once");
    assert_eq!(
        tool_effect_key("job", "ws", "file_write", "note.txt", &content_hash),
        tool_effect_key("job", "ws", "file_write", "note.txt/", &content_hash)
    );
    assert_eq!(
        tool_effect_key("job", "ws", "file_write", "a/note.txt//", &content_hash),
        tool_effect_key("job", "ws", "file_write", "a/note.txt", &content_hash)
    );

    let dir = workdir("n2slash");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    chmod(&dir.join("ws"), 0o700);
    let jobs = pipeline("hi");
    let first = run_jobs(
        &make_cfg(&dir, "write v1", "mock-1", "note.txt"),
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
    // The file then changed. Role AND model change (new step key,
    // completed step missed) and the provider respells the same
    // target `note.txt/`: the jail would write the same file, so
    // the anti-replay guard must park it without --force-rerun.
    std::fs::write(dir.join("ws/note.txt"), "tampered").unwrap();
    let second = run_jobs(
        &make_cfg(&dir, "write v2 changed role", "mock-2", "note.txt/"),
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("second run");
    assert_eq!(second.jobs_unknown, 1, "alias replay must park as unknown");
    assert_eq!(second.tool_calls_executed, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/note.txt")).unwrap(),
        "tampered",
        "completed effect must not execute again via trailing-slash alias"
    );
}

#[test]
fn n2_legacy_alias_intent_still_blocks_replay() {
    // An intent recorded BEFORE canonicalization: target stored
    // as the raw alias `note.txt/` and effect_key hashed from
    // that raw spelling. After the fix, a rerun asking for the
    // canonical `note.txt` (role changed) must still recognize
    // it as the same completed effect.
    let dir = workdir("n2legacy");
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    chmod(&dir.join("ws"), 0o700);
    let jobs = pipeline("hi");
    let cfg1 = make_cfg(&dir, "write v1", "mock-1", "note.txt");
    let first = run_jobs(
        &cfg1,
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("first run");
    assert_eq!(first.tool_calls_executed, 1);
    // Rewrite the completed intent to its pre-fix form.
    let legacy_effect_key = sha256_hex(
        format!(
            "kancil-effect-v1\nexec={}\nworkspace={}\ntool=file_write\n\
             path=note.txt/\ncontent_sha256={}",
            execution_key(&cfg1, &jobs[0]),
            workspace_identity(&cfg1),
            sha256_hex(b"once")
        )
        .as_bytes(),
    );
    sqlite(
        &dir.join("state.db"),
        &format!(
            "UPDATE tool_intents SET target='note.txt/', \
             effect_key='{legacy_effect_key}' WHERE status='completed';"
        ),
    );
    std::fs::write(dir.join("ws/note.txt"), "tampered").unwrap();
    let second = run_jobs(
        &make_cfg(&dir, "write v2 changed role", "mock-2", "note.txt"),
        &jobs,
        &dir.join("log.jsonl"),
        &dir.join("state.db"),
        &options(),
        &|_| false,
        &mut |_| {},
    )
    .expect("second run");
    assert_eq!(
        second.jobs_unknown, 1,
        "legacy alias intent must park the replay as unknown"
    );
    assert_eq!(second.tool_calls_executed, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("ws/note.txt")).unwrap(),
        "tampered"
    );
}

#[test]
fn r3_partial_hex_tail_not_promoted_and_restore_continues() {
    let dir = workdir("r3tail");
    assert!(kancil(&dir, &["init"]).status.success());
    assert!(kancil(&dir, &["backup", "b1"]).status.success());
    assert!(kancil(&dir, &["backup", "b2"]).status.success());
    // Corrupt b1 so the first restore refuses AFTER journal
    // reconciliation, preserving the pre-existing journal; b2
    // stays good for the retry that must then succeed.
    std::fs::write(dir.join("b1/log.jsonl"), "corrupt\n").unwrap();
    let journal = dir.join(".kancil/state.db.restore-journal");
    // Crash mid-append of a fence record for a state under
    // `old/`: the tail is the valid-hex prefix of that record
    // (hex of `<dir>/old/st`), unterminated. Promoting it would
    // fence `<dir>/old/st`, creating `old/` and its journal.
    let fake_prefix = dir.join("old/st");
    let hex: String = fake_prefix
        .to_str()
        .unwrap()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(&journal, format!("restore in progress\nfence_hex={hex}")).unwrap();

    let out = kancil(&dir, &["restore", "b1", "--force"]);
    assert_eq!(out.status.code(), Some(2), "corrupt backup must refuse");
    assert!(
        !dir.join("old").exists(),
        "partial hex tail must not be promoted into a fence state"
    );
    let text = std::fs::read_to_string(&journal).unwrap();
    assert!(
        !text.lines().any(|l| l == format!("fence_hex={hex}")),
        "partial tail must not survive as a complete record: {text:?}"
    );
    assert!(
        text.lines()
            .any(|l| l.starts_with("fence_hex=") && l.len() > 40 && !l.contains(' ')),
        "complete fence record must be appended on its own line: {text:?}"
    );

    // Retry with the good backup: restore must now complete —
    // the discarded tail must not poison this or any later run.
    let out = kancil(&dir, &["restore", "b2", "--force"]);
    assert!(
        out.status.success(),
        "restore retry must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !journal.exists(),
        "journal removed after successful restore"
    );
    assert!(
        !dir.join("old").exists(),
        "false fence must never materialize on retry"
    );
}
