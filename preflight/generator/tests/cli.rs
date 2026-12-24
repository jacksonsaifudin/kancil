//! End-to-end CLI tests: real files, exit codes, and write behavior.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "kancil-preflight-cli-{}-{label}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn findings() -> &'static str {
    r#"{
      "app_name": "Example App", "environment": "staging", "build": "b1", "date": "2026-12-24",
      "scope": [{"area": "Auth", "status": "tested", "note": "Checked."}],
      "status": "Ready", "summary": "Clean in checked scope.", "top_risks": [],
      "findings": [], "launch_order": ["Launch."],
      "retest": {"scope": "None.", "result": "Not applicable."}
    }"#
}

fn write_input(dir: &Path, content: &str) -> PathBuf {
    let path = dir.join("findings.json");
    fs::write(&path, content).expect("write input");
    path
}

fn run(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kancil-preflight-report"))
        .args(args)
        .output()
        .expect("run generator")
}

fn run_strs(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kancil-preflight-report"))
        .args(args)
        .output()
        .expect("run generator")
}

#[test]
fn writes_both_reports_to_out_dir() {
    let dir = temp_dir("basic");
    let input = write_input(&dir, findings());
    let out = dir.join("out");
    let output = run(&[&input, Path::new("--out-dir"), &out]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fs::read_to_string(out.join("report.md"))
        .unwrap()
        .contains("**Ready**"));
    assert!(fs::read_to_string(out.join("report.html"))
        .unwrap()
        .contains("badge ready"));
}

#[test]
fn creates_missing_out_dir() {
    let dir = temp_dir("mkdir");
    let input = write_input(&dir, findings());
    let out = dir.join("deep/nested/out");
    assert!(run(&[&input, Path::new("--out-dir"), &out])
        .status
        .success());
    assert!(out.join("report.md").exists());
}

#[test]
fn explicit_md_and_html_paths() {
    let dir = temp_dir("explicit");
    let input = write_input(&dir, findings());
    let md = dir.join("a.md");
    let html = dir.join("b.html");
    let output = run(&[&input, Path::new("--md"), &md, Path::new("--html"), &html]);
    assert!(output.status.success());
    assert!(md.exists() && html.exists());
}

#[test]
fn equals_form_options_work() {
    let dir = temp_dir("equals");
    let input = write_input(&dir, findings());
    let out = format!("--out-dir={}", dir.join("out").display());
    let output = run_strs(&[input.to_str().unwrap(), &out]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn help_exits_zero() {
    let output = run_strs(&["--help"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage"));
}

#[test]
fn missing_input_exits_nonzero() {
    let output = run_strs(&["/nonexistent/findings.json"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn no_arguments_exits_nonzero() {
    assert_eq!(run_strs(&[]).status.code(), Some(2));
}

#[test]
fn unknown_option_exits_nonzero() {
    let dir = temp_dir("unknown");
    let input = write_input(&dir, findings());
    assert_eq!(run(&[&input, Path::new("--nope")]).status.code(), Some(2));
}

#[test]
fn invalid_json_writes_nothing() {
    let dir = temp_dir("badjson");
    let input = write_input(&dir, "{not json");
    let out = dir.join("out");
    let output = run(&[&input, Path::new("--out-dir"), &out]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.join("report.md").exists());
    assert!(!out.join("report.html").exists());
}

#[test]
fn invalid_schema_writes_nothing() {
    let dir = temp_dir("badschema");
    let input = write_input(&dir, &findings().replace("Ready", "Probably fine"));
    let out = dir.join("out");
    assert_eq!(
        run(&[&input, Path::new("--out-dir"), &out]).status.code(),
        Some(2)
    );
    assert!(!out.exists() || !out.join("report.md").exists());
}

#[test]
fn ready_with_open_p0_is_refused() {
    let dir = temp_dir("verdict");
    let doc = findings()
        .replace("\"findings\": []", "\"findings\": [{\"id\":\"F-01\",\"severity\":\"P0\",\"title\":\"t\",\"evidence\":\"e\",\"impact\":\"i\",\"fix\":\"f\",\"status\":\"open\"}]")
        .replace("\"top_risks\": []", "\"top_risks\": [\"Blocker.\"]");
    let input = write_input(&dir, &doc);
    let output = run(&[&input, Path::new("--out-dir"), &dir.join("out")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Ready"));
}

#[test]
fn live_looking_secret_is_refused_without_echo() {
    let dir = temp_dir("secret");
    let doc = findings().replace(
        "Clean in checked scope.",
        "Bundle contains sk-1234567890abcdefghij1234",
    );
    let input = write_input(&dir, &doc);
    let output = run(&[&input, Path::new("--out-dir"), &dir.join("out")]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("1234567890abcdefghij"), "{stderr}");
    assert!(!dir.join("out/report.md").exists());
}

#[test]
fn refuses_to_overwrite_input() {
    let dir = temp_dir("overwrite");
    let input = write_input(&dir, findings());
    let before = fs::read_to_string(&input).unwrap();
    let output = run(&[&input, Path::new("--md"), &input]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&input).unwrap(), before);
}

#[test]
fn refuses_overwrite_input_via_dot_path() {
    let dir = temp_dir("overwrite-dot");
    let input = write_input(&dir, findings());
    let dotted = dir.join("./findings.json");
    let output = run(&[&input, Path::new("--html"), &dotted]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn refuses_identical_output_paths() {
    let dir = temp_dir("same-out");
    let input = write_input(&dir, findings());
    let same = dir.join("report.out");
    let dotted = dir.join("./report.out");
    let output = run(&[
        &input,
        Path::new("--md"),
        &same,
        Path::new("--html"),
        &dotted,
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!same.exists());
}

#[test]
fn directory_as_input_is_refused() {
    let dir = temp_dir("dir-input");
    assert_eq!(run(&[&dir]).status.code(), Some(2));
}

#[test]
fn oversize_input_is_refused() {
    let dir = temp_dir("oversize");
    let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(1_100_000));
    let input = write_input(&dir, &big);
    let output = run(&[&input, Path::new("--out-dir"), &dir.join("out")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("limit"));
}

#[test]
fn bom_prefixed_input_is_accepted() {
    let dir = temp_dir("bom");
    let input = write_input(&dir, &format!("\u{feff}{}", findings()));
    assert!(run(&[&input, Path::new("--out-dir"), &dir.join("out")])
        .status
        .success());
}

#[test]
fn non_utf8_input_is_refused() {
    let dir = temp_dir("nonutf8");
    let input = dir.join("findings.json");
    fs::write(&input, [0xff, 0xfe, 0x7b, 0x7d]).unwrap();
    assert_eq!(run(&[&input]).status.code(), Some(2));
}

#[test]
fn html_parent_blocked_leaves_no_markdown() {
    let dir = temp_dir("atomic");
    let input = write_input(&dir, findings());
    let blocker = dir.join("blocker");
    fs::write(&blocker, "a file, not a directory").unwrap();
    let md = dir.join("report.md");
    let html = blocker.join("report.html");
    let output = run(&[&input, Path::new("--md"), &md, Path::new("--html"), &html]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!md.exists(), "markdown must not be left behind");
}

#[test]
fn rerun_overwrites_previous_report() {
    let dir = temp_dir("rerun");
    let input = write_input(&dir, findings());
    let out = dir.join("out");
    assert!(run(&[&input, Path::new("--out-dir"), &out])
        .status
        .success());
    let first = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(run(&[&input, Path::new("--out-dir"), &out])
        .status
        .success());
    assert_eq!(fs::read_to_string(out.join("report.md")).unwrap(), first);
}

#[test]
fn no_temp_files_left_behind() {
    let dir = temp_dir("temp-clean");
    let input = write_input(&dir, findings());
    let out = dir.join("out");
    assert!(run(&[&input, Path::new("--out-dir"), &out])
        .status
        .success());
    let names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn sample_example_generates() {
    let dir = temp_dir("sample");
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/findings.json");
    let out = dir.join("out");
    let output = run(&[&sample, Path::new("--out-dir"), &out]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let md = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(md.contains("Sample report"));
    assert!(md.contains("Ready after fixes"));
}

#[test]
fn stdout_names_written_files() {
    let dir = temp_dir("stdout");
    let input = write_input(&dir, findings());
    let out = dir.join("out");
    let output = run(&[&input, Path::new("--out-dir"), &out]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("report.md"), "{stdout}");
    assert!(stdout.contains("report.html"), "{stdout}");
}

#[test]
fn html_target_is_directory_leaves_markdown_untouched() {
    let dir = temp_dir("html-dir");
    let input = write_input(&dir, findings());
    let md = dir.join("report.md");
    fs::write(&md, "OLD").unwrap();
    let html_dir = dir.join("report.html");
    fs::create_dir_all(&html_dir).unwrap();
    let output = run(&[
        &input,
        Path::new("--md"),
        &md,
        Path::new("--html"),
        &html_dir,
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&md).unwrap(), "OLD");
}

#[cfg(unix)]
#[test]
fn report_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("mode600");
    let input = write_input(&dir, findings());
    let out = dir.join("out");
    assert!(run(&[&input, Path::new("--out-dir"), &out])
        .status
        .success());
    for name in ["report.md", "report.html"] {
        let mode = fs::metadata(out.join(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name} mode {mode:o}");
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_clean_error() {
    use std::os::unix::ffi::OsStringExt;
    let output = Command::new(env!("CARGO_BIN_EXE_kancil-preflight-report"))
        .arg(std::ffi::OsString::from_vec(vec![0xff, 0xfe]))
        .output()
        .expect("run generator");
    assert_eq!(output.status.code(), Some(2));
}
