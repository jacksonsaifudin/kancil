//! Regression tests for the adversarial audit: each drives the real binary.
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static N: AtomicUsize = AtomicUsize::new(0);

const BASE: &str = r#"{"app_name":"A","environment":"staging","build":"b2","date":"2026-12-24",
"scope":[{"area":"Auth","status":"tested","note":"n"}],"status":"Ready","summary":"SUMMARY",
"top_risks":[],"findings":[],"launch_order":["Launch."],"retest":{"scope":"none","result":"not run"}}"#;

fn run(json: &str) -> (bool, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "kp-audit-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("i.json");
    std::fs::write(&input, json).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kancil-preflight-report"))
        .arg(&input)
        .arg("--out-dir")
        .arg(&dir)
        .output()
        .unwrap();
    let md = std::fs::read_to_string(dir.join("report.md")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.success(),
        md,
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

fn summary(text: &str) -> (bool, String, String) {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    run(&BASE.replace("SUMMARY", &escaped))
}

#[test]
fn credentials_are_rejected() {
    // Fakes are assembled at run time so no scanner sees a literal token.
    let f = ["Zk9qPz2Lm8Qr4Tn6", "Vw1Xy3Bd5Fg7Hj0"].concat();
    for s in [
        format!(r#"{{"password": "{f}"}}"#),
        format!(r#""client_secret": "{f}""#),
        format!("whsec_{f}"),
        format!("AWS_SECRET_ACCESS_KEY={f}"),
        format!("SG.{f}.{f}"),
        format!("npm_{f}"),
        format!("https://hooks.slack.com/services/T0/B0/{f}"),
        format!("see https://example.com then postgres://admin:{f}@db:5432/app"),
        format!("The bearer scheme. Authorization: Bearer {f}"),
        format!("Authorization: Basic {f}"),
        "card 4111 1111 1111 1111".to_string(),
    ] {
        let (ok, _, err) = summary(&s);
        assert!(!ok, "accepted: {s}");
        assert!(!err.contains(&f), "error echoes the secret");
    }
}

#[test]
fn ordinary_audit_prose_is_accepted() {
    for s in [
        "Fix: read the key with secret = process.env.STRIPE_SECRET",
        "Login form accepts password: required",
        "The bearer authentication-middleware is missing.",
        "Order 1234567890123 was duplicated.",
    ] {
        let (ok, _, err) = summary(s);
        assert!(ok, "rejected: {s}: {err}");
    }
}

#[test]
fn guarantee_claims_are_rejected_outside_the_disclaimer_too() {
    for s in [
        "This app is guaranteed safe.",
        "Aplikasi ini dijamin aman.",
        "Guaranteed  safe.",
    ] {
        assert!(!summary(s).0, "accepted: {s}");
    }
}

#[test]
fn ready_needs_something_tested() {
    let j = BASE.replace(r#""status":"tested""#, r#""status":"not-applicable""#);
    assert!(!run(&j).0);
}

#[test]
fn unknown_finding_in_summary_is_rejected() {
    assert!(!summary("F-99 was fixed.").0);
}

#[test]
fn invisible_and_bidi_characters_are_rejected() {
    for c in ['\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{e0041}'] {
        assert!(!summary(&format!("a{c}b")).0, "accepted U+{:04X}", c as u32);
    }
}

#[test]
fn markdown_does_not_autolink_or_restyle() {
    let (ok, md, _) = summary("www.evil.example x@evil.example HTTP://evil.example ~~no~~");
    assert!(ok);
    for bad in ["www.evil", "x@evil", "HTTP://", " ~~no"] {
        assert!(!md.contains(bad), "{bad} survived");
    }
}

#[test]
fn retest_pass_requires_a_distinct_audited_build() {
    let j = BASE
        .replace("SUMMARY", "ok")
        .replace(
            r#""findings":[]"#,
            r#""findings":[{"id":"F-01","severity":"P2","title":"t","evidence":"e","impact":"i","fix":"f","status":"fixed-retest-passed"}],"before_after":[{"finding":"F-01","before":"x","after":"y"}]"#,
        )
        .replace(
            r#""result":"not run""#,
            r#""result":"ok","build":"b2","environment":"staging","date":"2026-12-24""#,
        );
    assert!(!run(&j).0, "no audited_build");
    let same = j.replace(r#""result":"ok""#, r#""result":"ok","audited_build":"b2""#);
    assert!(!run(&same).0, "same build");
    let good = j.replace(r#""result":"ok""#, r#""result":"ok","audited_build":"b1""#);
    let (ok, md, err) = run(&good);
    assert!(ok, "{err}");
    assert!(md.contains("findings observed on b1"));
}

#[test]
fn guarantee_claim_in_finding_text_is_rejected() {
    let j = BASE
        .replace("SUMMARY", "ok")
        .replace(
            r#""findings":[]"#,
            r#""findings":[{"id":"F-01","severity":"P2","title":"Now guaranteed safe","evidence":"Client page says guaranteed safe.","impact":"i","fix":"f","status":"open"}]"#,
        );
    assert!(!run(&j).0, "guarantee in finding title accepted");
    // Evidence may quote the client's own claim.
    let quoted = j.replace("Now guaranteed safe", "Marketing claim on landing page");
    assert!(run(&quoted).0, "evidence quote rejected");
}
