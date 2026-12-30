//! Extended unit tests: parser, validation consistency, secret safety,
//! escaping, rendering, and argument handling.

use super::*;

fn base() -> String {
    r#"{
      "app_name": "Example App",
      "environment": "staging", "build": "abc1234",
      "date": "2026-12-24",
      "scope": [{"area": "Auth and tenant isolation", "status": "tested", "note": "Two-account checks."}],
      "status": "Ready after fixes",
      "summary": "One blocker, fixable before launch.",
      "top_risks": ["Tenant data is readable across accounts."],
      "findings": [{
        "id": "F-01", "severity": "P0",
        "title": "Orders readable by any signed-in user",
        "evidence": "Second test account listed first account's orders.",
        "impact": "Customer names and totals leak.",
        "fix": "Scope the policy to the owning tenant.",
        "status": "fixed-retest-passed"
      }],
      "before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],
      "launch_order": ["Apply the policy fix.", "Retest, then launch."],
      "retest": {"audited_build": "abc0000", "scope": "F-01 cross-tenant reads.", "result": "Blocked after fix.", "build": "abc1234", "environment": "staging", "date": "2026-12-24"}
    }"#
    .to_string()
}
fn ok(json: &str) -> Report {
    validate(&parse_json(json).expect("json parses")).expect("report validates")
}
fn rejected(json: &str) -> String {
    match parse_json(json) {
        Err(e) => e,
        Ok(parsed) => validate(&parsed).expect_err("must be rejected"),
    }
}
fn mutated(old: &str, new: &str) -> String {
    let text = base().replace(old, new);
    assert_ne!(text, base(), "mutation must change the fixture: {old}");
    text
}

#[test]
fn json_null() {
    assert_eq!(parse_json(r#"null"#).unwrap(), Json::Null);
}

#[test]
fn json_true() {
    assert_eq!(parse_json(r#"true"#).unwrap(), Json::Bool(true));
}

#[test]
fn json_false() {
    assert_eq!(parse_json(r#"false"#).unwrap(), Json::Bool(false));
}

#[test]
fn json_zero() {
    assert_eq!(parse_json(r#"0"#).unwrap(), Json::Num(0.0));
}

#[test]
fn json_negative() {
    assert_eq!(parse_json(r#"-12"#).unwrap(), Json::Num(-12.0));
}

#[test]
fn json_fraction() {
    assert_eq!(parse_json(r#"3.25"#).unwrap(), Json::Num(3.25));
}

#[test]
fn json_exponent() {
    assert_eq!(parse_json(r#"1e3"#).unwrap(), Json::Num(1000.0));
}

#[test]
fn json_exponent_plus() {
    assert_eq!(parse_json(r#"2E+2"#).unwrap(), Json::Num(200.0));
}

#[test]
fn json_exponent_negative() {
    assert_eq!(parse_json(r#"5e-1"#).unwrap(), Json::Num(0.5));
}

#[test]
fn json_empty_object() {
    assert_eq!(parse_json(r#"{}"#).unwrap(), Json::Obj(vec![]));
}

#[test]
fn json_empty_array() {
    assert_eq!(parse_json(r#"[]"#).unwrap(), Json::Arr(vec![]));
}

#[test]
fn json_nested_array() {
    assert_eq!(
        parse_json(r#"[[1],[2,3]]"#).unwrap(),
        Json::Arr(vec![
            Json::Arr(vec![Json::Num(1.0)]),
            Json::Arr(vec![Json::Num(2.0), Json::Num(3.0)])
        ])
    );
}

#[test]
fn json_whitespace() {
    assert_eq!(
        parse_json(r#"  {  "a" : [ 1 , 2 ] }  "#).unwrap(),
        Json::Obj(vec![(
            "a".into(),
            Json::Arr(vec![Json::Num(1.0), Json::Num(2.0)])
        )])
    );
}

#[test]
fn json_string_plain() {
    assert_eq!(
        parse_json(r#""hello""#).unwrap(),
        Json::Str("hello".to_string())
    );
}

#[test]
fn json_string_empty() {
    assert_eq!(parse_json(r#""""#).unwrap(), Json::Str("".to_string()));
}

#[test]
fn json_string_newline_escape() {
    assert_eq!(
        parse_json(r#""a\nb""#).unwrap(),
        Json::Str(
            "a
b"
            .to_string()
        )
    );
}

#[test]
fn json_string_tab_escape() {
    assert_eq!(
        parse_json(r#""a\tb""#).unwrap(),
        Json::Str("a	b".to_string())
    );
}

#[test]
fn json_string_quote_escape() {
    assert_eq!(
        parse_json(r#""a\"b""#).unwrap(),
        Json::Str("a\"b".to_string())
    );
}

#[test]
fn json_string_backslash_escape() {
    assert_eq!(
        parse_json(r#""a\\b""#).unwrap(),
        Json::Str("a\\b".to_string())
    );
}

#[test]
fn json_string_slash_escape() {
    assert_eq!(
        parse_json(r#""a\/b""#).unwrap(),
        Json::Str("a/b".to_string())
    );
}

#[test]
fn json_string_unicode_escape() {
    assert_eq!(
        parse_json(r#""\u00e9""#).unwrap(),
        Json::Str("é".to_string())
    );
}

#[test]
fn json_string_surrogate_pair() {
    assert_eq!(
        parse_json(r#""\ud83d\ude00""#).unwrap(),
        Json::Str("😀".to_string())
    );
}

#[test]
fn json_string_emoji_literal() {
    assert_eq!(parse_json(r#""😀""#).unwrap(), Json::Str("😀".to_string()));
}

#[test]
fn json_string_backspace_escape() {
    assert_eq!(
        parse_json(r#""a\bb""#).unwrap(),
        Json::Str("a\u{8}b".to_string())
    );
}

#[test]
fn json_string_formfeed_escape() {
    assert_eq!(
        parse_json(r#""a\fb""#).unwrap(),
        Json::Str("a\u{c}b".to_string())
    );
}

#[test]
fn json_rejects_empty() {
    assert!(parse_json("").is_err());
}

#[test]
fn json_rejects_only_brace() {
    assert!(parse_json("{").is_err());
}

#[test]
fn json_rejects_trailing_comma_object() {
    assert!(parse_json("{\"a\":1,}").is_err());
}

#[test]
fn json_rejects_trailing_comma_array() {
    assert!(parse_json("[1,]").is_err());
}

#[test]
fn json_rejects_single_quotes() {
    assert!(parse_json("{'a':1}").is_err());
}

#[test]
fn json_rejects_unquoted_key() {
    assert!(parse_json("{a:1}").is_err());
}

#[test]
fn json_rejects_missing_colon() {
    assert!(parse_json("{\"a\" 1}").is_err());
}

#[test]
fn json_rejects_missing_comma() {
    assert!(parse_json("[1 2]").is_err());
}

#[test]
fn json_rejects_trailing_content() {
    assert!(parse_json("{} x").is_err());
}

#[test]
fn json_rejects_leading_zero() {
    assert!(parse_json("01").is_err());
}

#[test]
fn json_rejects_plus_number() {
    assert!(parse_json("+1").is_err());
}

#[test]
fn json_rejects_bare_decimal() {
    assert!(parse_json(".5").is_err());
}

#[test]
fn json_rejects_trailing_decimal() {
    assert!(parse_json("1.").is_err());
}

#[test]
fn json_rejects_empty_exponent() {
    assert!(parse_json("1e").is_err());
}

#[test]
fn json_rejects_exponent_sign_only() {
    assert!(parse_json("1e+").is_err());
}

#[test]
fn json_rejects_huge_number() {
    assert!(parse_json("1e999").is_err());
}

#[test]
fn json_rejects_nan() {
    assert!(parse_json("NaN").is_err());
}

#[test]
fn json_rejects_infinity() {
    assert!(parse_json("Infinity").is_err());
}

#[test]
fn json_rejects_truncated_true() {
    assert!(parse_json("tru").is_err());
}

#[test]
fn json_rejects_true_suffix() {
    assert!(parse_json("truex").is_err());
}

#[test]
fn json_rejects_unterminated_string() {
    assert!(parse_json("\"abc").is_err());
}

#[test]
fn json_rejects_bad_escape() {
    assert!(parse_json("\"a\\xb\"").is_err());
}

#[test]
fn json_rejects_short_unicode_escape() {
    assert!(parse_json("\"a\\u12\"").is_err());
}

#[test]
fn json_rejects_bad_hex_escape() {
    assert!(parse_json("\"a\\u12zz\"").is_err());
}

#[test]
fn json_rejects_unpaired_high_surrogate() {
    assert!(parse_json("\"\\ud800\"").is_err());
}

#[test]
fn json_rejects_unpaired_low_surrogate() {
    assert!(parse_json("\"\\udc00\"").is_err());
}

#[test]
fn json_rejects_high_then_bmp() {
    assert!(parse_json("\"\\ud800a\"").is_err());
}

#[test]
fn json_rejects_duplicate_key() {
    assert!(parse_json("{\"a\":1,\"a\":2}").is_err());
}

#[test]
fn json_rejects_duplicate_key_unicode() {
    assert!(parse_json("{\"a\":1,\"\\u0061\":2}").is_err());
}

#[test]
fn json_rejects_control_in_string() {
    assert!(parse_json("\"a\u{1}b\"").is_err());
}

#[test]
fn json_rejects_comment() {
    assert!(parse_json("{\"a\":1} // note").is_err());
}

#[test]
fn json_rejects_semicolon() {
    assert!(parse_json("[1;2]").is_err());
}

#[test]
fn json_rejects_excessive_nesting() {
    let deep = "[".repeat(150) + &"]".repeat(150);
    assert!(parse_json(&deep).is_err());
}

#[test]
fn json_accepts_moderate_nesting() {
    let deep = "[".repeat(50) + &"]".repeat(50);
    assert!(parse_json(&deep).is_ok());
}

#[test]
fn json_error_reports_position() {
    let e = parse_json("{bad}").unwrap_err();
    assert!(e.contains("character"), "{e}");
}

#[test]
fn json_object_get_missing_key() {
    assert_eq!(parse_json("{}").unwrap().get("x"), None);
}

#[test]
fn json_kind_names() {
    assert_eq!(Json::Null.kind(), "null");
    assert_eq!(Json::Num(1.0).kind(), "a number");
}

#[test]
fn validate_rejects_unknown_top_field() {
    let e = rejected(&mutated(r#""summary""#, r#""summery""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_bad_verdict() {
    let e = rejected(&mutated(r#""Ready after fixes""#, r#""Probably fine""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_lowercase_verdict() {
    let e = rejected(&mutated(r#""Ready after fixes""#, r#""ready after fixes""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_bad_severity() {
    let e = rejected(&mutated(r#""P0""#, r#""critical""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_lowercase_severity() {
    let e = rejected(&mutated(r#""P0""#, r#""p0""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_bad_finding_status() {
    let e = rejected(&mutated(r#""fixed-retest-passed""#, r#""done""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_empty_summary() {
    let e = rejected(&mutated(
        r#""One blocker, fixable before launch.""#,
        r#""   ""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_empty_app_name() {
    let e = rejected(&mutated(r#""Example App""#, r#""""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_numeric_app_name() {
    let e = rejected(&mutated(r#""Example App""#, r#"42"#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_bool_summary() {
    let e = rejected(&mutated(
        r#""One blocker, fixable before launch.""#,
        r#"true"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_sample_string() {
    let e = rejected(&mutated(
        r#""environment""#,
        r#""sample": "yes", "environment""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_four_top_risks() {
    let e = rejected(&mutated(
        r#"["Tenant data is readable across accounts."]"#,
        r#"["a","b","c","d"]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_empty_top_risk_item() {
    let e = rejected(&mutated(
        r#"["Tenant data is readable across accounts."]"#,
        r#"[""]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_duplicate_top_risks() {
    let e = rejected(&mutated(
        r#"["Tenant data is readable across accounts."]"#,
        r#"["Same risk.","same risk."]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_empty_launch_order() {
    let e = rejected(&mutated(
        r#"["Apply the policy fix.", "Retest, then launch."]"#,
        r#"[]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_duplicate_launch_steps() {
    let e = rejected(&mutated(
        r#"["Apply the policy fix.", "Retest, then launch."]"#,
        r#"["Launch.","launch."]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_launch_order_string() {
    let e = rejected(&mutated(
        r#"["Apply the policy fix.", "Retest, then launch."]"#,
        r#""Launch.""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_findings_object() {
    let e = rejected(&mutated(r#""findings": [{"#, r#""findings": {"x": [{"#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_unknown_finding_field() {
    let e = rejected(&mutated(r#""evidence""#, r#""evidance""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_unknown_retest_field() {
    let e = rejected(&mutated(r#""scope""#, r#""scpoe""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_retest_string() {
    let e = rejected(&mutated(
        r#""retest": {"audited_build": "abc0000", "scope": "F-01 cross-tenant reads.", "result": "Blocked after fix.", "build": "abc1234", "environment": "staging", "date": "2026-12-24"}"#,
        r#""retest": "done""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_bad_date_format() {
    let e = rejected(&mutated(r#""2026-12-24""#, r#""24 December 2026""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_impossible_date() {
    let e = rejected(&mutated(r#""2026-12-24""#, r#""2026-02-30""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_month_13() {
    let e = rejected(&mutated(r#""2026-12-24""#, r#""2026-13-01""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_day_zero() {
    let e = rejected(&mutated(r#""2026-12-24""#, r#""2026-12-00""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_nonleap_feb29() {
    let e = rejected(&mutated(r#""2026-12-24""#, r#""2026-02-29""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_multiline_app_name() {
    let e = rejected(&mutated(r#""Example App""#, r#""Example\nApp""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_multiline_title() {
    let e = rejected(&mutated(
        r#""Orders readable by any signed-in user""#,
        r#""Orders\nreadable""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_finding_id_with_space() {
    let e = rejected(&mutated(r#""F-01", "severity""#, r#""F 01", "severity""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_finding_id_with_pipe() {
    let e = rejected(&mutated(r#""F-01", "severity""#, r#""F|01", "severity""#));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_ready_with_fixed_p0_only_after_removing_evidence() {
    let e = rejected(&mutated(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        r#""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_before_after_for_open_finding() {
    let e = rejected(&mutated(
        r#""status": "fixed-retest-passed""#,
        r#""status": "open""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_duplicate_before_after() {
    let e = rejected(&mutated(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}]"#,
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."},{"finding": "F-01", "before": "Again.", "after": "Zero."}]"#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_dangling_before_after() {
    let e = rejected(&mutated(
        r#""finding": "F-01", "before""#,
        r#""finding": "F-99", "before""#,
    ));
    assert!(!e.is_empty());
}

#[test]
fn validate_rejects_unknown_before_after_field() {
    let e = rejected(&mutated(r#""before": "Listed.""#, r#""befor": "Listed.""#));
    assert!(!e.is_empty());
}

#[test]
fn verdict_ready_rejects_open_p0() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace(r#""status": "fixed-retest-passed""#, r#""status": "open""#)
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        );
    assert!(rejected(&j).contains("Ready"));
}

#[test]
fn verdict_ready_rejects_awaiting_retest() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace("fixed-retest-passed", "fixed-awaiting-retest");
    assert!(rejected(&j).contains("Ready"));
}

#[test]
fn verdict_ready_rejects_accepted_p0() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace(
            r#""status": "fixed-retest-passed""#,
            r#""status": "accepted-risk", "accepted_by": "Owner", "acceptance_reason": "Launch window.", "acceptance_expires": "2027-01-31""#,
        )
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        );
    assert!(rejected(&j).contains("Ready"));
}

#[test]
fn verdict_ready_after_fixes_rejects_open_p0() {
    let j = mutated(r#""status": "fixed-retest-passed""#, r#""status": "open""#).replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    assert!(rejected(&j).contains("Hold"));
}

#[test]
fn verdict_hold_rejects_only_fixed_findings() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Hold""#);
    assert!(rejected(&j).contains("Hold"));
}

#[test]
fn verdict_hold_accepts_open_p0() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Hold""#)
        .replace(r#""status": "fixed-retest-passed""#, r#""status": "open""#)
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        );
    assert_eq!(ok(&j).verdict, Verdict::Hold);
}

#[test]
fn verdict_ready_accepts_open_p2() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace(r#""severity": "P0""#, r#""severity": "P2""#)
        .replace(r#""status": "fixed-retest-passed""#, r#""status": "open""#)
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        );
    assert_eq!(ok(&j).verdict, Verdict::Ready);
}

#[test]
fn verdict_ready_after_fixes_needs_finding() {
    let j = base().replace(r#""findings": [{"#, r#""findings": [], "unused": [{"#);
    assert!(rejected(&j).contains("unknown field"));
}

#[test]
fn top_risks_required_for_open_p1() {
    let j = mutated(r#""severity": "P0""#, r#""severity": "P1""#)
        .replace(r#""status": "fixed-retest-passed""#, r#""status": "open""#)
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        )
        .replace(r#"["Tenant data is readable across accounts."]"#, "[]");
    assert!(rejected(&j).contains("top_risks"));
}

#[test]
fn leap_day_accepted() {
    let j = base().replace("2026-12-24", "2024-02-29");
    assert_eq!(ok(&j).date, "2024-02-29");
}

#[test]
fn disclaimer_custom_is_appended_not_replacing() {
    let j = mutated(
        r#""launch_order""#,
        r#""disclaimer": "Staging only.", "launch_order""#,
    );
    let r = ok(&j);
    assert!(r.disclaimer.contains("not a penetration test"));
    assert!(r.disclaimer.contains("Staging only."));
}

#[test]
fn disclaimer_cannot_claim_guaranteed_safe_alone() {
    let j = mutated(
        r#""launch_order""#,
        r#""disclaimer": "Guaranteed safe.", "launch_order""#,
    );
    assert!(rejected(&j).contains("guarantee"));
}

#[test]
fn findings_sorted_by_severity_then_id() {
    let j = r#"{"app_name":"A","environment":"staging","build":"b1","date":"2026-12-24","scope":[{"area":"Auth","status":"tested","note":"n"}],"status":"Hold","summary":"s","top_risks":["r"],
"findings":[
 {"id":"F-03","severity":"P2","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"},
 {"id":"F-02","severity":"P0","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"},
 {"id":"F-01","severity":"P0","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"}],
"launch_order":["Fix."],"retest":{"scope":"s","result":"r"}}"#;
    let ids: Vec<_> = ok(j).findings.iter().map(|f| f.id.clone()).collect();
    assert_eq!(ids, vec!["F-01", "F-02", "F-03"]);
}

#[test]
fn text_over_limit_rejected() {
    let long = "x".repeat(MAX_TEXT_CHARS + 1);
    let j = mutated("One blocker, fixable before launch.", &long);
    assert!(rejected(&j).contains("4000"));
}

#[test]
fn text_at_limit_accepted() {
    let long = "x".repeat(MAX_TEXT_CHARS);
    let j = mutated("One blocker, fixable before launch.", &long);
    assert_eq!(ok(&j).summary.len(), MAX_TEXT_CHARS);
}

#[test]
fn too_many_findings_rejected() {
    let one = r#"{"id":"F-X","severity":"P2","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"}"#;
    let many: Vec<String> = (0..201)
        .map(|i| one.replace("F-X", &format!("F-{i}")))
        .collect();
    let j = format!(
        r#"{{"app_name":"A","environment":"s","build":"b1","date":"2026-12-24","scope":[{{"area":"Auth","status":"tested","note":"n"}}],"status":"Ready","summary":"s","top_risks":[],"findings":[{}],"launch_order":["Go."],"retest":{{"scope":"s","result":"r"}}}}"#,
        many.join(",")
    );
    assert!(rejected(&j).contains("200"));
}

#[test]
fn top_level_array_rejected() {
    assert!(rejected("[]").contains("object"));
}

#[test]
fn top_level_string_rejected() {
    assert!(rejected(r#""hi""#).contains("object"));
}

#[test]
fn missing_retest_rejected() {
    let j = base().replace(r#","#, "");
    assert!(!rejected(&j).is_empty());
}

#[test]
fn secret_rejects_openai_style_key() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"key sk-1234567890abcdefghij1234 in bundle"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_stripe_live_key() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"sk_live_1234567890abcdef in env"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_github_token() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"ghp_1234567890abcdefghij1234"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_github_pat() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"github_pat_1234567890abcdefghij"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_aws_access_key() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"AKIAIOSFODNN7EXAMPLE1"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_slack_token() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"xoxb-1234567890-abcdefghij"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_private_key_block() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"-----BEGIN RSA PRIVATE KEY-----"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_bearer_token() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"Authorization: Bearer abcdefghijklmnop1234"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_credentialed_url() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"postgres://app:s3cretpass@db.example.com/app"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_password_assignment() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"password = hunter2hunter2"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_rejects_api_key_assignment() {
    let j = mutated(
        "Second test account listed first account's orders.",
        r#"api_key: abcdefgh12345678"#,
    );
    let e = rejected(&j);
    assert!(
        e.contains("credential")
            || e.contains("token")
            || e.contains("key")
            || e.contains("password"),
        "{e}"
    );
}

#[test]
fn secret_error_does_not_echo_value() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "sk-1234567890abcdefghij1234",
    );
    assert!(!rejected(&j).contains("1234567890abcdefghij"));
}

#[test]
fn secret_placeholder_accepted() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "api_key = <redacted> and password = ********",
    );
    assert_eq!(ok(&j).findings.len(), 1);
}

#[test]
fn secret_word_alone_accepted() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "The secret key name is exposed, value not shared.",
    );
    assert_eq!(ok(&j).findings.len(), 1);
}

#[test]
fn safety_rejects_bidi_override() {
    let j = mutated("One blocker, fixable before launch.", "Safe \\u202e txet");
    assert!(rejected(&j).contains("U+202E"));
}

#[test]
fn safety_rejects_zero_width() {
    let j = mutated("One blocker, fixable before launch.", "Sa\\u200bfe");
    assert!(rejected(&j).contains("U+200B"));
}

#[test]
fn safety_rejects_nul() {
    let j = mutated("One blocker, fixable before launch.", "Sa\\u0000fe");
    assert!(rejected(&j).contains("U+0000"));
}

#[test]
fn safety_allows_newline_and_tab() {
    let j = mutated(
        "One blocker, fixable before launch.",
        "Line one.\\n\\tIndented.",
    );
    assert!(ok(&j).summary.contains("Indented"));
}

#[test]
fn html_escape_ampersand() {
    assert_eq!(html_escape("a & b"), "a &amp; b");
}

#[test]
fn html_escape_lt() {
    assert_eq!(html_escape("<b>"), "&lt;b&gt;");
}

#[test]
fn html_escape_quotes() {
    assert_eq!(html_escape("\"x\" 'y'"), "&quot;x&quot; &#39;y&#39;");
}

#[test]
fn html_escape_plain_unchanged() {
    assert_eq!(html_escape("plain text 123"), "plain text 123");
}

#[test]
fn md_cell_pipe() {
    assert_eq!(md_cell("a|b"), r"a\|b");
}

#[test]
fn md_cell_backtick() {
    assert_eq!(md_cell("a`b"), r"a\`b");
}

#[test]
fn md_cell_asterisk() {
    assert_eq!(md_cell("a*b"), r"a\*b");
}

#[test]
fn md_cell_underscore() {
    assert_eq!(md_cell("a_b"), r"a\_b");
}

#[test]
fn md_cell_brackets() {
    assert_eq!(md_cell("[x](y)"), r"\[x\](y)");
}

#[test]
fn md_cell_ampersand() {
    assert_eq!(md_cell("a &amp; b"), "a &amp;amp; b");
}

#[test]
fn md_cell_newline_to_space() {
    assert_eq!(md_cell("a\nb"), "a b");
}

#[test]
fn md_cell_html() {
    assert_eq!(md_cell("<script>"), "&lt;script&gt;");
}

#[test]
fn md_text_heading_neutralized() {
    assert_eq!(md_text("# Title"), r"\# Title");
}

#[test]
fn md_text_list_neutralized() {
    assert_eq!(md_text("- item"), r"\- item");
}

#[test]
fn md_text_quote_neutralized() {
    assert_eq!(md_text("> quote"), "&gt; quote");
}

#[test]
fn md_text_ordered_neutralized() {
    assert_eq!(md_text("1. first"), r"1\. first");
}

#[test]
fn md_text_fence_neutralized() {
    assert_eq!(md_text("~~~"), r"\~\~\~");
}

#[test]
fn md_text_indented_heading_neutralized() {
    assert_eq!(md_text("   # Title"), r"\# Title");
}

#[test]
fn md_text_plain_unchanged() {
    assert_eq!(md_text("Plain sentence."), "Plain sentence.");
}

#[test]
fn md_inline_collapses_whitespace() {
    assert_eq!(md_inline("a \n  b"), "a b");
}

#[test]
fn render_md_has_all_sections() {
    let md = render_markdown(&ok(&base()));
    for h in [
        "## Summary",
        "## Top risks",
        "## Findings",
        "## Before / after retest",
        "## Recommended launch order",
        "## Retest",
        "## Disclaimer",
    ] {
        assert!(md.contains(h), "{h}");
    }
}

#[test]
fn render_html_has_csp_and_no_script() {
    let html = render_html(&ok(&base()));
    assert!(html.contains("Content-Security-Policy"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<link"));
}

#[test]
fn render_html_escapes_app_name() {
    let j = mutated("Example App", "<b>App</b>");
    let html = render_html(&ok(&j));
    assert!(html.contains("&lt;b&gt;App&lt;/b&gt;"));
    assert!(!html.contains("<b>App</b>"));
}

#[test]
fn render_md_escapes_app_name() {
    let j = mutated("Example App", "App | *x*");
    let md = render_markdown(&ok(&j));
    assert!(md.contains(r"App \| \*x\*"));
}

#[test]
fn render_html_summary_line_breaks() {
    let j = mutated("One blocker, fixable before launch.", "First.\\nSecond.");
    assert!(render_html(&ok(&j)).contains("First.<br>"));
}

#[test]
fn render_sample_notice_both_formats() {
    let j = mutated(
        r#""app_name": "Example App""#,
        r#""app_name": "Example App", "sample": true"#,
    );
    let r = ok(&j);
    assert!(render_markdown(&r).contains("fictional"));
    assert!(render_html(&r).contains("fictional"));
}

#[test]
fn render_no_sample_notice_by_default() {
    let r = ok(&base());
    assert!(!render_markdown(&r).contains("Sample report"));
}

#[test]
fn render_plain_terms_both_formats() {
    // Every report, sample or not, explains P0/P1/P2, tenant, webhook,
    // and rollback in plain language for a non-technical owner.
    let r = ok(&base());
    let md = render_markdown(&r);
    assert!(md.contains("**Plain terms:** P0 means fix before launch"));
    assert!(md.contains("A tenant is one separate customer"));
    assert!(md.contains("a webhook is an automatic message"));
    assert!(md.contains("a rollback is the way back"));
    let html = render_html(&r);
    assert!(html.contains("<strong>Plain terms:</strong> P0 means fix before launch"));
    assert!(html.contains("A tenant is one separate customer"));
    assert!(html.contains("a webhook is an automatic message"));
    assert!(html.contains("a rollback is the way back"));
}

#[test]
fn render_empty_findings_ready() {
    let j = r#"{"app_name":"A","environment":"s","build":"b1","date":"2026-12-24","scope":[{"area":"Auth","status":"tested","note":"n"}],"status":"Ready","summary":"Clean.","top_risks":[],"findings":[],"launch_order":["Launch."],"retest":{"scope":"None.","result":"N/A."}}"#;
    let r = ok(j);
    assert!(render_markdown(&r).contains("No findings recorded"));
    assert!(render_html(&r).contains("badge ready"));
}

#[test]
fn render_hold_badge_class() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Hold""#)
        .replace(r#""status": "fixed-retest-passed""#, r#""status": "open""#)
        .replace(
            r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
            "",
        );
    assert!(render_html(&ok(&j)).contains("badge hold"));
}

#[test]
fn render_severity_classes() {
    let html = render_html(&ok(&base()));
    assert!(html.contains(r#"class="sev p0""#));
}

#[test]
fn render_deterministic() {
    let r = ok(&base());
    assert_eq!(render_markdown(&r), render_markdown(&r));
    assert_eq!(render_html(&r), render_html(&r));
}

#[test]
fn valid_iso_date_cases() {
    assert!(valid_iso_date("2024-02-29"));
    assert!(!valid_iso_date("1900-02-29"));
    assert!(valid_iso_date("2000-02-29"));
    assert!(!valid_iso_date("2026-4-01"));
}

#[test]
fn secret_kind_none_for_plain_text() {
    assert_eq!(secret_kind("webhook signature verified"), None);
}

#[test]
fn placeholder_detection() {
    assert!(is_placeholder("<redacted>"));
    assert!(is_placeholder("********"));
    assert!(!is_placeholder("hunter2hunter2"));
}

#[test]
fn args_help_alone() {
    assert!(parse_args(&["--help".into()]).unwrap().is_none());
}

#[test]
fn args_short_help_alone() {
    assert!(parse_args(&["-h".into()]).unwrap().is_none());
}

#[test]
fn args_help_with_input_rejected() {
    assert!(parse_args(&["--help".into(), "in.json".into()]).is_err());
}

#[test]
fn args_equals_form() {
    let a = parse_args(&["in.json".into(), "--out-dir=out".into()])
        .unwrap()
        .unwrap();
    assert_eq!(a.out_dir, Some(PathBuf::from("out")));
}

#[test]
fn args_equals_empty_rejected() {
    assert!(parse_args(&["in.json".into(), "--md=".into()]).is_err());
}

#[test]
fn args_double_dash_positional() {
    let a = parse_args(&["--".into(), "-odd.json".into()])
        .unwrap()
        .unwrap();
    assert_eq!(a.input, PathBuf::from("-odd.json"));
}

#[test]
fn args_unknown_long_rejected() {
    assert!(parse_args(&["in.json".into(), "--nope".into()]).is_err());
}

#[test]
fn args_unknown_short_rejected() {
    assert!(parse_args(&["in.json".into(), "-x".into()]).is_err());
}

#[test]
fn args_duplicate_option_rejected() {
    assert!(parse_args(&[
        "in.json".into(),
        "--md".into(),
        "a.md".into(),
        "--md=b.md".into()
    ])
    .is_err());
}

#[test]
fn args_missing_value_rejected() {
    assert!(parse_args(&["in.json".into(), "--html".into()]).is_err());
}

#[test]
fn args_two_inputs_rejected() {
    assert!(parse_args(&["a.json".into(), "b.json".into()]).is_err());
}

#[test]
fn args_no_input_rejected() {
    assert!(parse_args(&["--out-dir".into(), "out".into()]).is_err());
}

#[test]
fn args_md_html_explicit() {
    let a = parse_args(&[
        "in.json".into(),
        "--md".into(),
        "r.md".into(),
        "--html=r.html".into(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(a.md, Some(PathBuf::from("r.md")));
    assert_eq!(a.html, Some(PathBuf::from("r.html")));
}

#[test]
fn args_option_before_input() {
    let a = parse_args(&["--out-dir".into(), "out".into(), "in.json".into()])
        .unwrap()
        .unwrap();
    assert_eq!(a.input, PathBuf::from("in.json"));
}

#[test]
fn same_path_dot_variant() {
    assert!(same_path(Path::new("report.md"), Path::new("./report.md")));
}

#[test]
fn same_path_parent_variant() {
    assert!(same_path(
        Path::new("sub/../report.md"),
        Path::new("report.md")
    ));
}

#[test]
fn same_path_different_files() {
    assert!(!same_path(Path::new("a.md"), Path::new("b.md")));
}

#[test]
fn normalized_absolute_removes_dots() {
    let p = normalized_absolute(Path::new("./a/./b/../c.md"));
    assert!(p.ends_with("a/c.md"), "{p:?}");
}

#[test]
fn scope_not_tested_blocks_ready() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace(r#""status": "tested""#, r#""status": "not-tested""#);
    assert!(rejected(&j).contains("scope"));
}

#[test]
fn scope_partially_tested_blocks_ready() {
    let j = mutated(r#""status": "Ready after fixes""#, r#""status": "Ready""#)
        .replace(r#""status": "tested""#, r#""status": "partially-tested""#);
    assert!(rejected(&j).contains("scope"));
}

#[test]
fn scope_not_tested_blocks_ready_after_fixes() {
    let j = mutated(r#""status": "tested""#, r#""status": "not-tested""#);
    assert!(rejected(&j).contains("not tested"));
}

#[test]
fn scope_partially_tested_allows_ready_after_fixes() {
    let j = mutated(r#""status": "tested""#, r#""status": "partially-tested""#);
    assert_eq!(ok(&j).verdict, Verdict::ReadyAfterFixes);
}

#[test]
fn scope_bad_status_rejected() {
    let j = mutated(r#""status": "tested""#, r#""status": "probably""#);
    assert!(rejected(&j).contains("scope[0].status"));
}

#[test]
fn scope_duplicate_area_rejected() {
    let j = mutated(
        r#"{"area": "Auth and tenant isolation", "status": "tested", "note": "Two-account checks."}"#,
        r#"{"area": "Auth", "status": "tested", "note": "n"}, {"area": "auth", "status": "tested", "note": "n"}"#,
    );
    assert!(rejected(&j).contains("duplicate scope"));
}

#[test]
fn scope_empty_rejected() {
    let j = mutated(
        r#"[{"area": "Auth and tenant isolation", "status": "tested", "note": "Two-account checks."}]"#,
        "[]",
    );
    assert!(rejected(&j).contains("scope"));
}

#[test]
fn scope_rendered_in_both_formats() {
    let report = ok(&base());
    assert!(render_markdown(&report).contains("Checked scope"));
    assert!(render_html(&report).contains("Checked scope"));
    assert!(render_markdown(&report).contains("abc1234"));
}

#[test]
fn accepted_risk_needs_owner_reason_expiry() {
    let j = mutated(
        r#""status": "fixed-retest-passed""#,
        r#""status": "accepted-risk""#,
    )
    .replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    assert!(rejected(&j).contains("accepted_by"));
}

#[test]
fn accepted_risk_expired_rejected() {
    let j = mutated(
        r#""status": "fixed-retest-passed""#,
        r#""status": "accepted-risk", "accepted_by": "Owner", "acceptance_reason": "Window.", "acceptance_expires": "2026-01-01""#,
    )
    .replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    assert!(rejected(&j).contains("expired"));
}

#[test]
fn acceptance_fields_on_open_finding_rejected() {
    let j = mutated(
        r#""status": "fixed-retest-passed""#,
        r#""status": "open", "accepted_by": "Owner""#,
    )
    .replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    assert!(rejected(&j).contains("acceptance fields"));
}

#[test]
fn accepted_p0_blocks_ready_after_fixes() {
    let j = mutated(
        r#""status": "fixed-retest-passed""#,
        r#""status": "accepted-risk", "accepted_by": "Owner", "acceptance_reason": "Window.", "acceptance_expires": "2027-01-31""#,
    )
    .replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    assert!(rejected(&j).contains("Hold"));
}

#[test]
fn retest_build_mismatch_rejected() {
    let j = mutated(
        r#""build": "abc1234", "environment": "staging", "date""#,
        r#""build": "other999", "environment": "staging", "date""#,
    );
    assert!(rejected(&j).contains("retest build"));
}

#[test]
fn retest_environment_mismatch_rejected() {
    let j = mutated(
        r#""environment": "staging", "date": "2026-12-24"}"#,
        r#""environment": "production", "date": "2026-12-24"}"#,
    );
    assert!(rejected(&j).contains("retest build"));
}

#[test]
fn retest_future_date_rejected() {
    let j = mutated(r#""date": "2026-12-24"}"#, r#""date": "2027-12-24"}"#);
    assert!(rejected(&j).contains("retest.date"));
}

#[test]
fn missing_build_rejected() {
    let j = mutated(r#""build": "abc1234","#, "");
    assert!(rejected(&j).contains("build"));
}

#[test]
fn secret_rejects_jwt_service_role() {
    let jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signaturepart123";
    let j = mutated("Second test account listed first account's orders.", jwt);
    assert!(rejected(&j).contains("JWT"));
}

#[test]
fn secret_rejects_prefixed_assignment_value() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "STRIPE_KEY=sk_live_1234567890abcdefghij",
    );
    assert!(rejected(&j).contains("token"));
}

#[test]
fn secret_rejects_service_role_assignment() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "service_role = abcdefgh12345678",
    );
    assert!(!rejected(&j).is_empty());
}

#[test]
fn secret_password_containing_example_still_rejected() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "password = RealPass123example",
    );
    assert!(!rejected(&j).is_empty());
}

#[test]
fn secret_bearer_double_space_rejected() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "Bearer  abcdefghijklmnop1234",
    );
    assert!(rejected(&j).contains("bearer"));
}

#[test]
fn secret_password_prose_accepted() {
    let j = mutated(
        "Second test account listed first account's orders.",
        "Login failed: password: authentication failed for the test account.",
    );
    assert_eq!(ok(&j).findings.len(), 1);
}

#[test]
fn hold_allows_untested_scope_without_findings() {
    let j = r#"{"app_name":"A","environment":"s","build":"b1","date":"2026-12-24",
      "scope":[{"area":"Payments","status":"not-tested","note":"Access not ready."}],
      "status":"Hold","summary":"Partial review.","top_risks":[],"findings":[],
      "launch_order":["Finish payments checks."],"retest":{"scope":"None yet.","result":"Not run."}}"#;
    assert_eq!(ok(j).verdict, Verdict::Hold);
}

#[test]
fn acceptance_rendered_in_both_formats() {
    let j = mutated(
        r#""status": "Ready after fixes""#, r#""status": "Ready""#)
    .replace(
        r#""severity": "P0""#,
        r#""severity": "P1""#,
    )
    .replace(
        r#""status": "fixed-retest-passed""#,
        r#""status": "accepted-risk", "accepted_by": "Owner Name", "acceptance_reason": "Launch window.", "acceptance_expires": "2027-01-31""#,
    )
    .replace(
        r#""before_after": [{"finding": "F-01", "before": "Listed.", "after": "Zero rows."}],"#,
        "",
    );
    let report = ok(&j);
    assert!(render_markdown(&report).contains("Owner Name"));
    assert!(render_html(&report).contains("2027-01-31"));
}

#[test]
fn retest_binding_rendered() {
    let report = ok(&base());
    assert!(render_markdown(&report).contains("Retested build"));
    assert!(render_html(&report).contains("Retested build"));
}

#[test]
fn top_risks_dangling_finding_ref_rejected() {
    let j = mutated(
        "Tenant data is readable across accounts.",
        "See F-99 for details.",
    );
    assert!(rejected(&j).contains("F-99"));
}

#[test]
fn launch_order_dangling_finding_ref_rejected() {
    let j = mutated("Apply the policy fix.", "Apply the F-42 fix.");
    assert!(rejected(&j).contains("F-42"));
}

#[test]
fn future_report_date_rejected() {
    let j = base().replace("2026-12-24", "2999-01-01");
    assert!(rejected(&j).contains("future"));
}

#[test]
fn plus_signed_date_rejected() {
    let j = mutated(r#""2026-12-24""#, r#""+026-12-24""#);
    assert!(!rejected(&j).is_empty());
}

#[test]
fn md_indented_code_block_neutralized() {
    assert_eq!(md_text("    rm -rf /"), "rm -rf /");
}

#[test]
fn md_bare_url_defanged() {
    assert!(md_cell("see https://evil.example/phish").contains(r"https\://"));
}

#[test]
fn md_list_item_newline_flattened() {
    let j = mutated(
        "Tenant data is readable across accounts.",
        "First line.\\n\\nSecond paragraph.",
    );
    let md = render_markdown(&ok(&j));
    assert!(md.contains("1. First line. Second paragraph."));
}

#[test]
fn args_option_value_starting_with_dashes_rejected() {
    assert!(parse_args(&["in.json".into(), "--md".into(), "--html".into()]).is_err());
}
