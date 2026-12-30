//! Kancil Preflight report generator.
//!
//! Reads a findings JSON file and writes a Markdown report (executive summary plus evidence) plus a
//! standalone HTML report (inline CSS, no external assets). All client text
//! is escaped before it reaches either format. Invalid input fails closed:
//! a clear error on stderr and a non-zero exit code, with no partial output.
//!
//! No external dependencies: the JSON parser below is small, strict, and
//! covered by the tests at the bottom of this file.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_INPUT_BYTES: u64 = 1_048_576; // 1 MiB
const MAX_FINDINGS: usize = 200;
const MAX_TEXT_CHARS: usize = 4_000;
const MAX_JSON_DEPTH: usize = 100;

const DEFAULT_DISCLAIMER: &str = "This is a focused pre-launch audit of the scope listed above. \
It is not a penetration test, not a compliance certification, and not a guarantee that the \
application is free of vulnerabilities. Findings are based on the access and evidence available \
during the review; areas outside the stated scope were not checked.";

// ---------------------------------------------------------------------------
// Minimal strict JSON parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "a boolean",
            Json::Num(_) => "a number",
            Json::Str(_) => "a string",
            Json::Arr(_) => "an array",
            Json::Obj(_) => "an object",
        }
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn new(input: &str) -> Self {
        Parser {
            chars: input.chars().collect(),
            pos: 0,
        }
    }

    fn err(&self, msg: &str) -> String {
        format!("invalid JSON at character {}: {}", self.pos + 1, msg)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, want: char) -> Result<(), String> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(self.err(&format!("expected '{want}'")))
        }
    }

    fn parse(&mut self) -> Result<Json, String> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.chars.len() {
            return Err(self.err("unexpected trailing content"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => self.parse_object(depth),
            Some('[') => self.parse_array(depth),
            Some('"') => Ok(Json::Str(self.parse_string()?)),
            Some('t') => self.parse_literal("true", Json::Bool(true)),
            Some('f') => self.parse_literal("false", Json::Bool(false)),
            Some('n') => self.parse_literal("null", Json::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            Some(c) => Err(self.err(&format!("unexpected character '{c}'"))),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn parse_literal(&mut self, literal: &str, value: Json) -> Result<Json, String> {
        for want in literal.chars() {
            if self.bump() != Some(want) {
                return Err(self.err(&format!("expected '{literal}'")));
            }
        }
        Ok(value)
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json, String> {
        self.expect('{')?;
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some('"') {
                return Err(self.err("object keys must be strings"));
            }
            let key = self.parse_string()?;
            if pairs.iter().any(|(k, _)| *k == key) {
                return Err(self.err("duplicate object key"));
            }
            self.expect(':')?;
            let value = self.parse_value(depth + 1)?;
            pairs.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(',') => continue,
                Some('}') => break,
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
        Ok(Json::Obj(pairs))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json, String> {
        self.expect('[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.bump() {
                Some(',') => continue,
                Some(']') => break,
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
        Ok(Json::Arr(items))
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let c = self
                .bump()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = c
                .to_digit(16)
                .ok_or_else(|| self.err("bad hex digit in \\u escape"))?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let c = self.bump().ok_or_else(|| self.err("unterminated string"))?;
            match c {
                '"' => break,
                '\\' => {
                    let esc = self.bump().ok_or_else(|| self.err("unterminated escape"))?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&first) {
                                // High surrogate: a low surrogate must follow.
                                if self.bump() != Some('\\') || self.bump() != Some('u') {
                                    return Err(self.err("unpaired high surrogate in \\u escape"));
                                }
                                let second = self.parse_hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.err("expected low surrogate in \\u escape"));
                                }
                                let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| self.err("invalid unicode escape"))?;
                                out.push(ch);
                            } else if (0xDC00..0xE000).contains(&first) {
                                return Err(self.err("unpaired low surrogate in \\u escape"));
                            } else {
                                let ch = char::from_u32(first)
                                    .ok_or_else(|| self.err("invalid unicode escape"))?;
                                out.push(ch);
                            }
                        }
                        other => return Err(self.err(&format!("unknown escape '\\{other}'"))),
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(self.err("unescaped control character in string"));
                }
                c => out.push(c),
            }
        }
        Ok(out)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        match self.peek() {
            Some('0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("malformed number")),
        }
        if self.peek() == Some('.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("malformed number: digits required after '.'"));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("malformed number: digits required in exponent"));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        let value: f64 = text.parse().map_err(|_| self.err("malformed number"))?;
        if !value.is_finite() {
            return Err(self.err("number out of range"));
        }
        Ok(Json::Num(value))
    }
}

fn parse_json(input: &str) -> Result<Json, String> {
    Parser::new(input).parse()
}

// ---------------------------------------------------------------------------
// Report model and validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Verdict {
    Ready,
    ReadyAfterFixes,
    Hold,
}

impl Verdict {
    fn label(&self) -> &'static str {
        match self {
            Verdict::Ready => "Ready",
            Verdict::ReadyAfterFixes => "Ready after fixes",
            Verdict::Hold => "Hold",
        }
    }
    fn css_class(&self) -> &'static str {
        match self {
            Verdict::Ready => "ready",
            Verdict::ReadyAfterFixes => "fixes",
            Verdict::Hold => "hold",
        }
    }
}

#[derive(Debug, Clone)]
struct Finding {
    id: String,
    severity: String, // P0 | P1 | P2 (validated)
    title: String,
    evidence: String,
    impact: String,
    fix: String,
    status: String,
    status_label: &'static str,
    acceptance: Option<(String, String, String)>,
}

#[derive(Debug, Clone)]
struct BeforeAfter {
    finding: String,
    before: String,
    after: String,
}

#[derive(Debug, Clone)]
struct ScopeEntry {
    area: String,
    status_label: &'static str,
    note: String,
}

#[derive(Debug, Clone)]
struct Report {
    app_name: String,
    sample: bool,
    environment: String,
    build: String,
    date: String,
    scope: Vec<ScopeEntry>,
    verdict: Verdict,
    summary: String,
    top_risks: Vec<String>,
    findings: Vec<Finding>,
    before_after: Vec<BeforeAfter>,
    launch_order: Vec<String>,
    retest_scope: String,
    retest_result: String,
    retest_binding: Option<(String, String, String)>,
    disclaimer: String,
}

const TOP_LEVEL_FIELDS: &[&str] = &[
    "app_name",
    "sample",
    "environment",
    "build",
    "date",
    "scope",
    "status",
    "summary",
    "top_risks",
    "findings",
    "before_after",
    "launch_order",
    "retest",
    "disclaimer",
];

const FINDING_FIELDS: &[&str] = &[
    "id",
    "severity",
    "title",
    "evidence",
    "impact",
    "fix",
    "status",
    "accepted_by",
    "acceptance_reason",
    "acceptance_expires",
];

fn check_known_fields(obj: &Json, allowed: &[&str], where_: &str) -> Result<(), String> {
    if let Json::Obj(pairs) = obj {
        for (key, _) in pairs {
            if !allowed.contains(&key.as_str()) {
                let shown = if key.len() <= 40 && secret_kind(key).is_none() {
                    key.clone()
                } else {
                    "<redacted>".to_string()
                };
                return Err(format!(
                    "unknown field \"{shown}\" in {where_} (allowed: {})",
                    allowed.join(", ")
                ));
            }
        }
    }
    Ok(())
}

/// Reject characters that can spoof a report: C0/C1 controls (except tab and
/// newline), bidi overrides/isolates, and invisible format characters.
fn check_text_safety(text: &str, field: &str, where_: &str) -> Result<(), String> {
    for c in text.chars() {
        let n = c as u32;
        let bad = (n < 0x20 && c != '\n' && c != '\t')
            || (0x7f..0xa0).contains(&n)
            || (0x202a..=0x202e).contains(&n)
            || (0x2066..=0x2069).contains(&n)
            || (0xe0000..=0xe007f).contains(&n)
            || matches!(
                n,
                0x061c | 0x200b | 0x200e | 0x200f | 0x2028 | 0x2029 | 0x2060 | 0xfeff
            );
        if bad {
            return Err(format!(
                "field \"{field}\" in {where_} contains a control or invisible \
                 formatting character (U+{n:04X}); remove it before generating the report"
            ));
        }
    }
    if let Some(kind) = secret_kind(text) {
        return Err(format!(
            "field \"{field}\" in {where_} appears to contain {kind}; \
             reports must never carry live credentials — redact it and rotate the credential if it was real"
        ));
    }
    Ok(())
}

/// Conservative live-credential detector. It is a last line of defense for a
/// report that will be emailed around, not a general secret scanner: known
/// token prefixes, private-key blocks, bearer tokens, credentialed URLs, and
/// `name = value` assignments with a non-placeholder value.
fn secret_kind(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    if has_card_number(text) {
        return Some("a payment card number");
    }
    if lower.contains("hooks.slack.com/services/") {
        return Some("a Slack webhook URL");
    }
    // Every "scheme://user:pass@" and every "bearer x", not just the first.
    for (idx, _) in lower.match_indices("://") {
        let authority = lower[idx + 3..]
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if let Some((_, password)) = userinfo.split_once(':') {
                if password.len() >= 4 && !is_placeholder(password) {
                    return Some("a credentialed URL with an embedded password");
                }
            }
        }
    }
    for (marker, min) in [("bearer ", 16), ("authorization: basic ", 12)] {
        for (idx, _) in lower.match_indices(marker) {
            let value: String = lower[idx + marker.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "-_.+/=".contains(*c))
                .collect();
            let wordy = value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-' || c == '.');
            if value.len() >= min && !wordy && !is_placeholder(&value) {
                return Some("a bearer token or Authorization header credential");
            }
        }
    }
    if lower.contains("-----begin") && lower.contains("private key-----") {
        return Some("a private key block");
    }
    // JWTs (Supabase/Firebase service-role keys are JWTs): three base64url
    // segments, header starting with eyJ.
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'
            )
    }) {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && parts.iter().all(|part| {
                part.len() >= 10
                    && part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            })
        {
            return Some("a JWT (possible service-role key)");
        }
    }
    // Known prefixes anywhere after a non-alphanumeric boundary, so
    // STRIPE_KEY=sk_live_... cannot hide behind the assignment.
    for prefix in [
        "sk_live_",
        "rk_live_",
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "sbp_",
        "whsec_",
        "npm_",
        "sg.",
    ] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(prefix) {
            let at = from + rel;
            let boundary = at == 0 || !lower[..at].chars().last().unwrap().is_ascii_alphanumeric();
            let tail: usize = lower[at + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .count();
            if boundary && tail >= 16 {
                return Some("a live-looking API token");
            }
            from = at + prefix.len();
        }
    }
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'
            )
    }) {
        let t = token.trim_matches(|c: char| matches!(c, '.' | ':' | '|'));
        let tl = t.to_lowercase();
        let tail = |prefix: &str| -> usize {
            tl.strip_prefix(prefix)
                .map(|rest| {
                    rest.chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                        .count()
                })
                .unwrap_or(0)
        };
        if (tl.starts_with("sk-") && tail("sk-") >= 20)
            || (tl.starts_with("sk_live_") && tail("sk_live_") >= 16)
            || (tl.starts_with("rk_live_") && tail("rk_live_") >= 16)
            || (tl.starts_with("ghp_") && tail("ghp_") >= 20)
            || (tl.starts_with("gho_") && tail("gho_") >= 20)
            || (tl.starts_with("github_pat_") && tail("github_pat_") >= 20)
            || (tl.starts_with("glpat-") && tail("glpat-") >= 16)
            || (tl.starts_with("xoxb-") && tail("xoxb-") >= 10)
            || (tl.starts_with("xoxp-") && tail("xoxp-") >= 10)
            || (t.starts_with("AKIA")
                && t.len() >= 20
                && t[4..].chars().all(|c| c.is_ascii_alphanumeric()))
            || (t.starts_with("AIza") && t.len() >= 24)
        {
            return Some("a live-looking API token");
        }
    }
    // name = value / name: value assignments for credential-like names.
    for name in [
        "api_key",
        "apikey",
        "api-key",
        "secret_key",
        "secret_access_key",
        "access_token",
        "auth_token",
        "password",
        "passwd",
        "client_secret",
        "service_role",
        "service-role",
        "private_key",
        "secret",
        "token",
    ] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(name) {
            let after = &lower[search_from + rel + name.len()..];
            // Accept a closing quote, so JSON/YAML "name": "value" is seen.
            let after = after.trim_start_matches(['"', '\'', '`']).trim_start();
            if let Some(rest) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                let value: String = rest
                    .trim_start()
                    .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
                    .chars()
                    .take_while(|c| {
                        !c.is_whitespace() && !matches!(c, '"' | '\'' | '`' | ',' | ';')
                    })
                    .collect();
                let prose = value.chars().all(|c| c.is_ascii_lowercase())
                    && rest.split_whitespace().count() > 1;
                let reference = [
                    "process.env.",
                    "import.meta.env.",
                    "os.environ",
                    "os.getenv(",
                    "env::var",
                    "${",
                ]
                .iter()
                .any(|p| value.starts_with(p));
                let word = matches!(value.as_str(), "required" | "optional" | "disabled");
                if value.len() >= 8 && !is_placeholder(&value) && !prose && !reference && !word {
                    return Some("a credential assignment with a live-looking value");
                }
            }
            search_from += rel + name.len();
        }
    }
    None
}

fn is_placeholder(value: &str) -> bool {
    // Only exact or clearly-prefixed placeholders count: a real password that
    // merely contains "example" is still a real password.
    let v = value.trim().to_lowercase();
    v.is_empty()
        || matches!(
            v.as_str(),
            "redacted" | "example" | "placeholder" | "changeme" | "password"
        )
        || v.starts_with("your-")
        || v.starts_with("your_")
        || v.starts_with('<')
        || v.starts_with("example-")
        || v.starts_with("example_")
        || v.chars().all(|c| matches!(c, '*' | 'x' | '.' | '-'))
}

/// 13-19 digit runs (spaces/dashes allowed) with a card-like lead and a valid
/// Luhn checksum.
fn has_card_number(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_digit() || c == ' ' || c == '-'))
        .any(|run| {
            let d: Vec<u32> = run.chars().filter_map(|c| c.to_digit(10)).collect();
            (13..=19).contains(&d.len())
                && matches!(d[0], 3..=6)
                && d.iter()
                    .rev()
                    .enumerate()
                    .map(|(i, &n)| match (i % 2, n * 2) {
                        (0, _) => n,
                        (_, m) if m > 9 => m - 9,
                        (_, m) => m,
                    })
                    .sum::<u32>()
                    % 10
                    == 0
        })
}

/// ISO calendar date (YYYY-MM-DD) that actually exists, leap years included.
fn valid_iso_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !text.chars().all(|c| c.is_ascii_digit() || c == '-') {
        return false;
    }
    let num = |a: usize, b: usize| -> Option<u32> { text[a..b].parse().ok() };
    let (Some(year), Some(month), Some(day)) = (num(0, 4), num(5, 7), num(8, 10)) else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

/// Today's date as YYYY-MM-DD (UTC, plus one day of timezone tolerance is
/// handled by callers comparing report dates from UTC+14 at most).
fn today_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + 86_400; // tolerate reporters ahead of UTC
    let days = secs.div_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn required_text(obj: &Json, field: &str, where_: &str) -> Result<String, String> {
    let value = obj
        .get(field)
        .ok_or_else(|| format!("missing required field \"{field}\" in {where_}"))?;
    let text = value.as_str().ok_or_else(|| {
        format!(
            "field \"{field}\" in {where_} must be a string, got {}",
            value.kind()
        )
    })?;
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("field \"{field}\" in {where_} must not be empty"));
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "field \"{field}\" in {where_} is longer than {MAX_TEXT_CHARS} characters"
        ));
    }
    check_text_safety(text, field, where_)?;
    Ok(text.to_string())
}

fn text_list(obj: &Json, field: &str, max: usize) -> Result<Vec<String>, String> {
    let value = obj
        .get(field)
        .ok_or_else(|| format!("missing required field \"{field}\""))?;
    let items = value
        .as_arr()
        .ok_or_else(|| format!("field \"{field}\" must be an array, got {}", value.kind()))?;
    if items.len() > max {
        return Err(format!(
            "field \"{field}\" has {} items; at most {max} allowed",
            items.len()
        ));
    }
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let text = item
            .as_str()
            .ok_or_else(|| format!("{field}[{i}] must be a string, got {}", item.kind()))?
            .trim();
        if text.is_empty() {
            return Err(format!("{field}[{i}] must not be empty"));
        }
        if text.chars().count() > MAX_TEXT_CHARS {
            return Err(format!(
                "{field}[{i}] is longer than {MAX_TEXT_CHARS} characters"
            ));
        }
        check_text_safety(text, field, &format!("{field}[{i}]"))?;
        if out
            .iter()
            .any(|seen: &String| seen.eq_ignore_ascii_case(text))
        {
            return Err(format!("field \"{field}\" contains a duplicate item"));
        }
        out.push(text.to_string());
    }
    Ok(out)
}

fn finding_status_label(raw: &str) -> Option<&'static str> {
    match raw {
        "open" => Some("Open"),
        "fixed-retest-passed" => Some("Fixed — retest passed"),
        "fixed-awaiting-retest" => Some("Fixed — awaiting retest"),
        "accepted-risk" => Some("Accepted risk"),
        _ => None,
    }
}

fn validate(root: &Json) -> Result<Report, String> {
    if !matches!(root, Json::Obj(_)) {
        return Err(format!(
            "top level must be a JSON object, got {}",
            root.kind()
        ));
    }
    check_known_fields(root, TOP_LEVEL_FIELDS, "report")?;

    let app_name = required_text(root, "app_name", "report")?;
    let environment = required_text(root, "environment", "report")?;
    let build = required_text(root, "build", "report")?;
    let date = required_text(root, "date", "report")?;
    let summary = required_text(root, "summary", "report")?;
    for (field, value) in [
        ("app_name", &app_name),
        ("environment", &environment),
        ("build", &build),
        ("date", &date),
    ] {
        if value.contains('\n') {
            return Err(format!("field \"{field}\" in report must be a single line"));
        }
        if value.chars().count() > 160 {
            return Err(format!(
                "field \"{field}\" in report is longer than 160 characters"
            ));
        }
    }
    if !valid_iso_date(&date) {
        return Err(
            "field \"date\" in report must be a real calendar date as YYYY-MM-DD".to_string(),
        );
    }
    if date > today_iso() {
        return Err("field \"date\" in report must not be in the future".to_string());
    }

    let sample = match root.get("sample") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("field \"sample\" must be true or false, got {}", v.kind()))?,
    };

    let status_raw = required_text(root, "status", "report")?;
    let verdict = match status_raw.as_str() {
        "Ready" => Verdict::Ready,
        "Ready after fixes" => Verdict::ReadyAfterFixes,
        "Hold" => Verdict::Hold,
        other => {
            return Err(format!(
                "field \"status\" must be \"Ready\", \"Ready after fixes\", or \"Hold\"; got \"{other}\""
            ))
        }
    };

    let top_risks = text_list(root, "top_risks", 3)?;
    let launch_order = text_list(root, "launch_order", 50)?;
    if launch_order.is_empty() {
        return Err("field \"launch_order\" must list at least one step".to_string());
    }

    // Agreed critical paths with an honest per-area status. A verdict is
    // only as wide as this list; "not tested" can never read as a pass.
    let scope_json = root
        .get("scope")
        .ok_or_else(|| "missing required field \"scope\"".to_string())?;
    let scope_arr = scope_json.as_arr().ok_or_else(|| {
        format!(
            "field \"scope\" must be an array, got {}",
            scope_json.kind()
        )
    })?;
    if scope_arr.is_empty() || scope_arr.len() > 20 {
        return Err("field \"scope\" must list 1-20 agreed areas".to_string());
    }
    let mut scope: Vec<ScopeEntry> = Vec::new();
    for (i, item) in scope_arr.iter().enumerate() {
        let where_ = format!("scope[{i}]");
        if !matches!(item, Json::Obj(_)) {
            return Err(format!("{where_} must be an object, got {}", item.kind()));
        }
        check_known_fields(item, &["area", "status", "note"], &where_)?;
        let area = required_text(item, "area", &where_)?;
        if scope
            .iter()
            .any(|e: &ScopeEntry| e.area.eq_ignore_ascii_case(&area))
        {
            return Err(format!("duplicate scope area \"{area}\""));
        }
        let status_raw = required_text(item, "status", &where_)?;
        let status_label = match status_raw.as_str() {
            "tested" => "Tested",
            "partially-tested" => "Partially tested",
            "not-applicable" => "Not applicable",
            "not-tested" => "Not tested",
            other => {
                return Err(format!(
                    "{where_}.status must be \"tested\", \"partially-tested\",                      \"not-applicable\", or \"not-tested\"; got \"{other}\""
                ))
            }
        };
        scope.push(ScopeEntry {
            area,
            status_label,
            note: required_text(item, "note", &where_)?,
        });
    }

    let findings_json = root
        .get("findings")
        .ok_or_else(|| "missing required field \"findings\"".to_string())?;
    let findings_arr = findings_json.as_arr().ok_or_else(|| {
        format!(
            "field \"findings\" must be an array, got {}",
            findings_json.kind()
        )
    })?;
    if findings_arr.len() > MAX_FINDINGS {
        return Err(format!(
            "field \"findings\" has {} items; at most {MAX_FINDINGS} allowed",
            findings_arr.len()
        ));
    }
    let mut findings = Vec::new();
    for (i, item) in findings_arr.iter().enumerate() {
        let where_ = format!("findings[{i}]");
        if !matches!(item, Json::Obj(_)) {
            return Err(format!("{where_} must be an object, got {}", item.kind()));
        }
        check_known_fields(item, FINDING_FIELDS, &where_)?;
        let id = required_text(item, "id", &where_)?;
        if id.len() > 32
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(format!(
                "{where_}.id must be 1-32 letters, digits, '-' or '_'; got \"{id}\""
            ));
        }
        if findings.iter().any(|f: &Finding| f.id == id) {
            return Err(format!("duplicate finding id \"{id}\""));
        }
        let severity = required_text(item, "severity", &where_)?;
        if !matches!(severity.as_str(), "P0" | "P1" | "P2") {
            return Err(format!(
                "{where_}.severity must be \"P0\", \"P1\", or \"P2\"; got \"{severity}\""
            ));
        }
        let status_raw = required_text(item, "status", &where_)?;
        let status_label = finding_status_label(&status_raw).ok_or_else(|| {
            format!(
                "{where_}.status must be \"open\", \"fixed-retest-passed\", \
                 \"fixed-awaiting-retest\", or \"accepted-risk\"; got \"{status_raw}\""
            )
        })?;
        // Accepted risk is a signed, expiring decision by the owner, never a
        // quiet way to bury a finding. Stray acceptance fields on other
        // statuses are rejected so the record cannot be misread later.
        let acceptance_fields = ["accepted_by", "acceptance_reason", "acceptance_expires"];
        if status_raw == "accepted-risk" {
            for field in acceptance_fields {
                required_text(item, field, &where_)?;
            }
            let expires = required_text(item, "acceptance_expires", &where_)?;
            if !valid_iso_date(&expires) || expires < date {
                return Err(format!(
                    "{where_}.acceptance_expires must be a YYYY-MM-DD date on or                      after the report date; an expired acceptance is open again"
                ));
            }
        } else if acceptance_fields.iter().any(|f| item.get(f).is_some()) {
            return Err(format!(
                "{where_} carries acceptance fields but its status is \"{status_raw}\""
            ));
        }
        let acceptance = if status_raw == "accepted-risk" {
            Some((
                required_text(item, "accepted_by", &where_)?,
                required_text(item, "acceptance_reason", &where_)?,
                required_text(item, "acceptance_expires", &where_)?,
            ))
        } else {
            None
        };
        let title = required_text(item, "title", &where_)?;
        if title.contains('\n') || title.chars().count() > 300 {
            return Err(format!(
                "{where_}.title must be a single line of at most 300 characters"
            ));
        }
        findings.push(Finding {
            id,
            severity,
            title,
            evidence: required_text(item, "evidence", &where_)?,
            impact: required_text(item, "impact", &where_)?,
            fix: required_text(item, "fix", &where_)?,
            status: status_raw,
            status_label,
            acceptance,
        });
    }

    let mut before_after = Vec::new();
    if let Some(value) = root.get("before_after") {
        let items = value.as_arr().ok_or_else(|| {
            format!(
                "field \"before_after\" must be an array, got {}",
                value.kind()
            )
        })?;
        if items.len() > MAX_FINDINGS {
            return Err(format!(
                "field \"before_after\" has {} items; at most {MAX_FINDINGS} allowed",
                items.len()
            ));
        }
        for (i, item) in items.iter().enumerate() {
            let where_ = format!("before_after[{i}]");
            if !matches!(item, Json::Obj(_)) {
                return Err(format!("{where_} must be an object, got {}", item.kind()));
            }
            check_known_fields(item, &["finding", "before", "after"], &where_)?;
            let finding = required_text(item, "finding", &where_)?;
            let Some(owner) = findings.iter().find(|f| f.id == finding) else {
                return Err(format!(
                    "{where_}.finding refers to unknown finding id \"{finding}\""
                ));
            };
            if !matches!(
                owner.status.as_str(),
                "fixed-retest-passed" | "fixed-awaiting-retest"
            ) {
                return Err(format!(
                    "{where_} gives before/after retest evidence for {finding},                      whose status is \"{}\"; only fixed findings can have retest rows",
                    owner.status
                ));
            }
            if before_after
                .iter()
                .any(|ba: &BeforeAfter| ba.finding == finding)
            {
                return Err(format!(
                    "duplicate before_after row for finding \"{finding}\""
                ));
            }
            before_after.push(BeforeAfter {
                finding,
                before: required_text(item, "before", &where_)?,
                after: required_text(item, "after", &where_)?,
            });
        }
    }

    let retest = root
        .get("retest")
        .ok_or_else(|| "missing required field \"retest\"".to_string())?;
    if !matches!(retest, Json::Obj(_)) {
        return Err(format!(
            "field \"retest\" must be an object with \"scope\" and \"result\", got {}",
            retest.kind()
        ));
    }
    check_known_fields(
        retest,
        &[
            "scope",
            "result",
            "build",
            "environment",
            "date",
            "audited_build",
        ],
        "retest",
    )?;
    let retest_scope = required_text(retest, "scope", "retest")?;
    let retest_result = required_text(retest, "result", "retest")?;
    // A retest claim is bound to the exact build and environment it ran on.
    let mut retest_binding = None;
    if findings.iter().any(|f| f.status == "fixed-retest-passed") {
        let retest_build = required_text(retest, "build", "retest")?;
        let retest_env = required_text(retest, "environment", "retest")?;
        let retest_date = required_text(retest, "date", "retest")?;
        if retest_build != build || retest_env != environment {
            return Err(
                "retest build/environment must match the report build/environment;                  a pass on another build proves nothing about this one"
                    .to_string(),
            );
        }
        let audited = required_text(retest, "audited_build", "retest")?;
        if audited == build || audited.contains('\n') {
            return Err(
                "retest.audited_build must be the single-line id of the pre-fix build, \
                 different from the retested build"
                    .to_string(),
            );
        }
        retest_binding = Some((
            format!("{retest_build}; findings observed on {audited}"),
            retest_env,
            retest_date.clone(),
        ));
        if !valid_iso_date(&retest_date) || retest_date > date {
            return Err(
                "retest.date must be a YYYY-MM-DD date on or before the report date".to_string(),
            );
        }
    }

    // A custom note may add scope detail; it can never replace the standard
    // limits, so a report cannot be edited into a "guaranteed safe" claim.
    let disclaimer = match root.get("disclaimer") {
        None => DEFAULT_DISCLAIMER.to_string(),
        Some(_) => format!(
            "{DEFAULT_DISCLAIMER}\n\n{}",
            required_text(root, "disclaimer", "report")?
        ),
    };

    // Neither the note nor any verdict prose may carry a guarantee. Evidence
    // is excluded: it may quote the client's own marketing claim.
    let custom = root.get("disclaimer").and_then(Json::as_str).unwrap_or("");
    for text in [
        custom,
        summary.as_str(),
        retest_result.as_str(),
        retest_scope.as_str(),
    ]
    .into_iter()
    .chain(top_risks.iter().map(String::as_str))
    .chain(launch_order.iter().map(String::as_str))
    .chain(scope.iter().map(|e| e.note.as_str()))
    .chain(
        findings
            .iter()
            .flat_map(|f| [f.title.as_str(), f.impact.as_str(), f.fix.as_str()]),
    )
    .chain(
        before_after
            .iter()
            .flat_map(|ba| [ba.before.as_str(), ba.after.as_str()]),
    ) {
        let lowered = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        for phrase in [
            "guaranteed safe",
            "guarantee safe",
            "guarantee this app",
            "guarantees safety",
            "100% safe",
            "100% secure",
            "fully secure",
            "pci certified",
            "soc 2 certified",
            "iso certified",
            "certified secure",
            "no vulnerabilities",
            "dijamin aman",
            "100% aman",
            "bebas celah",
        ] {
            // "bukan jaminan ... bebas celah" style negations stay allowed
            // only in the built-in disclaimer, which is not scanned.
            if lowered.contains(phrase) {
                return Err(format!(
                    "report text contains a guarantee/certification claim \
                     (\"{phrase}\"); reports state limits, not guarantees"
                ));
            }
        }
    }
    // Finding references in prose must point at real findings.
    let prose = [summary.clone(), retest_scope.clone(), retest_result.clone()].to_vec();
    for (field, items) in [
        ("top_risks", &top_risks),
        ("launch_order", &launch_order),
        ("summary/retest", &prose),
    ] {
        for item in items {
            for token in item.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
                if token.len() > 2
                    && token.starts_with("F-")
                    && token[2..].chars().all(|c| c.is_ascii_digit())
                    && !findings.iter().any(|f| f.id == token)
                {
                    return Err(format!(
                        "field \"{field}\" refers to unknown finding {token}"
                    ));
                }
            }
        }
    }

    // Verdict consistency: the headline must match the findings table, or a
    // report could say Ready above an open P0.
    let has = |severity: &str, statuses: &[&str]| {
        findings
            .iter()
            .any(|f| f.severity == severity && statuses.contains(&f.status.as_str()))
    };
    let open_p0 = has("P0", &["open"]);
    let open_p1 = has("P1", &["open"]);
    let awaiting = findings.iter().any(|f| f.status == "fixed-awaiting-retest");
    let accepted_p0 = has("P0", &["accepted-risk"]);
    match verdict {
        Verdict::Ready => {
            if open_p0 || open_p1 || awaiting || accepted_p0 {
                return Err(
                    "status \"Ready\" contradicts the findings: an open or                      awaiting-retest P0/P1 (or an accepted P0) is still listed.                      Use \"Ready after fixes\" or \"Hold\"."
                        .to_string(),
                );
            }
        }
        Verdict::ReadyAfterFixes => {
            if accepted_p0 {
                return Err(
                    "status \"Ready after fixes\" contradicts an accepted P0;                      an accepted P0 is \"Hold\" until it is fixed."
                        .to_string(),
                );
            }
            if findings.is_empty() {
                return Err(
                    "status \"Ready after fixes\" needs at least one finding;                      with none, the verdict is \"Ready\"."
                        .to_string(),
                );
            }
            if open_p0 {
                return Err(
                    "status \"Ready after fixes\" contradicts an open P0 finding;                      an unfixed P0 is \"Hold\" until it is fixed."
                        .to_string(),
                );
            }
            let any_fix_or_open = findings.iter().any(|f| f.status != "accepted-risk");
            if !any_fix_or_open {
                return Err(
                    "status \"Ready after fixes\" contradicts findings that are                      all accepted risk; nothing is waiting on a fix."
                        .to_string(),
                );
            }
        }
        Verdict::Hold => {
            let untested_scope = scope
                .iter()
                .any(|e| matches!(e.status_label, "Not tested" | "Partially tested"));
            if !open_p0 && !accepted_p0 && !has("P0", &["fixed-awaiting-retest"]) && !untested_scope
            {
                return Err(
                    "status \"Hold\" needs a P0 that is open, accepted, or awaiting                      retest; lesser findings alone do not hold a launch."
                        .to_string(),
                );
            }
        }
    }
    // Coverage honesty: agreed areas that were not tested cannot carry a
    // launch verdict; partially tested areas cap the verdict below Ready.
    let scope_status = |label: &str| scope.iter().any(|e| e.status_label == label);
    if verdict != Verdict::Hold
        && !scope_status("Tested")
        && !scope_status("Partially tested")
        && !scope_status("Not tested")
    {
        return Err(
            "a launch verdict needs at least one tested scope area; an all \
             not-applicable scope proves nothing"
                .to_string(),
        );
    }
    match verdict {
        Verdict::Ready if scope_status("Not tested") || scope_status("Partially tested") => {
            return Err(
                "status \"Ready\" contradicts scope areas that are not fully \
                 tested; finish them, mark them not-applicable with a reason, \
                 or lower the verdict."
                    .to_string(),
            );
        }
        Verdict::ReadyAfterFixes if scope_status("Not tested") => {
            return Err(
                "status \"Ready after fixes\" contradicts a scope area that was \
                 not tested at all; untested agreed scope is \"Hold\" or out of scope."
                    .to_string(),
            );
        }
        _ => {}
    }
    let serious = findings
        .iter()
        .any(|f| matches!(f.severity.as_str(), "P0" | "P1") && f.status != "fixed-retest-passed");
    if serious && top_risks.is_empty() {
        return Err(
            "field \"top_risks\" must name the top risk while a P0/P1 finding              is not fixed and retested"
                .to_string(),
        );
    }
    // Every fixed-and-retested claim needs its before/after evidence row.
    for finding in &findings {
        if finding.status == "fixed-retest-passed"
            && !before_after.iter().any(|ba| ba.finding == finding.id)
        {
            return Err(format!(
                "finding {} is \"fixed-retest-passed\" but has no before_after                  evidence row",
                finding.id
            ));
        }
    }
    // Most severe first, then by id: the table reads in launch-blocking order
    // regardless of input order.
    let rank = |severity: &str| match severity {
        "P0" => 0,
        "P1" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(Report {
        app_name,
        sample,
        environment,
        build,
        date,
        scope,
        verdict,
        summary,
        top_risks,
        findings,
        before_after,
        launch_order,
        retest_scope,
        retest_result,
        retest_binding,
        disclaimer,
    })
}

// ---------------------------------------------------------------------------
// Escaping
// ---------------------------------------------------------------------------

/// Escape text for HTML content and attribute values.
fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape text for a Markdown table cell: pipes and newlines would break the
/// table, and raw HTML/markdown markers must not be interpreted.
fn md_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '~' => out.push_str("\\~"),
            '_' => out.push_str("\\_"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    defang(&out)
}

/// Defang bare URLs, www. hosts and e-mail addresses so evidence is not
/// turned into clickable autolinks, whatever the letter case.
fn defang(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let ends = |out: &str, tail: &str| {
        out.len() >= tail.len()
            && out.as_bytes()[out.len() - tail.len()..].eq_ignore_ascii_case(tail.as_bytes())
    };
    for (i, &c) in chars.iter().enumerate() {
        match c {
            ':' if chars.get(i + 1) == Some(&'/')
                && (ends(&out, "http") || ends(&out, "https")) =>
            {
                out.push_str("\\:")
            }
            '.' if ends(&out, "www") => out.push_str("\\."),
            '@' => out.push_str("&#8203;@&#8203;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape text for a Markdown paragraph or list item. Newlines are kept as
/// line breaks inside the same block; leading markers that would start a new
/// block are neutralized per line.
fn md_text(text: &str) -> String {
    text.lines()
        .map(|line| {
            let escaped = md_cell(line.trim());
            // Neutralize anything that would start a new block on this line,
            // even after leading spaces: headings, lists, quotes, fences,
            // thematic breaks / setext underlines, and ordered-list markers.
            let trimmed = escaped.trim_start();
            let indent_len = escaped.len() - trimmed.len();
            let first = trimmed.chars().next();
            let ordered = {
                let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
                !digits.is_empty()
                    && matches!(trimmed[digits.len()..].chars().next(), Some('.' | ')'))
            };
            if ordered {
                let digits_len = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
                let mut out = escaped.clone();
                out.insert(indent_len + digits_len, '\\');
                out
            } else if matches!(first, Some('#' | '-' | '+' | '>' | '~' | '=' | '`')) {
                let mut out = escaped.clone();
                out.insert(indent_len, '\\');
                out
            } else {
                escaped
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Single-line text for headings: collapse whitespace, escape markers.
fn md_inline(text: &str) -> String {
    // Same block-marker neutralization as paragraphs, on one line.
    md_text(&text.split_whitespace().collect::<Vec<_>>().join(" "))
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// Escaped HTML with author line breaks preserved.
fn html_text(text: &str) -> String {
    text.lines()
        .map(html_escape)
        .collect::<Vec<_>>()
        .join("<br>\n")
}

fn render_markdown(report: &Report) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "# Kancil Preflight report — {}\n\n",
        md_inline(&report.app_name)
    ));
    if report.sample {
        s.push_str(
            "> **Sample report.** The application, findings, and results below are \
             fictional and shown only to illustrate the report format.\n\n",
        );
    }
    s.push_str(
        "> **Plain terms:** P0 means fix before launch, P1 means fix before or\n\
         > immediately after launch, and P2 means worth fixing before it bites\n\
         > later. A tenant is one separate customer or account inside the same\n\
         > app, a webhook is an automatic message between systems (for example\n\
         > a payment notification), and a rollback is the way back to the\n\
         > previous version if a release goes wrong.\n\n",
    );
    s.push_str(&format!(
        "| | |\n| --- | --- |\n| **Application** | {} |\n| **Environment** | {} |\n| **Build** | {} |\n| **Date** | {} |\n| **Verdict** | **{}** |\n\n",
        md_cell(&report.app_name),
        md_cell(&report.environment),
        md_cell(&report.build),
        md_cell(&report.date),
        report.verdict.label(),
    ));

    s.push_str("## Checked scope\n\n");
    s.push_str("| Area | Status | Note |\n| --- | --- | --- |\n");
    for entry in &report.scope {
        s.push_str(&format!(
            "| {} | {} | {} |\n",
            md_cell(&entry.area),
            entry.status_label,
            md_cell(&entry.note),
        ));
    }
    s.push_str("\n## Summary\n\n");
    s.push_str(&md_text(&report.summary));
    s.push_str("\n\n## Top risks\n\n");
    if report.top_risks.is_empty() {
        s.push_str("No top risks recorded.\n");
    } else {
        for (i, risk) in report.top_risks.iter().enumerate() {
            s.push_str(&format!("{}. {}\n", i + 1, md_inline(risk)));
        }
    }

    s.push_str("\n## Findings\n\n");
    if report.findings.is_empty() {
        s.push_str("No findings recorded in the checked scope.\n");
    } else {
        s.push_str("| ID | Severity | Finding | Evidence | Impact | Fix | Status |\n");
        s.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
        for f in &report.findings {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                md_cell(&f.id),
                f.severity,
                md_cell(&f.title),
                md_cell(&f.evidence),
                md_cell(&f.impact),
                md_cell(&f.fix),
                match &f.acceptance {
                    Some((by, reason, expires)) => format!(
                        "{} (by {}, {}, expires {})",
                        f.status_label,
                        md_cell(by),
                        md_cell(reason),
                        expires
                    ),
                    None => f.status_label.to_string(),
                },
            ));
        }
    }

    if !report.before_after.is_empty() {
        s.push_str("\n## Before / after retest\n\n");
        s.push_str("| Finding | Before | After |\n| --- | --- | --- |\n");
        for ba in &report.before_after {
            s.push_str(&format!(
                "| {} | {} | {} |\n",
                md_cell(&ba.finding),
                md_cell(&ba.before),
                md_cell(&ba.after),
            ));
        }
    }

    s.push_str("\n## Recommended launch order\n\n");
    for (i, step) in report.launch_order.iter().enumerate() {
        s.push_str(&format!("{}. {}\n", i + 1, md_inline(step)));
    }

    s.push_str("\n## Retest\n\n");
    s.push_str(&format!("- **Scope:** {}\n", md_text(&report.retest_scope)));
    s.push_str(&format!(
        "- **Result:** {}\n",
        md_text(&report.retest_result)
    ));
    if let Some((build, environment, date)) = &report.retest_binding {
        s.push_str(&format!(
            "- **Retested build:** {} ({}, {})\n",
            md_cell(build),
            md_cell(environment),
            date
        ));
    }

    s.push_str("\n## Disclaimer\n\n");
    s.push_str(&md_text(&report.disclaimer));
    s.push('\n');
    s
}

fn render_html(report: &Report) -> String {
    let e = html_escape;
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    s.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    s.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
    );
    s.push_str(&format!(
        "<title>Kancil Preflight report — {}</title>\n",
        e(&report.app_name)
    ));
    s.push_str(
        "<style>\n\
         :root{color-scheme:light}\n\
         *{box-sizing:border-box}\n\
         body{margin:0;padding:2rem 1rem;background:#f6f7f9;color:#1c2430;\
         font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Roboto,Helvetica,Arial,sans-serif;\
         line-height:1.55}\n\
         main{max-width:880px;margin:0 auto;background:#fff;border:1px solid #dde2ea;\
         border-radius:12px;padding:2rem}\n\
         h1{font-size:1.5rem;margin:0 0 1rem}\n\
         h2{font-size:1.1rem;margin:1.8rem 0 .6rem;border-bottom:1px solid #e6eaf0;padding-bottom:.3rem}\n\
         .sample{background:#fff7e0;border:1px solid #ecd27a;border-radius:8px;padding:.7rem 1rem}\n\
         table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.92rem}\n\
         th,td{border:1px solid #dde2ea;padding:.45rem .6rem;text-align:left;vertical-align:top}\n\
         th{background:#f0f3f8}\n\
         .meta th{width:180px}\n\
         .badge{display:inline-block;padding:.1rem .6rem;border-radius:999px;font-weight:600;font-size:.85rem}\n\
         .ready{background:#e2f4e5;color:#17652a}\n\
         .fixes{background:#fff1cf;color:#7a5600}\n\
         .hold{background:#fde3e0;color:#8f1d12}\n\
         .sev{font-weight:700;white-space:nowrap}\n\
         .p0{color:#b3261e}.p1{color:#b26a00}.p2{color:#4c5a6a}\n\
         .disclaimer{color:#4c5a6a;font-size:.9rem}td,th{overflow-wrap:anywhere}\n\
         .scroll{overflow-x:auto}.findings{table-layout:fixed;min-width:760px}.findings th:nth-child(1){width:7%}.findings th:nth-child(2){width:9%}.findings th:nth-child(3){width:17%}.findings th:nth-child(4){width:23%}.findings th:nth-child(5){width:18%}.findings th:nth-child(6){width:17%}.findings th:nth-child(7){width:9%}@media print{.scroll{overflow:visible}.findings{min-width:0;font-size:.8rem}}\n\
         @media print{body{background:#fff;padding:0}main{border:none}h2{break-after:avoid}tr{break-inside:avoid}}@page{size:A4 landscape;margin:12mm}\n\
         </style>\n</head>\n<body>\n<main>\n",
    );
    s.push_str(&format!(
        "<h1>Kancil Preflight report — {}</h1>\n",
        e(&report.app_name)
    ));
    if report.sample {
        s.push_str(
            "<p class=\"sample\"><strong>Sample report.</strong> The application, findings, \
             and results below are fictional and shown only to illustrate the report format.</p>\n",
        );
    }
    s.push_str(
        "<p><strong>Plain terms:</strong> P0 means fix before launch, P1 means fix \
         before or immediately after launch, and P2 means worth fixing before it bites \
         later. A tenant is one separate customer or account inside the same app, a \
         webhook is an automatic message between systems (for example a payment \
         notification), and a rollback is the way back to the previous version if a \
         release goes wrong.</p>\n",
    );
    s.push_str(&format!(
        "<table class=\"meta\">\n\
         <tr><th>Application</th><td>{}</td></tr>\n\
         <tr><th>Environment</th><td>{}</td></tr>\n\
         <tr><th>Build</th><td>{}</td></tr>\n\
         <tr><th>Date</th><td>{}</td></tr>\n\
         <tr><th>Verdict</th><td><span class=\"badge {}\">{}</span></td></tr>\n</table>\n",
        e(&report.app_name),
        e(&report.environment),
        e(&report.build),
        e(&report.date),
        report.verdict.css_class(),
        report.verdict.label(),
    ));

    s.push_str("<h2>Checked scope</h2>\n<table>\n<thead><tr><th>Area</th><th>Status</th><th>Note</th></tr></thead>\n<tbody>\n");
    for entry in &report.scope {
        s.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            e(&entry.area),
            entry.status_label,
            e(&entry.note),
        ));
    }
    s.push_str("</tbody>\n</table>\n");
    s.push_str("<h2>Summary</h2>\n");
    s.push_str(&format!("<p>{}</p>\n", html_text(&report.summary)));

    s.push_str("<h2>Top risks</h2>\n");
    if report.top_risks.is_empty() {
        s.push_str("<p>No top risks recorded.</p>\n");
    } else {
        s.push_str("<ol>\n");
        for risk in &report.top_risks {
            s.push_str(&format!("<li>{}</li>\n", e(risk)));
        }
        s.push_str("</ol>\n");
    }

    s.push_str("<h2>Findings</h2>\n");
    if report.findings.is_empty() {
        s.push_str("<p>No findings recorded in the checked scope.</p>\n");
    } else {
        s.push_str(
            "<div class=\"scroll\"><table class=\"findings\">\n<thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Evidence</th>\
             <th>Impact</th><th>Fix</th><th>Status</th></tr></thead>\n<tbody>\n",
        );
        for f in &report.findings {
            s.push_str(&format!(
                "<tr><td>{}</td><td class=\"sev {}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                e(&f.id),
                f.severity.to_lowercase(),
                f.severity,
                e(&f.title),
                e(&f.evidence),
                e(&f.impact),
                e(&f.fix),
                match &f.acceptance {
                    Some((by, reason, expires)) => format!(
                        "{} (by {}, {}, expires {})",
                        f.status_label,
                        e(by),
                        e(reason),
                        expires
                    ),
                    None => f.status_label.to_string(),
                },
            ));
        }
        s.push_str("</tbody>\n</table></div>\n");
    }

    if !report.before_after.is_empty() {
        s.push_str("<h2>Before / after retest</h2>\n");
        s.push_str(
            "<table>\n<thead><tr><th>Finding</th><th>Before</th><th>After</th></tr></thead>\n<tbody>\n",
        );
        for ba in &report.before_after {
            s.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                e(&ba.finding),
                e(&ba.before),
                e(&ba.after),
            ));
        }
        s.push_str("</tbody>\n</table>\n");
    }

    s.push_str("<h2>Recommended launch order</h2>\n<ol>\n");
    for step in &report.launch_order {
        s.push_str(&format!("<li>{}</li>\n", e(step)));
    }
    s.push_str("</ol>\n");

    s.push_str("<h2>Retest</h2>\n<ul>\n");
    s.push_str(&format!(
        "<li><strong>Scope:</strong> {}</li>\n",
        e(&report.retest_scope)
    ));
    s.push_str(&format!(
        "<li><strong>Result:</strong> {}</li>\n",
        e(&report.retest_result)
    ));
    if let Some((build, environment, date)) = &report.retest_binding {
        s.push_str(&format!(
            "<li><strong>Retested build:</strong> {} ({}, {})</li>\n",
            e(build),
            e(environment),
            date
        ));
    }
    s.push_str("</ul>\n");

    s.push_str("<h2>Disclaimer</h2>\n");
    s.push_str(&format!(
        "<p class=\"disclaimer\">{}</p>\n",
        html_text(&report.disclaimer)
    ));
    s.push_str("</main>\n</body>\n</html>\n");
    s
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE: &str = "\
Kancil Preflight report generator

Usage:
  kancil-preflight-report <findings.json> [--out-dir DIR] [--md FILE] [--html FILE]

Options:
  --out-dir DIR   Write report.md and report.html into DIR (created if needed).
                  Default: current directory.
  --md FILE       Markdown output path (overrides --out-dir for Markdown).
  --html FILE     HTML output path (overrides --out-dir for HTML).
  -h, --help      Show this help.

Input is a findings JSON file; see generator/README.md for the format.
Invalid input exits non-zero with an explanation and writes nothing.";

struct Args {
    input: PathBuf,
    out_dir: Option<PathBuf>,
    md: Option<PathBuf>,
    html: Option<PathBuf>,
}

fn parse_args(argv: &[String]) -> Result<Option<Args>, String> {
    if argv.iter().any(|a| a == "-h" || a == "--help") {
        if argv.len() == 1 {
            return Ok(None);
        }
        return Err(format!("--help takes no other arguments\n\n{USAGE}"));
    }
    let mut input: Option<PathBuf> = None;
    let mut out_dir = None;
    let mut md = None;
    let mut html = None;
    let mut positional_only = false;
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        // Split --name=value; a bare --name takes the next argument.
        let (name, inline_value) = if !positional_only && arg.starts_with("--") {
            match arg.split_once('=') {
                Some((name, value)) => (name.to_string(), Some(value.to_string())),
                None => (arg.clone(), None),
            }
        } else {
            (arg.clone(), None)
        };
        if !positional_only && matches!(name.as_str(), "--out-dir" | "--md" | "--html") {
            let value = match inline_value {
                Some(value) if !value.is_empty() => value,
                Some(_) => return Err(format!("option {name} needs a non-empty value")),
                None => {
                    i += 1;
                    let value = argv
                        .get(i)
                        .cloned()
                        .ok_or_else(|| format!("option {name} needs a value"))?;
                    if value.starts_with("--") {
                        return Err(format!(
                            "option {name} needs a value; use {name}=VALUE for values starting with --"
                        ));
                    }
                    value
                }
            };
            let slot = match name.as_str() {
                "--out-dir" => &mut out_dir,
                "--md" => &mut md,
                _ => &mut html,
            };
            if slot.is_some() {
                return Err(format!("option {name} given more than once"));
            }
            *slot = Some(PathBuf::from(value));
        } else if !positional_only && arg.starts_with('-') && arg.len() > 1 {
            return Err(format!("unknown option \"{arg}\"\n\n{USAGE}"));
        } else {
            if input.is_some() {
                return Err(format!(
                    "unexpected extra argument \"{arg}\"; exactly one findings file is expected"
                ));
            }
            input = Some(PathBuf::from(arg));
        }
        i += 1;
    }
    let input = input.ok_or_else(|| format!("missing findings JSON file\n\n{USAGE}"))?;
    Ok(Some(Args {
        input,
        out_dir,
        md,
        html,
    }))
}

/// Lexically normalized absolute form, so `report.md`, `./report.md`, and
/// `sub/../report.md` compare equal even before the file exists. Existing
/// paths also compare by canonical form and by device+inode (hard links).
fn normalized_absolute(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        use std::path::Component;
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn same_path(a: &Path, b: &Path) -> bool {
    if normalized_absolute(a) == normalized_absolute(b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) if x == y => return true,
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (fs::metadata(a), fs::metadata(b)) {
            if x.dev() == y.dev() && x.ino() == y.ino() {
                return true;
            }
        }
    }
    // A not-yet-existing output under a symlinked directory can still land
    // on the input: compare canonical parent + file name.
    let via_parent = |path: &Path| -> Option<PathBuf> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = parent.unwrap_or_else(|| Path::new("."));
        let canonical_parent = fs::canonicalize(parent).ok()?;
        Some(canonical_parent.join(path.file_name()?))
    };
    match (via_parent(a), via_parent(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn prepare_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create directory {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

/// Write both reports or neither: stage both to temp files in their target
/// directories first (this is where permission/space errors surface), then
/// rename both into place.
fn write_both(md_path: &Path, markdown: &str, html_path: &Path, html: &str) -> Result<(), String> {
    // Preflight both targets before touching either: a directory (or other
    // non-file) as a target fails here, not after the first rename.
    for path in [md_path, html_path] {
        if let Ok(meta) = fs::metadata(path) {
            if !meta.is_file() {
                return Err(format!(
                    "{} exists and is not a regular file",
                    path.display()
                ));
            }
        }
    }
    prepare_parent(md_path)?;
    prepare_parent(html_path)?;
    // Stage with O_EXCL, an unpredictable name, and owner-only permissions:
    // reports are confidential client documents, and a planted symlink in
    // the output directory must not redirect the write.
    let stage = |path: &Path, content: &str| -> Result<PathBuf, String> {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "report".to_string());
        for attempt in 0..16u32 {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp = path.with_file_name(format!(
                ".{name}.tmp-{}-{nonce}-{attempt}",
                std::process::id()
            ));
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&tmp) {
                Ok(mut file) => {
                    use std::io::Write;
                    file.write_all(content.as_bytes())
                        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                    return Ok(tmp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("cannot write {}: {e}", path.display())),
            }
        }
        Err(format!(
            "cannot create a temporary file next to {}",
            path.display()
        ))
    };
    let md_tmp = stage(md_path, markdown)?;
    let html_tmp = match stage(html_path, html) {
        Ok(tmp) => tmp,
        Err(e) => {
            let _ = fs::remove_file(&md_tmp);
            return Err(e);
        }
    };
    // Back up existing reports so a failed second rename restores the pair.
    let backup = |path: &Path| -> Result<Option<PathBuf>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "report".to_string());
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let bak = path.with_file_name(format!(".{name}.bak-{}-{nonce}", std::process::id()));
        fs::rename(path, &bak).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(Some(bak))
    };
    let md_bak = match backup(md_path) {
        Ok(bak) => bak,
        Err(e) => {
            let _ = fs::remove_file(&md_tmp);
            let _ = fs::remove_file(&html_tmp);
            return Err(e);
        }
    };
    let html_bak = match backup(html_path) {
        Ok(bak) => bak,
        Err(e) => {
            if let Some(bak) = &md_bak {
                let _ = fs::rename(bak, md_path);
            }
            let _ = fs::remove_file(&md_tmp);
            let _ = fs::remove_file(&html_tmp);
            return Err(e);
        }
    };
    let rollback = |md_bak: &Option<PathBuf>, html_bak: &Option<PathBuf>| {
        let _ = fs::remove_file(md_path);
        let _ = fs::remove_file(html_path);
        if let Some(bak) = md_bak {
            let _ = fs::rename(bak, md_path);
        }
        if let Some(bak) = html_bak {
            let _ = fs::rename(bak, html_path);
        }
    };
    if let Err(e) = fs::rename(&md_tmp, md_path) {
        let _ = fs::remove_file(&md_tmp);
        let _ = fs::remove_file(&html_tmp);
        rollback(&md_bak, &html_bak);
        return Err(format!("cannot write {}: {e}", md_path.display()));
    }
    if let Err(e) = fs::rename(&html_tmp, html_path) {
        let _ = fs::remove_file(&html_tmp);
        rollback(&md_bak, &html_bak);
        return Err(format!("cannot write {}: {e}", html_path.display()));
    }
    if let Some(bak) = md_bak {
        let _ = fs::remove_file(bak);
    }
    if let Some(bak) = html_bak {
        let _ = fs::remove_file(bak);
    }
    Ok(())
}

fn run(argv: &[String]) -> Result<Vec<PathBuf>, String> {
    let args = match parse_args(argv)? {
        Some(args) => args,
        None => {
            println!("{USAGE}");
            return Ok(Vec::new());
        }
    };

    let metadata = fs::metadata(&args.input)
        .map_err(|e| format!("cannot read {}: {e}", args.input.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", args.input.display()));
    }
    if metadata.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "{} is {} bytes; the limit is {MAX_INPUT_BYTES} bytes",
            args.input.display(),
            metadata.len()
        ));
    }
    let raw = {
        use std::io::Read;
        let file = fs::File::open(&args.input)
            .map_err(|e| format!("cannot read {}: {e}", args.input.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {}: {e}", args.input.display()))?;
        if bytes.len() as u64 > MAX_INPUT_BYTES {
            return Err(format!(
                "{} exceeds the {MAX_INPUT_BYTES}-byte limit",
                args.input.display()
            ));
        }
        String::from_utf8(bytes)
            .map_err(|_| format!("cannot read {} as UTF-8 text", args.input.display()))?
    };
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let json = parse_json(raw).map_err(|e| format!("{}: {e}", args.input.display()))?;
    let report = validate(&json).map_err(|e| format!("{}: {e}", args.input.display()))?;

    let base = args.out_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let md_path = args.md.clone().unwrap_or_else(|| base.join("report.md"));
    let html_path = args
        .html
        .clone()
        .unwrap_or_else(|| base.join("report.html"));

    if same_path(&md_path, &html_path) {
        return Err("Markdown and HTML output paths must differ".to_string());
    }
    if same_path(&md_path, &args.input) || same_path(&html_path, &args.input) {
        return Err("output path must not overwrite the findings input file".to_string());
    }

    // Render both before writing either, so a failure never leaves half a report.
    let markdown = render_markdown(&report);
    let html = render_html(&report);
    write_both(&md_path, &markdown, &html_path, &html)?;
    Ok(vec![md_path, html_path])
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = Vec::new();
    for arg in env::args_os().skip(1) {
        match arg.into_string() {
            Ok(text) => argv.push(text),
            Err(_) => {
                eprintln!("error: arguments must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    match run(&argv) {
        Ok(paths) => {
            for path in paths {
                println!("wrote {}", path.display());
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod report_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_report_json() -> &'static str {
        r#"{
          "app_name": "Example App",
          "environment": "staging", "build": "abc1234",
          "date": "2026-12-24",
          "scope": [{"area": "Auth", "status": "tested", "note": "Two accounts."}],
          "status": "Ready after fixes",
          "summary": "One blocker, fixable before launch.",
          "top_risks": ["Tenant data is readable across accounts."],
          "findings": [
            {
              "id": "F-01",
              "severity": "P0",
              "title": "Orders readable by any signed-in user",
              "evidence": "Second test account listed first account's orders.",
              "impact": "Customer names and totals leak.",
              "fix": "Scope the policy to the owning tenant.",
              "status": "fixed-retest-passed"
            }
          ],
          "before_after": [{"finding": "F-01", "before": "Cross-tenant orders listed.", "after": "Zero rows for the other tenant."}],
          "launch_order": ["Apply the policy fix.", "Retest, then launch."],
          "retest": {"audited_build": "abc0000", "scope": "F-01 cross-tenant reads.", "result": "Blocked after fix.", "build": "abc1234", "environment": "staging", "date": "2026-12-24"}
        }"#
    }

    #[test]
    fn parses_and_validates_minimal_report() {
        let json = parse_json(minimal_report_json()).expect("valid JSON");
        let report = validate(&json).expect("valid report");
        assert_eq!(report.verdict, Verdict::ReadyAfterFixes);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].status_label, "Fixed — retest passed");
        assert!(!report.sample);
    }

    #[test]
    fn html_escaping_neutralizes_markup() {
        let hostile = r#"<script>alert("x")</script> & 'quotes'"#;
        let escaped = html_escape(hostile);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;quotes&#39;"
        );
        assert!(!escaped.contains("<script>"));
    }

    #[test]
    fn rendered_html_contains_no_unescaped_client_markup() {
        let mut text = minimal_report_json().to_string();
        text = text.replace(
            "One blocker, fixable before launch.",
            "<img src=x onerror=alert(1)>",
        );
        let report = validate(&parse_json(&text).unwrap()).unwrap();
        let html = render_html(&report);
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains("<img src=x"));
        // Standalone: inline CSS only, no external assets.
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn markdown_table_cells_escape_pipes_and_html() {
        assert_eq!(md_cell("a | b <b>\nc"), "a \\| b &lt;b&gt; c");
        let report = validate(&parse_json(minimal_report_json()).unwrap()).unwrap();
        let md = render_markdown(&report);
        assert!(md.contains("**Ready after fixes**"));
        assert!(md.contains("| F-01 | P0 |"));
    }

    #[test]
    fn json_string_escapes_and_unicode() {
        let json = parse_json(r#"{"a": "line\nbreak \"quoted\" é 😀"}"#).unwrap();
        assert_eq!(
            json.get("a").and_then(Json::as_str),
            Some("line\nbreak \"quoted\" é 😀")
        );
    }

    #[test]
    fn invalid_json_fails() {
        for bad in [
            "",
            "{",
            "{\"a\": 1,}", // trailing comma
            "{\"a\": \"unterminated}",
            "{\"a\": 1} garbage", // trailing content
            "{'a': 1}",           // single quotes
            "{\"a\": 01}",        // leading zero then digit ends number, breaks object
            "{\"a\": tru}",
            "[1, 2",
            "{\"a\": \"bad \\x escape\"}",
            "{\"a\": 1, \"a\": 2}", // duplicate key
        ] {
            assert!(parse_json(bad).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn validation_fails_closed_on_bad_schema() {
        let cases: Vec<String> = vec![
            // Unknown top-level field (typo guard).
            minimal_report_json().replace("\"summary\"", "\"summery\""),
            // Bad verdict.
            minimal_report_json().replace("Ready after fixes", "Probably fine"),
            // Bad severity.
            minimal_report_json().replace("\"P0\"", "\"critical\""),
            // Bad finding status.
            minimal_report_json().replace("fixed-retest-passed", "done"),
            // Missing evidence.
            minimal_report_json().replace(
                "\"evidence\": \"Second test account listed first account's orders.\",",
                "",
            ),
            // Empty summary.
            minimal_report_json().replace("One blocker, fixable before launch.", "  "),
            // More than three top risks.
            minimal_report_json().replace(
                "[\"Tenant data is readable across accounts.\"]",
                "[\"a\", \"b\", \"c\", \"d\"]",
            ),
            // Wrong type for findings.
            minimal_report_json().replace("\"findings\": [", "\"findings\": {\"x\": ["),
        ];
        for (i, case) in cases.iter().enumerate() {
            let parsed = parse_json(case);
            let rejected = match parsed {
                Ok(json) => validate(&json).is_err(),
                Err(_) => true,
            };
            assert!(rejected, "case {i} should be rejected");
        }
    }

    #[test]
    fn duplicate_finding_ids_and_dangling_before_after_rejected() {
        let dup = minimal_report_json().replace("\"F-01\", \"before\"", "\"F-99\", \"before\"");
        let json = parse_json(&dup).unwrap();
        assert!(validate(&json).is_err());

        // Duplicate finding id.
        let doc = r#"{
          "app_name": "A", "environment": "staging", "build": "b1", "date": "2026-12-24", "scope": [{"area": "Auth", "status": "tested", "note": "n"}],
          "status": "Hold", "summary": "s", "top_risks": [],
          "findings": [
            {"id":"F-01","severity":"P1","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"},
            {"id":"F-01","severity":"P2","title":"t","evidence":"e","impact":"i","fix":"f","status":"open"}
          ],
          "launch_order": ["Fix first."],
          "retest": {"scope": "none yet", "result": "not run"}
        }"#;
        assert!(validate(&parse_json(doc).unwrap()).is_err());
    }

    #[test]
    fn sample_flag_renders_fictional_notice() {
        let text = minimal_report_json().replace(
            "\"app_name\": \"Example App\",",
            "\"app_name\": \"Example App\", \"sample\": true,",
        );
        let report = validate(&parse_json(&text).unwrap()).unwrap();
        assert!(render_markdown(&report).contains("fictional"));
        assert!(render_html(&report).contains("fictional"));
    }

    #[test]
    fn empty_findings_render_cleanly() {
        let doc = r#"{
          "app_name": "A", "environment": "staging", "build": "b1", "date": "2026-12-24", "scope": [{"area": "Auth", "status": "tested", "note": "n"}],
          "status": "Ready", "summary": "Clean in checked scope.", "top_risks": [],
          "findings": [],
          "launch_order": ["Launch."],
          "retest": {"scope": "Nothing to retest.", "result": "Not applicable."}
        }"#;
        let report = validate(&parse_json(doc).unwrap()).unwrap();
        assert!(render_markdown(&report).contains("No findings recorded"));
        assert!(render_html(&report).contains("No findings recorded"));
    }

    #[test]
    fn args_reject_unknown_options_and_missing_input() {
        assert!(parse_args(&["--nope".to_string()]).is_err());
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["a.json".to_string(), "b.json".to_string()]).is_err());
        assert!(parse_args(&["--md".to_string()]).is_err());
        let ok = parse_args(&[
            "in.json".to_string(),
            "--out-dir".to_string(),
            "out".to_string(),
        ])
        .unwrap()
        .expect("args");
        assert_eq!(ok.input, PathBuf::from("in.json"));
        assert_eq!(ok.out_dir, Some(PathBuf::from("out")));
    }
}
