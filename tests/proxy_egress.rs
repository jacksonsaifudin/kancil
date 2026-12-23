//! Tests for opt-in HTTP proxy egress.

use kancil::{
    call_agent_messages_with_config, configured_secrets, provider_check, proxy_status_line,
    redact_configured_secrets, resolve_proxy_from, run_jobs, validate_endpoint,
    validate_endpoint_with_config, ChatMessage, Config, Job, ProviderError, ProxyDecision,
    RunOptions,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PROXY_USER: &str = "proxyuser";
const PROXY_PASS: &str = "p@ss:word";
const PROXY_PASS_ENCODED: &str = "p%40ss%3Aword";
const PROXY_BASIC_B64: &str = "cHJveHl1c2VyOnBAc3M6d29yZA=="; // proxyuser:p@ss:word
const API_KEY: &str = "test-api-key-123456";

fn cfg(team_extra: &str, base_url: &str, agent_extra: &str, key_env: &str) -> Config {
    std::env::set_var(key_env, API_KEY);
    Config::parse(&format!(
        "[team]\nname = \"r13\"\noperators = [\"alice\"]\nworkspace = \"workspace\"\n\
         max_total_tokens = 10000000\n{team_extra}\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\nmodel = \"m\"\n\
         base_url = \"{base_url}\"\napi_key_env = \"{key_env}\"\n\
         max_tokens_per_task = 100\n{agent_extra}\n"
    ))
    .expect("config parses")
}

fn cfg_result(team_extra: &str) -> Result<Config, String> {
    Config::parse(&format!(
        "[team]\nname = \"r13\"\noperators = [\"alice\"]\nworkspace = \"workspace\"\n\
         max_total_tokens = 10000000\n{team_extra}\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\nmodel = \"m\"\n\
         base_url = \"https://api.example.com/v1\"\napi_key_env = \"KANCIL_R13_KEY_CFG\"\n\
         max_tokens_per_task = 100\n"
    ))
}

fn call(config: &Config) -> Result<kancil::Reply, ProviderError> {
    call_agent_messages_with_config(
        config,
        &config.agents[0],
        &[ChatMessage::new("user", "hi")],
        10,
        Duration::from_secs(5),
        None,
    )
}

fn assert_no_proxy_secret(text: &str, context: &str) {
    for secret in [
        PROXY_PASS,
        PROXY_PASS_ENCODED,
        PROXY_BASIC_B64,
        PROXY_USER,
        API_KEY,
    ] {
        assert!(
            !text.contains(secret),
            "{context} leaked {secret:?}: {text}"
        );
    }
}

// ------------------------------------------------------------ fake servers

type Handler = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

struct FakeServer {
    port: u16,
    captured: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

impl FakeServer {
    fn requests(&self) -> Vec<String> {
        self.captured.lock().unwrap().clone()
    }
    fn count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn read_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&buf).to_string();
        if let Some(head_end) = text.find("\r\n\r\n") {
            let content_length: usize = text[..head_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("content-length") {
                        value.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if buf.len() >= head_end + 4 + content_length {
                break;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn serve(handler: Handler) -> FakeServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let captured_thread = captured.clone();
    let stop_thread = stop.clone();
    std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let request = read_request(&mut stream);
                    captured_thread.lock().unwrap().push(request.clone());
                    let response = handler(&request);
                    let _ = stream.write_all(&response);
                    let _ = stream.flush();
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    FakeServer {
        port,
        captured,
        stop,
    }
}

fn http_response(status: &str, extra_headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn completion_body(content: &str) -> String {
    serde_json::json!({
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
    })
    .to_string()
}

/// Origin server: /models -> 200, /redir -> 302 with a valid
/// completion body, anything else -> completion with `content`.
fn origin(content: &'static str) -> FakeServer {
    serve(Arc::new(move |request: &str| {
        let first = request.lines().next().unwrap_or("");
        if first.contains("/models") {
            http_response("200 OK", "", "{\"data\":[]}")
        } else if first.contains("/redir") {
            http_response(
                "302 Found",
                "Location: http://169.254.169.254/latest/meta-data/\r\n",
                &completion_body("redirected"),
            )
        } else {
            http_response("200 OK", "", &completion_body(content))
        }
    }))
}

/// Relaying fake proxy for plain-http: parses the absolute-URI
/// request line, forwards origin-form to the origin, relays the
/// response bytes back.
fn relay_proxy() -> FakeServer {
    serve(Arc::new(|request: &str| {
        let first = request.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let uri = parts.next().unwrap_or("");
        let rest = uri.strip_prefix("http://").unwrap_or(uri);
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a.to_string(), format!("/{p}")),
            None => (rest.to_string(), "/".to_string()),
        };
        let head_body: Vec<&str> = request.splitn(2, "\r\n\r\n").collect();
        let headers: Vec<&str> = head_body[0]
            .lines()
            .skip(1)
            .filter(|line| !line.to_ascii_lowercase().starts_with("proxy-"))
            .collect();
        let forwarded = format!(
            "{method} {path} HTTP/1.1\r\n{}\r\n\r\n{}",
            headers.join("\r\n"),
            head_body.get(1).copied().unwrap_or("")
        );
        let mut origin_stream = match TcpStream::connect(&authority) {
            Ok(s) => s,
            Err(_) => return http_response("502 Bad Gateway", "", "connect failed"),
        };
        let _ = origin_stream.set_read_timeout(Some(Duration::from_secs(5)));
        if origin_stream.write_all(forwarded.as_bytes()).is_err() {
            return http_response("502 Bad Gateway", "", "write failed");
        }
        let mut response = Vec::new();
        let _ = origin_stream.read_to_end(&mut response);
        response
    }))
}

fn proxy_env_value(port: u16) -> String {
    format!("http://{PROXY_USER}:{PROXY_PASS_ENCODED}@127.0.0.1:{port}")
}

// ------------------------------------------------------------ config

#[test]
fn r13_config_proxy_valid_and_invalid() {
    assert!(cfg_result("proxy_url = \"http://proxy.example.com:3128\"").is_ok());
    assert!(cfg_result("proxy_url = \"http://127.0.0.1:3128/\"").is_ok());
    assert!(cfg_result("proxy_url_env = \"KANCIL_R13_PROXY\"").is_ok());
    assert!(cfg_result("use_env_proxy = true").is_ok());
    assert!(cfg_result("use_env_proxy = false\nproxy_url = \"http://p.example.com:3128\"").is_ok());

    // Credentials in TOML: refused, and the error must not echo them.
    let err = cfg_result(&format!(
        "proxy_url = \"http://{PROXY_USER}:{PROXY_PASS_ENCODED}@proxy.example.com:3128\""
    ))
    .expect_err("userinfo in TOML refused");
    assert!(err.contains("proxy_url_env"), "{err}");
    assert_no_proxy_secret(&err, "config error");

    // https proxy (TLS to proxy) refused explicitly, never downgraded.
    let err = cfg_result("proxy_url = \"https://proxy.example.com:3128\"")
        .expect_err("https proxy refused");
    assert!(
        err.contains("not supported") && err.contains("downgrading"),
        "{err}"
    );

    // SOCKS refused explicitly.
    let err = cfg_result("proxy_url = \"socks5://proxy.example.com:1080\"")
        .expect_err("socks proxy refused");
    assert!(err.contains("SOCKS"), "{err}");

    // Explicit port required; no path/query/fragment; scheme required in TOML.
    for bad in [
        "proxy_url = \"http://proxy.example.com\"",
        "proxy_url = \"http://proxy.example.com:3128/path\"",
        "proxy_url = \"http://proxy.example.com:3128?x=1\"",
        "proxy_url = \"http://proxy.example.com:3128#frag\"",
        "proxy_url = \"proxy.example.com:3128\"",
        "proxy_url = \"http://proxy.example.com:0\"",
        "proxy_url = \"http://[::1]:3128\"",
        "proxy_url = \"http://999.1.1.1:3128\"",
    ] {
        assert!(cfg_result(bad).is_err(), "must refuse: {bad}");
    }

    // Conflicting sources refused.
    for conflict in [
        "proxy_url = \"http://p.example.com:3128\"\nproxy_url_env = \"X_PROXY\"",
        "proxy_url = \"http://p.example.com:3128\"\nuse_env_proxy = true",
        "proxy_url_env = \"X_PROXY\"\nuse_env_proxy = true",
    ] {
        let err = cfg_result(conflict).expect_err("conflict refused");
        assert!(err.contains("at most one"), "{err}");
    }

    // proxy_url_env must name a variable.
    assert!(cfg_result("proxy_url_env = \"not a var!\"").is_err());
    assert!(cfg_result("proxy_url_env = \"9BAD\"").is_err());
}

// ------------------------------------------------------------ resolution

fn resolve_with(
    config: &Config,
    base_url: &str,
    pairs: &[(&str, &str)],
) -> Result<ProxyDecision, String> {
    let mut agent = config.agents[0].clone();
    agent.base_url = Some(base_url.to_string());
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    resolve_proxy_from(config, &agent, &move |name| map.get(name).cloned())
}

#[test]
fn r13_env_precedence_no_proxy_and_ambient_ignored() {
    let env_cfg = cfg_result("use_env_proxy = true").unwrap();

    // https target: HTTPS_PROXY beats ALL_PROXY; lowercase is next.
    let d = resolve_with(
        &env_cfg,
        "https://api.example.com/v1",
        &[
            ("HTTPS_PROXY", "http://upper.example.com:3128"),
            ("https_proxy", "http://lower.example.com:3128"),
            ("ALL_PROXY", "http://all.example.com:3128"),
        ],
    )
    .unwrap();
    assert!(
        d.display_line().contains("upper.example.com:3128"),
        "{}",
        d.display_line()
    );
    assert!(
        d.display_line().contains("env HTTPS_PROXY"),
        "{}",
        d.display_line()
    );

    let d = resolve_with(
        &env_cfg,
        "https://api.example.com/v1",
        &[
            ("https_proxy", "http://lower.example.com:3128"),
            ("ALL_PROXY", "http://all.example.com:3128"),
        ],
    )
    .unwrap();
    assert!(d.display_line().contains("lower.example.com:3128"));

    // http target: HTTP_PROXY family, then ALL_PROXY fallback.
    let d = resolve_with(
        &env_cfg,
        "http://api.example.com/v1",
        &[("ALL_PROXY", "http://all.example.com:3128")],
    )
    .unwrap();
    assert!(d.display_line().contains("all.example.com:3128"));

    // Empty values are unset, not a broken proxy.
    let d = resolve_with(
        &env_cfg,
        "https://api.example.com/v1",
        &[
            ("HTTPS_PROXY", "  "),
            ("ALL_PROXY", "http://all.example.com:3128"),
        ],
    )
    .unwrap();
    assert!(d.display_line().contains("all.example.com:3128"));

    // use_env_proxy with nothing set: direct, and says so.
    let d = resolve_with(&env_cfg, "https://api.example.com/v1", &[]).unwrap();
    assert!(!d.is_proxied());
    assert!(d.display_line().contains("no proxy environment variable"));

    // A selected-but-invalid proxy is an error, never a fallback to
    // the next variable or to direct; the value is not echoed.
    let err = resolve_with(
        &env_cfg,
        "https://api.example.com/v1",
        &[
            (
                "HTTPS_PROXY",
                &format!("https://{PROXY_USER}:{PROXY_PASS_ENCODED}@p.example.com:3128"),
            ),
            ("ALL_PROXY", "http://all.example.com:3128"),
        ],
    )
    .expect_err("https proxy env refused");
    assert_no_proxy_secret(&err, "env proxy error");

    // NO_PROXY: exact, suffix, leading dot, port, star, IP, CIDR.
    let proxy = ("HTTPS_PROXY", "http://p.example.com:3128");
    for (no_proxy, target, bypass) in [
        ("api.example.com", "https://api.example.com/v1", true),
        ("example.com", "https://api.example.com/v1", true),
        (".example.com", "https://api.example.com/v1", true),
        ("example.com", "https://notexample.com/v1", false),
        ("api.example.com:443", "https://api.example.com/v1", true),
        ("api.example.com:8443", "https://api.example.com/v1", false),
        (
            "api.example.com:8443",
            "https://api.example.com:8443/v1",
            true,
        ),
        ("*", "https://api.example.com/v1", true),
        (
            "other.example.com, api.example.com",
            "https://api.example.com/v1",
            true,
        ),
        ("8.8.8.8", "https://8.8.8.8/v1", true),
        ("8.8.8.0/24", "https://8.8.8.8/v1", true),
        ("8.8.9.0/24", "https://8.8.8.8/v1", false),
    ] {
        let d = resolve_with(&env_cfg, target, &[proxy, ("NO_PROXY", no_proxy)]).unwrap();
        assert_eq!(
            !d.is_proxied(),
            bypass,
            "NO_PROXY={no_proxy} target={target}: {}",
            d.display_line()
        );
    }
    // Invalid NO_PROXY entry: fail closed.
    assert!(resolve_with(
        &env_cfg,
        "https://api.example.com/v1",
        &[proxy, ("NO_PROXY", "http://api.example.com")]
    )
    .is_err());

    // No proxy configured: ambient env is not even consulted.
    let plain = cfg_result("").unwrap();
    let d = resolve_with(
        &plain,
        "https://api.example.com/v1",
        &[("HTTPS_PROXY", "http://ambient.example.com:3128")],
    )
    .unwrap();
    assert!(!d.is_proxied());
    assert!(d
        .display_line()
        .contains("ambient proxy environment ignored"));

    // proxy_url_env: missing variable refuses (no direct fallback);
    // schemeless value with credentials is accepted, display is clean.
    let named = cfg_result("proxy_url_env = \"KANCIL_R13_NAMED_PROXY\"").unwrap();
    let err = resolve_with(&named, "https://api.example.com/v1", &[])
        .expect_err("missing proxy env refused");
    assert!(err.contains("KANCIL_R13_NAMED_PROXY"), "{err}");
    let d = resolve_with(
        &named,
        "https://api.example.com/v1",
        &[(
            "KANCIL_R13_NAMED_PROXY",
            &format!("{PROXY_USER}:{PROXY_PASS_ENCODED}@proxy.example.com:3128"),
        )],
    )
    .unwrap();
    assert!(d.display_line().contains("proxy.example.com:3128"));
    assert_no_proxy_secret(&d.display_line(), "decision display");
    assert_no_proxy_secret(&format!("{d:?}"), "decision debug");
}

// ------------------------------------------------------------ target policy

#[test]
fn r13_target_policy_via_proxy() {
    let config = cfg(
        "proxy_url = \"http://127.0.0.1:9\"",
        "https://api.example.com/v1",
        "",
        "KANCIL_R13_KEY_POLICY",
    );
    // Public FQDN via a private proxy host: allowed (proxy host may
    // be loopback; target DNS belongs to the proxy).
    let plan = validate_endpoint_with_config(&config, &config.agents[0]).unwrap();
    assert!(plan.is_proxied());
    assert!(plan.display_line().contains("127.0.0.1:9"));

    for bad in [
        "https://169.254.169.254/latest",
        "https://198.18.0.5/v1",
        "https://127.0.0.1/v1",
        "https://10.0.0.5/v1",
        "https://[::1]/v1",
        "https://localhost/v1",
        "https://foo.localhost/v1",
        "https://printer.local/v1",
        "https://svc.internal/v1",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://metadata/v1",
        "https://intranet/v1",
        "https://my_host.example.com/v1",
        "https://2130706433/v1",
        "https://0x7f000001/v1",
        "https://0177.0.0.1/v1",
        "https://127.1/v1",
        "https://127.0.0.1./v1", // trailing dot must not disguise loopback
        "https://169.254.169.254./latest",
        "https://2130706433./v1",
        "https://localhost./v1",
        "http://api.example.com/v1", // plain http still needs the opt-in
    ] {
        let mut agent = config.agents[0].clone();
        agent.base_url = Some(bad.to_string());
        assert!(
            validate_endpoint_with_config(&config, &agent).is_err(),
            "must refuse via proxy: {bad}"
        );
    }

    // The explicit local-inference opt-in re-opens local targets.
    let mut agent = config.agents[0].clone();
    agent.allow_private_endpoint = true;
    agent.base_url = Some("https://localhost:8443/v1".to_string());
    assert!(validate_endpoint_with_config(&config, &agent).is_ok());
    agent.base_url = Some("http://127.0.0.1:8080/v1".to_string());
    assert!(validate_endpoint_with_config(&config, &agent).is_ok());

    // Direct behaviour unchanged: fake-IP / private answers refused.
    let mut direct_agent = config.agents[0].clone();
    direct_agent.base_url = Some("https://198.18.0.5/v1".to_string());
    assert!(validate_endpoint(&direct_agent).is_err());
    direct_agent.base_url = Some("https://127.0.0.1/v1".to_string());
    assert!(validate_endpoint(&direct_agent).is_err());
}

// ------------------------------------------------------------ CONNECT

#[test]
fn r13_connect_407_and_502_are_retryable_and_redacted() {
    for (status, headers) in [
        (
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"p\"\r\n",
        ),
        ("502 Bad Gateway", ""),
    ] {
        let echo = format!(
            "denied for {PROXY_USER} pw={PROXY_PASS} enc={PROXY_PASS_ENCODED} basic={PROXY_BASIC_B64}"
        );
        let proxy = serve(Arc::new(move |_request: &str| {
            http_response(status, headers, &echo)
        }));
        let env_name = if status.starts_with("407") {
            "KANCIL_R13_PROXY_407"
        } else {
            "KANCIL_R13_PROXY_502"
        };
        std::env::set_var(env_name, proxy_env_value(proxy.port));
        let config = cfg(
            &format!("proxy_url_env = \"{env_name}\""),
            "https://api.example.test:8443/v1",
            "",
            "KANCIL_R13_KEY_CONNECT",
        );
        let err = call(&config).expect_err("proxy refusal must fail");
        assert!(
            matches!(err, ProviderError::Retryable(_, _)),
            "{status} must be pre-send retryable, got: {}",
            err.message()
        );
        assert_no_proxy_secret(err.message(), "CONNECT refusal error");

        let requests = proxy.requests();
        assert_eq!(
            requests.len(),
            1,
            "exactly one CONNECT attempt, err: {}",
            err.message()
        );
        let first = requests[0].lines().next().unwrap_or("");
        assert_eq!(
            first, "CONNECT api.example.test:8443 HTTP/1.1",
            "CONNECT must name exactly the base_url host:port"
        );
        let lower = requests[0].to_ascii_lowercase();
        assert!(
            lower.contains(&format!(
                "proxy-authorization: basic {}",
                PROXY_BASIC_B64.to_ascii_lowercase()
            )),
            "Proxy-Authorization with decoded credentials expected: {}",
            requests[0]
        );
        // No provider bytes (no API key, no request body) on CONNECT.
        assert!(!requests[0].contains(API_KEY));
        assert!(!requests[0].contains("chat/completions"));
    }
}

// ------------------------------------------------------------ plain http

#[test]
fn r13_plain_http_via_proxy_end_to_end_and_redirect_refused() {
    let origin_server = origin("proxied hello");
    let proxy = relay_proxy();
    let config = cfg(
        &format!("proxy_url = \"http://127.0.0.1:{}\"", proxy.port),
        &format!("http://127.0.0.1:{}/v1", origin_server.port),
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_PLAIN",
    );
    let reply = call(&config).expect("completion through proxy");
    assert_eq!(reply.content, "proxied hello");
    assert_eq!(reply.total_tokens, 5);

    let proxy_requests = proxy.requests();
    assert_eq!(proxy_requests.len(), 1);
    let first = proxy_requests[0].lines().next().unwrap_or("");
    assert_eq!(
        first,
        format!(
            "POST http://127.0.0.1:{}/v1/chat/completions HTTP/1.1",
            origin_server.port
        ),
        "plain-http proxy request must use absolute-URI form"
    );
    let origin_requests = origin_server.requests();
    assert_eq!(origin_requests.len(), 1);
    assert!(origin_requests[0].contains(&format!("Authorization: Bearer {API_KEY}")));

    // Redirect through the proxy is never followed, even carrying a
    // valid completion body and pointing at a metadata address.
    let config = cfg(
        &format!("proxy_url = \"http://127.0.0.1:{}\"", proxy.port),
        &format!("http://127.0.0.1:{}/redir/v1", origin_server.port),
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_PLAIN",
    );
    let err = call(&config).expect_err("302 must not succeed");
    assert!(
        matches!(err, ProviderError::Unknown(_)),
        "302 is unknown, got: {}",
        err.message()
    );
    assert_eq!(proxy.count(), 2, "redirect target must never be requested");
    assert_eq!(origin_server.count(), 2);
}

#[test]
fn r13_plain_http_proxy_407_unknown_redacted() {
    let echo = format!("auth required {PROXY_USER} {PROXY_PASS} {PROXY_BASIC_B64}");
    let proxy = serve(Arc::new(move |_request: &str| {
        http_response(
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"p\"\r\n",
            &echo,
        )
    }));
    std::env::set_var("KANCIL_R13_PROXY_PLAIN407", proxy_env_value(proxy.port));
    let config = cfg(
        "proxy_url_env = \"KANCIL_R13_PROXY_PLAIN407\"",
        "http://127.0.0.1:18080/v1",
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_PLAIN407",
    );
    let err = call(&config).expect_err("407 must fail");
    // NOT retryable: the absolute-URI request was already sent to
    // the proxy, which could have forwarded it before answering
    // 407 (and a provider could spoof Proxy-Authenticate). Only a
    // CONNECT refusal provably precedes provider bytes.
    assert!(
        matches!(err, ProviderError::Unknown(_)),
        "plain-http proxy 407 is unknown, got: {}",
        err.message()
    );
    assert_no_proxy_secret(err.message(), "plain-http 407 error");
    // Documented ureq limitation, locked in: proxy credentials are
    // sent only on CONNECT (https targets), not on plain-http
    // absolute-URI requests.
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1);
    assert!(
        !requests[0]
            .to_ascii_lowercase()
            .contains("proxy-authorization"),
        "plain-http request unexpectedly carried proxy credentials"
    );
}

#[test]
fn r13_echoed_proxy_secret_in_content_and_tool_call() {
    // Content echo: redacted, call still settles.
    let content: &'static str =
        Box::leak(format!("leak {PROXY_PASS} and {PROXY_BASIC_B64} done").into_boxed_str());
    let origin_server = origin(content);
    let proxy = relay_proxy();
    std::env::set_var("KANCIL_R13_PROXY_ECHO", proxy_env_value(proxy.port));
    let config = cfg(
        "proxy_url_env = \"KANCIL_R13_PROXY_ECHO\"",
        &format!("http://127.0.0.1:{}/v1", origin_server.port),
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_ECHO",
    );
    let reply = call(&config).expect("completion succeeds");
    assert_no_proxy_secret(&reply.content, "completion content");
    assert!(reply.content.contains("[redacted]"));

    // Tool-call echo: refused as unknown, never executed altered.
    let tool_body = serde_json::json!({
        "choices": [{"message": {"content": "", "tool_calls": [{
            "id": "call-1",
            "function": {"name": "file_write",
                         "arguments": format!("{{\"path\":\"x.txt\",\"content\":\"{PROXY_PASS}\"}}")}
        }]}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
    })
    .to_string();
    let tool_origin = serve(Arc::new(move |_request: &str| {
        http_response("200 OK", "", &tool_body)
    }));
    let config = cfg(
        "proxy_url_env = \"KANCIL_R13_PROXY_ECHO\"",
        &format!("http://127.0.0.1:{}/v1", tool_origin.port),
        "allow_private_endpoint = true\ntools = [\"file_write\"]",
        "KANCIL_R13_KEY_ECHO",
    );
    // Point the proxy env at a fresh relay for this origin.
    let proxy2 = relay_proxy();
    std::env::set_var("KANCIL_R13_PROXY_ECHO", proxy_env_value(proxy2.port));
    let err = call(&config).expect_err("tool call echoing proxy secret refused");
    assert!(
        matches!(err, ProviderError::Unknown(_)),
        "{}",
        err.message()
    );
    assert_no_proxy_secret(err.message(), "tool-call refusal");
}

// ------------------------------------------------------------ operator surfaces

#[test]
fn r13_provider_check_and_status_show_proxy_without_secrets() {
    // Plain-http probe through a relaying proxy.
    let origin_server = origin("unused");
    let proxy = relay_proxy();
    let config = cfg(
        &format!("proxy_url = \"http://127.0.0.1:{}\"", proxy.port),
        &format!("http://127.0.0.1:{}/v1", origin_server.port),
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_CHECK",
    );
    let lines = provider_check(&config, &config.agents[0]).join("\n");
    assert!(
        lines.contains(&format!(
            "egress: via HTTP proxy 127.0.0.1:{} (source: team.proxy_url)",
            proxy.port
        )),
        "{lines}"
    );
    assert!(lines.contains("GET /models -> HTTP 200"), "{lines}");
    let status = proxy_status_line(&config).expect("proxy status line");
    assert!(
        status.contains(&format!("127.0.0.1:{}", proxy.port)),
        "{status}"
    );

    // HTTPS probe refused by the proxy: egress shown, secret absent.
    let refusing = serve(Arc::new(|_request: &str| {
        http_response(
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"p\"\r\n",
            "denied",
        )
    }));
    std::env::set_var("KANCIL_R13_PROXY_CHECK", proxy_env_value(refusing.port));
    let config = cfg(
        "proxy_url_env = \"KANCIL_R13_PROXY_CHECK\"",
        "https://api.example.test/v1",
        "",
        "KANCIL_R13_KEY_CHECK",
    );
    let lines = provider_check(&config, &config.agents[0]).join("\n");
    assert!(
        lines.contains(&format!(
            "egress: via HTTP proxy 127.0.0.1:{} (source: env KANCIL_R13_PROXY_CHECK",
            refusing.port
        )),
        "{lines}"
    );
    assert!(lines.contains("FAIL"), "{lines}");
    assert_no_proxy_secret(&lines, "provider_check lines");
    let status = proxy_status_line(&config).expect("proxy status line");
    assert!(status.contains("KANCIL_R13_PROXY_CHECK"), "{status}");
    assert_no_proxy_secret(&status, "status line");
}

#[test]
fn r13_configured_secrets_include_proxy_forms() {
    std::env::set_var(
        "KANCIL_R13_PROXY_SECRETS",
        format!("http://{PROXY_USER}:{PROXY_PASS_ENCODED}@proxy.example.com:3128"),
    );
    let config = cfg(
        "proxy_url_env = \"KANCIL_R13_PROXY_SECRETS\"",
        "https://api.example.com/v1",
        "",
        "KANCIL_R13_KEY_SECRETS",
    );
    let secrets = configured_secrets(&config, None);
    assert!(secrets.iter().any(|s| s == PROXY_PASS), "{secrets:?}");
    assert!(secrets.iter().any(|s| s == PROXY_BASIC_B64), "{secrets:?}");
    let text = format!(
        "a {PROXY_PASS} b {PROXY_PASS_ENCODED} c {PROXY_BASIC_B64} d {PROXY_USER}:{PROXY_PASS} e"
    );
    let redacted = redact_configured_secrets(&config, None, &text);
    assert_no_proxy_secret(&redacted, "redact_configured_secrets");
}

// ------------------------------------------------------------ real environment

static ENV_LOCK: Mutex<()> = Mutex::new(());
const PROXY_ENV_VARS: [&str; 8] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn clear_all() -> EnvGuard {
        let saved = PROXY_ENV_VARS
            .iter()
            .map(|name| (*name, std::env::var(name).ok()))
            .collect();
        for name in PROXY_ENV_VARS {
            std::env::remove_var(name);
        }
        EnvGuard { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, value) in &self.saved {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }
}

#[test]
fn r13_ambient_proxy_env_ignored_without_opt_in() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = EnvGuard::clear_all();
    let counting_proxy = serve(Arc::new(|_request: &str| {
        http_response("502 Bad Gateway", "", "should never be asked")
    }));
    std::env::set_var("HTTPS_PROXY", proxy_env_value(counting_proxy.port));
    std::env::set_var("https_proxy", proxy_env_value(counting_proxy.port));
    std::env::set_var("ALL_PROXY", proxy_env_value(counting_proxy.port));

    let origin_server = origin("direct hello");
    let config = cfg(
        "",
        &format!("http://127.0.0.1:{}/v1", origin_server.port),
        "allow_private_endpoint = true",
        "KANCIL_R13_KEY_AMBIENT",
    );
    let reply = call(&config).expect("direct completion");
    assert_eq!(reply.content, "direct hello");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        counting_proxy.count(),
        0,
        "ambient proxy env must be ignored without opt-in"
    );
}

#[test]
fn r13_use_env_proxy_real_env_and_no_proxy_bypass() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = EnvGuard::clear_all();
    let proxy = serve(Arc::new(|_request: &str| {
        http_response(
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"p\"\r\n",
            "denied",
        )
    }));
    // Lowercase only, as in many container images.
    std::env::set_var("https_proxy", proxy_env_value(proxy.port));
    let config = cfg(
        "use_env_proxy = true",
        "https://api.example.test/v1",
        "",
        "KANCIL_R13_KEY_USEENV",
    );
    let err = call(&config).expect_err("proxy refuses");
    assert!(
        matches!(err, ProviderError::Retryable(_, _)),
        "{}",
        err.message()
    );
    assert_no_proxy_secret(err.message(), "use_env_proxy error");
    assert_eq!(proxy.count(), 1);
    assert_eq!(
        proxy.requests()[0].lines().next().unwrap_or(""),
        "CONNECT api.example.test:443 HTTP/1.1"
    );

    // NO_PROXY bypass: direct is attempted instead, and the proxy
    // is never asked again. Direct fails locally: either the name
    // does not resolve, or local fake-IP DNS answers with a
    // benchmarking address the direct policy refuses (the exact
    // environment this feature exists for).
    std::env::set_var("NO_PROXY", "api.example.test");
    let err = call(&config).expect_err("direct attempt must fail locally");
    assert!(
        err.message().contains("cannot resolve")
            || err
                .message()
                .contains("private/loopback/link-local/metadata"),
        "bypass must attempt direct: {}",
        err.message()
    );
    assert_eq!(proxy.count(), 1, "bypassed host must not reach the proxy");
}

// ------------------------------------------------------------ full run

#[test]
fn r13_run_jobs_through_proxy_settles_with_clean_audit() {
    let dir: PathBuf = std::env::temp_dir().join(format!("kancil-test-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ws")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&dir, &dir.join("ws")] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let origin_server = origin("run proxied");
    let proxy = relay_proxy();
    std::env::set_var("KANCIL_R13_PROXY_RUN", proxy_env_value(proxy.port));
    std::env::set_var("KANCIL_R13_KEY_RUN", API_KEY);
    let config = Config::parse(&format!(
        "[team]\nname = \"r13run\"\noperators = [\"alice\"]\nworkspace = \"{}\"\n\
         max_total_tokens = 10000000\nproxy_url_env = \"KANCIL_R13_PROXY_RUN\"\n\
         [[agents]]\nname = \"a\"\nrole = \"r\"\nprovider = \"openai\"\nmodel = \"m\"\n\
         base_url = \"http://127.0.0.1:{}/v1\"\napi_key_env = \"KANCIL_R13_KEY_RUN\"\n\
         allow_private_endpoint = true\nmax_tokens_per_task = 100\n",
        dir.join("ws").display(),
        origin_server.port
    ))
    .unwrap();
    let jobs = vec![Job::Pipeline {
        id: "r13-task-1".to_string(),
        prompt: "say hello".to_string(),
        dangerous: false,
    }];
    let report = run_jobs(
        &config,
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
    .expect("run through proxy");
    assert!(report.success(), "{report:?}");
    assert_eq!(report.jobs_completed, 1);
    assert_eq!(report.total_tokens, 5);
    assert!(report
        .outputs
        .iter()
        .any(|(_, text)| text.contains("run proxied")));
    assert_eq!(proxy.count(), 1, "exactly one proxied request");

    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert_no_proxy_secret(&log, "audit log");
    let _ = std::fs::remove_dir_all(&dir);
}
