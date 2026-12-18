//! Pure in-process Ephyra property tests for `phoenix-mcp`.
//!
//! Migrated from `patina-hunt/mcp/ephyra-fuzz`. Known verified bug reproducers
//! are marked `#[ignore]` so normal `cargo test` passes while
//! `cargo test -p phoenix-mcp --test ephyra_props -- --ignored` reproduces
//! `BUG-001` and `BUG-007`.

use ephyra::{Config, Source, check};
use phoenix_mcp::oauth::{
    canonical_resource, is_insufficient_scope_challenge, normalize_issuer, parse_bearer_challenge,
    select_bearer_challenge,
};
use serde_json::{Map, Value, json};

fn cfg_with_dict(seed: u64, tests: u64, dict: &[&str]) -> Config {
    let mut cfg = Config::default()
        .seed(seed)
        .tests(tests)
        .failures(10)
        .no_regressions();
    cfg.target.dictionary = dict.iter().map(|s| s.as_bytes().to_vec()).collect();
    cfg
}

fn idx(g: &mut Source, n: usize) -> usize {
    g.int(0usize..=(n - 1))
}

fn pick_token_or(g: &mut Source, fallback: &[&str]) -> String {
    if g.has_dictionary() && g.bool_with(0.35) {
        if let Some(tok) = g.token() {
            return String::from_utf8_lossy(tok).into_owned();
        }
    }
    let i = idx(g, fallback.len());
    fallback[i].to_string()
}

#[test]
#[ignore = "reproduces verified BUG-001 (parse_bearer_challenge case-sensitivity)"]
fn ephyra_oauth_challenge_consistency() {
    let dict = &[
        "Bearer",
        "bearer",
        "BEARER",
        "BeArEr",
        "Basic",
        "Digest",
        "BearerToken",
        "error",
        "insufficient_scope",
        "invalid_token",
        "scope",
        "resource_metadata",
        "realm",
    ];
    let cfg = cfg_with_dict(1001, 500, dict);

    let mk = |g: &mut Source| {
        let schemes = ["Bearer", "bearer", "BEARER", "BeArEr", "bEaReR"];
        let scheme = schemes[idx(g, schemes.len())].to_string();
        let has_prefix_challenge = g.bool_with(0.4);
        let has_suffix_challenge = g.bool_with(0.4);
        let err_vals = ["insufficient_scope", "invalid_token", "invalid_request"];
        let err_val = err_vals[idx(g, err_vals.len())].to_string();
        let quoted = g.bool_with(0.7);
        let scope_val = if g.bool_with(0.5) {
            "read write".to_string()
        } else {
            "mcp:tools,mcp:read".to_string()
        };
        let suffix_err = err_vals[idx(g, err_vals.len())].to_string();
        (
            scheme,
            has_prefix_challenge,
            has_suffix_challenge,
            err_val,
            quoted,
            scope_val,
            suffix_err,
        )
    };

    let report = check(
        &cfg,
        mk,
        |(scheme, has_prefix, has_suffix, err_val, quoted, scope_val, suffix_err)| -> Result<(), String> {
            let err_param = if quoted {
                format!("error=\"{err_val}\"")
            } else {
                format!("error={err_val}")
            };
            let bearer_part = format!("{scheme} {err_param}, scope=\"{scope_val}\"");
            let mut full = String::new();
            if has_prefix {
                full.push_str("Basic realm=\"example\", ");
            }
            full.push_str(&bearer_part);
            if has_suffix {
                full.push_str(&format!(", Basic realm=\"other\", error=\"{suffix_err}\""));
            }

            let selected = select_bearer_challenge([full.as_str()].into_iter());
            let Some(sel) = selected else {
                ephyra::signature("oauth:select_missed_bearer");
                return Err(format!("select_bearer_challenge missed valid bearer in: {full}"));
            };
            let parsed = parse_bearer_challenge(&sel);
            if parsed.get("error").map(String::as_str) != Some(err_val.as_str()) {
                ephyra::signature("oauth:parse_error_mismatch");
                return Err(format!(
                    "expected error={err_val:?} from selected={sel:?} (full={full:?}), got parsed={parsed:?}"
                ));
            }
            if parsed.get("scope").map(String::as_str) != Some(scope_val.as_str()) {
                ephyra::signature("oauth:parse_scope_mismatch");
                return Err(format!(
                    "expected scope={scope_val:?} from selected={sel:?}, got parsed={parsed:?}"
                ));
            }
            let expected_insuff = err_val == "insufficient_scope";
            if is_insufficient_scope_challenge(&sel) != expected_insuff {
                ephyra::signature("oauth:insufficient_scope_mismatch");
                return Err(format!(
                    "is_insufficient_scope_challenge({sel:?}) != {expected_insuff}"
                ));
            }
            Ok(())
        },
    );
    assert!(report.failures.is_empty(), "{report}");
}

#[test]
#[ignore = "reproduces verified BUG-001 (parse_bearer_challenge accepts non-Bearer prefix)"]
fn ephyra_oauth_non_bearer_rejection() {
    let cfg = cfg_with_dict(1002, 200, &["BearerToken", "Bearer2", "Bearer-X", "error"]);
    let mk = |g: &mut Source| {
        let suffixes = ["Token", "2", "X", "-Alt", "_Custom"];
        let suf = suffixes[idx(g, suffixes.len())];
        let prefix = if g.bool_with(0.5) {
            "Bearer"
        } else {
            "bearer"
        };
        format!("{prefix}{suf} error=\"insufficient_scope\", realm=\"x\"")
    };
    let report = check(&cfg, mk, |header| -> Result<(), String> {
        let parsed = parse_bearer_challenge(&header);
        if !parsed.is_empty() {
            ephyra::signature("oauth:accepted_non_bearer_scheme");
            return Err(format!(
                "parse_bearer_challenge accepted non-Bearer scheme {header:?} -> {parsed:?}"
            ));
        }
        Ok(())
    });
    assert!(report.failures.is_empty(), "{report}");
}

#[test]
fn ephyra_oauth_canonical_resource() {
    let dict = &[
        "https",
        "HTTP",
        "example.com",
        "EXAMPLE.COM",
        "[::1]",
        ":443",
        ":80",
        ":8443",
        "/mcp",
        "/mcp/",
        "/",
        "#frag",
        "?a=1",
    ];
    let cfg = cfg_with_dict(1003, 500, dict);
    let mk = |g: &mut Source| {
        let scheme = ["http", "https", "HTTP", "HTTPS"][idx(g, 4)];
        let host = ["example.com", "EXAMPLE.COM", "127.0.0.1", "[::1]"][idx(g, 4)];
        let port = ["", ":80", ":443", ":8080"][idx(g, 4)];
        let path = ["", "/", "/mcp", "/mcp/", "/a/b"][idx(g, 5)];
        let query = ["", "?x=1", "?a=b&c=d"][idx(g, 3)];
        let frag = ["", "#sec", "#"][idx(g, 3)];
        format!("{scheme}://{host}{port}{path}{query}{frag}")
    };
    let report = check(&cfg, mk, |url| -> Result<(), String> {
        let c1 = canonical_resource(&url);
        let c2 = canonical_resource(&c1);
        if c1 != c2 {
            ephyra::signature("oauth:canonical_resource_not_idempotent");
            return Err(format!("not idempotent: {url:?} -> {c1:?} -> {c2:?}"));
        }
        if c1.contains('#') {
            ephyra::signature("oauth:canonical_resource_kept_fragment");
            return Err(format!("kept fragment: {url:?} -> {c1:?}"));
        }
        let n1 = normalize_issuer(&url);
        let n2 = normalize_issuer(&n1);
        if n1 != n2 {
            ephyra::signature("oauth:normalize_issuer_not_idempotent");
            return Err(format!(
                "normalize_issuer not idempotent: {url:?} -> {n1:?} -> {n2:?}"
            ));
        }
        Ok(())
    });
    assert!(report.failures.is_empty(), "{report}");
}

#[test]
fn ephyra_parse_server_entry() {
    let dict = &[
        "command", "args", "env", "url", "headers", "oauth", "type", "stdio", "http",
    ];
    let cfg = cfg_with_dict(1006, 400, dict);
    let mk = |g: &mut Source| {
        let mut m = Map::new();
        let n = g.int(0..=5);
        for _ in 0..n {
            let k = pick_token_or(g, dict);
            let v = match idx(g, 5) {
                0 => Value::String(pick_token_or(
                    g,
                    &[
                        "echo",
                        "https://example.com/mcp",
                        "",
                        "http://127.0.0.1:8080",
                    ],
                )),
                1 => Value::Array(vec![Value::String("arg".into())]),
                2 => Value::Bool(g.bool_with(0.5)),
                3 => Value::Null,
                _ => json!({"a": "b"}),
            };
            m.insert(k, v);
        }
        Value::Object(m)
    };
    let report = check(&cfg, mk, |entry| -> Result<(), String> {
        let _ = phoenix_mcp::McpClientManager::parse_server_entry("test", &entry);
        Ok(())
    });
    assert!(report.failures.is_empty(), "{report}");
}

#[test]
#[ignore = "reproduces verified BUG-007 (exchange_code expires_in i64 overflow)"]
fn ephyra_oauth_token_grant_expires_in() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (url, _srv) = rt.block_on(async {
        use axum::{Router, extract::Query, routing::post};
        let app = Router::new().route(
            "/token",
            post(
                |Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    let exp: i64 = q.get("exp").and_then(|s| s.parse().ok()).unwrap_or(3600);
                    axum::Json(json!({
                        "access_token": "tok-123",
                        "token_type": "Bearer",
                        "expires_in": exp
                    }))
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/token"), h)
    });

    let client = reqwest::Client::new();
    let reg = phoenix_mcp::oauth::OAuthRegistrationRecord {
        auth_server: "http://127.0.0.1".into(),
        client_id: "cid".into(),
        client_secret: None,
        token_endpoint_auth_method: "none".into(),
        redirect_uri: Some("http://127.0.0.1/cb".into()),
    };

    let cfg = Config::default()
        .seed(1007)
        .tests(30)
        .failures(5)
        .no_regressions();
    let mk = |g: &mut Source| -> i64 {
        let choices = [
            0i64,
            3600,
            86400,
            -10,
            i64::MAX,
            i64::MAX - 100,
            i64::MAX / 2,
        ];
        choices[idx(g, choices.len())]
    };
    let report = check(&cfg, mk, |exp| -> Result<(), String> {
        let endpoint = format!("{url}?exp={exp}");
        let res = rt.block_on(phoenix_mcp::oauth::exchange_code(
            &client,
            &endpoint,
            &reg,
            "http://127.0.0.1/cb",
            "code123",
            "verifier123",
            "https://mcp.example.com",
        ));
        match res {
            Ok(tok) => {
                if exp > 0 && tok.expires_at < 0 {
                    ephyra::signature("oauth:expires_at_wrapped_negative");
                    return Err(format!(
                        "expires_in={exp} wrapped expires_at to negative {}",
                        tok.expires_at
                    ));
                }
                Ok(())
            }
            Err(e) => {
                ephyra::signature("oauth:unexpected_err");
                Err(format!("exchange_code error for exp={exp}: {e}"))
            }
        }
    });
    assert!(report.failures.is_empty(), "{report}");
}
