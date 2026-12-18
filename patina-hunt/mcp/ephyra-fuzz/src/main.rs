use ephyra::{Config, Source, check};
use phoenix_core::sse_lines::{LineSplitter, SseLimitExceeded};
use phoenix_llm::rate_limit::{
    RateLimitReachedType, quota_from_codex_rate_limit_event, quota_from_codex_response_headers,
    quota_from_codex_usage_payload,
};
use phoenix_mcp::oauth::{
    canonical_resource, is_insufficient_scope_challenge, normalize_issuer, parse_bearer_challenge,
    select_bearer_challenge,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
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

fn idx(g: &mut Source, n: usize) -> usize { g.int(0usize..=(n - 1)) }

fn pick_token_or(g: &mut Source, fallback: &[&str]) -> String {
    if g.has_dictionary() && g.bool_with(0.35) {
        if let Some(tok) = g.token() {
            return String::from_utf8_lossy(tok).into_owned();
        }
    }
    let idx = idx(g, fallback.len());
    fallback[idx].to_string()
}

fn check_oauth_challenge_consistency(prove_fail: bool) {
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
            if prove_fail {
                ephyra::signature("planted:oauth_challenge");
                return Err("planted failure to prove oracle works".into());
            }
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
    println!("[oauth_challenge_consistency] {report}");
}

fn check_oauth_non_bearer_rejection(prove_fail: bool) {
    let cfg = cfg_with_dict(1002, 200, &["BearerToken", "Bearer2", "Bearer-X", "error"]);
    let mk = |g: &mut Source| {
        let suffixes = ["Token", "2", "X", "-Alt", "_Custom"];
        let suf = suffixes[idx(g, suffixes.len())];
        let prefix = if g.bool_with(0.5) { "Bearer" } else { "bearer" };
        format!("{prefix}{suf} error=\"insufficient_scope\", realm=\"x\"")
    };
    let report = check(&cfg, mk, |header| -> Result<(), String> {
        if prove_fail {
            ephyra::signature("planted:non_bearer");
            return Err("planted failure".into());
        }
        let parsed = parse_bearer_challenge(&header);
        if !parsed.is_empty() {
            ephyra::signature("oauth:accepted_non_bearer_scheme");
            return Err(format!(
                "parse_bearer_challenge accepted non-Bearer scheme {header:?} -> {parsed:?}"
            ));
        }
        Ok(())
    });
    println!("[oauth_non_bearer_rejection] {report}");
}

fn check_oauth_canonical_resource(prove_fail: bool) {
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
        if prove_fail {
            ephyra::signature("planted:canonical_resource");
            return Err("planted failure".into());
        }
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
            return Err(format!("normalize_issuer not idempotent: {url:?} -> {n1:?} -> {n2:?}"));
        }
        Ok(())
    });
    println!("[oauth_canonical_resource] {report}");
}

fn check_rate_limit_headers_and_json(prove_fail: bool) {
    let dict = &[
        "x-codex-primary-used-percent",
        "x-codex-primary-window-minutes",
        "x-codex-primary-reset-at",
        "x-codex-secondary-used-percent",
        "x-codex-plan-type",
        "x-codex-active-limit",
        "x-codex-credits-has-credits",
        "x-codex-credits-unlimited",
        "x-codex-credits-balance",
        "x-codex-promo-message",
        "x-codex-rate-limit-reached-type",
        "workspace_owner_credits_depleted",
        "workspace_member_credits_depleted",
        "codex.rate_limits",
        "NaN",
        "inf",
        "-inf",
        "true",
        "false",
    ];
    let cfg = cfg_with_dict(1004, 800, dict);

    let mk = |g: &mut Source| {
        let count = g.int(1..=8);
        let mut pairs = Vec::with_capacity(count);
        let header_names = [
            "x-codex-primary-used-percent",
            "x-codex-primary-window-minutes",
            "x-codex-primary-reset-at",
            "x-codex-secondary-used-percent",
            "x-codex-secondary-window-minutes",
            "x-codex-plan-type",
            "x-codex-active-limit",
            "x-codex-credits-has-credits",
            "x-codex-credits-unlimited",
            "x-codex-credits-balance",
            "x-codex-promo-message",
            "x-codex-rate-limit-reached-type",
            "x-codex-other-used-percent",
        ];
        let vals = [
            "0",
            "50.5",
            "100",
            "-1",
            "NaN",
            "inf",
            "-inf",
            "999999999999999999999",
            "true",
            "false",
            "pro",
            "codex",
            "workspace_owner_credits_depleted",
            "workspace_member_credits_depleted",
            "12.34",
            "",
        ];
        for _ in 0..count {
            let k = header_names[idx(g, header_names.len())].to_string();
            let v = pick_token_or(g, &vals);
            pairs.push((k, v));
        }
        let window_secs = if g.bool_with(0.3) {
            i64::MIN
        } else if g.bool_with(0.3) {
            i64::MAX
        } else {
            g.int(-3600i64..=86400)
        };
        let used_pct = if g.bool_with(0.2) {
            -5.0
        } else {
            g.int(0i64..=200) as f64
        };
        let unlimited = g.bool_with(0.5);
        let reached = [
            "workspace_owner_credits_depleted",
            "workspace_member_credits_depleted",
            "primary_window",
            "unknown_type",
        ][idx(g, 4)]
        .to_string();
        (pairs, window_secs, used_pct, unlimited, reached)
    };

    let report = check(
        &cfg,
        mk,
        |(pairs, window_secs, used_pct, unlimited, reached)| -> Result<(), String> {
            if prove_fail {
                ephyra::signature("planted:rate_limit");
                return Err("planted failure".into());
            }
            let mut hm = HeaderMap::new();
            for (k, v) in &pairs {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    hm.insert(hn, hv);
                }
            }
            if let Some(q) = quota_from_codex_response_headers(&hm) {
                if let Some(ref c) = q.credits {
                    if c.unlimited
                        && matches!(
                            q.rate_limit_reached_type,
                            Some(
                                RateLimitReachedType::WorkspaceOwnerCreditsDepleted
                                    | RateLimitReachedType::WorkspaceMemberCreditsDepleted
                            )
                        )
                    {
                        ephyra::signature("rate_limit:contradictory_credit_depletion_headers");
                        return Err(format!(
                            "unlimited credits with credit depletion in headers: {pairs:?} -> {q:?}"
                        ));
                    }
                }
                for w in [q.primary.as_ref(), q.secondary.as_ref()].into_iter().flatten() {
                    if !w.used_percent.is_finite() {
                        ephyra::signature("rate_limit:non_finite_used_percent");
                        return Err(format!(
                            "non-finite used_percent {} from headers {pairs:?}",
                            w.used_percent
                        ));
                    }
                }
            }

            let usage = json!({
                "plan_type": "pro",
                "rate_limit": {
                    "primary_window": {
                        "used_percent": used_pct,
                        "limit_window_seconds": window_secs,
                        "reset_at": 1700000000
                    }
                },
                "credits": {
                    "has_credits": true,
                    "unlimited": unlimited,
                    "balance": "10.00"
                },
                "rate_limit_reached_type": { "type": reached }
            });
            if let Some(q) = quota_from_codex_usage_payload(&usage) {
                if unlimited
                    && matches!(
                        q.rate_limit_reached_type,
                        Some(
                            RateLimitReachedType::WorkspaceOwnerCreditsDepleted
                                | RateLimitReachedType::WorkspaceMemberCreditsDepleted
                        )
                    )
                {
                    ephyra::signature("rate_limit:contradictory_credit_depletion_usage");
                    return Err(format!("contradictory depletion in usage: {q:?}"));
                }
            }

            let evt = json!({
                "type": "codex.rate_limits",
                "plan_type": "pro",
                "credits": {
                    "has_credits": true,
                    "unlimited": unlimited,
                    "balance": "5.00"
                },
                "rate_limit_reached_type": { "type": reached },
                "rate_limits": {
                    "primary": {
                        "used_percent": used_pct,
                        "window_minutes": 60,
                        "reset_at": 1700000000
                    }
                }
            });
            let _ = quota_from_codex_rate_limit_event(&evt);
            Ok(())
        },
    );
    println!("[rate_limit_headers_and_json] {report}");
}

fn check_sse_line_splitter(prove_fail: bool) {
    let dict = &["data: ", "event: ", "\r\n", "\r", "\n", "id: ", "retry: "];
    let cfg = cfg_with_dict(1005, 800, dict);
    let mk = |g: &mut Source| {
        let len = g.int(0..=64);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            let b = match idx(g, 8) {
                0 => b'\r',
                1 => b'\n',
                2 => b':',
                3 => b' ',
                4 => 0xFF, // invalid UTF-8 byte
                _ => g.int(b'a'..=b'z'),
            };
            bytes.push(b);
        }
        let cut_count = g.int(0..=8);
        let mut cuts = Vec::with_capacity(cut_count);
        for _ in 0..cut_count {
            cuts.push(g.int(0..=bytes.len()));
        }
        cuts.sort_unstable();
        let limit = g.int(1..=32);
        (bytes, cuts, limit)
    };
    let report = check(&cfg, mk, |(bytes, cuts, limit)| -> Result<(), String> {
        if prove_fail {
            ephyra::signature("planted:sse_lines");
            return Err("planted failure".into());
        }
        let run_chunks = |chunks: &[&[u8]]| -> (Vec<Vec<u8>>, Result<(), SseLimitExceeded>) {
            let mut s = LineSplitter::with_limit(limit);
            let mut out = Vec::new();
            for c in chunks {
                if let Err(e) = s.push(c, |l| out.push(l.to_vec())) {
                    return (out, Err(e));
                }
                assert!(s.buffered_len() <= limit);
            }
            if let Some(tail) = s.take_partial() {
                out.push(tail);
            }
            (out, Ok(()))
        };

        let whole = run_chunks(&[&bytes]);
        let mut chunks = Vec::new();
        let mut prev = 0;
        for c in cuts {
            chunks.push(&bytes[prev..c]);
            prev = c;
        }
        chunks.push(&bytes[prev..]);
        let split = run_chunks(&chunks);

        if whole != split {
            ephyra::signature("sse:chunk_boundary_mismatch");
            return Err(format!(
                "chunk mismatch for limit={limit}, bytes={bytes:?}: whole={whole:?} vs split={split:?}"
            ));
        }
        Ok(())
    });
    println!("[sse_line_splitter] {report}");
}

fn check_parse_server_entry(prove_fail: bool) {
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
                0 => Value::String(pick_token_or(g, &["echo", "https://example.com/mcp", "", "http://127.0.0.1:8080"])),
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
        if prove_fail {
            ephyra::signature("planted:parse_server_entry");
            return Err("planted failure".into());
        }
        let _ = phoenix_mcp::McpClientManager::parse_server_entry("test", &entry);
        Ok(())
    });
    println!("[parse_server_entry] {report}");
}

fn check_oauth_token_grant_expires_in(prove_fail: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (url, _srv) = rt.block_on(async {
        use axum::{Router, extract::Query, routing::post};
        let app = Router::new().route(
            "/token",
            post(|Query(q): Query<std::collections::HashMap<String, String>>| async move {
                let exp: i64 = q
                    .get("exp")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(3600);
                axum::Json(json!({
                    "access_token": "tok-123",
                    "token_type": "Bearer",
                    "expires_in": exp
                }))
            }),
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
        if prove_fail {
            ephyra::signature("planted:oauth_expires_in");
            return Err("planted failure".into());
        }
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
    println!("[oauth_token_grant_expires_in] {report}");
}

#[derive(Debug)]
struct StaticTestCred(String);

#[async_trait::async_trait]
impl phoenix_llm::CredentialSource for StaticTestCred {
    async fn get(&self) -> Option<String> {
        Some(self.0.clone())
    }
    async fn invalidate(&self) -> bool {
        false
    }
    async fn on_rejected(&self, _reason: &str) -> phoenix_llm::RejectionRecovery {
        phoenix_llm::RejectionRecovery::Terminal(phoenix_llm::RejectionTerminal::NotRefreshable)
    }
}

fn check_llm_sse_event_cap_bypass(prove_fail: bool) {
    use phoenix_llm::{
        AuthStyle, ContentBlock, LlmAuth, LlmMessage, LlmRequest, LlmService, LlmServiceImpl,
        MessageRole, ModelBackend, all_models,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Build an Anthropic SSE response whose single `message_stop` event has
    // 8,500,000 lines of `data:  \n` (1 space each -> pending_bytes ~ 8.5M < 16 MiB,
    // but joined payload is 17,000,023 bytes > MAX_SSE_EVENT_BYTES = 16,777,216!).
    let (url, _srv) = rt.block_on(async {
        use axum::{
            Router,
            body::Body,
            http::{StatusCode, header},
            response::IntoResponse,
            routing::post,
        };
        let app = Router::new().route(
            "/v1/messages",
            post(|| async {
                let mut chunks: Vec<Result<Vec<u8>, std::io::Error>> = Vec::new();
                let header_ev = concat!(
                    "event: message_start\n",
                    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
                    "event: content_block_start\n",
                    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                    "event: content_block_delta\n",
                    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
                    "event: content_block_stop\n",
                    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                    "event: message_delta\n",
                    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":2}}\n\n",
                    "event: message_stop\n",
                );
                chunks.push(Ok(header_ev.as_bytes().to_vec()));
                // 85 chunks * 100,000 lines of "data:  \n" = 8,500,000 lines
                // pending_bytes = 8,500,000 (< 16 MiB), joined data.len() = 17,000,023 (> 16 MiB!)
                let block = "data:  \n".repeat(100_000).into_bytes();
                for _ in 0..85 {
                    chunks.push(Ok(block.clone()));
                }
                chunks.push(Ok(b"data: {\"type\":\"message_stop\"}\n\n".to_vec()));
                let stream = tokio_stream::iter(chunks);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(stream),
                )
                    .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/v1/messages"), h)
    });

    let cfg = Config::default()
        .seed(1008)
        .tests(1)
        .failures(1)
        .no_regressions();
    let report = check(&cfg, |_: &mut Source| (), |()| -> Result<(), String> {
        if prove_fail {
            ephyra::signature("planted:sse_event_cap");
            return Err("planted failure".into());
        }
        let spec = all_models()
            .into_iter()
            .find(|m| m.backend == ModelBackend::Anthropic)
            .expect("anthropic model spec");
        let auth = LlmAuth::new(Arc::new(StaticTestCred("test-key".into())), AuthStyle::ApiKey);
        let svc = LlmServiceImpl::new(
            spec,
            auth,
            Some(url.clone()),
            None,
            None,
            Vec::new(),
            BTreeMap::new(),
        );
        let req = LlmRequest {
            system: Vec::new(),
            messages: vec![LlmMessage {
                role: MessageRole::User,
                content: vec![ContentBlock::text("hi")],
                source_message_id: None,
            }],
            provider_replay: None,
            output_replay: Vec::new(),
            tool_availability: phoenix_core::domain::tool_availability::ToolAvailability::all(
                Vec::new(),
            ),
            max_tokens: 16,
            effective_effort: phoenix_core::domain::llm_types::EffectiveEffort::native_unknown(),
            service_tier: phoenix_core::domain::llm_types::EffectiveServiceTier::Standard,
            telemetry: None,
            cache_key: phoenix_core::domain::llm_types::PromptCacheKey::stable("test"),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let res = rt.block_on(svc.complete_streaming(&req, &tx));
        match res {
            Ok(_) => {
                ephyra::signature("sse:event_cap_bypassed");
                Err("Anthropic SSE stream ACCEPTED a 17,000,023-byte event exceeding MAX_SSE_EVENT_BYTES (16,777,216)!".into())
            }
            Err(e) if e.to_string().contains("exceeded") => Ok(()),
            Err(e) => {
                ephyra::signature("sse:unexpected_error");
                Err(format!("unexpected error: {e}"))
            }
        }
    });
    println!("[llm_sse_event_cap_bypass] {report}");
}

fn main() {
    let prove_fail = std::env::args().any(|a| a == "--prove-oracles");
    let only = std::env::args()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|w| w[0] == "--only")
        .map(|w| w[1].clone());
    if prove_fail {
        println!("=== PROVING ALL ORACLES CAN FAIL ===");
    } else {
        println!("=== RUNNING EPHYRA FUZZ SWEEP ===");
    }
    let run = |name: &str| only.as_deref().is_none_or(|o| o == name);
    if run("oauth_challenge") {
        check_oauth_challenge_consistency(prove_fail);
        check_oauth_non_bearer_rejection(prove_fail);
    }
    if run("oauth_canonical") {
        check_oauth_canonical_resource(prove_fail);
    }
    if run("rate_limit") {
        check_rate_limit_headers_and_json(prove_fail);
    }
    if run("sse_lines") {
        check_sse_line_splitter(prove_fail);
    }
    if run("parse_server") {
        check_parse_server_entry(prove_fail);
    }
    if run("oauth_expires") {
        check_oauth_token_grant_expires_in(prove_fail);
    }
    if run("sse_cap") {
        check_llm_sse_event_cap_bypass(prove_fail);
    }
}
