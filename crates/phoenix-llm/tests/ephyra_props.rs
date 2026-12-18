//! Pure in-process Ephyra property tests for `phoenix-llm` and `phoenix-core::sse_lines`.
//!
//! Migrated from `patina-hunt/mcp/ephyra-fuzz`. Known verified bug reproducers
//! are marked `#[ignore]` so normal `cargo test` passes while
//! `cargo test -p phoenix-llm --test ephyra_props -- --ignored` reproduces `BUG-008`.

use std::collections::BTreeMap;
use std::sync::Arc;

use ephyra::{Config, Source, check};
use phoenix_core::sse_lines::{LineSplitter, SseLimitExceeded};
use phoenix_llm::rate_limit::{
    RateLimitReachedType, quota_from_codex_rate_limit_event, quota_from_codex_response_headers,
    quota_from_codex_usage_payload,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::json;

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
#[allow(clippy::cast_precision_loss)]
fn ephyra_rate_limit_headers_and_json() {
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
                for w in [q.primary.as_ref(), q.secondary.as_ref()]
                    .into_iter()
                    .flatten()
                {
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
                        "reset_at": 1_700_000_000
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
                        "reset_at": 1_700_000_000
                    }
                }
            });
            let _ = quota_from_codex_rate_limit_event(&evt);
            Ok(())
        },
    );
    assert!(report.failures.is_empty(), "{report}");
}

#[test]
fn ephyra_sse_line_splitter() {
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
                4 => 0xFF,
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
    assert!(report.failures.is_empty(), "{report}");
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

#[test]
#[ignore = "reproduces verified BUG-008 (Anthropic SSE MAX_SSE_EVENT_BYTES bypass)"]
fn ephyra_llm_sse_event_cap_bypass() {
    use phoenix_llm::{
        AuthStyle, ContentBlock, LlmAuth, LlmMessage, LlmRequest, LlmService, LlmServiceImpl,
        MessageRole, ModelBackend, all_models,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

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
        let spec = all_models()
            .into_iter()
            .find(|m| m.backend == ModelBackend::Anthropic)
            .expect("anthropic model spec");
        let auth = LlmAuth::new(
            Arc::new(StaticTestCred("test-key".into())),
            AuthStyle::ApiKey,
        );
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
    assert!(report.failures.is_empty(), "{report}");
}
