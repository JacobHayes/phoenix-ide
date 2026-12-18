use axum::{
    body::Body,
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::process::Command;

const EXIT_CLEAN_FAULT_ERROR: i32 = 10;
fn default_phoenix_bin() -> PathBuf {
    std::env::var_os("PHOENIX_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("patina-hunt/runtime directory")
                .join("phoenix-target/release/phoenix_ide")
        })
}

#[derive(Debug, Clone)]
struct Args {
    phoenix_bin: PathBuf,
    template_db: Option<PathBuf>,
    scenario: String,
    tools: usize,
    tool_kind: String,
    llm_delay_ms: u64,
    cancel_delay_ms: u64,
    cancel_count: usize,
    rounds: usize,
    auth: bool,
    sse: bool,
    clean_shutdown: bool,
    kill_restart: bool,
    allow_io_errors: bool,
    plant_bug: String,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            phoenix_bin: default_phoenix_bin(),
            template_db: None,
            scenario: "basic".into(),
            tools: 1,
            tool_kind: "think".into(),
            llm_delay_ms: 0,
            cancel_delay_ms: 20,
            cancel_count: 0,
            rounds: 1,
            auth: false,
            sse: true,
            clean_shutdown: false,
            kill_restart: false,
            allow_io_errors: false,
            plant_bug: "none".into(),
        }
    }
}

fn parse_args() -> Args {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--phoenix-bin" => {
                if let Some(p) = it.next() {
                    args.phoenix_bin = PathBuf::from(p);
                }
            }
            "--template-db" => {
                if let Some(p) = it.next() {
                    args.template_db = Some(PathBuf::from(p));
                }
            }
            "--scenario" => args.scenario = it.next().unwrap_or_else(|| "basic".into()),
            "--tools" => args.tools = it.next().and_then(|s| s.parse().ok()).unwrap_or(1),
            "--tool-kind" => args.tool_kind = it.next().unwrap_or_else(|| "think".into()),
            "--llm-delay-ms" => args.llm_delay_ms = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "--cancel-delay-ms" => args.cancel_delay_ms = it.next().and_then(|s| s.parse().ok()).unwrap_or(20),
            "--cancel-count" => args.cancel_count = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "--rounds" => args.rounds = it.next().and_then(|s| s.parse().ok()).unwrap_or(1),
            "--auth" => args.auth = true,
            "--no-sse" => args.sse = false,
            "--clean-shutdown" => args.clean_shutdown = true,
            "--kill-restart" => args.kill_restart = true,
            "--allow-io-errors" => args.allow_io_errors = true,
            "--plant-bug" => args.plant_bug = it.next().unwrap_or_else(|| "none".into()),
            _ => {}
        }
    }
    args
}

#[derive(Clone)]
struct MockLlmState {
    args: Args,
    call_counter: Arc<AtomicUsize>,
    cwd: PathBuf,
}

async fn mock_anthropic_messages(
    State(state): State<MockLlmState>,
    Json(body): Json<Value>,
) -> Response {
    let call_idx = state.call_counter.fetch_add(1, Ordering::SeqCst);
    let is_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("claude-sonnet-4-5")
        .to_string();

    if state.args.llm_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(state.args.llm_delay_ms)).await;
    }

    if !is_stream {
        let resp = json!({
            "id": format!("msg_nonstream_{call_idx}"),
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": "Short Title"}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 10, "output_tokens": 5}
        });
        return (StatusCode::OK, Json(resp)).into_response();
    }

    // Validate Anthropic Messages API tool_use <-> tool_result pairing invariant!
    // Anthropic merges consecutive "user" messages into one turn, so tool_results for
    // an assistant message's tool_use blocks may span a contiguous run of "user" messages.
    if let Some(msgs) = body.get("messages").and_then(Value::as_array) {
        let mut expected_tool_ids: HashSet<String> = HashSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut dup = false;
        let mut orphan = false;
        let mut in_user_run = false;

        let check_turn = |at_idx: usize,
                          expected: &HashSet<String>,
                          seen: &HashSet<String>,
                          dup: bool,
                          orphan: bool,
                          plant_bug: &str,
                          msgs: &[Value]| {
            let missing = expected.iter().any(|id| !seen.contains(id));
            let ok = if plant_bug == "anthropic-pairing" {
                false
            } else {
                !dup && !orphan && !missing
            };
            if !ok {
                eprintln!(
                    "ANTHROPIC PAIRING VIOLATION at msg[{at_idx}]: dup={dup} orphan={orphan} missing={missing} expected={expected:?} seen={seen:?}\nMESSAGES={}",
                    serde_json::to_string_pretty(msgs).unwrap_or_default()
                );
            }
            patina_dst::always!(
                ok,
                "anthropic-tool-pairing-valid",
                "msg[{at_idx}] pairing violation: dup={dup} orphan={orphan} missing={missing} expected={expected:?} seen={seen:?}"
            );
            if !ok {
                std::process::exit(1);
            }
        };

        for (i, m) in msgs.iter().enumerate() {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("");
            if role == "assistant" {
                if !expected_tool_ids.is_empty() || orphan {
                    check_turn(i, &expected_tool_ids, &seen, dup, orphan, &state.args.plant_bug, msgs);
                }
                expected_tool_ids.clear();
                seen.clear();
                dup = false;
                orphan = false;
                in_user_run = false;
                if let Some(blocks) = m.get("content").and_then(Value::as_array) {
                    for b in blocks {
                        if b.get("type").and_then(Value::as_str) == Some("tool_use") {
                            if let Some(id) = b.get("id").and_then(Value::as_str) {
                                expected_tool_ids.insert(id.to_string());
                            }
                        }
                    }
                }
            } else if role == "user" {
                in_user_run = true;
                if let Some(blocks) = m.get("content").and_then(Value::as_array) {
                    for b in blocks {
                        if b.get("type").and_then(Value::as_str) == Some("tool_result") {
                            if let Some(tid) = b.get("tool_use_id").and_then(Value::as_str) {
                                if !seen.insert(tid.to_string()) {
                                    dup = true;
                                }
                                if !expected_tool_ids.contains(tid) {
                                    orphan = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (!expected_tool_ids.is_empty() || orphan) && in_user_run {
            check_turn(
                msgs.len(),
                &expected_tool_ids,
                &seen,
                dup,
                orphan,
                &state.args.plant_bug,
                msgs,
            );
        }
    }

    let tool_result_rounds = body
        .get("messages")
        .and_then(Value::as_array)
        .map(|msgs| {
            msgs.iter()
                .filter(|m| {
                    m.get("role").and_then(Value::as_str) == Some("assistant")
                        && m.get("content")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| {
                                arr.iter()
                                    .any(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
                            })
                })
                .count()
        })
        .unwrap_or(0);

    let emit_tools = state.args.tools > 0 && tool_result_rounds < state.args.rounds;

    let mut events: Vec<String> = Vec::new();
    events.push(format!(
        "event: message_start\ndata: {}\n\n",
        json!({
            "type": "message_start",
            "message": {
                "id": format!("msg_stream_{call_idx}"),
                "type": "message",
                "role": "assistant",
                "content": [],
                "model": model,
                "stop_reason": null,
                "stop_sequence": null,
                "usage": {"input_tokens": 20, "output_tokens": 1}
            }
        })
    ));

    if emit_tools {
        for idx in 0..state.args.tools {
            let tool_id = format!("toolu_{call_idx}_{idx}");
            let (tool_name, tool_input) = match state.args.tool_kind.as_str() {
                "read" => (
                    "read_file",
                    json!({"path": state.cwd.join("sample.txt").to_string_lossy()}),
                ),
                "bash" => ("bash", json!({"command": "echo phoenix_tool_ok"})),
                "mixed" => {
                    if idx % 2 == 0 {
                        ("think", json!({"thoughts": format!("step {call_idx}-{idx}")}))
                    } else {
                        (
                            "read_file",
                            json!({"path": state.cwd.join("sample.txt").to_string_lossy()}),
                        )
                    }
                }
                _ => ("think", json!({"thoughts": format!("step {call_idx}-{idx}")})),
            };
            events.push(format!(
                "event: content_block_start\ndata: {}\n\n",
                json!({
                    "type": "content_block_start",
                    "index": idx,
                    "content_block": {
                        "type": "tool_use",
                        "id": tool_id,
                        "name": tool_name,
                        "input": {}
                    }
                })
            ));
            events.push(format!(
                "event: content_block_delta\ndata: {}\n\n",
                json!({
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": tool_input.to_string()
                    }
                })
            ));
            events.push(format!(
                "event: content_block_stop\ndata: {}\n\n",
                json!({
                    "type": "content_block_stop",
                    "index": idx
                })
            ));
        }
        events.push(format!(
            "event: message_delta\ndata: {}\n\n",
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use", "stop_sequence": null},
                "usage": {"output_tokens": 25}
            })
        ));
    } else {
        events.push(format!(
            "event: content_block_start\ndata: {}\n\n",
            json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""}
            })
        ));
        events.push(format!(
            "event: content_block_delta\ndata: {}\n\n",
            json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": format!("Final response {call_idx}")}
            })
        ));
        events.push(format!(
            "event: content_block_stop\ndata: {}\n\n",
            json!({
                "type": "content_block_stop",
                "index": 0
            })
        ));
        events.push(format!(
            "event: message_delta\ndata: {}\n\n",
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": null},
                "usage": {"output_tokens": 15}
            })
        ));
    }
    events.push("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string());

    let delay_ms = state.args.llm_delay_ms;
    let stream = async_stream_events(events, delay_ms);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .unwrap()
}

fn async_stream_events(
    events: Vec<String>,
    delay_ms: u64,
) -> impl futures::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send {
    futures::stream::unfold((events.into_iter(), delay_ms), |(mut it, delay)| async move {
        let next = it.next()?;
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay / 4)).await;
        }
        Some((Ok(axum::body::Bytes::from(next)), (it, delay)))
    })
}

fn work_root() -> PathBuf {
    if Path::new("/work").exists() {
        PathBuf::from("/work")
    } else {
        let p = std::env::temp_dir().join(format!("phoenix-runtime-guest-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&p);
        p
    }
}

fn write_synced_marker(path: &Path, content: &str) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    use std::io::Write;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn is_settled_state(state_type: &str) -> bool {
    matches!(
        state_type,
        "idle"
            | "error"
            | "terminal"
            | "completed"
            | "failed"
            | "creation_cancelled"
            | "creation_failed"
            | "awaiting_user_response"
            | "awaiting_task_approval"
            | "awaiting_recovery"
            | "context_exhausted"
            | "handed_off"
    )
}

async fn check_db_invariants(db_path: &Path, plant_bug: &str) -> Result<usize, String> {
    if !db_path.exists() {
        return Err(format!("database missing at {}", db_path.display()));
    }
    let url = format!("sqlite://{}?mode=ro", db_path.display());
    let pool = SqlitePool::connect(&url)
        .await
        .map_err(|e| format!("sqlite connect failed: {e}"))?;

    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await
        .map_err(|e| format!("integrity_check query failed: {e}"))?;
    patina_dst::always!(
        integrity == "ok",
        "sqlite-integrity-ok",
        "integrity_check returned: {integrity}"
    );
    if integrity != "ok" {
        return Err(format!("SQLite integrity_check failed: {integrity}"));
    }

    let fk_rows = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&pool)
        .await
        .map_err(|e| format!("foreign_key_check query failed: {e}"))?;
    patina_dst::always!(
        fk_rows.is_empty(),
        "sqlite-fk-ok",
        "foreign_key_check returned {} violations",
        fk_rows.len()
    );
    if !fk_rows.is_empty() {
        return Err(format!(
            "SQLite foreign_key_check returned {} violations",
            fk_rows.len()
        ));
    }

    let convs = sqlx::query("SELECT id, state FROM conversations")
        .fetch_all(&pool)
        .await
        .map_err(|e| format!("select conversations failed: {e}"))?;

    for row in &convs {
        let conv_id: String = row.get("id");
        let state_json: String = row.get("state");
        let state_val: Value = serde_json::from_str(&state_json)
            .map_err(|e| format!("invalid state json for {conv_id}: {e} ({state_json})"))?;
        let state_type = state_val
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if state_type == "error" {
            eprintln!("CONV {conv_id} ERROR STATE: {state_json}");
        }

        let settled = if plant_bug == "stuck-state" {
            false
        } else {
            is_settled_state(state_type)
        };
        patina_dst::always!(
            settled,
            "conversation-settled",
            "conversation {conv_id} stuck in non-settled state: {state_type}"
        );
        if !settled {
            return Err(format!(
                "conversation {conv_id} stuck in non-settled state: {state_type}"
            ));
        }

        let msgs = sqlx::query(
            "SELECT message_id, sequence_id, message_type, content FROM messages WHERE conversation_id = ? ORDER BY sequence_id ASC",
        )
        .bind(&conv_id)
        .fetch_all(&pool)
        .await
        .map_err(|e| format!("select messages failed for {conv_id}: {e}"))?;

        let mut prev_seq: Option<i64> = None;
        let mut seen_msg_ids: HashSet<String> = HashSet::new();
        let mut requested_tool_ids: HashSet<String> = HashSet::new();
        let mut seen_tool_results: HashSet<String> = HashSet::new();

        for m in &msgs {
            let msg_id: String = m.get("message_id");
            let seq: i64 = m.get("sequence_id");
            let mtype: String = m.get("message_type");
            let content_str: String = m.get("content");

            if let Some(p) = prev_seq {
                patina_dst::always!(
                    seq > p,
                    "sequence-strictly-increasing",
                    "conv {conv_id} seq {seq} <= prev {p}"
                );
                if seq <= p {
                    return Err(format!("conv {conv_id} non-increasing sequence_id {seq} <= {p}"));
                }
            }
            prev_seq = Some(seq);

            let unique_msg = seen_msg_ids.insert(msg_id.clone());
            patina_dst::always!(
                unique_msg,
                "unique-message-id",
                "duplicate message_id {msg_id} in conv {conv_id}"
            );
            if !unique_msg {
                return Err(format!("duplicate message_id {msg_id} in conv {conv_id}"));
            }

            let content: Value = serde_json::from_str(&content_str).unwrap_or(Value::Null);
            if mtype == "agent" {
                if let Some(blocks) = content.as_array() {
                    for b in blocks {
                        if b.get("type").and_then(Value::as_str) == Some("tool_use") {
                            if let Some(tid) = b.get("id").and_then(Value::as_str) {
                                let fresh_req = requested_tool_ids.insert(tid.to_string());
                                patina_dst::always!(
                                    fresh_req,
                                    "no-duplicate-tool-use",
                                    "duplicate tool_use_id {tid} in agent messages for {conv_id}"
                                );
                                if !fresh_req {
                                    return Err(format!(
                                        "duplicate tool_use_id {tid} in agent messages for {conv_id}"
                                    ));
                                }
                            }
                        }
                    }
                }
            } else if mtype == "tool" {
                if let Some(tid) = content.get("tool_use_id").and_then(Value::as_str) {
                    let unique_res = if plant_bug == "duplicate-tool" {
                        false
                    } else {
                        seen_tool_results.insert(tid.to_string())
                    };
                    patina_dst::always!(
                        unique_res,
                        "no-duplicate-tool-result",
                        "duplicate tool_result for {tid} in conv {conv_id}"
                    );
                    if !unique_res {
                        return Err(format!(
                            "duplicate tool_result for tool_use_id {tid} in conv {conv_id}"
                        ));
                    }
                    let has_req = requested_tool_ids.contains(tid);
                    patina_dst::always!(
                        has_req,
                        "no-orphan-tool-result",
                        "orphan tool_result for {tid} in conv {conv_id}"
                    );
                    if !has_req {
                        return Err(format!(
                            "orphan tool_result for tool_use_id {tid} in conv {conv_id}"
                        ));
                    }
                }
            }
        }
    }

    pool.close().await;
    patina_dst::emit(
        "db_checked",
        &[("conversations", patina_dst::Value::I64(convs.len() as i64))],
    );
    Ok(convs.len())
}

#[derive(Debug, Deserialize)]
struct CreateConvResp {
    id: String,
}

async fn spawn_phoenix(
    bin: &Path,
    port: u16,
    home_dir: &Path,
    data_dir: &Path,
    db_path: &Path,
    mock_url: &str,
    password: Option<&str>,
) -> std::io::Result<tokio::process::Child> {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home_dir)
        .env("PHOENIX_DATA_DIR", data_dir)
        .env("PHOENIX_DB_PATH", db_path)
        .env("PHOENIX_PORT", port.to_string())
        .env("PHOENIX_BIND", "127.0.0.1")
        .env("PHOENIX_HOST", "127.0.0.1")
        .env("PHOENIX_ALLOW_INSECURE_BIND", "1")
        .env("ANTHROPIC_API_KEY", "sk-ant-test-patina")
        .env("ANTHROPIC_BASE_URL", mock_url)
        .env("PHOENIX_LOG_STDOUT", "false")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(p) = password {
        cmd.env("PHOENIX_PASSWORD", p);
    } else {
        cmd.env_remove("PHOENIX_PASSWORD");
    }
    cmd.spawn()
}

async fn wait_for_server(
    client: &reqwest::Client,
    base_url: &str,
    child: &mut tokio::process::Child,
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("phoenix_ide exited early with status {status}"));
        }
        if let Ok(resp) = client.get(format!("{base_url}/api/deployment")).send().await {
            if resp.status().is_success() {
                let val: Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("deployment json decode failed: {e}"))?;
                return Ok(val);
            }
            if resp.status() == StatusCode::UNAUTHORIZED {
                return Ok(json!({"auth_required": true}));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for phoenix_ide server to become ready".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_conversation_settled(
    client: &reqwest::Client,
    base_url: &str,
    conv_id: &str,
    auth_header: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_state = String::from("unknown");
    loop {
        let mut req = client.get(format!("{base_url}/api/conversations/{conv_id}"));
        if let Some(h) = auth_header {
            req = req.header(header::AUTHORIZATION, h);
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(st) = val
                        .get("conversation")
                        .and_then(|c| c.get("state"))
                        .and_then(|s| s.get("type"))
                        .and_then(Value::as_str)
                    {
                        last_state = st.to_string();
                        if is_settled_state(st) {
                            return Ok(last_state);
                        }
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "conversation {conv_id} did not settle within {:?} (last_state={last_state})",
                timeout
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn stop_child_gracefully(child: &mut tokio::process::Child) -> Result<std::process::ExitStatus, String> {
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
        Ok(Ok(status)) => Ok(status),
        Ok(Err(e)) => Err(format!("wait failed: {e}")),
        Err(_) => {
            let _ = child.kill().await;
            Err("phoenix_ide hung on SIGTERM graceful shutdown".into())
        }
    }
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    let root = work_root();
    let data_dir = root.join("data");
    let home_dir = root.join("home");
    let cwd_dir = root.join("cwd");
    let db_path = data_dir.join("phoenix.db");

    if let Err(e) = std::fs::create_dir_all(&data_dir)
        .and_then(|()| std::fs::create_dir_all(&home_dir))
        .and_then(|()| std::fs::create_dir_all(&cwd_dir))
    {
        eprintln!("setup dirs failed: {e}");
        std::process::exit(if args.allow_io_errors { EXIT_CLEAN_FAULT_ERROR } else { 1 });
    }

    let sample_file = cwd_dir.join("sample.txt");
    if !sample_file.exists() {
        let _ = std::fs::write(&sample_file, "hello phoenix runtime hunt\nline 2\n");
    }

    if !db_path.exists() {
        if let Some(tpl) = &args.template_db {
            if let Err(e) = std::fs::copy(tpl, &db_path) {
                eprintln!("copy template_db failed: {e}");
                std::process::exit(if args.allow_io_errors { EXIT_CLEAN_FAULT_ERROR } else { 1 });
            }
        }
    }

    let ready_marker = root.join("boot1_server_ready");
    let clean_marker = root.join("boot1_clean_shutdown");
    let is_recovery_boot = ready_marker.exists();

    let mock_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm listener");
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}/v1/messages");
    let mock_state = MockLlmState {
        args: args.clone(),
        call_counter: Arc::new(AtomicUsize::new(0)),
        cwd: cwd_dir.clone(),
    };
    let mock_app = Router::new()
        .route("/v1/messages", post(mock_anthropic_messages))
        .with_state(mock_state);
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe port");
    let phoenix_port = probe.local_addr().unwrap().port();
    drop(probe);

    let password = if args.auth { Some("patina-secret-pass") } else { None };
    let auth_header = password.map(|p| format!("Bearer {p}"));

    let mut child = match spawn_phoenix(
        &args.phoenix_bin,
        phoenix_port,
        &home_dir,
        &data_dir,
        &db_path,
        &mock_url,
        password,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to spawn phoenix_ide: {e}");
            std::process::exit(1);
        }
    };

    let base_url = format!("http://127.0.0.1:{phoenix_port}");
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build reqwest client");

    let deployment = match wait_for_server(&client, &base_url, &mut child).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("wait_for_server failed: {e}");
            if args.allow_io_errors {
                if db_path.exists() {
                    if let Err(db_err) = check_db_invariants(&db_path, &args.plant_bug).await {
                        eprintln!("DB INVARIANT VIOLATION AFTER IO ERROR: {db_err}");
                        std::process::exit(1);
                    }
                }
                std::process::exit(EXIT_CLEAN_FAULT_ERROR);
            }
            std::process::exit(1);
        }
    };

    patina_dst::emit(
        "server_ready",
        &[("recovery_boot", patina_dst::Value::Bool(is_recovery_boot))],
    );

    let deployment_info = {
        if password.is_some() {
            let unauth = client
                .get(format!("{base_url}/api/conversations"))
                .send()
                .await
                .expect("unauth request");
            patina_dst::always!(
                unauth.status() == StatusCode::UNAUTHORIZED,
                "auth-rejects-unauthenticated",
                "expected 401, got {}",
                unauth.status()
            );
        }
        let mut req = client.get(format!("{base_url}/api/deployment/observations"));
        if let Some(h) = auth_header.as_deref() {
            req = req.header(header::AUTHORIZATION, h);
        }
        req.send()
            .await
            .expect("deployment observations")
            .json::<Value>()
            .await
            .unwrap_or(json!({}))
    };
    let _ = deployment;

    let unfinished_prev = deployment_info
        .get("unfinished_previous_run")
        .filter(|v| !v.is_null());

    if is_recovery_boot && !clean_marker.exists() {
        let detected = if args.plant_bug == "run-marker" {
            false
        } else {
            unfinished_prev.is_some()
        };
        patina_dst::always!(
            detected,
            "run-marker-detects-crash",
            "recovery boot missed unfinished_previous_run: {deployment_info}"
        );
        if !detected {
            eprintln!("RUN MARKER VIOLATION: expected unfinished_previous_run on recovery boot, got {deployment_info}");
            std::process::exit(1);
        }
        patina_dst::emit("run_marker_checked", &[("detected", patina_dst::Value::Bool(true))]);
    } else if !is_recovery_boot {
        let clean_start = if args.plant_bug == "run-marker" {
            false
        } else {
            unfinished_prev.is_none()
        };
        patina_dst::always!(
            clean_start,
            "run-marker-clean-first-boot",
            "first boot unexpectedly saw unfinished_previous_run: {deployment_info}"
        );
        if !clean_start {
            eprintln!("RUN MARKER VIOLATION: unexpected unfinished_previous_run on fresh boot");
            std::process::exit(1);
        }
        let _ = write_synced_marker(&ready_marker, "ready\n");
    }

    if is_recovery_boot {
        let mut req = client.get(format!("{base_url}/api/conversations"));
        if let Some(h) = auth_header.as_deref() {
            req = req.header(header::AUTHORIZATION, h);
        }
        if let Ok(resp) = req.send().await {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(arr) = val.get("conversations").and_then(Value::as_array) {
                    for c in arr {
                        if let Some(cid) = c.get("id").and_then(Value::as_str) {
                            if let Err(e) = wait_conversation_settled(
                                &client,
                                &base_url,
                                cid,
                                auth_header.as_deref(),
                                Duration::from_secs(45),
                            )
                            .await
                            {
                                eprintln!("RECOVERY SETTLE VIOLATION: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                }
            }
        }
        let _ = stop_child_gracefully(&mut child).await;
        if let Err(e) = check_db_invariants(&db_path, &args.plant_bug).await {
            eprintln!("RECOVERY DB INVARIANT VIOLATION: {e}");
            std::process::exit(1);
        }
        patina_dst::emit("recovery_verified", &[("ok", patina_dst::Value::Bool(true))]);
        std::process::exit(0);
    }

    // Boot 1: discover model
    let mut models_req = client.get(format!("{base_url}/api/models"));
    if let Some(h) = auth_header.as_deref() {
        models_req = models_req.header(header::AUTHORIZATION, h);
    }
    let models_val: Value = match models_req.send().await {
        Ok(r) => r.json().await.unwrap_or(json!({})),
        Err(e) => {
            eprintln!("GET /api/models failed: {e}");
            std::process::exit(if args.allow_io_errors { EXIT_CLEAN_FAULT_ERROR } else { 1 });
        }
    };
    let model_id = models_val
        .get("models")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(Value::as_str))
                .find(|id| id.contains("claude"))
                .or_else(|| arr.first().and_then(|m| m.get("id").and_then(Value::as_str)))
        })
        .unwrap_or("claude-sonnet-4-5")
        .to_string();

    let create_body = json!({
        "cwd": cwd_dir.to_string_lossy(),
        "model": model_id,
        "text": "Run the runtime check",
        "message_id": uuid::Uuid::new_v4().to_string(),
    });
    let mut create_req = client
        .post(format!("{base_url}/api/conversations/new"))
        .json(&create_body);
    if let Some(h) = auth_header.as_deref() {
        create_req = create_req.header(header::AUTHORIZATION, h);
    }
    let create_resp = match create_req.send().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("create conversation HTTP error: {e}");
            std::process::exit(if args.allow_io_errors { EXIT_CLEAN_FAULT_ERROR } else { 1 });
        }
    };
    if !create_resp.status().is_success() {
        let status = create_resp.status();
        let body_txt = create_resp.text().await.unwrap_or_default();
        eprintln!("create conversation failed status={status}: {body_txt}");
        if args.allow_io_errors && status.is_server_error() {
            let _ = check_db_invariants(&db_path, &args.plant_bug).await;
            std::process::exit(EXIT_CLEAN_FAULT_ERROR);
        }
        std::process::exit(1);
    }
    let created_val: Value = create_resp.json().await.expect("parse create resp");
    let conv_id = created_val
        .get("conversation")
        .and_then(|c| c.get("id"))
        .or_else(|| created_val.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("create resp missing conversation.id: {created_val}"))
        .to_string();
    patina_dst::emit("turn_started", &[("tools", patina_dst::Value::I64(args.tools as i64))]);

    let sse_handle = if args.sse {
        let sse_client = client.clone();
        let sse_url = format!("{base_url}/api/conversations/{conv_id}/stream");
        let sse_auth = auth_header.clone();
        let plant = args.plant_bug.clone();
        Some(tokio::spawn(async move {
            let mut req = sse_client.get(&sse_url);
            if let Some(h) = sse_auth.as_deref() {
                req = req.header(header::AUTHORIZATION, h);
            }
            let Ok(resp) = req.send().await else {
                return Ok::<usize, String>(0);
            };
            if !resp.status().is_success() {
                return Ok(0);
            }
            let mut stream = resp.bytes_stream();
            let mut event_count = 0usize;
            let mut buf = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            while tokio::time::Instant::now() < deadline {
                let next = tokio::time::timeout(Duration::from_millis(500), stream.next()).await;
                let Ok(Some(Ok(chunk))) = next else {
                    break;
                };
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos) = buf.find("\n\n") {
                    let frame = buf[..pos].to_string();
                    buf.drain(..pos + 2);
                    for line in frame.lines() {
                        if let Some(data) = line.strip_prefix("data:") {
                            let data = data.trim();
                            if data.is_empty() || data == "ping" {
                                continue;
                            }
                            let val: Value = serde_json::from_str(data)
                                .map_err(|e| format!("invalid SSE JSON: {e} ({data})"))?;
                            let etype = val.get("type").and_then(Value::as_str).unwrap_or("");
                            if event_count == 0 {
                                let saw_init = etype == "init";
                                let init_ok = if plant == "sse-order" { false } else { saw_init };
                                patina_dst::always!(
                                    init_ok,
                                    "sse-init-first",
                                    "first SSE event was {etype}, expected init"
                                );
                                if !init_ok {
                                    return Err(format!("first SSE event was {etype}, expected init"));
                                }
                            }
                            event_count += 1;
                            if etype == "agent_done" {
                                return Ok(event_count);
                            }
                        }
                    }
                }
            }
            Ok(event_count)
        }))
    } else {
        None
    };

    if args.scenario == "steering" {
        let msg_id = uuid::Uuid::new_v4().to_string();
        for _ in 0..2 {
            let mut req = client
                .post(format!("{base_url}/api/conversations/{conv_id}/chat"))
                .json(&json!({
                    "text": "follow up while running",
                    "message_id": msg_id,
                }));
            if let Some(h) = auth_header.as_deref() {
                req = req.header(header::AUTHORIZATION, h);
            }
            let _ = req.send().await;
        }
    }

    if args.cancel_count > 0 {
        if args.cancel_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(args.cancel_delay_ms)).await;
        }
        let mut cancel_handles = Vec::new();
        for _ in 0..args.cancel_count {
            let c = client.clone();
            let u = format!("{base_url}/api/conversations/{conv_id}/cancel");
            let a = auth_header.clone();
            cancel_handles.push(tokio::spawn(async move {
                let mut req = c.post(&u);
                if let Some(h) = a.as_deref() {
                    req = req.header(header::AUTHORIZATION, h);
                }
                let _ = req.send().await;
            }));
        }
        for h in cancel_handles {
            let _ = h.await;
        }
        patina_dst::emit(
            "cancel_sent",
            &[("count", patina_dst::Value::I64(args.cancel_count as i64))],
        );
    }

    // Optional SIGKILL mid-turn + restart recovery test inside the same run!
    if args.kill_restart {
        if args.cancel_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(args.cancel_delay_ms)).await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        if let Some(h) = sse_handle {
            h.abort();
        }
        // Restart phoenix_ide on the SAME data_dir & db_path!
        let mut child2 = spawn_phoenix(
            &args.phoenix_bin,
            phoenix_port,
            &home_dir,
            &data_dir,
            &db_path,
            &mock_url,
            password,
        )
        .await
        .expect("respawn phoenix_ide");
        let dep2 = match wait_for_server(&client, &base_url, &mut child2).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("respawn wait_for_server failed: {e}");
                std::process::exit(if args.allow_io_errors { EXIT_CLEAN_FAULT_ERROR } else { 1 });
            }
        };
        let dep2_info = {
            let _ = dep2;
            let mut req = client.get(format!("{base_url}/api/deployment/observations"));
            if let Some(h) = auth_header.as_deref() {
                req = req.header(header::AUTHORIZATION, h);
            }
            req.send()
                .await
                .expect("dep2 observations")
                .json::<Value>()
                .await
                .unwrap_or(json!({}))
        };
        let detected = if args.plant_bug == "run-marker" {
            false
        } else {
            dep2_info
                .get("unfinished_previous_run")
                .filter(|v| !v.is_null())
                .is_some()
        };
        patina_dst::always!(
            detected,
            "run-marker-detects-sigkill",
            "restart after SIGKILL missed unfinished_previous_run: {dep2_info}"
        );
        if !detected {
            eprintln!("RUN MARKER VIOLATION after SIGKILL: {dep2_info}");
            std::process::exit(1);
        }
        patina_dst::emit("run_marker_checked", &[("detected", patina_dst::Value::Bool(true))]);

        let st = match wait_conversation_settled(
            &client,
            &base_url,
            &conv_id,
            auth_header.as_deref(),
            Duration::from_secs(45),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("RECOVERY SETTLE VIOLATION after SIGKILL: {e}");
                std::process::exit(1);
            }
        };
        patina_dst::emit("turn_settled", &[("state", patina_dst::Value::Str(&st))]);
        let _ = stop_child_gracefully(&mut child2).await;
        if let Err(e) = check_db_invariants(&db_path, &args.plant_bug).await {
            eprintln!("DB INVARIANT VIOLATION after SIGKILL recovery: {e}");
            std::process::exit(1);
        }
        patina_dst::emit("recovery_verified", &[("ok", patina_dst::Value::Bool(true))]);
        std::process::exit(0);
    }

    let final_state = match wait_conversation_settled(
        &client,
        &base_url,
        &conv_id,
        auth_header.as_deref(),
        Duration::from_secs(12),
    )
    .await
    {
        Ok(st) => st,
        Err(e) => {
            eprintln!("SETTLE TIMEOUT VIOLATION: {e}");
            patina_dst::always!(false, "turn-settles-in-time", "{e}");
            std::process::exit(1);
        }
    };
    patina_dst::emit("turn_settled", &[("state", patina_dst::Value::Str(&final_state))]);

    if let Some(h) = sse_handle {
        match h.await {
            Ok(Ok(n)) => {
                patina_dst::emit("sse_checked", &[("events", patina_dst::Value::I64(n as i64))]);
            }
            Ok(Err(e)) => {
                eprintln!("SSE INVARIANT VIOLATION: {e}");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("SSE task panicked: {e}");
                std::process::exit(1);
            }
        }
    }

    if args.clean_shutdown {
        match stop_child_gracefully(&mut child).await {
            Ok(status) => {
                let marker_path = data_dir.join("run-marker.json");
                let len = std::fs::metadata(&marker_path).map(|m| m.len()).unwrap_or(0);
                let cleared = len == 0 && status.success();
                patina_dst::always!(
                    cleared,
                    "run-marker-cleared-on-clean-shutdown",
                    "clean shutdown status={status} marker_len={len}"
                );
                if !cleared {
                    eprintln!("RUN MARKER VIOLATION: clean shutdown status={status} marker_len={len}");
                    std::process::exit(1);
                }
                let _ = write_synced_marker(&clean_marker, "clean\n");
            }
            Err(e) => {
                eprintln!("CLEAN SHUTDOWN VIOLATION: {e}");
                patina_dst::always!(false, "clean-shutdown-bounded", "{e}");
                std::process::exit(1);
            }
        }
    } else {
        let _ = stop_child_gracefully(&mut child).await;
    }

    if let Err(e) = check_db_invariants(&db_path, &args.plant_bug).await {
        eprintln!("DB INVARIANT VIOLATION: {e}");
        std::process::exit(1);
    }

    std::process::exit(0);
}
