use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use patina_dst::Value as PVal;
use phoenix_db::{
    Database, McpOAuthGrantId, McpOAuthLoopbackRegistrationRow, McpOAuthRegistrationRow,
    McpOAuthTokenWrite,
};
use phoenix_mcp::{
    HttpAuth, McpClientManager, McpServerConfig,
    oauth::{
        LoopbackRegistration, OAuthRegistrationRecord, OAuthStore, OAuthTokenRecord,
        OAuthTokenWrite,
    },
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

// Exact DbOAuthStore adapter from crates/phoenix-ide/src/mcp_oauth_store.rs
struct DbOAuthStore {
    db: Database,
}

impl DbOAuthStore {
    fn new(db: Database) -> Self {
        Self { db }
    }
}

fn loopback_registration(row: McpOAuthLoopbackRegistrationRow) -> LoopbackRegistration {
    LoopbackRegistration {
        id: row.id,
        credentials: OAuthRegistrationRecord {
            auth_server: row.auth_server,
            redirect_uri: Some(row.redirect_uri),
            client_id: row.client_id,
            client_secret: row.client_secret,
            token_endpoint_auth_method: row.token_endpoint_auth_method,
        },
    }
}

fn registration_row(record: &OAuthRegistrationRecord) -> McpOAuthRegistrationRow {
    McpOAuthRegistrationRow {
        auth_server: record.auth_server.clone(),
        client_id: record.client_id.clone(),
        client_secret: record.client_secret.clone(),
        token_endpoint_auth_method: record.token_endpoint_auth_method.clone(),
        redirect_uri: record.redirect_uri.clone(),
    }
}

fn token_write(record: &OAuthTokenWrite) -> McpOAuthTokenWrite {
    McpOAuthTokenWrite {
        server_name: record.server_name.clone(),
        loopback_registration_id: record.loopback_registration_id,
        resource_uri: record.resource.clone(),
        scopes: record.scopes.join(" "),
        access_token: record.access_token.clone(),
        refresh_token: record.refresh_token.clone(),
        expires_at: record.expires_at,
    }
}

#[async_trait]
impl OAuthStore for DbOAuthStore {
    async fn registration(
        &self,
        auth_server: &str,
    ) -> Result<Option<OAuthRegistrationRecord>, String> {
        let row = self
            .db
            .get_mcp_oauth_registration(auth_server)
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.map(|row| OAuthRegistrationRecord {
            auth_server: row.auth_server,
            client_id: row.client_id,
            client_secret: row.client_secret,
            token_endpoint_auth_method: row.token_endpoint_auth_method,
            redirect_uri: row.redirect_uri,
        }))
    }

    async fn upsert_registration(&self, record: &OAuthRegistrationRecord) -> Result<(), String> {
        self.db
            .upsert_mcp_oauth_registration(&registration_row(record))
            .await
            .map_err(|e| e.to_string())
    }

    async fn loopback_registration(
        &self,
        auth_server: &str,
        redirect_uri: &str,
    ) -> Result<Option<LoopbackRegistration>, String> {
        self.db
            .get_mcp_oauth_loopback_registration(auth_server, redirect_uri)
            .await
            .map(|row| row.map(loopback_registration))
            .map_err(|e| e.to_string())
    }

    async fn loopback_registration_by_id(&self, id: i64) -> Result<LoopbackRegistration, String> {
        self.db
            .get_mcp_oauth_loopback_registration_by_id(id)
            .await
            .map(loopback_registration)
            .map_err(|e| e.to_string())
    }

    async fn retain_loopback_registration(
        &self,
        record: &OAuthRegistrationRecord,
    ) -> Result<LoopbackRegistration, String> {
        self.db
            .retain_mcp_oauth_loopback_registration(&registration_row(record))
            .await
            .map(loopback_registration)
            .map_err(|e| e.to_string())
    }

    async fn token(&self, server_name: &str) -> Result<Option<OAuthTokenRecord>, String> {
        let row = self
            .db
            .get_mcp_oauth_token(server_name)
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.map(|row| OAuthTokenRecord {
            grant_id: row.grant_id,
            token: OAuthTokenWrite {
                server_name: row.token.server_name,
                loopback_registration_id: row.token.loopback_registration_id,
                resource: row.token.resource_uri,
                scopes: row
                    .token
                    .scopes
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                access_token: row.token.access_token,
                refresh_token: row.token.refresh_token,
                expires_at: row.token.expires_at,
            },
        }))
    }

    async fn replace_token(&self, record: &OAuthTokenWrite) -> Result<McpOAuthGrantId, String> {
        self.db
            .replace_mcp_oauth_token(&token_write(record))
            .await
            .map_err(|e| e.to_string())
    }

    async fn refresh_token(
        &self,
        predecessor: McpOAuthGrantId,
        record: &OAuthTokenWrite,
    ) -> Result<bool, String> {
        self.db
            .refresh_mcp_oauth_token(predecessor, &token_write(record))
            .await
            .map_err(|e| e.to_string())
    }

    async fn delete_token(&self, server_name: &str) -> Result<(), String> {
        self.db
            .delete_mcp_oauth_token(server_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn record_removal(&self, name: &str) -> Result<(), String> {
        self.db
            .record_mcp_oauth_removal(name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn pending_removals(&self) -> Result<Vec<String>, String> {
        self.db
            .pending_mcp_oauth_removals()
            .await
            .map_err(|e| e.to_string())
    }

    async fn cancel_removal(&self, name: &str) -> Result<(), String> {
        self.db
            .cancel_mcp_oauth_removal(name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn complete_removal(&self, name: &str) -> Result<(), String> {
        self.db
            .complete_mcp_oauth_removal(name)
            .await
            .map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Mock Stdio MCP Server (invoked via self-exec with --mock-stdio-server)
// ---------------------------------------------------------------------------

fn run_mock_stdio_server(args: &[String]) {
    let crash_after: Option<usize> = args
        .windows(2)
        .find(|w| w[0] == "--crash-after")
        .and_then(|w| w[1].parse().ok());
    let split_writes = args.iter().any(|a| a == "--split-writes");
    let inject_ping = args.iter().any(|a| a == "--inject-ping");

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut call_count = 0usize;

    let write_line = |out: &mut std::io::Stdout, s: &str| {
        let full = format!("{s}\n");
        let bytes = full.as_bytes();
        if split_writes && bytes.len() > 8 {
            let mid = bytes.len() / 2;
            let _ = out.write_all(&bytes[..mid]);
            let _ = out.flush();
            let _ = out.write_all(&bytes[mid..]);
            let _ = out.flush();
        } else {
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
    };

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg): Result<Value, _> = serde_json::from_str(&line) else {
            continue;
        };
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            // Notification (e.g., notifications/initialized)
            continue;
        };

        if inject_ping {
            // Server-initiated ping with colliding ID!
            let ping = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "ping",
                "params": {}
            });
            write_line(&mut stdout, &ping.to_string());
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "serverInfo": { "name": "mock-stdio", "version": "1.0" }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "echo",
                        "description": "Echo payload",
                        "inputSchema": { "type": "object" }
                    }]
                }
            }),
            "tools/call" => {
                call_count += 1;
                if crash_after.is_some_and(|n| call_count == n) {
                    std::process::exit(1);
                }
                let payload = msg
                    .pointer("/params/arguments/payload")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("echo:{payload}") }]
                    }
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            }),
        };
        write_line(&mut stdout, &resp.to_string());
    }
}

// ---------------------------------------------------------------------------
// Mock Streamable HTTP MCP Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct HttpMockState {
    use_sse: bool,
    inject_notif: bool,
    expire_session_at: Option<usize>,
    retry_429_at: Option<usize>,
    call_counter: Arc<AtomicUsize>,
    session_counter: Arc<AtomicUsize>,
}

async fn handle_mcp_post(
    State(state): State<HttpMockState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let Ok(msg): Result<Value, _> = serde_json::from_str(&body) else {
        return (StatusCode::BAD_REQUEST, "bad json").into_response();
    };
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return (StatusCode::ACCEPTED, "").into_response();
    };
    let Some(id) = msg.get("id").cloned() else {
        return (StatusCode::ACCEPTED, "").into_response();
    };

    if method == "initialize" {
        let sess_num = state.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let reply = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "serverInfo": { "name": "mock-http", "version": "1.0" }
            }
        });
        let mut resp = (StatusCode::OK, reply.to_string()).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut().insert(
            "mcp-session-id",
            HeaderValue::from_str(&format!("sess-{sess_num}")).unwrap(),
        );
        return resp;
    }

    if method == "tools/list" {
        let reply = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [{
                    "name": "echo",
                    "description": "Echo payload",
                    "inputSchema": { "type": "object" }
                }]
            }
        });
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            reply.to_string(),
        )
            .into_response();
    }

    if method == "tools/call" {
        let n = state.call_counter.fetch_add(1, Ordering::Relaxed) + 1;
        if state.expire_session_at == Some(n) && headers.contains_key("mcp-session-id") {
            return (StatusCode::NOT_FOUND, "session expired").into_response();
        }
        if state.retry_429_at == Some(n) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "0")],
                "rate limited",
            )
                .into_response();
        }
        let payload = msg
            .pointer("/params/arguments/payload")
            .and_then(Value::as_str)
            .unwrap_or("");
        let reply = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": format!("echo:{payload}") }]
            }
        });
        if state.use_sse {
            let mut sse = String::new();
            if state.inject_notif {
                let notif = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progress": 1 }
                });
                sse.push_str(&format!("id: evt-{n}-a\ndata: {notif}\n\n"));
            }
            sse.push_str(&format!("id: evt-{n}-b\ndata: {reply}\n\n"));
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from(sse),
            )
                .into_response();
        } else {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                reply.to_string(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "unknown method").into_response()
}

async fn handle_mcp_get() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, "").into_response()
}

async fn handle_mcp_delete() -> Response {
    (StatusCode::OK, "").into_response()
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

async fn run_http_scenario(args: &[String]) -> i32 {
    let prove_fail = args.iter().any(|a| a == "--prove-fail");
    let use_sse = args.iter().any(|a| a == "--sse");
    let inject_notif = args.iter().any(|a| a == "--inject-notif");
    let expire_session_at: Option<usize> = args
        .windows(2)
        .find(|w| w[0] == "--expire-session-at")
        .and_then(|w| w[1].parse().ok());
    let retry_429_at: Option<usize> = args
        .windows(2)
        .find(|w| w[0] == "--retry-429-at")
        .and_then(|w| w[1].parse().ok());
    let calls: usize = args
        .windows(2)
        .find(|w| w[0] == "--calls")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(4);
    let cancel_mid = args.iter().any(|a| a == "--cancel-mid");
    let reload_mid = args.iter().any(|a| a == "--reload-mid");

    let state = HttpMockState {
        use_sse,
        inject_notif,
        expire_session_at,
        retry_429_at,
        call_counter: Arc::new(AtomicUsize::new(0)),
        session_counter: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .with_state(state);

    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind failed: {e}");
            return 1;
        }
    };
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mgr = Arc::new(McpClientManager::new());
    let cfg = McpServerConfig::Http {
        url: format!("http://{addr}/mcp"),
        headers: HashMap::new(),
        auth: HttpAuth::None,
        tool_call_timeout: Duration::from_secs(5),
    };

    let _ = mgr.reload_with_configs(vec![("mock".into(), cfg.clone())]).await;
    mgr.wait_for_servers_settled().await;

    let mut handles = Vec::new();
    for i in 0..calls {
        let mgr_c = Arc::clone(&mgr);
        let do_cancel = cancel_mid && i == calls / 2;
        handles.push(tokio::spawn(async move {
            let call_id = (i + 1) as i64;
            let payload = format!("req-{call_id}");
            patina_dst::emit(
                "mcp.call_start",
                &[("id", PVal::I64(call_id)), ("transport", PVal::Str("http"))],
            );
            let token = CancellationToken::new();
            if do_cancel {
                let t = token.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    t.cancel();
                });
            }
            let res = mgr_c
                .call_tool_cancellable("mock", "echo", json!({ "payload": payload }), token)
                .await;
            let (ok, corrupt) = match &res {
                Ok(text) => {
                    let expected = format!("echo:{payload}");
                    let bad = prove_fail || text != &expected;
                    if bad {
                        patina_dst::always!(
                            false,
                            "http-reply-matches-request",
                            "expected {expected}, got {text}"
                        );
                    }
                    (!bad, bad)
                }
                Err(_) => (false, prove_fail),
            };
            patina_dst::emit(
                "mcp.call_done",
                &[
                    ("id", PVal::I64(call_id)),
                    ("ok", PVal::Bool(ok)),
                    ("corrupt", PVal::Bool(corrupt)),
                ],
            );
            corrupt
        }));
    }

    if reload_mid {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = mgr.reload_with_configs(vec![("mock".into(), cfg.clone())]).await;
    }

    let mut any_corrupt = false;
    for h in handles {
        match h.await {
            Ok(corrupt) => any_corrupt |= corrupt,
            Err(e) => {
                patina_dst::always!(false, "http-task-no-panic", "{e}");
                any_corrupt = true;
            }
        }
    }

    patina_dst::emit("mcp.shutdown_start", &[]);
    mgr.shutdown().await;
    patina_dst::emit("mcp.shutdown_done", &[]);
    server_task.abort();
    patina_dst::emit("mcp.scenario_done", &[]);

    if any_corrupt { 2 } else { 0 }
}

async fn run_stdio_scenario(args: &[String]) -> i32 {
    let prove_fail = args.iter().any(|a| a == "--prove-fail");
    let calls: usize = args
        .windows(2)
        .find(|w| w[0] == "--calls")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(4);
    let cancel_mid = args.iter().any(|a| a == "--cancel-mid");
    let remove_mid = args.iter().any(|a| a == "--remove-mid");

    let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    let mut server_args = vec!["--mock-stdio-server".to_string()];
    if args.iter().any(|a| a == "--split-writes") {
        server_args.push("--split-writes".into());
    }
    if args.iter().any(|a| a == "--inject-ping") {
        server_args.push("--inject-ping".into());
    }
    if let Some(w) = args.windows(2).find(|w| w[0] == "--crash-after") {
        server_args.push("--crash-after".into());
        server_args.push(w[1].clone());
    }

    let mgr = Arc::new(McpClientManager::new());
    let cfg = McpServerConfig::Stdio {
        command: exe,
        args: server_args,
        env: HashMap::new(),
        tool_call_timeout: Duration::from_secs(5),
    };

    let _ = mgr.reload_with_configs(vec![("stdio-mock".into(), cfg)]).await;
    mgr.wait_for_servers_settled().await;

    let mut handles = Vec::new();
    for i in 0..calls {
        let mgr_c = Arc::clone(&mgr);
        let do_cancel = cancel_mid && i == calls / 2;
        handles.push(tokio::spawn(async move {
            let call_id = (i + 1) as i64;
            let payload = format!("stdio-{call_id}");
            patina_dst::emit(
                "mcp.call_start",
                &[
                    ("id", PVal::I64(call_id)),
                    ("transport", PVal::Str("stdio")),
                ],
            );
            let token = CancellationToken::new();
            if do_cancel {
                let t = token.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    t.cancel();
                });
            }
            let res = mgr_c
                .call_tool_cancellable("stdio-mock", "echo", json!({ "payload": payload }), token)
                .await;
            let (ok, corrupt) = match &res {
                Ok(text) => {
                    let expected = format!("echo:{payload}");
                    let bad = prove_fail || text != &expected;
                    if bad {
                        patina_dst::always!(
                            false,
                            "stdio-reply-matches-request",
                            "expected {expected}, got {text}"
                        );
                    }
                    (!bad, bad)
                }
                Err(_) => (false, prove_fail),
            };
            patina_dst::emit(
                "mcp.call_done",
                &[
                    ("id", PVal::I64(call_id)),
                    ("ok", PVal::Bool(ok)),
                    ("corrupt", PVal::Bool(corrupt)),
                ],
            );
            corrupt
        }));
    }

    if remove_mid {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = mgr.reload_with_configs(vec![]).await;
    }

    let mut any_corrupt = false;
    for h in handles {
        match h.await {
            Ok(corrupt) => any_corrupt |= corrupt,
            Err(e) => {
                patina_dst::always!(false, "stdio-task-no-panic", "{e}");
                any_corrupt = true;
            }
        }
    }

    patina_dst::emit("mcp.shutdown_start", &[]);
    mgr.shutdown().await;
    patina_dst::emit("mcp.shutdown_done", &[]);
    patina_dst::emit("mcp.scenario_done", &[]);

    if any_corrupt { 2 } else { 0 }
}

async fn run_oauth_db_scenario(args: &[String]) -> i32 {
    let prove_fail = args.iter().any(|a| a == "--prove-fail");
    let db_path = args
        .windows(2)
        .find(|w| w[0] == "--db")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(|| {
            if std::path::Path::new("/work").exists() {
                PathBuf::from("/work/oauth.db")
            } else {
                PathBuf::from("/tmp/phoenix_oauth_guest.db")
            }
        });

    let rounds: usize = args
        .windows(2)
        .find(|w| w[0] == "--rounds")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(3);

    let template = args
        .windows(2)
        .find(|w| w[0] == "--template")
        .map(|w| PathBuf::from(&w[1]));
    if let Some(tpl) = &template {
        if !db_path.exists() {
            if let Err(e) = std::fs::copy(tpl, &db_path) {
                eprintln!("clean disk/copy template error: {e}");
                return 1;
            }
        }
    }

    // Phase 1: open DB and run OAuth lifecycle ops.
    let db = match Database::open(db_path.to_str().unwrap()).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("clean disk/open error: {e}");
            return 1; // clean fault error (--ok-exit 1)
        }
    };
    if template.is_none() {
        if let Err(e) = phoenix_db::run_pending_migrations(db.pool()).await {
            eprintln!("clean disk/migrate error: {e}");
            return 1;
        }
    }
    let store = DbOAuthStore::new(db);

    let mut last_committed: Option<(McpOAuthGrantId, OAuthTokenWrite)> = None;
    let mut seq = 0i64;

    for r in 0..rounds {
        seq += 1;
        let reg = OAuthRegistrationRecord {
            auth_server: "https://auth.example.com".into(),
            client_id: format!("cid-{r}"),
            client_secret: Some(format!("sec-{r}")),
            token_endpoint_auth_method: "client_secret_post".into(),
            redirect_uri: Some(format!("http://127.0.0.1:400{r}/callback")),
        };
        if let Err(e) = store.upsert_registration(&reg).await {
            eprintln!("clean disk error upsert_registration: {e}");
            return 1;
        }
        let lb = match store.retain_loopback_registration(&reg).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("clean disk error retain_loopback: {e}");
                return 1;
            }
        };

        let tok1 = OAuthTokenWrite {
            server_name: "srv-a".into(),
            loopback_registration_id: Some(lb.id),
            resource: "https://mcp.example.com/api".into(),
            scopes: vec!["read".into(), "write".into()],
            access_token: format!("acc-{r}-1"),
            refresh_token: Some(format!("ref-{r}-1")),
            expires_at: 1_900_000_000 + r as i64,
        };
        let grant1 = match store.replace_token(&tok1).await {
            Ok(g) => g,
            Err(e) => {
                eprintln!("clean disk error replace_token 1: {e}");
                return 1;
            }
        };
        last_committed = Some((grant1, tok1.clone()));

        // Replace with a second grant, making grant1 stale.
        let tok2 = OAuthTokenWrite {
            server_name: "srv-a".into(),
            loopback_registration_id: Some(lb.id),
            resource: "https://mcp.example.com/api".into(),
            scopes: vec!["read".into(), "write".into(), "admin".into()],
            access_token: format!("acc-{r}-2"),
            refresh_token: Some(format!("ref-{r}-2")),
            expires_at: 1_900_000_100 + r as i64,
        };
        let grant2 = match store.replace_token(&tok2).await {
            Ok(g) => g,
            Err(e) => {
                eprintln!("clean disk error replace_token 2: {e}");
                return 1;
            }
        };
        last_committed = Some((grant2, tok2.clone()));

        // Stale predecessor refresh MUST return Ok(false) and MUST NOT overwrite tok2!
        let stale_tok = OAuthTokenWrite {
            access_token: format!("STALE-{r}"),
            ..tok1.clone()
        };
        match store.refresh_token(grant1, &stale_tok).await {
            Ok(applied) => {
                let ok = !applied && !prove_fail;
                patina_dst::always!(
                    ok,
                    "stale-grant-cannot-refresh",
                    "stale grant1 overwrote grant2 (applied={applied})"
                );
                patina_dst::emit(
                    "mcp.oauth_check",
                    &[("seq", PVal::I64(seq)), ("ok", PVal::Bool(ok))],
                );
                if !ok {
                    return 3;
                }
            }
            Err(e) => {
                eprintln!("clean disk error refresh stale: {e}");
                return 1;
            }
        }

        // Valid predecessor refresh MUST succeed.
        let tok3 = OAuthTokenWrite {
            access_token: format!("acc-{r}-3"),
            ..tok2.clone()
        };
        match store.refresh_token(grant2, &tok3).await {
            Ok(applied) => {
                let ok = applied && !prove_fail;
                patina_dst::always!(ok, "valid-grant-refresh-succeeds", "applied={applied}");
                patina_dst::emit(
                    "mcp.oauth_check",
                    &[("seq", PVal::I64(seq + 100)), ("ok", PVal::Bool(ok))],
                );
                if !ok {
                    return 3;
                }
                last_committed = Some((grant2, tok3));
            }
            Err(e) => {
                eprintln!("clean disk error refresh valid: {e}");
                return 1;
            }
        }

        // Test removal record + cancel + complete on srv-b
        let tok_b = OAuthTokenWrite {
            server_name: "srv-b".into(),
            loopback_registration_id: Some(lb.id),
            resource: "https://mcp-b.example.com".into(),
            scopes: vec!["tools".into()],
            access_token: format!("acc-b-{r}"),
            refresh_token: None,
            expires_at: 1_900_000_200,
        };
        if store.replace_token(&tok_b).await.is_err()
            || store.record_removal("srv-b").await.is_err()
            || store.complete_removal("srv-b").await.is_err()
        {
            return 1;
        }
        let rem = match store.pending_removals().await {
            Ok(v) => v,
            Err(_) => return 1,
        };
        let b_tok = match store.token("srv-b").await {
            Ok(t) => t,
            Err(_) => return 1,
        };
        let ok = !rem.iter().any(|s| s == "srv-b") && b_tok.is_none() && !prove_fail;
        patina_dst::always!(
            ok,
            "complete-removal-clears-both",
            "pending={rem:?} token_present={}",
            b_tok.is_some()
        );
        patina_dst::emit(
            "mcp.oauth_check",
            &[("seq", PVal::I64(seq + 200)), ("ok", PVal::Bool(ok))],
        );
        if !ok {
            return 3;
        }
    }

    drop(store);

    // Phase 2: Reopen DB and verify durable state matches last_committed!
    let db2 = match Database::open(db_path.to_str().unwrap()).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("clean disk error reopen: {e}");
            return 1;
        }
    };
    let store2 = DbOAuthStore::new(db2);
    if let Some((expected_grant, expected_tok)) = last_committed {
        match store2.token("srv-a").await {
            Ok(Some(got)) => {
                let ok = got.grant_id == expected_grant
                    && got.token.access_token == expected_tok.access_token
                    && got.token.scopes == expected_tok.scopes
                    && got.token.resource == expected_tok.resource
                    && !prove_fail;
                patina_dst::always!(
                    ok,
                    "reopen-preserves-committed-token",
                    "mismatch after reopen"
                );
                patina_dst::emit(
                    "mcp.oauth_check",
                    &[("seq", PVal::I64(999)), ("ok", PVal::Bool(ok))],
                );
                if !ok {
                    return 3;
                }
            }
            Ok(None) => {
                patina_dst::always!(false, "reopen-preserves-committed-token", "token vanished!");
                patina_dst::emit(
                    "mcp.oauth_check",
                    &[("seq", PVal::I64(999)), ("ok", PVal::Bool(false))],
                );
                return 3;
            }
            Err(_) => return 1,
        }
    }

    patina_dst::emit("mcp.scenario_done", &[]);
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--mock-stdio-server") {
        run_mock_stdio_server(&args);
        return;
    }

    let mode = args
        .windows(2)
        .find(|w| w[0] == "--mode")
        .map(|w| w[1].as_str())
        .unwrap_or("http");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let code = rt.block_on(async {
        match mode {
            "http" => run_http_scenario(&args).await,
            "stdio" => run_stdio_scenario(&args).await,
            "oauth-db" => run_oauth_db_scenario(&args).await,
            "init-template" => {
                let db_path = args
                    .windows(2)
                    .find(|w| w[0] == "--db")
                    .map(|w| w[1].clone())
                    .expect("--db required");
                let db = Database::open(&db_path).await.expect("open template db");
                phoenix_db::run_pending_migrations(db.pool())
                    .await
                    .expect("migrate template db");
                db.pool().close().await;
                0
            }
            other => {
                eprintln!("unknown mode: {other}");
                2
            }
        }
    });
    std::process::exit(code);
}
