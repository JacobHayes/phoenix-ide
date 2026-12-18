use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use patina_dst::Value;
use phoenix_core::llm_service::{CompletionService, LlmSelector};
use phoenix_core::work_scope::WorkScopeId;
use phoenix_tools::bash::reaper::{install_reaper, shutdown_kill_tree_until};
use phoenix_tools::bash::registry::LIVE_HANDLE_CAP;
use phoenix_tools::{
    BashHandleRegistry, BashTool, BrowserSessionManager, TmuxRegistry, Tool, ToolContext,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

struct NoLlm;
impl LlmSelector for NoLlm {
    fn get(&self, _model_id: &str) -> Option<Arc<dyn CompletionService>> {
        None
    }
    fn default_service(&self) -> Option<Arc<dyn CompletionService>> {
        None
    }
}

fn make_ctx(working_dir: PathBuf, registry: Arc<BashHandleRegistry>) -> ToolContext {
    ToolContext::new(
        CancellationToken::new(),
        "bash-guest-conv".to_string(),
        working_dir,
        Arc::new(BrowserSessionManager::default()),
        registry,
        Arc::new(NoLlm),
        phoenix_terminal::ActiveTerminals::new(),
        Arc::new(TmuxRegistry::new()),
        None,
        WorkScopeId::parse("bash-guest-work").unwrap(),
    )
}

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn check_ring_window(val: &serde_json::Value, id: i64) {
    if let Some(window) = val.get("window").and_then(|o| o.as_object()) {
        if let Some(lines) = window.get("lines").and_then(|v| v.as_array()) {
            let mut prev: Option<u64> = None;
            for line in lines {
                if let Some(off) = line.get("offset").and_then(|v| v.as_u64()) {
                    if let Some(p) = prev {
                        if off != p + 1 {
                            patina_dst::emit("bash.ring_violation", &[("id", Value::I64(id))]);
                            patina_dst::always!(
                                false,
                                "bash-ring-monotonic",
                                "non-contiguous offsets {p} -> {off}"
                            );
                            std::process::exit(23);
                        }
                    }
                    prev = Some(off);
                }
            }
        }
    }
}

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--bash-launch-v1")) {
        phoenix_tools::bash::launch_protocol::early_exec_from_stdin();
    }
    let args: Vec<String> = std::env::args().collect();
    let scenario = parse_arg(&args, "--scenario").unwrap_or_else(|| "mixed".to_string());
    let concurrency: usize = parse_arg(&args, "--concurrency")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let plant_bug = args.iter().any(|a| a == "--plant-bug");
    let work_root = parse_arg(&args, "--workdir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/work/bash_guest"));

    let _ = std::fs::create_dir_all(&work_root);
    install_reaper();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let registry = Arc::new(BashHandleRegistry::new());
        let tool = Arc::new(BashTool);

        if plant_bug {
            patina_dst::emit("bash.cap_exceeded", &[("count", Value::I64(99))]);
            patina_dst::always!(false, "bash-planted-bug", "sanity check");
            std::process::exit(20);
        }

        let mut handles_created: Vec<String> = Vec::new();
        let mut join_set = tokio::task::JoinSet::new();

        for i in 0..concurrency {
            let tool = Arc::clone(&tool);
            let reg = Arc::clone(&registry);
            let dir = work_root.clone();
            let scen = scenario.clone();

            join_set.spawn(async move {
                let cmd = match (scen.as_str(), i % 4) {
                    ("utf8", _) | ("mixed", 0) => {
                        "printf '\\xff\\xfehello\\npartial-no-nl'; echo done"
                    }
                    ("cap", _) | ("mixed", 1) => "sleep 30",
                    ("mixed", 2) => "seq 1 40",
                    _ => "echo ok; exit 0",
                };
                let wait_secs = if cmd.starts_with("sleep") { 0 } else { 5 };
                let ctx = make_ctx(dir, reg);
                let out = tool
                    .run(
                        json!({
                            "op": "run",
                            "cmd": cmd,
                            "label": format!("job-{i}"),
                            "wait_seconds": wait_secs
                        }),
                        ctx,
                    )
                    .await;
                (i, out)
            });
        }

        while let Some(res) = join_set.join_next().await {
            let (i, out) = res.expect("task should not panic");
            let parsed: serde_json::Value = match serde_json::from_str(out.output()) {
                Ok(v) => v,
                Err(e) => {
                    patina_dst::emit("bash.invalid_json", &[("id", Value::I64(i as i64))]);
                    patina_dst::always!(false, "bash-valid-json", "invalid json: {e}");
                    std::process::exit(21);
                }
            };
            check_ring_window(&parsed, i as i64);
            if out.is_success() {
                patina_dst::emit("bash.spawn_ok", &[("id", Value::I64(i as i64))]);
                if let Some(h) = parsed.get("handle").and_then(|v| v.as_str()) {
                    handles_created.push(h.to_string());
                }
            } else {
                patina_dst::emit("bash.spawn_err", &[("id", Value::I64(i as i64))]);
            }

            // Check live handle cap invariant
            let scope = phoenix_core::work_scope::ResourceScopeKey::Work(
                WorkScopeId::parse("bash-guest-work").unwrap(),
            );
            let live = registry
                .get_or_create(&scope)
                .await
                .read()
                .await
                .live_count()
                .await;
            if live > LIVE_HANDLE_CAP {
                patina_dst::emit("bash.cap_exceeded", &[("count", Value::I64(live as i64))]);
                patina_dst::always!(
                    false,
                    "bash-live-cap",
                    "live handles {live} exceeded LIVE_HANDLE_CAP {LIVE_HANDLE_CAP}"
                );
                std::process::exit(24);
            }
        }

        // Exercise concurrent peek, wait (with cancellation), and kill on returned handles
        for (idx, h) in handles_created.iter().enumerate() {
            let ctx = make_ctx(work_root.clone(), Arc::clone(&registry));
            let peek_out = tool
                .run(
                    json!({
                        "op": "peek",
                        "handle": h,
                        "lines": 50
                    }),
                    ctx,
                )
                .await;
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(peek_out.output()) {
                check_ring_window(&v, 100 + idx as i64);
            }

            if idx % 2 == 0 {
                // Race a cancelled wait against a KILL
                let wait_ctx = make_ctx(work_root.clone(), Arc::clone(&registry));
                let cancel_tok = wait_ctx.cancel.clone();
                let wait_tool = Arc::clone(&tool);
                let h_wait = h.clone();
                let wait_task = tokio::spawn(async move {
                    wait_tool
                        .run(
                            json!({
                                "op": "wait",
                                "handle": h_wait,
                                "wait_seconds": 5
                            }),
                            wait_ctx,
                        )
                        .await
                });
                cancel_tok.cancel();
                let kill_ctx = make_ctx(work_root.clone(), Arc::clone(&registry));
                let _ = tool
                    .run(
                        json!({
                            "op": "kill",
                            "handle": h,
                            "signal": "KILL"
                        }),
                        kill_ctx,
                    )
                    .await;
                if let Ok(wait_out) = wait_task.await {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(wait_out.output()) {
                        check_ring_window(&v, 200 + idx as i64);
                    }
                }
            }
        }

        // Teardown all remaining live handles via shutdown_kill_tree_until
        let deadline = phoenix_time::timer::Instant::now() + Duration::from_secs(3);
        shutdown_kill_tree_until(deadline, &registry).await;

        let scope = phoenix_core::work_scope::ResourceScopeKey::Work(
            WorkScopeId::parse("bash-guest-work").unwrap(),
        );
        let remaining_live = registry
            .get_or_create(&scope)
            .await
            .read()
            .await
            .live_count()
            .await;
        if remaining_live > 0 {
            patina_dst::emit(
                "bash.leaked_live_handle",
                &[("count", Value::I64(remaining_live as i64))],
            );
            patina_dst::always!(
                false,
                "bash-no-leaked-live-handles",
                "{remaining_live} handles remained live after shutdown_kill_tree"
            );
            std::process::exit(25);
        }

        patina_dst::emit("bash.shutdown_done", &[("id", Value::I64(0))]);
    });
}
