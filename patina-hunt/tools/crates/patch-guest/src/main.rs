use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use patina_dst::Value;
use phoenix_core::llm_service::{CompletionService, LlmSelector};
use phoenix_core::work_scope::WorkScopeId;
use phoenix_tools::patch::{Operation, PatchPlanner, PatchRequest, PatchTool};
use phoenix_tools::{BashHandleRegistry, BrowserSessionManager, TmuxRegistry, Tool, ToolContext};
use serde_json::json;
use tokio_util::sync::CancellationToken;

/// Exit code for transient setup/verification I/O error under injected disk faults
/// (passed via `--ok-exit 42` to Patina so we don't confuse harness read/setup EIO
/// with a real PatchTool bug).
const EXIT_HARNESS_IO: i32 = 42;

struct NoLlm;
impl LlmSelector for NoLlm {
    fn get(&self, _model_id: &str) -> Option<Arc<dyn CompletionService>> {
        None
    }
    fn default_service(&self) -> Option<Arc<dyn CompletionService>> {
        None
    }
}

fn make_ctx(working_dir: PathBuf) -> ToolContext {
    ToolContext::new(
        CancellationToken::new(),
        "patch-guest-conv".to_string(),
        working_dir,
        Arc::new(BrowserSessionManager::default()),
        Arc::new(BashHandleRegistry::new()),
        Arc::new(NoLlm),
        phoenix_terminal::ActiveTerminals::new(),
        Arc::new(TmuxRegistry::new()),
        None,
        WorkScopeId::parse("patch-guest-work").unwrap(),
    )
}

fn build_initial_content(lines: usize, seed: u64) -> String {
    let mut s = String::with_capacity(lines * 64);
    for i in 0..lines {
        s.push_str(&format!(
            "line_{i:04}: payload_seed_{seed}_block_{:04}_end_marker\n",
            i * 7 + (seed as usize % 13)
        ));
    }
    s
}

fn sync_file_and_dir(path: &Path, content: &str) -> std::io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed: u64 = parse_arg(&args, "--seed")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let lines: usize = parse_arg(&args, "--lines")
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    let steps: usize = parse_arg(&args, "--steps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let plant_bug = args.iter().any(|a| a == "--plant-bug");
    let work_root = parse_arg(&args, "--workdir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/work/patch_guest"));

    if fs::create_dir_all(&work_root).is_err() {
        std::process::exit(EXIT_HARNESS_IO);
    }

    let target = work_root.join("target.txt");
    let init_marker = work_root.join("init.done");

    // Precompute all valid states along the deterministic patch sequence:
    // valid_states[0] = initial content, valid_states[k] = after step k.
    let initial = build_initial_content(lines, seed);
    let mut valid_states = vec![initial.clone()];
    let mut ref_planner = PatchPlanner::new();
    let mut step_requests = Vec::with_capacity(steps);

    for step in 0..steps {
        let target_line_idx = ((seed as usize).wrapping_add(step * 17)) % lines;
        let old_line = format!(
            "line_{target_line_idx:04}: payload_seed_{seed}_block_{:04}_end_marker\n",
            target_line_idx * 7 + (seed as usize % 13)
        );
        let new_line = format!(
            "line_{target_line_idx:04}: PATCHED_STEP_{step}_SEED_{seed}_NEW_DATA_{}\n",
            "X".repeat(64)
        );
        let req = PatchRequest {
            operation: Operation::Replace,
            old_text: Some(old_line),
            new_text: Some(new_line),
            replace_all: false,
            to_clipboard: Some(format!("clip_{step}")),
            from_clipboard: None,
            reindent: None,
        };
        let prev = valid_states.last().unwrap();
        let planned = ref_planner
            .plan(&target, Some(prev), std::slice::from_ref(&req))
            .expect("reference plan must succeed");
        valid_states.push(planned.resulting_content);
        step_requests.push(req);
    }

    // Check if we rebooted after a crash (init.done already exists).
    if init_marker.exists() {
        let disk_content = match fs::read_to_string(&target) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("post-crash read error (transient EIO): {e}");
                std::process::exit(EXIT_HARNESS_IO);
            }
        };
        let is_valid = !plant_bug && valid_states.iter().any(|s| s == &disk_content);
        if !is_valid {
            patina_dst::emit("patch.torn_file", &[("step", Value::I64(0))]);
            patina_dst::always!(
                false,
                "patch-crash-atomicity",
                "target.txt is torn/truncated after crash: len={} (expected one of {:?})",
                disk_content.len(),
                valid_states.iter().map(|s| s.len()).collect::<Vec<_>>()
            );
            eprintln!(
                "VIOLATION: target.txt is torn/truncated after crash! disk_len={} valid_lens={:?}",
                disk_content.len(),
                valid_states.iter().map(|s| s.len()).collect::<Vec<_>>()
            );
            std::process::exit(10);
        }
        // On reboot, if file is intact, we're done verifying crash recovery!
        patina_dst::emit("patch.ok", &[("step", Value::I64(999))]);
        return;
    }

    // Fresh boot: durably create target.txt and init.done BEFORE invoking PatchTool.
    if sync_file_and_dir(&target, &initial).is_err() || sync_file_and_dir(&init_marker, "ok").is_err()
    {
        std::process::exit(EXIT_HARNESS_IO);
    }
    patina_dst::emit("patch.init", &[("step", Value::I64(0))]);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let tool = PatchTool::unrestricted();
    let mut current_expected = initial;
    let mut live_ref_planner = PatchPlanner::new();

    for (step, req) in step_requests.iter().enumerate() {
        let step_i64 = step as i64;
        patina_dst::emit("patch.attempt", &[("step", Value::I64(step_i64))]);

        let next_expected = live_ref_planner
            .plan(&target, Some(&current_expected), std::slice::from_ref(req))
            .expect("live reference plan must succeed")
            .resulting_content;

        let ctx = make_ctx(work_root.clone());
        let input = json!({
            "path": "target.txt",
            "patches": [{
                "operation": "replace",
                "oldText": req.old_text,
                "newText": req.new_text,
                "toClipboard": req.to_clipboard,
            }]
        });

        let out = rt.block_on(tool.run(input, ctx));

        let disk_content = match fs::read_to_string(&target) {
            Ok(c) => c,
            Err(_) => {
                // Transient EIO on verification read -> ignore this run.
                std::process::exit(EXIT_HARNESS_IO);
            }
        };

        if out.is_success() {
            patina_dst::emit("patch.ok", &[("step", Value::I64(step_i64))]);
            if plant_bug || disk_content != next_expected {
                patina_dst::emit("patch.success_mismatch", &[("step", Value::I64(step_i64))]);
                patina_dst::always!(
                    false,
                    "patch-success-matches-disk",
                    "step {step}: disk len {} != expected len {}",
                    disk_content.len(),
                    next_expected.len()
                );
                eprintln!(
                    "VIOLATION: PatchTool returned Success at step {step} but disk content mismatches! disk_len={} expected_len={}",
                    disk_content.len(),
                    next_expected.len()
                );
                std::process::exit(12);
            }
            current_expected = next_expected;
        } else {
            patina_dst::emit("patch.err", &[("step", Value::I64(step_i64))]);
            // CRITICAL ATOMICITY INVARIANT:
            // If PatchTool returned Error, the existing file on disk MUST remain intact
            // with `current_expected` — never truncated to 0 bytes or torn!
            if plant_bug || disk_content != current_expected {
                patina_dst::emit("patch.error_corrupted", &[("step", Value::I64(step_i64))]);
                patina_dst::always!(
                    false,
                    "patch-error-leaves-file-intact",
                    "step {step}: PatchTool returned Error ({}) but target.txt was corrupted: disk_len={} expected_len={}",
                    out.output(),
                    disk_content.len(),
                    current_expected.len()
                );
                eprintln!(
                    "VIOLATION: PatchTool returned Error at step {step} ({}) but corrupted/truncated target.txt! disk_len={} expected_len={}",
                    out.output(),
                    disk_content.len(),
                    current_expected.len()
                );
                std::process::exit(11);
            }

            // Clipboard rollback invariant: if step failed, clip_{step} must NOT be visible.
            let ctx2 = make_ctx(work_root.clone());
            let probe = rt.block_on(tool.run(
                json!({
                    "path": "target.txt",
                    "patches": [{
                        "operation": "append_eof",
                        "fromClipboard": format!("clip_{step}"),
                    }]
                }),
                ctx2,
            ));
            if probe.is_success() {
                patina_dst::emit("patch.clipboard_leak", &[("step", Value::I64(step_i64))]);
                patina_dst::always!(
                    false,
                    "patch-clipboard-rollback",
                    "step {step}: failed patch leaked clipboard clip_{step}"
                );
                std::process::exit(13);
            }
        }
    }
}
