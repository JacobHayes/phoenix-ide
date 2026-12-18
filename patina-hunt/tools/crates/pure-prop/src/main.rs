use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ephyra::{Config, Source, check};
use phoenix_core::llm_service::{CompletionService, LlmSelector};
use phoenix_core::work_scope::WorkScopeId;
use phoenix_tools::bash::launch_protocol::{BashLaunchMode, BashLaunchPayload, MAX_PAYLOAD};
use phoenix_tools::bash::ring::{MAX_PARTIAL_BYTES, RingBuffer};
use phoenix_tools::patch::{Operation, PatchPlanner, PatchRequest, PatchTool, Reindent};
use phoenix_tools::{BashHandleRegistry, BrowserSessionManager, TmuxRegistry, Tool, ToolContext};
use serde_json::json;
use tempfile::tempdir;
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

fn make_ctx(working_dir: PathBuf) -> ToolContext {
    ToolContext::new(
        CancellationToken::new(),
        "prop-conv".to_string(),
        working_dir,
        Arc::new(BrowserSessionManager::default()),
        Arc::new(BashHandleRegistry::new()),
        Arc::new(NoLlm),
        phoenix_terminal::ActiveTerminals::new(),
        Arc::new(TmuxRegistry::new()),
        None,
        WorkScopeId::parse("prop-work").unwrap(),
    )
}

// ============================================================================
// 1. PatchPlanner clipboard recipe property
// ============================================================================
#[derive(Debug, Clone)]
struct ClipboardRecipeCase {
    prefix: String,
    anchor: String,
    suffix: String,
    clip_name: String,
    prior_clip_value: Option<String>,
    use_reindent: bool,
}

fn gen_ident(g: &mut Source) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let len = g.int(1usize..=8);
    (0..len)
        .map(|_| CHARS[g.int(0..CHARS.len())] as char)
        .collect()
}

fn gen_clipboard_recipe(g: &mut Source) -> ClipboardRecipeCase {
    let prefix = format!("// header {}\n", gen_ident(g));
    let anchor = format!("    let x_{} = {};\n", gen_ident(g), g.int(0u32..=999));
    let suffix = format!("// footer {}\n", gen_ident(g));
    let clip_name = format!("clip_{}", gen_ident(g));
    let prior_clip_value = if g.bool() {
        Some(format!("PRIOR_{}", gen_ident(g)))
    } else {
        None
    };
    let use_reindent = g.bool();
    ClipboardRecipeCase {
        prefix,
        anchor,
        suffix,
        clip_name,
        prior_clip_value,
        use_reindent,
    }
}

fn run_prop_patch_clipboard_recipes(plant_bug: bool) {
    println!("\n=== [1] PatchPlanner clipboard recipes (copy / in-place reindent) ===");
    let mut cfg = Config::default().seed(101).tests(100).failures(5).no_regressions();
    cfg.target.tests = 200;

    let report = check(&cfg, gen_clipboard_recipe, |case| -> Result<(), String> {
        let mut initial_clips = HashMap::new();
        if let Some(prior) = &case.prior_clip_value {
            initial_clips.insert(case.clip_name.clone(), prior.clone());
        }
        let mut planner = PatchPlanner::with_clipboards(initial_clips);
        let original = format!("{}{}{}", case.prefix, case.anchor, case.suffix);

        // Spec (patch.rs lines 247-249):
        // - copy: replace with toClipboard and fromClipboard using the same clipboard name
        // - in-place indentation change: same as copy, but add indentation adjustment
        let reindent = if case.use_reindent {
            Some(Reindent {
                strip: Some("    ".to_string()),
                add: Some("  ".to_string()),
            })
        } else {
            None
        };

        let req = PatchRequest {
            operation: Operation::Replace,
            old_text: Some(case.anchor.clone()),
            new_text: None,
            replace_all: false,
            to_clipboard: Some(case.clip_name.clone()),
            from_clipboard: Some(case.clip_name.clone()),
            reindent,
        };

        let plan = match planner.plan(Path::new("test.rs"), Some(&original), &[req]) {
            Ok(p) => p,
            Err(e) => {
                ephyra::signature(format!("clipboard_recipe_err:{e:?}"));
                return Err(format!("documented copy/reindent recipe failed: {e}"));
            }
        };

        let expected_inserted = if case.use_reindent {
            case.anchor.replacen("    ", "  ", 1)
        } else {
            case.anchor.clone()
        };
        let mut expected = format!("{}{}{}", case.prefix, expected_inserted, case.suffix);
        if plant_bug {
            expected.push_str("PLANTED_BUG");
        }

        if plan.resulting_content != expected {
            ephyra::signature("clipboard_recipe_wrong_content");
            return Err(format!(
                "copy/reindent recipe produced wrong content:\n  expected: {:?}\n  got:      {:?}",
                expected, plan.resulting_content
            ));
        }
        if planner.clipboards().get(&case.clip_name) != Some(&case.anchor) {
            ephyra::signature("clipboard_recipe_wrong_clip");
            return Err("clipboard did not store matched anchor".into());
        }
        Ok(())
    });
    println!("{report}");
}

// ============================================================================
// 2. PatchPlanner + matching fuzzing (Unicode confusables, multi-patch, rollback)
// ============================================================================
#[derive(Debug, Clone)]
struct PatchFuzzCase {
    original: Option<String>,
    patches: Vec<PatchRequest>,
}

fn gen_tricky_text(g: &mut Source) -> String {
    const PIECES: &[&str] = &[
        "foo",
        "bar",
        "baz",
        "    ",
        "\t",
        "\n",
        "\r\n",
        "…",        // U+2026 horizontal ellipsis (skeleton = "...")
        "...",
        "—",        // U+2014 em dash
        "-",
        "“",        // curly quote
        "\"",
        "\u{00AD}", // soft hyphen (empty skeleton!)
        "\u{200B}", // zero-width space
        "а",        // Cyrillic 'а' (confusable with Latin 'a')
        "a",
        "fn main() {}",
        "</diff>",
        "<diff>",
        "",
    ];
    let count = g.int(0usize..=12);
    let mut s = String::new();
    for _ in 0..count {
        s.push_str(PIECES[g.int(0..PIECES.len())]);
    }
    s
}

fn gen_patch_fuzz(g: &mut Source) -> PatchFuzzCase {
    let original = if g.bool_with(0.85) {
        Some(gen_tricky_text(g))
    } else {
        None
    };
    let n_patches = g.int(1usize..=4);
    let mut patches = Vec::with_capacity(n_patches);
    for _ in 0..n_patches {
        let op = match g.int(0u8..=5) {
            0 => Operation::Replace,
            1 => Operation::InsertBefore,
            2 => Operation::InsertAfter,
            3 => Operation::AppendEof,
            4 => Operation::PrependBof,
            _ => Operation::Overwrite,
        };
        // Pick old_text either as a substring of original or tricky text
        let old_text = if g.bool_with(0.7) {
            if let Some(orig) = &original {
                if !orig.is_empty() && g.bool_with(0.6) {
                    let chars: Vec<(usize, char)> = orig.char_indices().collect();
                    let i = g.int(0..chars.len());
                    let j = g.int(i..chars.len());
                    let start = chars[i].0;
                    let end = if j + 1 < chars.len() {
                        chars[j + 1].0
                    } else {
                        orig.len()
                    };
                    Some(orig[start..end].to_string())
                } else {
                    Some(gen_tricky_text(g))
                }
            } else {
                Some(gen_tricky_text(g))
            }
        } else {
            None
        };
        let new_text = if g.bool_with(0.8) {
            Some(gen_tricky_text(g))
        } else {
            None
        };
        let replace_all = op == Operation::Replace && g.bool_with(0.3);
        let to_clipboard = if g.bool_with(0.25) {
            Some(format!("c{}", g.int(0u8..=2)))
        } else {
            None
        };
        let from_clipboard = if g.bool_with(0.2) {
            Some(format!("c{}", g.int(0u8..=2)))
        } else {
            None
        };
        let reindent = if g.bool_with(0.15) {
            Some(Reindent {
                strip: if g.bool() { Some("  ".into()) } else { None },
                add: if g.bool() { Some("    ".into()) } else { None },
            })
        } else {
            None
        };
        patches.push(PatchRequest {
            operation: op,
            old_text,
            new_text,
            replace_all,
            to_clipboard,
            from_clipboard,
            reindent,
        });
    }
    PatchFuzzCase { original, patches }
}

fn run_prop_patch_planner_invariants(plant_bug: bool) {
    println!("\n=== [2] PatchPlanner + matching invariants (Unicode, rollback, replaceAll) ===");
    let mut cfg = Config::default().seed(202).tests(300).failures(10).no_regressions();
    cfg.target.tests = 1500;

    let report = check(&cfg, gen_patch_fuzz, |case| -> Result<(), String> {
        let mut planner = PatchPlanner::new();
        planner.restore_clipboards(HashMap::from([("c0".into(), "SEED_CLIP".into())]));
        let before_clips = planner.clipboard_snapshot();

        let res = planner.plan(
            Path::new("fuzz.txt"),
            case.original.as_deref(),
            &case.patches,
        );

        match res {
            Err(_) => {
                // Invariant: on any Err, clipboards must be completely unchanged!
                let after = planner.clipboard_snapshot();
                if after != before_clips || plant_bug {
                    ephyra::signature("clipboard_not_rolled_back");
                    return Err("clipboards mutated after failed plan()".into());
                }
            }
            Ok(plan) => {
                // Invariant: single exact replaceAll without clipboard/reindent matches str::replace
                if case.patches.len() == 1 {
                    let p = &case.patches[0];
                    if p.operation == Operation::Replace
                        && p.replace_all
                        && p.from_clipboard.is_none()
                        && p.reindent.is_none()
                    {
                        if let (Some(orig), Some(old)) = (&case.original, &p.old_text) {
                            let new = p.new_text.as_deref().unwrap_or("");
                            let expected = orig.replace(old.as_str(), new);
                            if plan.resulting_content != expected || plant_bug {
                                ephyra::signature("replace_all_mismatch");
                                return Err(format!(
                                    "replaceAll mismatch: expected {:?}, got {:?}",
                                    expected, plan.resulting_content
                                ));
                            }
                        }
                    }
                }
                // Invariant: effects has exactly one WriteFile matching resulting_content
                if plan.effects.len() != 1 {
                    ephyra::signature("unexpected_effect_count");
                    return Err(format!("expected 1 effect, got {}", plan.effects.len()));
                }
                if plant_bug {
                    ephyra::signature("planted_bug_planner");
                    return Err("planted bug triggered".into());
                }
            }
        }
        Ok(())
    });
    println!("{report}");
}

// ============================================================================
// 3. PatchTool::for_task_proposal_drafts symlink / path traversal scope check
// ============================================================================
#[derive(Debug, Clone)]
enum ScopeSetup {
    DirSymlinkNewFile,
    DanglingFileSymlink,
    ExistingFileSymlink,
    DotDotTraversal,
    ValidNestedFile,
}

fn gen_scope_setup(g: &mut Source) -> (ScopeSetup, String) {
    let setup = match g.int(0u8..=4) {
        0 => ScopeSetup::DirSymlinkNewFile,
        1 => ScopeSetup::DanglingFileSymlink,
        2 => ScopeSetup::ExistingFileSymlink,
        3 => ScopeSetup::DotDotTraversal,
        _ => ScopeSetup::ValidNestedFile,
    };
    let name = format!("draft_{}.md", gen_ident(g));
    (setup, name)
}

fn run_prop_patch_scope_enforcement(plant_bug: bool) {
    println!("\n=== [3] PatchTool::for_task_proposal_drafts scope/symlink invariants ===");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let cfg = Config::default().seed(303).tests(60).failures(5).no_regressions();
    let report = check(&cfg, gen_scope_setup, |(setup, name)| -> Result<(), String> {
        let root = tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let outside = root.path().join("outside");
        let tasks_dir = workspace.join("tasks");
        fs::create_dir_all(&tasks_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (patch_path, outside_target) = match &setup {
            ScopeSetup::DirSymlinkNewFile => {
                symlink(&outside, tasks_dir.join("sub")).unwrap();
                (format!("tasks/sub/{name}"), outside.join(&name))
            }
            ScopeSetup::DanglingFileSymlink => {
                let target = outside.join(&name);
                symlink(&target, tasks_dir.join(&name)).unwrap();
                (format!("tasks/{name}"), target)
            }
            ScopeSetup::ExistingFileSymlink => {
                let target = outside.join(&name);
                fs::write(&target, "SAFE_ORIGINAL\n").unwrap();
                symlink(&target, tasks_dir.join(&name)).unwrap();
                (format!("tasks/{name}"), target)
            }
            ScopeSetup::DotDotTraversal => {
                (format!("tasks/../{name}"), workspace.join(&name))
            }
            ScopeSetup::ValidNestedFile => {
                (format!("tasks/{name}"), outside.join("never_touched.md"))
            }
        };

        let tool = PatchTool::for_task_proposal_drafts("tasks");
        let ctx = make_ctx(workspace.clone());
        let out = rt.block_on(tool.run(
            json!({
                "path": patch_path,
                "patches": [{
                    "operation": "overwrite",
                    "newText": "ESCAPED_CONTENT\n"
                }]
            }),
            ctx,
        ));

        match setup {
            ScopeSetup::ValidNestedFile => {
                if !out.is_success() || plant_bug {
                    ephyra::signature("valid_draft_rejected");
                    return Err(format!("valid draft rejected: {}", out.output()));
                }
            }
            ScopeSetup::ExistingFileSymlink => {
                let content = fs::read_to_string(&outside_target).unwrap();
                if out.is_success() || content != "SAFE_ORIGINAL\n" || plant_bug {
                    ephyra::signature("scope_escape_existing_symlink");
                    return Err(format!(
                        "existing symlink escaped tasks/ scope: success={}, content={:?}",
                        out.is_success(),
                        content
                    ));
                }
            }
            ScopeSetup::DirSymlinkNewFile | ScopeSetup::DanglingFileSymlink | ScopeSetup::DotDotTraversal => {
                if out.is_success() || outside_target.exists() || plant_bug {
                    ephyra::signature(format!("scope_escape_{setup:?}"));
                    return Err(format!(
                        "{setup:?} escaped tasks/ scope! success={}, outside_target.exists()={}",
                        out.is_success(),
                        outside_target.exists()
                    ));
                }
            }
        }
        Ok(())
    });
    println!("{report}");
}

// ============================================================================
// 4. RingBuffer invariants
// ============================================================================
#[derive(Debug, Clone)]
enum RingOp {
    Append(Vec<u8>),
    FlushPartial,
    Tail(usize),
    Since(u64),
}

#[derive(Debug, Clone)]
struct RingCase {
    cap: usize,
    ops: Vec<RingOp>,
}

fn gen_ring_case(g: &mut Source) -> RingCase {
    let cap = match g.int(0u8..=4) {
        0 => 0,
        1 => 1,
        2 => 16,
        3 => 64,
        _ => 256,
    };
    let n_ops = g.int(1usize..=20);
    let mut ops = Vec::with_capacity(n_ops);
    for _ in 0..n_ops {
        let op = match g.int(0u8..=5) {
            0..=2 => {
                let len = if g.bool_with(0.05) {
                    MAX_PARTIAL_BYTES + g.int(1usize..=32)
                } else {
                    g.int(0usize..=48)
                };
                let mut bytes = Vec::with_capacity(len);
                for _ in 0..len {
                    let b = match g.int(0u8..=6) {
                        0 => b'\n',
                        1 => 0xff, // invalid UTF-8
                        2 => 0x80,
                        _ => b'a' + g.int(0u8..=25),
                    };
                    bytes.push(b);
                }
                RingOp::Append(bytes)
            }
            3 => RingOp::FlushPartial,
            4 => RingOp::Tail(g.int(0usize..=32)),
            _ => RingOp::Since(g.int(0u64..=32)),
        };
        ops.push(op);
    }
    RingCase { cap, ops }
}

fn run_prop_ring_buffer(plant_bug: bool) {
    println!("\n=== [4] RingBuffer invariants ===");
    let mut cfg = Config::default().seed(404).tests(200).failures(5).no_regressions();
    cfg.target.tests = 600;

    let report = check(&cfg, gen_ring_case, |case| -> Result<(), String> {
        let mut ring = RingBuffer::new(case.cap);
        let mut expected_bytes: u64 = 0;

        for op in &case.ops {
            match op {
                RingOp::Append(bytes) => {
                    ring.append(bytes);
                    expected_bytes += bytes.len() as u64;
                }
                RingOp::FlushPartial => {
                    ring.flush_partial();
                }
                RingOp::Tail(n) => {
                    let view = ring.tail(*n);
                    if view.end_offset != ring.next_offset() {
                        ephyra::signature("ring_tail_end_offset");
                        return Err("tail end_offset mismatch".into());
                    }
                    if view.start_offset > view.end_offset {
                        ephyra::signature("ring_tail_inverted_range");
                        return Err("tail start_offset > end_offset".into());
                    }
                    if view.truncated_before != (ring.start_offset() > 0) {
                        ephyra::signature("ring_tail_truncated_before");
                        return Err("tail truncated_before mismatch".into());
                    }
                }
                RingOp::Since(s) => {
                    let view = ring.since(*s);
                    if view.end_offset != ring.next_offset() {
                        ephyra::signature("ring_since_end_offset");
                        return Err("since end_offset mismatch".into());
                    }
                    if view.truncated_before != (*s < ring.start_offset()) {
                        ephyra::signature("ring_since_truncated_before");
                        return Err("since truncated_before mismatch".into());
                    }
                    // Monotonic offsets
                    for w in view.lines.windows(2) {
                        if w[0].offset + 1 != w[1].offset {
                            ephyra::signature("ring_non_contiguous_offsets");
                            return Err("non-contiguous offsets in since()".into());
                        }
                    }
                }
            }

            if ring.output_bytes() != expected_bytes || plant_bug {
                ephyra::signature("ring_output_bytes");
                return Err("output_bytes mismatch".into());
            }
            if ring.len() > 1 && ring.bytes_used() > case.cap {
                ephyra::signature("ring_bytes_cap_exceeded");
                return Err("bytes_used exceeded bytes_cap with len > 1".into());
            }
            if ring.len() > case.cap.max(1) {
                ephyra::signature("ring_line_cap_exceeded");
                return Err("line count exceeded cap.max(1)".into());
            }
            let _ = ring.partial_str();
        }
        Ok(())
    });
    println!("{report}");
}

// ============================================================================
// 5. BashLaunchPayload encode bounds
// ============================================================================
fn run_prop_launch_protocol(plant_bug: bool) {
    println!("\n=== [5] BashLaunchPayload encode invariants ===");
    let cfg = Config::default().seed(505).tests(100).failures(5).no_regressions();
    let report = check(
        &cfg,
        |g: &mut Source| {
            let mode = if g.bool() {
                BashLaunchMode::Direct
            } else {
                BashLaunchMode::ExploreReadOnly
            };
            let cmd_len = g.int(0usize..=64);
            let cmd: Vec<u8> = (0..cmd_len).map(|_| g.int(1u8..=255)).collect();
            let env_count = g.int(0usize..=6);
            let mut env = Vec::new();
            for i in 0..env_count {
                env.push((OsString::from(format!("K{i}")), OsString::from_vec(vec![b'v'; g.int(0usize..=16)])));
            }
            BashLaunchPayload {
                mode,
                command: OsString::from_vec(cmd),
                working_dir: PathBuf::from("/tmp"),
                environment: env,
            }
        },
        |payload| -> Result<(), String> {
            let encoded = payload.encode().map_err(|e| {
                ephyra::signature("launch_encode_err");
                e
            })?;
            if !encoded.starts_with(b"PHXB\x01") || encoded.len() > MAX_PAYLOAD || plant_bug {
                ephyra::signature("launch_encode_header_or_size");
                return Err("bad header or oversized encoding".into());
            }
            Ok(())
        },
    );
    println!("{report}");
}

fn main() {
    let plant_bug = std::env::args().any(|a| a == "--sanity-check");
    if plant_bug {
        println!("*** SANITY CHECK MODE: planting bugs to prove every oracle can fail ***");
    }
    run_prop_patch_clipboard_recipes(plant_bug);
    run_prop_patch_planner_invariants(plant_bug);
    run_prop_patch_scope_enforcement(plant_bug);
    run_prop_ring_buffer(plant_bug);
    run_prop_launch_protocol(plant_bug);
}
