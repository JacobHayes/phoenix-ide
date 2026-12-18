//! Shared helpers for the unified `patina-hunt` Ephyra+Patina driver CLI.

use std::path::{Path, PathBuf};

use ephyra_patina::BatchResponse;

/// Resolve the `patina` CLI binary path (`PATINA_BIN` env var or `"patina"` on `PATH`).
pub fn patina_bin() -> PathBuf {
    std::env::var_os("PATINA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("patina"))
}

/// Workspace root (`/path/to/phoenix-ide`).
pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("patina-hunt lives directly under repo root")
        .to_path_buf()
}

/// Directory containing the `patina-hunt` crate and `rules/`.
pub fn hunt_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Resolve a compiled binary in `<repo>/target/<profile>/<name>` (or `CARGO_TARGET_DIR`).
pub fn target_bin(profile: &str, name: &str) -> PathBuf {
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    target_root.join(profile).join(name)
}

/// Resolve `<repo>/target/<profile>` directory (for mounting `phoenix_ide`).
pub fn target_dir(profile: &str) -> PathBuf {
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    target_root.join(profile)
}

/// Resolve `patina-hunt/rules/<name>.yaml`.
pub fn rules_path(name: &str) -> PathBuf {
    hunt_dir().join("rules").join(format!("{name}.yaml"))
}

/// All crate SDK label prefixes used across `phoenix-ide`.
pub const ALL_SDK_PREFIXES: &[&str] = &["tools-*", "db-*", "mcp-*", "llm-*", "runtime-*"];

/// Return `--allow-unmet <prefix>` arguments for every crate prefix NOT in `targeted`.
///
/// Useful when running `patina sweep` against a single subsystem so unreached
/// `sometimes!`/`reachable!` sites linked from other workspace crates do not
/// mark the sweep vacuous.
pub fn allow_unmet_args(targeted: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for &prefix in ALL_SDK_PREFIXES {
        if !targeted.contains(&prefix) {
            out.push("--allow-unmet".to_string());
            out.push(prefix.to_string());
        }
    }
    out
}

/// Standard Patina `BatchResponse` oracle used across all `hunt` subcommands.
///
/// Any violated `patina-rules` temporal/safety rule or non-`"ok"` outcome
/// (including `violation` from `patina_dst::always!` / `unreachable!`) is
/// surfaced with a stable Ephyra signature for deduplication and shrinking.
pub fn judge_response(resp: &BatchResponse) -> Result<(), String> {
    if let Some(rules) = &resp.rules {
        if let Some(v) = rules.violated.first() {
            ephyra::signature(format!("rule:{}", v.id));
            return Err(format!(
                "rule {} violated: {} (outcome={} stop={} exit={:?} seed={})",
                v.id, v.detail, resp.outcome, resp.stop, resp.exit, resp.seed
            ));
        }
    }
    if resp.outcome == "ok" {
        Ok(())
    } else {
        ephyra::signature(format!("{}:{}:{:?}", resp.outcome, resp.stop, resp.exit));
        Err(format!(
            "outcome={} stop={} exit={:?} seed={}",
            resp.outcome, resp.stop, resp.exit, resp.seed
        ))
    }
}

/// Ensure a pre-migrated SQLite template exists at `template_path`, or return a
/// clear error telling the user how to generate it.
pub fn require_template(template_path: &Path, make_cmd: &str) -> PathBuf {
    if !template_path.exists() {
        eprintln!(
            "Missing template DB at {}. Generate it first with:\n  {make_cmd}",
            template_path.display()
        );
        std::process::exit(2);
    }
    template_path.to_path_buf()
}
