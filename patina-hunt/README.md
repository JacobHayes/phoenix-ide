# Patina + Ephyra Bug-Hunt Harnesses for `phoenix-ide`

Unified Deterministic Simulation Testing (DST) and property-based fuzzing suite built with **[Patina](https://github.com/JacobHayes/patina)** (`feat/hyp-ephyra-integration`) and **[Ephyra](https://github.com/JacobHayes/ephyra)** (`feat/patina-integration`) inside the root `phoenix-ide` Cargo workspace.

See **[BUG_REPORT.md](./BUG_REPORT.md)** for the full report of verified bugs (`BUG-001` through `BUG-009`), provenance analysis, SQLite triage, and sweep results.

---

## Layout

- **Pure in-process Ephyra property tests** live directly in each target crate's integration tests (using `ephyra` in `[dev-dependencies]`):
  - `crates/phoenix-tools/tests/ephyra_props.rs` (`PatchPlanner`, `PatchTool` scope/symlinks, `RingBuffer`, `BashLaunchPayload`)
  - `crates/phoenix-mcp/tests/ephyra_props.rs` (OAuth bearer challenges, canonical resource, `parse_server_entry`, `expires_in` overflow)
  - `crates/phoenix-llm/tests/ephyra_props.rs` (Codex rate limits, `LineSplitter`, Anthropic SSE event cap)
- **Patina + Ephyra fault-injection guests & unified driver** live in this single workspace-member crate (`patina-hunt/`):
  - `src/bin/hunt.rs` — unified Ephyra+Patina driver CLI (`hunt <db|patch|bash|mcp|runtime>`)
  - `src/bin/db_guest.rs` — `phoenix-db` SQLite concurrency, disk-fault, crash, and settlement guest
  - `src/bin/tools_guest/` — `phoenix-tools` `PatchTool` (`--tool patch`) and `BashTool` (`--tool bash`) guest
  - `src/bin/mcp_guest.rs` — `phoenix-mcp` / `phoenix-llm` HTTP, Stdio, and OAuth DB guest
  - `src/bin/runtime_guest.rs` — full `phoenix_ide` server binary, `run_marker`, SSE, auth, and recovery guest
  - `rules/{db,patch,bash,mcp,runtime}.yaml` — `patina-rules` temporal & safety manifests

---

## Prerequisites

1. **Rust toolchain** from `rust-toolchain.toml` (`1.99.1`, edition 2024).
2. **Patina CLI (`patina` >= 0.21.0)** from [`JacobHayes/patina`](https://github.com/JacobHayes/patina) branch `feat/hyp-ephyra-integration`:
   ```bash
   export PATINA_BIN="/path/to/patina"
   ```
   (Defaults to `patina` on `PATH`.)

---

## Running Pure Ephyra Property Tests

```bash
# Run all passing Ephyra properties (known bug reproducers are #[ignore]d):
cargo test -p phoenix-tools --test ephyra_props
cargo test -p phoenix-mcp --test ephyra_props
cargo test -p phoenix-llm --test ephyra_props

# Reproduce verified bugs (BUG-001, BUG-002, BUG-003, BUG-007, BUG-008):
cargo test -p phoenix-tools --test ephyra_props -- --ignored
cargo test -p phoenix-mcp --test ephyra_props -- --ignored
cargo test -p phoenix-llm --test ephyra_props -- --ignored
```

---

## Building & Running Patina + Ephyra DST Sweeps

Build all guests, the unified `hunt` driver, and `phoenix_ide` once using the shared `dst` profile (`release` + `debug-assertions` + `overflow-checks`):

```bash
cargo build --profile dst -p patina-hunt -p phoenix_ide --bin phoenix_ide
```

Generate pre-migrated SQLite templates once (needed for `db`, `mcp oauth-*`, and `runtime`):

```bash
mkdir -p patina-hunt/templates
./target/dst/db_guest --mode make-template --db-path patina-hunt/templates/db.sqlite
./target/dst/mcp_guest --mode init-template --db patina-hunt/templates/mcp.sqlite
./target/dst/db_guest --mode make-template --db-path patina-hunt/templates/runtime.sqlite
```

Run joint Ephyra+Patina searches with the unified `hunt` CLI (add `--buggify` to any command to enable `--faults buggify` alongside the mode):

```bash
# DB (sched | disk | crash-migrate | crash-durability | clock-settlement | buggify)
./target/dst/hunt db sched --buggify --warmup 15 --guided 80
./target/dst/hunt db disk --warmup 15 --guided 80
./target/dst/hunt db crash-durability --warmup 15 --guided 80

# Tools: Patch (baseline | disk | crash | buggify) & Bash (schedule | disk | clock | buggify)
./target/dst/hunt patch disk --buggify
./target/dst/hunt patch crash
./target/dst/hunt bash schedule --buggify
./target/dst/hunt bash disk

# MCP (http-sched | http-net | http-clock | stdio-sched | oauth-disk | oauth-crash | buggify)
./target/dst/hunt mcp http-sched --buggify
./target/dst/hunt mcp http-net
./target/dst/hunt mcp stdio-sched --buggify

# Runtime (sched | disk | crash | clock | net | buggify)
./target/dst/hunt runtime sched --buggify --warmup 20 --guided 40
./target/dst/hunt runtime disk --warmup 20 --guided 40
./target/dst/hunt runtime crash --warmup 20 --guided 40

# Print a ready-to-run `patina sweep` command with `--allow-unmet` for non-targeted crates:
./target/dst/hunt db --buggify --print-sweep-cmd
```
