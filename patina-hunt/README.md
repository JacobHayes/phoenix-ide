# Patina + Ephyra Bug-Hunt Harnesses for `phoenix-ide`

This directory contains standalone Deterministic Simulation Testing (DST) and property-based fuzzing harnesses built with **[Patina](https://github.com/JacobHayes/patina)** (`feat/hyp-ephyra-integration`) and **[Ephyra](https://github.com/JacobHayes/ephyra)** (`feat/patina-integration`) against `phoenix-ide`.

See **[BUG_REPORT.md](./BUG_REPORT.md)** for the full report of all 9 verified bugs (`BUG-001` through `BUG-009`), provenance analysis, SQLite triage, and clean-sweep results.

> **Note:** `patina-hunt/` is excluded from the root `phoenix-ide` Cargo workspace (`exclude = [...]` in `/Cargo.toml`) so normal `phoenix-ide` builds and tests are completely unaffected. No production source files under `crates/` were modified.

---

## Layout

| Directory | Target Crates | Harnesses | Rules |
|---|---|---|---|
| `tools/` | `phoenix-tools`, `phoenix-terminal`, `phoenix-core` | `pure-prop` (Ephyra), `patch-guest` + `patch-driver`, `bash-guest` + `bash-driver` | `tools/rules/patch.yaml`, `tools/rules/bash.yaml` |
| `db/` | `phoenix-db`, `phoenix-workflow`, `phoenix-core` | `db-guest`, `db-driver` | `db/rules.yaml` |
| `mcp/` | `phoenix-mcp`, `phoenix-llm`, `phoenix-db` | `ephyra-fuzz` (Ephyra), `guest` + `driver` | `mcp/rules/mcp.yaml` |
| `runtime/` | `phoenix_ide` server binary, `run_marker`, SSE, auth, recovery | `phoenix-runtime-guest`, `phoenix-runtime-driver` | `runtime/rules/runtime.yaml` |

---

## Prerequisites

1. **Rust toolchain** matching `rust-toolchain.toml` (edition 2024 support).
2. **Patina CLI (`patina` >= 0.21.0)** built from [`JacobHayes/patina`](https://github.com/JacobHayes/patina) branch `feat/hyp-ephyra-integration` (which provides `patina run`, `patina batch`, `patina sweep`, `patina replay`, and `--rules` via `patina-rules`):
   ```bash
   git clone -b feat/hyp-ephyra-integration https://github.com/JacobHayes/patina
   cd patina
   cargo build --release -p patina-cli
   export PATINA_BIN="$PWD/target/release/patina"
   ```
   If `patina` is already on your `PATH`, `PATINA_BIN` defaults to `"patina"`.

### Using Local Path Overrides for `ephyra` / `patina`

By default, all harness `Cargo.toml` files pull `ephyra`, `ephyra-patina`, and `patina-dst` from GitHub:
- `ephyra`: `https://github.com/JacobHayes/ephyra` (`branch = "feat/patina-integration"`)
- `ephyra-patina` & `patina-dst`: `https://github.com/JacobHayes/patina` (`branch = "feat/hyp-ephyra-integration"`)

To develop against local checkouts without editing `Cargo.toml`, add a local `.cargo/config.toml` inside `patina-hunt/`:
```toml
[patch."https://github.com/JacobHayes/ephyra"]
ephyra = { path = "/path/to/ephyra/crates/ephyra" }

[patch."https://github.com/JacobHayes/patina"]
ephyra-patina = { path = "/path/to/patina/crates/ephyra-patina" }
patina-dst = { path = "/path/to/patina/crates/patina" }
```

---

## Running the Harnesses

### 1. `tools/` (`phoenix-tools`: `PatchPlanner`, `PatchTool`, `BashTool`, `RingBuffer`)

Build all crates in the `tools` workspace:
```bash
cd patina-hunt/tools
cargo build --release
```

Run the pure Ephyra property suite (`BUG-002`, `BUG-003`):
```bash
./target/release/pure-prop
# Replay specific verified counterexamples:
EPHYRA_REPLAY=101:0 ./target/release/pure-prop   # BUG-002 (fresh clipboard ClipboardNotFound)
EPHYRA_REPLAY=101:2 ./target/release/pure-prop   # BUG-002 (reused clipboard silent corruption)
EPHYRA_REPLAY=303:4 ./target/release/pure-prop   # BUG-003 (directory symlink escape)
EPHYRA_REPLAY=303:6 ./target/release/pure-prop   # BUG-003 (dangling file symlink escape)
```

Run the Patina+Ephyra joint drivers (`BUG-005` and `BashTool` sweeps):
```bash
PATINA_BIN=/path/to/patina ./target/release/patch-driver disk    # BUG-005 (O_TRUNC on write error)
PATINA_BIN=/path/to/patina ./target/release/patch-driver crash   # BUG-005 (O_TRUNC on mid-patch crash)
PATINA_BIN=/path/to/patina ./target/release/bash-driver schedule
PATINA_BIN=/path/to/patina ./target/release/bash-driver disk
```

### 2. `db/` (`phoenix-db`: SQLite workflows, product creation, settlement, crash durability)

Build guest & driver, and create a pre-migrated `template.db`:
```bash
cd patina-hunt/db
(cd guest && cargo build --release)
(cd driver && cargo build --release)
./guest/target/release/db-guest --mode make-template --template ./template.db
```

Reproduce `BUG-004` (concurrent `create_workflow_with_external_acceptance`) and `BUG-006` (concurrent `product_creation` deletion/cleanup):
```bash
# BUG-004
"$PATINA_BIN" run --seed 1 --out ./runs/repro-wf-busy \
  --mount "$PWD/template.db:/template.db" \
  --rules "$PWD/rules.yaml" \
  -- "$PWD/guest/target/release/db-guest" \
  --mode ops --template /template.db --ops WC:0

# BUG-006 (deletion & cleanup)
"$PATINA_BIN" run --seed 1 --out ./runs/repro-pc-delete \
  --mount "$PWD/template.db:/template.db" \
  --rules "$PWD/rules.yaml" \
  -- "$PWD/guest/target/release/db-guest" \
  --mode product_creation --template /template.db --ops delete

"$PATINA_BIN" run --seed 1 --out ./runs/repro-pc-cleanup \
  --mount "$PWD/template.db:/template.db" \
  --rules "$PWD/rules.yaml" \
  -- "$PWD/guest/target/release/db-guest" \
  --mode product_creation --template /template.db --ops cleanup
```

Run the joint Ephyra+Patina DB sweeps (`sched`, `disk`, `crash-durability`, `settlement`, `crash-migrate`):
```bash
PATINA_BIN=/path/to/patina ./driver/target/release/db-driver --phase sched --warmup 10 --guided 50
PATINA_BIN=/path/to/patina ./driver/target/release/db-driver --phase disk --warmup 10 --guided 50
PATINA_BIN=/path/to/patina ./driver/target/release/db-driver --phase crash-durability --warmup 10 --guided 50
```

### 3. `mcp/` (`phoenix-mcp` & `phoenix-llm`: OAuth, SSE, HTTP/Stdio MCP transports)

Build the `mcp` workspace:
```bash
cd patina-hunt/mcp
cargo build --release
```

Run the pure Ephyra property suite (`BUG-001`, `BUG-007`, `BUG-008`):
```bash
./target/release/ephyra-fuzz
# Replay specific verified counterexamples:
EPHYRA_REPLAY=1001:1 ./target/release/ephyra-fuzz                      # BUG-001 (case sensitivity)
EPHYRA_REPLAY=1002:0 ./target/release/ephyra-fuzz                      # BUG-001 (non-Bearer prefix)
EPHYRA_REPLAY=1007:0 ./target/release/ephyra-fuzz --only oauth_expires # BUG-007 (expires_in overflow)
EPHYRA_REPLAY=1008:0 ./target/release/ephyra-fuzz --only sse_cap       # BUG-008 (MAX_SSE_EVENT_BYTES bypass)
```

Run the Patina+Ephyra transport/OAuth-store sweeps (`http-sched`, `http-net`, `stdio-sched`, `oauth-disk`, `oauth-crash`):
```bash
PATINA_BIN=/path/to/patina ./target/release/driver --suite http-sched
PATINA_BIN=/path/to/patina ./target/release/driver --suite http-net
PATINA_BIN=/path/to/patina ./target/release/driver --suite stdio-sched
```
*(For `oauth-disk` / `oauth-crash`, generate `template.db` first via `./target/release/guest --mode make-template --template ./template.db`.)*

### 4. `runtime/` (Real `phoenix_ide` server binary, `run_marker`, SSE, auth, crash recovery)

Build `phoenix_ide` into `patina-hunt/runtime/phoenix-target` (with `debug-assertions` / `overflow-checks`) and build the runtime harness:
```bash
# From repo root:
CARGO_TARGET_DIR="$PWD/patina-hunt/runtime/phoenix-target" cargo build --release -p phoenix_ide --bin phoenix_ide

cd patina-hunt/runtime
cargo build --release
./target/release/phoenix-runtime-guest --make-template ./template.db --phoenix-bin ./phoenix-target/release/phoenix_ide
```

Reproduce `BUG-009` (`run_marker::begin` leaves `run-marker.json` populated after startup `fsync` error):
```bash
"$PATINA_BIN" sweep --seeds 1..=24 --jobs 4 --out ./runs/sweep-disk-fsync \
  --disk --fsync-error-permille 200 --fs-error-permille 0 \
  --mount "$PWD/phoenix-target/release:/opt/phoenix" \
  --mount "$PWD/template.db:/opt/template.db" \
  --mount /etc/ssl:/etc/ssl \
  --rules "$PWD/rules/runtime.yaml" \
  -- "$PWD/target/release/phoenix-runtime-guest" \
  --phoenix-bin /opt/phoenix/phoenix_ide --template-db /opt/template.db \
  --scenario basic --tools 0 --rounds 1 --clean-shutdown --allow-io-errors
```

Run the joint Ephyra+Patina runtime driver (`sched`, `disk`, `crash`, `net`):
```bash
PATINA_BIN=/path/to/patina ./target/release/phoenix-runtime-driver --mode sched --tests 20 --guided 40
```
