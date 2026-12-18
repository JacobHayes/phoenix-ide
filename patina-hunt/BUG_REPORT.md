# Phoenix IDE — Patina + Ephyra Bug Hunt Report

This report documents the results of a multi-domain Deterministic Simulation Testing (DST) and property-based fuzzing campaign against `phoenix-ide` using **[Patina](https://github.com/JacobHayes/patina)** (`0.21.0`, `feat/hyp-ephyra-integration` with `ephyra-patina` and `patina-rules`) and **[Ephyra](https://github.com/JacobHayes/ephyra)** (`feat/patina-integration`).

All harnesses live in [`patina-hunt/`](./README.md) and are excluded from the root `phoenix-ide` Cargo workspace. **Zero production source files under `crates/` were modified.**

---

## Executive Summary

- **9 verified true bugs** across `phoenix-tools`, `phoenix-db`, `phoenix-mcp`, `phoenix-llm`, and `phoenix-ide` (**6 High**, **3 Medium**).
- Every bug was independently reproduced and verified against unpatched `main` with a deterministic minimal reproducer (Ephyra replay seed or Patina deterministic run/replay).
- **Honest provenance** (audited from full agent transcripts):
  - **1/9** purely discovered by Patina/Ephyra (`BUG-005`)
  - **3/9** mixed — general harness / sibling audit + code-reading suspicion (`BUG-004`, `BUG-006`, `BUG-009`)
  - **5/9** spotted by reading code first, then confirmed & shrunk end-to-end by Ephyra (`BUG-001`, `BUG-002`, `BUG-003`, `BUG-007`, `BUG-008`)
- **No SQLite bugs found:** All SQLite anomalies (`fts5: checksum mismatch` and `pread64 EIO -> SQLITE_CORRUPT`) were forensically triaged as non-bugs with zero on-disk database corruption (see [SQLite Findings & Triage](#sqlite-findings--triage)).

| ID | Severity | Crate / Location | Summary | How Found | Provenance |
|---|---|---|---|---|---|
| **BUG-001** | Medium | [`crates/phoenix-mcp/src/oauth.rs:261-322`](../crates/phoenix-mcp/src/oauth.rs#L261-L322) | `parse_bearer_challenge` breaks RFC 9110 case-insensitivity, disagrees with `select_bearer_challenge`, accepts non-Bearer prefix schemes (`bearerX`), and bleeds parameters across comma-separated challenges | Ephyra property fuzzing (`ephyra-fuzz`) | Spotted in code, confirmed/shrunk by Ephyra |
| **BUG-002** | High | [`crates/phoenix-tools/src/patch/planner.rs:206-235`](../crates/phoenix-tools/src/patch/planner.rs#L206-L235) | `PatchPlanner::build_edits` reads `fromClipboard` before storing `toClipboard`, breaking documented `copy` / `in-place indentation change` recipes and silently corrupting files on reused clipboard names | Ephyra property fuzzing (`pure-prop`) | Spotted in code, confirmed/shrunk by Ephyra |
| **BUG-003** | High | [`crates/phoenix-tools/src/patch.rs:168-174`](../crates/phoenix-tools/src/patch.rs#L168-L174) | `PatchTool::for_task_proposal_drafts` Explore-mode write-scope boundary (`enforce_scope`) is bypassed by directory symlinks (for new files) and dangling file symlinks | Ephyra property fuzzing (`pure-prop`) | Spotted in code, confirmed/shrunk by Ephyra |
| **BUG-004** | High | [`crates/phoenix-db/src/workflow.rs:1324-1355`](../crates/phoenix-db/src/workflow.rs#L1324-L1355) | `WorkflowRepository::create_workflow_with_external_acceptance` uses deferred `BEGIN` for read-then-write, causing concurrent callers to fail immediately with `SQLITE_BUSY` (bypassing `busy_timeout`) | Patina deterministic scheduling (`db-guest`, `--seed 1`, 0 faults) | Mixed (suspected during harness design; confirmed on 1st Patina run) |
| **BUG-005** | High | [`crates/phoenix-tools/src/patch/executor.rs:19`](../crates/phoenix-tools/src/patch/executor.rs#L19) | `patch::executor::execute_effects` uses in-place `fs::write` (`O_TRUNC`), permanently wiping existing user files to 0 bytes on `write` error (`EDQUOT`/`ENOSPC`/`EIO`) or mid-patch crash | `ephyra-patina` joint driver (`patch-driver disk` & `crash`) + `patina-rules` | **Purely discovered by Patina/Ephyra** |
| **BUG-006** | High | [`crates/phoenix-db/src/product_creation.rs:2335,2862,2922`](../crates/phoenix-db/src/product_creation.rs#L2335) | Three read-then-write claim/deletion methods in `product_creation.rs` use deferred `pool.begin()`, causing concurrent workers/callers to fail immediately with `SQLITE_BUSY` (bypassing `busy_timeout`) | Patina deterministic scheduling (`db-guest`, `--seed 1`, 0 faults) | Mixed (sibling audit triggered by BUG-004; confirmed via Patina) |
| **BUG-007** | Medium | [`crates/phoenix-mcp/src/oauth.rs:1105-1108`](../crates/phoenix-mcp/src/oauth.rs#L1105-L1108) | Unchecked `now_unix() + s` on untrusted OAuth `expires_in` panics on overflow (checked builds) or wraps to a negative/immediately-expired timestamp (unchecked release builds) | Ephyra property fuzzing (`ephyra-fuzz`) | Spotted in code, confirmed/shrunk by Ephyra |
| **BUG-008** | High | [`crates/phoenix-llm/src/sse.rs:80-117`](../crates/phoenix-llm/src/sse.rs#L80-L117), [`crates/phoenix-mcp/src/http.rs:994-1013`](../crates/phoenix-mcp/src/http.rs#L994-L1013) | SSE `MAX_SSE_EVENT_BYTES` cap bypass (~2x cap) and unbounded memory growth on empty `data:` lines in both `phoenix-llm` (`EventAssembler`) and `phoenix-mcp` (`SseFields`) | Ephyra property fuzzing (`ephyra-fuzz`, end-to-end against `LlmServiceImpl::complete_streaming`) | Spotted in code, confirmed/shrunk by Ephyra |
| **BUG-009** | Medium | [`crates/phoenix-ide/src/run_marker.rs:124-131,188-195,251-258`](../crates/phoenix-ide/src/run_marker.rs#L124-L131) | `run_marker::begin` leaves `run-marker.json` populated (146 bytes) after a startup `fsync` error and drops the handle from `MARKER`, so clean shutdown never clears it and next boot falsely reports `Unclean` (violates REQ-DEPLOY-006C) | Patina `disk` fault injection (`fsync-error-permille=200`) + `patina-rules` on real `phoenix_ide` | Mixed (general oracle existed; exact bug spotted in code, targeted via Patina) |

---

## Verified Bug Details

### BUG-001 (Medium) — `parse_bearer_challenge` RFC 9110 Case-Insensitivity, Prefix Matching, and Multi-Challenge Bleed

- **Location:** [`crates/phoenix-mcp/src/oauth.rs:261-322`](../crates/phoenix-mcp/src/oauth.rs#L261-L322) (vs. `select_bearer_challenge`/`starts_with_bearer` at [`oauth.rs:339-370`](../crates/phoenix-mcp/src/oauth.rs#L339-L370), called via [`crates/phoenix-mcp/src/http.rs:226`](../crates/phoenix-mcp/src/http.rs#L226) and [`crates/phoenix-mcp/src/lib.rs:2190`](../crates/phoenix-mcp/src/lib.rs#L2190), [`2713`](../crates/phoenix-mcp/src/lib.rs#L2713), [`2965`](../crates/phoenix-mcp/src/lib.rs#L2965)).
- **Root Cause:**
  1. `parse_bearer_challenge` (`oauth.rs:263-266`) only matches literal `"Bearer"` / `"bearer"` via `strip_prefix`, whereas `select_bearer_challenge` (`oauth.rs:366`) matches `eq_ignore_ascii_case("bearer")` with a whitespace boundary. Valid headers like `BEARER error="insufficient_scope", scope="read write"` are selected by `HttpTransport::classify_status` but parsed as `{}` — silently dropping `error`, `scope`, and `resource_metadata` (breaking RFC 9728 discovery and REQ-MCP-012 step-up auth).
  2. Missing whitespace boundary check after `"Bearer"`/`"bearer"` causes non-Bearer schemes like `bearerX error="insufficient_scope", realm="x"` to be parsed as `{"x error": "insufficient_scope", "realm": "x"}` instead of `{}` (contradicting the doc comment at `oauth.rs:257-258`).
  3. The parameter loop (`oauth.rs:272-320`) never stops at a subsequent comma-separated auth scheme (RFC 9110 §11.6.1), parsing `"Basic realm"` as a key and allowing later challenges to overwrite `Bearer`'s parameters.
- **How Found:** Ephyra property-based fuzzing (`oauth_challenge_consistency`, `oauth_non_bearer_rejection`).
- **Reproducer:**
  ```bash
  cd patina-hunt/mcp
  cargo build --release -p ephyra-fuzz
  EPHYRA_REPLAY=1001:1 ./target/release/ephyra-fuzz
  # [oauth_challenge_consistency] FAILED: expected error="invalid_token" from selected="BEARER error=invalid_token, ...", got parsed={}
  EPHYRA_REPLAY=1002:0 ./target/release/ephyra-fuzz
  # [oauth_non_bearer_rejection] FAILED: parse_bearer_challenge accepted non-Bearer scheme "bearerX error=\"insufficient_scope\", realm=\"x\"" -> {"realm": "x", "x error": "insufficient_scope"}
  ```

---

### BUG-002 (High) — `PatchPlanner::build_edits` Reads `fromClipboard` Before Storing `toClipboard`

- **Location:** [`crates/phoenix-tools/src/patch/planner.rs:206-235`](../crates/phoenix-tools/src/patch/planner.rs#L206-L235) (spec in [`crates/phoenix-tools/src/patch.rs:234-249`](../crates/phoenix-tools/src/patch.rs#L234-L249)).
- **Root Cause:** `patch.rs:234,247-249` documents `toClipboard` as *"Store oldText to a named clipboard before the operation"* and defines `copy` / `in-place indentation change` as `replace` with `toClipboard` and `fromClipboard` using the same clipboard name. In `PatchPlanner::build_edits`, `patch.from_clipboard` is looked up at `planner.rs:206-213` **before** `patch.to_clipboard` is inserted at `planner.rs:229-235`. Consequently:
  1. On a fresh clipboard name, `copy` / `in-place indentation change` always fails with `PatchError::ClipboardNotFound`.
  2. On a reused clipboard name, `copy` silently overwrites `oldText` with the stale prior clipboard content (silent file corruption).
- **How Found:** Ephyra property-based fuzzing (`pure-prop` `[1] PatchPlanner clipboard recipes`).
- **Reproducer:**
  ```bash
  cd patina-hunt/tools
  cargo build --release -p pure-prop
  EPHYRA_REPLAY=101:0 ./target/release/pure-prop
  # FAILED: documented copy/reindent recipe failed: Clipboard 'clip__ublfv2u' not found
  EPHYRA_REPLAY=101:2 ./target/release/pure-prop
  # FAILED: copy/reindent recipe produced wrong content (replaced anchor with stale "PRIOR_8lz5")
  ```

---

### BUG-003 (High) — `PatchTool::enforce_scope` Symlink Write-Scope Bypass in Explore Mode

- **Location:** [`crates/phoenix-tools/src/patch.rs:168-174`](../crates/phoenix-tools/src/patch.rs#L168-L174) (with [`crates/phoenix-tools/src/patch/executor.rs:19`](../crates/phoenix-tools/src/patch/executor.rs#L19)).
- **Root Cause:** `enforce_scope` computes `let canon_resolved = std::fs::canonicalize(resolved).unwrap_or_else(|_| resolved.to_path_buf());`. When `resolved` does not yet exist — either because an intermediate directory inside `tasks/` is a symlink pointing outside `tasks/` or `resolved` itself is a dangling symlink pointing outside `tasks/` — `canonicalize(resolved)` returns `Err(NotFound)` and falls back to the uncanonicalized lexical path, which passes `starts_with(&canon_allowed)`. `execute_effects` then calls `fs::write(path, content)`, following the symlink and creating/writing arbitrary `.md` files outside `<working_dir>/<tasks_dir_name>/`.
- **How Found:** Ephyra property-based fuzzing (`pure-prop` `[3] PatchTool::for_task_proposal_drafts scope/symlink invariants`).
- **Reproducer:**
  ```bash
  cd patina-hunt/tools
  cargo build --release -p pure-prop
  EPHYRA_REPLAY=303:4 ./target/release/pure-prop
  # FAILED: DirSymlinkNewFile escaped tasks/ scope! success=true, outside_target.exists()=true
  EPHYRA_REPLAY=303:6 ./target/release/pure-prop
  # FAILED: DanglingFileSymlink escaped tasks/ scope! success=true, outside_target.exists()=true
  ```

---

### BUG-004 (High) — `WorkflowRepository::create_workflow_with_external_acceptance` Deferred SQLite Transaction Causes `SQLITE_BUSY`

- **Location:** [`crates/phoenix-db/src/workflow.rs:1324-1355`](../crates/phoenix-db/src/workflow.rs#L1324-L1355) (and `begin_tx` vs. `begin_immediate_tx` at [`workflow.rs:449-457`](../crates/phoenix-db/src/workflow.rs#L449-L457); same deferred read-then-write pattern also appears at [`workflow.rs:1667,1748,1779,1800,2370`](../crates/phoenix-db/src/workflow.rs#L1667)).
- **Root Cause:** `create_workflow_with_external_acceptance` starts a deferred transaction via `self.begin_tx().await?` (`pool.begin()`, `workflow.rs:1333`) instead of `self.begin_immediate_tx().await?` (`BEGIN IMMEDIATE`, already defined at `workflow.rs:453`). It first reads via `tx.fetch_external_acceptance_binding(input)` (acquiring a SHARED lock on a WAL snapshot) and then writes via `tx.insert_workflow(input)` (upgrading SHARED → RESERVED). Under SQLite WAL mode, when two concurrent callers read the same snapshot and both attempt to write, the second caller's lock upgrade fails immediately with `SQLITE_BUSY` (`(code: 5) database is locked`) **without honoring `busy_timeout`**, breaking idempotent external-acceptance replay (`Created` + `Replayed`) and concurrent workflow creation.
- **How Found:** Patina deterministic scheduling (`--seed 1`, zero injected faults) + `patina-rules`.
- **Reproducer:**
  ```bash
  cd patina-hunt/db
  (cd guest && cargo build --release)
  ./guest/target/release/db-guest --mode make-template --template ./template.db
  "$PATINA_BIN" run --seed 1 --out ./runs/repro-wf-busy \
    --mount "$PWD/template.db:/template.db" \
    --rules "$PWD/rules.yaml" \
    -- "$PWD/guest/target/release/db-guest" \
    --mode ops --template /template.db --ops WC:0
  # violation (always): workflow_violation: {"hyp.cond":false}
  # VIOLATION [workflow_violation]: SQLITE_BUSY on concurrent create_workflow (WorkflowId(100)): Database error: error returned from database: (code: 5) database is locked
  ```

---

### BUG-005 (High) — `patch::executor::execute_effects` Wipes Existing User Files to 0 Bytes on Write Error or Crash

- **Location:** [`crates/phoenix-tools/src/patch/executor.rs:19`](../crates/phoenix-tools/src/patch/executor.rs#L19) (called from [`crates/phoenix-tools/src/patch.rs:367-370`](../crates/phoenix-tools/src/patch.rs#L367-L370)).
- **Root Cause:** `execute_effects` writes files via plain `fs::write(path, content)?`, which opens the existing file with `O_TRUNC`, immediately zeroing it before writing any bytes:
  1. **Disk write error (`EDQUOT`/`ENOSPC`/`EIO`):** `PatchTool::run` (`patch.rs:367-370`) returns `ToolOutput::error("Failed to write file: ...")` and rolls back clipboards (assuming *"a call that never landed on disk"*, `patch.rs:358-359`), yet the original file on disk has been destroyed (truncated to 0 bytes).
  2. **Crash mid-patch:** A process/machine crash between `O_TRUNC` and write completion leaves the previously fsynced file truncated to 0 bytes (or torn) on reboot.
  Writing to a sibling temp file + `sync_all` + atomic `rename` prevents both.
- **How Found:** **Purely discovered** by `ephyra-patina` joint driver (`patch-driver disk` and `patch-driver crash`) + `patina-rules` (`tools/rules/patch.yaml`).
- **Reproducer:**
  ```bash
  cd patina-hunt/tools
  cargo build --release
  PATINA_BIN="$PATINA_BIN" ./target/release/patch-driver disk
  # violation (always): patch-error-leaves-file-intact: step 0: PatchTool returned Error (Failed to write file: Disk quota exceeded (os error 122)) but target.txt was corrupted: disk_len=0 expected_len=11169
  PATINA_BIN="$PATINA_BIN" ./target/release/patch-driver crash
  # violation (always): patch-crash-atomicity: target.txt is torn/truncated after crash: len=0 (expected one of [10251, 10310, 10369, 10428, 10487])
  ```

---

### BUG-006 (High) — `product_creation.rs` Deferred `pool.begin()` Causes `SQLITE_BUSY` Under Concurrent Workers/Callers

- **Location:** [`crates/phoenix-db/src/product_creation.rs:2335`](../crates/phoenix-db/src/product_creation.rs#L2335) (`claim_next_product_creation_delivery`), [`2862`](../crates/phoenix-db/src/product_creation.rs#L2862) (`request_product_creation_deletion`), and [`2922`](../crates/phoenix-db/src/product_creation.rs#L2922) (`claim_next_product_creation_cleanup`).
- **Root Cause:** All three methods start a deferred transaction via `self.pool.begin().await?`, execute a `SELECT` on `product_creation_jobs` (acquiring a SHARED WAL snapshot lock), and then execute an `UPDATE product_creation_jobs` (upgrading SHARED → RESERVED). Under SQLite WAL mode, concurrent workers/callers reading the same snapshot fail immediately on the lock upgrade with `SQLITE_BUSY` (`(code: 5) database is locked`) without honoring `busy_timeout`, instead of serializing and returning `Ok(None)` / `Ok(false)`. Contrast every sibling mutating method in the same file (`product_creation.rs:1523,1603,1871,2002,2153,2537,2807,3092`), which explicitly use `self.pool.begin_with("BEGIN IMMEDIATE")`.
- **How Found:** Patina deterministic scheduling (`--seed 1`, zero injected faults) + `patina-rules`.
- **Reproducer:**
  ```bash
  cd patina-hunt/db
  "$PATINA_BIN" run --seed 1 --out ./runs/repro-pc-delete \
    --mount "$PWD/template.db:/template.db" \
    --rules "$PWD/rules.yaml" \
    -- "$PWD/guest/target/release/db-guest" \
    --mode product_creation --template /template.db --ops delete
  # VIOLATION [model_violation]: concurrent request_product_creation_deletion failed: Database error: error returned from database: (code: 5) database is locked

  "$PATINA_BIN" run --seed 1 --out ./runs/repro-pc-cleanup \
    --mount "$PWD/template.db:/template.db" \
    --rules "$PWD/rules.yaml" \
    -- "$PWD/guest/target/release/db-guest" \
    --mode product_creation --template /template.db --ops cleanup
  # VIOLATION [model_violation]: concurrent claim_next_product_creation_cleanup failed: Database error: error returned from database: (code: 5) database is locked
  ```

---

### BUG-007 (Medium) — Unchecked `now_unix() + s` Overflow on Untrusted OAuth `expires_in`

- **Location:** [`crates/phoenix-mcp/src/oauth.rs:1105-1108`](../crates/phoenix-mcp/src/oauth.rs#L1105-L1108).
- **Root Cause:** `token_grant` computes `doc.get("expires_in").and_then(Value::as_i64).map_or(now_unix() + NO_EXPIRY_LIFETIME_SECS, |s| now_unix() + s)`. An untrusted OAuth token endpoint returning `expires_in > i64::MAX - now_unix()` (e.g. `9223372036854775707`) panics with `attempt to add with overflow` under `overflow-checks = true`, or silently wraps to a negative `i64` under unchecked release builds (causing `OAuthTokenRecord::is_expired()` to immediately return `true` for a freshly minted token).
- **How Found:** Ephyra property-based fuzzing (`oauth_token_grant_expires_in`).
- **Reproducer:**
  ```bash
  cd patina-hunt/mcp
  cargo build --release -p ephyra-fuzz
  EPHYRA_REPLAY=1007:0 ./target/release/ephyra-fuzz --only oauth_expires
  # [oauth_token_grant_expires_in] FAILED, property panicked: attempt to add with overflow
  #   at crates/phoenix-mcp/src/oauth.rs:1108:59 (counterexample: 9223372036854775707)
  ```

---

### BUG-008 (High) — SSE `MAX_SSE_EVENT_BYTES` Cap Bypass & Unbounded Memory Growth

- **Location:** [`crates/phoenix-llm/src/sse.rs:80-83,94-99,117`](../crates/phoenix-llm/src/sse.rs#L80-L117) (`MAX_SSE_EVENT_BYTES = 16 MiB`) and [`crates/phoenix-mcp/src/http.rs:994,1003-1013`](../crates/phoenix-mcp/src/http.rs#L994-L1013) (`MAX_SSE_EVENT_BYTES = 64 MiB`).
- **Root Cause:** Both `EventAssembler::push_line` and `SseFields::apply` only add `value.len()` to `self.pending_bytes` when pushing a `data:` line onto `self.data_lines: Vec<String>`, omitting both per-line overhead and the `\n` separator byte later inserted by `data_lines.join("\n")`. Consequently:
  1. Repeated empty `data:\n` lines add `0` to `pending_bytes` while growing `Vec<String>` without bound (OOM DoS).
  2. Multi-line `data:` events omit the `\n` join bytes, allowing assembled events up to ~2x `MAX_SSE_EVENT_BYTES` to be accepted.
- **How Found:** Ephyra property-based fuzzing (`llm_sse_event_cap_bypass`, end-to-end against `LlmServiceImpl::complete_streaming`).
- **Reproducer:**
  ```bash
  cd patina-hunt/mcp
  cargo build --release -p ephyra-fuzz
  EPHYRA_REPLAY=1008:0 ./target/release/ephyra-fuzz --only sse_cap
  # [llm_sse_event_cap_bypass] FAILED: "Anthropic SSE stream ACCEPTED a 17,000,023-byte event exceeding MAX_SSE_EVENT_BYTES (16,777,216)!"
  ```

---

### BUG-009 (Medium) — `run_marker::begin` Leaves `run-marker.json` Populated After Startup `fsync` Error

- **Location:** [`crates/phoenix-ide/src/run_marker.rs:124-131`](../crates/phoenix-ide/src/run_marker.rs#L124-L131), [`188-195`](../crates/phoenix-ide/src/run_marker.rs#L188-L195), [`251-258`](../crates/phoenix-ide/src/run_marker.rs#L251-L258).
- **Root Cause:** In `run_marker::write()` (`:251-258`), `file.write_all(&text)` and `file.set_len(...)` write the `R{"pid":...}` marker before `file.sync_all()` (`:257`) fails with `EIO`. In `run_marker::begin()` (`:124-131`), the `Err` branch sets `DESCRIPTOR = -1`, logs *"run marker unavailable; an unclean end of this run will not be noticed"*, calls `std::mem::forget(file)`, and returns **without truncating the file and without storing `file` in `MARKER`**. When the server later shuts down cleanly (`SIGTERM` → exit 0), `run_marker::finish()` (`:189`) sees `MARKER == None` and returns without truncating `run-marker.json`. On the next boot, `take_previous()` (`:221-249`) reads the leftover `R{...}` marker and falsely reports `UnfinishedPreviousRun::Unclean` (violating REQ-DEPLOY-006C).
- **How Found:** Patina `disk` fault injection (`fsync-error-permille=200`) + `patina-rules` / inline `patina_dst::always!` on the real `phoenix_ide` server binary (hit in 4/24 seeds; replayed deterministically identical on `seed-11`).
- **Reproducer:**
  ```bash
  cd patina-hunt/runtime
  # Build phoenix_ide + runtime guest + template.db (see patina-hunt/README.md)
  "$PATINA_BIN" run --seed 11 --out ./runs/repro-bug-009 \
    --disk --fsync-error-permille 200 --fs-error-permille 0 \
    --mount "$PWD/phoenix-target/release:/opt/phoenix" \
    --mount "$PWD/template.db:/opt/template.db" \
    --mount /etc/ssl:/etc/ssl \
    --rules "$PWD/rules/runtime.yaml" \
    -- "$PWD/target/release/phoenix-runtime-guest" \
    --phoenix-bin /opt/phoenix/phoenix_ide --template-db /opt/template.db \
    --scenario basic --tools 0 --rounds 1 --clean-shutdown --allow-io-errors
  # violation (always): run-marker-cleared-on-clean-shutdown: clean shutdown status=exit status: 0 marker_len=146
  ```

---

## Honest Provenance Breakdown (Agent-Spotted vs. Purely Patina/Ephyra-Discovered)

To avoid overstating what DST/fuzzing found on its own vs. what the LLM agents noticed while reading source code to write harnesses, all 4 worker transcripts were forensically audited (inspecting exact chronological order of `read_file`, thinking blocks, harness writes, and Patina/Ephyra runs):

- **Purely discovered by Patina/Ephyra (1/9):** `BUG-005`
- **Mixed — general harness / sibling audit + code-reading suspicion (3/9):** `BUG-004`, `BUG-006`, `BUG-009`
- **Spotted by reading code first, then confirmed & shrunk by Ephyra (5/9):** `BUG-001`, `BUG-002`, `BUG-003`, `BUG-007`, `BUG-008`

| Bug | Worker | Provenance | Concrete Transcript Evidence (Read → Thought → Run) |
|---|---|---|---|
| **BUG-001** | `hunt-mcp` | Spotted by reading code first | Read `oauth.rs:250-420`, explicitly named all 3 flaws (case-sensitive `"Bearer"`/`"bearer"`, missing whitespace boundary, mixed `Bearer`+`Basic` bleed) in thinking *before* writing `ephyra-fuzz`. Ephyra confirmed & shrunk counterexamples. |
| **BUG-002** | `hunt-tools` | Spotted by reading code first | Read `patch/planner.rs:1-400`, explicitly spotted *"`from_clipboard` is read before `to_clipboard` is written"* *before* writing `pure-prop`. Ephyra reproduced both fresh and reused clipboard cases. |
| **BUG-003** | `hunt-tools` | Spotted by reading code first | Read `patch.rs`, explicitly spotted the exact symlink + non-existent file `canonicalize()` fallback bypass *before* writing `pure-prop`. Ephyra reproduced both directory and dangling symlinks. |
| **BUG-004** | `hunt-db` | Mixed | Planned general concurrent workflow ops in `db-guest`, read `workflow.rs` for signatures and wondered whether `self.begin_tx()` was deferred `BEGIN` (noting it could cause `SQLITE_BUSY`). First Patina run hit `SQLITE_BUSY` deterministically on `--seed 1`. |
| **BUG-005** | `hunt-tools` | **Purely discovered by Patina/Ephyra** | Read `patch/executor.rs` early but *never* mentioned `fs::write`, `O_TRUNC`, truncation, or non-atomic writes anywhere in thinking. Wrote a general Patina disk/crash durability harness (`patch-guest`/`patch-driver`). Both `patch-driver disk` (`EDQUOT`) and `patch-driver crash` surprised it with `disk_len=0 expected_len=11169`; `patina inspect story` led it back to `fs::write` at `patch/executor.rs:19`. |
| **BUG-006** | `hunt-db` | Mixed | Triggered by `BUG-004`: grepped `phoenix-db` for `pool.begin(`, spotted the 3 deferred read-then-write methods in `product_creation.rs`, added a targeted `product_creation` mode to `db-guest`, and confirmed `SQLITE_BUSY` under Patina. |
| **BUG-007** | `hunt-mcp` | Spotted by reading code first | Read `oauth.rs:1051-1135`, explicitly spotted `expires_in = i64::MAX` overflow (debug panic / release wrap), then added `check_oauth_token_grant_expires_in` to `ephyra-fuzz` to reproduce. |
| **BUG-008** | `hunt-mcp` | Spotted by reading code first | Read `phoenix-llm/src/sse.rs` and `phoenix-mcp/src/http.rs`, explicitly spotted *"`pending_bytes` doesn't accurately account for line endings or empty data lines"* *before* writing any harness, then added `check_llm_sse_event_cap_bypass` to `ephyra-fuzz`. |
| **BUG-009** | `hunt-runtime` | Mixed | Built a general `run-marker-cleared-on-clean-shutdown` oracle in `phoenix-runtime-guest`. While `sched` was running, re-read `run_marker.rs:181-260`, spotted the `file.sync_all()` error → `DESCRIPTOR = -1` → stale marker bug, and ran a targeted Patina `fsync` sweep that hit it in 4/24 seeds (`seed-11`). |

*(Note: Even for the agent-spotted bugs, Patina/Ephyra provided deterministic end-to-end reproducers, shrunk counterexamples, syscall traces, and falsified several wrong agent suspicions such as `broker.rs` frame caps and `run_marker::on_stop` races.)*

---

## SQLite Findings & Triage

**Short answer: No verified SQLite bugs were found.** Every SQLite-related anomaly observed during `hunt-db` was either a `phoenix-db` transaction-mode bug (`BUG-004`/`BUG-006`), documented SQLite error mapping, or an in-process Patina/SQLite multi-connection WAL-SHM visibility interaction with **zero on-disk corruption**:

1. **`fts5: checksum mismatch for table "message_fts"` during `crash-durability` sweeps (`seeds 5203, 9561`):**
   - **Observed:** 2/50 `crash-durability` runs failed at the end of `boot-4` with `PRAGMA integrity_check returned: ["fts5: checksum mismatch for table \"message_fts\""]`.
   - **Forensic re-testing proved:**
     - `boot-3/post-crash/durability.db` is **100% healthy** (passes `PRAGMA integrity_check` and FTS5 integrity-check in both host `sqlite3` 3.45.1 and bundled SQLite 3.51.3).
     - Even after checkpointing with `PRAGMA wal_checkpoint(TRUNCATE)` (0-byte WAL, no `-shm`) and running `db-guest --mode crash_durability` under Patina with **zero crash faults and zero disk faults**, it still deterministically fails on `seed=1, 4, 5, 5203` — **only** when `/work/checkpointed.log` has 3 lines (warming up all 4 `SqlitePool` connections before the write phase; 0 or 1 lines pass).
     - **The DB on disk is NOT corrupted:** immediately reopening `/work/durability.db` in a fresh process inside the exact same Patina run — with both host `sqlite3` 3.45.1 (`ok`, 7 rows) and `db-guest --mode migrate` (bundled SQLite 3.51.3, exit 0) — passes `PRAGMA integrity_check` cleanly.
     - **Mechanism:** Inside the single `db-guest` process under Patina, `t2` runs `PRAGMA wal_checkpoint(FULL)` (resetting the WAL), `t3` runs `finish_rerunnable_close` (starting a fresh WAL at offset 0 and inserting the 7th FTS5 row), and `t4` immediately runs `PRAGMA integrity_check` (299 `mprotect` calls; Patina logs `mmap-dirty` on `/work/durability.db-shm`). `t4` observes an in-process stale FTS5 view across pooled connections — an **in-process Patina `MAP_SHARED` `-shm` emulation / SQLite 3.51.3 multi-connection WAL-reset interaction**, not a `phoenix-db` bug and not on-disk SQLite corruption.
2. **`pread64 EIO -> SQLITE_CORRUPT` (`(code: 11) database disk image is malformed`) during `disk` sweeps:**
   - `patina inspect story` showed a single injected fault (`fs-error call=pread64 object=/work/phoenix.db errno=EIO`) during `Database::open`. SQLite can map a failed/short `pread64` during page validation to `SQLITE_CORRUPT` (11) instead of `SQLITE_IOERR` (10). The database file itself was intact.
3. **`SQLITE_BUSY` bypassing `busy_timeout = 5s` (`BUG-004` & `BUG-006`):**
   - Documented SQLite WAL behavior (deferred `BEGIN` lock upgrade cannot wait on `busy_timeout` without deadlocking on a stale snapshot) and a real `phoenix-db` bug where `BEGIN IMMEDIATE` was omitted.

---

## Summary of Clean Sweeps

All oracles were first proven able to fail (via planted bugs / `--sanity-check` / `--prove-oracles` / `--inject-bug`) and verified clean on baseline runs before sweeping one fault class at a time:

| Domain | Harness | Sweeps Passing Cleanly |
|---|---|---|
| **Tools** (`phoenix-tools`) | `pure-prop` | Unicode confusable/fuzzy matching + clipboard rollback + `replaceAll` (300 tests), `RingBuffer` invariants (200 tests), `BashLaunchPayload::encode` bounds (100 tests) |
| **Tools** (`phoenix-tools`) | `bash-driver` + `bash-guest` | 100 Patina scheduling runs (mixed output, invalid UTF-8, partial lines, live-handle cap >8 contention, cancel vs. kill races, `shutdown_kill_tree_until`) + 50 `disk` fault runs — **150/150 clean** |
| **DB** (`phoenix-db`) | `db-driver` + `db-guest` | 50 `sched` `ops` runs, 30 `settlement` (`SettlementWait` retry/cancel/observer) runs, 50 `disk` runs, 50 `crash-durability` runs (0 torn close states, 0 FK violations, 0 lost checkpointed messages) |
| **MCP / LLM** (`phoenix-mcp`, `phoenix-llm`) | `driver` + `guest` + `ephyra-fuzz` | 80 `http-sched`, 100 `http-net` (delay/chunk/drop), 100 `stdio-sched` (split writes, colliding pings, mid-flight crashes), 80 `oauth-disk`, 80 `oauth-crash` — **440/440 Patina runs clean**; 3,230+ `ephyra-fuzz` property tests |
| **Runtime** (`phoenix_ide`) | `phoenix-runtime-driver` + `guest` | 24/24 `sched` (`POST /cancel` vs. `bash` tools + clean shutdown), 24/24 `net` (delay + chunking + auth + SSE + steering), 24 random `crash` + 42 systematic crash-point runs (0 DB/recovery/Anthropic-pairing violations) |

See **[README.md](./README.md)** for full build and execution instructions for every harness.
