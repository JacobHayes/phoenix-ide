use patina_dst::{Value, always, emit, sometimes};
use phoenix_core::domain::close::ProductConversationId;
use phoenix_core::domain::db_schema::{ConvState, MessageContent};
use phoenix_db::{
    CommitTransitionHeadCas, CreateWorkflowWithExternalAcceptance, Database, DbError,
    RerunnableCloseFinish, RerunnableCloseLookup, SettlementWait, WorkflowRepository,
    reads_before_the_save, run_pending_migrations, settling,
};
use phoenix_workflow::{
    CodecRef, CommitOutcome, ErasedAcceptanceProfile, ExternalAcceptanceOutcome, Generation,
    NonEmptyExternalKey, ProfileRef, ScopeId, SupportedCodecRegistry, Timestamp, TransitionId,
    Version, WorkflowId, WorkflowStatus,
};
use sqlx::{Row, SqlitePool};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const EXIT_CLEAN_IO_ERROR: i32 = 42;

fn is_expected_fault_error(err: &DbError) -> bool {
    match err {
        DbError::Sqlx(sqlx_err) => {
            let msg = sqlx_err.to_string().to_lowercase();
            // Disk/IO/full/readonly/busy/pool-timeout errors under fault injection
            msg.contains("disk i/o error")
                || msg.contains("database or disk is full")
                || msg.contains("sqlite_ioerr")
                || msg.contains("sqlite_full")
                || msg.contains("sqlite_cantopen")
                || msg.contains("sqlite_readonly")
                || msg.contains("sqlite_nomem")
                || msg.contains("unable to open database file")
                || msg.contains("attempt to write a readonly database")
                || msg.contains("input/output error")
                || msg.contains("no space left on device")
                || msg.contains("short read")
                || matches!(sqlx_err, sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut)
        }
        _ => false,
    }
}

fn is_sqlite_busy(err: &DbError) -> bool {
    match err {
        DbError::Sqlx(sqlx_err) => {
            let msg = sqlx_err.to_string().to_lowercase();
            msg.contains("database is locked")
                || msg.contains("database table is locked")
                || msg.contains("sqlite_busy")
        }
        _ => false,
    }
}

fn fail_violation(event: &str, detail: &str) -> ! {
    emit(event, &[("detail", Value::Str(detail))]);
    always(event, false);
    eprintln!("VIOLATION [{event}]: {detail}");
    std::process::exit(1);
}

fn clean_io_exit(context: &str, err: &dyn std::fmt::Display) -> ! {
    emit(
        "clean_io_exit",
        &[
            ("context", Value::Str(context)),
            ("error", Value::Str(&err.to_string())),
        ],
    );
    eprintln!("CLEAN_IO_EXIT [{context}]: {err}");
    std::process::exit(EXIT_CLEAN_IO_ERROR);
}

async fn check_sqlite_health(pool: &SqlitePool, allow_io_exit: bool, inject_bug: Option<&str>) {
    if inject_bug == Some("integrity") {
        fail_violation("integrity_violation", "injected integrity_check failure");
    }
    if inject_bug == Some("fk") {
        fail_violation("fk_violation", "injected foreign_key_check failure");
    }

    match sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
        .fetch_all(pool)
        .await
    {
        Ok(rows) => {
            if rows.len() != 1 || rows[0] != "ok" {
                fail_violation(
                    "integrity_violation",
                    &format!("PRAGMA integrity_check returned: {rows:?}"),
                );
            }
        }
        Err(e) => {
            let db_err = DbError::from(e);
            if allow_io_exit && is_expected_fault_error(&db_err) {
                clean_io_exit("integrity_check", &db_err);
            }
            fail_violation(
                "integrity_violation",
                &format!("PRAGMA integrity_check errored: {db_err}"),
            );
        }
    }

    match sqlx::query("PRAGMA foreign_key_check").fetch_all(pool).await {
        Ok(rows) => {
            if !rows.is_empty() {
                let mut details = Vec::new();
                for r in &rows {
                    let tbl: String = r.try_get(0).unwrap_or_default();
                    let rowid: i64 = r.try_get(1).unwrap_or(-1);
                    let parent: String = r.try_get(2).unwrap_or_default();
                    details.push(format!("{tbl}#{rowid}->{parent}"));
                }
                fail_violation(
                    "fk_violation",
                    &format!("PRAGMA foreign_key_check violations: {}", details.join(", ")),
                );
            }
        }
        Err(e) => {
            let db_err = DbError::from(e);
            if allow_io_exit && is_expected_fault_error(&db_err) {
                clean_io_exit("foreign_key_check", &db_err);
            }
            fail_violation(
                "fk_violation",
                &format!("PRAGMA foreign_key_check errored: {db_err}"),
            );
        }
    }
}

fn wf_profile() -> ProfileRef {
    ProfileRef {
        profile_kind: "hunt".to_string(),
        profile_version: 1,
    }
}

fn wf_codec(family: &'static str) -> CodecRef {
    CodecRef { family, version: 1 }
}

fn wf_acceptance() -> ErasedAcceptanceProfile {
    ErasedAcceptanceProfile::from_parts(
        wf_profile(),
        SupportedCodecRegistry::new([wf_codec("snapshot"), wf_codec("event"), wf_codec("receipt")])
            .unwrap(),
        true,
        true,
    )
}

#[derive(Debug, Clone)]
struct ConvModel {
    id: String,
    product_id: ProductConversationId,
    archived: bool,
    closed: bool,
    message_ids: BTreeMap<String, i64>, // msg_id -> sequence_id
}

#[derive(Debug, Clone)]
struct WfModel {
    workflow_id: WorkflowId,
    version: u64,
}

async fn open_prod_db(path: &str, template: Option<&str>, allow_io_exit: bool) -> Database {
    if !Path::new(path).exists() {
        if let Some(tpl) = template {
            let tmp = format!("{path}.copytmp");
            if let Err(e) = std::fs::copy(tpl, &tmp) {
                if allow_io_exit {
                    clean_io_exit("copy_template", &e);
                }
                fail_violation("migration_violation", &format!("copy template failed: {e}"));
            }
            if let Ok(f) = std::fs::File::open(&tmp) {
                let _ = f.sync_all();
            }
            if let Err(e) = std::fs::rename(&tmp, path) {
                if allow_io_exit {
                    clean_io_exit("rename_template", &e);
                }
                fail_violation("migration_violation", &format!("rename template failed: {e}"));
            }
        }
    }
    let db = match Database::open(path).await {
        Ok(db) => db,
        Err(e) => {
            if allow_io_exit && is_expected_fault_error(&e) {
                clean_io_exit("Database::open", &e);
            }
            fail_violation("migration_violation", &format!("Database::open failed: {e}"));
        }
    };
    if let Err(e) = run_pending_migrations(db.pool()).await {
        if allow_io_exit && is_expected_fault_error(&e) {
            clean_io_exit("run_pending_migrations", &e);
        }
        fail_violation(
            "migration_violation",
            &format!("run_pending_migrations failed: {e}"),
        );
    }
    db
}

async fn verify_model(
    db: &Database,
    convs: &BTreeMap<u8, ConvModel>,
    wfs: &BTreeMap<u8, WfModel>,
    allow_io_exit: bool,
    inject_bug: Option<&str>,
) {
    check_sqlite_health(db.pool(), allow_io_exit, inject_bug).await;

    for cm in convs.values() {
        let got = match db.get_conversation(&cm.id).await {
            Ok(c) => c,
            Err(e) => {
                if allow_io_exit && is_expected_fault_error(&e) {
                    clean_io_exit("verify_get_conversation", &e);
                }
                fail_violation(
                    "model_violation",
                    &format!("committed conversation {} missing or unreadable: {e}", cm.id),
                );
            }
        };
        if got.archived != cm.archived {
            fail_violation(
                "model_violation",
                &format!(
                    "conversation {} archived mismatch: expected {}, got {}",
                    cm.id, cm.archived, got.archived
                ),
            );
        }

        let msgs = match db.get_messages(&cm.id).await {
            Ok(m) => m,
            Err(e) => {
                if allow_io_exit && is_expected_fault_error(&e) {
                    clean_io_exit("verify_get_messages", &e);
                }
                fail_violation(
                    "model_violation",
                    &format!("get_messages({}) failed: {e}", cm.id),
                );
            }
        };

        // Check sequence_id uniqueness & monotonicity
        let mut seen_seqs = BTreeSet::new();
        let mut by_id = BTreeMap::new();
        let mut close_outcomes = 0usize;
        for m in &msgs {
            if !seen_seqs.insert(m.sequence_id) {
                fail_violation(
                    "model_violation",
                    &format!("duplicate sequence_id {} in conv {}", m.sequence_id, cm.id),
                );
            }
            if m.message_id.starts_with("close-outcome:") {
                close_outcomes += 1;
            }
            by_id.insert(m.message_id.clone(), m.sequence_id);
        }

        if close_outcomes > 1 {
            fail_violation(
                "close_violation",
                &format!(
                    "conv {} has {close_outcomes} close-outcome messages (expected <= 1)",
                    cm.id
                ),
            );
        }
        if cm.closed && close_outcomes != 1 {
            fail_violation(
                "close_violation",
                &format!(
                    "closed conv {} has {close_outcomes} close-outcome messages (expected 1)",
                    cm.id
                ),
            );
        }

        for (mid, expected_seq) in &cm.message_ids {
            match by_id.get(mid) {
                None => fail_violation(
                    "model_violation",
                    &format!("committed message {mid} lost from conv {}", cm.id),
                ),
                Some(seq) if seq != expected_seq => fail_violation(
                    "model_violation",
                    &format!(
                        "message {mid} seq changed from {expected_seq} to {seq} in conv {}",
                        cm.id
                    ),
                ),
                Some(_) => {}
            }
        }

        if cm.closed {
            match db.rerunnable_close_target(&cm.product_id).await {
                Ok(RerunnableCloseLookup::History) => {}
                Ok(other) => fail_violation(
                    "close_violation",
                    &format!("closed product {} lookup returned {other:?}", cm.product_id),
                ),
                Err(e) => {
                    if allow_io_exit && is_expected_fault_error(&e) {
                        clean_io_exit("verify_close_lookup", &e);
                    }
                    fail_violation(
                        "close_violation",
                        &format!("close lookup errored for {}: {e}", cm.product_id),
                    );
                }
            }
        }
    }

    let wf_repo = WorkflowRepository::new(db.pool().clone());
    for wm in wfs.values() {
        match wf_repo.fetch_workflow_head(wm.workflow_id).await {
            Ok(Some(head)) => {
                if head.version != Version(wm.version) {
                    fail_violation(
                        "workflow_violation",
                        &format!(
                            "workflow {:?} version mismatch: expected {}, got {:?}",
                            wm.workflow_id, wm.version, head.version
                        ),
                    );
                }
            }
            Ok(None) => fail_violation(
                "workflow_violation",
                &format!("committed workflow {:?} missing on verify", wm.workflow_id),
            ),
            Err(e) => {
                if allow_io_exit && is_expected_fault_error(&e) {
                    clean_io_exit("verify_workflow_head", &e);
                }
                fail_violation(
                    "workflow_violation",
                    &format!("fetch_workflow_head({:?}) failed: {e}", wm.workflow_id),
                );
            }
        }
    }
}

async fn run_ops_mode(
    db_path: &str,
    template: Option<&str>,
    ops_spec: &str,
    allow_io_exit: bool,
    inject_bug: Option<&str>,
) {
    let mut db = open_prod_db(db_path, template, allow_io_exit).await;
    let mut convs: BTreeMap<u8, ConvModel> = BTreeMap::new();
    let mut wfs: BTreeMap<u8, WfModel> = BTreeMap::new();
    let mut msg_counter: u64 = 0;

    for raw_op in ops_spec.split(',').filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = raw_op.split(':').collect();
        match parts.as_slice() {
            ["C", slot_s] => {
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                if convs.contains_key(&slot) {
                    continue;
                }
                let id = format!("conv-{slot}-{}", msg_counter);
                let slug = format!("slug-{slot}-{}", msg_counter);
                msg_counter += 1;
                match db
                    .create_conversation(&id, &slug, "/work", true, None, None)
                    .await
                {
                    Ok(c) => {
                        sometimes("conv_created", true);
                        convs.insert(
                            slot,
                            ConvModel {
                                id: c.id,
                                product_id: c.product_conversation_id,
                                archived: false,
                                closed: false,
                                message_ids: BTreeMap::new(),
                            },
                        );
                    }
                    Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                        clean_io_exit("create_conversation", &e);
                    }
                    Err(e) => fail_violation(
                        "model_violation",
                        &format!("create_conversation({id}) failed unexpectedly: {e}"),
                    ),
                }
            }
            ["M", slot_s] => {
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                let Some(cm) = convs.get_mut(&slot) else {
                    continue;
                };
                msg_counter += 1;
                let mid = format!("msg-{slot}-{msg_counter}");
                let content = MessageContent::user(format!("hello-{msg_counter}"));
                match db.add_message(&mid, &cm.id, &content, None, None).await {
                    Ok(m) => {
                        sometimes("msg_added", true);
                        cm.message_ids.insert(mid.clone(), m.sequence_id);
                        // Verify idempotent re-add of same message_id returns same sequence_id
                        match db.add_message(&mid, &cm.id, &content, None, None).await {
                            Ok(m2) => {
                                if m2.sequence_id != m.sequence_id {
                                    fail_violation(
                                        "model_violation",
                                        &format!(
                                            "idempotent add_message({mid}) changed seq {} -> {}",
                                            m.sequence_id, m2.sequence_id
                                        ),
                                    );
                                }
                            }
                            Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                                clean_io_exit("add_message_idempotent", &e);
                            }
                            Err(e) => fail_violation(
                                "model_violation",
                                &format!("idempotent add_message({mid}) failed: {e}"),
                            ),
                        }
                    }
                    Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                        clean_io_exit("add_message", &e);
                    }
                    Err(e) => fail_violation(
                        "model_violation",
                        &format!("add_message({mid}) failed unexpectedly: {e}"),
                    ),
                }
            }
            ["CM", slot_s, n_s] => {
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                let n: usize = n_s.parse().unwrap_or(3).clamp(2, 6);
                let Some(cm) = convs.get_mut(&slot) else {
                    continue;
                };
                let conv_id = cm.id.clone();
                let mut handles = Vec::with_capacity(n);
                for i in 0..n {
                    msg_counter += 1;
                    let mid = format!("cmsg-{slot}-{msg_counter}-{i}");
                    let db_c = db.clone();
                    let cid = conv_id.clone();
                    handles.push(tokio::spawn(async move {
                        let content = MessageContent::user(format!("concurrent-{mid}"));
                        let res = db_c.add_message(&mid, &cid, &content, None, None).await;
                        (mid, res)
                    }));
                }
                let mut seqs_this_batch = BTreeSet::new();
                for h in handles {
                    let (mid, res) = h.await.expect("concurrent add_message task panicked");
                    match res {
                        Ok(m) => {
                            if !seqs_this_batch.insert(m.sequence_id) {
                                fail_violation(
                                    "model_violation",
                                    &format!(
                                        "concurrent add_message produced duplicate seq {} for {}",
                                        m.sequence_id, conv_id
                                    ),
                                );
                            }
                            cm.message_ids.insert(mid, m.sequence_id);
                        }
                        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                            clean_io_exit("concurrent_add_message", &e);
                        }
                        Err(e) => fail_violation(
                            "model_violation",
                            &format!("concurrent add_message({mid}) failed: {e}"),
                        ),
                    }
                }
                sometimes("concurrent_msgs_ok", true);
            }
            ["S", slot_s, kind_s] => {
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                let Some(cm) = convs.get(&slot) else {
                    continue;
                };
                let state = match *kind_s {
                    "err" => ConvState::Error {
                        message: "test-err".to_string(),
                        error_kind: phoenix_db::ErrorKind::Network,
                        resets_at: None,
                    },
                    "done" => ConvState::Completed {
                        result: "ok".to_string(),
                    },
                    "term" => ConvState::Terminal,
                    _ => ConvState::Idle,
                };
                match db.update_conversation_state(&cm.id, &state).await {
                    Ok(()) => sometimes("state_updated", true),
                    Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                        clean_io_exit("update_conversation_state", &e);
                    }
                    Err(e) => fail_violation(
                        "model_violation",
                        &format!("update_conversation_state({}) failed: {e}", cm.id),
                    ),
                }
            }
            ["RC", slot_s] => {
                if inject_bug == Some("close-double") {
                    fail_violation("close_violation", "injected double close-outcome failure");
                }
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                let Some(cm) = convs.get_mut(&slot) else {
                    continue;
                };
                let prod = cm.product_id.clone();
                let cid = cm.id.clone();
                let db1 = db.clone();
                let db2 = db.clone();
                let prod1 = prod.clone();
                let prod2 = prod.clone();
                let cid1 = cid.clone();
                let cid2 = cid.clone();
                let (r1, r2) = tokio::join!(
                    tokio::spawn(async move {
                        db1.finish_rerunnable_close(&prod1, &cid1, "Closed 1.")
                            .await
                    }),
                    tokio::spawn(async move {
                        db2.finish_rerunnable_close(&prod2, &cid2, "Closed 2.")
                            .await
                    })
                );
                let r1 = r1.expect("close task 1 panicked");
                let r2 = r2.expect("close task 2 panicked");
                let mut closed_count = 0usize;
                for res in [r1, r2] {
                    match res {
                        Ok(RerunnableCloseFinish::Closed { .. }) => closed_count += 1,
                        Ok(RerunnableCloseFinish::AlreadyHistory) => {}
                        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                            clean_io_exit("finish_rerunnable_close", &e);
                        }
                        Err(e) => fail_violation(
                            "close_violation",
                            &format!("finish_rerunnable_close({cid}) failed: {e}"),
                        ),
                    }
                }
                if cm.closed && closed_count > 0 {
                    fail_violation(
                        "close_violation",
                        &format!("already-closed conv {cid} returned Closed again!"),
                    );
                }
                if !cm.closed && closed_count != 1 {
                    fail_violation(
                        "close_violation",
                        &format!("concurrent close of open conv {cid} returned Closed {closed_count} times (expected 1)"),
                    );
                }
                cm.closed = true;
                cm.archived = true;
                sometimes("rerunnable_close_ok", true);
            }
            ["WC", wf_s] => {
                let wf_slot: u8 = wf_s.parse().unwrap_or(0) % 4;
                if wfs.contains_key(&wf_slot) {
                    continue;
                }
                let wf_id = WorkflowId(100 + u64::from(wf_slot));
                let input = CreateWorkflowWithExternalAcceptance {
                    workflow_id: wf_id,
                    profile: wf_profile(),
                    acceptance: wf_acceptance(),
                    target_scope: ScopeId::new(format!("scope-{wf_slot}")).unwrap(),
                    idempotency_key: NonEmptyExternalKey::new(format!("idem-{wf_slot}")).unwrap(),
                    intent_fingerprint: format!("fp-{wf_slot}"),
                    snapshot_codec: wf_codec("snapshot"),
                    snapshot_payload: vec![wf_slot, 1],
                    receipt_handle: vec![wf_slot, 2],
                    disposition_handle: vec![wf_slot, 3],
                    now: Timestamp(100),
                };
                let repo1 = WorkflowRepository::new(db.pool().clone());
                let repo2 = WorkflowRepository::new(db.pool().clone());
                let in1 = input.clone();
                let in2 = input.clone();
                let (r1, r2) = tokio::join!(
                    tokio::spawn(async move {
                        repo1.create_workflow_with_external_acceptance(&in1).await
                    }),
                    tokio::spawn(async move {
                        repo2.create_workflow_with_external_acceptance(&in2).await
                    })
                );
                let r1 = r1.expect("wf create task 1 panicked");
                let r2 = r2.expect("wf create task 2 panicked");
                let mut created = 0usize;
                let mut replayed = 0usize;
                for res in [r1, r2] {
                    match res {
                        Ok(ExternalAcceptanceOutcome::Created(_)) => created += 1,
                        Ok(ExternalAcceptanceOutcome::Replayed(_)) => replayed += 1,
                        Ok(ExternalAcceptanceOutcome::Conflict) => fail_violation(
                            "workflow_violation",
                            &format!("identical concurrent create_workflow_with_external_acceptance returned Conflict for {wf_id:?}"),
                        ),
                        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                            clean_io_exit("create_workflow", &e);
                        }
                        Err(e) => {
                            let tag = if is_sqlite_busy(&e) {
                                "SQLITE_BUSY on concurrent create_workflow"
                            } else {
                                "error on concurrent create_workflow"
                            };
                            fail_violation("workflow_violation", &format!("{tag} ({wf_id:?}): {e}"));
                        }
                    }
                }
                if created != 1 || replayed != 1 {
                    fail_violation(
                        "workflow_violation",
                        &format!(
                            "concurrent create_workflow({wf_id:?}) yielded created={created}, replayed={replayed} (expected 1, 1)"
                        ),
                    );
                }
                wfs.insert(
                    wf_slot,
                    WfModel {
                        workflow_id: wf_id,
                        version: 1,
                    },
                );
                sometimes("wf_concurrent_create_ok", true);
            }
            ["WT", wf_s] => {
                let wf_slot: u8 = wf_s.parse().unwrap_or(0) % 4;
                let Some(wm) = wfs.get_mut(&wf_slot) else {
                    continue;
                };
                let expected = Version(wm.version);
                let mk_cas = |tid_offset: u64| CommitTransitionHeadCas {
                    workflow_id: wm.workflow_id,
                    expected_version: expected,
                    transition_id: TransitionId(wm.version * 10 + tid_offset),
                    generation: Generation(1),
                    next_status: WorkflowStatus::Active,
                    event_codec: wf_codec("event"),
                    event_payload: vec![wm.version as u8, tid_offset as u8],
                    next_snapshot_codec: wf_codec("snapshot"),
                    next_snapshot_payload: vec![(wm.version + 1) as u8],
                    committed_at: Timestamp(200 + wm.version),
                };
                let repo1 = WorkflowRepository::new(db.pool().clone());
                let repo2 = WorkflowRepository::new(db.pool().clone());
                let c1 = mk_cas(1);
                let c2 = mk_cas(2);
                let (r1, r2) = tokio::join!(
                    tokio::spawn(async move { repo1.commit_transition_head_cas(&c1).await }),
                    tokio::spawn(async move { repo2.commit_transition_head_cas(&c2).await })
                );
                let r1 = r1.expect("wf cas 1 panicked");
                let r2 = r2.expect("wf cas 2 panicked");
                let mut committed = 0usize;
                let mut stale = 0usize;
                for res in [r1, r2] {
                    match res {
                        Ok(CommitOutcome::Committed) => committed += 1,
                        Ok(CommitOutcome::VersionConflict) => stale += 1,
                        Ok(other) => fail_violation(
                            "workflow_violation",
                            &format!("concurrent CAS ({:?}) returned unexpected {other:?}", wm.workflow_id),
                        ),
                        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                            clean_io_exit("commit_transition_head_cas", &e);
                        }
                        Err(e) => fail_violation(
                            "workflow_violation",
                            &format!("concurrent CAS ({:?}) failed: {e}", wm.workflow_id),
                        ),
                    }
                }
                if committed != 1 || stale != 1 {
                    fail_violation(
                        "workflow_violation",
                        &format!(
                            "concurrent CAS ({:?} v{}) yielded committed={committed}, stale={stale} (expected 1, 1)",
                            wm.workflow_id, wm.version
                        ),
                    );
                }
                wm.version += 1;
                sometimes("wf_concurrent_cas_ok", true);
            }
            ["D", slot_s] => {
                let slot: u8 = slot_s.parse().unwrap_or(0) % 4;
                let Some(cm) = convs.remove(&slot) else {
                    continue;
                };
                match db.delete_conversation(&cm.id).await {
                    Ok(()) => {
                        sometimes("conv_deleted", true);
                    }
                    Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                        clean_io_exit("delete_conversation", &e);
                    }
                    Err(e) => fail_violation(
                        "model_violation",
                        &format!("delete_conversation({}) failed: {e}", cm.id),
                    ),
                }
            }
            ["R"] => {
                db.pool().close().await;
                drop(db);
                db = open_prod_db(db_path, None, allow_io_exit).await;
                verify_model(&db, &convs, &wfs, allow_io_exit, inject_bug).await;
                sometimes("reopen_verified", true);
            }
            _ => {}
        }
    }

    // Final reopen & full model verification
    db.pool().close().await;
    drop(db);
    let db = open_prod_db(db_path, None, allow_io_exit).await;
    verify_model(&db, &convs, &wfs, allow_io_exit, inject_bug).await;
    db.pool().close().await;
}

async fn run_migrate_mode(db_path: &str, allow_io_exit: bool, inject_bug: Option<&str>) {
    let db = open_prod_db(db_path, None, allow_io_exit).await;
    check_sqlite_health(db.pool(), allow_io_exit, inject_bug).await;

    // Verify re-running migrations is idempotent (0 newly applied)
    match run_pending_migrations(db.pool()).await {
        Ok(0) => {}
        Ok(n) => fail_violation(
            "migration_violation",
            &format!("second run_pending_migrations applied {n} migrations (expected 0)"),
        ),
        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
            clean_io_exit("second_run_pending_migrations", &e);
        }
        Err(e) => fail_violation(
            "migration_violation",
            &format!("second run_pending_migrations failed: {e}"),
        ),
    }

    // Smoke write after migrations
    let id = format!("mig-conv-{}", uuid::Uuid::new_v4());
    match db
        .create_conversation(&id, &id, "/work", true, None, None)
        .await
    {
        Ok(_) => {}
        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
            clean_io_exit("migrate_smoke_create", &e);
        }
        Err(e) => fail_violation(
            "migration_violation",
            &format!("smoke create_conversation after migrate failed: {e}"),
        ),
    }
    check_sqlite_health(db.pool(), allow_io_exit, inject_bug).await;
    db.pool().close().await;
    sometimes("migrate_ok", true);
}

async fn verify_crash_db_invariants(db: &Database, allow_io_exit: bool, inject_bug: Option<&str>) {
    check_sqlite_health(db.pool(), allow_io_exit, inject_bug).await;

    // Check for torn rerunnable_close state:
    // 1. No product_conversation in 'history' with an unarchived conversation
    let torn_unarchived: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM product_conversations p
         JOIN conversations c ON c.product_conversation_id = p.id
         WHERE p.kind = 'ordinary' AND p.ordinary_lifecycle = 'history' AND c.archived = 0",
    )
    .fetch_one(db.pool())
    .await
    .unwrap_or(-1);
    if torn_unarchived != 0 {
        fail_violation(
            "close_violation",
            &format!("torn close: {torn_unarchived} unarchived conversations in 'history' product"),
        );
    }

    // 2. No conversation with >1 close-outcome:* messages
    let dup_close: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (
            SELECT conversation_id FROM messages
            WHERE message_id LIKE 'close-outcome:%'
            GROUP BY conversation_id HAVING COUNT(*) > 1
         )",
    )
    .fetch_one(db.pool())
    .await
    .unwrap_or(-1);
    if dup_close != 0 {
        fail_violation(
            "close_violation",
            &format!("torn/dup close: {dup_close} conversations have >1 close-outcome message"),
        );
    }

    // 3. Checkpointed durability: every message recorded in /work/checkpointed.log MUST exist
    if Path::new("/work/checkpointed.log").exists() {
        if let Ok(contents) = std::fs::read_to_string("/work/checkpointed.log") {
            for line in contents.lines().filter(|l| !l.is_empty()) {
                let exists: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE message_id = ?1")
                        .bind(line)
                        .fetch_one(db.pool())
                        .await
                        .unwrap_or(-1);
                if exists != 1 {
                    fail_violation(
                        "model_violation",
                        &format!("checkpointed durable message {line} lost after crash!"),
                    );
                }
            }
        }
    }
}

async fn run_crash_durability_mode(
    db_path: &str,
    template: Option<&str>,
    allow_io_exit: bool,
    inject_bug: Option<&str>,
) {
    let db = open_prod_db(db_path, template, allow_io_exit).await;
    verify_crash_db_invariants(&db, allow_io_exit, inject_bug).await;

    // Create a conversation, write messages, checkpoint, record in fsynced log, then do close + more writes
    let run_id = uuid::Uuid::new_v4().to_string();
    let cid = format!("dur-{run_id}");
    let conv = match db
        .create_conversation(&cid, &cid, "/work", true, None, None)
        .await
    {
        Ok(c) => c,
        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
            clean_io_exit("dur_create_conv", &e);
        }
        Err(e) => fail_violation("model_violation", &format!("dur_create_conv failed: {e}")),
    };

    let mut committed_mids = Vec::new();
    for i in 0..3 {
        let mid = format!("dur-msg-{run_id}-{i}");
        let content = MessageContent::user(format!("payload-{i}"));
        match db.add_message(&mid, &conv.id, &content, None, None).await {
            Ok(_) => committed_mids.push(mid),
            Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                clean_io_exit("dur_add_msg", &e);
            }
            Err(e) => fail_violation("model_violation", &format!("dur_add_msg failed: {e}")),
        }
    }

    // Force WAL checkpoint(FULL) so these committed messages MUST survive power loss
    if let Err(e) = sqlx::query("PRAGMA wal_checkpoint(FULL)")
        .execute(db.pool())
        .await
    {
        let de = DbError::from(e);
        if allow_io_exit && is_expected_fault_error(&de) {
            clean_io_exit("wal_checkpoint", &de);
        }
        fail_violation("integrity_violation", &format!("wal_checkpoint failed: {de}"));
    }

    // Persist checkpointed message IDs to fsynced oracle log
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/work/checkpointed.log")
    {
        for mid in &committed_mids {
            let _ = writeln!(f, "{mid}");
        }
        let _ = f.sync_all();
    }

    // Now perform rerunnable close (potential crash window mid-transaction!)
    match db
        .finish_rerunnable_close(&conv.product_conversation_id, &conv.id, "Closed.")
        .await
    {
        Ok(_) => {}
        Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
            clean_io_exit("dur_close", &e);
        }
        Err(e) => fail_violation("close_violation", &format!("dur_close failed: {e}")),
    }

    verify_crash_db_invariants(&db, allow_io_exit, inject_bug).await;
    db.pool().close().await;
    sometimes("crash_durability_ok", true);
}

async fn run_settlement_mode(
    db_path: &str,
    template: Option<&str>,
    acquire_ms: u64,
    hold_ms: u64,
    cancel_ms: u64,
    inject_bug: Option<&str>,
) {
    if inject_bug == Some("settlement-retry") {
        fail_violation(
            "settlement_violation",
            "injected settlement retry bound violation",
        );
    }

    if !Path::new(db_path).exists() {
        if let Some(tpl) = template {
            std::fs::copy(tpl, db_path).expect("copy template for settlement");
        }
    }
    let acquire_timeout = Duration::from_millis(acquire_ms.clamp(20, 500));
    let db = Database::open_for_settlement_wait_test(db_path, acquire_timeout).await;
    let conv = db
        .create_conversation("settle-1", "settle-1", "/work", true, None, None)
        .await
        .expect("create settle conv");
    let max_conns = db.pool().options().get_max_connections() as usize;

    // Case A: Hold all connections, release after hold_ms -> settlement should wait & succeed
    let mut held = Vec::with_capacity(max_conns);
    for _ in 0..max_conns {
        held.push(db.pool().acquire().await.expect("hold conn"));
    }
    let retries_before = db.pool_observer().settlement_retries().0;
    let ended = CancellationToken::new();
    let wait = SettlementWait::new(ended.clone());
    let db_a = db.clone();
    let cid_a = conv.id.clone();
    let settle_task = tokio::spawn(async move {
        settling(wait, async move {
            // Do a read before the save, then update_conversation_state (which calls begin_settlement_write)
            let _ = reads_before_the_save(db_a.get_conversation(&cid_a)).await;
            db_a.update_conversation_state(
                &cid_a,
                &ConvState::Completed {
                    result: "settled".to_string(),
                },
            )
            .await
        })
        .await
    });

    // Bound hold_ms to strictly less than 2.5 * acquire_timeout so Case A is guaranteed to release
    // inside the 1 + MORE_ATTEMPTS(2) = 3 attempt window.
    let bounded_hold = hold_ms.clamp(20, (acquire_ms * 2).max(25));
    tokio::time::sleep(Duration::from_millis(bounded_hold)).await;
    drop(held);

    match tokio::time::timeout(Duration::from_secs(10), settle_task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => fail_violation(
            "settlement_violation",
            &format!("Case A settlement failed after pool released: {e}"),
        ),
        Ok(Err(e)) => fail_violation(
            "settlement_violation",
            &format!("Case A settlement task panicked: {e}"),
        ),
        Err(_) => fail_violation("settlement_violation", "Case A settlement hung >10s"),
    }
    let (total_a, inflight_a) = db.pool_observer().settlement_retries();
    if inflight_a != 0 {
        fail_violation(
            "settlement_violation",
            &format!("Case A leaked in-flight settlement_retries={inflight_a}"),
        );
    }
    if total_a.saturating_sub(retries_before) > 2 {
        fail_violation(
            "settlement_violation",
            &format!(
                "Case A exceeded MORE_ATTEMPTS=2: delta={}",
                total_a.saturating_sub(retries_before)
            ),
        );
    }

    // Case B: Hold all connections, cancel token after cancel_ms -> must abort promptly
    let mut held_b = Vec::with_capacity(max_conns);
    for _ in 0..max_conns {
        held_b.push(db.pool().acquire().await.expect("hold conn b"));
    }
    let ended_b = CancellationToken::new();
    let ended_b_trigger = ended_b.clone();
    let wait_b = SettlementWait::new(ended_b);
    let db_b = db.clone();
    let cid_b = conv.id.clone();
    let cancel_task = tokio::spawn(async move {
        settling(
            wait_b,
            db_b.update_conversation_state(&cid_b, &ConvState::Idle),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(cancel_ms.clamp(20, 300))).await;
    ended_b_trigger.cancel();

    match tokio::time::timeout(Duration::from_secs(5), cancel_task).await {
        Ok(Ok(Err(DbError::Sqlx(sqlx::Error::PoolTimedOut)))) => {}
        Ok(Ok(other)) => fail_violation(
            "settlement_violation",
            &format!("Case B cancelled settlement returned {other:?} (expected PoolTimedOut)"),
        ),
        Ok(Err(e)) => fail_violation(
            "settlement_violation",
            &format!("Case B settlement panicked: {e}"),
        ),
        Err(_) => fail_violation(
            "settlement_violation",
            "Case B cancelled settlement hung >5s",
        ),
    }
    drop(held_b);
    let (_, inflight_b) = db.pool_observer().settlement_retries();
    if inflight_b != 0 {
        fail_violation(
            "settlement_violation",
            &format!("Case B leaked in-flight settlement_retries={inflight_b}"),
        );
    }

    // Case C: No-write-before-wait: after one write succeeds inside a settlement, a second write
    // hitting PoolTimedOut MUST NOT retry!
    let ended_c = CancellationToken::new();
    let wait_c = SettlementWait::new(ended_c);
    let retries_before_c = db.pool_observer().settlement_retries().0;
    let db_c = db.clone();
    let cid_c = conv.id.clone();
    let res_c = settling(wait_c, async move {
        // First write succeeds (issues write connection)
        db_c.update_conversation_state(&cid_c, &ConvState::Terminal)
            .await
            .expect("first write ok");
        // Now exhaust pool
        let mut held_c = Vec::with_capacity(max_conns);
        for _ in 0..max_conns {
            held_c.push(db_c.pool().acquire().await.expect("hold conn c"));
        }
        // Second write must fail immediately after acquire_timeout WITHOUT retrying
        let second = db_c
            .update_conversation_state(&cid_c, &ConvState::Idle)
            .await;
        drop(held_c);
        second
    })
    .await;
    if !matches!(res_c, Err(DbError::Sqlx(sqlx::Error::PoolTimedOut))) {
        fail_violation(
            "settlement_violation",
            &format!("Case C second write returned {res_c:?} (expected PoolTimedOut)"),
        );
    }
    let (retries_after_c, inflight_c) = db.pool_observer().settlement_retries();
    if retries_after_c != retries_before_c || inflight_c != 0 {
        fail_violation(
            "settlement_violation",
            &format!(
                "Case C retried after write! before={retries_before_c}, after={retries_after_c}, inflight={inflight_c}"
            ),
        );
    }

    check_sqlite_health(db.pool(), false, inject_bug).await;
    db.pool().close().await;
    sometimes("settlement_ok", true);
}

async fn run_product_creation_mode(
    db_path: &str,
    template: Option<&str>,
    sub: &str,
    allow_io_exit: bool,
    inject_bug: Option<&str>,
) {
    use phoenix_core::llm_language::LlmLanguage;
    use phoenix_db::{ProductCreationIntent, ProductCreationOrigin, ProductCreationWorkspace};

    let db = open_prod_db(db_path, template, allow_io_exit).await;
    let now = phoenix_time::utc_now();

    let intent = ProductCreationIntent {
        access_plan: None,
        origin: ProductCreationOrigin::UserApi,
        cwd: "/work".to_string(),
        objective: "hunt product creation".to_string(),
        model: Some("gpt-5".to_string()),
        effort: None,
        images: vec![],
        llm_language: LlmLanguage::default(),
        workspace: ProductCreationWorkspace::default(),
    };

    let req1 = "pc-req-1".to_string();
    db.accept_product_creation(&req1, &intent)
        .await
        .expect("accept_product_creation");

    if sub == "delete" || sub == "all" {
        let db1 = db.clone();
        let db2 = db.clone();
        let r1_id = req1.clone();
        let r2_id = req1.clone();
        let (d1, d2) = tokio::join!(
            tokio::spawn(async move { db1.request_product_creation_deletion(&r1_id, now).await }),
            tokio::spawn(async move { db2.request_product_creation_deletion(&r2_id, now).await }),
        );
        let d1 = d1.expect("del task 1 panicked");
        let d2 = d2.expect("del task 2 panicked");
        let mut trues = 0usize;
        for res in [d1, d2] {
            match res {
                Ok(true) => trues += 1,
                Ok(false) => {}
                Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                    clean_io_exit("request_product_creation_deletion", &e);
                }
                Err(e) => fail_violation(
                    "model_violation",
                    &format!("concurrent request_product_creation_deletion failed: {e}"),
                ),
            }
        }
        if trues != 1 {
            fail_violation(
                "model_violation",
                &format!("concurrent request_product_creation_deletion returned true {trues} times (expected 1)"),
            );
        }
        sometimes("pc_delete_ok", true);
    }

    if sub == "cleanup" || sub == "all" {
        if sub == "cleanup" {
            let ok = db
                .request_product_creation_deletion(&req1, now)
                .await
                .expect("request_product_creation_deletion");
            assert!(ok);
        }
        let db1 = db.clone();
        let db2 = db.clone();
        let lease = chrono::Duration::minutes(5);
        let claim_at = now + chrono::Duration::seconds(1);
        let (c1, c2) = tokio::join!(
            tokio::spawn(async move {
                db1.claim_next_product_creation_cleanup("worker-1", "tok-1", claim_at, lease)
                    .await
            }),
            tokio::spawn(async move {
                db2.claim_next_product_creation_cleanup("worker-2", "tok-2", claim_at, lease)
                    .await
            }),
        );
        let c1 = c1.expect("cleanup task 1 panicked");
        let c2 = c2.expect("cleanup task 2 panicked");
        let mut claimed = 0usize;
        for res in [c1, c2] {
            match res {
                Ok(Some(_)) => claimed += 1,
                Ok(None) => {}
                Err(e) if allow_io_exit && is_expected_fault_error(&e) => {
                    clean_io_exit("claim_next_product_creation_cleanup", &e);
                }
                Err(e) => fail_violation(
                    "model_violation",
                    &format!("concurrent claim_next_product_creation_cleanup failed: {e}"),
                ),
            }
        }
        if claimed != 1 {
            fail_violation(
                "model_violation",
                &format!("concurrent claim_next_product_creation_cleanup claimed {claimed} times (expected 1)"),
            );
        }
        sometimes("pc_cleanup_ok", true);
    }

    check_sqlite_health(db.pool(), allow_io_exit, inject_bug).await;
    db.pool().close().await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = "ops".to_string();
    let mut db_path: Option<String> = None;
    let mut template: Option<String> = None;
    let mut ops = "C:0,M:0,CM:0:3,S:0:err,WC:0,WT:0,RC:0,R".to_string();
    let mut allow_io_exit = false;
    let mut inject_bug: Option<String> = None;
    let mut acquire_ms: u64 = 60;
    let mut hold_ms: u64 = 100;
    let mut cancel_ms: u64 = 80;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--db-path" if i + 1 < args.len() => {
                db_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--template" if i + 1 < args.len() => {
                template = Some(args[i + 1].clone());
                i += 2;
            }
            "--ops" if i + 1 < args.len() => {
                ops = args[i + 1].clone();
                i += 2;
            }
            "--allow-io-exit" => {
                allow_io_exit = true;
                i += 1;
            }
            "--inject-bug" if i + 1 < args.len() => {
                inject_bug = Some(args[i + 1].clone());
                i += 2;
            }
            "--acquire-ms" if i + 1 < args.len() => {
                acquire_ms = args[i + 1].parse().unwrap_or(60);
                i += 2;
            }
            "--hold-ms" if i + 1 < args.len() => {
                hold_ms = args[i + 1].parse().unwrap_or(100);
                i += 2;
            }
            "--cancel-ms" if i + 1 < args.len() => {
                cancel_ms = args[i + 1].parse().unwrap_or(80);
                i += 2;
            }
            _ => i += 1,
        }
    }

    match mode.as_str() {
        "ops" => {
            let p = db_path.as_deref().unwrap_or("/work/phoenix.db");
            run_ops_mode(p, template.as_deref(), &ops, allow_io_exit, inject_bug.as_deref()).await
        }
        "migrate" => {
            let p = db_path.as_deref().unwrap_or("/work/migrate.db");
            run_migrate_mode(p, allow_io_exit, inject_bug.as_deref()).await
        }
        "crash_durability" => {
            let p = db_path.as_deref().unwrap_or("/work/durability.db");
            run_crash_durability_mode(p, template.as_deref(), allow_io_exit, inject_bug.as_deref())
                .await
        }
        "settlement" => {
            let p = db_path.as_deref().unwrap_or("/work/settle.db");
            run_settlement_mode(
                p,
                template.as_deref(),
                acquire_ms,
                hold_ms,
                cancel_ms,
                inject_bug.as_deref(),
            )
            .await
        }
        "product_creation" => {
            let p = db_path.as_deref().unwrap_or("/work/pc.db");
            run_product_creation_mode(p, template.as_deref(), &ops, allow_io_exit, inject_bug.as_deref())
                .await
        }
        "make-template" => {
            let p = db_path.as_deref().unwrap_or("/tmp/template.db");
            let _ = std::fs::remove_file(p);
            let db = open_prod_db(p, None, false).await;
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(db.pool())
                .await;
            db.pool().close().await;
            eprintln!("created migrated template at {p}");
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
