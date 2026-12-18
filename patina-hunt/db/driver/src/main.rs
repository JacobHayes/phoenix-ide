use ephyra::{Config, Gen, Source};
use ephyra_patina::{
    BatchPoolConfig, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat,
};
use std::path::PathBuf;

fn patina_bin() -> PathBuf {
    std::env::var_os("PATINA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("patina"))
}

fn db_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("patina-hunt/db directory")
        .to_path_buf()
}

#[derive(Debug, Clone)]
enum DbOp {
    CreateConv(u8),
    AddMsg(u8),
    ConcurrentMsgs(u8, u8),
    UpdateState(u8, u8),
    RerunnableClose(u8),
    WorkflowCreate(u8),
    WorkflowCas(u8),
    DeleteConv(u8),
    ReopenVerify,
}

impl DbOp {
    fn encode(&self) -> String {
        match *self {
            Self::CreateConv(s) => format!("C:{s}"),
            Self::AddMsg(s) => format!("M:{s}"),
            Self::ConcurrentMsgs(s, n) => format!("CM:{s}:{n}"),
            Self::UpdateState(s, k) => {
                let kind = match k % 4 {
                    0 => "idle",
                    1 => "err",
                    2 => "done",
                    _ => "term",
                };
                format!("S:{s}:{kind}")
            }
            Self::RerunnableClose(s) => format!("RC:{s}"),
            Self::WorkflowCreate(w) => format!("WC:{w}"),
            Self::WorkflowCas(w) => format!("WT:{w}"),
            Self::DeleteConv(s) => format!("D:{s}"),
            Self::ReopenVerify => "R".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct OpsWorkload {
    ops: Vec<DbOp>,
}

impl OpsWorkload {
    fn to_args(&self, allow_io_exit: bool) -> Vec<String> {
        let encoded = self
            .ops
            .iter()
            .map(DbOp::encode)
            .collect::<Vec<_>>()
            .join(",");
        let mut args = vec![
            "--mode".to_string(),
            "ops".to_string(),
            "--template".to_string(),
            "/template.db".to_string(),
            "--ops".to_string(),
            encoded,
        ];
        if allow_io_exit {
            args.push("--allow-io-exit".to_string());
        }
        args
    }
}

struct OpsGen;

impl Gen for OpsGen {
    type Value = OpsWorkload;

    fn generate(&self, g: &mut Source) -> Self::Value {
        let len = g.int(4usize..=16usize);
        let mut ops = Vec::with_capacity(len + 2);
        // Seed at least one conversation and one workflow so subsequent ops are productive
        let init_slot = g.int(0u8..=3u8);
        ops.push(DbOp::CreateConv(init_slot));
        for _ in 0..len {
            let tag = g.int(0u8..=7u8);
            let slot = g.int(0u8..=3u8);
            let op = match tag {
                0 => DbOp::CreateConv(slot),
                1 => DbOp::AddMsg(slot),
                2 => DbOp::ConcurrentMsgs(slot, g.int(2u8..=5u8)),
                3 => DbOp::UpdateState(slot, g.int(0u8..=3u8)),
                4 => DbOp::RerunnableClose(slot),
                5 => DbOp::WorkflowCas(slot),
                6 => DbOp::DeleteConv(slot),
                _ => DbOp::ReopenVerify,
            };
            ops.push(op);
        }
        OpsWorkload { ops }
    }
}

#[derive(Debug, Clone)]
struct SettlementWorkload {
    acquire_ms: u64,
    hold_ms: u64,
    cancel_ms: u64,
}

struct SettlementGen;

impl Gen for SettlementGen {
    type Value = SettlementWorkload;

    fn generate(&self, g: &mut Source) -> Self::Value {
        SettlementWorkload {
            acquire_ms: g.int(30u64..=120u64),
            hold_ms: g.int(40u64..=250u64),
            cancel_ms: g.int(30u64..=200u64),
        }
    }
}

struct EmptyGen;
impl Gen for EmptyGen {
    type Value = ();
    fn generate(&self, _g: &mut Source) -> Self::Value {}
}

fn judge_resp(resp: &ephyra_patina::BatchResponse) -> Result<(), String> {
    if let Some(rules) = &resp.rules {
        if let Some(v) = rules.violated.first() {
            ephyra::signature(format!("rule:{}", v.id));
            return Err(format!(
                "rule {} violated (seed={}): {}",
                v.id, resp.seed, v.detail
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut phase = "sched".to_string();
    let mut warmup = 15u64;
    let mut guided = 80u64;
    let mut jobs = 4usize;
    let mut seed = 42u64;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--phase" if i + 1 < args.len() => {
                phase = args[i + 1].clone();
                i += 2;
            }
            "--warmup" if i + 1 < args.len() => {
                warmup = args[i + 1].parse().unwrap_or(15);
                i += 2;
            }
            "--guided" if i + 1 < args.len() => {
                guided = args[i + 1].parse().unwrap_or(80);
                i += 2;
            }
            "--jobs" if i + 1 < args.len() => {
                jobs = args[i + 1].parse().unwrap_or(4);
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                seed = args[i + 1].parse().unwrap_or(42);
                i += 2;
            }
            _ => i += 1,
        }
    }

    let tmp_dir = PathBuf::from(format!("/tmp/patina-db-{phase}"));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let sock_path = tmp_dir.join("batch.sock");
    let _ = std::fs::remove_file(&sock_path);

    let root = db_root();
    let guest_bin = root.join("guest/target/release/db-guest");
    let rules_yaml = root.join("rules.yaml");
    let template_db = root.join("template.db");

    let mut batch_args = vec![
        "--coverage=new".to_string(),
        "--cmplog".to_string(),
        "--lean-log".to_string(),
        "--timeout".to_string(),
        "20".to_string(),
        "--mount".to_string(),
        format!("{}:/template.db", template_db.display()),
        "--rules".to_string(),
        rules_yaml.to_string_lossy().into_owned(),
    ];
    if phase == "disk" {
        batch_args.push("--ok-exit".to_string());
        batch_args.push("42".to_string());
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(sock_path),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let mut cfg = Config::default()
        .seed(seed)
        .tests(warmup)
        .failures(10)
        .no_regressions();
    cfg.target.tests = guided;

    println!(
        "=== Running phase={phase} warmup={warmup} guided={guided} jobs={jobs} seed={seed} ==="
    );

    match phase.as_str() {
        "sched" => {
            let env_gen = PatinaEnvSpec::default()
                .with_lean_log(Some(true))
                .into_gen();
            let joint = JointGen::new(OpsGen, env_gen);
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(false)),
                judge_resp,
            );
            println!("{report:#?}");
        }
        "disk" => {
            let env_gen = PatinaEnvSpec::default()
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 250)
                .with_fault_rate("fsync-error-permille", 5, 250)
                .with_lean_log(Some(true))
                .into_gen();
            let joint = JointGen::new(OpsGen, env_gen);
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(true)),
                judge_resp,
            );
            println!("{report:#?}");
        }
        "crash-migrate" => {
            let env_gen = PatinaEnvSpec::default()
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 400)
                .with_fault_rate("max-boots", 2, 4)
                .with_lean_log(Some(true))
                .into_gen();
            let joint = JointGen::new(EmptyGen, env_gen);
            let report = driver.check_joint(
                &cfg,
                joint,
                |_w, env| {
                    env.to_batch_request(vec!["--mode".into(), "migrate".into()])
                },
                judge_resp,
            );
            println!("{report:#?}");
        }
        "crash-durability" => {
            let env_gen = PatinaEnvSpec::default()
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 400)
                .with_fault_rate("max-boots", 2, 4)
                .with_lean_log(Some(true))
                .into_gen();
            let joint = JointGen::new(EmptyGen, env_gen);
            let report = driver.check_joint(
                &cfg,
                joint,
                |_w, env| {
                    env.to_batch_request(vec![
                        "--mode".into(),
                        "crash_durability".into(),
                        "--template".into(),
                        "/template.db".into(),
                    ])
                },
                judge_resp,
            );
            println!("{report:#?}");
        }
        "clock-settlement" => {
            let env_gen = PatinaEnvSpec::default()
                .with_lean_log(Some(true))
                .into_gen();
            let joint = JointGen::new(SettlementGen, env_gen);
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| {
                    env.to_batch_request(vec![
                        "--mode".into(),
                        "settlement".into(),
                        "--template".into(),
                        "/template.db".into(),
                        "--acquire-ms".into(),
                        w.acquire_ms.to_string(),
                        "--hold-ms".into(),
                        w.hold_ms.to_string(),
                        "--cancel-ms".into(),
                        w.cancel_ms.to_string(),
                    ])
                },
                judge_resp,
            );
            println!("{report:#?}");
        }
        other => panic!("unknown phase: {other}"),
    }

    driver.shutdown().expect("shutdown driver");
}
