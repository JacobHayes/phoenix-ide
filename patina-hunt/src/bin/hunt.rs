//! Unified Ephyra + Patina joint bug-hunt driver CLI for `phoenix-ide`.
//!
//! Usage:
//!   hunt <db|patch|bash|mcp|runtime> [options]
//!
//! Common options:
//!   --mode <mode>            Fault/workload mode (target-specific)
//!   --buggify                Enable `--faults buggify` in Ephyra's PatinaEnv search
//!   --sdk-always <record|stop>  Patina SDK assertion policy (default: record)
//!   --warmup <N>             Initial random Ephyra tests
//!   --guided <N>             Guided frontier Ephyra tests
//!   --jobs <N>               Patina batch pool workers (default: 4; 2 for bash)
//!   --seed <N>               Ephyra RNG seed (default: 42)
//!   --profile <dst|release|debug>  Target profile directory (default: dst)
//!   --template <PATH>        Override SQLite template DB path (db / mcp oauth / runtime)
//!   --plant-bug              Oracle sanity-check mode (aliases: --prove-fail)
//!   --print-sweep-cmd        Print a ready-to-run `patina sweep` command with
//!                            `--allow-unmet` for non-targeted crate prefixes

use std::path::PathBuf;

use ephyra::{Config, Gen, Source};
use ephyra_patina::{
    BatchPoolConfig, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat,
};
use patina_hunt::{
    allow_unmet_args, hunt_dir, judge_response, patina_bin, require_template, rules_path,
    target_bin, target_dir,
};

#[derive(Debug, Clone)]
struct CliOpts {
    target: String,
    mode: Option<String>,
    buggify: bool,
    sdk_always: String,
    warmup: Option<u64>,
    guided: Option<u64>,
    jobs: Option<usize>,
    seed: u64,
    profile: String,
    template: Option<PathBuf>,
    plant_bug: bool,
    print_sweep_cmd: bool,
}

fn parse_cli() -> CliOpts {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help") {
        print_usage();
        std::process::exit(0);
    }

    let target = args[1].clone();
    let mut opts = CliOpts {
        target,
        mode: None,
        buggify: false,
        sdk_always: "record".to_string(),
        warmup: None,
        guided: None,
        jobs: None,
        seed: 42,
        profile: "dst".to_string(),
        template: None,
        plant_bug: false,
        print_sweep_cmd: false,
    };

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" | "--phase" | "--suite" if i + 1 < args.len() => {
                opts.mode = Some(args[i + 1].clone());
                i += 2;
            }
            "--buggify" => {
                opts.buggify = true;
                i += 1;
            }
            "--sdk-always" if i + 1 < args.len() => {
                opts.sdk_always = args[i + 1].clone();
                i += 2;
            }
            "--warmup" | "--tests" if i + 1 < args.len() => {
                opts.warmup = args[i + 1].parse().ok();
                i += 2;
            }
            "--guided" | "--target-tests" if i + 1 < args.len() => {
                opts.guided = args[i + 1].parse().ok();
                i += 2;
            }
            "--jobs" | "-j" if i + 1 < args.len() => {
                opts.jobs = args[i + 1].parse().ok();
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                if let Ok(s) = args[i + 1].parse() {
                    opts.seed = s;
                }
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                opts.profile = args[i + 1].clone();
                i += 2;
            }
            "--template" if i + 1 < args.len() => {
                opts.template = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--plant-bug" | "--prove-fail" => {
                opts.plant_bug = true;
                i += 1;
            }
            "--print-sweep-cmd" => {
                opts.print_sweep_cmd = true;
                i += 1;
            }
            other if !other.starts_with('-') && opts.mode.is_none() => {
                opts.mode = Some(other.to_string());
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }
    opts
}

fn print_usage() {
    eprintln!(
        "\
Unified Patina + Ephyra bug-hunt driver for phoenix-ide

USAGE:
  hunt <db|patch|bash|mcp|runtime> [mode] [OPTIONS]

MODES:
  db:      sched (default) | disk | crash-migrate | crash-durability | clock-settlement | buggify
  patch:   disk (default) | baseline | crash | buggify
  bash:    schedule (default) | disk | clock | buggify
  mcp:     http-sched (default) | http-net | http-clock | stdio-sched | oauth-disk | oauth-crash | buggify
  runtime: sched (default) | disk | crash | clock | net | buggify

OPTIONS:
  --mode <M>                 Fault/workload mode (aliases: --phase, --suite)
  --buggify                  Add `--faults buggify` to Ephyra's PatinaEnv search
  --sdk-always <record|stop> SDK assertion mode (default: record)
  --warmup <N>               Initial random Ephyra tests (alias: --tests)
  --guided <N>               Guided frontier Ephyra tests (alias: --target-tests)
  --jobs <N>                 Patina batch pool workers
  --seed <N>                 Ephyra RNG seed (default: 42)
  --profile <P>              Cargo target profile dir (default: dst)
  --template <PATH>          SQLite template DB path
  --plant-bug                Oracle sanity check (alias: --prove-fail)
  --print-sweep-cmd          Print a `patina sweep` command with `--allow-unmet`"
    );
}

fn make_ephyra_cfg(seed: u64, warmup: u64, guided: u64, failures: usize) -> Config {
    let mut cfg = Config::default()
        .seed(seed)
        .tests(warmup)
        .failures(failures)
        .no_regressions();
    cfg.target.tests = guided;
    cfg
}

fn base_batch_args(rules_name: &str, sdk_always: &str) -> Vec<String> {
    vec![
        "--coverage=new".into(),
        "--cmplog".into(),
        "--lean-log".into(),
        "--sdk-always".into(),
        sdk_always.into(),
        "--rules".into(),
        rules_path(rules_name).to_string_lossy().into_owned(),
    ]
}

fn maybe_print_sweep(
    targeted_prefixes: &[&str],
    guest_bin: &PathBuf,
    rules_name: &str,
    extra_patina_args: &[String],
    guest_args: &[&str],
    buggify: bool,
) {
    let mut parts = vec![
        patina_bin().to_string_lossy().into_owned(),
        "sweep".into(),
        "--seeds".into(),
        "1..=32".into(),
        "--jobs".into(),
        "4".into(),
        "--rules".into(),
        rules_path(rules_name).to_string_lossy().into_owned(),
    ];
    if buggify {
        parts.push("--faults".into());
        parts.push("buggify".into());
    }
    parts.extend(allow_unmet_args(targeted_prefixes));
    parts.extend(extra_patina_args.iter().cloned());
    parts.push("--".into());
    parts.push(guest_bin.to_string_lossy().into_owned());
    parts.extend(guest_args.iter().map(|s| (*s).to_string()));
    println!("{}", parts.join(" "));
}

// ============================================================================
// 1. DB target (`db_guest`)
// ============================================================================
#[derive(Debug, Clone)]
enum DbOp {
    CreateConv(u8),
    AddMsg(u8),
    ConcurrentMsgs(u8, u8),
    UpdateState(u8, u8),
    RerunnableClose(u8),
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
            Self::WorkflowCas(w) => format!("WT:{w}"),
            Self::DeleteConv(s) => format!("D:{s}"),
            Self::ReopenVerify => "R".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct DbOpsWorkload {
    ops: Vec<DbOp>,
}

impl DbOpsWorkload {
    fn to_args(&self, allow_io_exit: bool) -> Vec<String> {
        let encoded = self
            .ops
            .iter()
            .map(DbOp::encode)
            .collect::<Vec<_>>()
            .join(",");
        let mut args = vec![
            "--mode".into(),
            "ops".into(),
            "--template".into(),
            "/template.db".into(),
            "--ops".into(),
            encoded,
        ];
        if allow_io_exit {
            args.push("--allow-io-exit".into());
        }
        args
    }
}

struct DbOpsGen;
impl Gen for DbOpsGen {
    type Value = DbOpsWorkload;
    fn generate(&self, g: &mut Source) -> Self::Value {
        let len = g.int(4usize..=16usize);
        let mut ops = Vec::with_capacity(len + 2);
        ops.push(DbOp::CreateConv(g.int(0u8..=3u8)));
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
        DbOpsWorkload { ops }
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

fn run_db(opts: &CliOpts) {
    let mode = opts.mode.as_deref().unwrap_or("sched");
    let buggify = opts.buggify || mode == "buggify";
    let warmup = opts.warmup.unwrap_or(15);
    let guided = opts.guided.unwrap_or(80);
    let jobs = opts.jobs.unwrap_or(4);

    let guest_bin = target_bin(&opts.profile, "db_guest");
    let default_tpl = hunt_dir().join("templates/db.sqlite");
    let template_db = opts.template.clone().unwrap_or(default_tpl);

    if opts.print_sweep_cmd {
        let mount = vec!["--mount".into(), format!("{}:/template.db", template_db.display())];
        maybe_print_sweep(
            &["db-*"],
            &guest_bin,
            "db",
            &mount,
            &["--mode", "ops", "--template", "/template.db", "--ops", "C:0,M:0,CM:0:3,R"],
            buggify,
        );
        return;
    }

    if mode != "crash-migrate" {
        require_template(
            &template_db,
            &format!(
                "mkdir -p {} && {} --mode make-template --db-path {}",
                template_db.parent().unwrap().display(),
                guest_bin.display(),
                template_db.display()
            ),
        );
    }

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let mut batch_args = base_batch_args("db", &opts.sdk_always);
    batch_args.extend([
        "--timeout".into(),
        "20".into(),
        "--mount".into(),
        format!("{}:/template.db", template_db.display()),
    ]);
    if mode == "disk" {
        batch_args.extend(["--ok-exit".into(), "42".into()]);
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("db-batch.sock")),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let cfg = make_ephyra_cfg(opts.seed, warmup, guided, 10);

    let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    if buggify {
        spec = spec.with_fault_class("buggify");
    }

    println!(
        "=== hunt db mode={mode} buggify={buggify} warmup={warmup} guided={guided} jobs={jobs} seed={} ===",
        opts.seed
    );

    match mode {
        "sched" | "buggify" => {
            let joint = JointGen::new(DbOpsGen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(false)),
                judge_response,
            );
            println!("{report}");
        }
        "disk" => {
            spec = spec
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 250)
                .with_fault_rate("fsync-error-permille", 5, 250);
            let joint = JointGen::new(DbOpsGen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(true)),
                judge_response,
            );
            println!("{report}");
        }
        "crash-migrate" => {
            spec = spec
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 400)
                .with_fault_rate("max-boots", 2, 4);
            let joint = JointGen::new(EmptyGen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |_w, env| env.to_batch_request(vec!["--mode".into(), "migrate".into()]),
                judge_response,
            );
            println!("{report}");
        }
        "crash-durability" => {
            spec = spec
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 400)
                .with_fault_rate("max-boots", 2, 4);
            let joint = JointGen::new(EmptyGen, spec.into_gen());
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
                judge_response,
            );
            println!("{report}");
        }
        "clock-settlement" => {
            let joint = JointGen::new(SettlementGen, spec.into_gen());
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
                judge_response,
            );
            println!("{report}");
        }
        other => panic!("unknown db mode: {other}"),
    }

    driver.shutdown().expect("shutdown patina batch pool");
}

// ============================================================================
// 2. Patch target (`tools_guest --tool patch`)
// ============================================================================
#[derive(Debug, Clone)]
struct PatchWorkload {
    seed: u64,
    lines: usize,
    steps: usize,
}

fn gen_patch_workload(g: &mut Source) -> PatchWorkload {
    PatchWorkload {
        seed: g.int(1u64..=10_000),
        lines: g.int(50usize..=400),
        steps: g.int(1usize..=4),
    }
}

fn run_patch(opts: &CliOpts) {
    let mode = opts.mode.as_deref().unwrap_or("disk");
    let buggify = opts.buggify || mode == "buggify";
    let warmup = opts.warmup.unwrap_or(20);
    let guided = opts.guided.unwrap_or(if opts.plant_bug { 20 } else { 150 });
    let jobs = opts.jobs.unwrap_or(4);

    let guest_bin = target_bin(&opts.profile, "tools_guest");
    if opts.print_sweep_cmd {
        maybe_print_sweep(
            &["tools-*"],
            &guest_bin,
            "patch",
            &["--ok-exit".into(), "42".into()],
            &["--tool", "patch", "--seed", "1", "--lines", "120", "--steps", "3"],
            buggify,
        );
        return;
    }

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let mut batch_args = base_batch_args("patch", &opts.sdk_always);
    batch_args.extend(["--ok-exit".into(), "42".into()]);

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("patch-batch.sock")),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    if buggify {
        spec = spec.with_fault_class("buggify");
    }
    match mode {
        "baseline" | "buggify" => {}
        "disk" => {
            spec = spec
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 300)
                .with_fault_rate("fsync-error-permille", 5, 300);
        }
        "crash" => {
            spec = spec
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 5, 300)
                .with_fault_rate("max-boots", 2, 3);
        }
        other => panic!("unknown patch mode: {other} (use baseline|disk|crash|buggify)"),
    }

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let joint = JointGen::new(gen_patch_workload, spec.into_gen());
    let cfg = make_ephyra_cfg(opts.seed, warmup, guided, 5);
    let plant_bug = opts.plant_bug;

    println!(
        "=== hunt patch mode={mode} buggify={buggify} warmup={warmup} guided={guided} jobs={jobs} ==="
    );
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| {
            let mut guest_args = vec![
                "--tool".into(),
                "patch".into(),
                "--seed".into(),
                w.seed.to_string(),
                "--lines".into(),
                w.lines.to_string(),
                "--steps".into(),
                w.steps.to_string(),
            ];
            if plant_bug {
                guest_args.push("--plant-bug".into());
            }
            env.to_batch_request(guest_args)
        },
        judge_response,
    );
    println!("{report}");
    driver.shutdown().expect("shutdown patina batch pool");
}

// ============================================================================
// 3. Bash target (`tools_guest --tool bash`)
// ============================================================================
#[derive(Debug, Clone)]
struct BashWorkload {
    scenario: &'static str,
    concurrency: usize,
}

fn gen_bash_workload(g: &mut Source) -> BashWorkload {
    let scenario = match g.int(0u8..=2) {
        0 => "mixed",
        1 => "utf8",
        _ => "cap",
    };
    let concurrency = if scenario == "cap" {
        g.int(9usize..=12)
    } else {
        g.int(2usize..=6)
    };
    BashWorkload {
        scenario,
        concurrency,
    }
}

fn run_bash(opts: &CliOpts) {
    let mode = opts.mode.as_deref().unwrap_or("schedule");
    let buggify = opts.buggify || mode == "buggify";
    let warmup = opts.warmup.unwrap_or(10);
    let guided = opts.guided.unwrap_or(if opts.plant_bug { 10 } else { 40 });
    let jobs = opts.jobs.unwrap_or(2);

    let guest_bin = target_bin(&opts.profile, "tools_guest");
    if opts.print_sweep_cmd {
        maybe_print_sweep(
            &["tools-*"],
            &guest_bin,
            "bash",
            &[],
            &["--tool", "bash", "--scenario", "mixed", "--concurrency", "4"],
            buggify,
        );
        return;
    }

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("bash-batch.sock")),
        shared_virgin: true,
        batch_args: base_batch_args("bash", &opts.sdk_always),
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    if buggify {
        spec = spec.with_fault_class("buggify");
    }
    match mode {
        "schedule" | "buggify" => {}
        "disk" => {
            spec = spec
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 200);
        }
        "clock" => {
            spec = spec
                .with_fault_class("clock")
                .with_fault_rate("clock-skew-ms", 10, 500);
        }
        other => panic!("unknown bash mode: {other} (use schedule|disk|clock|buggify)"),
    }

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let joint = JointGen::new(gen_bash_workload, spec.into_gen());
    let cfg = make_ephyra_cfg(opts.seed, warmup, guided, 5);
    let plant_bug = opts.plant_bug;

    println!(
        "=== hunt bash mode={mode} buggify={buggify} warmup={warmup} guided={guided} jobs={jobs} ==="
    );
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| {
            let mut guest_args = vec![
                "--tool".into(),
                "bash".into(),
                "--scenario".into(),
                w.scenario.into(),
                "--concurrency".into(),
                w.concurrency.to_string(),
            ];
            if plant_bug {
                guest_args.push("--plant-bug".into());
            }
            env.to_batch_request(guest_args)
        },
        judge_response,
    );
    println!("{report}");
    driver.shutdown().expect("shutdown patina batch pool");
}

// ============================================================================
// 4. MCP target (`mcp_guest`)
// ============================================================================
#[derive(Debug, Clone)]
struct HttpWorkload {
    use_sse: bool,
    inject_notif: bool,
    expire_session_at: Option<usize>,
    retry_429_at: Option<usize>,
    calls: usize,
    cancel_mid: bool,
    reload_mid: bool,
}

impl HttpWorkload {
    fn to_args(&self, prove_fail: bool) -> Vec<String> {
        let mut args = vec![
            "--mode".into(),
            "http".into(),
            "--calls".into(),
            self.calls.to_string(),
        ];
        if self.use_sse {
            args.push("--sse".into());
        }
        if self.inject_notif {
            args.push("--inject-notif".into());
        }
        if let Some(n) = self.expire_session_at {
            args.extend(["--expire-session-at".into(), n.to_string()]);
        }
        if let Some(n) = self.retry_429_at {
            args.extend(["--retry-429-at".into(), n.to_string()]);
        }
        if self.cancel_mid {
            args.push("--cancel-mid".into());
        }
        if self.reload_mid {
            args.push("--reload-mid".into());
        }
        if prove_fail {
            args.push("--prove-fail".into());
        }
        args
    }
}

#[derive(Debug, Clone)]
struct StdioWorkload {
    calls: usize,
    split_writes: bool,
    inject_ping: bool,
    crash_after: Option<usize>,
    cancel_mid: bool,
    remove_mid: bool,
}

impl StdioWorkload {
    fn to_args(&self, prove_fail: bool) -> Vec<String> {
        let mut args = vec![
            "--mode".into(),
            "stdio".into(),
            "--calls".into(),
            self.calls.to_string(),
        ];
        if self.split_writes {
            args.push("--split-writes".into());
        }
        if self.inject_ping {
            args.push("--inject-ping".into());
        }
        if let Some(n) = self.crash_after {
            args.extend(["--crash-after".into(), n.to_string()]);
        }
        if self.cancel_mid {
            args.push("--cancel-mid".into());
        }
        if self.remove_mid {
            args.push("--remove-mid".into());
        }
        if prove_fail {
            args.push("--prove-fail".into());
        }
        args
    }
}

#[derive(Debug, Clone)]
struct OAuthDbWorkload {
    rounds: usize,
}

impl OAuthDbWorkload {
    fn to_args(&self, prove_fail: bool) -> Vec<String> {
        let mut args = vec![
            "--mode".into(),
            "oauth-db".into(),
            "--template".into(),
            "/template.db".into(),
            "--rounds".into(),
            self.rounds.to_string(),
        ];
        if prove_fail {
            args.push("--prove-fail".into());
        }
        args
    }
}

fn run_mcp(opts: &CliOpts) {
    let suite = opts.mode.as_deref().unwrap_or("http-sched");
    let buggify = opts.buggify || suite == "buggify";
    let warmup = if opts.plant_bug {
        1
    } else {
        opts.warmup.unwrap_or(20)
    };
    let guided = if opts.plant_bug {
        0
    } else {
        opts.guided.unwrap_or(60)
    };
    let jobs = opts.jobs.unwrap_or(4);

    let guest_bin = target_bin(&opts.profile, "mcp_guest");
    let default_tpl = hunt_dir().join("templates/mcp.sqlite");
    let template_db = opts.template.clone().unwrap_or(default_tpl);

    let ca_cert = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
    let ca_mount = ca_cert.exists().then(|| {
        vec![
            "--mount".to_string(),
            format!("{}:{}", ca_cert.display(), ca_cert.display()),
        ]
    });

    if opts.print_sweep_cmd {
        let extra = ca_mount.clone().unwrap_or_default();
        maybe_print_sweep(
            &["mcp-*", "llm-*"],
            &guest_bin,
            "mcp",
            &extra,
            &["--mode", "http", "--calls", "4", "--sse", "--cancel-mid"],
            buggify,
        );
        return;
    }

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let mut batch_args = base_batch_args("mcp", &opts.sdk_always);
    if suite.starts_with("http-") || suite == "buggify" {
        if let Some(mount) = &ca_mount {
            batch_args.extend(mount.iter().cloned());
        }
    }
    if suite.starts_with("oauth-") {
        require_template(
            &template_db,
            &format!(
                "mkdir -p {} && {} --mode init-template --db {}",
                template_db.parent().unwrap().display(),
                guest_bin.display(),
                template_db.display()
            ),
        );
        batch_args.extend([
            "--ok-exit".into(),
            "1".into(),
            "--mount".into(),
            format!("{}:/template.db", template_db.display()),
        ]);
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("mcp-batch.sock")),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let cfg = make_ephyra_cfg(opts.seed, warmup, guided, 5);
    let prove_fail = opts.plant_bug;

    let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    if buggify {
        spec = spec.with_fault_class("buggify");
    }

    println!(
        "=== hunt mcp suite={suite} buggify={buggify} warmup={warmup} guided={guided} jobs={jobs} ==="
    );

    match suite {
        "http-sched" | "http-net" | "http-clock" | "buggify" => {
            if suite == "http-net" {
                spec = spec.with_fault_class("net");
            } else if suite == "http-clock" {
                spec = spec
                    .with_fault_class("clock")
                    .with_fault_rate("clock-skew-ms", 10, 5000);
            }
            let wgen = |g: &mut Source| HttpWorkload {
                use_sse: g.bool_with(0.6),
                inject_notif: g.bool_with(0.5),
                expire_session_at: if g.bool_with(0.4) {
                    Some(g.int(1usize..=4))
                } else {
                    None
                },
                retry_429_at: if g.bool_with(0.4) {
                    Some(g.int(1usize..=4))
                } else {
                    None
                },
                calls: g.int(2usize..=6),
                cancel_mid: g.bool_with(0.5),
                reload_mid: g.bool_with(0.4),
            };
            let joint = JointGen::new(wgen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(prove_fail)),
                judge_response,
            );
            println!("{report}");
        }
        "stdio-sched" => {
            let wgen = |g: &mut Source| StdioWorkload {
                calls: g.int(2usize..=6),
                split_writes: g.bool_with(0.6),
                inject_ping: g.bool_with(0.6),
                crash_after: if g.bool_with(0.45) {
                    Some(g.int(1usize..=3))
                } else {
                    None
                },
                cancel_mid: g.bool_with(0.5),
                remove_mid: g.bool_with(0.4),
            };
            let joint = JointGen::new(wgen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(prove_fail)),
                judge_response,
            );
            println!("{report}");
        }
        "oauth-disk" | "oauth-crash" => {
            if suite == "oauth-disk" {
                spec = spec
                    .with_fault_class("disk")
                    .with_fault_rate("fs-error-permille", 5, 250)
                    .with_fault_rate("fsync-error-permille", 5, 250);
            } else {
                spec = spec
                    .with_fault_class("crash")
                    .with_fault_rate("crash-permille", 10, 200);
            }
            let wgen = |g: &mut Source| OAuthDbWorkload {
                rounds: g.int(1usize..=4),
            };
            let joint = JointGen::new(wgen, spec.into_gen());
            let report = driver.check_joint(
                &cfg,
                joint,
                |w, env| env.to_batch_request(w.to_args(prove_fail)),
                judge_response,
            );
            println!("{report}");
        }
        other => panic!("unknown mcp suite: {other}"),
    }

    driver.shutdown().expect("shutdown patina batch pool");
}

// ============================================================================
// 5. Runtime target (`runtime_guest` + real `phoenix_ide` binary)
// ============================================================================
#[derive(Debug, Clone)]
struct RuntimeWorkload {
    scenario: &'static str,
    tools: usize,
    tool_kind: &'static str,
    llm_delay_ms: u64,
    cancel_delay_ms: u64,
    cancel_count: usize,
    rounds: usize,
    auth: bool,
    sse: bool,
    clean_shutdown: bool,
    kill_restart: bool,
}

struct RuntimeWorkloadGen {
    allow_clean_shutdown: bool,
}

impl Gen for RuntimeWorkloadGen {
    type Value = RuntimeWorkload;

    fn generate(&self, g: &mut Source) -> RuntimeWorkload {
        let scenarios = ["basic", "cancel", "steering"];
        let scenario = scenarios[g.index(scenarios.len())];
        let tools = g.int(0usize..=3);
        let kinds = ["think", "read", "bash", "mixed"];
        let tool_kind = kinds[g.index(kinds.len())];
        let llm_delay_ms = g.int(0u64..=60);
        let cancel_count = if scenario == "cancel" {
            g.int(1usize..=3)
        } else {
            g.int(0usize..=2)
        };
        let cancel_delay_ms = g.int(0u64..=80);
        let rounds = g.int(1usize..=2);
        let auth = g.bool_with(0.30);
        let sse = g.bool_with(0.75);
        let kill_restart = self.allow_clean_shutdown && g.bool_with(0.25);
        let clean_shutdown = !kill_restart && self.allow_clean_shutdown && g.bool_with(0.30);
        RuntimeWorkload {
            scenario,
            tools,
            tool_kind,
            llm_delay_ms,
            cancel_delay_ms,
            cancel_count,
            rounds,
            auth,
            sse,
            clean_shutdown,
            kill_restart,
        }
    }
}

fn encode_runtime_args(w: &RuntimeWorkload, allow_io_errors: bool) -> Vec<String> {
    let mut args = vec![
        "--phoenix-bin".into(),
        "/opt/phoenix/phoenix_ide".into(),
        "--template-db".into(),
        "/opt/template.db".into(),
        "--scenario".into(),
        w.scenario.into(),
        "--tools".into(),
        w.tools.to_string(),
        "--tool-kind".into(),
        w.tool_kind.into(),
        "--llm-delay-ms".into(),
        w.llm_delay_ms.to_string(),
        "--cancel-delay-ms".into(),
        w.cancel_delay_ms.to_string(),
        "--cancel-count".into(),
        w.cancel_count.to_string(),
        "--rounds".into(),
        w.rounds.to_string(),
    ];
    if w.auth {
        args.push("--auth".into());
    }
    if !w.sse {
        args.push("--no-sse".into());
    }
    if w.clean_shutdown {
        args.push("--clean-shutdown".into());
    }
    if w.kill_restart {
        args.push("--kill-restart".into());
    }
    if allow_io_errors {
        args.push("--allow-io-errors".into());
    }
    args
}

fn run_runtime(opts: &CliOpts) {
    let mode = opts.mode.as_deref().unwrap_or("sched");
    let buggify = opts.buggify || mode == "buggify";
    let warmup = opts.warmup.unwrap_or(20);
    let guided = opts.guided.unwrap_or(40);
    let jobs = opts.jobs.unwrap_or(4);

    let guest_bin = target_bin(&opts.profile, "runtime_guest");
    let bin_dir = target_dir(&opts.profile);
    let default_tpl = hunt_dir().join("templates/runtime.sqlite");
    let template_db = opts.template.clone().unwrap_or(default_tpl);

    if opts.print_sweep_cmd {
        let extra = vec![
            "--mount".into(),
            format!("{}:/opt/phoenix", bin_dir.display()),
            "--mount".into(),
            format!("{}:/opt/template.db", template_db.display()),
            "--mount".into(),
            "/etc/ssl:/etc/ssl".into(),
        ];
        maybe_print_sweep(
            &["runtime-*", "db-*", "tools-*", "mcp-*", "llm-*"],
            &guest_bin,
            "runtime",
            &extra,
            &[
                "--phoenix-bin",
                "/opt/phoenix/phoenix_ide",
                "--template-db",
                "/opt/template.db",
                "--scenario",
                "cancel",
                "--tools",
                "2",
                "--rounds",
                "2",
            ],
            buggify,
        );
        return;
    }

    let db_guest_bin = target_bin(&opts.profile, "db_guest");
    require_template(
        &template_db,
        &format!(
            "mkdir -p {} && {} --mode make-template --db-path {}",
            template_db.parent().unwrap().display(),
            db_guest_bin.display(),
            template_db.display(),
        ),
    );

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let allow_io_errors = mode == "disk";
    let mut batch_args = base_batch_args("runtime", &opts.sdk_always);
    batch_args.extend([
        "--mount".into(),
        format!("{}:/opt/phoenix", bin_dir.display()),
        "--mount".into(),
        format!("{}:/opt/template.db", template_db.display()),
        "--mount".into(),
        "/etc/ssl:/etc/ssl".into(),
    ]);
    if allow_io_errors {
        batch_args.extend(["--ok-exit".into(), "10".into()]);
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("runtime-batch.sock")),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    if buggify {
        spec = spec.with_fault_class("buggify");
    }
    match mode {
        "sched" | "buggify" => {}
        "disk" => {
            spec = spec
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 150)
                .with_fault_rate("fsync-error-permille", 5, 200);
        }
        "crash" => {
            spec = spec
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 200)
                .with_fault_rate("max-boots", 2, 3);
        }
        "clock" => {
            spec = spec
                .with_fault_class("clock")
                .with_fault_rate("clock-skew-ms", 10, 5000);
        }
        "net" => {
            spec = spec.with_fault_class("net");
        }
        other => panic!("unknown runtime mode: {other}"),
    }

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");
    let workload_gen = RuntimeWorkloadGen {
        allow_clean_shutdown: mode != "crash",
    };
    let joint = JointGen::new(workload_gen, spec.into_gen());
    let cfg = make_ephyra_cfg(opts.seed, warmup, guided, 10);

    println!(
        "=== hunt runtime mode={mode} buggify={buggify} warmup={warmup} guided={guided} jobs={jobs} ==="
    );
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| env.to_batch_request(encode_runtime_args(w, allow_io_errors)),
        judge_response,
    );
    println!("{report}");
    let _ = driver.shutdown();
}

fn main() {
    let opts = parse_cli();
    match opts.target.as_str() {
        "db" => run_db(&opts),
        "patch" => run_patch(&opts),
        "bash" => run_bash(&opts),
        "mcp" => run_mcp(&opts),
        "runtime" => run_runtime(&opts),
        other => {
            eprintln!("Unknown target: {other}");
            print_usage();
            std::process::exit(2);
        }
    }
}
