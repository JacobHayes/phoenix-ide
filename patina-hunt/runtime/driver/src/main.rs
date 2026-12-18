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

#[derive(Debug, Clone)]
struct Workload {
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

#[derive(Debug, Clone)]
struct WorkloadGen {
    allow_clean_shutdown: bool,
}

impl Gen for WorkloadGen {
    type Value = Workload;

    fn generate(&self, g: &mut Source) -> Workload {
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
        Workload {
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

fn encode_args(w: &Workload, allow_io_errors: bool) -> Vec<String> {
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

fn main() {
    let mut mode = String::from("sched");
    let mut tests: u64 = 20;
    let mut guided: u64 = 40;
    let mut jobs: usize = 4;
    let mut seed: u64 = 42;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--mode" => mode = it.next().unwrap_or_else(|| "sched".into()),
            "--tests" => tests = it.next().and_then(|s| s.parse().ok()).unwrap_or(20),
            "--guided" => guided = it.next().and_then(|s| s.parse().ok()).unwrap_or(40),
            "--jobs" => jobs = it.next().and_then(|s| s.parse().ok()).unwrap_or(4),
            "--seed" => seed = it.next().and_then(|s| s.parse().ok()).unwrap_or(42),
            _ => {}
        }
    }

    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("patina-hunt/runtime directory")
        .to_path_buf();
    let guest_bin = base.join("target/release/phoenix-runtime-guest");
    let rules_yaml = base.join("rules/runtime.yaml");
    let sock_dir = std::env::temp_dir().join(format!("phoenix-runtime-driver-{mode}-{seed}"));
    let _ = std::fs::create_dir_all(&sock_dir);

    let allow_io_errors = mode == "disk";
    let mut batch_args = vec![
        "--coverage=new".to_string(),
        "--cmplog".to_string(),
        "--lean-log".to_string(),
        "--mount".to_string(),
        format!("{}:/opt/phoenix", base.join("phoenix-target/release").display()),
        "--mount".to_string(),
        format!("{}:/opt/template.db", base.join("template.db").display()),
        "--mount".to_string(),
        "/etc/ssl:/etc/ssl".to_string(),
        "--rules".to_string(),
        rules_yaml.to_string_lossy().into_owned(),
    ];
    if allow_io_errors {
        batch_args.push("--ok-exit".to_string());
        batch_args.push("10".to_string());
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs,
        format: WireFormat::Binary,
        unix_socket: Some(sock_dir.join("batch.sock")),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut env_spec = PatinaEnvSpec::default().with_lean_log(Some(true));
    match mode.as_str() {
        "sched" => {
            // Pure scheduling / preemption races — no extra fault classes.
        }
        "disk" => {
            env_spec = env_spec
                .with_fault_class("disk")
                .with_fault_rate("fs-error-permille", 5, 150)
                .with_fault_rate("fsync-error-permille", 5, 200);
        }
        "crash" => {
            env_spec = env_spec
                .with_fault_class("crash")
                .with_fault_rate("crash-permille", 10, 200)
                .with_fault_rate("max-boots", 2, 3);
        }
        "clock" => {
            env_spec = env_spec
                .with_fault_class("clock")
                .with_fault_rate("clock-skew-ms", 10, 5000);
        }
        "net" => {
            env_spec = env_spec
                .with_fault_class("net")
                .with_fault_rate("net-delay-ms", 1, 50)
                .with_fault_rate("net-chunk-max", 16, 512);
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn EphyraPatinaDriver");
    let workload_gen = WorkloadGen {
        allow_clean_shutdown: mode != "crash",
    };
    let joint = JointGen::new(workload_gen, env_spec.into_gen());

    let mut cfg = Config::default()
        .seed(seed)
        .tests(tests)
        .failures(10)
        .no_regressions();
    cfg.target.tests = guided;

    println!(
        "=== Starting Ephyra+Patina sweep: mode={mode} warmup={tests} guided={guided} jobs={jobs} seed={seed} ==="
    );
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| env.to_batch_request(encode_args(w, allow_io_errors)),
        |resp| {
            if let Some(rules) = &resp.rules {
                if let Some(v) = rules.violated.first() {
                    ephyra::signature(format!("rule:{}", v.id));
                    return Err(format!(
                        "rule {} violated: {} (seed={} outcome={} stop={})",
                        v.id, v.detail, resp.seed, resp.outcome, resp.stop
                    ));
                }
            }
            if resp.outcome == "ok" {
                Ok(())
            } else {
                ephyra::signature(format!("{}:{}", resp.outcome, resp.stop));
                Err(format!(
                    "outcome={} stop={} exit={:?} seed={}",
                    resp.outcome, resp.stop, resp.exit, resp.seed
                ))
            }
        },
    );

    println!("=== Sweep complete: mode={mode} ===");
    println!("{report:#?}");
    let _ = driver.shutdown();
}
