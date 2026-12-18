use std::path::PathBuf;

use ephyra::{Config, Source};
use ephyra_patina::{BatchPoolConfig, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat};

fn patina_bin() -> PathBuf {
    std::env::var_os("PATINA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("patina"))
}

#[derive(Debug, Clone)]
struct PatchWorkload {
    seed: u64,
    lines: usize,
    steps: usize,
}

fn gen_workload(g: &mut Source) -> PatchWorkload {
    PatchWorkload {
        seed: g.int(1u64..=10_000),
        // Larger files (50-400 lines ~= 3KB-25KB) make multi-write / ENOSPC / crash windows wider.
        lines: g.int(50usize..=400),
        steps: g.int(1usize..=4),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("disk");
    let plant_bug = args.iter().any(|a| a == "--plant-bug");

    let tools_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("tools workspace root")
        .to_path_buf();
    let guest_bin = tools_dir.join("target/release/patch-guest");
    let rules_yaml = tools_dir.join("rules/patch.yaml");

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs: 4,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("patch-batch.sock")),
        shared_virgin: true,
        batch_args: vec![
            "--coverage=new".into(),
            "--cmplog".into(),
            "--lean-log".into(),
            "--rules".into(),
            rules_yaml.to_string_lossy().into_owned(),
            "--ok-exit".into(),
            "42".into(),
        ],
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");

    // Vary ONE fault class at a time per #4 playbook!
    let env_spec = match mode {
        "baseline" => PatinaEnvSpec::default().with_lean_log(Some(true)),
        "disk" => PatinaEnvSpec::default()
            .with_fault_class("disk")
            .with_fault_rate("fs-error-permille", 5, 300)
            .with_fault_rate("fsync-error-permille", 5, 300)
            .with_lean_log(Some(true)),
        "crash" => PatinaEnvSpec::default()
            .with_fault_class("crash")
            .with_fault_rate("crash-permille", 5, 300)
            .with_fault_rate("max-boots", 2, 3)
            .with_lean_log(Some(true)),
        other => panic!("unknown mode: {other} (use baseline|disk|crash)"),
    };

    let joint = JointGen::new(gen_workload, env_spec.into_gen());
    let mut cfg = Config::default()
        .seed(42)
        .tests(20)
        .failures(5)
        .no_regressions();
    cfg.target.tests = if plant_bug { 20 } else { 150 };

    println!("=== Running patch-driver mode={mode} plant_bug={plant_bug} ===");
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| {
            let mut guest_args = vec![
                "--seed".to_string(),
                w.seed.to_string(),
                "--lines".to_string(),
                w.lines.to_string(),
                "--steps".to_string(),
                w.steps.to_string(),
            ];
            if plant_bug {
                guest_args.push("--plant-bug".to_string());
            }
            env.to_batch_request(guest_args)
        },
        |resp| {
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
        },
    );

    println!("{report}");
    driver.shutdown().expect("shutdown patina batch pool");
}
