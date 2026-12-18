use std::path::PathBuf;

use ephyra::{Config, Source};
use ephyra_patina::{BatchPoolConfig, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat};

fn patina_bin() -> PathBuf {
    std::env::var_os("PATINA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("patina"))
}

#[derive(Debug, Clone)]
struct BashWorkload {
    scenario: &'static str,
    concurrency: usize,
}

fn gen_workload(g: &mut Source) -> BashWorkload {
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("schedule");
    let plant_bug = args.iter().any(|a| a == "--plant-bug");

    let tools_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("tools workspace root")
        .to_path_buf();
    let guest_bin = tools_dir.join("target/release/bash-guest");
    let rules_yaml = tools_dir.join("rules/bash.yaml");

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs: 2,
        format: WireFormat::Binary,
        unix_socket: Some(tmp_dir.path().join("bash-batch.sock")),
        shared_virgin: true,
        batch_args: vec![
            "--coverage=new".into(),
            "--cmplog".into(),
            "--lean-log".into(),
            "--rules".into(),
            rules_yaml.to_string_lossy().into_owned(),
        ],
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect("spawn patina batch pool");

    let env_spec = match mode {
        "schedule" => PatinaEnvSpec::default().with_lean_log(Some(true)),
        "disk" => PatinaEnvSpec::default()
            .with_fault_class("disk")
            .with_fault_rate("fs-error-permille", 5, 200)
            .with_lean_log(Some(true)),
        "clock" => PatinaEnvSpec::default()
            .with_fault_class("clock")
            .with_fault_rate("clock-skew-ms", 10, 500)
            .with_lean_log(Some(true)),
        other => panic!("unknown mode: {other} (use schedule|disk|clock)"),
    };

    let joint = JointGen::new(gen_workload, env_spec.into_gen());
    let mut cfg = Config::default()
        .seed(77)
        .tests(10)
        .failures(5)
        .no_regressions();
    cfg.target.tests = if plant_bug { 10 } else { 40 };

    println!("=== Running bash-driver mode={mode} plant_bug={plant_bug} ===");
    let report = driver.check_joint(
        &cfg,
        joint,
        |w, env| {
            let mut guest_args = vec![
                "--scenario".to_string(),
                w.scenario.to_string(),
                "--concurrency".to_string(),
                w.concurrency.to_string(),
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
