use ephyra::{Config, Source};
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
        let mut args = vec!["--mode".into(), "http".into(), "--calls".into(), self.calls.to_string()];
        if self.use_sse {
            args.push("--sse".into());
        }
        if self.inject_notif {
            args.push("--inject-notif".into());
        }
        if let Some(n) = self.expire_session_at {
            args.push("--expire-session-at".into());
            args.push(n.to_string());
        }
        if let Some(n) = self.retry_429_at {
            args.push("--retry-429-at".into());
            args.push(n.to_string());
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
            args.push("--crash-after".into());
            args.push(n.to_string());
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

fn check_resp(resp: &ephyra_patina::BatchResponse) -> Result<(), String> {
    if let Some(rules) = &resp.rules {
        if let Some(v) = rules.violated.first() {
            ephyra::signature(format!("rule:{}", v.id));
            return Err(format!(
                "rule {}: {} (seed={} outcome={} stop={})",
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
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let suite = args
        .windows(2)
        .find(|w| w[0] == "--suite")
        .map(|w| w[1].as_str())
        .unwrap_or("http-sched");
    let tests: u64 = args
        .windows(2)
        .find(|w| w[0] == "--tests")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(20);
    let target_tests: u64 = args
        .windows(2)
        .find(|w| w[0] == "--target-tests")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(60);
    let seed: u64 = args
        .windows(2)
        .find(|w| w[0] == "--seed")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(42);
    let prove_fail = args.iter().any(|a| a == "--prove-fail");

    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("patina-hunt/mcp directory")
        .to_path_buf();
    let guest_bin = base_dir.join("target/release/guest");
    let rules_yaml = base_dir.join("rules/mcp.yaml");
    let sock_path = PathBuf::from(format!("/tmp/patina_mcp_{suite}_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);

    let mut batch_args = vec![
        "--coverage=new".into(),
        "--cmplog".into(),
        "--lean-log".into(),
        "--rules".into(),
        rules_yaml.to_string_lossy().into_owned(),
    ];
    if suite.starts_with("oauth-") {
        // Exit code 1 = clean SQLite EIO/ENOSPC fault error; exit 3 = invariant violation.
        batch_args.push("--ok-exit".into());
        batch_args.push("1".into());
        batch_args.push("--mount".into());
        batch_args.push(format!(
            "{}:/template.db",
            base_dir.join("template.db").to_string_lossy()
        ));
    }

    let pool_cfg = BatchPoolConfig {
        patina_bin: patina_bin(),
        jobs: 4,
        format: WireFormat::Binary,
        unix_socket: Some(sock_path.clone()),
        shared_virgin: true,
        batch_args,
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg)?;

    let mut cfg = Config::default()
        .seed(seed)
        .tests(if prove_fail { 1 } else { tests })
        .failures(5)
        .no_regressions();
    cfg.target.tests = if prove_fail { 0 } else { target_tests };

    println!("=== Running Patina+Ephyra suite={suite} tests={tests} target={target_tests} prove_fail={prove_fail} ===");

    match suite {
        "http-sched" | "http-net" | "http-clock" => {
            let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
            if suite == "http-net" {
                spec = spec
                    .with_fault_class("net")
                    .with_fault_rate("net-delay-ms", 1, 80)
                    .with_fault_rate("net-chunk-max", 1, 128)
                    .with_fault_rate("net-drop-permille", 0, 150);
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
                check_resp,
            );
            println!("[{suite}] {report}");
        }
        "stdio-sched" => {
            let spec = PatinaEnvSpec::default().with_lean_log(Some(true));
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
                check_resp,
            );
            println!("[{suite}] {report}");
        }
        "oauth-disk" | "oauth-crash" => {
            let mut spec = PatinaEnvSpec::default().with_lean_log(Some(true));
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
                check_resp,
            );
            println!("[{suite}] {report}");
        }
        other => {
            eprintln!("unknown suite: {other}");
        }
    }

    driver.shutdown()?;
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}
