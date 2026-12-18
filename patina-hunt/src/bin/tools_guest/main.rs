//! Unified Patina guest for `phoenix-tools` (`--tool patch` or `--tool bash`).

mod bash;
mod patch;

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--bash-launch-v1")) {
        phoenix_tools::bash::launch_protocol::early_exec_from_stdin();
    }
    let args: Vec<String> = std::env::args().collect();
    let tool = args
        .windows(2)
        .find(|w| w[0] == "--tool")
        .map(|w| w[1].as_str())
        .unwrap_or_else(|| {
            if args.iter().any(|a| a == "--scenario" || a == "--concurrency") {
                "bash"
            } else {
                "patch"
            }
        });

    match tool {
        "patch" => patch::run(&args),
        "bash" => bash::run(&args),
        other => {
            eprintln!("unknown --tool {other:?} (expected 'patch' or 'bash')");
            std::process::exit(2);
        }
    }
}
