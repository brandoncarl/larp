mod admin;
mod audit;
mod cli;
mod dashboard;
mod env_file;
mod help;
mod identity;
mod install;
mod limits;
mod line_editor;
mod redaction;
mod registration;
mod registry;
mod registry_mcp;
mod runner;
mod runtime;
mod secrets;
mod signing;
mod storage;
mod ui;

use std::env;

fn main() {
    if let Err(message) = run() {
        eprintln!("LARP: {}", ui::error_text(&message));
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let all_args: Vec<String> = env::args().skip(1).collect();
    let words: Vec<&str> = all_args.iter().map(String::as_str).collect();
    if help::maybe_print(&words, help::Context::Cli)? {
        return Ok(());
    }
    if matches!(words.as_slice(), ["--version" | "-V"]) {
        println!("larp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if matches!(
        all_args.first().map(String::as_str),
        Some("client" | "project" | "command" | "secret" | "permission" | "list")
    ) {
        harden_process()?;
        let session = admin::authenticate_existing()?;
        admin::print_registry_age(session.signer());
        return cli::run(&all_args, &session);
    }
    match words.as_slice() {
        ["start", args @ ..] => {
            let timeout = parse_timeout(args)?;
            harden_process()?;
            runtime::start(timeout)
        }
        ["admin"] => {
            harden_process()?;
            admin::repl()
        }
        ["dash"] => {
            harden_process()?;
            dashboard::start()
        }
        ["mcp"] => runtime::bridge(),
        _ => Err("unknown command or extra arguments; run 'larp help'".into()),
    }
}

/// Refuse to run from a binary the user (and so an agent) could replace, then
/// keep secrets and derived keys out of core dumps and refuse debugger
/// attachment. Called before every command that takes the admin password or
/// handles secrets. Release builds only, so tests and local debugging still
/// work. The hardened-runtime code signature (see the release workflow) is
/// what blocks `task_for_pid` from other same-user processes.
#[cfg(not(debug_assertions))]
fn harden_process() -> Result<(), String> {
    install::require_root_owned()?;
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err("could not disable core dumps".into());
    }
    #[cfg(target_os = "macos")]
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err("could not deny debugger attachment".into());
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn harden_process() -> Result<(), String> {
    Ok(())
}

fn parse_timeout(args: &[&str]) -> Result<std::time::Duration, String> {
    let seconds = match args {
        [] => 180,
        ["--timeout", value] => value
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds > 0)
            .ok_or("--timeout must be a positive whole number of seconds")?,
        _ => return Err("usage: larp start [--timeout <seconds>]".into()),
    };
    let timeout = std::time::Duration::from_secs(seconds);
    if std::time::Instant::now().checked_add(timeout).is_none() {
        return Err("--timeout is too large".into());
    }
    Ok(timeout)
}

#[cfg(test)]
mod tests {
    use super::parse_timeout;
    use std::time::Duration;

    #[test]
    fn command_timeout_options() {
        assert_eq!(parse_timeout(&[]).unwrap(), Duration::from_secs(180));
        assert_eq!(
            parse_timeout(&["--timeout", "600"]).unwrap(),
            Duration::from_secs(600)
        );
        for args in [
            vec!["--timeout"],
            vec!["--timeout", "0"],
            vec!["--timeout", "-1"],
            vec!["--timeout", "1.5"],
            vec!["--timeout", "abc"],
            vec!["--timeout", "18446744073709551615"],
            vec!["600"],
        ] {
            assert!(parse_timeout(&args).is_err(), "{args:?}");
        }
    }
}
