//! `freshcrab-ui`: the standalone dashboard process. Renders
//! HTML from the daemon's JSON API and proxies `/api/*` to it;
//! holds no credentials, queue file, or config file.

use std::process::ExitCode;

use clap::Parser;
use freshcrab::cli::UiArgs;
use freshcrab_ui::{serve, DaemonUrl};

fn main() -> ExitCode {
    let args = UiArgs::parse();
    let daemon = match DaemonUrl::parse(&args.daemon_url) {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
    // A malformed bind is a usage error like a malformed daemon
    // URL (exit 2), not a serve failure (exit 1).
    if args.bind.parse::<std::net::IpAddr>().is_err() {
        eprintln!(
            "freshcrab-ui: --bind must be an IP literal, got {:?}",
            args.bind
        );
        return ExitCode::from(2);
    }
    match serve(daemon, &args.bind, args.port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "freshcrab-ui: cannot serve on {}:{} ({e})",
                args.bind, args.port
            );
            ExitCode::from(1)
        }
    }
}
