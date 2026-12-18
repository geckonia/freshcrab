//! `freshcrab-ui`: the standalone dashboard process. Renders
//! HTML from the daemon's JSON API and proxies `/api/*` to it;
//! holds no credentials, queue file, or config file.

use std::process::ExitCode;

use clap::Parser;
use freshcrab_ui::{serve, DaemonUrl};

#[derive(Parser)]
#[command(
    name = "freshcrab-ui",
    version,
    about = "Web dashboard for the freshcrab daemon, served from its JSON API"
)]
struct Args {
    /// Daemon API base URL (http://host:port).
    #[arg(long, default_value = "http://127.0.0.1:8081")]
    daemon_url: String,
    /// Bind address for the dashboard (IP literal).
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Port for the dashboard.
    #[arg(long, default_value_t = 8080)]
    port: u16,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let daemon = match DaemonUrl::parse(&args.daemon_url) {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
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
