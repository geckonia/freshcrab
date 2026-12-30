//! `freshcrab-ui`: the standalone dashboard process. Renders
//! HTML from the daemon's JSON API and proxies `/api/*` to it.
//! Browser password auth, loopback peers and the daemon bearer token come from the
//! environment (`FRESHCRAB_UI_PASSWORD_HASH[_FILE]`,
//! `FRESHCRAB_API_TOKEN[_FILE]`); neither is ever sent to the
//! browser. A non-loopback bind without a password refuses
//! to start.

use std::io::Read as _;
use std::process::ExitCode;

use clap::Parser;
use freshcrab::cli::UiArgs;
use freshcrab_ui::auth::{
    UiAuth, discover_loopback_peers, hash_password, loopback_peers_from_env, validate_bind,
};
use freshcrab_ui::{DaemonUrl, serve};

fn main() -> ExitCode {
    let args = UiArgs::parse();
    if args.hash_password {
        return hash_password_main();
    }
    let daemon = match DaemonUrl::parse(&args.daemon_url) {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
    // A malformed bind is a usage error like a malformed daemon
    // URL (exit 2), not a serve failure (exit 1).
    let bind: std::net::IpAddr = match args.bind.parse() {
        Ok(bind) => bind,
        Err(_) => {
            eprintln!(
                "freshcrab-ui: --bind must be an IP literal, got {:?}",
                args.bind
            );
            return ExitCode::from(2);
        }
    };
    let auth = match UiAuth::from_env() {
        Ok(auth) => auth,
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = validate_bind(bind, auth.as_ref()) {
        eprintln!("freshcrab-ui: {e}");
        return ExitCode::from(2);
    }
    // The daemon bearer token, held server-side and forwarded
    // on authorized mutations and loopback attestation only. The same environment
    // names the daemon reads, so a bridge deployment sets the
    // one secret in both processes.
    let daemon_token = match freshcrab::api::mutation_token_from_env() {
        Ok(token) => token,
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
    // An operator-set peer list (empty = explicit disable)
    // wins over discovery; discovery runs only when the
    // variable is unset and the flag asks for it.
    let loopback_peers = match loopback_peers_from_env() {
        Ok(Some(peers)) => peers,
        Ok(None) if args.discover_loopback_peers => discover_loopback_peers(),
        Ok(None) => Vec::new(),
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            return ExitCode::from(2);
        }
    };
    match serve(
        daemon,
        &args.bind,
        args.port,
        auth,
        daemon_token,
        loopback_peers,
    ) {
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

/// `--hash-password`: read the password from stdin (one
/// trailing newline stripped) and print its argon2id PHC
/// hash for `FRESHCRAB_UI_PASSWORD_HASH`.
fn hash_password_main() -> ExitCode {
    let mut password = Vec::new();
    // Bounded read: a password is not a file upload.
    if let Err(e) = std::io::stdin()
        .take(64 * 1024 + 1)
        .read_to_end(&mut password)
    {
        eprintln!("freshcrab-ui: cannot read password from stdin: {e}");
        return ExitCode::from(2);
    }
    if password.len() > 64 * 1024 {
        eprintln!("freshcrab-ui: password from stdin is too long");
        return ExitCode::from(2);
    }
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    match hash_password(&password) {
        Ok(hash) => {
            println!("{hash}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("freshcrab-ui: {e}");
            ExitCode::from(2)
        }
    }
}
