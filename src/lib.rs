//! freshcrab: automatic updater and validator for openSUSE
//! Tumbleweed/Factory.
//!
//! The watcher queries version collectors in priority order (Repology,
//! Anitya, PyPI for Python packages, npm and crates.io where `Source0`
//! needs them, Distrowatch), confirms the candidate
//! version, compares it against the Factory version with proper RPM
//! version comparison, and queues updates for packages that are behind.
//! The queue deduplicates (devel already new, open submit request,
//! in-flight task). Report-only by default: nothing is filed. The
//! dispatcher picks queued entries (security first, within the
//! concurrency limit and the daily SR cap) and drives each through the
//! worker, which builds the update plan and files the submit request
//! to the devel project (dry-run by default: the plan and the exact SR
//! payload are logged, nothing is filed).

pub mod abi_symbols;
pub mod api;
pub mod api_dto;
pub(crate) mod atomic;
pub mod batch;
pub mod bounded_net;
pub(crate) mod build_cycle;
pub mod cleanup;
// The clap Subcommand derive in cli generates a large unoptimized
// stack frame; the enum shape is the CLI surface, not hand-written
// code to shrink. Item-level allow does not reach derive output.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub mod cli;
pub mod collectors;
pub mod config;
pub mod credential_policy;
pub mod cve;
pub mod daemon;
pub(crate) mod diagnostic;
pub(crate) mod digest;
// The one constant-time compare, for the freshcrab-ui crate:
// the digest module itself stays crate-private.
pub use digest::constant_time_eq;
pub mod discovery;
pub mod dispatcher;
pub(crate) mod downgrade_policy;
pub mod dry_run;
pub(crate) mod duplicated_binaries;
pub(crate) mod error;
pub mod factory;
pub mod feed;
pub mod filing_diff;
pub mod forward;
pub mod forward_check;
pub mod gate_identity;
pub(crate) mod gates;
pub(crate) mod grader;
pub mod handover;
pub mod http;
pub mod hygiene;
pub(crate) mod ident;
pub(crate) mod installcheck;
pub(crate) mod live_executor;
pub mod live_gate;
pub mod metrics;
pub mod notify;
mod obs_build;
pub mod obs_gateway;
pub mod observer;
mod outcomes;
pub mod pipeline;
pub mod provenance;
pub mod queue;
pub(crate) mod rdeps;
pub mod rebuild_plan;
pub mod releaser;
pub mod review_queue;
pub(crate) mod scope;
pub(crate) mod signing_delta;
pub(crate) mod source_policy;
pub mod sources;
pub mod staging_composition;
pub mod status;
pub(crate) mod submitter;
pub mod target;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod testing;
pub(crate) mod url;
pub(crate) mod validate;
pub mod version;
pub(crate) mod waits;
pub mod watcher;
pub mod worker;
pub mod worker_broker;
pub mod worker_egress;
pub mod worker_log;

/// Resolve `path` to an absolute path: an absolute path passes
/// through unchanged; a relative one resolves against the
/// current directory at call time. A `current_dir()` failure
/// leaves the path as given, and the caller must refuse it —
/// the handover executor checks the result is absolute. An
/// empty input stays empty: it is not resolved against the
/// working directory.
/// The handover file carries the daemon's config and
/// queue paths for a watcher in another container, whose cwd
/// is not the daemon's, so those stored paths must be absolute:
/// the CLI defaults are relative (`config.yaml`, `queue.json`),
/// and a relative path in the handover file would be
/// unresolvable where the watcher runs.
pub(crate) fn absolute_path(path: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(path);
    if path.as_os_str().is_empty() {
        // An empty input is not a relative path to resolve: it
        // must not become the working directory (`cwd.join("")`
        // is the cwd), so it passes through empty and the
        // caller's absolute check refuses it.
        return path.to_path_buf();
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path.to_path_buf(),
    }
}
