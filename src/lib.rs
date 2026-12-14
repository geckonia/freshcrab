//! freshcrab: automatic updater and validator for openSUSE
//! Tumbleweed/Factory.
//!
//! The watcher queries version collectors in priority order (Repology,
//! Anitya, PyPI for Python packages, Distrowatch), confirms the candidate
//! version, compares it against the Factory version with proper RPM
//! version comparison, and queues updates for packages that are behind.
//! The queue deduplicates (devel already new, open submit request,
//! in-flight task). Report-only by default: nothing is filed. The
//! dispatcher picks queued entries (security first, within the
//! concurrency limit and the daily SR cap) and drives each through the
//! worker, which builds the update plan and files the submit request
//! to the devel project (dry-run by default: the plan and the exact SR
//! payload are logged, nothing is filed).

pub mod atomic;
pub mod cleanup;
pub mod cli;
pub mod collectors;
pub mod config;
pub mod cve;
pub mod daemon;
pub mod discovery;
pub mod dispatcher;
pub mod dry_run;
pub mod error;
pub mod factory;
pub mod feed;
pub mod forward;
pub mod gates;
pub mod handover;
pub mod http;
pub mod hygiene;
pub mod ident;
pub mod live_executor;
pub mod notify;
pub mod obs_gateway;
pub mod observer;
pub mod pipeline;
pub mod queue;
pub mod review_queue;
pub mod scope;
pub mod sources;
pub mod status;
pub mod submitter;
pub mod target;
pub mod test_support;
pub mod testing;
pub mod url;
pub mod validate;
pub mod version;
pub mod waits;
pub mod watcher;
pub mod webui;
pub mod worker;
