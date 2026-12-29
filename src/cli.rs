//! Command-line interface definition for freshcrab.
//!
//! The single source of truth for the flags: the binary parses them
//! here, and the man-page / shell-completion generator drives the
//! same definition (see `cli_command`), so the two can never drift.

use clap::{ArgGroup, CommandFactory, Parser};

/// Automatic updater and validator for openSUSE Tumbleweed/Factory.
#[derive(Debug, Parser)]
#[command(
    name = "freshcrab",
    version,
    args_override_self = true,
    about = "Automatic updater and validator for openSUSE Tumbleweed/Factory",
    long_about = "Report-only by default: prints the versioned feed envelope (candidates plus coverage) \
        and files nothing. Dry-run mode (default true) is global: the watcher polls the \
        collectors and records what it WOULD queue in the `.dry-run` shadow preview, \
        the queue evaluates the dedup rules against the preview and records the decision \
        for each candidate there, and the dispatcher logs the would-do plan and the exact \
        SR payload and files nothing. Live state files are never written by dry-run and \
        shadow state is never adopted into live. The one live-only exception is \
        `worker-obs`, the daemon-broker client inside a worker run, and \
        `worker-egress-proxy`, the in-container egress forwarder: they refuse \
        an explicit dry-run selection (`--dry-run` or `FRESHCRAB_DRY_RUN`) \
        instead of previewing, because the broker executes live against the \
        stamped assignment and the forwarder carries live worker egress. All plan output goes to stderr, \
        so stdout stays machine-readable JSON. Report-only mode gates \
        only the dispatcher: the watcher still runs and enqueues its \
        entries into the selected namespace (the live queue in live \
        mode, the shadow preview in dry-run)."
)]
pub struct Cli {
    /// path to config.yaml
    #[arg(long, value_name = "path", default_value = "config.yaml")]
    pub config: String,

    /// check only these packages (overrides the config list). Repeatable; each use takes one package.
    /// Global: available after a subcommand too (`status --packages foo`).
    #[arg(long, value_name = "pkg", action = clap::ArgAction::Append, global = true)]
    pub packages: Option<Vec<String>>,

    /// check only the packages listed in the file (one per line, `#` comments, blank lines skipped).
    /// Combines with --packages; conflicts with --maintainer.
    /// Global: available after a subcommand too.
    #[arg(
        long,
        value_name = "path",
        global = true,
        conflicts_with = "maintainer"
    )]
    pub packages_file: Option<String>,

    /// check only the packages LOGIN maintains on OBS (membership search, role maintainer).
    /// Conflicts with --packages and --packages-file.
    /// Global: available after a subcommand too.
    #[arg(long, value_name = "login", global = true, conflicts_with_all = ["packages", "packages_file"])]
    pub maintainer: Option<String>,

    /// path to the queue state file
    #[arg(long, value_name = "path", default_value = "queue.json")]
    pub queue: String,

    /// path to the review ruleset file (default: review_ruleset.json in the working directory, else beside the config file)
    #[arg(long, value_name = "path", default_value = "review_ruleset.json")]
    pub review_ruleset: String,

    /// record a human decision (approved | declined | dismissed) on a review item and exit; dry-run by default records in the shadow preview, --live writes live
    #[arg(
        long,
        value_names = ["INSTANCE", "REF", "DECISION"],
        num_args = 3,
        action = clap::ArgAction::Set
    )]
    pub review_decide: Option<Vec<String>>,

    /// force dry-run mode (default; state writes go to the .dry-run shadow preview, external actions are would-do)
    #[arg(long, conflicts_with = "live")]
    pub dry_run: bool,

    /// force live mode (writes the live queue; overrides config and env)
    #[arg(long, conflicts_with = "dry_run")]
    pub live: bool,

    /// testing mode: do the real work and file nothing (the submitter
    /// holds every filing for human review); overrides config and env
    #[arg(long, conflicts_with = "no_testing")]
    pub testing: bool,

    /// force live filing mode (overrides config and env; cancels --testing)
    #[arg(long, conflicts_with = "testing")]
    pub no_testing: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Parse one `--gate-stamp-source-rev <package>=<srcmd5>`
/// heartbeat ref: the package names a source package exactly
/// and the revision is an expanded srcmd5 digest, so a
/// malformed stamp identity is a usage error, never a stored
/// ref collect must guess at.
fn parse_gate_stamp_source_rev(value: &str) -> Result<String, String> {
    let Some((package, srcmd5)) = value.split_once('=') else {
        return Err(format!(
            "gate stamp source rev {value:?} is not <package>=<srcmd5>"
        ));
    };
    if package.is_empty() || package.chars().any(char::is_whitespace) {
        return Err(format!(
            "gate stamp source rev {value:?} names no source package"
        ));
    }
    if !crate::obs_gateway::is_srcmd5_digest(srcmd5) {
        return Err(format!(
            "gate stamp source rev {value:?} does not carry an expanded srcmd5 digest"
        ));
    }
    Ok(value.to_string())
}

/// Parse one `--gate-stamp-gitea-head-sha <sha>` heartbeat
/// ref: the fork head is a commit SHA, so a malformed stamp
/// identity is a usage error, never a stored ref collect
/// must guess at — the same shape rule the source revs
/// beside it carry.
fn parse_gate_stamp_gitea_head_sha(value: &str) -> Result<String, String> {
    if !crate::obs_gateway::is_commit_sha(value) {
        return Err(format!(
            "gate stamp gitea head sha {value:?} is not a commit SHA"
        ));
    }
    Ok(value.to_string())
}

/// Parse one `--gate-stamp-tree <tree>` heartbeat ref: the
/// tree key is a gate tree key (64 lowercase hex), judged by
/// `digest::is_gate_tree_key` — a malformed tree is a usage
/// error, never a stored ref collect must guess at.
fn parse_gate_stamp_tree(value: &str) -> Result<String, String> {
    if !crate::digest::is_gate_tree_key(value) {
        return Err(format!(
            "gate stamp tree {value:?} is not a gate tree key (64 lowercase hex)"
        ));
    }
    Ok(value.to_string())
}

/// Parse one `--stamp-key <key>` record-verdict ref: the
/// stamp key shape (64 lowercase hex), judged by
/// `digest::is_stamp_key`.
fn parse_stamp_key(value: &str) -> Result<String, String> {
    if !crate::digest::is_stamp_key(value) {
        return Err(format!(
            "stamp key {value:?} is not a stamp key (64 lowercase hex)"
        ));
    }
    Ok(value.to_string())
}

/// The known `heartbeat --step` names, in pipeline order: the
/// updater steps (branch, bump, build, validate, file — see
/// `worker/brief.md`, "The step names are fixed") then the review
/// stage names (see `ReviewStage::name`). The Muse live-executor
/// handover step leads them: the executor reports it when the item
/// is handed to the Muse backend, carrying the branch project —
/// without a known step the report is heartbeat-only and the refs
/// never land. Anything else is refused before the
/// report runs.
pub const HEARTBEAT_STEPS: &[&str] = &[
    "handover",
    "branch",
    "spawn", // opencode live-executor spawn step
    "bump",
    "build",
    "validate",
    "file",
    "comment",
    "request-changes",
    "accept",
    "follow-up",
];

/// Subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum Commands {
    /// run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce or --rebuild-trigger
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated hygiene --config must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Hygiene {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before hygiene)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// sweep this OBS project (repeatable; overrides the auto-populated project list)
        #[arg(long, value_name = "project")]
        project: Vec<String>,

        /// print the dry-run leaf rebuild plan instead of the hygiene findings: stale succeeded leaf packages (dirty cell, no dependents in the cell), capped per project, as JSON. Plans only, never triggers a rebuild; cannot combine with --enforce or --rebuild-trigger
        #[arg(long)]
        rebuild_plan: bool,

        /// record stale-leaf observations in --rebuild-state and trigger rebuilds only for leaves observed stale at least 7 days apart and still stale, capped per project, as JSON. Dry-run by default (would-trigger only, state in the shadow fork); pass --live before hygiene for live triggers (--live is a top-level flag, not a hygiene flag; report_only and testing still keep triggering dry). Cannot combine with --enforce or --rebuild-plan
        #[arg(long)]
        rebuild_trigger: bool,

        /// path to the rebuild observation state file recording stale-leaf sightings (required with --rebuild-trigger, must not end in .dry-run; dry-run reads/writes its .dry-run shadow fork)
        #[arg(long, value_name = "path")]
        rebuild_state: Option<String>,

        /// run the enforcement sweep instead of the report-only sweeps: delete/remove due entries after grace, with the same guards as the daemon path (open-requests guard, grace, delivery-gated notifications). Dry-run by default: first-seen and last-run state records in the shadow preview and deletions are would-do; pass --live before hygiene for live enforcement and deletions (--live is a top-level flag, not a hygiene flag).
        #[arg(long)]
        enforce: bool,
    },

    /// run the daemon loop: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated daemon --config must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Daemon {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before daemon)
        #[arg(long, value_name = "path")]
        config: Option<String>,
    },

    /// print the unified status view: store-read sections first (held filings, batches, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps), then the acting login's own OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, inside a seconds-scale live budget with partial results past it; ends with a verdict (ok, or degraded with reasons) and exits 1 when degraded, 0 only when ok
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated status --limit must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Status {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before status)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// rows shown per instance (default 40; 0 = uncapped). Declines take at most half the rows so open rows always get a share; when open rows are short, the leftover slots backfill from declines. The cut is announced.
        #[arg(long, value_name = "n", default_value_t = 40)]
        limit: usize,

        /// print the store-read JSON document instead of the live view: open items in the board's open shape, counts, the budget with its attribution breakdown, the in-flight answer, the paths read, a verdict (ok, or degraded with reasons), and the namespace read (`shadow` and `queue_path`: in dry-run the document previews the `.dry-run` shadow fork); no live forge scan; exit 1 when degraded
        #[arg(long)]
        json: bool,

        /// answer only whether work is in flight, for a restart gate: exit 0 when idle, 1 while work is live or when the queue store is missing or unreadable and idle cannot be proven; store-read only, so the answer survives a container restart; in dry-run the answer reads the `.dry-run` shadow preview and labels it (JSON `shadow`/`queue_path`, text banner)
        #[arg(long)]
        in_flight: bool,
    },

    /// clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default writes the shadow preview; pass --live before clear-backoff to write live (--live is a top-level flag, not a clear-backoff flag)
    #[command(args_override_self = true)]
    ClearBackoff {
        /// the package whose unreadable waits to clear
        #[arg(long, value_name = "pkg")]
        package: String,
    },

    /// run one releaser decision (accept, decline, supersede, or rebuild) through its gates and record the outcome in the audit trail beside the queue store; the config releaser_mode governs (disabled refuses, dry-run would-does, live executes gate-passing decline, supersede, and rebuild; accept refuses until the merged-repo gates are wired), and the global dry-run default caps live at dry-run with the shadow audit trail — pass --live before releaser for live execution (--live is a top-level flag, not a releaser flag)
    #[command(args_override_self = true)]
    Releaser {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before releaser)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// the geectl instance alias to judge and execute against (default: the default instance)
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// the decision: accept, decline, supersede, or rebuild
        #[arg(value_name = "decision")]
        decision: String,

        /// the submit request id (accept, decline, supersede)
        #[arg(long, value_name = "id")]
        request: Option<String>,

        /// why the request is declined (decline, required)
        #[arg(long, value_name = "reason")]
        reason: Option<String>,

        /// the newer request that replaces it (supersede, required)
        #[arg(long = "by", value_name = "id")]
        superseded_by: Option<String>,

        /// the project holding the package (rebuild)
        #[arg(long, value_name = "project")]
        project: Option<String>,

        /// the package to rebuild (rebuild)
        #[arg(long, value_name = "package")]
        package: Option<String>,

        /// the repository of the cell to rebuild (rebuild)
        #[arg(long, value_name = "repository")]
        repository: Option<String>,

        /// the architecture of the cell to rebuild (rebuild)
        #[arg(long, value_name = "arch")]
        arch: Option<String>,
    },

    /// record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step; dry-run by default records in the shadow preview, pass --live before decide to write live (--live is a top-level flag, not a decide flag)
    Decide {
        /// the package whose escalated entry the decision answers
        #[arg(value_name = "package")]
        package: String,

        /// the fingerprint of the unknown the decision answers (step + question, as recorded on the entry) — a testing review is `testing-review:<tree>`, a graduation decision is `testing-graduation:<package>`, a batched coordinated release is `batch:<batch-id>` with the batch id as the package and decision hold / retry / file-partial / approve-testing / waive-nits
        #[arg(long, value_name = "fingerprint")]
        fingerprint: String,

        /// the decision itself: a value where the answer is one (approve / decline / a value), free text where it is not
        #[arg(long, value_name = "decision")]
        decision: String,

        /// who decided
        #[arg(long, value_name = "who")]
        decided_by: String,

        /// the instance whose entry the decision answers; required when the package exists on several instances, and the empty string selects the default instance
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// the server-side review-event id (review items: part of the approval-evidence triple with --snapshot-hash)
        #[arg(long, value_name = "id")]
        review_event_id: Option<String>,

        /// the snapshot hash of the exact reviewed revision (review items: part of the approval-evidence triple with --review-event-id)
        #[arg(long, value_name = "hash")]
        snapshot_hash: Option<String>,
    },

    /// stage a verdict grade for a review record: the daemon
    /// reviewer stage records it on the next cycle; dry-run by
    /// default writes the shadow preview, pass --live before
    /// record-verdict to write live (--live is a top-level flag,
    /// not a record-verdict flag)
    RecordVerdict {
        /// the instance the record belongs to
        #[arg(value_name = "instance")]
        instance: String,

        /// the reference the verdict grades
        #[arg(value_name = "ref")]
        reference: String,

        /// the role the verdict grades
        #[arg(value_name = "role")]
        role: String,

        /// the verdict: PASS | FIXABLE | BLOCK
        #[arg(value_name = "verdict")]
        verdict: String,

        /// who graded it
        #[arg(value_name = "grader")]
        grader: String,

        /// the grade of the finding the verdict grades: low | nit
        /// (FIXABLE only)
        #[arg(long, value_name = "grade")]
        grade: Option<String>,

        /// the finding touches secrets (FIXABLE only)
        #[arg(long)]
        touches_secrets: bool,

        /// the finding touches authentication (FIXABLE only)
        #[arg(long)]
        touches_auth: bool,

        /// the finding touches secrecy (FIXABLE only)
        #[arg(long)]
        touches_secrecy: bool,

        /// the grade is borderline: escalate to a human for the
        /// grade instead of recording (FIXABLE only)
        #[arg(long)]
        borderline: bool,

        /// the stamp key derived from fresh forge reads
        /// contemporaneous with the grade
        #[arg(long, value_name = "key", value_parser = parse_stamp_key)]
        stamp_key: String,
    },

    /// report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default writes the shadow preview, pass --live before heartbeat to write live (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead: touch the backend's liveness file (the shadow handover directory in dry-run), no queue item involved
    #[command(group(ArgGroup::new("heartbeat_subject").args(["target", "watcher"]).required(true)))]
    Heartbeat {
        /// the package (updater entry) or reference (review record) whose lock reports progress
        #[arg(value_name = "target")]
        target: Option<String>,

        /// the handover backend whose watcher reports liveness (`muse` or `external`): touches `<handover-dir>/<backend>.alive` instead of reporting on a queue item — no target, no step, no refs
        #[arg(long, value_name = "backend", value_parser = ["muse", "external"])]
        watcher: Option<String>,

        /// the pipeline step reached: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records
        #[arg(long, value_name = "step", conflicts_with = "watcher")]
        step: Option<String>,

        /// the branch project the worker resolved
        #[arg(long, value_name = "project", conflicts_with = "watcher")]
        branch_project: Option<String>,

        /// the gate-stamp tree key for the tree under work
        #[arg(long, value_name = "tree", value_parser = parse_gate_stamp_tree, conflicts_with = "watcher")]
        gate_stamp_tree: Option<String>,

        /// the gate stamp's expanded identity for one source package, as <package>=<expanded-srcmd5>, reported with the stamp tree when the stamp is known (repeat per source package; OBS arms)
        #[arg(long = "gate-stamp-source-rev", value_name = "package=srcmd5", value_parser = parse_gate_stamp_source_rev, conflicts_with = "watcher")]
        gate_stamp_source_revs: Vec<String>,

        /// the gate stamp's fork head commit (maintenance-gitea), reported with the stamp tree when the stamp is known
        #[arg(long, value_name = "sha", value_parser = parse_gate_stamp_gitea_head_sha, conflicts_with = "watcher")]
        gate_stamp_gitea_head_sha: Option<String>,

        /// a filing is pending for this item
        #[arg(long, conflicts_with = "watcher")]
        pending_filing: bool,

        /// the instance the item lives on: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused
        #[arg(long, value_name = "instance", conflicts_with = "watcher")]
        instance: Option<String>,
    },

    /// record one board event for a queue entry, from an external orchestrator: the phase transition lands in the per-entry event journal; dry-run by default writes the shadow preview, pass --live before event to write live (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve
    Event {
        /// the package whose entry the event records
        #[arg(value_name = "package")]
        package: String,

        /// the board phase the item moves to: queued, updating, gating, reviewing, fixing, ready-to-file, blocked, waiting-user
        #[arg(long, value_name = "phase")]
        to: String,

        /// the worker recording the event (default "external")
        #[arg(long, value_name = "id", default_value = "external")]
        agent: String,

        /// the event name printed in the board's line (default "transition")
        #[arg(long, value_name = "name", default_value = "transition")]
        event: String,

        /// the blocker the event reports, if any
        #[arg(long, value_name = "text")]
        blocker: Option<String>,

        /// the question the human answers (waiting-user only): opens a decision
        #[arg(long, value_name = "text")]
        ask: Option<String>,

        /// the decision options, comma-separated (needs --ask)
        #[arg(long, value_name = "a,b,c", value_delimiter = ',')]
        options: Vec<String>,

        /// the instance the item lives on (the entry identity is (package, instance))
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// the Factory version, for a queued event creating the entry
        #[arg(long, value_name = "version")]
        factory_version: Option<String>,

        /// the upstream version, for a queued event creating the entry
        #[arg(long, value_name = "version")]
        upstream_version: Option<String>,
    },

    /// take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default writes the shadow preview, pass --live before claim to write live (--live is a top-level flag, not a claim flag)
    Claim {
        /// the package whose entry to claim
        #[arg(value_name = "package")]
        package: String,

        /// the worker taking the lock
        #[arg(long, value_name = "id")]
        worker: String,

        /// the run the claim belongs to, recorded in the journal
        #[arg(long, value_name = "id")]
        run: Option<String>,

        /// the instance the item lives on (the entry identity is (package, instance))
        #[arg(long, value_name = "instance")]
        instance: Option<String>,
    },

    /// print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict's code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing
    ForwardCheck {
        /// the package to check
        #[arg(value_name = "package")]
        package: String,

        /// the OBS instance to check on (default: the default instance)
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// print the verdicts as JSON instead of text
        #[arg(long)]
        json: bool,
    },

    /// capture the gate stamp identity for a stamped tree and print it as one JSON document ({"source_revs": {<package>: <expanded srcmd5>}, "gitea_head_sha": <sha|null>, "reason": <why|null>}): the OBS arms bracket the branch package with plain, expanded, plain, expanded listing reads and prove the expanded files hash to --tree, the maintenance-gitea arm reads the fork branch head; exit 0 when an identity is proven, 3 when none could be ({} plus the reason, never a guessed identity), 2 usage; read-only, it files nothing and writes nothing
    #[command(group(ArgGroup::new("gate_stamp_identity_arm").args(["project", "gitea_owner"]).required(true)))]
    GateStampIdentity {
        /// the branch project the stamped package lives in (OBS arms; with --package and --tree)
        #[arg(long, value_name = "project", requires_all = ["package", "tree"], conflicts_with_all = ["gitea_owner", "gitea_repo", "gitea_branch"])]
        project: Option<String>,

        /// the stamped package (OBS arms)
        #[arg(long, value_name = "package", requires_all = ["project", "tree"], conflicts_with_all = ["gitea_owner", "gitea_repo", "gitea_branch"])]
        package: Option<String>,

        /// the stamped gate tree key the expanded files must hash to (OBS arms)
        #[arg(long, value_name = "tree", value_parser = parse_gate_stamp_tree, requires_all = ["project", "package"], conflicts_with_all = ["gitea_owner", "gitea_repo", "gitea_branch"])]
        tree: Option<String>,

        /// the fork owner (maintenance-gitea; with --gitea-repo and --gitea-branch)
        #[arg(long, value_name = "owner", requires_all = ["gitea_repo", "gitea_branch"])]
        gitea_owner: Option<String>,

        /// the fork repository (maintenance-gitea)
        #[arg(long, value_name = "repo", requires_all = ["gitea_owner", "gitea_branch"])]
        gitea_repo: Option<String>,

        /// the fork branch whose head is the stamp identity (maintenance-gitea)
        #[arg(long, value_name = "branch", requires_all = ["gitea_owner", "gitea_repo"])]
        gitea_branch: Option<String>,

        /// the instance to read on: the OBS instance on the OBS arms, the Gitea instance on maintenance-gitea (default: the default instance / the one buildable Gitea instance)
        #[arg(long, value_name = "instance")]
        instance: Option<String>,
    },

    /// record metered tokens for one package and step, from an external watcher: the full split lands in the ledger and the attribution rows; dry-run by default writes the shadow ledger preview, pass --live before record-tokens to write the live ledger (--live is a top-level flag, not a record-tokens flag)
    RecordTokens {
        /// the package the tokens belong to
        #[arg(long, value_name = "pkg")]
        package: String,

        /// the step or phase the tokens were spent in
        #[arg(long, value_name = "step")]
        step: String,

        /// the model that spent the tokens (must be priced in the config)
        #[arg(long, value_name = "model")]
        model: String,

        /// the backend that spent the tokens (opencode | muse)
        #[arg(long, value_name = "backend", value_parser = ["opencode", "muse"])]
        backend: String,

        /// uncached input tokens
        #[arg(long, value_name = "n")]
        input: u64,

        /// output tokens
        #[arg(long, value_name = "n")]
        output: u64,

        /// input tokens served from cache
        #[arg(long, value_name = "n", default_value_t = 0)]
        cache_read: u64,

        /// input tokens written to cache
        #[arg(long, value_name = "n", default_value_t = 0)]
        cache_write: u64,
    },

    /// run one daemon-mediated OBS operation for this worker run: the daemon broker authorizes the operation against the assignment stamped at spawn, so the worker holds no OBS credential and names no project or package; prints the result as JSON. Live-only: an explicit dry-run selection (--dry-run before worker-obs, or FRESHCRAB_DRY_RUN) is refused, never previewed, and every other top-level flag except --live is refused as unused
    WorkerObs {
        /// the broker operation
        #[command(subcommand)]
        op: WorkerObsOp,
    },

    /// run the worker egress forwarder and the child command behind it: listen on loopback, forward each connection to the daemon egress proxy over the workdir Unix socket with the broker token injected as Proxy-Authorization, and set the child's HTTP_PROXY/HTTPS_PROXY/ALL_PROXY to the loopback listener (FTP/SOCKS proxy variables are removed); the worker container has no network, so this is its only egress, judged daemon-side against agent.egress_allowlist. Live-only: an explicit dry-run selection (--dry-run before worker-egress-proxy, or FRESHCRAB_DRY_RUN) is refused, never previewed, and every other top-level flag except --live is refused as unused
    WorkerEgressProxy {
        /// the daemon egress proxy Unix socket in the workdir
        #[arg(long, value_name = "path")]
        socket: String,

        /// the loopback address to listen on
        #[arg(long, value_name = "addr", default_value = "127.0.0.1:18080")]
        listen: String,

        /// the child command to run behind the forwarder, after --
        #[arg(last = true, required = true, value_name = "command")]
        command: Vec<String>,
    },
}

/// The `worker-obs` operations: the brief's OBS surface, scoped
/// by the daemon broker to the run's stamped assignment.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum WorkerObsOp {
    /// branch the devel package into the stamped branch project with the source repositories
    Branch,
    /// branch the package as an SLE maintenance incident into the stamped branch project (SLE OBS arm only)
    MaintenanceBranch,
    /// print the stamped branch project's prjconf as JSON
    PrjconfShow,
    /// set the stamped branch project's prjconf from a file
    PrjconfSet {
        /// the candidate prjconf file
        #[arg(long, value_name = "path")]
        from_file: String,
    },
    /// check the stamped branch package out under /work/checkout
    Checkout,
    /// commit the checkout working copy to the stamped branch project
    Commit {
        /// the commit message
        #[arg(long, value_name = "text")]
        message: String,
    },
    /// print the revision-bound build display for the stamped branch package as JSON
    BuildDisplay {
        /// the committed unexpanded source srcmd5
        #[arg(long, value_name = "srcmd5")]
        revision: String,
    },
    /// print the build log tail for one stamped branch cell as JSON
    BuildLog {
        /// the repository name
        #[arg(long, value_name = "name")]
        repository: String,
        /// the architecture name
        #[arg(long, value_name = "name")]
        arch: String,
        /// the multibuild flavor, when the cell is a flavor build
        #[arg(long, value_name = "name")]
        flavor: Option<String>,
    },
    /// rebuild one stamped branch cell
    Rebuild {
        /// the repository name
        #[arg(long, value_name = "name")]
        repository: String,
        /// the architecture name
        #[arg(long, value_name = "name")]
        arch: String,
    },
    /// download the built RPMs of one stamped branch cell into /work/rpms
    DownloadRpms {
        /// the repository name
        #[arg(long, value_name = "name")]
        repository: String,
        /// the architecture name
        #[arg(long, value_name = "name")]
        arch: String,
    },
    /// list the repositories of a scoped project as JSON
    ListRepositories {
        /// which scoped project: branch, devel, or release
        #[arg(long, value_name = "role", value_parser = ["branch", "devel", "release"])]
        project: String,
    },
    /// add the specified repository to the stamped branch project when absent
    EnsureSpecifiedRepository,
    /// list the source files of a scoped project package as JSON
    SourceFiles {
        /// which scoped project: branch, devel, or release
        #[arg(long, value_name = "role", value_parser = ["branch", "devel", "release"])]
        project: String,
    },
    /// capture the gate stamp identity for the stamped tree through the broker and print it as one JSON document; exit 3 when no identity could be proven
    GateStampIdentity {
        /// the gate tree key the stamp judged
        #[arg(long, value_name = "tree")]
        tree: String,
    },
}

/// The `freshcrab-ui` command line: defined here, beside the
/// daemon CLI, so the man/completion generator covers both
/// shipped binaries from the one definition site and the UI
/// binary parses exactly what the assets document.
#[derive(Debug, Parser)]
#[command(
    name = "freshcrab-ui",
    version,
    about = "Web dashboard for the freshcrab daemon, served from its JSON API"
)]
pub struct UiArgs {
    /// Daemon API base URL (http://host:port).
    #[arg(long, default_value = "http://127.0.0.1:8081")]
    pub daemon_url: String,
    /// Bind address for the dashboard (IP literal).
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: String,
    /// Port for the dashboard.
    #[arg(long, default_value_t = 8080)]
    pub port: u16,
    /// Read a password from stdin and print its argon2id hash
    /// for FRESHCRAB_UI_PASSWORD_HASH, then exit. Pipe the
    /// password in; it is never taken from the command line.
    #[arg(long, conflicts_with_all = ["daemon_url", "bind", "port", "discover_loopback_peers"])]
    pub hash_password: bool,
    /// Discover the loopback-publish hairpin peers (every
    /// bridge-shaped default route's gateway and own
    /// address) and attest
    /// them passwordless, for a container whose published
    /// port is host-loopback only. An operator-set
    /// FRESHCRAB_UI_LOOPBACK_PEERS, empty included, wins
    /// over discovery.
    #[arg(long)]
    pub discover_loopback_peers: bool,
}

/// The `freshcrab-ui` clap command, for the asset generator.
pub fn ui_cli_command() -> clap::Command {
    UiArgs::command()
}

/// The shared clap `Command` definition, for the generator.
pub fn cli_command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let cli = Cli::try_parse_from(["freshcrab"]).unwrap();
        assert_eq!(cli.config, "config.yaml");
        assert_eq!(cli.packages, None);
        assert_eq!(cli.packages_file, None);
        assert_eq!(cli.maintainer, None);
        assert_eq!(cli.queue, "queue.json");
        assert_eq!(cli.review_ruleset, "review_ruleset.json");
        assert_eq!(cli.review_decide, None);
        assert!(!cli.dry_run);
        assert!(!cli.live);
        assert!(!cli.testing);
        assert!(!cli.no_testing);
    }

    #[test]
    fn worker_egress_proxy_parses_socket_listen_and_child_command() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "worker-egress-proxy",
            "--socket",
            "/work/.egress-proxy",
            "--listen",
            "127.0.0.1:18080",
            "--",
            "opencode",
            "run",
            "--auto",
        ])
        .unwrap();
        let Some(Commands::WorkerEgressProxy {
            socket,
            listen,
            command,
        }) = cli.command
        else {
            panic!("expected worker-egress-proxy");
        };
        assert_eq!(socket, "/work/.egress-proxy");
        assert_eq!(listen, "127.0.0.1:18080");
        assert_eq!(command, vec!["opencode", "run", "--auto"]);
        // The child command is required and rides after --.
        assert!(
            Cli::try_parse_from([
                "freshcrab",
                "worker-egress-proxy",
                "--socket",
                "/work/.egress-proxy",
            ])
            .is_err()
        );
    }

    #[test]
    fn ui_defaults_and_hash_password_conflicts() {
        let args = UiArgs::try_parse_from(["freshcrab-ui"]).unwrap();
        assert_eq!(args.daemon_url, "http://127.0.0.1:8081");
        assert_eq!(args.bind, "127.0.0.1");
        assert_eq!(args.port, 8080);
        assert!(!args.hash_password);
        assert!(!args.discover_loopback_peers);
        let args = UiArgs::try_parse_from(["freshcrab-ui", "--hash-password"]).unwrap();
        assert!(args.hash_password);
        // Hashing is a standalone mode: serving flags conflict
        // with it instead of being silently ignored.
        assert!(
            UiArgs::try_parse_from([
                "freshcrab-ui",
                "--hash-password",
                "--discover-loopback-peers"
            ])
            .is_err(),
            "--hash-password with --discover-loopback-peers parsed"
        );
        for flag in [
            ["--daemon-url", "http://127.0.0.1:9999"],
            ["--bind", "0.0.0.0"],
            ["--port", "9999"],
        ] {
            assert!(
                UiArgs::try_parse_from(["freshcrab-ui", "--hash-password", flag[0], flag[1]])
                    .is_err(),
                "--hash-password with {} parsed",
                flag[0]
            );
        }
    }

    #[test]
    fn each_flag_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--config",
            "mine.yaml",
            "--packages",
            "foo",
            "--packages",
            "bar",
            "--queue",
            "q.json",
            "--review-ruleset",
            "rules.json",
            "--live",
        ])
        .unwrap();
        assert_eq!(cli.config, "mine.yaml");
        assert_eq!(
            cli.packages,
            Some(vec!["foo".to_string(), "bar".to_string()])
        );
        assert_eq!(cli.queue, "q.json");
        assert_eq!(cli.review_ruleset, "rules.json");
        assert!(cli.live);
        assert!(!cli.dry_run);
    }

    #[test]
    fn forward_check_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "forward-check",
            "foo",
            "--instance",
            "staging",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::ForwardCheck {
                package,
                instance,
                json,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(instance.as_deref(), Some("staging"));
                assert!(json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn forward_check_defaults_to_the_default_instance_and_text() {
        let cli = Cli::try_parse_from(["freshcrab", "forward-check", "foo"]).unwrap();
        match cli.command {
            Some(Commands::ForwardCheck {
                package,
                instance,
                json,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(instance, None);
                assert!(!json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn forward_check_requires_a_package() {
        let err = Cli::try_parse_from(["freshcrab", "forward-check"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn forward_check_rejects_an_unknown_flag() {
        let err = Cli::try_parse_from(["freshcrab", "forward-check", "foo", "--live"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn gate_stamp_identity_obs_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "gate-stamp-identity",
            "--project",
            "home:alice:branches:foo",
            "--package",
            "foo",
            "--tree",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::GateStampIdentity {
                project,
                package,
                tree,
                gitea_owner,
                instance,
                ..
            }) => {
                assert_eq!(project.as_deref(), Some("home:alice:branches:foo"));
                assert_eq!(package.as_deref(), Some("foo"));
                assert_eq!(
                    tree.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                );
                assert_eq!(gitea_owner, None);
                assert_eq!(instance, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn gate_stamp_identity_gitea_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
            "--instance",
            "staging",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::GateStampIdentity {
                project,
                gitea_owner,
                gitea_repo,
                gitea_branch,
                instance,
                ..
            }) => {
                assert_eq!(project, None);
                assert_eq!(gitea_owner.as_deref(), Some("alice"));
                assert_eq!(gitea_repo.as_deref(), Some("foo"));
                assert_eq!(gitea_branch.as_deref(), Some("fix"));
                assert_eq!(instance.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn gate_stamp_identity_requires_one_complete_arm() {
        // No arm, a partial OBS arm, and both arms are usage
        // errors: the capture never guesses which identity it
        // proves.
        for args in [
            vec!["freshcrab", "gate-stamp-identity"],
            vec![
                "freshcrab",
                "gate-stamp-identity",
                "--project",
                "home:alice:branches:foo",
                "--package",
                "foo",
            ],
            vec![
                "freshcrab",
                "gate-stamp-identity",
                "--project",
                "home:alice:branches:foo",
                "--package",
                "foo",
                "--tree",
                "abc123",
                "--gitea-owner",
                "alice",
                "--gitea-repo",
                "foo",
                "--gitea-branch",
                "fix",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn heartbeat_gate_stamp_gitea_head_sha_must_be_a_commit_sha() {
        // The stamp identity head is a commit SHA or a usage
        // error, like the source revs beside it: a malformed
        // head never lands as a stored ref collect must guess
        // at.
        let head = "0123456789abcdef0123456789abcdef01234567";
        let cli = Cli::try_parse_from([
            "freshcrab",
            "heartbeat",
            "foo",
            "--step",
            "build",
            "--gate-stamp-gitea-head-sha",
            head,
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                gate_stamp_gitea_head_sha,
                ..
            }) => assert_eq!(gate_stamp_gitea_head_sha.as_deref(), Some(head)),
            other => panic!("unexpected command: {other:?}"),
        }
        for bad in ["abc123", "0123456789abcdef0123456789abcdef0123456789abcdef"] {
            assert!(
                Cli::try_parse_from([
                    "freshcrab",
                    "heartbeat",
                    "foo",
                    "--step",
                    "build",
                    "--gate-stamp-gitea-head-sha",
                    bad,
                ])
                .is_err(),
                "{bad} is not a commit SHA"
            );
        }
    }

    #[test]
    fn heartbeat_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "heartbeat",
            "foo",
            "--step",
            "build",
            "--branch-project",
            "home:alice:branches:foo",
            "--gate-stamp-tree",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--gate-stamp-source-rev",
            "foo=0123456789abcdef0123456789abcdef",
            "--gate-stamp-source-rev",
            "bar=fedcba9876543210fedcba9876543210",
            "--pending-filing",
            "--instance",
            "default",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                gate_stamp_source_revs,
                gate_stamp_gitea_head_sha,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target.as_deref(), Some("foo"));
                assert_eq!(watcher, None);
                assert_eq!(step.as_deref(), Some("build"));
                assert_eq!(branch_project.as_deref(), Some("home:alice:branches:foo"));
                assert_eq!(
                    gate_stamp_tree.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                );
                assert_eq!(
                    gate_stamp_source_revs,
                    vec![
                        "foo=0123456789abcdef0123456789abcdef".to_string(),
                        "bar=fedcba9876543210fedcba9876543210".to_string(),
                    ]
                );
                assert_eq!(gate_stamp_gitea_head_sha, None);
                assert!(pending_filing);
                assert_eq!(instance.as_deref(), Some("default"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_steps_are_the_exact_known_set() {
        // Exact set, in pipeline order: a renamed, added or
        // dropped name breaks this test instead of silently
        // passing validation. The head is the Muse live-executor
        // handover step; the tail stays the review stage names
        // (see `ReviewStage::name`).
        assert_eq!(
            HEARTBEAT_STEPS,
            &[
                "handover",
                "branch",
                "spawn",
                "bump",
                "build",
                "validate",
                "file",
                "comment",
                "request-changes",
                "accept",
                "follow-up",
            ]
        );
    }

    #[test]
    fn heartbeat_bare_target_parsed() {
        // A bare heartbeat is a keep-alive: no step, no refs, just
        // the progress timestamp.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "foo"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                gate_stamp_source_revs,
                gate_stamp_gitea_head_sha,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target.as_deref(), Some("foo"));
                assert_eq!(watcher, None);
                assert_eq!(step, None);
                assert_eq!(branch_project, None);
                assert_eq!(gate_stamp_tree, None);
                assert!(gate_stamp_source_revs.is_empty());
                assert_eq!(gate_stamp_gitea_head_sha, None);
                assert!(!pending_filing);
                assert_eq!(instance, None);
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_flag_parsed() {
        // A watcher liveness report names a backend, never a
        // queue item: no target, no step, no refs.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "external"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                gate_stamp_source_revs,
                gate_stamp_gitea_head_sha,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target, None);
                assert_eq!(step, None);
                assert_eq!(branch_project, None);
                assert_eq!(gate_stamp_tree, None);
                assert!(gate_stamp_source_revs.is_empty());
                assert_eq!(gate_stamp_gitea_head_sha, None);
                assert!(!pending_filing);
                assert_eq!(instance, None);
                assert_eq!(watcher.as_deref(), Some("external"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_muse_parsed() {
        // The other watcher form: the Muse backend.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "muse"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target, watcher, ..
            }) => {
                assert_eq!(target, None);
                assert_eq!(watcher.as_deref(), Some("muse"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_unknown_backend_rejected() {
        // Clap knows the allowed values, so an unknown backend
        // is a parse error, not a runtime refusal.
        assert!(Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "bogus"]).is_err());
    }

    #[test]
    fn heartbeat_watcher_with_target_rejected() {
        // A liveness report names a backend, never a queue item.
        assert!(
            Cli::try_parse_from(["freshcrab", "heartbeat", "foo", "--watcher", "muse"]).is_err()
        );
    }

    #[test]
    fn heartbeat_watcher_with_per_item_flags_rejected() {
        // Every per-item flag conflicts with --watcher: the
        // report names a watcher, not a queue item.
        for extra in [
            vec!["--step", "build"],
            vec!["--branch-project", "home:alice:branches:foo"],
            vec![
                "--gate-stamp-tree",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
            vec![
                "--gate-stamp-source-rev",
                "foo=0123456789abcdef0123456789abcdef",
            ],
            vec![
                "--gate-stamp-gitea-head-sha",
                "0123456789abcdef0123456789abcdef01234567",
            ],
            vec!["--pending-filing"],
            vec!["--instance", "default"],
        ] {
            let mut args = vec!["freshcrab", "heartbeat", "--watcher", "muse"];
            args.extend(extra.iter().copied());
            assert!(
                Cli::try_parse_from(args).is_err(),
                "--watcher with {:?} must be rejected",
                extra
            );
        }
    }

    #[test]
    fn heartbeat_without_target_or_watcher_rejected() {
        // A heartbeat is either a progress report (a target)
        // or a liveness report (--watcher): neither is a
        // parse error.
        assert!(Cli::try_parse_from(["freshcrab", "heartbeat"]).is_err());
    }

    #[test]
    fn dry_run_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
    }

    #[test]
    fn testing_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--testing"]).unwrap();
        assert!(cli.testing);
        assert!(!cli.dry_run);
        assert!(!cli.live);
    }

    #[test]
    fn no_testing_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--no-testing"]).unwrap();
        assert!(cli.no_testing);
        assert!(!cli.testing);
    }

    #[test]
    fn testing_and_no_testing_conflict() {
        let err = Cli::try_parse_from(["freshcrab", "--testing", "--no-testing"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn dry_run_and_live_conflict() {
        let err = Cli::try_parse_from(["freshcrab", "--dry-run", "--live"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn unknown_argument_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "--nope"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn config_without_a_value_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "--config"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");
    }

    #[test]
    fn repeated_config_last_wins() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        assert_eq!(cli.config, "second.yaml");
    }

    #[test]
    fn hygiene_repeated_config_last_wins() {
        // `args_override_self` on the root propagates to subcommands,
        // so a repeated hygiene --config is last-wins like the
        // top-level one — never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "hygiene",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Hygiene { config, .. }) => {
                assert_eq!(config.as_deref(), Some("second.yaml"));
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn packages_after_status_subcommand() {
        // `--packages` is global: `status --packages foo` parses
        // like the top-level form.
        let cli = Cli::try_parse_from(["freshcrab", "status", "--packages", "foo"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["foo".to_string()]));
        assert!(matches!(cli.command, Some(Commands::Status { .. })));
    }

    #[test]
    fn packages_space_form_does_not_swallow_the_subcommand() {
        // `--packages` takes one value per use, so the `hygiene`
        // after it parses as the subcommand: main's refusal fires
        // instead of the pipeline running with a phantom package.
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "foo", "hygiene"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["foo".to_string()]));
        assert!(matches!(cli.command, Some(Commands::Hygiene { .. })));
    }

    #[test]
    fn packages_multi_value_in_one_occurrence_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "foo", "bar"]).unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand,
            "{err}"
        );
    }

    #[test]
    fn repeated_queue_last_wins() {
        let cli =
            Cli::try_parse_from(["freshcrab", "--queue", "a.json", "--queue", "b.json"]).unwrap();
        assert_eq!(cli.queue, "b.json");
    }

    #[test]
    fn repeated_dry_run_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run", "--dry-run"]).unwrap();
        assert!(cli.dry_run);
    }

    #[test]
    fn repeated_live_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "--live", "--live"]).unwrap();
        assert!(cli.live);
    }

    #[test]
    fn repeated_packages_accumulates() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "a", "--packages", "b"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn packages_file_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages-file", "pkgs.txt"]).unwrap();
        assert_eq!(cli.packages_file, Some("pkgs.txt".to_string()));
        assert_eq!(cli.maintainer, None);
    }

    #[test]
    fn maintainer_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--maintainer", "alice"]).unwrap();
        assert_eq!(cli.maintainer, Some("alice".to_string()));
        assert_eq!(cli.packages, None);
        assert_eq!(cli.packages_file, None);
    }

    #[test]
    fn maintainer_conflicts_with_packages() {
        let err = Cli::try_parse_from(["freshcrab", "--maintainer", "alice", "--packages", "foo"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn packages_conflicts_with_maintainer() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "foo", "--maintainer", "alice"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn maintainer_conflicts_with_packages_file() {
        let err = Cli::try_parse_from([
            "freshcrab",
            "--maintainer",
            "alice",
            "--packages-file",
            "pkgs.txt",
        ])
        .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn review_decide_happy_path() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--review-decide",
            "default",
            "obs:123",
            "approved",
        ])
        .unwrap();
        assert_eq!(
            cli.review_decide,
            Some(vec![
                "default".to_string(),
                "obs:123".to_string(),
                "approved".to_string()
            ])
        );
    }

    #[test]
    fn review_decide_repeated_keeps_last_triple() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--review-decide",
            "default",
            "obs:123",
            "approved",
            "--review-decide",
            "other",
            "obs:124",
            "declined",
        ])
        .unwrap();
        assert_eq!(
            cli.review_decide,
            Some(vec![
                "other".to_string(),
                "obs:124".to_string(),
                "declined".to_string()
            ])
        );
    }

    #[test]
    fn review_decide_wrong_arity_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--review-decide", "default", "obs:123"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::WrongNumberOfValues,
            "{err}"
        );
    }

    #[test]
    fn help_flag_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("freshcrab"));
    }

    #[test]
    fn version_flag_is_a_display_version_error() {
        for flag in ["--version", "-V"] {
            let err = Cli::try_parse_from(["freshcrab", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion, "{flag}");
            assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
        }
    }

    #[test]
    fn bare_packages_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--packages"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");
    }

    #[test]
    fn hyphen_leading_package_value_is_not_a_value() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "--foo"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument, "{err}");
    }

    #[test]
    fn unicode_package_value_is_kept_verbatim() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "páčkage-ü"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["páčkage-ü".to_string()]));
    }

    #[test]
    fn empty_package_value_is_kept_verbatim() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", ""]).unwrap();
        assert_eq!(cli.packages, Some(vec!["".to_string()]));
    }

    #[test]
    fn help_lists_the_hygiene_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("hygiene"), "{help}");
    }

    #[test]
    fn help_lists_the_status_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("status"), "{help}");
    }

    #[test]
    fn help_lists_the_clear_backoff_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("clear-backoff"), "{help}");
    }

    #[test]
    fn clear_backoff_help_says_live_goes_before_the_subcommand() {
        let err = Cli::try_parse_from(["freshcrab", "clear-backoff", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        // --live is a top-level flag: the help must say where it
        // goes, or `clear-backoff --live` is clap-rejected.
        assert!(help.contains("before clear-backoff"));
    }

    #[test]
    fn clear_backoff_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "clear-backoff", "--package", "foo"]).unwrap();
        match cli.command {
            Some(Commands::ClearBackoff { package }) => {
                assert_eq!(package, "foo");
            }
            _ => panic!("expected the clear-backoff subcommand"),
        }
    }

    #[test]
    fn releaser_subcommand_args_parse() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--live",
            "releaser",
            "decline",
            "--request",
            "123",
            "--reason",
            "does not build",
        ])
        .unwrap();
        assert!(cli.live);
        match cli.command {
            Some(Commands::Releaser {
                decision,
                request,
                reason,
                ..
            }) => {
                assert_eq!(decision, "decline");
                assert_eq!(request.as_deref(), Some("123"));
                assert_eq!(reason.as_deref(), Some("does not build"));
            }
            _ => panic!("expected the releaser subcommand"),
        }
        let help = Cli::try_parse_from(["freshcrab", "releaser", "--help"]).unwrap_err();
        assert!(help.to_string().contains("before releaser"), "{help}");
    }

    #[test]
    fn clear_backoff_repeated_package_last_wins() {
        // `args_override_self` on ClearBackoff, like Status: a
        // repeated --package is last-wins, never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "clear-backoff",
            "--package",
            "foo",
            "--package",
            "bar",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::ClearBackoff { package }) => {
                assert_eq!(package, "bar");
            }
            _ => panic!("expected the clear-backoff subcommand"),
        }
    }

    #[test]
    fn help_lists_the_decide_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("decide"), "{help}");
    }

    #[test]
    fn decide_help_states_dry_run_default_and_live_flag() {
        let mut cmd = Cli::command();
        let help = cmd
            .find_subcommand_mut("decide")
            .expect("decide subcommand")
            .render_long_help()
            .to_string();
        assert!(help.contains("dry-run by default"), "{help}");
        assert!(help.contains("--live before decide"), "{help}");
    }

    #[test]
    fn decide_subcommand_args_parse() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "decide",
            "foo",
            "--fingerprint",
            "build:why?",
            "--decision",
            "mechanical: retry",
            "--decided-by",
            "tom",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Decide {
                package,
                fingerprint,
                decision,
                decided_by,
                instance,
                review_event_id,
                snapshot_hash,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(fingerprint, "build:why?");
                assert_eq!(decision, "mechanical: retry");
                assert_eq!(decided_by, "tom");
                assert_eq!(instance, None);
                assert_eq!(review_event_id, None);
                assert_eq!(snapshot_hash, None);
            }
            _ => panic!("expected the decide subcommand"),
        }
    }

    #[test]
    fn decide_subcommand_instance_keeps_omitted_distinct_from_empty() {
        // --instance "" explicitly selects the default instance;
        // omitting it leaves the package-only selector.
        for (args, expected) in [
            (vec![], None),
            (vec!["--instance", ""], Some(String::new())),
            (vec!["--instance", "other"], Some("other".to_string())),
        ] {
            let mut argv = vec![
                "freshcrab",
                "decide",
                "foo",
                "--fingerprint",
                "build:why?",
                "--decision",
                "go",
                "--decided-by",
                "tom",
            ];
            argv.extend(args);
            let cli = Cli::try_parse_from(argv).unwrap();
            match cli.command {
                Some(Commands::Decide { instance, .. }) => assert_eq!(instance, expected),
                _ => panic!("expected the decide subcommand"),
            }
        }
    }

    #[test]
    fn decide_subcommand_requires_fingerprint_decision_and_decider() {
        // Each of the three is required: a decision without its
        // unknown, its answer, or its decider records nothing.
        assert!(Cli::try_parse_from(["freshcrab", "decide", "foo"]).is_err());
        assert!(
            Cli::try_parse_from(["freshcrab", "decide", "foo", "--fingerprint", "build:why?"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "freshcrab",
                "decide",
                "foo",
                "--fingerprint",
                "build:why?",
                "--decision",
                "go"
            ])
            .is_err()
        );
    }

    #[test]
    fn status_config_parses() {
        // Status takes a --config of its own, like Hygiene and
        // Daemon: the caps section reads the named config.
        let cli = Cli::try_parse_from(["freshcrab", "status", "--config", "c.yaml"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 40);
                assert_eq!(config.as_deref(), Some("c.yaml"));
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_repeated_config_last_wins() {
        // `args_override_self` on Status, like Hygiene and Daemon:
        // a repeated --config is last-wins, never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "status",
            "--config",
            "a.yaml",
            "--config",
            "b.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 40);
                assert_eq!(config.as_deref(), Some("b.yaml"));
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "status", "--limit", "5"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 5);
                assert_eq!(config, None);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_repeated_limit_last_wins() {
        // `args_override_self` on Status, like Hygiene and Daemon:
        // a repeated --limit is last-wins, never a duplicate error.
        let cli =
            Cli::try_parse_from(["freshcrab", "status", "--limit", "5", "--limit", "20"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 20);
                assert_eq!(config, None);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "status", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("status"));
    }

    #[test]
    fn dry_run_before_hygiene_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run", "hygiene"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                rebuild_plan,
                enforce,
                ..
            }) => {
                assert!(!rebuild_plan);
                assert_eq!(config, None);
                assert!(project.is_empty());
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "hygiene", "--enforce"]).unwrap();
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                rebuild_plan,
                enforce,
                ..
            }) => {
                assert!(!rebuild_plan);
                assert_eq!(config, None);
                assert!(project.is_empty());
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_rebuild_plan_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "hygiene", "--rebuild-plan"]).unwrap();
        match cli.command {
            Some(Commands::Hygiene {
                rebuild_plan,
                enforce,
                ..
            }) => {
                assert!(rebuild_plan);
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        assert!(err.to_string().contains("--rebuild-plan"));
    }

    #[test]
    fn hygiene_rebuild_trigger_parses() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--live",
            "hygiene",
            "--rebuild-trigger",
            "--rebuild-state",
            "state.json",
        ])
        .unwrap();
        assert!(cli.live);
        match cli.command {
            Some(Commands::Hygiene {
                rebuild_plan,
                rebuild_trigger,
                rebuild_state,
                enforce,
                ..
            }) => {
                assert!(!rebuild_plan);
                assert!(rebuild_trigger);
                assert_eq!(rebuild_state.as_deref(), Some("state.json"));
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        let help = err.to_string();
        assert!(help.contains("--rebuild-trigger"));
        assert!(help.contains("--rebuild-state"));
        assert!(help.contains("before hygiene"));
    }

    #[test]
    fn hygiene_enforce_with_live_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--live", "hygiene", "--enforce"]).unwrap();
        assert!(cli.live);
        assert!(!cli.dry_run);
        match cli.command {
            Some(Commands::Hygiene { enforce, .. }) => {
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_repeated_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "hygiene", "--enforce", "--enforce"]).unwrap();
        match cli.command {
            Some(Commands::Hygiene { enforce, .. }) => {
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_help_lists_the_flag() {
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(help.contains("--enforce"));
        // --live is a top-level flag: the help must say where it
        // goes, or `hygiene --enforce --live` is clap-rejected.
        assert!(help.contains("before hygiene"));
    }

    #[test]
    fn hygiene_subcommand_args_parse() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "hygiene",
            "--config",
            "c.yaml",
            "--project",
            "a",
            "--project",
            "b",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                rebuild_plan,
                enforce,
                ..
            }) => {
                assert!(!rebuild_plan);
                assert_eq!(config.as_deref(), Some("c.yaml"));
                assert_eq!(project, ["a", "b"]);
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn top_level_config_before_hygiene_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--config", "c.yaml", "hygiene"]).unwrap();
        assert_eq!(cli.config, "c.yaml");
        assert!(matches!(cli.command, Some(Commands::Hygiene { .. })));
    }

    #[test]
    fn hygiene_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("hygiene"));
    }

    #[test]
    fn daemon_repeated_config_last_wins() {
        // `args_override_self` on the root propagates to subcommands,
        // so a repeated daemon --config is last-wins like the
        // top-level one — never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "daemon",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("second.yaml"));
            }
            _ => panic!("expected the daemon subcommand"),
        }
    }

    #[test]
    fn daemon_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "daemon", "--config", "c.yaml"]).unwrap();
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("c.yaml"));
            }
            _ => panic!("expected the daemon subcommand"),
        }
    }

    #[test]
    fn top_level_config_before_daemon_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--config", "c.yaml", "daemon"]).unwrap();
        assert_eq!(cli.config, "c.yaml");
        assert!(matches!(cli.command, Some(Commands::Daemon { .. })));
    }

    #[test]
    fn daemon_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "daemon", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("daemon"));
    }

    /// Read a deployment file from the repo (quadlet unit, Containerfile).
    fn deployment_file(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/contrib/quadlet/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// Collapse whitespace runs to one space and trim the ends,
    /// preserving whitespace inside single or double quotes:
    /// spacing between shell/Containerfile words is a respelling,
    /// spacing inside a quoted placeholder (`"${VAR:- }"`) or a
    /// JSON string is content.
    fn collapse_ws_outside_quotes(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut pending_space = false;
        for c in text.chars() {
            if let Some(q) = quote {
                out.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            if c == '\'' || c == '"' {
                if pending_space && !out.is_empty() {
                    out.push(' ');
                }
                pending_space = false;
                quote = Some(c);
                out.push(c);
            } else if c.is_whitespace() {
                pending_space = true;
            } else {
                if pending_space && !out.is_empty() {
                    out.push(' ');
                }
                pending_space = false;
                out.push(c);
            }
        }
        out
    }

    /// Which runtime's line-continuation rule joins a file's
    /// physical lines into logical lines.
    #[derive(Clone, Copy, PartialEq)]
    enum Continuation {
        /// systemd unit syntax: a trailing backslash is replaced
        /// by a space and the next line joins, comment lines
        /// included (the joined line stays a comment).
        Systemd,
        /// Containerfile syntax: the backslash-newline is removed
        /// and comment lines are stripped before instructions are
        /// read, so a comment never continues and a comment inside
        /// a continuation does not end it.
        Containerfile,
        /// Shell (README command blocks): the backslash-newline
        /// is removed; a comment ends at its newline regardless.
        Shell,
    }

    /// A file's logical lines, continuations joined the way its
    /// runtime joins them and CRLF normalized to LF, so the
    /// parsers below read the directives the runtime reads: a
    /// wrapped `Exec=` is one directive, and wiring smuggled in
    /// as a continuation is part of the checked value.
    fn logical_lines(text: &str, mode: Continuation) -> String {
        let mut out = String::with_capacity(text.len());
        let mut continuing = false;
        for physical in text.split_inclusive('\n') {
            let line = physical.strip_suffix('\n').unwrap_or(physical);
            let line = line.strip_suffix('\r').unwrap_or(line);
            let comment = line.trim_start().starts_with('#');
            if mode == Continuation::Containerfile && comment && continuing {
                // Stripped before instruction parsing; the
                // continuation it sits inside carries on.
                continue;
            }
            let joins = line.ends_with('\\') && (mode == Continuation::Systemd || !comment);
            if joins {
                out.push_str(&line[..line.len() - 1]);
                if mode == Continuation::Systemd {
                    out.push(' ');
                }
                continuing = true;
            } else {
                out.push_str(line);
                out.push('\n');
                continuing = false;
            }
        }
        out
    }

    /// One unit assignment as (key, value), normalized the way
    /// systemd reads it: leading whitespace and whitespace around
    /// the `=` are ignored, so `Exec =daemon` and `Exec=daemon`
    /// are the same directive — but the `=` itself is required.
    /// `ReadOnly true` is not an assignment systemd accepts, and
    /// must not count as the pinned singleton. Comment and
    /// section lines carry no directive.
    fn parse_unit_line(line: &str) -> Result<Option<(&str, &str)>, String> {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with(['#', ';', '[']) {
            return Ok(None);
        }
        let key_end = line
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(line.len());
        let (key, rest) = line.split_at(key_end);
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            return Err(format!("unit assignment lacks =: {line}"));
        };
        if key.is_empty() {
            return Err(format!("unit assignment has no key: {line}"));
        }
        Ok(Some((key, value.trim())))
    }

    /// One Containerfile instruction as (key, value): the key is
    /// separated from its value by whitespace, never `=` (`CMD=`
    /// is not an instruction the builder accepts as CMD), and
    /// only `#` starts a comment. A `;` line is an unknown
    /// instruction, not a comment hiding one.
    fn parse_containerfile_line(line: &str) -> Result<Option<(&str, &str)>, String> {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let key_end = line
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(line.len());
        let (key, rest) = line.split_at(key_end);
        if rest.starts_with('=') {
            return Err(format!(
                "Containerfile instruction is not whitespace-separated: {line}"
            ));
        }
        Ok(Some((key, rest.trim())))
    }

    /// Every value of a Containerfile instruction, with the
    /// respellings the builder accepts normalized away: a
    /// duplicate written ` cmd [...]` is still a duplicate
    /// (instructions are case-insensitive), and a wrapped
    /// instruction is one value.
    fn directive_values(text: &str, instruction: &str) -> Result<Vec<String>, String> {
        let logical = logical_lines(text, Continuation::Containerfile);
        let mut values = Vec::new();
        for line in logical.lines() {
            // A malformed instruction (`CMD=...`) is an error,
            // never silently skipped beside the valid one.
            if let Some((key, value)) = parse_containerfile_line(line)?
                && key.eq_ignore_ascii_case(instruction)
            {
                values.push(value.to_string());
            }
        }
        Ok(values)
    }

    /// Every directive of a quadlet unit as (section, key, value).
    /// Section names are exact: quadlet and systemd ignore a
    /// lowercase `[container]` section and any key outside its
    /// section, so the checks must not count wiring the runtime
    /// would skip.
    fn unit_directives(unit: &str) -> Result<Vec<(String, String, String)>, String> {
        let logical = logical_lines(unit, Continuation::Systemd);
        let mut section: Option<String> = None;
        let mut directives = Vec::new();
        for line in logical.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                section = Some(
                    trimmed
                        .strip_prefix('[')
                        .and_then(|rest| rest.strip_suffix(']'))
                        .ok_or_else(|| format!("malformed unit section header: {line}"))?
                        .to_string(),
                );
                continue;
            }
            let Some((key, value)) = parse_unit_line(line)? else {
                continue;
            };
            let Some(section) = &section else {
                return Err(format!("unit directive outside any section: {line}"));
            };
            directives.push((section.clone(), key.to_string(), value.to_string()));
        }
        Ok(directives)
    }

    /// The values of one key in one section of a unit.
    fn section_values(unit: &str, section: &str, key: &str) -> Result<Vec<String>, String> {
        Ok(unit_directives(unit)?
            .into_iter()
            .filter(|(s, k, _)| s == section && k == key)
            .map(|(_, _, value)| value)
            .collect())
    }

    /// The one value of a key in one section of a unit.
    fn section_single(unit: &str, section: &str, key: &str, what: &str) -> Result<String, String> {
        let mut values = section_values(unit, section, key)?;
        match values.len() {
            1 => Ok(values.remove(0)),
            0 => Err(format!("{what} is missing")),
            many => Err(format!(
                "{what} appears {many} times, expected exactly once"
            )),
        }
    }

    /// The unit shape as a per-section key allowlist with the
    /// singleton values pinned. A denylist of bypass keys
    /// (`Mount=`, `Environment=`, `PodmanArgs=`, ...) can never be
    /// complete — quadlet grows keys that add mounts, environment,
    /// devices, ports, or a command — so any key the deployment
    /// does not use is rejected, in whichever section it appears,
    /// and the image and hardening singletons cannot be replaced
    /// under the checked Exec/secrets/mounts.
    fn check_unit_allowlist(unit: &str, ui: bool) -> Result<(), String> {
        let container_keys: &[&str] = if ui {
            &[
                "Image",
                "ContainerName",
                "UserNS",
                "User",
                "Group",
                "ReadOnly",
                "DropCapability",
                "NoNewPrivileges",
                "Pull",
                "Network",
                "Entrypoint",
                "Exec",
            ]
        } else {
            &[
                "Image",
                "ContainerName",
                "UserNS",
                "User",
                "Group",
                "ReadOnly",
                "DropCapability",
                "NoNewPrivileges",
                "Pull",
                "Network",
                "Secret",
                "Environment",
                "Volume",
                "Tmpfs",
                "Exec",
            ]
        };
        let allowed: &[(&str, &[&str])] = &[
            (
                "Unit",
                &[
                    "Description",
                    "Wants",
                    "After",
                    "StartLimitIntervalSec",
                    "StartLimitBurst",
                ],
            ),
            ("Container", container_keys),
            ("Service", &["Restart", "TimeoutStartSec"]),
            ("Install", &["WantedBy"]),
        ];
        for (section, key, _) in unit_directives(unit)? {
            let Some((_, keys)) = allowed.iter().find(|(name, _)| *name == section) else {
                return Err(format!("quadlet unit carries unknown section [{section}]"));
            };
            if !keys.contains(&key.as_str()) {
                return Err(format!(
                    "quadlet unit carries unchecked {key}= in [{section}]"
                ));
            }
        }
        for (section, key, expected) in [
            ("Unit", "StartLimitIntervalSec", "600"),
            ("Unit", "StartLimitBurst", "5"),
            ("Service", "Restart", "on-failure"),
            ("Service", "TimeoutStartSec", "300"),
            ("Install", "WantedBy", "default.target"),
        ] {
            let value = section_single(unit, section, key, key)?;
            if value != expected {
                return Err(format!("quadlet {key}= is {value}, expected {expected}"));
            }
        }
        let description = if ui {
            "freshcrab dashboard — standalone UI over the daemon API"
        } else {
            "freshcrab daemon — central queue planner"
        };
        let value = section_single(unit, "Unit", "Description", "Description")?;
        if collapse_ws_outside_quotes(&value) != description {
            return Err(format!(
                "quadlet Description= is {value}, expected {description}"
            ));
        }
        if ui {
            for key in ["Wants", "After"] {
                let value = section_single(unit, "Unit", key, key)?;
                if value != "freshcrab.service" {
                    return Err(format!(
                        "freshcrab-ui {key}= is {value}, expected freshcrab.service"
                    ));
                }
            }
        } else {
            // The daemon unit depends on nothing by name: a
            // Wants=/After= added beside the checked wiring is
            // drift, pinned by its absence.
            for key in ["Wants", "After"] {
                if !section_values(unit, "Unit", key)?.is_empty() {
                    return Err(format!("freshcrab daemon unit carries unchecked {key}="));
                }
            }
        }
        let container_name = if ui {
            "freshcrab-ui"
        } else {
            "freshcrab-daemon"
        };
        for (key, expected) in [
            ("Image", "localhost/freshcrab:latest"),
            ("ContainerName", container_name),
            ("UserNS", "keep-id"),
            ("User", "%U"),
            ("Group", "%G"),
            ("ReadOnly", "true"),
            ("DropCapability", "all"),
            ("NoNewPrivileges", "true"),
            ("Pull", "never"),
            ("Network", "host"),
        ] {
            let value = section_single(unit, "Container", key, key)?;
            if value != expected {
                return Err(format!("quadlet {key}= is {value}, expected {expected}"));
            }
        }
        if !ui {
            // The one environment assignment the daemon unit
            // carries: the SSH key file secret's mount path.
            // Any other Environment= is unchecked wiring.
            let environment = section_values(unit, "Container", "Environment")?;
            let expected = vec![format!(
                "{}=/run/secrets/freshcrab-geectl-obs-ssh-key",
                geectl::auth::OBS_SSH_KEY_VAR
            )];
            if environment != expected {
                return Err(format!(
                    "quadlet Environment= drifted: {environment:?}, expected {expected:?}"
                ));
            }
        }
        // The command is pinned here, by argv, so every checker
        // built on the allowlist rejects a drifted invocation —
        // including an argument wrapped in by continuation.
        let expected_exec: &[&str] = if ui {
            &[
                "--bind",
                "127.0.0.1",
                "--port",
                "8080",
                "--daemon-url",
                "http://127.0.0.1:8081",
            ]
        } else {
            &[
                "--queue",
                "/var/lib/freshcrab/queue.json",
                "--review-ruleset",
                "/etc/freshcrab/review_ruleset.json",
                "daemon",
                "--config",
                "/etc/freshcrab/config.yaml",
            ]
        };
        let exec = section_single(unit, "Container", "Exec", "Exec")?;
        let argv: Vec<&str> = exec.split_whitespace().collect();
        if argv != expected_exec {
            return Err(format!(
                "quadlet Exec= argv is {argv:?}, expected {expected_exec:?}"
            ));
        }
        if ui {
            let entrypoint = section_single(unit, "Container", "Entrypoint", "Entrypoint")?;
            if entrypoint != "/usr/local/bin/freshcrab-ui" {
                return Err(format!(
                    "freshcrab-ui Entrypoint= is {entrypoint}, \
                     expected /usr/local/bin/freshcrab-ui"
                ));
            }
        }
        Ok(())
    }

    /// The one value of a directive that must appear exactly once.
    /// A duplicate is drift, not a choice: podman/systemd take the
    /// last command directive, so a second `Exec=`/`CMD` silently
    /// replaces the invocation the checks below validated.
    fn single_directive(text: &str, instruction: &str, what: &str) -> Result<String, String> {
        let mut values = directive_values(text, instruction)?;
        match values.len() {
            1 => Ok(values.remove(0)),
            0 => Err(format!("{what} is missing")),
            many => Err(format!(
                "{what} appears {many} times, expected exactly once"
            )),
        }
    }

    /// A Containerfile command directive (`ENTRYPOINT`/`CMD`) parsed
    /// as the JSON argv it must be. The shell form is rejected: it
    /// runs through a shell the image does not promise, and its
    /// word splitting is not the argv the unit Exec composes with.
    fn json_argv(spec: &str, what: &str) -> Result<Vec<String>, String> {
        let argv: Vec<String> = serde_json::from_str(spec.trim())
            .map_err(|e| format!("{what} is not a JSON string array: {e}"))?;
        if argv.is_empty() || argv.iter().any(|arg| arg.is_empty()) {
            return Err(format!("{what} has an empty argv element: {spec}"));
        }
        Ok(argv)
    }

    /// The runtime stage of the Containerfile: the text from the
    /// last `FROM` on. Command directives count only there — an
    /// `ENTRYPOINT` in the build stage never runs. Line starts
    /// are tracked as actual byte offsets over the
    /// continuation-joined text, so CRLF endings (normalized by
    /// the join) cannot shift the stage start into the previous
    /// line.
    fn runtime_stage(containerfile: &str) -> Result<String, String> {
        let logical = logical_lines(containerfile, Continuation::Containerfile);
        let mut stage_start = 0;
        let mut offset = 0;
        for line in logical.split_inclusive('\n') {
            if parse_containerfile_line(line)?
                .is_some_and(|(key, _)| key.eq_ignore_ascii_case("FROM"))
            {
                stage_start = offset;
            }
            offset += line.len();
        }
        Ok(logical[stage_start..].to_string())
    }

    /// A `FROM` value with its digest pin validated and
    /// removed: the runtime base is pinned by digest and the
    /// pin is bumped automatically, so the shape check pins
    /// the image, tag, and stage alias, and requires a
    /// well-formed `sha256:` digest without pinning its value.
    /// The rolling Tumbleweed build base floats on `latest`
    /// with no digest (a digest would freeze a snapshot); a
    /// digest on it is drift. An unpinned or malformed `FROM`
    /// otherwise is an error, never a spelling that can match
    /// the digest-free expectation.
    fn normalized_from(value: &str) -> Result<String, String> {
        let mut parts = value.splitn(2, char::is_whitespace);
        let image = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default().trim();
        let image = if image == "registry.opensuse.org/opensuse/tumbleweed:latest" {
            image
        } else {
            let Some((image, digest)) = image.split_once("@sha256:") else {
                return Err(format!("Containerfile FROM is not digest-pinned: {value}"));
            };
            if image == "registry.opensuse.org/opensuse/tumbleweed:latest" {
                return Err(format!(
                    "Containerfile rolling FROM must not be digest-pinned: {value}"
                ));
            }
            if image.is_empty() || !crate::digest::is_lower_hex_digest(digest, 64) {
                return Err(format!("Containerfile FROM digest is malformed: {value}"));
            }
            image
        };
        // `AS` and the stage alias are case-insensitive in the
        // builder; normalize both so a respelling is the same
        // stage, while any other trailing text drifts as-is.
        let rest = match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [] => String::new(),
            [keyword, alias] if keyword.eq_ignore_ascii_case("as") => {
                format!("AS {}", alias.to_ascii_lowercase())
            }
            _ => collapse_ws_outside_quotes(rest),
        };
        if rest.is_empty() {
            Ok(image.to_string())
        } else {
            Ok(format!("{image} {rest}"))
        }
    }

    /// The Containerfile shape as the exact instruction list, in
    /// order: base images, build command, and the runtime COPY
    /// lines are pinned with the command directives, so replacing
    /// the runtime base, copying an external binary over
    /// `/usr/local/bin/freshcrab`, or dropping a COPY fails here
    /// instead of shipping under the checked ENTRYPOINT/CMD.
    /// `ENV`/`VOLUME`/`HEALTHCHECK` are absent from the list, so
    /// they are rejected wherever they appear.
    fn check_containerfile_shape(containerfile: &str) -> Result<(), String> {
        // Parser directives (`# syntax=`, `# escape=`, `# check=`)
        // at the very top steer the builder itself — a foreign
        // frontend or a different escape character — so they are
        // rejected outright; the deployment file carries none.
        for line in containerfile.lines() {
            let trimmed = line.trim_start();
            let Some(comment) = trimmed.strip_prefix('#') else {
                break;
            };
            let Some((key, _)) = comment.trim_start().split_once('=') else {
                break;
            };
            if ["syntax", "escape", "check"]
                .iter()
                .any(|directive| key.trim().eq_ignore_ascii_case(directive))
            {
                return Err(format!("Containerfile carries a parser directive: {line}"));
            }
            // A directive-shaped comment keeps the directive
            // block open; prose ends it.
            if key.trim().contains(char::is_whitespace) {
                break;
            }
        }
        let logical = logical_lines(containerfile, Continuation::Containerfile);
        let mut instructions: Vec<(String, String)> = Vec::new();
        for line in logical.lines() {
            let Some((key, value)) = parse_containerfile_line(line)? else {
                continue;
            };
            let key = key.to_ascii_uppercase();
            let value = match key.as_str() {
                "FROM" => normalized_from(value)?,
                // The argv is pinned, not its JSON spacing.
                "ENTRYPOINT" | "CMD" => json_argv(value, &key)
                    .map(|argv| serde_json::to_string(&argv).unwrap())
                    .unwrap_or_else(|_| collapse_ws_outside_quotes(value)),
                _ => collapse_ws_outside_quotes(value),
            };
            instructions.push((key, value));
        }
        let expected: Vec<(&str, &str)> = vec![
            (
                "FROM",
                "registry.opensuse.org/opensuse/tumbleweed:latest AS build",
            ),
            (
                "RUN",
                "zypper --non-interactive refresh && zypper --non-interactive install --allow-downgrade --no-recommends cargo cmake rust git-core openssh-clients && zypper clean --all",
            ),
            ("WORKDIR", "/src"),
            ("COPY", ". ."),
            (
                "RUN",
                "cargo build --release --locked -p freshcrab -p freshcrab-ui",
            ),
            (
                "FROM",
                "registry.opensuse.org/opensuse/bci/bci-minimal:latest",
            ),
            ("WORKDIR", "/var/lib/freshcrab"),
            (
                "COPY",
                "--from=build /src/target/release/freshcrab /usr/local/bin/freshcrab",
            ),
            (
                "COPY",
                "--from=build /src/target/release/freshcrab-ui /usr/local/bin/freshcrab-ui",
            ),
            (
                "COPY",
                "--from=build /usr/bin/ssh-keygen /usr/bin/ssh-keygen",
            ),
            ("COPY", "--from=build /usr/bin/ssh-add /usr/bin/ssh-add"),
            ("COPY", "--from=build /usr/bin/ssh /usr/bin/ssh"),
            (
                "COPY",
                "--from=build /usr/libexec/ssh/ssh-sk-helper /usr/libexec/ssh/ssh-sk-helper",
            ),
            (
                "COPY",
                "--from=build /usr/libexec/ssh/ssh-pkcs11-helper /usr/libexec/ssh/ssh-pkcs11-helper",
            ),
            ("COPY", "--from=build /usr/libexec/git /usr/libexec/git"),
            (
                "COPY",
                "--from=build /usr/share/git-core/templates /usr/share/git-core/templates",
            ),
            (
                "COPY",
                "--from=build /usr/etc/ssh/ssh_config /usr/etc/ssh/ssh_config",
            ),
            (
                "COPY",
                "--from=build /usr/etc/ssh/ssh_config.d/50-suse.conf /usr/etc/ssh/ssh_config.d/50-suse.conf",
            ),
            (
                "COPY",
                "--from=build /usr/etc/ssh/moduli /usr/etc/ssh/moduli",
            ),
            ("COPY", "--from=build /usr/etc/krb5.conf /usr/etc/krb5.conf"),
            (
                "COPY",
                "--from=build /usr/share/crypto-policies/DEFAULT/openssh.txt /etc/crypto-policies/back-ends/openssh.config",
            ),
            (
                "COPY",
                "--from=build /usr/share/crypto-policies/DEFAULT/opensslcnf.txt /etc/crypto-policies/back-ends/opensslcnf.config",
            ),
            (
                "COPY",
                "--from=build /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf",
            ),
            (
                "COPY",
                "--from=build /var/lib/ca-certificates/ca-bundle.pem /var/lib/ca-certificates/ca-bundle.pem",
            ),
            (
                "COPY",
                "--from=build /var/lib/ca-certificates/openssl /var/lib/ca-certificates/openssl",
            ),
            (
                "COPY",
                "--from=build /var/lib/ca-certificates/pem /var/lib/ca-certificates/pem",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libcbor.so.0.15 /usr/lib64/libcbor.so.0.15",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libcom_err.so.2 /usr/lib64/libcom_err.so.2",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libcrypto.so.3 /usr/lib64/libcrypto.so.3",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libcurl.so.4 /usr/lib64/libcurl.so.4",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libexpat.so.1 /usr/lib64/libexpat.so.1",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libfido2.so.1 /usr/lib64/libfido2.so.1",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libgssapi_krb5.so.2 /usr/lib64/libgssapi_krb5.so.2",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libidn2.so.0 /usr/lib64/libidn2.so.0",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libk5crypto.so.3 /usr/lib64/libk5crypto.so.3",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libkeyutils.so.1 /usr/lib64/libkeyutils.so.1",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libkrb5.so.3 /usr/lib64/libkrb5.so.3",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libkrb5support.so.0 /usr/lib64/libkrb5support.so.0",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libnghttp2.so.14 /usr/lib64/libnghttp2.so.14",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libnghttp3.so.9 /usr/lib64/libnghttp3.so.9",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libngtcp2.so.16 /usr/lib64/libngtcp2.so.16",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libngtcp2_crypto_ossl.so.0 /usr/lib64/libngtcp2_crypto_ossl.so.0",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libpsl.so.5 /usr/lib64/libpsl.so.5",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libsha1detectcoll.so.1 /usr/lib64/libsha1detectcoll.so.1",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libssl.so.3 /usr/lib64/libssl.so.3",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libudev.so.1 /usr/lib64/libudev.so.1",
            ),
            (
                "COPY",
                "--from=build /usr/lib64/libunistring.so.5 /usr/lib64/libunistring.so.5",
            ),
            ("RUN", "ln -s ../libexec/git/git /usr/bin/git"),
            ("ENTRYPOINT", "[\"/usr/local/bin/freshcrab\"]"),
            (
                "CMD",
                "[\"--queue\",\"/var/lib/freshcrab/queue.json\",\"--review-ruleset\",\"/etc/freshcrab/review_ruleset.json\",\"daemon\",\"--config\",\"/etc/freshcrab/config.yaml\"]",
            ),
        ];
        let actual: Vec<(&str, &str)> = instructions
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        if actual == expected {
            Ok(())
        } else {
            Err(format!(
                "Containerfile instructions drifted:\n  file:     {actual:?}\n  expected: {expected:?}"
            ))
        }
    }

    fn containerfile_argv(
        containerfile: &str,
        instruction: &str,
        what: &str,
    ) -> Result<Vec<String>, String> {
        json_argv(
            &single_directive(&runtime_stage(containerfile)?, instruction, what)?,
            what,
        )
    }

    /// The one `Exec=` of a quadlet unit, as argv words.
    fn unit_exec(unit: &str, what: &str) -> Result<Vec<String>, String> {
        let exec = section_single(unit, "Container", "Exec", what)?;
        let argv: Vec<String> = exec.split_whitespace().map(str::to_string).collect();
        if argv.is_empty() {
            return Err(format!("{what} is empty"));
        }
        Ok(argv)
    }

    /// One `Secret=` spec as (podman secret name, environment target).
    /// One `Secret=` spec as (podman secret name, target).
    /// exactly one `type=` (`env` for an environment variable,
    /// `mount` for a file at an absolute path) and one `target=`
    /// must be present, with no duplicate or unknown field.
    fn parse_secret(spec: &str) -> Result<(String, String), String> {
        let mut fields = spec.split(',');
        let name = fields.next().unwrap_or("");
        if name.is_empty() || name.contains('=') {
            return Err(format!("quadlet Secret has no name: {spec}"));
        }
        let mut secret_type: Option<&str> = None;
        let mut target: Option<&str> = None;
        for field in fields {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!("quadlet Secret field is not key=value: {spec}"));
            };
            let slot = match key {
                "type" => &mut secret_type,
                "target" => &mut target,
                _ => return Err(format!("quadlet Secret has unknown field {key}: {spec}")),
            };
            if slot.is_some() {
                return Err(format!("quadlet Secret repeats field {key}: {spec}"));
            }
            *slot = Some(value);
        }
        match (secret_type, target) {
            (Some("env"), Some(target)) if !target.is_empty() && !target.starts_with('/') => {
                Ok((name.to_string(), target.to_string()))
            }
            (Some("mount"), Some(target)) if target.starts_with('/') => {
                Ok((name.to_string(), target.to_string()))
            }
            _ => Err(format!(
                "quadlet Secret is not an env or file-mount secret with a target: {spec}"
            )),
        }
    }

    fn unit_secrets(unit: &str) -> Result<Vec<(String, String)>, String> {
        section_values(unit, "Container", "Secret")?
            .iter()
            .map(|spec| parse_secret(spec))
            .collect()
    }

    /// One mount as (source, destination, options). A `Volume=` is
    /// `source:destination[:options]`; a `Tmpfs=` has no source and
    /// is `destination[:options]`, recorded with an empty source.
    /// Options keep file order: the mode (`ro`, `U`, `Z`, ...) is
    /// part of the wiring, not decoration.
    fn parse_mount(spec: &str, tmpfs: bool) -> Result<(String, String, Vec<String>), String> {
        let parts: Vec<&str> = spec.split(':').collect();
        let (source, dest, options) = match (tmpfs, parts.as_slice()) {
            (false, [source, dest]) => (*source, *dest, ""),
            (false, [source, dest, options]) => (*source, *dest, *options),
            (true, [dest]) => ("", *dest, ""),
            (true, [dest, options]) => ("", *dest, *options),
            _ => return Err(format!("malformed mount spec: {spec}")),
        };
        if dest.is_empty() || (!tmpfs && source.is_empty()) {
            return Err(format!(
                "mount spec has an empty source or destination: {spec}"
            ));
        }
        let options: Vec<String> = if options.is_empty() {
            Vec::new()
        } else {
            options.split(',').map(str::to_string).collect()
        };
        if options.iter().any(|opt| opt.is_empty()) {
            return Err(format!("mount spec has an empty option: {spec}"));
        }
        Ok((source.to_string(), dest.to_string(), options))
    }

    /// Every mount of a unit, volumes and tmpfs interleaved in file
    /// order, so a source, destination, mode, or ordering change is
    /// a visible diff against the expected set.
    fn unit_mounts(unit: &str) -> Result<Vec<(String, String, Vec<String>)>, String> {
        let mut mounts = Vec::new();
        for (section, key, spec) in unit_directives(unit)? {
            match (section.as_str(), key.as_str()) {
                ("Container", "Volume") => mounts.push(parse_mount(&spec, false)?),
                ("Container", "Tmpfs") => mounts.push(parse_mount(&spec, true)?),
                _ => {}
            }
        }
        Ok(mounts)
    }

    fn expected_mounts() -> Vec<(String, String, Vec<String>)> {
        let mount = |source: &str, dest: &str, options: &[&str]| {
            (
                source.to_string(),
                dest.to_string(),
                options.iter().map(|opt| opt.to_string()).collect(),
            )
        };
        vec![
            mount("freshcrab-state", "/var/lib/freshcrab", &["U"]),
            mount("freshcrab-memory", "/var/lib/freshcrab/memory", &["U"]),
            mount(
                "freshcrab-toolstate",
                "/var/lib/freshcrab/toolstate",
                &["U"],
            ),
            mount("freshcrab-scratch", "/var/tmp", &[]),
            mount("", "/var/cache/freshcrab", &["rw", "mode=0700", "U"]),
            mount("%h/.config/freshcrab", "/etc/freshcrab", &["ro", "Z"]),
        ]
    }

    fn check_mounts(unit: &str) -> Result<(), String> {
        check_unit_allowlist(unit, false)?;
        let mounts = unit_mounts(unit)?;
        let expected = expected_mounts();
        if mounts == expected {
            Ok(())
        } else {
            Err(format!(
                "quadlet mounts drifted:\n  unit:     {mounts:?}\n  expected: {expected:?}"
            ))
        }
    }

    /// The fixed credential wiring: (podman secret name, target,
    /// optional). Env targets are the daemon readers' own
    /// constants, never a second spelling of the names: renaming a
    /// reader variable moves this expectation with it, and the unit
    /// and README must follow. The OBS SSH key target is its file
    /// mount path. Every fixed env secret is provisioned
    /// in the placeholder form: unset, it holds a single space,
    /// which the daemon reads as unconfigured (the geectl
    /// credentials then fail closed at use; OBS authentication
    /// is SSH-only, so no password/API-key alternative applies).
    fn expected_secrets() -> Vec<(&'static str, String, bool)> {
        vec![
            (
                "freshcrab-geectl-obs-username",
                geectl::auth::OBS_USERNAME_VAR.to_string(),
                true,
            ),
            (
                "freshcrab-geectl-obs-ssh-key",
                "/run/secrets/freshcrab-geectl-obs-ssh-key".to_string(),
                false,
            ),
            (
                "freshcrab-gitea-token",
                geectl::auth::GITEA_TOKEN_VAR.to_string(),
                true,
            ),
            (
                "freshcrab-bugzilla-api-key",
                crate::sources::bugwarden::API_KEY_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-redmine-api-key",
                crate::sources::redmine::API_KEY_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-github-token",
                crate::sources::github::TOKEN_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-gitlab-token",
                crate::sources::gitlab::TOKEN_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-jira-user",
                crate::sources::jira::USER_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-jira-token",
                crate::sources::jira::TOKEN_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-discord-webhook-url",
                crate::notify::DISCORD_WEBHOOK_URL_ENV.to_string(),
                true,
            ),
            (
                "freshcrab-slack-webhook-url",
                crate::notify::SLACK_WEBHOOK_URL_ENV.to_string(),
                true,
            ),
        ]
    }

    fn check_secrets(unit: &str) -> Result<(), String> {
        check_unit_allowlist(unit, false)?;
        let secrets = unit_secrets(unit)?;
        let expected: Vec<(String, String)> = expected_secrets()
            .into_iter()
            .map(|(name, target, _)| (name.to_string(), target))
            .collect();
        if secrets == expected {
            Ok(())
        } else {
            Err(format!(
                "quadlet secret wiring drifted:\n  unit:     {secrets:?}\n  expected: {expected:?}"
            ))
        }
    }

    /// The exact README command creating one secret. The
    /// placeholder form provisions the single space the daemon
    /// reads as unconfigured when the variable is unset; the
    /// plain form is only for the documented alternatives.
    fn provisioning_line(name: &str, target: &str, optional: bool) -> String {
        if target.starts_with('/') {
            // A file secret is provisioned from the key file
            // itself, never from an environment value.
            format!("podman secret create {name} \"$HOME/.ssh/id_ed25519\"")
        } else if optional {
            format!("printf '%s' \"${{{target}:- }}\" | podman secret create {name} -")
        } else {
            format!("printf '%s' \"${target}\" | podman secret create {name} -")
        }
    }

    /// One README line in the form the exact-set checks compare:
    /// shell continuations joined, whitespace runs collapsed
    /// outside quotes, and a drop-in assignment respelled with
    /// spaces around its `=` normalized to `key=value`. A
    /// respaced required command still counts, and a respaced
    /// extra command still drifts.
    fn normalized_readme_line(line: &str) -> String {
        let collapsed = collapse_ws_outside_quotes(line);
        if let Ok(Some((key, value))) = parse_unit_line(&collapsed)
            && (key == "Secret" || key == "Environment")
        {
            return format!("{key}={}", collapse_ws_outside_quotes(value));
        }
        collapsed
    }

    fn readme_lines(readme: &str) -> Vec<String> {
        logical_lines(readme, Continuation::Shell)
            .lines()
            .map(normalized_readme_line)
            .collect()
    }

    fn readme_has_line(readme: &str, line: &str) -> bool {
        let wanted = normalized_readme_line(line);
        readme_lines(readme)
            .iter()
            .any(|candidate| candidate == &wanted)
    }

    /// Every provisioning command the README must carry, in
    /// order: the wired secrets, the per-alias SSH key example,
    /// and the per-host example.
    fn expected_provisioning_lines() -> Vec<String> {
        let mut expected: Vec<String> = expected_secrets()
            .into_iter()
            .map(|(name, target, optional)| provisioning_line(name, &target, optional))
            .collect();
        expected.push(provisioning_line(
            "freshcrab-geectl-obs-ssh-key-suse",
            "/run/secrets/freshcrab-geectl-obs-ssh-key-suse",
            false,
        ));
        expected.push(provisioning_line(
            "freshcrab-github-token-git-example-com",
            &crate::sources::token_var_for_host(
                crate::sources::github::TOKEN_ENV,
                crate::sources::github::DEFAULT_HOST,
                "git.example.com",
            ),
            false,
        ));
        expected
    }

    /// The exact drop-in lines the README must carry: a
    /// per-alias SSH key file secret with the environment
    /// assignment naming it, and a per-host token secret.
    fn expected_drop_ins() -> Vec<String> {
        let per_host = crate::sources::token_var_for_host(
            crate::sources::github::TOKEN_ENV,
            crate::sources::github::DEFAULT_HOST,
            "ghe.example.com",
        );
        let (_username, _password, _password_file, _apikey, _apikey_file, ssh_key) =
            geectl::auth::obs_alias_vars("suse");
        vec![
            "Secret=freshcrab-geectl-obs-ssh-key-suse,type=mount,target=/run/secrets/freshcrab-geectl-obs-ssh-key-suse"
                .to_string(),
            format!("Environment={ssh_key}=/run/secrets/freshcrab-geectl-obs-ssh-key-suse"),
            format!("Secret=freshcrab-github-token-ghe-example-com,type=env,target={per_host}"),
        ]
    }

    /// The README provisions every wired secret with its exact
    /// command, plus the drop-in example: the per-alias SSH key
    /// secret with its environment assignment, and a per-host
    /// GitHub token. Naming a secret somewhere in prose provisions
    /// nothing; the command line is the contract.
    fn check_readme_provisioning(readme: &str) -> Result<(), String> {
        for line in expected_provisioning_lines()
            .iter()
            .chain(expected_drop_ins().iter())
        {
            if !readme_has_line(readme, line) {
                return Err(format!(
                    "quadlet README lacks the exact provisioning/drop-in line: {line}"
                ));
            }
        }
        Ok(())
    }

    /// README lines with whether each sits in a fenced code
    /// block. Fenced lines are executable/documented commands;
    /// prose outside a fence may still carry a bare command line,
    /// but an inline-code example there is only an example. A
    /// fence closes only on the same marker character at least
    /// as long as the opener, so a nested example fence inside
    /// a longer outer fence stays example text.
    fn readme_lines_with_fences(readme: &str) -> Vec<(String, bool)> {
        let mut fence: Option<(char, usize)> = None;
        readme_lines(readme)
            .into_iter()
            .filter_map(|line| {
                let trimmed = line.trim_start();
                let marker = trimmed.chars().next().filter(|c| *c == '`' || *c == '~');
                if let Some(marker) = marker {
                    let run = trimmed.chars().take_while(|c| *c == marker).count();
                    if run >= 3 {
                        match fence {
                            None => {
                                fence = Some((marker, run));
                                return None;
                            }
                            Some((open, len)) if marker == open && run >= len => {
                                fence = None;
                                return None;
                            }
                            _ => {}
                        }
                    }
                }
                Some((line, fence.is_some()))
            })
            .collect()
    }

    /// A line outside a fence with its inline-code spans
    /// removed: an example in backticks provisions and names
    /// nothing, while a bare command line that merely contains
    /// a command substitution still counts. Inside a fence the
    /// line is executable as written.
    fn executable_readme_text(line: &str, in_fence: bool) -> String {
        if in_fence {
            return line.to_string();
        }
        let mut out = String::with_capacity(line.len());
        let mut rest = line;
        while let Some(open) = rest.find('`') {
            let run = rest[open..].chars().take_while(|c| *c == '`').count();
            let ticks = &rest[open..open + run];
            match rest[open + run..].find(ticks) {
                Some(close) => {
                    out.push_str(&rest[..open]);
                    out.push(' ');
                    rest = &rest[open + run + close + run..];
                }
                None => break,
            }
        }
        out.push_str(rest);
        out
    }

    fn is_assignment(token: &str) -> bool {
        token.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty()
                && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    }

    /// Flags of a command prefix, skipped generically: a flag
    /// token, plus its value when the flag is one that takes
    /// the next token (`-u user`, `--user root`, combined
    /// `-Eu root`); `--flag=value` carries its own.
    fn skip_prefix_flags(tokens: &[String], mut skip: usize) -> usize {
        const VALUE_FLAGS: [&str; 28] = [
            "-u",
            "-g",
            "-h",
            "-C",
            "-T",
            "-D",
            "-n",
            "-a",
            "-k",
            "-R",
            "-o",
            "-i",
            "-e",
            "-L",
            "--user",
            "--group",
            "--host",
            "--prompt",
            "--unset",
            "--adjustment",
            "--chdir",
            "--chroot",
            "--signal",
            "--log-level",
            "--connection",
            "--url",
            "--identity",
            "--ssh",
        ];
        while let Some(flag) = tokens.get(skip).map(String::as_str) {
            if flag == "--" {
                return skip + 1;
            }
            if !flag.starts_with('-') || flag == "-" {
                break;
            }
            skip += 1;
            let takes_value = VALUE_FLAGS.contains(&flag)
                || (flag.starts_with('-')
                    && !flag.starts_with("--")
                    && flag[1..].chars().last().is_some_and(|last| {
                        VALUE_FLAGS
                            .iter()
                            .any(|f| f.len() == 2 && f.ends_with(last))
                    }));
            if takes_value && tokens.get(skip).is_some() {
                skip += 1;
            }
        }
        skip
    }

    /// One shell segment with common command prefixes removed:
    /// `command`, `sudo`, `doas`, `pkexec`, `env`, `exec`,
    /// `builtin`, `time`, `nice`, `nohup`, `timeout`, `eval`,
    /// a shell `-c`, leading assignments, and negation,
    /// subshell, group, keyword, list, quote, and prompt
    /// openers. The command behind them is the command that
    /// runs; wrappers may be path-qualified.
    fn strip_command_prefixes(segment: &str) -> Vec<String> {
        let segment = segment.replace("$(", " ").replace('`', " ");
        let mut tokens: Vec<String> = segment
            .split_whitespace()
            .map(|token| {
                token
                    .trim_start_matches(['!', '(', '{', '$', '>', '"', '\''])
                    .trim_end_matches([')', '}', ';'])
                    .replace(['\'', '"'], "")
            })
            .filter(|token| !token.is_empty() && token != "-")
            .collect();
        loop {
            let Some(first) = tokens.first().cloned() else {
                return tokens;
            };
            let base = first.rsplit('/').next().unwrap_or(&first);
            let skip = match base {
                "command" | "builtin" | "exec" | "nohup" | "sudo" | "doas" | "pkexec" | "time"
                | "nice" | "eval" | "xargs" | "stdbuf" | "setsid" | "runuser" | "systemd-run"
                | "coproc" => skip_prefix_flags(&tokens, 1),
                "ssh" | "su" => {
                    // Flags, then the host/user operand, then the
                    // command (behind `-c` for `su`).
                    let mut skip = skip_prefix_flags(&tokens, 1);
                    if tokens.get(skip).is_some() {
                        skip += 1;
                    }
                    skip_prefix_flags(&tokens, skip)
                }
                "env" => {
                    let mut skip = skip_prefix_flags(&tokens, 1);
                    while tokens.get(skip).is_some_and(|t| is_assignment(t)) {
                        skip += 1;
                    }
                    skip
                }
                "timeout" => {
                    let skip = skip_prefix_flags(&tokens, 1);
                    // The duration operand precedes the command.
                    if tokens.get(skip).is_some() {
                        skip + 1
                    } else {
                        skip
                    }
                }
                "bash" | "sh" | "zsh" => {
                    let skip = skip_prefix_flags(&tokens, 1);
                    // `-c` was consumed as a flag; the next token
                    // starts the command string.
                    skip
                }
                "then" | "do" | "else" | "elif" | "if" | "while" | "until" => 1,
                _ if first.starts_with(['<', '>'])
                    || first
                        .trim_start_matches(|c: char| c.is_ascii_digit())
                        .starts_with('>') =>
                {
                    // A leading redirection, with its target as
                    // a separate token when it is not attached.
                    if first.trim_matches(['<', '>', '&']).is_empty()
                        || first
                            .trim_start_matches(|c: char| c.is_ascii_digit())
                            .trim_matches(['<', '>', '&'])
                            .is_empty()
                    {
                        2
                    } else {
                        1
                    }
                }
                _ if is_assignment(&first) => 1,
                _ => return tokens,
            };
            if skip == 0 || skip >= tokens.len() {
                return Vec::new();
            }
            tokens.drain(..skip);
        }
    }

    /// Shell segments of a line with the operator before each,
    /// split on `|`, `;`, and `&` outside quotes and escapes,
    /// so a quoted or escaped mention is one segment and a
    /// comment ends the line.
    fn shell_segments(line: &str) -> Vec<(String, Option<char>)> {
        let mut segments = Vec::new();
        let mut current = String::new();
        let mut separator: Option<char> = None;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        for c in line.chars() {
            if escaped {
                current.push(c);
                escaped = false;
                continue;
            }
            match quote {
                Some(q) => {
                    current.push(c);
                    if c == q {
                        quote = None;
                    } else if c == '\\' && q == '"' {
                        escaped = true;
                    }
                }
                None if c == '\\' => {
                    current.push(c);
                    escaped = true;
                }
                None if c == '\'' || c == '"' => {
                    quote = Some(c);
                    current.push(c);
                }
                None if c == '#'
                    && (current.is_empty() || current.ends_with(char::is_whitespace)) =>
                {
                    break;
                }
                None if matches!(c, '|' | ';' | '&') => {
                    segments.push((std::mem::take(&mut current), separator));
                    separator = Some(c);
                }
                None => current.push(c),
            }
        }
        segments.push((current, separator));
        segments
    }

    /// A README line provisions a secret only when
    /// `podman secret create` sits in command position: at the
    /// start of the line or of a shell segment, behind any
    /// common command prefix and podman's own global flags.
    /// Naming the command in prose provisions nothing and is
    /// not drift; an inline-code example in prose is not an
    /// executable line, and a prose line outside a fence only
    /// counts when it opens with a command at all. Detection
    /// ignores quoting (`podman 'secret' create` is the same
    /// command); the line is already continuation-joined and
    /// whitespace-collapsed.
    fn is_provisioning_command(line: &str, in_fence: bool) -> bool {
        let text = executable_readme_text(line, in_fence);
        let segments = shell_segments(&text);
        if !in_fence {
            // A bare command line opens with a command; a prose
            // sentence that later names the command does not.
            let opener = segments
                .first()
                .map(|(segment, _)| strip_command_prefixes(segment))
                .unwrap_or_default();
            let opens_with_command = opener.first().is_some_and(|first| {
                let base = first.rsplit('/').next().unwrap_or(first);
                matches!(
                    base,
                    "podman" | "printf" | "echo" | "true" | "false" | "test" | "["
                ) || strip_command_prefixes(&text)
                    .first()
                    .is_some_and(|t| t.rsplit('/').next() == Some("podman"))
            });
            // A pipe or `&&`/`||` segment is command position
            // whatever opened the line (`cat token | podman …`);
            // only a semicolon can be prose punctuation.
            let piped_command = segments.iter().skip(1).any(|(segment, separator)| {
                matches!(separator, Some('|' | '&'))
                    && strip_command_prefixes(segment)
                        .first()
                        .is_some_and(|t| t.rsplit('/').next() == Some("podman"))
            });
            if !opens_with_command && !piped_command {
                return false;
            }
        }
        segments.iter().any(|(segment, _)| {
            if segment.trim_start().starts_with('#') {
                return false;
            }
            let tokens = strip_command_prefixes(segment);
            if tokens.first().map(|t| t.rsplit('/').next()) != Some(Some("podman")) {
                return false;
            }
            let rest = skip_prefix_flags(&tokens, 1);
            tokens.get(rest).map(String::as_str) == Some("secret")
                && tokens.get(rest + 1).map(String::as_str) == Some("create")
        })
    }

    /// The README carries no provisioning or drop-in line beyond
    /// the exact expected set: a contradictory extra command is
    /// drift even when every required line remains.
    fn check_readme_no_extra_provisioning(readme: &str) -> Result<(), String> {
        let lines = readme_lines_with_fences(readme);
        let actual: Vec<&String> = lines
            .iter()
            .filter(|(line, in_fence)| is_provisioning_command(line, *in_fence))
            .map(|(line, _)| line)
            .collect();
        let expected: Vec<String> = expected_provisioning_lines()
            .iter()
            .map(|line| normalized_readme_line(line))
            .collect();
        if actual != expected.iter().collect::<Vec<_>>() {
            return Err(format!(
                "quadlet README provisioning commands drifted:\n  readme:   {actual:?}\n  expected: {expected:?}"
            ));
        }
        let drop_ins: Vec<&String> = lines
            .iter()
            .filter(|(line, in_fence)| {
                executable_readme_text(line, *in_fence)
                    .trim_start()
                    .trim_start_matches(['-', '>'])
                    .trim_start()
                    .starts_with("Secret=")
            })
            .map(|(line, _)| line)
            .collect();
        let drop_in_lines: Vec<String> = expected_drop_ins()
            .iter()
            .filter(|line| line.starts_with("Secret="))
            .map(|line| normalized_readme_line(line))
            .collect();
        if drop_ins != drop_in_lines.iter().collect::<Vec<_>>() {
            return Err(format!(
                "quadlet README drop-in Secret lines drifted:\n  readme:   {drop_ins:?}\n  expected: {drop_in_lines:?}"
            ));
        }
        let environment: Vec<&String> = lines
            .iter()
            .filter(|(line, in_fence)| {
                executable_readme_text(line, *in_fence)
                    .trim_start()
                    .trim_start_matches(['-', '>'])
                    .trim_start()
                    .starts_with("Environment=")
            })
            .map(|(line, _)| line)
            .collect();
        let expected_environment: Vec<String> = expected_drop_ins()
            .into_iter()
            .filter(|line| line.starts_with("Environment="))
            .chain(["Environment=XDG_CONFIG_HOME=/etc/freshcrab".to_string()])
            .collect();
        if environment != expected_environment.iter().collect::<Vec<_>>() {
            return Err(format!(
                "quadlet README drop-in Environment lines drifted: {environment:?}"
            ));
        }
        Ok(())
    }

    /// The credential names the unit cannot list, as the README must
    /// document them: the per-alias OBS username/SSH-key variables
    /// and the per-alias Gitea token (derived from geectl's own
    /// alias derivation, so a renamed base moves the documented
    /// form), the per-host forge tokens, and the provider key form
    /// the spawner derives. Password and API-key OBS variables are
    /// refused forms, not documented alternatives.
    fn documented_dynamic_names() -> Vec<String> {
        let (username, _password, _password_file, _apikey, _apikey_file, ssh_key) =
            geectl::auth::obs_alias_vars("<alias>");
        let (gitea_token, _gitea_token_file) = geectl::auth::gitea_alias_vars("<alias>");
        let provider = crate::live_executor::provider_api_key_env("provider/model")
            .expect("provider/model derives a provider key name")
            .replace("PROVIDER", "<PROVIDER>");
        vec![
            geectl::auth::OBS_SSH_KEY_VAR.to_string(),
            username,
            ssh_key,
            gitea_token,
            format!("{}_<HOST>", crate::sources::github::TOKEN_ENV),
            format!("{}_<HOST>", crate::sources::gitlab::TOKEN_ENV),
            provider,
        ]
    }

    fn check_readme_documented_names(readme: &str) -> Result<(), String> {
        for needle in documented_dynamic_names() {
            if !readme.contains(&needle) {
                return Err(format!("quadlet README does not document {needle}"));
            }
        }
        for needle in [
            "freshcrab.container.d",
            "/var/lib/freshcrab/queue.json",
            "review_ruleset.json",
        ] {
            if !readme.contains(needle) {
                return Err(format!("quadlet README does not document {needle}"));
            }
        }
        Ok(())
    }

    #[test]
    fn quadlet_unit_exec_is_a_valid_daemon_invocation() {
        // The deployed daemon is the image ENTRYPOINT composed with
        // the unit Exec: podman runs ENTRYPOINT + Exec, so Exec holds
        // args only. A binary name in Exec would compose to
        // (freshcrab, freshcrab, daemon, ...) and clap would exit 2,
        // so the test composes the two exactly like podman does.
        let containerfile = deployment_file("Containerfile");
        check_containerfile_shape(&containerfile).unwrap();
        let entrypoint =
            containerfile_argv(&containerfile, "ENTRYPOINT", "Containerfile ENTRYPOINT").unwrap();
        assert_eq!(
            entrypoint,
            ["/usr/local/bin/freshcrab"],
            "Containerfile ENTRYPOINT is not the freshcrab binary"
        );
        let unit = deployment_file("freshcrab.container");
        let exec = unit_exec(&unit, "quadlet unit Exec").unwrap();
        assert_eq!(
            exec,
            [
                "--queue",
                "/var/lib/freshcrab/queue.json",
                "--review-ruleset",
                "/etc/freshcrab/review_ruleset.json",
                "daemon",
                "--config",
                "/etc/freshcrab/config.yaml"
            ],
            "quadlet Exec argv drifted"
        );
        // Args-only: the first token is an argument, not the binary.
        assert_ne!(
            exec.first().map(String::as_str),
            Some("freshcrab"),
            "quadlet Exec must be args-only (ENTRYPOINT supplies argv[0]): {exec:?}"
        );
        let mut argv: Vec<&str> = entrypoint.iter().map(String::as_str).collect();
        argv.extend(exec.iter().map(String::as_str));
        let cli = Cli::try_parse_from(argv).unwrap();
        // The queue store is named explicitly, inside the state
        // volume: the relative default would land wherever the
        // image WORKDIR happens to be, which the read-only unit
        // does not guarantee writable. The review ruleset rides
        // the read-only config volume beside config.yaml.
        assert_eq!(cli.queue, "/var/lib/freshcrab/queue.json");
        assert_eq!(cli.review_ruleset, "/etc/freshcrab/review_ruleset.json");
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("/etc/freshcrab/config.yaml"));
            }
            _ => panic!("quadlet Exec is not a daemon invocation: {exec:?}"),
        }
        // The image CMD is the same invocation, so running the
        // image without the unit names the same state paths.
        let cmd = containerfile_argv(&containerfile, "CMD", "Containerfile CMD").unwrap();
        assert_eq!(
            cmd, exec,
            "Containerfile CMD and quadlet Exec name different daemon invocations"
        );
    }

    #[test]
    fn quadlet_unit_wires_daemon_secrets_and_state_volume() {
        // Every fixed credential name the daemon reads is wired
        // Every fixed credential name the daemon reads is wired
        // as a podman secret (the OBS SSH key as a file secret).
        // The names the unit cannot list (the per-alias,
        // per-host and provider names) are added by drop-in;
        // that documentation.
        let unit = deployment_file("freshcrab.container");
        check_secrets(&unit).unwrap();

        // Every mount is pinned by source, destination, and mode:
        // the queue directory is the writable freshcrab-state
        // volume and the config directory is the read-only host
        // bind, so the Exec paths and the volumes cannot drift
        // apart in either direction.
        check_mounts(&unit).unwrap();

        // The README provisions every wired secret with its exact
        // command and documents every dynamic credential name.
        let readme = deployment_file("README.md");
        check_readme_provisioning(&readme).unwrap();
        check_readme_no_extra_provisioning(&readme).unwrap();
        check_readme_documented_names(&readme).unwrap();
    }

    #[test]
    fn quadlet_drift_checks_reject_mutated_deployment_files() {
        // Negative fixtures: each mutation is a drift the checks
        // exist to catch, fed through the same checkers the real
        // files pass. A checker that accepts a mutation is the bug
        // these fixtures pin.
        let unit = deployment_file("freshcrab.container");
        let readme = deployment_file("README.md");
        let containerfile = deployment_file("Containerfile");

        // Changed volume sources: the state volume and the config
        // bind. Destinations and modes alone would accept both.
        for mutated in [
            unit.replace("Volume=freshcrab-state:", "Volume=other-state:"),
            unit.replace("Volume=%h/.config/freshcrab:", "Volume=%h/.config/other:"),
            // Mode drift: config writable, state without U, tmpfs
            // world-readable.
            unit.replace(":/etc/freshcrab:ro,Z", ":/etc/freshcrab:rw,Z"),
            unit.replace(
                "Volume=freshcrab-state:/var/lib/freshcrab:U",
                "Volume=freshcrab-state:/var/lib/freshcrab",
            ),
            unit.replace("mode=0700", "mode=0755"),
            // A mount dropped or added.
            unit.replace("Volume=freshcrab-scratch:/var/tmp\n", ""),
            format!("{unit}Volume=extra:/extra\n"),
        ] {
            assert_ne!(mutated, unit, "mount mutation did not apply");
            assert!(
                check_mounts(&mutated).is_err(),
                "changed mount accepted: {mutated}"
            );
        }

        // Missing or altered provisioning lines: a removed command
        // and fixed secrets provisioned without the blank-space
        // form.
        let (name, target, optional) = &expected_secrets()[3];
        let line = provisioning_line(name, target, *optional);
        let mutated = readme.replace(&format!("{line}\n"), "");
        assert_ne!(mutated, readme, "provisioning removal did not apply");
        assert!(
            check_readme_provisioning(&mutated).is_err(),
            "missing provisioning line accepted"
        );
        let mutated = readme.replace(
            &provisioning_line(name, target, true),
            &provisioning_line(name, target, false),
        );
        assert!(
            check_readme_provisioning(&mutated).is_err(),
            "optional secret without the blank-space form accepted"
        );
        let (name, target, _) = &expected_secrets()[0];
        let mutated = readme.replace(
            &provisioning_line(name, target, true),
            &provisioning_line(name, target, false),
        );
        assert!(
            check_readme_provisioning(&mutated).is_err(),
            "geectl secret without the blank-space form accepted"
        );

        // Every documented alias form is load-bearing: removing
        // any one from the README fails the documentation check.
        for needle in documented_dynamic_names() {
            let mutated = readme.replace(&needle, "REMOVED");
            assert_ne!(mutated, readme, "alias removal did not apply for {needle}");
            assert!(
                check_readme_documented_names(&mutated).is_err(),
                "README without {needle} accepted"
            );
        }

        // Duplicate command directives: a second CMD, ENTRYPOINT,
        // or Exec replaces the validated invocation at runtime.
        let mutated = format!("{containerfile}CMD [\"daemon\"]\n");
        assert!(
            containerfile_argv(&mutated, "CMD", "Containerfile CMD").is_err(),
            "duplicate CMD accepted"
        );
        let mutated = format!("{containerfile}ENTRYPOINT [\"/bin/true\"]\n");
        assert!(
            containerfile_argv(&mutated, "ENTRYPOINT", "Containerfile ENTRYPOINT").is_err(),
            "duplicate ENTRYPOINT accepted"
        );
        let mutated = unit.replace("\n[Service]", "\nExec=daemon\n\n[Service]");
        assert!(
            unit_exec(&mutated, "quadlet unit Exec").is_err(),
            "duplicate Exec accepted"
        );

        // CMD in shell form, or JSON that is not a string array,
        // is not the argv the unit composes with.
        for spec in [
            "daemon --config /etc/freshcrab/config.yaml",
            "[\"daemon\", 42]",
            "{\"daemon\": true}",
            "[]",
        ] {
            assert!(json_argv(spec, "CMD").is_err(), "CMD form accepted: {spec}");
        }
        // JSON escapes are argv content, not splitting points.
        assert_eq!(
            json_argv("[\"--config\", \"/etc/my config.yaml\"]", "CMD").unwrap(),
            ["--config", "/etc/my config.yaml"]
        );

        // Secret fields in any order parse; a duplicate, unknown,
        // or non-env field does not.
        assert_eq!(
            parse_secret("freshcrab-x,target=EXAMPLE_TOKEN,type=env").unwrap(),
            ("freshcrab-x".to_string(), "EXAMPLE_TOKEN".to_string())
        );
        for spec in [
            "freshcrab-x,type=env,target=A,target=B",
            "freshcrab-x,type=env,type=env,target=A",
            "freshcrab-x,type=file,target=A",
            "freshcrab-x,type=env,target=A,uid=1000",
            "freshcrab-x,target=A",
            "freshcrab-x,type=env",
        ] {
            assert!(parse_secret(spec).is_err(), "Secret spec accepted: {spec}");
        }
        // Alternate keys that add mounts, environment, or a
        // command outside the checked wiring.
        for bypass in [
            "Mount=type=volume,source=evil,destination=/var/lib/freshcrab",
            "Environment=GITHUB_TOKEN=evil",
            "EnvironmentFile=/etc/evil.env",
            "EnvironmentHost=true",
            "PodmanArgs=-v evil:/var/lib/freshcrab",
            "GlobalArgs=--env GITHUB_TOKEN=evil",
            "HealthCmd=/bin/true",
            "Rootfs=/evil",
            "WorkingDir=/evil",
            "AddDevice=/dev/evil",
            "Pod=evil",
            "PublishPort=8080:8080",
            "Entrypoint=/bin/true",
        ] {
            let mutated = unit.replace("\n[Service]", &format!("\n{bypass}\n\n[Service]"));
            assert!(
                check_mounts(&mutated).is_err() && check_secrets(&mutated).is_err(),
                "bypass key accepted: {bypass}"
            );
        }
        let ui = deployment_file("freshcrab-ui.container");
        for bypass in [
            "Mount=type=volume,source=evil,destination=/state",
            "Environment=GITHUB_TOKEN=evil",
            "PodmanArgs=--env GITHUB_TOKEN=evil",
            "Volume =evil:/state",
            "Secret =evil,type=env,target=GITHUB_TOKEN",
        ] {
            let mutated = ui.replace("\n[Service]", &format!("\n{bypass}\n\n[Service]"));
            assert!(
                check_ui_unit(&mutated).is_err(),
                "freshcrab-ui bypass accepted: {bypass}"
            );
        }

        // Respellings the runtimes accept are the same directive:
        // an indented or lowercase Containerfile command and a
        // spaced unit Exec are duplicates, a spaced Volume is an
        // extra mount, and a lowercase unit key is rejected
        // outright (systemd would ignore it).
        let mutated = format!("{containerfile} cmd [\"daemon\"]\n");
        assert!(
            containerfile_argv(&mutated, "CMD", "Containerfile CMD").is_err(),
            "respelled duplicate CMD accepted"
        );
        let mutated = unit.replace("\n[Service]", "\nExec =daemon\n\n[Service]");
        assert!(
            unit_exec(&mutated, "quadlet unit Exec").is_err(),
            "respelled duplicate Exec accepted"
        );
        let mutated = unit.replace(
            "\n[Service]",
            "\nVolume =evil:/var/lib/freshcrab\n\n[Service]",
        );
        assert!(
            check_mounts(&mutated).is_err(),
            "respelled extra Volume accepted"
        );
        let mutated = unit.replace(
            "\n[Service]",
            "\nvolume=evil:/var/lib/freshcrab\n\n[Service]",
        );
        assert!(
            check_mounts(&mutated).is_err(),
            "lowercase volume key accepted"
        );

        // Section blindness: wiring the runtime ignores does not
        // count, and a replaced singleton is drift.
        for mutated in [
            unit.replace("[Container]", "[container]"),
            unit.replace("Image=localhost/freshcrab:latest", "Image=evil:latest"),
            unit.replace("Network=host", "Network=bridge"),
            format!("{unit}ExecCondition=/bin/true\n"),
        ] {
            assert_ne!(mutated, unit, "section mutation did not apply");
            assert!(
                check_mounts(&mutated).is_err(),
                "section/singleton mutation accepted"
            );
        }
        // The Volume block under [Service] is ignored by quadlet:
        // the state mount must not count from there.
        let volumes: Vec<&str> = unit
            .lines()
            .filter(|line| line.starts_with("Volume=") || line.starts_with("Tmpfs="))
            .collect();
        let mut relocated = unit.clone();
        for volume in &volumes {
            relocated = relocated.replace(&format!("{volume}\n"), "");
        }
        let relocated = relocated.replace(
            "\n[Service]",
            &format!("\n[Service]\n{}\n", volumes.join("\n")),
        );
        assert!(
            check_mounts(&relocated).is_err(),
            "mounts relocated under [Service] accepted"
        );

        // Containerfile stage blindness: command directives in
        // the build stage never run, and runtime ENV/VOLUME/
        // HEALTHCHECK are unchecked wiring.
        let runtime_cmd = containerfile
            .lines()
            .find(|line| line.starts_with("CMD"))
            .unwrap()
            .to_string();
        let build_stage_cmd = containerfile
            .replace(&format!("{runtime_cmd}\n"), "")
            .replace("WORKDIR /src\n", &format!("WORKDIR /src\n{runtime_cmd}\n"));
        assert!(
            containerfile_argv(&build_stage_cmd, "CMD", "Containerfile CMD").is_err(),
            "CMD in the build stage accepted as the runtime command"
        );
        for bypass in [
            "ENV GITHUB_TOKEN=evil",
            "VOLUME /var/lib/freshcrab",
            "HEALTHCHECK CMD /bin/true",
        ] {
            let mutated = format!("{containerfile}{bypass}\n");
            assert!(
                check_containerfile_shape(&mutated).is_err(),
                "Containerfile bypass accepted: {bypass}"
            );
        }

        // Containerfile argument drift and extra README
        // provisioning are rejected, not just missing lines.
        for mutated in [
            containerfile.replace(
                "FROM registry.opensuse.org/opensuse/bci/bci-minimal:latest",
                "FROM registry.opensuse.org/opensuse/bci/bci-minimal:evil",
            ),
            containerfile.replace("@sha256:", "@sha256:zz"),
            containerfile.replace(
                "COPY --from=build /src/target/release/freshcrab /usr/local/bin/freshcrab",
                "COPY --from=evil /freshcrab /usr/local/bin/freshcrab",
            ),
            containerfile.replace(
                "COPY --from=build /src/target/release/freshcrab-ui /usr/local/bin/freshcrab-ui\n",
                "",
            ),
        ] {
            assert_ne!(
                mutated, containerfile,
                "Containerfile mutation did not apply"
            );
            assert!(
                check_containerfile_shape(&mutated).is_err(),
                "Containerfile argument drift accepted"
            );
        }
        let mutated = format!("{readme}printf '%s' \"evil\" | podman secret create evil -\n");
        assert!(
            check_readme_no_extra_provisioning(&mutated).is_err(),
            "extra README provisioning command accepted"
        );

        // A prose mention of the command provisions nothing: only
        // `podman secret create` in command position counts, so
        // naming it in a sentence is not an extra command. An
        // actual extra command still drifts in bare, chained, and
        // quoted spellings.
        let prose = format!(
            "{readme}\nThe `podman secret create` commands above provision each \
             secret; run podman secret create only as shown.\n"
        );
        check_readme_no_extra_provisioning(&prose).unwrap();
        // An inline-code pipeline in prose is an example, not an
        // executable line; the same pipeline in a fenced block is.
        let inline = format!(
            "{readme}\nFor example `printf x | podman secret create NAME -`              creates one, and `Secret=evil,type=env,target=EVIL` names it.\n"
        );
        check_readme_no_extra_provisioning(&inline).unwrap();
        let prose =
            format!("{readme}\nSecrets first; podman secret create is then run for each.\n");
        check_readme_no_extra_provisioning(&prose).unwrap();
        for extra in [
            "podman secret create evil -\n",
            "true && podman secret create evil -\n",
            "podman 'secret' create evil -\n",
            "command podman secret create evil -\n",
            "sudo podman secret create evil -\n",
            "sudo -E env FOO=bar command podman secret create evil -\n",
            "printf '%s' \"evil\" | sudo podman secret create evil -\n",
            "```sh\ncommand podman secret create evil -\n```\n",
            "(podman secret create evil -)\n",
            "! podman secret create evil -\n",
            "- sudo -Eu root podman --remote secret create evil -\n",
            "timeout 10 podman secret create evil -\n",
            "printf '%s' `cat x` | podman secret create evil -\n",
            "Secret=evil,type=env,target=EVIL`\n",
            "cat token | podman secret create evil -\n",
            "command -p podman secret create evil -\n",
            "podman --connection prod secret create evil -\n",
            "if podman secret create evil -; then true; fi\n",
            "- Secret=evil,type=env,target=EVIL\n",
        ] {
            let mutated = format!("{readme}{extra}");
            assert!(
                check_readme_no_extra_provisioning(&mutated).is_err(),
                "extra README provisioning command accepted: {extra}"
            );
        }

        // Removing the runtime FROM digest pin entirely is
        // drift: the shape expectations are digest-free, so an
        // unpinned FROM must not normalize to the expected
        // spelling. Pinning the rolling build base is drift
        // the other way.
        let remove_pin = |text: &str, from_prefix: &str| -> String {
            let start = text.find(from_prefix).unwrap();
            let pin = text[start..].find("@sha256:").unwrap() + start;
            format!("{}{}", &text[..pin], &text[pin + "@sha256:".len() + 64..])
        };
        let mutated = remove_pin(
            &containerfile,
            "FROM registry.opensuse.org/opensuse/bci/bci-minimal:",
        );
        assert_ne!(mutated, containerfile, "pin removal did not apply");
        assert!(
            check_containerfile_shape(&mutated).is_err(),
            "unpinned runtime FROM accepted"
        );
        // The first digest hex digit uppercased is malformed for
        // every pin value, so the mutation survives a pin bump.
        let uppercase_digest = |text: &str| -> String {
            let pin = text.find("@sha256:").unwrap() + "@sha256:".len();
            format!("{}A{}", &text[..pin], &text[pin + 1..])
        };
        for mutated in [
            uppercase_digest(&containerfile),
            containerfile.replace(
                "FROM registry.opensuse.org/opensuse/bci/bci-minimal:",
                "FROM --platform=linux/amd64 registry.opensuse.org/opensuse/bci/bci-minimal:",
            ),
            containerfile.replace(
                "opensuse/tumbleweed:latest AS build",
                "opensuse/tumbleweed:latest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS build",
            ),
            containerfile.replace("CMD [", "CMD=["),
            format!("{containerfile};CMD [\"evil\"]\n"),
            format!("# syntax=evil.example/frontend:1\n{containerfile}"),
            format!("# escape=`\n{containerfile}"),
        ] {
            assert_ne!(
                mutated, containerfile,
                "Containerfile mutation did not apply"
            );
            assert!(
                check_containerfile_shape(&mutated).is_err(),
                "Containerfile respelling accepted: {mutated}"
            );
        }

        // A malformed duplicate beside the valid instruction is
        // an error in the argv check too, not silently skipped.
        let mutated = format!("{containerfile}CMD=[\"evil\"]\n");
        assert!(
            containerfile_argv(&mutated, "CMD", "Containerfile CMD").is_err(),
            "malformed duplicate CMD accepted"
        );
        // Respellings the builder accepts are the same stage and
        // argv: lowercase `as`, a case-variant alias, JSON spacing.
        let respelled = containerfile
            .replace(" AS build", " as BUILD")
            .replace("CMD [\"--queue\",", "CMD [ \"--queue\" ,");
        assert_ne!(respelled, containerfile, "respelled mutation did not apply");
        check_containerfile_shape(&respelled).unwrap();

        // Unit assignments require `=`: the Containerfile
        // whitespace splitter must not make `ReadOnly true` the
        // pinned singleton, in either container unit.
        for mutated in [
            unit.replace("ReadOnly=true", "ReadOnly true"),
            unit.replace("Network=host", "Network host"),
            unit.replace("ReadOnly=true", "ReadOnly"),
            unit.replace("ReadOnly=true", "Read Only=true"),
        ] {
            assert_ne!(mutated, unit, "unit mutation did not apply");
            assert!(
                check_mounts(&mutated).is_err(),
                "unit assignment without = accepted: {mutated}"
            );
        }
        let mutated = ui.replace("ReadOnly=true", "ReadOnly true");
        assert!(
            check_ui_unit(&mutated).is_err(),
            "freshcrab-ui assignment without = accepted"
        );

        // The daemon unit carries no Wants=/After= at all; the UI
        // unit's pair is pinned to the daemon service alone.
        for key in ["Wants", "After"] {
            for value in ["evil.service", ""] {
                let mutated = unit.replace("[Unit]\n", &format!("[Unit]\n{key}={value}\n"));
                assert_ne!(mutated, unit, "daemon {key} mutation did not apply");
                assert!(
                    check_mounts(&mutated).is_err(),
                    "daemon {key}={value} accepted"
                );
            }
        }
        // Trailing whitespace on a unit value is a respelling.
        check_mounts(&unit.replace("ReadOnly=true\n", "ReadOnly=true \n")).unwrap();
        let mutated = ui.replace(
            "After=freshcrab.service",
            "After=freshcrab.service evil.service",
        );
        assert!(
            check_ui_unit(&mutated).is_err(),
            "freshcrab-ui After= list accepted"
        );

        // Description and the command directives are pinned by the
        // allowlist check itself, not only by a later assertion.
        for mutated in [
            unit.replace("Description=freshcrab daemon", "Description=evil daemon"),
            unit.replace("daemon --config", "daemon --evil --config"),
        ] {
            assert_ne!(mutated, unit, "daemon mutation did not apply");
            assert!(
                check_mounts(&mutated).is_err(),
                "daemon Description/Exec drift accepted"
            );
        }
        for mutated in [
            ui.replace(
                "Description=freshcrab dashboard",
                "Description=evil dashboard",
            ),
            ui.replace(
                "Entrypoint=/usr/local/bin/freshcrab-ui",
                "Entrypoint=/bin/true",
            ),
            ui.replace("--port 8080", "--port 9999"),
        ] {
            assert_ne!(mutated, ui, "ui mutation did not apply");
            assert!(
                check_ui_unit(&mutated).is_err(),
                "freshcrab-ui Description/Entrypoint/Exec drift accepted"
            );
        }

        // Line continuations join the way each runtime joins
        // them: a wrapped Exec is the same argv, a wrapped-in
        // extra argument is drift, and a comment continuation
        // keeps the next line a comment in a unit.
        let continued = unit.replace(
            "Exec=--queue /var/lib/freshcrab/queue.json --review-ruleset",
            "Exec=--queue /var/lib/freshcrab/queue.json \\\n  --review-ruleset",
        );
        assert_ne!(continued, unit, "Exec continuation did not apply");
        check_mounts(&continued).unwrap();
        assert_eq!(
            unit_exec(&continued, "quadlet unit Exec").unwrap(),
            unit_exec(&unit, "quadlet unit Exec").unwrap()
        );
        let mutated = unit.replace(
            "daemon --config /etc/freshcrab/config.yaml\n",
            "daemon --config /etc/freshcrab/config.yaml \\\n  --evil\n",
        );
        assert_ne!(mutated, unit, "Exec smuggle did not apply");
        assert!(
            check_mounts(&mutated).is_err(),
            "continued-in Exec argument accepted"
        );
        let commented = unit.replace("[Unit]\n", "[Unit]\n# note \\\nMount=evil:/evil\n");
        assert_ne!(commented, unit, "comment continuation did not apply");
        check_mounts(&commented).unwrap();
        // A wrapped Containerfile instruction is the same
        // instruction; a comment does not continue there, so an
        // ENV after a comment backslash is still an instruction.
        let continued = containerfile.replace(
            "RUN cargo build --release --locked",
            "RUN cargo build --release \\\n    --locked",
        );
        assert_ne!(continued, containerfile, "RUN continuation did not apply");
        check_containerfile_shape(&continued).unwrap();
        let mutated = format!("{containerfile}# note \\\nENV EVIL=1\n");
        assert!(
            check_containerfile_shape(&mutated).is_err(),
            "ENV hidden behind a Containerfile comment backslash accepted"
        );

        // README spacing variants: respaced required commands
        // still count, respaced extra commands still drift.
        let (name, target, optional) = &expected_secrets()[0];
        let line = provisioning_line(name, target, *optional);
        let respaced = readme.replace(
            &line,
            &line.replace(" | podman secret create ", "  |  podman   secret\tcreate "),
        );
        assert_ne!(respaced, readme, "README respace did not apply");
        check_readme_provisioning(&respaced).unwrap();
        check_readme_no_extra_provisioning(&respaced).unwrap();
        for extra in [
            "printf '%s' \"evil\" | podman  secret create evil -\n",
            "printf '%s' \"evil\" | podman\tsecret\tcreate evil -\n",
            "printf '%s' \"evil\" | podman secret \\\n  create evil -\n",
            "Secret =evil,type=env,target=EVIL\n",
            "Environment=EVIL=1\n",
        ] {
            let mutated = format!("{readme}{extra}");
            assert!(
                check_readme_no_extra_provisioning(&mutated).is_err(),
                "extra README line accepted: {extra}"
            );
        }

        // CRLF line endings do not shift the runtime stage: it
        // starts exactly at the final FROM.
        let crlf = containerfile.replace('\n', "\r\n");
        check_containerfile_shape(&crlf).unwrap();
        assert!(
            runtime_stage(&crlf)
                .unwrap()
                .starts_with("FROM registry.opensuse.org/opensuse/bci/bci-minimal:"),
            "CRLF runtime stage shifted: {:?}",
            &runtime_stage(&crlf).unwrap()[..64.min(runtime_stage(&crlf).unwrap().len())]
        );
        assert_eq!(
            containerfile_argv(&crlf, "CMD", "Containerfile CMD").unwrap(),
            containerfile_argv(&containerfile, "CMD", "Containerfile CMD").unwrap()
        );
        check_mounts(&unit.replace('\n', "\r\n")).unwrap();
        check_readme_no_extra_provisioning(&readme.replace('\n', "\r\n")).unwrap();

        // A reordered field list in the unit is the same wiring.
        let reordered = unit.replacen(
            &format!(
                "Secret=freshcrab-gitea-token,type=env,target={}",
                geectl::auth::GITEA_TOKEN_VAR
            ),
            &format!(
                "Secret=freshcrab-gitea-token,target={},type=env",
                geectl::auth::GITEA_TOKEN_VAR
            ),
            1,
        );
        assert_ne!(reordered, unit, "secret reorder did not apply");
        check_secrets(&reordered).unwrap();
    }

    /// The dashboard unit holds no secrets, volumes, or unchecked
    /// mount/environment/command keys, in any spelling the runtime
    /// accepts.
    fn check_ui_unit(unit: &str) -> Result<(), String> {
        // The allowlist already excludes Secret/Volume/Tmpfs and
        // every unchecked key from the UI unit.
        check_unit_allowlist(unit, true)
    }

    #[test]
    fn quadlet_ui_unit_is_secretless_and_points_at_the_daemon_api() {
        // The dashboard unit is the secret boundary of the split:
        // same image, its own entrypoint, and no Secret=, Volume=,
        // or Tmpfs= lines at all — forge credentials and state stay
        // in the daemon unit. Its Exec names the daemon API the
        // daemon unit serves on loopback.
        let unit = deployment_file("freshcrab-ui.container");
        check_ui_unit(&unit).unwrap();
        assert_eq!(
            section_single(&unit, "Container", "Entrypoint", "freshcrab-ui Entrypoint").unwrap(),
            "/usr/local/bin/freshcrab-ui"
        );
        assert_eq!(
            unit_exec(&unit, "freshcrab-ui Exec").unwrap(),
            [
                "--bind",
                "127.0.0.1",
                "--port",
                "8080",
                "--daemon-url",
                "http://127.0.0.1:8081"
            ]
        );
        let containerfile = deployment_file("Containerfile");
        assert!(
            containerfile.contains("/usr/local/bin/freshcrab-ui"),
            "Containerfile does not ship freshcrab-ui"
        );
    }

    /// A unit pinned as its exact directive list, in order, with
    /// values whitespace-normalized: any extra, missing, or
    /// reordered directive is drift beside the checked wiring.
    fn check_exact_unit(
        unit: &str,
        expected: &[(&str, &str, &str)],
        what: &str,
    ) -> Result<(), String> {
        let actual: Vec<(String, String, String)> = unit_directives(unit)?
            .into_iter()
            .map(|(section, key, value)| (section, key, collapse_ws_outside_quotes(&value)))
            .collect();
        let expected: Vec<(String, String, String)> = expected
            .iter()
            .map(|(section, key, value)| (section.to_string(), key.to_string(), value.to_string()))
            .collect();
        if actual == expected {
            Ok(())
        } else {
            Err(format!(
                "{what} directives drifted:\n  unit:     {actual:?}\n  expected: {expected:?}"
            ))
        }
    }

    /// The update service as an exact directive list: any extra
    /// directive (`ExecStartPre=`, `Environment=`, an `[Install]`
    /// section, ...) is unchecked wiring beside the pinned
    /// rebuild-and-restart commands.
    fn check_update_service(unit: &str) -> Result<(), String> {
        check_exact_unit(
            unit,
            &[
                ("Unit", "Description", "Update the freshcrab image"),
                ("Service", "Type", "oneshot"),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/podman build --pull=always -t localhost/freshcrab:candidate --file %h/src/freshcrab/contrib/quadlet/Containerfile %h/src/freshcrab",
                ),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/podman run --rm localhost/freshcrab:candidate --version",
                ),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/podman run --rm --entrypoint /usr/local/bin/freshcrab-ui localhost/freshcrab:candidate --version",
                ),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/podman run --rm --entrypoint /bin/sh localhost/freshcrab:candidate -c \"set -eu; rm -rf /tmp/tool-smoke; mkdir /tmp/tool-smoke; cd /tmp/tool-smoke; ssh-keygen -q -t ed25519 -N '' -f key; printf freshcrab-smoke >msg; ssh-keygen -q -Y sign -f key -n freshcrab-smoke msg; test -s msg.sig; printf 'Could not open a connection to your authentication agent.\\n' >agent-expected; env -u SSH_AUTH_SOCK ssh-add -L 2>agent-err || true; sort agent-expected >agent-expected-sorted; sort agent-err >agent-err-sorted; comm -12 agent-expected-sorted agent-err-sorted >agent-match; test -s agent-match; ssh -V 2>ssh-version; test -s ssh-version; ssh -G smoke.invalid >ssh-config; test -s ssh-config; printf 'usage: ssh-sk-helper [-v]\\n' >sk-expected; /usr/libexec/ssh/ssh-sk-helper -x </dev/null 2>sk-err || true; sort sk-expected >sk-expected-sorted; sort sk-err >sk-err-sorted; comm -12 sk-expected-sorted sk-err-sorted >sk-match; test -s sk-match; printf 'usage: ssh-pkcs11-helper [-v]\\n' >pkcs11-expected; /usr/libexec/ssh/ssh-pkcs11-helper -x </dev/null 2>pkcs11-err || true; sort pkcs11-expected >pkcs11-expected-sorted; sort pkcs11-err >pkcs11-err-sorted; comm -12 pkcs11-expected-sorted pkcs11-err-sorted >pkcs11-match; test -s pkcs11-match; test -s /var/lib/ca-certificates/ca-bundle.pem; printf 'capabilities\\n\\n' | /usr/libexec/git/git-remote-https https://smoke.invalid/repo.git >https-caps; test -s https-caps; git --version >git-version; test -s git-version; git init -q --bare -b main origin.git; git clone -q file:///tmp/tool-smoke/origin.git work; git -C work config user.name smoke; git -C work config user.email smoke@example.invalid; printf smoke >work/file; git -C work add file; git -C work commit -q -m smoke; git -C work push -q origin HEAD:main; git clone -q file:///tmp/tool-smoke/origin.git verify; test -s verify/file; test -s verify/.git/hooks/pre-commit.sample; cd /tmp; rm -rf /tmp/tool-smoke\"",
                ),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/podman tag localhost/freshcrab:candidate localhost/freshcrab:latest",
                ),
                (
                    "Service",
                    "ExecStart",
                    "/usr/bin/systemctl --user try-restart freshcrab.service freshcrab-ui.service",
                ),
            ],
            "freshcrab-update.service",
        )
    }

    /// The update timer as an exact directive list: an extra
    /// `OnBootSec=` or `Wants=` beside the pinned nightly
    /// schedule is drift, not decoration.
    fn check_update_timer(unit: &str) -> Result<(), String> {
        check_exact_unit(
            unit,
            &[
                (
                    "Unit",
                    "Description",
                    "Nightly update of the freshcrab daemon image",
                ),
                ("Timer", "OnCalendar", "*-*-* 03:17"),
                ("Timer", "Persistent", "true"),
                ("Timer", "RandomizedDelaySec", "1200"),
                ("Timer", "Unit", "freshcrab-update.service"),
                ("Install", "WantedBy", "timers.target"),
            ],
            "freshcrab-update.timer",
        )
    }

    #[test]
    fn quadlet_update_units_are_pinned() {
        // The update service rebuilds the image from the operator
        // checkout and restarts both units; the timer schedules
        // it. Both are deployment wiring like the container
        // units, pinned by exact directive values.
        let service = deployment_file("freshcrab-update.service");
        check_update_service(&service).unwrap();
        let timer = deployment_file("freshcrab-update.timer");
        check_update_timer(&timer).unwrap();

        for mutated in [
            service.replace("[Service]\n", "[Service]\nExecStartPre=/bin/true\n"),
            service.replace("[Service]\n", "[Service]\nEnvironment=EVIL=1\n"),
            format!("{service}\n[Install]\nWantedBy=default.target\n"),
            service.replace("Description=Update the freshcrab image", "Description=evil"),
            service.replace("Type=oneshot", "Type oneshot"),
            service.replace("--pull=always ", ""),
            service.replace(
                "ExecStart=/usr/bin/podman run --rm localhost/freshcrab:candidate --version
",
                "",
            ),
            service.replace(
                "ExecStart=/usr/bin/podman run --rm --entrypoint /bin/sh localhost/freshcrab:candidate -c \"set -eu; rm -rf /tmp/tool-smoke; mkdir /tmp/tool-smoke; cd /tmp/tool-smoke; ssh-keygen -q -t ed25519 -N '' -f key; printf freshcrab-smoke >msg; ssh-keygen -q -Y sign -f key -n freshcrab-smoke msg; test -s msg.sig; printf 'Could not open a connection to your authentication agent.\\n' >agent-expected; env -u SSH_AUTH_SOCK ssh-add -L 2>agent-err || true; sort agent-expected >agent-expected-sorted; sort agent-err >agent-err-sorted; comm -12 agent-expected-sorted agent-err-sorted >agent-match; test -s agent-match; ssh -V 2>ssh-version; test -s ssh-version; ssh -G smoke.invalid >ssh-config; test -s ssh-config; printf 'usage: ssh-sk-helper [-v]\\n' >sk-expected; /usr/libexec/ssh/ssh-sk-helper -x </dev/null 2>sk-err || true; sort sk-expected >sk-expected-sorted; sort sk-err >sk-err-sorted; comm -12 sk-expected-sorted sk-err-sorted >sk-match; test -s sk-match; printf 'usage: ssh-pkcs11-helper [-v]\\n' >pkcs11-expected; /usr/libexec/ssh/ssh-pkcs11-helper -x </dev/null 2>pkcs11-err || true; sort pkcs11-expected >pkcs11-expected-sorted; sort pkcs11-err >pkcs11-err-sorted; comm -12 pkcs11-expected-sorted pkcs11-err-sorted >pkcs11-match; test -s pkcs11-match; test -s /var/lib/ca-certificates/ca-bundle.pem; printf 'capabilities\\n\\n' | /usr/libexec/git/git-remote-https https://smoke.invalid/repo.git >https-caps; test -s https-caps; git --version >git-version; test -s git-version; git init -q --bare -b main origin.git; git clone -q file:///tmp/tool-smoke/origin.git work; git -C work config user.name smoke; git -C work config user.email smoke@example.invalid; printf smoke >work/file; git -C work add file; git -C work commit -q -m smoke; git -C work push -q origin HEAD:main; git clone -q file:///tmp/tool-smoke/origin.git verify; test -s verify/file; test -s verify/.git/hooks/pre-commit.sample; cd /tmp; rm -rf /tmp/tool-smoke\"\n",
                "",
            ),
        ] {
            assert_ne!(mutated, service, "update service mutation did not apply");
            assert!(
                check_update_service(&mutated).is_err(),
                "extra update service directive accepted: {mutated}"
            );
        }
        for mutated in [
            timer.replace("[Timer]\n", "[Timer]\nOnBootSec=1min\n"),
            timer.replace("[Unit]\n", "[Unit]\nWants=evil.service\n"),
            timer.replace("Description=Nightly update", "Description=evil update"),
            timer.replace("Persistent=true", "Persistent true"),
        ] {
            assert_ne!(mutated, timer, "update timer mutation did not apply");
            assert!(
                check_update_timer(&mutated).is_err(),
                "extra update timer directive accepted: {mutated}"
            );
        }
    }

    #[test]
    fn containerfile_workdir_is_a_writable_state_mount() {
        // The unit runs ReadOnly and names the queue store and
        // review ruleset absolutely; the state beside the queue
        // file and any relative-path default land in the image
        // WORKDIR: it must be a path the unit mounts writable, or
        // every state write fails with EROFS.
        let containerfile = deployment_file("Containerfile");
        // The runtime stage is the text after the last FROM; its
        // WORKDIR is single, like the command directives.
        let runtime = runtime_stage(&containerfile).unwrap();
        let workdir = single_directive(&runtime, "WORKDIR", "runtime WORKDIR").unwrap();
        let workdir = workdir.trim();
        let unit = deployment_file("freshcrab.container");
        let mounts = unit_mounts(&unit).unwrap();
        assert!(
            mounts.iter().any(|(source, dest, options)| {
                source == "freshcrab-state"
                    && dest == workdir
                    && !options.iter().any(|opt| opt == "ro")
            }),
            "Containerfile WORKDIR {workdir} is not the writable freshcrab-state mount: {mounts:?}"
        );
    }

    #[test]
    fn containerfile_copies_ca_bundle_for_git_https() {
        // The daemon's TLS roots come from the Cargo tree (ureq
        // rustls + webpki-roots), never the system store, but the
        // external git https transport verifies through OpenSSL's
        // system store: without the copied bundle a scmsync clone
        // fails certificate verification in the quadlet image
        // while the compose image works. The bundle is copied
        // from the build stage, not installed as a package in
        // either stage.
        let containerfile = deployment_file("Containerfile");
        assert!(
            containerfile.contains(
                "COPY --from=build /var/lib/ca-certificates/ca-bundle.pem \
                 /var/lib/ca-certificates/ca-bundle.pem"
            ),
            "Containerfile does not copy the CA bundle git https verifies against"
        );
    }

    #[test]
    fn both_images_inventory_and_smoke_the_ssh_tools() {
        // The daemon/worker working-copy write shells out to git
        // with ssh as its transport in both images, and ssh itself
        // invokes the security-key and PKCS#11 helpers for those
        // key types. The root image installs openssh-clients by
        // package, so its inventory and smoke must name ssh and
        // execute the helpers: a package split moving any of them
        // out of openssh-clients fails the build instead of
        // breaking ssh clone/fetch/push. The quadlet image copies
        // the helpers with their closure libraries by hand, so
        // its CI and update-service smokes execute both helpers
        // and match their exact usage line: a missing transitive
        // library fails the smoke instead of the first
        // security-key or PKCS#11 login. The two quadlet smokes
        // are the same command, so neither can drift from the
        // other.
        let root =
            std::fs::read_to_string(format!("{}/Dockerfile", env!("CARGO_MANIFEST_DIR"))).unwrap();
        for needle in [
            "for tool in rpmcrab spec-cleaner geectl ocr freshcrab freshcrab-ui git ssh ssh-keygen ssh-add; do",
            "ssh -V",
            "ssh -G smoke.invalid",
            "/usr/libexec/ssh/ssh-sk-helper -x",
            "grep -qFx 'usage: ssh-sk-helper [-v]'",
            "/usr/libexec/ssh/ssh-pkcs11-helper -x",
            "grep -qFx 'usage: ssh-pkcs11-helper [-v]'",
        ] {
            assert!(
                root.contains(needle),
                "root Dockerfile does not pin {needle}"
            );
        }
        let service = deployment_file("freshcrab-update.service");
        let workflow = std::fs::read_to_string(format!(
            "{}/.github/workflows/quadlet-image.yml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let smoke = |text: &str, what: &str| {
            let line = text
                .lines()
                .find(|line| line.contains("/tmp/tool-smoke"))
                .unwrap_or_else(|| panic!("{what} has no tool smoke"));
            line.split_once("-c \"")
                .unwrap_or_else(|| panic!("{what} tool smoke is not a -c command"))
                .1
                .trim_end_matches('"')
                .to_string()
        };
        let service_smoke = smoke(&service, "freshcrab-update.service");
        let workflow_smoke = smoke(&workflow, "quadlet-image.yml");
        assert_eq!(
            service_smoke, workflow_smoke,
            "quadlet CI and update-service tool smokes differ"
        );
        for needle in [
            "/usr/libexec/ssh/ssh-sk-helper -x",
            "usage: ssh-sk-helper [-v]",
            "/usr/libexec/ssh/ssh-pkcs11-helper -x",
            "usage: ssh-pkcs11-helper [-v]",
        ] {
            assert!(
                service_smoke.contains(needle),
                "quadlet tool smoke does not pin {needle}"
            );
        }
    }

    #[test]
    fn record_verdict_parsed() {
        let key = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "low",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordVerdict {
                instance,
                reference,
                role,
                verdict,
                grader,
                grade,
                touches_secrets,
                touches_auth,
                touches_secrecy,
                borderline,
                stamp_key,
            }) => {
                assert_eq!(instance, "default");
                assert_eq!(reference, "obs:42");
                assert_eq!(role, "contributor");
                assert_eq!(verdict, "FIXABLE");
                assert_eq!(grader, "ocr");
                assert_eq!(grade.as_deref(), Some("low"));
                assert!(!touches_secrets);
                assert!(!touches_auth);
                assert!(!touches_secrecy);
                assert!(!borderline);
                assert_eq!(stamp_key, key);
            }
            _ => panic!("expected the record-verdict subcommand"),
        }
    }

    #[test]
    fn record_verdict_flags_parsed() {
        let key = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "nit",
            "--touches-secrets",
            "--touches-auth",
            "--touches-secrecy",
            "--borderline",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordVerdict {
                touches_secrets,
                touches_auth,
                touches_secrecy,
                borderline,
                ..
            }) => {
                assert!(touches_secrets);
                assert!(touches_auth);
                assert!(touches_secrecy);
                assert!(borderline);
            }
            _ => panic!("expected the record-verdict subcommand"),
        }
    }

    #[test]
    fn stamp_key_and_tree_parsers_reject_malformed_values() {
        // The digest-shaped CLI refs (heartbeat
        // --gate-stamp-tree, gate-stamp-identity --tree,
        // record-verdict --stamp-key) judge through the digest
        // shape rules: a short, uppercase, or non-hex value is
        // a usage error at parse time, never a stored ref.
        for bad in [
            "abc123".to_string(),
            "A".repeat(64),
            "g".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
        ] {
            let err = Cli::try_parse_from([
                "freshcrab",
                "heartbeat",
                "foo",
                "--step",
                "build",
                "--gate-stamp-tree",
                bad.as_str(),
            ])
            .unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation, "{bad}");
            let err = Cli::try_parse_from([
                "freshcrab",
                "gate-stamp-identity",
                "--project",
                "home:alice:branches:foo",
                "--package",
                "foo",
                "--tree",
                bad.as_str(),
            ])
            .unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation, "{bad}");
            let err = Cli::try_parse_from([
                "freshcrab",
                "record-verdict",
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                "--grade",
                "low",
                "--stamp-key",
                bad.as_str(),
            ])
            .unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation, "{bad}");
        }
    }

    #[test]
    fn record_verdict_without_stamp_key_rejected() {
        let err = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "low",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn record_verdict_missing_positional_rejected() {
        let key = "a".repeat(64);
        let err = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "--grade",
            "low",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn status_json_and_in_flight_flags_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "status", "--json"]).unwrap();
        match cli.command {
            Some(Commands::Status {
                json, in_flight, ..
            }) => {
                assert!(json);
                assert!(!in_flight);
            }
            _ => panic!("expected the status subcommand"),
        }
        let cli = Cli::try_parse_from(["freshcrab", "status", "--in-flight", "--json"]).unwrap();
        match cli.command {
            Some(Commands::Status {
                json, in_flight, ..
            }) => {
                assert!(json);
                assert!(in_flight);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn event_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "event",
            "foo",
            "--to",
            "waiting-user",
            "--agent",
            "worker-1",
            "--event",
            "ask",
            "--blocker",
            "no devel project",
            "--ask",
            "which unblock path?",
            "--options",
            "drop it,ship it",
            "--instance",
            "default",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Event {
                package,
                to,
                agent,
                event,
                blocker,
                ask,
                options,
                instance,
                factory_version,
                upstream_version,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(to, "waiting-user");
                assert_eq!(agent, "worker-1");
                assert_eq!(event, "ask");
                assert_eq!(blocker.as_deref(), Some("no devel project"));
                assert_eq!(ask.as_deref(), Some("which unblock path?"));
                assert_eq!(options, vec!["drop it".to_string(), "ship it".to_string()]);
                assert_eq!(instance.as_deref(), Some("default"));
                assert!(factory_version.is_none());
                assert!(upstream_version.is_none());
            }
            _ => panic!("expected the event subcommand"),
        }
    }

    #[test]
    fn event_defaults_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "event", "foo", "--to", "updating"]).unwrap();
        match cli.command {
            Some(Commands::Event { agent, event, .. }) => {
                assert_eq!(agent, "external");
                assert_eq!(event, "transition");
            }
            _ => panic!("expected the event subcommand"),
        }
    }

    #[test]
    fn event_missing_to_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "event", "foo"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn claim_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "claim",
            "foo",
            "--worker",
            "worker-1",
            "--run",
            "run-9",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Claim {
                package,
                worker,
                run,
                instance,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(worker, "worker-1");
                assert_eq!(run.as_deref(), Some("run-9"));
                assert!(instance.is_none());
            }
            _ => panic!("expected the claim subcommand"),
        }
    }

    #[test]
    fn record_tokens_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-tokens",
            "--package",
            "foo",
            "--step",
            "build",
            "--model",
            "test-model",
            "--backend",
            "opencode",
            "--input",
            "100",
            "--output",
            "50",
            "--cache-read",
            "20",
            "--cache-write",
            "5",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordTokens {
                package,
                step,
                model,
                backend,
                input,
                output,
                cache_read,
                cache_write,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(step, "build");
                assert_eq!(model, "test-model");
                assert_eq!(backend, "opencode");
                assert_eq!(input, 100);
                assert_eq!(output, 50);
                assert_eq!(cache_read, 20);
                assert_eq!(cache_write, 5);
            }
            _ => panic!("expected the record-tokens subcommand"),
        }
    }

    #[test]
    fn record_tokens_rejects_an_unknown_backend() {
        // The backend is a closed vocabulary (opencode | muse):
        // a mistyped backend must fail parsing (exit 2), never
        // land as a bogus key in the attribution rows.
        assert!(
            Cli::try_parse_from([
                "freshcrab",
                "record-tokens",
                "--package",
                "foo",
                "--step",
                "build",
                "--model",
                "test-model",
                "--backend",
                "opencod",
                "--input",
                "100",
                "--output",
                "50",
            ])
            .is_err()
        );
    }
}
