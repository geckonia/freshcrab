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

    /// run one releaser decision (accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, or register-staging) through its gates and record the outcome in the audit trail beside the queue store; the config releaser_mode governs (disabled refuses, dry-run would-does, live executes a gate-passing decision), and the global dry-run default caps live at dry-run with the shadow audit trail — pass --live before releaser for live execution (--live is a top-level flag, not a releaser flag)
    #[command(args_override_self = true)]
    Releaser {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before releaser)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// the geectl instance alias to judge and execute against (default: the default instance)
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// the decision: accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, or register-staging
        #[arg(value_name = "decision")]
        decision: String,

        /// the request id (accept, decline, supersede, stage, unstage, exclude, unexclude)
        #[arg(long, value_name = "id")]
        request: Option<String>,

        /// why the request is declined or excluded (decline, exclude; required)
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

        /// the staging workflow project (stage, unstage, accept-staging, exclude, unexclude, register-staging)
        #[arg(long = "workflow-project", value_name = "project")]
        workflow_project: Option<String>,

        /// the staging project (stage, unstage, accept-staging, register-staging)
        #[arg(long, value_name = "project")]
        staging: Option<String>,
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
mod tests;
