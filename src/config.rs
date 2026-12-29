//! Load and validate freshcrab configuration.
//!
//! The config file is YAML, but only the documented subset is supported
//! (see `docs/runbook.md`): top-level `key: value` scalars (string,
//! integer, boolean) and top-level `key:` followed by `  - item` string
//! lists, plus the `observer:`, `planner:`, and `agent:` sections and the
//! `package_overrides:` section (one nested map per package, with a `track:`
//! map and `source_binaries_allow:` /
//! `soname_removal_allow:` lists inside it). The file is
//! parsed with noyalib; a lexical pre-pass (`check_subset_syntax`)
//! rejects the YAML the subset never allowed (inline flow syntax,
//! `0x`/`0o`/`0b` integers, leading-zero integers, YAML 1.1 booleans,
//! anchors, tags, block
//! scalars, document markers, quoted keys, indented lines outside a
//! section), so a bad config still fails fast instead of being
//! silently misread. noyalib 0.0.65 `ParserConfig::strict()`
//! plus the `DenyAnchors`/`DenyTags` policies reject only
//! anchors, custom tags and duplicate keys of the subset
//! shapes — flow syntax,
//! `0x`/leading-zero integers, YAML 1.1 booleans, core tags, block
//! scalars, document markers, quoted keys and `key:value` lines are
//! all still accepted —
//! so the pre-pass stays until upstream can reject the subset shapes.
//! The parsed tree is then validated by `validate` —
//! the domain rules (OBS names, forges, prices, priority overrides,
//! package overrides)
//! are unchanged. Quoted escapes follow YAML (double-quoted
//! escapes unescape and single-quoted `''` doubling unquotes),
//! and a bare `null` or float is not read as a string (it is
//! never a string in the subset). Shapes a lenient parser reads
//! as literal strings are rejected instead: non-decimal
//! integers (`0x10`), `+`-signed integers, YAML 1.1 booleans
//! (`True`) and unbalanced quotes. The booleans are rejected
//! even for string fields — the library reads them as
//! booleans, so quote one (`"True"`) to load it
//! as a string. An invalid non-decimal spelling (`0xZZ`) is not an
//! integer, so it still loads as a string.
//! A leading-zero integer (`010`) is refused by the pre-pass in
//! every position: YAML reads it as a string, and the subset
//! allows neither reading. Such values fail fast like any other
//! invalid value.

use crate::ident::{IdentityMembership, identity_reference, last_segment_package};
use crate::releaser::ReleaserMode;
use crate::sources::ForgeKind;
use crate::target::Target;
use crate::url::{
    HttpsBaseError, raw_authority, redact_label_for_error, redact_url_for_error,
    validate_https_base,
};
use crate::validate::{
    generated_plain_name, is_email_like, is_owner_repo, is_prebuilt_binary_artifact,
    is_project_key, listing_metadata, no_whitespace, trimmed_nonempty,
};
use geectl::obs_name::valid_obs_name;
use noyalib::compat::serde_yaml;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;

/// Error raised when the configuration is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

const KNOWN_KEYS: &[&str] = &[
    "packages",
    "exclusions",
    "watch_all_packages",
    "targets",
    "leap_cves",
    "concurrency",
    "daily_sr_cap",
    "batch_min_size",
    "max_review_actions_per_run",
    "max_review_actions_per_day",
    "max_comment_actions_per_run",
    "max_comment_actions_per_day",
    "max_request_changes_actions_per_run",
    "max_request_changes_actions_per_day",
    "max_follow_up_actions_per_run",
    "max_follow_up_actions_per_day",
    "max_accept_actions_per_run",
    "max_accept_actions_per_day",
    "review_canary_size",
    "handoff_max_respawns",
    "llm_outage_packages",
    "kill_switch",
    "report_only",
    "dry_run",
    "testing",
    "testing_graduate_after",
    "home_project",
    "factory_project",
    "review_comment_stage",
    "review_request_changes_stage",
    "review_accept_stage",
    "review_follow_up_stage",
    "releaser_mode",
    "hygiene_projects",
    "build_cycle_allowlist",
    "observer",
    "planner",
    "agent",
    "forges",
    "maintenance_gitea_host",
    "bugzilla_search",
    "bugzilla_assignees",
    "jira_search",
    "jira_assignees",
    "jira_projects",
    "jira_base_url",
    "redmine_assignees",
    "redmine_base_url",
    "github_repos",
    "cleanup_interval_hours",
    "cleanup_usage_items_threshold",
    "cleanup_usage_bytes_threshold",
    "priority_overrides",
    "package_overrides",
    "downgrade_overrides",
    "ui_bind",
    "ui_port",
    "api_bind",
    "api_port",
    "ui_base_url",
];

/// Micro-dollars per 1,000,000 tokens: the unit observer prices
/// and money caps are stored in. One micro-dollar is 1e-6 USD, so a
/// price of 1.25 USD per 1M tokens stores as 1,250,000.
pub const MICROS_PER_MILLION: u64 = 1_000_000;

/// The price of one model, in micro-dollars per 1,000,000 tokens,
/// split by token type: input (prompt) and output (completion).
/// Prices differ per model and token type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ModelPrice {
    pub input_per_million_micros: u64,
    pub output_per_million_micros: u64,
}

/// The priority class an item dispatches as: security first,
/// hotfix second, routine last. A priority override (see
/// `PriorityOverride`) promotes or demotes one item's class; the
/// class is scheduling only — it never changes authorization,
/// accept, or direct-commit rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Security,
    Hotfix,
    Routine,
}

impl Priority {
    /// Ordering rank: security (0) before hotfix (1) before routine
    /// (2).
    pub fn rank(self) -> u8 {
        match self {
            Priority::Security => 0,
            Priority::Hotfix => 1,
            Priority::Routine => 2,
        }
    }

    /// Parse the config word for a class: `security` | `hotfix` |
    /// `routine`. Anything else is not a class.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "security" => Some(Priority::Security),
            "hotfix" => Some(Priority::Hotfix),
            "routine" => Some(Priority::Routine),
            _ => None,
        }
    }

    /// The config word for a class.
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Security => "security",
            Priority::Hotfix => "hotfix",
            Priority::Routine => "routine",
        }
    }
}

/// One runtime priority override (the `priority_overrides:` list in
/// config.yaml): the item named by `handle` dispatches as
/// `priority` instead of its kind's class. A handle is a package
/// name or a review ref (`obs:<id>` /
/// `gitea:<owner>/<repo>#<number>`). Overrides are read on every
/// dispatch, so a human changes the order by editing the config
/// (or with `freshcrab prioritize`) with no restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityOverride {
    pub handle: String,
    pub priority: Priority,
}

/// One configured Leap CVE (the `leap_cves:` list in
/// config.yaml, entries spelled `package:CVE-YYYY-NNNN`, or
/// `package:CVE-YYYY-NNNN:embargoed` for an embargoed CVE): the
/// CVE the Leap watcher checks `package`'s Leap changelog for.
/// The operator list is the CVE input: a Leap-only CVE needs no
/// Factory presence and no public CVE source, and an embargoed
/// CVE is operator input only, never discovered from a public
/// source. A listed public CVE absent from the changelog queues
/// a security entry for the Leap target; a listed embargoed CVE
/// absent from the changelog queues a held entry that files
/// nothing until the operator removes the marking after
/// disclosure (see docs/leap-and-cve.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapCve {
    pub package: String,
    /// Normalized `CVE-YYYY-NNNN` (geectl `CveId` spelling).
    pub cve: String,
    /// True when the operator marked this CVE embargoed
    /// (`:embargoed` suffix): not yet disclosed, so no public
    /// surface may name it and no filing may carry it.
    #[serde(default)]
    pub embargoed: bool,
}

/// One intentional-downgrade override (the
/// `downgrade_overrides:` list in config.yaml): the recorded
/// human decision that filing `filed_evr` of `package` over
/// `target_evr` in `target_project` is intentional — a bad
/// upstream release reverted, a coordinated epoch removal.
/// The full-EVR downgrade judgement refuses every downgrade
/// with no silent path; this entry is the explicit path. It
/// binds exactly: package, target project, and both EVRs
/// (`[epoch:]version[-release]`), so it
/// authorizes that one downgrade and no other — a different
/// filed or target EVR refuses again. Each leg binds the
/// package name that leg files under (gate/changelog: the
/// plan package; review/filing: the SR target package;
/// forward: the Factory package) against that leg's target
/// project, so a renamed package records one entry per leg
/// name/target pair it crosses. `decided_by` and `reason`
/// are the audit record: logged at the gate, filing, and
/// forward, and recorded as a skip in review grading. Config
/// is operator-written, so recording the decision there is
/// the authenticated act; a submitter cannot grant
/// themselves an override through spec or changes text.
/// Remove the entry once the downgrade has landed: an entry
/// naming no downgrade fails config load, and a landed
/// entry left in place would re-authorize the same EVR pair
/// if it ever recurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradeOverride {
    pub package: String,
    pub target_project: String,
    pub filed_evr: String,
    pub target_evr: String,
    pub decided_by: String,
    pub reason: String,
}

/// The priority overrides prepared for per-row questions: each
/// handle's identity folds once here, so a dispatch sort or a
/// row listing never re-scans and re-folds the override list
/// per entry. The first override for an identity wins, the
/// same reading the list scan gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreparedPriorityOverrides {
    by_identity: BTreeMap<String, Priority>,
}

impl PreparedPriorityOverrides {
    /// The override for `handle`, if one is configured: a
    /// folding-forge handle spelled in another case names the
    /// same item; OBS and bare package handles stay exact
    /// (`identity_reference`).
    pub fn get(&self, handle: &str) -> Option<Priority> {
        self.by_identity.get(&identity_reference(handle)).copied()
    }

    /// The priority class `handle` dispatches as: its override
    /// when one is configured, else `default`.
    pub fn effective(&self, handle: &str, default: Priority) -> Priority {
        self.get(handle).unwrap_or(default)
    }

    /// The effective priority of one item and whether an
    /// override names it — one lookup, so the caller never
    /// reads the override twice.
    pub fn effective_with_override(&self, handle: &str, default: Priority) -> (Priority, bool) {
        match self.get(handle) {
            Some(priority) => (priority, true),
            None => (default, false),
        }
    }
}

/// One per-package watcher override (the `package_overrides:`
/// section in config.yaml): the package it names, and the fields
/// that apply to it. One override per package — a duplicate
/// package key is a config error — and the fields combine
/// conjunctively, except `skip`, which wins over every other
/// field for that package: a skipped package never yields a
/// public entry, whatever else its override says — an
/// embargoed listing beside it still lands its held entry,
/// with the public part suppressed under the skip. The watcher
/// applies these; the scope predicates (`Config::watched`,
/// `watched_repository`, `watched_bug`) do not — a skipped
/// package still reaches the watcher, so its note reaches the
/// feed instead of the package silently leaving the scope.
#[derive(Debug, Clone, PartialEq)]
pub struct PackageOverride {
    pub package: String,
    /// The upstream stream the package tracks, when it tracks one
    /// narrower than the collectors' default.
    pub track: Option<Track>,
    /// The newest upstream version that may queue: a candidate
    /// newer than this yields a note, not an entry.
    pub pin: Option<String>,
    /// The partner package a candidate is valid only with: an
    /// entry only when the partner also has a surviving entry in the
    /// same sweep.
    pub lockstep_with: Option<String>,
    /// Skip the package: the reason it never yields a public
    /// entry (an embargoed listing's held entry still lands).
    /// The reason rides the feed note, so the skip is never
    /// silent.
    pub skip: Option<String>,
    /// Exact source file names the daemon `source-binaries` gate
    /// leg allows for this package (a legitimately shipped
    /// firmware/blob file): exact names only, no globs. Empty
    /// when the field is absent.
    pub source_binaries_allow: Vec<String>,
    /// Exact sonames the daemon `soname-abi` gate leg allows
    /// this package to stop providing without a version-bump
    /// successor or an Obsoletes cover (a library removed
    /// upstream): exact names only, qualifiers as judged, no
    /// globs. Empty when the field is absent.
    pub soname_removal_allow: Vec<String>,
}

/// The upstream stream a package tracks (the `track:` map of a
/// `package_overrides:` entry): which versions count as
/// candidates for the package. Only the fields the watcher can
/// honour through its collector/upstream paths are accepted — a
/// field it cannot honour is a config error, never a silent
/// no-op (see `parse_track`).
#[derive(Debug, Clone, PartialEq)]
pub struct Track {
    /// Only candidates from this collector count (`repology`,
    /// `anitya`, `pypi`, `npm`, `crates`, or `distrowatch`).
    pub registry: Option<String>,
    /// The forge that confirms the candidate (`github` only — a
    /// GitLab checker is wired from the spec's `URL:`, not from a
    /// track); needs `repo`.
    pub forge: Option<String>,
    /// The `owner/repo` the forge checker reads; needs `forge`.
    pub repo: Option<String>,
    /// Tags must start with this prefix (e.g. `rust-v` keeps the
    /// `rusty-v8-*` stream out of a `rust` package).
    pub tag_prefix: Option<String>,
    /// Tags must match this regex — the alternative to
    /// `tag_prefix`. The version follows the match: anchor the
    /// regex to the stream prefix (e.g. `^rust-v`), never to the
    /// version itself.
    pub tag_regex: Option<String>,
}

/// The planner schedule (the `planner:` section of config.yaml):
/// how often the daemon wakes to poll the forges. The default
/// (600 seconds, ten minutes) picks new work up promptly without
/// hammering the forge APIs — each cycle is bounded reads plus the
/// queued work, never a full rescan.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannerSettings {
    /// Seconds between poll cycles. Must be >= 1: a zero interval
    /// would spin the loop with no pause.
    pub poll_interval_seconds: u64,
}

impl Default for PlannerSettings {
    fn default() -> Self {
        PlannerSettings {
            poll_interval_seconds: 600,
        }
    }
}

/// The default agent command: `opencode`.
pub const DEFAULT_AGENT_COMMAND: &str = "opencode";

/// The absolute backstop for one agent run, in seconds: 6 hours.
/// The collect step kills a run past it. One home for the number:
/// the `require_agent` absent-key
/// default below reads this.
pub const DEFAULT_AGENT_MAX_RUN_SECS: u64 = 6 * 60 * 60;

/// The default claim window for a handover backend, in seconds:
/// 20 minutes — 2 watcher cycles at the 10-minute watcher
/// cadence. A handover still `requested` past
/// it, with no fresh watcher liveness signal, means the watcher
/// never claimed it — the backend is down. One home for the
/// number: `require_agent` reads this as the default for both
/// per-backend windows, and `handover_backend_down` reads the
/// configured value.
pub const DEFAULT_CLAIM_WINDOW_SECS: u64 = 20 * 60;

/// The live-executor backend an `agent:` section selects: which
/// agent runs a dispatched item. `opencode` (the default) spawns
/// the worker container; `muse` hands the item to the Muse
/// backend through a handover file and no container is involved;
/// `external` hands the item to a generic external watcher
/// through a handover file — the watcher is out of band (an
/// `opencode serve` container, or any third-party watcher written
/// against `docs/handover-watcher.md`), so the daemon never
/// spawns it; `auto` prefers the configured primary with
/// fallback on backend-down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentBackend {
    /// The opencode worker container (default).
    #[default]
    Opencode,
    /// The Muse backend: handover file + watcher.
    Muse,
    /// A generic external watcher: handover file + watcher,
    /// container-local brief, metered usage accepted, and a
    /// configured grader identity instead of the pinned OCR
    /// delegate.
    External,
    /// Configured primary with fallback on backend-down.
    Auto,
}

impl AgentBackend {
    /// The config spelling (`opencode` | `muse` | `external` | `auto`).
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentBackend::Opencode => "opencode",
            AgentBackend::Muse => "muse",
            AgentBackend::External => "external",
            AgentBackend::Auto => "auto",
        }
    }

    /// True for the backends that hand an item over through a
    /// handover file instead of spawning a worker: the item's
    /// lifecycle is claim-by-rename, completion + verdict
    /// sidecar, and collect — never a container the daemon owns.
    pub fn is_handover(&self) -> bool {
        matches!(self, AgentBackend::Muse | AgentBackend::External)
    }

    /// True for the backends a dispatch may have spawned
    /// the worker container under: `opencode` itself, and
    /// `auto`, which may have resolved to it. A record
    /// naming a container-bearing backend may have the
    /// derived container standing with no recorded
    /// identity, so its resolution stops a container;
    /// handover backends resolve by revoke alone. The one
    /// bearing classification: record predicates and
    /// same-run unions read it instead of spelling the
    /// backend set per site, so a bearing backend can
    /// never merge down to a revoke-only record.
    pub fn container_bearing(&self) -> bool {
        matches!(self, AgentBackend::Opencode | AgentBackend::Auto)
    }
}

/// The live-executor agent settings (the `agent:` section of
/// config.yaml): how the daemon spawns one
/// agent per dispatched item. The section is optional — absent
/// means the live executor is not configured and live mode keeps
/// refusing (`DryRunExecutor`). The command is config,
/// not code: the spawner drives whatever `command`
/// names. `model` is the provider/model form (e.g.
/// `anthropic/claude-opus-4-1`) and must have a price entry in
/// `observer:` prices, or the spend cannot be accounted.
/// No `Default` impl on purpose: a default value would carry
/// empty required fields that `require_agent` itself rejects, so
/// the only way to build one is through `require_agent` (tests
/// construct it literally with an explicit backend).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSettings {
    /// The agent command. Default `opencode`.
    pub command: String,
    /// The model the agent runs on, provider/model form. Required
    /// when the section is present.
    pub model: String,
    /// The worker container image the agent runs in. Required when
    /// the section is present.
    pub container_image: String,
    /// The root the spawner creates per-run workdirs under.
    /// Required when the section is present.
    pub workdir_root: String,
    /// The absolute backstop for one agent run, in seconds.
    /// Default 6 hours; must be >= 1.
    pub max_run_secs: u64,
    /// The backend the dispatcher hands a dispatched item to.
    /// Default `opencode`.
    pub backend: AgentBackend,
    /// The opencode agent the worker runs as (`agent.agent`):
    /// passed as `--agent` on the agent command.
    /// Absent means the flag is omitted and the default agent
    /// runs. Optional; blank reads as absent.
    pub agent: Option<String>,
    /// The review-agent identity the `external` backend expects
    /// its verdict sidecar to carry (`agent.grader_prefix`):
    /// the daemon renders the expected grader as
    /// `{prefix}:{run_id}` into the handover file, and collect
    /// refuses a sidecar whose grader is anything else.
    /// Required (non-blank) when `backend` is `external`;
    /// ignored for every other backend. The prefix names the
    /// review agent, never a person: no whitespace and no `:`
    /// (the `:` separates the prefix from the run id).
    pub grader_prefix: Option<String>,
    /// The claim window for the Muse backend, in seconds: a
    /// Muse handover still `requested` past it, with no fresh
    /// watcher liveness signal, declares the Muse backend down.
    /// Default 20 minutes (`DEFAULT_CLAIM_WINDOW_SECS`); must
    /// be >= 1.
    pub muse_claim_window_secs: u64,
    /// The claim window for the external backend, in seconds:
    /// the same rule as `muse_claim_window_secs`, for the
    /// external watcher. Default 20 minutes; must be >= 1.
    pub external_claim_window_secs: u64,
    /// The hosts the worker and daemon-grader containers may
    /// reach (`agent.egress_allowlist`): the containers run with no
    /// network, and the daemon egress proxy allows only these
    /// host/port pairs. Required non-empty for the
    /// container-bearing backends (`opencode`, `auto`), and
    /// for a handover backend whose model, image, and workdir
    /// configure the opencode fallback; a handover-only
    /// section needs none. A `*.suffix` entry matches exactly
    /// one label (TLS semantics), and redirect targets need
    /// their own entries. Listing a host trusts it with
    /// whatever the worker sends, the provider key included.
    pub egress_allowlist: Vec<crate::worker_egress::EgressAllowEntry>,
}

/// Whether the three opencode fields configure the fallback
/// path, before the egress allowlist is considered: a valid
/// model shape, a container image, and a workdir root, none
/// blank. The one spelling `opencode_configured` and config
/// load share, so load can refuse a handover section whose
/// fallback fields are present but whose allowlist is not.
fn opencode_fields_configured(model: &str, container_image: &str, workdir_root: &str) -> bool {
    !model.trim().is_empty()
        && valid_model_name(model)
        && !container_image.trim().is_empty()
        && !workdir_root.trim().is_empty()
}

impl AgentSettings {
    /// Whether the opencode path can run from this section:
    /// a model, a container image, a workdir root, and a
    /// non-empty egress allowlist all present.
    /// A handover backend (`muse`, `external`) leaves them blank
    /// by design, so a handover-configured section usually
    /// answers false — the fallback to opencode is only
    /// available when they are set.
    /// The price check stays in config validation: `auto`
    /// requires a priced model at load, so a fallback under
    /// `auto` is always priced. Under a handover backend the
    /// model is never priced at spawn (the spawner checks only
    /// non-blank fields; the observer prices its own
    /// action-unit model), so a fallback there runs
    /// unpriced rather than failing.
    pub fn opencode_configured(&self) -> bool {
        // Blank (whitespace-only) counts as absent: the spawner
        // gates on trim().is_empty(), so a whitespace-only field
        // must not select the opencode path here only to fail
        // fast there. The model must also have the load-time
        // shape, spelled once in `valid_model_name` (no
        // whitespace, `:`, or `=`): under a handover backend
        // the three fields pass load unvalidated, so a
        // handover-configured model like `test model` or `a:b`
        // would select the opencode fallback here only to die
        // in the spawner instead of refusing cleanly.
        opencode_fields_configured(&self.model, &self.container_image, &self.workdir_root)
            && !self.egress_allowlist.is_empty()
    }

    /// Whether the daemon grader can run from this section:
    /// the opencode container shape (egress allowlist
    /// included: the grader container has no network, so the
    /// daemon egress proxy is its only path to the model
    /// provider) plus the `opencode` command itself. The
    /// grader spec drives the opencode CLI flags, so a
    /// handover command (`muse`, an external
    /// watcher) with model/image fields set must not spawn
    /// as a grader: it would run the wrong CLI in the
    /// container and wedge or misgrade. A path ending in
    /// `opencode` names the same command.
    pub fn grader_configured(&self) -> bool {
        self.opencode_configured()
            && std::path::Path::new(self.command.trim())
                .file_name()
                .is_some_and(|name| name == "opencode")
    }

    /// The claim window for a handover backend: the per-backend
    /// value above. A non-handover backend has no claim window,
    /// so it reads the default instead.
    pub fn claim_window_secs(&self, backend: AgentBackend) -> u64 {
        match backend {
            AgentBackend::Muse => self.muse_claim_window_secs,
            AgentBackend::External => self.external_claim_window_secs,
            _ => DEFAULT_CLAIM_WINDOW_SECS,
        }
    }
}

/// The central observer's budget settings (the `observer:`
/// section of config.yaml). Per-lab config; default unlimited —
/// unlimited is valid only for report-only and dry-run, and a live
/// run that acts on submissions refuses to run without a finite
/// budget (see `crate::observer::Observer::require_finite_for_live`).
/// No numbers are documented: the values live in the lab's own
/// config file.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ObserverSettings {
    /// Raw-token cap for the month; `None` (absent or 0) = unlimited.
    pub token_cap: Option<u64>,
    /// Monetary cap for the month, in micro-dollars; `None` = unlimited.
    pub money_cap_micros: Option<u64>,
    /// Per-model pricing, in micro-dollars per 1M tokens.
    pub model_prices: BTreeMap<String, ModelPrice>,
    /// Ledger path override; empty means `budget.json` beside the queue file.
    pub budget_file: String,
    /// The model one action unit runs on, for the per-action-unit
    /// reservation (`Observer::check_action_unit`). Empty means no
    /// model is configured: reservations are still taken, but with
    /// a zero estimate they hold nothing. A nonzero estimate needs
    /// this set to a priced model, or the spend cannot be
    /// accounted.
    pub action_unit_model: String,
    /// The input tokens one action unit is estimated to cost:
    /// the reservation holds this many tokens before the unit
    /// starts, and the commit after the unit records them as the
    /// spend (the executor reports no real usage yet — the
    /// estimate is the recorded spend until the live executor
    /// meters it). Zero (absent) means no estimate.
    pub action_unit_estimate_input_tokens: u64,
    /// The output tokens one action unit is estimated to cost,
    /// like `action_unit_estimate_input_tokens`.
    pub action_unit_estimate_output_tokens: u64,
    /// The extra input tokens each additional member of a
    /// batched coordinated release is estimated to cost beyond
    /// the first: the batch reservation is the action-unit
    /// estimate plus this increment per additional member,
    /// taken whole or not at all. Zero (absent) derives the
    /// increment from the action-unit estimate, so the batch
    /// estimate is the member count times the solo estimate.
    pub batch_per_package_estimate_input_tokens: u64,
    /// The extra output tokens per additional batch member,
    /// like `batch_per_package_estimate_input_tokens`.
    pub batch_per_package_estimate_output_tokens: u64,
}

/// The default review-action caps: the totals, the
/// per-kind caps, and the canary size, as the budget used them
/// before config carried them. One home for the numbers: the
/// `Config::default` values and the `require_capped_u32` defaults
/// in `validate` below both read these.
pub const DEFAULT_MAX_REVIEW_ACTIONS_PER_RUN: u32 = 25;
pub const DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY: u32 = 100;
pub const DEFAULT_MAX_COMMENT_ACTIONS_PER_RUN: u32 = 15;
pub const DEFAULT_MAX_COMMENT_ACTIONS_PER_DAY: u32 = 60;
pub const DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_RUN: u32 = 10;
pub const DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_DAY: u32 = 40;
pub const DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_RUN: u32 = 5;
pub const DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_DAY: u32 = 20;
pub const DEFAULT_MAX_ACCEPT_ACTIONS_PER_RUN: u32 = 15;
pub const DEFAULT_MAX_ACCEPT_ACTIONS_PER_DAY: u32 = 60;
pub const DEFAULT_REVIEW_CANARY_SIZE: u32 = 3;

/// The legacy web UI bind address and port defaults, retained
/// only so a legacy daemon config still loads during the split
/// migration. The dashboard is the separate `freshcrab-ui`
/// process now; these values do not describe a daemon listener.
/// One home for the numbers: the
/// `Config::default` values and the `require_int` absent-key
/// defaults below both read these.
pub const DEFAULT_UI_BIND: &str = "127.0.0.1";
pub const DEFAULT_UI_PORT: u16 = 8080;
pub const DEFAULT_API_BIND: &str = "127.0.0.1";
pub const DEFAULT_API_PORT: u16 = 8081;
/// The default number of concurrent runs. One home for the
/// number: the `Config::default` value, the `require_int`
/// absent-key default, and the resolver-thread cap sizing in
/// `crate::bounded_net` all read this.
pub const DEFAULT_CONCURRENCY: u32 = 3;

/// Validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub packages: Vec<String>,
    pub exclusions: Vec<String>,
    /// Scan all of Factory when the `packages` list is empty:
    /// `true` restores the broad default. Default `false`:
    /// with an empty `packages` list the poll admits only the
    /// packages the acting user maintains on OBS (direct or
    /// through a group); see
    /// `crate::pipeline::resolve_poll_maintained_packages_for_obs`.
    pub watch_all_packages: bool,
    /// Distributions to watch. Several targets run together
    /// (Factory beside Leap, two Leap releases): queue
    /// entries are keyed by (target, package, instance). A
    /// maintained Leap target runs in testing mode only (see
    /// `Config::validate_targets` and `docs/leap-and-cve.md`).
    /// Default: `[Factory]`.
    pub targets: Vec<Target>,
    /// The CVEs the Leap watcher checks, per package (the
    /// `leap_cves:` list). Empty unless a Leap target runs;
    /// a Leap target with no listed CVE is refused at
    /// startup: CSAF discovery augments the operator list
    /// inside the maintained set, but covers changes since
    /// its bootstrap window, not history.
    pub leap_cves: Vec<LeapCve>,
    pub concurrency: u32,
    /// Maximum submit requests filed per day. Default: 10;
    /// 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub daily_sr_cap: Option<u32>,
    /// Minimum size of a batched coordinated release (see
    /// `docs/batched-updates.md`): pending routine entries
    /// sharing a devel project and a factory-to-upstream version
    /// pair group into one batch at this size, and members are
    /// held from solo dispatch. The default is 8; 0 disables
    /// grouping, and a lab proving the route lowers it. 1 is
    /// refused: a batch of one is a solo submission.
    pub batch_min_size: u32,
    /// The most review actions one run may post, across both
    /// stages: the total bound the per-kind caps sit
    /// inside. Default: 25; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_review_actions_per_run: Option<u32>,
    /// The most review actions one day may post, across all runs.
    /// Default: 100; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_review_actions_per_day: Option<u32>,
    /// The most comments one run may post. Default: 15; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_comment_actions_per_run: Option<u32>,
    /// The most comments one day may post, across all runs.
    /// Default: 60; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_comment_actions_per_day: Option<u32>,
    /// The most request-changes reviews one run may post.
    /// Default: 10; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_request_changes_actions_per_run: Option<u32>,
    /// The most request-changes reviews one day may post, across
    /// all runs. Default: 40; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_request_changes_actions_per_day: Option<u32>,
    /// The most trivial-fix follow-ups one run may post.
    /// Default: 5; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_follow_up_actions_per_run: Option<u32>,
    /// The most trivial-fix follow-ups one day may post, across
    /// all runs. Default: 20; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_follow_up_actions_per_day: Option<u32>,
    /// The most accept-trivial accepts one run may post. Default: 15; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_accept_actions_per_run: Option<u32>,
    /// The most accept-trivial accepts one day may post, across
    /// all runs. Default: 60; 0 means unlimited (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_accept_actions_per_day: Option<u32>,
    /// The canary size: the first that many actions of a
    /// kind per UTC day are the canary, verified before the kind
    /// continues to its cap. Default: 3.
    pub review_canary_size: u32,
    /// Re-spawns allowed per handoff fingerprint (a stuck worker
    /// hitting the same unknown again): 1 by default, two attempts
    /// per unknown, then the entry escalates with the record. A new
    /// unknown after a decision gets its own budget.
    pub handoff_max_respawns: u32,
    /// Distinct packages with LLM-kind handoffs that declare the
    /// LLM backend down (the outage guard): 3 by default — the
    /// whole default live set failing. Lower it when `concurrency`
    /// is smaller than the threshold, raise it when it is larger.
    pub llm_outage_packages: usize,
    pub kill_switch: bool,
    /// Report-only mode: the watcher runs and the dispatcher does not.
    /// This gates ONLY the dispatcher — the watcher still enqueues, and
    /// in live mode the queue state file is still written (the queue is
    /// the watcher's staging state, not a filing). `dry_run` is
    /// the flag that keeps writes out of live state: they land
    /// in the shadow preview instead. Default: true. A config
    /// reload may turn it on, never off: leaving report-only
    /// takes a restart (see `ModeBoundary`).
    pub report_only: bool,
    /// Dry-run mode: when true, nothing live is written or filed;
    /// state mutations land in the `.dry-run` shadow preview and
    /// external actions are planned. Default true (the watcher
    /// is report-only anyway). Overridable by `--dry-run` / `--live` and
    /// by the `FRESHCRAB_DRY_RUN` env var. A config reload may turn
    /// it on, never off: going live takes a restart, with the
    /// explicit `--live` / `FRESHCRAB_DRY_RUN=false` startup
    /// override or a config that already says `dry_run: false` at
    /// startup (see `ModeBoundary`). The state namespace is the
    /// startup fork: turning it on over a live daemon engages
    /// the dry gate (would-do, no live writes) and the shadow
    /// preview persists only after a restart into it.
    pub dry_run: bool,
    /// Testing mode: when true, the daemon does the real work and
    /// files nothing — the submitter holds every filing for human
    /// review instead of filing it. Default false. Overridable by
    /// `--testing` / `--no-testing` and by the `FRESHCRAB_TESTING`
    /// env var. A config reload may turn it on, never off
    /// (see `ModeBoundary`).
    pub testing: bool,
    /// Per-package graduation threshold: the count of
    /// consecutive clean-GO testing runs that
    /// makes a package eligible for graduation. Unset means the
    /// default of one clean GO; 0 counts as unset. Reaching
    /// the threshold never graduates the package — a human still
    /// confirms with a graduation decision.
    pub testing_graduate_after: Option<u32>,
    /// The OBS home project the worker branches under (e.g.
    /// `home:<username>`): the base for the per-submission branch
    /// subprojects (`home:<username>:branches:<package>-<version>`,
    /// one per submission — see `Worker::resolve_branch_project`).
    /// Empty (the default) means "derive it from the acting OBS
    /// login" (`home:{login}`); a configured value is accepted
    /// only when it equals `home:{acting login}` — OBS
    /// authentication is SSH-only, so the acting login is the
    /// Signature username, and a config home naming another
    /// user (or set with no acting login proven) refuses. The
    /// worker needs a branch
    /// project to build an SR payload; without it, live filing
    /// escalates and dry-run planning notes the gap.
    pub home_project: String,
    /// The lab Factory-role project (`factory_project:`): empty
    /// (the default) reads `openSUSE:Factory`. A non-empty value
    /// is a bounded proof lab on a live instance: it must be a
    /// strict subproject of `home_project`, the config must run
    /// in testing mode with the Factory target only, and every
    /// devel/branch/filing project the run touches must stay
    /// inside `home_project` — the review queue, the forward
    /// leg and the cleanup sweeps do not run at all. That bound
    /// is what makes a home-only batch proof possible without
    /// noise outside the home project (docs/batched-updates.md
    /// section 8). Restart-only: a reload naming another value
    /// is refused by the mode boundary.
    pub factory_project: String,
    /// The review-queue stages (steps 5-7). Each stage is off by
    /// default and starts only on an explicit go-ahead: the
    /// comment-only stage first, then request-changes (which needs
    /// the comment stage on), then trivial-fix accept (which needs
    /// the request-changes stage on), then the grace-expiry
    /// follow-up (which needs the accept stage on). The kill
    /// switch pauses every stage. Default: all false. A config
    /// reload may turn a stage off, never on: enabling a stage
    /// takes a restart (see `ModeBoundary`).
    pub review_comment_stage: bool,
    pub review_request_changes_stage: bool,
    pub review_accept_stage: bool,
    pub review_follow_up_stage: bool,
    /// The releaser role mode (`releaser_mode:`): disabled
    /// by default, dry-run turns typed decisions into
    /// would-do lines and writes nothing, and live refuses
    /// at load — execution is not proven (see
    /// `crate::releaser` and `docs/releaser.md`). A config
    /// reload may move only toward disabled; enabling
    /// dry-run takes a restart (see `ModeBoundary`).
    pub releaser_mode: ReleaserMode,
    /// The OBS projects the hygiene sweeps skip: an
    /// explicit exclusion list for exceptions. The swept projects
    /// come from the authenticated user's project-level
    /// maintainerships instead; empty (the default) excludes
    /// nothing. Pass `--project` to sweep a different project for
    /// one run.
    pub hygiene_projects: Vec<String>,
    /// The intentional build cycles the `build-cycle` gate leg
    /// allows to close (`build_cycle_allowlist:`): one entry
    /// per known cycle, each naming every member package, a
    /// single member naming a self-cycle. Empty (the default)
    /// pre-approves nothing: a submission closing a cycle
    /// fails the gate until the operator names the whole cycle
    /// here. Validated at load — malformed and dead entries
    /// fail the load (see `validate_build_cycle_allowlist`).
    /// Reloaded with the rest of the config each cycle, so
    /// naming a bootstrap cycle needs no redeploy.
    pub build_cycle_allowlist: Vec<Vec<String>>,
    /// The central observer's budget settings (the `observer:`
    /// section): the per-lab token and money caps and the per-model
    /// pricing. Default: unlimited.
    pub observer: ObserverSettings,
    /// The planner schedule (the `planner:` section): how often
    /// the daemon wakes to poll the forges. Default: 600 seconds.
    pub planner: PlannerSettings,
    /// The live-executor agent settings (the `agent:` section):
    /// `None` when the section is absent — the live executor is
    /// not configured and live mode keeps refusing. `Some` when
    /// the section is present; the dispatcher constructs the live
    /// executor from it.
    pub agent: Option<AgentSettings>,
    /// The forges the daemon polls each cycle (`src/sources/`):
    /// any forge kind `ForgeKind` parses. Empty (the default)
    /// polls no forge; a newly listed forge is picked up on the
    /// next poll cycle, no restart. An
    /// entry may carry the instance label after a colon —
    /// `obs:api.opensuse.org` — and the queue handle keys on it
    /// (`obs:api.opensuse.org:<id>`); a bare entry keys on the
    /// forge name. Only `obs`, `gitea`, `github`, and `gitlab`
    /// entries take an instance: `obs` and `gitea` are the
    /// multi-instance forges, `github` and `gitlab` take one host
    /// label per entry, and any number of entries; the others poll
    /// one fixed host or are inert, so
    /// an instance there is a config error. Duplicate entries (same
    /// forge, same instance) are
    /// dropped at load, so a doubled entry never double-polls.
    pub forges: Vec<ForgeEntry>,
    /// The Gitea instance the maintenance Gitea arm files to: the
    /// geectl alias of the pool host (see
    /// `select_maintenance_gitea_client`). Empty (the default)
    /// names no host: with more than one buildable Gitea instance
    /// the arm refuses rather than guessing, and with one it uses
    /// that instance. When set, the arm uses the named instance
    /// when its client builds and refuses otherwise.
    pub maintenance_gitea_host: String,
    /// The Bugzilla search the bugwarden source polls
    /// (`quicksearch` text, e.g. a product/component query).
    /// Empty (the default) leaves the bugwarden source
    /// unconfigured: it reports NotConfigured and polls nothing.
    pub bugzilla_search: String,
    /// The assignee emails the bugwarden source polls for: the
    /// poll selects bugs assigned to one of these emails
    /// (Bugzilla `assigned_to`), and every matching
    /// bug enters the queue for overview and triage.
    /// Assignee-only: unassigned bugs do not enter, and an empty
    /// list (the default) leaves the source unconfigured with
    /// the search, so a search without assignees polls nothing.
    pub bugzilla_assignees: Vec<String>,
    /// The base JQL fragment the Jira source polls with:
    /// the operator's issue selection, e.g. an issuetype
    /// narrowing (`issuetype = Bug`). The source parenthesises
    /// it and appends the invariant clauses (`project IN`,
    /// `statusCategory != Done`, `assignee IN`), so an operator
    /// `OR` in the base cannot escape them. Empty (the default)
    /// leaves the Jira source unconfigured: it reports
    /// NotConfigured and polls nothing.
    pub jira_search: String,
    /// The Jira accountIds the Jira source polls for:
    /// the poll selects issues assigned to one of these
    /// accountIds (JQL `assignee IN`). Assignee-only: unassigned
    /// issues do not enter, and an empty list (the default)
    /// leaves the source unconfigured with the search, so a
    /// search without assignees polls nothing. An email address
    /// can never match a JQL assignee, so it fails at load.
    pub jira_assignees: Vec<String>,
    /// The Jira project keys the Jira source polls:
    /// the poll selects issues in one of these projects (JQL
    /// `project IN`). Empty (the default) leaves the source
    /// unconfigured: a Jira entry with no projects polls
    /// nothing, instead of polling every project the
    /// credential can see.
    pub jira_projects: Vec<String>,
    /// The Jira Cloud instance base URL, e.g.
    /// `https://<site>.atlassian.net`, validated at load as
    /// an `https` URL. Empty (the default) leaves the
    /// instance unnamed.
    pub jira_base_url: String,
    /// The Redmine user ids the Redmine source polls for: the
    /// poll selects open issues assigned to one of these ids
    /// (`assigned_to_id`), one leg per id. Assignee-only:
    /// unassigned issues do not enter, and an empty list (the
    /// default) leaves the source unconfigured, so a base URL
    /// without assignees polls nothing.
    pub redmine_assignees: Vec<u64>,
    /// The Redmine instance base URL, e.g.
    /// `https://progress.opensuse.org`, validated at load as an
    /// `https` URL. Empty (the default) leaves the instance
    /// unnamed and the source unconfigured.
    pub redmine_base_url: String,
    /// The GitHub repos the GitHub source polls (`owner/repo`
    /// spellings). Empty (the default) leaves the GitHub source
    /// unconfigured: a GitHub entry with no repos polls nothing.
    pub github_repos: Vec<String>,
    /// The per-host GitHub repo lists (`github_repos_<HOST>` keys),
    /// keyed by normalized host. The default host reads
    /// `github_repos`; any other host reads its own key, and a host
    /// with no key polls nothing — the GitHub source's
    /// `is_configured` already reads that way. The key spells the
    /// host the way the per-host token variables spell it
    /// (`github_repos_GHE_EXAMPLE_COM` for `ghe.example.com`).
    pub github_repos_by_host: BTreeMap<String, Vec<String>>,
    /// The cleanup timer interval in hours (`src/cleanup.rs`): the
    /// planner runs a cleanup when this long has passed since the
    /// last run. 168 (the default) runs it weekly; 0 disables the
    /// timer trigger, and the threshold trigger still works.
    pub cleanup_interval_hours: u32,
    /// The queue-store item count that trips the cleanup threshold
    /// trigger. 0 (the default) disables the item-count leg.
    pub cleanup_usage_items_threshold: u32,
    /// The queue-store file size in bytes that trips the cleanup
    /// threshold trigger. 0 (the default) disables the size leg.
    pub cleanup_usage_bytes_threshold: u64,
    /// The runtime priority overrides (the `priority_overrides:`
    /// list): one entry per overridden item, in file order. Empty
    /// (the default) means no item is overridden.
    pub priority_overrides: Vec<PriorityOverride>,
    /// The per-package watcher overrides (the
    /// `package_overrides:` section): one entry per overridden
    /// package, in file order. Empty (the default) means no
    /// package is overridden. Applied by the watcher sweep, not
    /// by the scope predicates — see `PackageOverride`.
    pub package_overrides: Vec<PackageOverride>,
    /// The intentional-downgrade overrides (the
    /// `downgrade_overrides:` list): one entry per recorded
    /// human decision, in file order. Empty (the default)
    /// means no downgrade is authorized. See
    /// `DowngradeOverride`.
    pub downgrade_overrides: Vec<DowngradeOverride>,
    /// Deprecated legacy dashboard bind address. Accepted so
    /// an existing daemon config still loads, then ignored:
    /// the dashboard is the separate `freshcrab-ui` process,
    /// configured with its `--bind` flag. Explicit presence is
    /// recorded in `deprecated_ui_keys` for the one startup
    /// warning. The value is still validated as an IP literal,
    /// exactly as it was when the daemon owned the listener.
    pub ui_bind: String,
    /// Deprecated legacy dashboard port. Accepted and ignored
    /// like `ui_bind`; configure `freshcrab-ui --port` instead.
    /// In particular, a legacy `ui_port: 8081` does not make
    /// the daemon bind 8081 twice: the only daemon HTTP
    /// listener is `api_bind:api_port`.
    pub ui_port: u16,
    /// Which deprecated legacy UI keys were explicitly present
    /// in the loaded config (`ui_bind`, `ui_port`, in that
    /// order). Empty for a migrated config and for
    /// `Config::default`; not itself a config key.
    pub deprecated_ui_keys: Vec<&'static str>,
    /// The daemon API bind address: the JSON/mutation listener
    /// the `freshcrab-ui` process talks to. Default `127.0.0.1`
    /// (loopback). An IP literal only. Read at
    /// startup — changing it needs a restart.
    pub api_bind: String,
    /// The daemon API port. Default `8081`. `0` disables the
    /// API listener (headless daemon; the UI then has nothing
    /// to talk to — the operator's explicit choice).
    pub api_port: u16,
    /// The base URL the notification link line points at. Unset
    /// means no UI line in notifications. Reloaded per cycle like
    /// other config — it only affects notification
    /// rendering. Trailing slashes are stripped at load.
    pub ui_base_url: Option<String>,
    /// The path this config was loaded from (`load_config`):
    /// the handover executor writes it into the handover file
    /// so an external watcher can run the heartbeat CLI against
    /// the same config. The executor absolutizes it at write
    /// time — the watcher's cwd is not the daemon's, so a
    /// relative path would be unresolvable there. Empty when the
    /// config was built from text (`load_config_text`) or by
    /// default — never a configured value, only the load path.
    /// Not a config key.
    pub path: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            packages: Vec::new(),
            exclusions: Vec::new(),
            watch_all_packages: false,
            targets: vec![Target::Factory],
            leap_cves: Vec::new(),
            concurrency: DEFAULT_CONCURRENCY,
            daily_sr_cap: Some(10),
            batch_min_size: 8,
            max_review_actions_per_run: Some(DEFAULT_MAX_REVIEW_ACTIONS_PER_RUN),
            max_review_actions_per_day: Some(DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY),
            max_comment_actions_per_run: Some(DEFAULT_MAX_COMMENT_ACTIONS_PER_RUN),
            max_comment_actions_per_day: Some(DEFAULT_MAX_COMMENT_ACTIONS_PER_DAY),
            max_request_changes_actions_per_run: Some(DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_RUN),
            max_request_changes_actions_per_day: Some(DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_DAY),
            max_follow_up_actions_per_run: Some(DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_RUN),
            max_follow_up_actions_per_day: Some(DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_DAY),
            max_accept_actions_per_run: Some(DEFAULT_MAX_ACCEPT_ACTIONS_PER_RUN),
            max_accept_actions_per_day: Some(DEFAULT_MAX_ACCEPT_ACTIONS_PER_DAY),
            review_canary_size: DEFAULT_REVIEW_CANARY_SIZE,
            handoff_max_respawns: 1,
            llm_outage_packages: crate::dispatcher::LLM_OUTAGE_PACKAGES,
            kill_switch: false,
            report_only: true,
            dry_run: true,
            testing: false,
            testing_graduate_after: None,
            home_project: String::new(),
            factory_project: String::new(),
            review_comment_stage: false,
            review_request_changes_stage: false,
            review_accept_stage: false,
            review_follow_up_stage: false,
            releaser_mode: ReleaserMode::Disabled,
            hygiene_projects: Vec::new(),
            build_cycle_allowlist: Vec::new(),
            observer: ObserverSettings::default(),
            planner: PlannerSettings::default(),
            agent: None,
            forges: Vec::new(),
            maintenance_gitea_host: String::new(),
            bugzilla_search: String::new(),
            bugzilla_assignees: Vec::new(),
            jira_search: String::new(),
            jira_assignees: Vec::new(),
            jira_projects: Vec::new(),
            jira_base_url: String::new(),
            redmine_assignees: Vec::new(),
            redmine_base_url: String::new(),
            github_repos: Vec::new(),
            github_repos_by_host: BTreeMap::new(),
            cleanup_interval_hours: 168,
            cleanup_usage_items_threshold: 0,
            cleanup_usage_bytes_threshold: 0,
            priority_overrides: Vec::new(),
            package_overrides: Vec::new(),
            downgrade_overrides: Vec::new(),
            ui_bind: DEFAULT_UI_BIND.to_string(),
            ui_port: DEFAULT_UI_PORT,
            deprecated_ui_keys: Vec::new(),
            api_bind: DEFAULT_API_BIND.to_string(),
            api_port: DEFAULT_API_PORT,
            ui_base_url: None,
            path: String::new(),
        }
    }
}

/// The watch scope for one forge, prepared for per-row
/// questions: the package list, the exclusions, and the Jira
/// project list fold once here, so admission, the search
/// plan, the signal snapshot, and every per-record scope
/// check read set membership instead of re-scanning and
/// re-folding the configured lists per row. A loop asking
/// once per row prepares once (`Config::prepare_scope`) and
/// reads this; the one-question `Config` predicates prepare
/// on the spot and delegate, so the scope rule lives once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedWatchScope {
    forge: ForgeKind,
    factory_project: String,
    packages: IdentityMembership,
    exclusions: IdentityMembership,
    jira_projects: std::collections::BTreeSet<String>,
}

impl PreparedWatchScope {
    /// The forge whose identity rule this scope reads.
    pub fn forge(&self) -> ForgeKind {
        self.forge
    }

    /// The Factory-role project this scope's devel reads name:
    /// the lab `factory_project` when set, else
    /// `openSUSE:Factory`.
    pub fn factory_project(&self) -> &str {
        &self.factory_project
    }

    /// True when the configured package list is empty: the
    /// broad default, which watches everything the exclusions
    /// do not name.
    pub fn packages_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// True when the package list names `name` under the
    /// forge's identity rule — a qualified entry, or the bare
    /// package of already-bound work.
    pub fn packages_contain(&self, name: &str) -> bool {
        self.packages.contains(name)
    }

    /// True when the exclusions name `name` under the forge's
    /// identity rule: an exclusion spelled in another case
    /// excludes the GitHub/Gitea/GitLab package it names,
    /// while OBS and every other forge stay exact. The one
    /// exclusion match admission, the search plan, the
    /// signal snapshot, and the bare-package scope read, so
    /// no site can exclude at ingest and record not-excluded
    /// in the snapshot a ruleset hold reads.
    pub fn excludes_name(&self, name: &str) -> bool {
        self.exclusions.contains(name)
    }

    /// True if the bare package is in scope: watched and not
    /// excluded. The bare package is an OBS package name, so
    /// the prepared scope for this reading is the OBS one and
    /// the match stays exact.
    pub fn watched(&self, package: &str) -> bool {
        !self.excludes_name(package) && (self.packages_empty() || self.packages.contains(package))
    }

    /// True when `repository` names an unexcluded package: a
    /// repository names a package when it carries at least one
    /// slash and no empty segment (a leading or trailing slash
    /// names no project or package, and an empty segment names
    /// none either), and the exclusions do not name that
    /// package. The target half of `repository_in_scope`, for
    /// callers deciding the bound-package half from prepared
    /// facts instead of one name.
    pub fn repository_target_admissible(&self, repository: &str) -> bool {
        let package = last_segment_package(repository);
        !package.is_empty() && !self.excludes_name(package)
    }

    /// True when a qualified target repository is in scope:
    /// `project/package` on OBS, `owner/repo` on Gitea and
    /// GitHub, the project full path on GitLab. The package
    /// is the last segment; the match is on the whole
    /// repository, never on the bare package name — a watched
    /// `foo` must not admit `attacker/foo`. Only already-bound
    /// work may also match its bare package (`work_package`).
    /// The broad default (an empty package list) watches
    /// everything except the exclusions, matched on the bare
    /// package name. A GitHub/Gitea/GitLab owner/repo folds
    /// case; OBS names stay exact.
    pub fn repository_in_scope(&self, repository: &str, work_package: Option<&str>) -> bool {
        if work_package.is_some_and(|name| name.is_empty() || name.contains('/'))
            || !self.repository_target_admissible(repository)
        {
            return false;
        }
        if work_package.is_some_and(|name| self.excludes_name(name)) {
            return false;
        }
        self.packages_empty()
            || self.packages.contains(repository)
            || work_package.is_some_and(|name| self.packages.contains(name))
    }

    /// True when a bug target is in scope: bugs carry a
    /// `product/component` target, never an OBS
    /// `project/package`, so the package list cannot name
    /// them — only the exclusions list applies, on the
    /// component name (the last segment).
    pub fn watched_bug(&self, target: &str) -> bool {
        let Some(component) = target.rsplit('/').next() else {
            return false;
        };
        !component.is_empty() && !self.excludes_name(component)
    }

    /// True when `target` is in scope on this scope's forge:
    /// the ingest-side reading of the one per-forge scope
    /// rule (`Config::forge_scope`) — the poll side reads the
    /// same rule through `scope_for_forge`, so the two halves
    /// cannot disagree about which list governs a forge.
    pub fn admits_target(&self, target: &str) -> bool {
        match self.forge {
            ForgeKind::Bugwarden => self.watched_bug(target),
            ForgeKind::Redmine => !target.trim().is_empty() && !self.excludes_name(target),
            // A Listed scope admits exactly its keys; an empty
            // list admits nothing, unlike the broad default.
            ForgeKind::Jira => !target.is_empty() && self.jira_projects.contains(target),
            // Admission reads the forge's identity rule, the
            // same fold discovery identity keys on:
            // GitHub/Gitea/GitLab fold, OBS stays exact.
            _ => self.repository_in_scope(target, None),
        }
    }
}

/// The effective operating mode on the wire: the API config
/// view's form of [`crate::live_gate::LiveGate`], which owns
/// the resolution precedence and the labels. The five
/// variants are the whole contract — the serde form is the
/// label the config view serves (`kill-switch`, `dry-run`,
/// `report-only`, `testing`, `live`), so a label outside
/// the five does not decode. A separate type from the gate
/// because the two decoders differ on purpose: an unknown
/// wire label is a contract break and fails, while an
/// unknown queue stamp fails closed to the kill switch
/// (see `LiveGate`'s `Deserialize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperatingMode {
    KillSwitch,
    DryRun,
    ReportOnly,
    Testing,
    Live,
}

impl OperatingMode {
    /// The stable label: the gate's spelling, which is also
    /// the serde form carried on the wire.
    pub fn label(self) -> &'static str {
        crate::live_gate::LiveGate::from(self).as_str()
    }
}

impl From<crate::live_gate::LiveGate> for OperatingMode {
    fn from(gate: crate::live_gate::LiveGate) -> Self {
        match gate {
            crate::live_gate::LiveGate::KillSwitch => OperatingMode::KillSwitch,
            crate::live_gate::LiveGate::DryRun => OperatingMode::DryRun,
            crate::live_gate::LiveGate::ReportOnly => OperatingMode::ReportOnly,
            crate::live_gate::LiveGate::Testing => OperatingMode::Testing,
            crate::live_gate::LiveGate::Live => OperatingMode::Live,
        }
    }
}

impl From<OperatingMode> for crate::live_gate::LiveGate {
    fn from(mode: OperatingMode) -> Self {
        match mode {
            OperatingMode::KillSwitch => crate::live_gate::LiveGate::KillSwitch,
            OperatingMode::DryRun => crate::live_gate::LiveGate::DryRun,
            OperatingMode::ReportOnly => crate::live_gate::LiveGate::ReportOnly,
            OperatingMode::Testing => crate::live_gate::LiveGate::Testing,
            OperatingMode::Live => crate::live_gate::LiveGate::Live,
        }
    }
}

impl Config {
    /// Packages carrying an embargoed listing: held whole,
    /// every target, whether or not a held queue entry has
    /// landed yet. Sibling holds key on this as well as on
    /// the queue entry, so an admission path that drops the
    /// held entry (a failed Leap check, a lockstep drop, a
    /// skip override) never leaves a pre-queued sibling
    /// dispatchable while the marking stands.
    pub fn embargoed_packages(&self) -> std::collections::BTreeSet<&str> {
        self.leap_cves
            .iter()
            .filter(|entry| entry.embargoed)
            .map(|entry| entry.package.as_str())
            .collect()
    }

    /// The effective operating mode, for the API config view
    /// and operator surfaces: the [`crate::live_gate::LiveGate`]
    /// resolution (kill switch, then dry-run, then
    /// report-only, then testing, then live — the most
    /// restrictive mode wins, so the mode never claims live
    /// while a safer mode is holding) in its wire form. The
    /// caller resolves the effective dry-run/testing modes
    /// (the startup override or this config), so a
    /// `--testing` startup is testing and a `--no-testing`
    /// startup never is.
    pub fn operating_mode(
        &self,
        effective_dry_run: bool,
        effective_testing: bool,
    ) -> OperatingMode {
        crate::live_gate::LiveGate::resolve(
            self,
            &crate::dry_run::DryRun::new(effective_dry_run),
            effective_testing,
        )
        .into()
    }

    /// The effective operating mode as its stable label
    /// (see [`Config::operating_mode`]).
    pub fn mode_label(&self, effective_dry_run: bool, effective_testing: bool) -> &'static str {
        self.operating_mode(effective_dry_run, effective_testing)
            .label()
    }

    /// The first configured target, Factory when the list is
    /// empty (a loaded config never is — the loader refuses
    /// an empty list — so the fallback only covers a
    /// hand-built config). Surfaces that sweep use the whole
    /// `targets` list; this is for single-target readings.
    pub fn target(&self) -> Target {
        self.targets.first().cloned().unwrap_or_default()
    }

    /// The home-lab bound against the effective testing
    /// flag: testing held, Factory target only, home
    /// project named. The bound is structural, not a mode
    /// the run can flip out of, so every surface that can
    /// act live judges it — the main target gate and the
    /// hygiene acting starters, which return before that
    /// gate. A non-lab config always passes.
    pub fn validate_home_lab_bound(&self, testing: bool) -> Result<(), String> {
        if !self.home_lab() {
            return Ok(());
        }
        if !testing {
            return Err(
                "factory_project: the home lab runs in testing mode only: pass --testing (or testing: true) so filings hold for review"
                    .to_string(),
            );
        }
        if self.targets != [Target::Factory] {
            return Err("factory_project: the home lab runs the factory target only".to_string());
        }
        if self.home_project.is_empty() {
            return Err("factory_project: the home lab needs home_project named".to_string());
        }
        Ok(())
    }

    /// Validate the configured targets for a pipeline run and
    /// return them. `testing` is the effective testing mode
    /// (CLI > env > config, resolved by the caller): a Leap
    /// target runs in testing mode only, so its filings hold
    /// for review until live Leap filing is proven. Several
    /// targets run together — Factory beside a Leap release,
    /// or two Leap releases — because queue entries are keyed
    /// by (target, package, instance); a duplicated target is
    /// refused, it would sweep the same work twice. A Leap
    /// target also needs listed CVEs. The explicit
    /// `packages:` list is a narrowing override: when it is
    /// configured it bounds every target's sweep while a
    /// Leap target runs and must name every `leap_cves`
    /// package. When it is empty, the maintained Leap set
    /// (geectl's `maintained_packages` leaf) bounds the Leap
    /// sweep instead — only for git-maintained releases
    /// (16.0/16.1), whose composition the leaf reads; a
    /// release with no proven maintained set (15.6) still
    /// needs the explicit list. `leap_cves` without a Leap
    /// target is refused: nothing would read the list.
    pub fn validate_targets(&self, testing: bool) -> Result<Vec<Target>, String> {
        self.validate_home_lab_bound(testing)?;
        if self.targets.is_empty() {
            return Err("targets: must list at least one target".to_string());
        }
        for (index, target) in self.targets.iter().enumerate() {
            if self.targets[..index].contains(target) {
                return Err(format!(
                    "targets: {target} is listed twice; each target runs once"
                ));
            }
        }
        let leap_targets: Vec<&Target> = self
            .targets
            .iter()
            .filter(|target| target.is_leap())
            .collect();
        if leap_targets.is_empty() {
            if !self.leap_cves.is_empty() {
                return Err(
                    "leap_cves: listed CVEs need a Leap target; the factory target never reads them"
                        .to_string(),
                );
            }
            return Ok(self.targets.clone());
        }
        for target in &leap_targets {
            if !target.is_implemented() {
                return Err(format!(
                    "target {target} is not a maintained Leap release: no maintenance update can be filed for it (see docs/leap-and-cve.md)"
                ));
            }
            if !testing {
                return Err(format!(
                    "target {target} runs in testing mode only: pass --testing (or testing: true) so Leap filings hold for review"
                ));
            }
        }
        if self.leap_cves.is_empty() {
            return Err(
                "leap_cves: a Leap target needs at least one listed CVE (package:CVE-YYYY-NNNN)"
                    .to_string(),
            );
        }
        if self.packages.is_empty()
            && leap_targets
                .iter()
                .any(|target| !target.is_git_maintained())
        {
            return Err(
                "packages: a Leap target with no proven maintained set (15.6) needs an explicit package list naming the leap_cves packages; the maintained-only scope covers git-maintained Leap 16.0/16.1"
                    .to_string(),
            );
        }
        for entry in &self.leap_cves {
            // An embargoed listing names no package in the
            // error: config errors reach logs, and which
            // package carries an undisclosed CVE is embargoed
            // detail. The naming check binds only when an
            // explicit list is configured: with no list, the
            // maintained set bounds the Leap sweep and the
            // listed packages augment it.
            if !self.packages.is_empty() && !self.packages.iter().any(|p| p == &entry.package) {
                return Err(if entry.embargoed {
                    "leap_cves: an embargoed package is not in the packages list (redacted)"
                        .to_string()
                } else {
                    format!(
                        "leap_cves: package {} is not in the packages list",
                        entry.package
                    )
                });
            }
            if self.exclusions.iter().any(|p| p == &entry.package) {
                return Err(if entry.embargoed {
                    "leap_cves: an embargoed package is excluded; its Leap entry would never queue (redacted)"
                        .to_string()
                } else {
                    format!(
                        "leap_cves: package {} is excluded; its Leap entry would never queue",
                        entry.package
                    )
                });
            }
        }
        Ok(self.targets.clone())
    }

    /// The one startup warning for explicitly configured legacy
    /// dashboard keys, or `None` when the config has migrated.
    /// Presence is what matters: writing the legacy defaults out
    /// explicitly still names keys the daemon no longer owns.
    pub fn legacy_ui_warning(&self) -> Option<String> {
        if self.deprecated_ui_keys.is_empty() {
            return None;
        }
        let configured = self
            .deprecated_ui_keys
            .iter()
            .map(|key| match *key {
                "ui_bind" => format!("ui_bind: {}", self.ui_bind),
                "ui_port" => format!("ui_port: {}", self.ui_port),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "freshcrab: WARNING: daemon config {configured} {} deprecated and ignored; \
             the dashboard is the separate freshcrab-ui process (configure it with \
             --bind/--port), and the daemon API listener is api_bind:api_port",
            if self.deprecated_ui_keys.len() == 1 {
                "is"
            } else {
                "are"
            }
        ))
    }

    /// True when the `forges` list configures `forge`, read
    /// through [`ForgeEntry::kind`] — the registry's parse,
    /// so the status view and the poll selection cannot
    /// disagree about what is configured.
    pub fn has_forge(&self, forge: ForgeKind) -> bool {
        self.forges.iter().any(|entry| entry.kind() == Some(forge))
    }

    /// The priority overrides prepared for per-row questions:
    /// a loop asking once per entry or record prepares once
    /// and reads [`PreparedPriorityOverrides`] instead of
    /// re-scanning the list per row.
    pub fn prepare_priority_overrides(&self) -> PreparedPriorityOverrides {
        let mut by_identity = BTreeMap::new();
        for entry in &self.priority_overrides {
            by_identity
                .entry(identity_reference(&entry.handle))
                .or_insert(entry.priority);
        }
        PreparedPriorityOverrides { by_identity }
    }

    /// The priority override for `handle`, if one is configured.
    pub fn priority_override(&self, handle: &str) -> Option<Priority> {
        self.prepare_priority_overrides().get(handle)
    }

    /// The watcher override for `package`, if one is configured.
    /// One override per package, so the first match is the only
    /// match; the watcher reads it on every sweep, so editing the
    /// config takes effect with no restart.
    pub fn package_override(&self, package: &str) -> Option<&PackageOverride> {
        self.package_overrides
            .iter()
            .find(|entry| entry.package == package)
    }

    /// The priority class `handle` dispatches as: its override when
    /// one is configured, else `default` (the item's kind class).
    /// Overrides are read on every dispatch, so editing the config
    /// reorders the queue with no restart.
    pub fn effective_priority(&self, handle: &str, default: Priority) -> Priority {
        self.prepare_priority_overrides().effective(handle, default)
    }

    /// The effective priority of one item and whether a config
    /// override names it — one lookup, so the caller never reads
    /// the override twice (once for the class, once for the flag).
    pub fn effective_priority_with_override(
        &self,
        handle: &str,
        default: Priority,
    ) -> (Priority, bool) {
        self.prepare_priority_overrides()
            .effective_with_override(handle, default)
    }

    /// The GitHub repo list for `host`: the default host reads
    /// `github_repos`; any other host reads its own
    /// `github_repos_<HOST>` key, or nothing when the host carries
    /// no key — a host with no list polls nothing, and a repo
    /// listed for one host is never returned for another. The host
    /// is normalized here, so an unnormalized default-host spelling
    /// still reads `github_repos` instead of silently returning an
    /// empty list.
    pub fn github_repos_for_host(&self, host: &str) -> &[String] {
        let host = ForgeKind::GitHub.normalize_host(host);
        if host == crate::sources::github::DEFAULT_HOST {
            return &self.github_repos;
        }
        self.github_repos_by_host
            .get(&host)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// The watch scope for `forge`, prepared for per-row
    /// questions: a loop asking once per row prepares once
    /// and reads [`PreparedWatchScope`] instead of re-scanning
    /// the configured lists per row.
    /// The Factory-role project reads name: the lab
    /// `factory_project` when set, else `openSUSE:Factory`.
    pub fn effective_factory_project(&self) -> String {
        if self.factory_project.is_empty() {
            crate::factory::FACTORY_PROJECT.to_string()
        } else {
            self.factory_project.clone()
        }
    }

    /// True when the bounded home-lab route is configured
    /// (`factory_project:` set): review discovery, forwards
    /// and cleanup sweeps stay off and every project the run
    /// writes stays inside `home_project`.
    pub fn home_lab(&self) -> bool {
        !self.factory_project.is_empty()
    }

    /// True when `project` is `home_project` or a subproject
    /// of it: the home-lab write bound. An unset home project
    /// bounds nothing in.
    pub fn project_in_home(&self, project: &str) -> bool {
        !self.home_project.is_empty()
            && (project == self.home_project
                || project
                    .strip_prefix(&self.home_project)
                    .is_some_and(|rest| rest.starts_with(':') && rest.len() > 1))
    }

    pub fn prepare_scope(&self, forge: ForgeKind) -> PreparedWatchScope {
        PreparedWatchScope {
            forge,
            factory_project: self.effective_factory_project(),
            packages: IdentityMembership::prepare(forge, self.packages.iter().map(String::as_str)),
            exclusions: IdentityMembership::prepare(
                forge,
                self.exclusions.iter().map(String::as_str),
            ),
            jira_projects: self.jira_projects.iter().cloned().collect(),
        }
    }

    /// True if the package is in scope: watched and not excluded.
    /// The bare package is an OBS package name, so the match
    /// stays exact.
    pub fn watched(&self, package: &str) -> bool {
        self.prepare_scope(ForgeKind::Obs).watched(package)
    }

    /// True when a qualified target repository is in the review
    /// queue's watch scope: `project/package` on OBS,
    /// `owner/repo` on Gitea and GitHub, and the project full path
    /// on GitLab (`group/project`, nested groups included). The
    /// package is the last segment. The match is on the whole
    /// repository, never on the bare package name: a watched
    /// `foo` must not admit `attacker/foo` or `home:alice/foo`.
    /// A `packages` entry matches only when it names the full
    /// repository; the broad default (an empty `packages` list)
    /// watches everything except the exclusions, which are still
    /// matched on the bare package name.
    pub fn watched_repository(&self, repository: &str) -> bool {
        self.repository_in_scope(repository, None)
    }

    // Only already-bound work can also match its package. Discovery needs the full path.
    // The exact reading, for OBS-shaped targets whose caller
    // knows no folding forge.
    pub(crate) fn repository_in_scope(&self, repository: &str, work_package: Option<&str>) -> bool {
        self.repository_in_scope_for(ForgeKind::Obs, repository, work_package)
    }

    /// `repository_in_scope` under one forge's identity rule
    /// (see [`PreparedWatchScope::repository_in_scope`]).
    pub(crate) fn repository_in_scope_for(
        &self,
        forge: ForgeKind,
        repository: &str,
        work_package: Option<&str>,
    ) -> bool {
        self.prepare_scope(forge)
            .repository_in_scope(repository, work_package)
    }

    /// True when a bug target is in scope: bugs carry a
    /// `product/component` target, never an OBS `project/package`,
    /// so the package list cannot name them — only the exclusions
    /// list applies, on the component name (the last segment). A
    /// bug in an excluded component stays out of scope, the same
    /// as a submission for an excluded package.
    pub fn watched_bug(&self, target: &str) -> bool {
        self.prepare_scope(ForgeKind::Bugwarden).watched_bug(target)
    }

    /// True when a Jira project key is in scope: Jira issues carry
    /// a bare project key target, never an OBS `project/package`,
    /// so the package list cannot name them — only the configured
    /// `jira_projects` list admits them. An empty list admits
    /// nothing: Jira is off unless keys are configured.
    pub fn watched_jira_project(&self, target: &str) -> bool {
        self.admits_target(ForgeKind::Jira, target)
    }

    /// The per-forge scope rule: the single place that says which
    /// scope governs a forge. The poll scope and the ingest filter
    /// both read it — `scope_for_forge` derives the poll scope
    /// from it and `admits_target` is the ingest predicate — so
    /// landing a forge's scope means extending one match, never
    /// two.
    pub(crate) fn forge_scope(&self, forge: ForgeKind) -> ForgeScope<'_> {
        match forge {
            ForgeKind::Bugwarden => ForgeScope::ExclusionsOnly,
            ForgeKind::Redmine => ForgeScope::ExclusionsOnlyWholeName,
            ForgeKind::Jira => ForgeScope::Listed(&self.jira_projects),
            _ => ForgeScope::Shared,
        }
    }

    /// The qualified `packages` entries that can admit a
    /// target on `forge`: the entry's shape names a repository
    /// there (exactly one slash, nested only on GitLab, no
    /// colon segment off OBS — a Gitea/GitHub owner and a
    /// GitLab path segment carry no colon), and its package is
    /// not excluded under the forge's identity rule. A bare
    /// name, a nested path on a one-slash forge, an OBS colon
    /// entry on the Gitea arm, and an excluded entry admit
    /// nothing there. The one derivation the poll scope and
    /// the discovery search plan read, so an admit-nothing
    /// list searches nothing on either path instead of
    /// reading as the broad default.
    pub(crate) fn qualified_entries_for(&self, forge: ForgeKind) -> Vec<&str> {
        let scope = self.prepare_scope(forge);
        self.packages
            .iter()
            .map(String::as_str)
            .filter(|entry| {
                let Some((_, package)) = crate::ident::split_repository(forge, entry) else {
                    return false;
                };
                if forge != ForgeKind::Obs && entry.contains(':') {
                    return false;
                }
                !scope.excludes_name(package)
            })
            .collect()
    }

    /// True when `target` on `forge` is in scope (see
    /// [`PreparedWatchScope::admits_target`]).
    pub fn admits_target(&self, forge: ForgeKind, target: &str) -> bool {
        self.prepare_scope(forge).admits_target(target)
    }

    /// True when the `agent:` section is present: the live
    /// executor is configured. The dispatcher constructs the
    /// live executor from it; absent, live mode keeps refusing.
    pub fn agent_configured(&self) -> bool {
        self.agent.is_some()
    }

    /// Refuse a live run without agent config: live mode needs
    /// the `agent:` section (command, model, container image,
    /// workdir root, `max_run_secs`) or there is nothing to
    /// spawn. Dry-run and testing runs pass: nothing spawns
    /// there. The dispatcher calls this before constructing the
    /// executor.
    pub fn require_agent_for_live(&self, live: bool) -> Result<(), ConfigError> {
        if live && self.agent.is_none() {
            return Err(ConfigError(
                "live mode requires an agent: section (command, model, container_image, workdir_root, max_run_secs) — live mode refuses without one"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Which scope rule governs one forge: the single per-forge
/// scope mapping the poll scope and the ingest filter both read.
/// A bug target is a `product/component` the package list cannot
/// name, so only the exclusions apply; a Jira target is a bare
/// project key, so only the configured key list admits it; every
/// other forge polls and ingests in the shared watch scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForgeScope<'a> {
    /// Exclusions only (Bugwarden): the poll is broad, the
    /// ingest filter is `watched_bug`, on the component (last
    /// segment) of a `product/component` target.
    ExclusionsOnly,
    /// Exclusions only on the whole target name (Redmine): the
    /// target is a project name, which may itself contain `/`,
    /// so the last-segment reading would exclude and admit the
    /// wrong projects.
    ExclusionsOnlyWholeName,
    /// Only the listed keys are in scope (Jira): the poll scope
    /// is just this list, the ingest filter is membership in it.
    Listed(&'a [String]),
    /// The shared watch scope: the poll scope is the shared one,
    /// the ingest filter is `watched_repository`.
    Shared,
}

/// Strip a trailing comment (`# ...`) that is preceded by whitespace and
/// not inside quotes. Returns the line without the comment.
pub(crate) fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
            {
                // A `#` at the start or after whitespace starts a comment.
                return line[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    line
}

/// A malformed config line safe to echo in a pre-pass error:
/// the line number names the line, so the echo only needs
/// its shape. A `key:value` or URL-bearing line redacts
/// through [`redact_url_for_error`] (scheme+host, or the key
/// alone); a bare token line — no colon at all — could be a
/// pasted credential and echoes nothing.
fn shown_config_line(trimmed: &str) -> String {
    if trimmed.contains(':') {
        redact_url_for_error(trimmed)
    } else {
        "<redacted>".to_string()
    }
}

/// A config key safe to echo in an error: only the config-key
/// shape (lowercase snake_case, no digits, bounded length —
/// every static known key fits) echoes, plus the known
/// `github_repos_` prefix of a dynamic per-host key
/// (`github_repos_<HOST>`, the host uppercased by
/// `host_suffix`) with its untrusted suffix redacted. Any
/// other key is arbitrary operator text and does not echo
/// through a duplicate/invalid-key diagnostic; the line
/// numbers in those diagnostics still locate it. A lowercase
/// snake_case credential is indistinguishable from a typo'd
/// key name and echoes like one — unknown keys, the position
/// with no line number, never echo at all. A
/// `package_overrides:` entry key is a package name, not a
/// config key, and never echoes through this helper: its
/// duplicate diagnostic names the entry and both lines
/// instead.
fn shown_config_key(key: &str) -> String {
    if key
        .strip_prefix("github_repos_")
        .is_some_and(|suffix| !suffix.is_empty())
    {
        "github_repos_<redacted>".to_string()
    } else if !key.is_empty()
        && key.len() <= 40
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    {
        key.to_string()
    } else {
        "<redacted>".to_string()
    }
}

/// The hosts and derived name of a host-suffix collision,
/// safe to echo together: the derived name (`GITHUB_TOKEN_<HOST>`,
/// `github_repos_<HOST>`) spells the normalized host through
/// `host_suffix`, and the two colliding hosts spell the same
/// suffix, so when either host redacts, echoing the other host
/// or the derived suffix would expose the redacted segment in
/// another spelling. All three redact together, keeping only
/// the known derived prefix; when both hosts may echo, the
/// diagnostic names them and the derived name as before.
fn shown_host_collision(
    first: &str,
    host: &str,
    derived: &str,
    derived_prefix: &str,
) -> (String, String, String) {
    let shown_first = redact_label_for_error(first);
    let shown_host = redact_label_for_error(host);
    if shown_first.contains("<redacted>") || shown_host.contains("<redacted>") {
        (
            "<redacted>".to_string(),
            "<redacted>".to_string(),
            format!("{derived_prefix}_<redacted>"),
        )
    } else {
        (shown_first, shown_host, redact_label_for_error(derived))
    }
}

/// Reject the YAML the documented subset never allowed, before the
/// text reaches noyalib: the library parses full YAML, so inline
/// flow syntax, `0x`/`0o`/`0b` integers, leading-zero integers,
/// YAML 1.1 booleans, anchors, aliases, tags, block scalars,
/// document markers, quoted keys, `key:value` lines with no space
/// after the colon, `key:value` shapes inside list items of lists
/// whose entries cannot contain a colon, and indented lines outside a
/// section would otherwise load silently. Duplicate and spaced keys
/// are rejected here too, with the line number.
/// The check is lexical — quote- and comment-aware — and tracks
/// the subset's state machine: a `key:` with no
/// value opens a list (or, for `observer:`/`planner:`/`agent:`/
/// `package_overrides:`, a section),
/// a `key: value` line closes it, and a list item belongs to the
/// most recent open list. It never decides validity beyond these
/// shapes; types and values are the parser's and `validate`'s job.
/// A line without `key: value` is rejected here, not left for the
/// library: the parser would silently fold it onto the previous
/// plain scalar as a continuation.
fn check_subset_syntax(text: &str) -> Result<(), ConfigError> {
    if text.starts_with('\u{feff}') {
        return Err(ConfigError(
            "config starts with a byte-order mark (BOM), which is not in the config subset"
                .to_string(),
        ));
    }
    let mut section_open = false;
    let mut list_open = false;
    // The key that opened the current list, if any: a list item
    // belongs to it, and whether a `:` inside the item is a typo
    // depends on the list (see the list-item branch below).
    let mut list_key: Option<&str> = None;
    // Duplicate sets record the first definition line, so a
    // duplicate diagnostic locates the pair, not just the
    // second occurrence.
    let mut seen_top: HashMap<&str, usize> = HashMap::new();
    let mut seen_section: HashMap<&str, usize> = HashMap::new();
    // The `package_overrides:` section nests one map per package,
    // and a `track:` map inside it — three levels the flat section
    // machine never allowed. The per-level duplicate sets are
    // cleared when their parent opens (a new package clears the
    // override fields, a new `track:` clears the track fields),
    // so the same field name under two packages never trips the
    // flat section's duplicate check.
    let mut in_package_overrides = false;
    let mut seen_packages: HashMap<String, usize> = HashMap::new();
    let mut seen_override_fields: HashMap<String, usize> = HashMap::new();
    let mut seen_track_fields: HashMap<String, usize> = HashMap::new();
    let mut in_package = false;
    let mut in_track = false;
    let mut in_allow_list = false;
    for (lineno, raw_line) in text.lines().enumerate() {
        let lineno = lineno + 1;
        if raw_line.contains('\t') {
            return Err(ConfigError(format!(
                "line {lineno}: tabs are not allowed for indentation"
            )));
        }
        let line = strip_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---"
            || trimmed.starts_with("--- ")
            || trimmed == "..."
            || trimmed.starts_with("... ")
        {
            return Err(ConfigError(format!(
                "line {lineno}: document markers are not in the config subset"
            )));
        }
        if trimmed.starts_with('%') {
            return Err(ConfigError(format!(
                "line {lineno}: directives are not in the config subset"
            )));
        }
        let indented = line.starts_with(' ');
        // An indent-0 line is a top-level construct: it closes the
        // `package_overrides:` section (package keys live at 2
        // spaces, fields at 4, track fields at 6), so a top-level
        // key -- or a top-level list item -- after the section parses
        // as itself instead of tripping the section's indentation
        // rules. Without this the section state leaked past its end:
        // the `in_package_overrides` branch below ran before the
        // indent test, and its reset in the `!indented` block was
        // unreachable for those lines. The reset below repeats it
        // for key lines; this one runs before the list-item branch,
        // which otherwise sees the stale state first.
        if !indented {
            in_package_overrides = false;
            in_package = false;
            in_track = false;
            in_allow_list = false;
        }
        // A list item belongs to the most recent `key:` with no
        // value, at the top level or inside a section.
        if let Some(item) = trimmed.strip_prefix("- ") {
            if in_package_overrides {
                // The lists in the section: the exact file
                // names under a `source_binaries_allow:` field
                // and the exact sonames under a
                // `soname_removal_allow:` field, items at 6
                // spaces like `track:` fields.
                let indent = line.len() - line.trim_start().len();
                if in_allow_list && indent == 6 {
                    check_subset_scalar(item, lineno)?;
                    continue;
                }
                if in_allow_list {
                    return Err(ConfigError(format!(
                        "line {lineno}: allowlist items must be indented 6 spaces"
                    )));
                }
                return Err(ConfigError(format!(
                    "line {lineno}: list items are not allowed in package_overrides"
                )));
            }
            if !list_open {
                return Err(ConfigError(format!(
                    "line {lineno}: list item without a preceding key"
                )));
            }
            // A downgrade override is an audit record: an
            // unquoted ` #` in its reason is a YAML comment
            // and would silently shorten the record at load.
            // Refuse it and name the fix — quote the whole
            // entry. A quoted entry may carry `#` inside the
            // quotes freely, but text after the closing quote
            // is dropped the same way (a ` #` there is a
            // comment), so that refuses too.
            if list_key == Some("downgrade_overrides") {
                // The raw line, not the comment-stripped item:
                // strip_comment has already dropped a trailing
                // ` #...` after the closing quote, which is
                // exactly the truncation this guard refuses.
                let item = raw_line
                    .trim_start()
                    .strip_prefix("- ")
                    .unwrap_or(item)
                    .trim_start();
                if item.starts_with(['"', '\'']) {
                    match quoted_scalar_trailing(item) {
                        None => {
                            return Err(ConfigError(format!(
                                "line {lineno}: quoted downgrade_overrides entry has no closing quote"
                            )));
                        }
                        Some(trailing) if !trailing.trim().is_empty() => {
                            return Err(ConfigError(format!(
                                "line {lineno}: downgrade_overrides entry carries text after the closing quote, which YAML drops and would truncate the audit reason; quote the whole entry"
                            )));
                        }
                        Some(_) => {}
                    }
                } else if raw_line.contains(" #") {
                    return Err(ConfigError(format!(
                        "line {lineno}: unquoted downgrade_overrides entry carries ' #', which YAML reads as a comment and would truncate the audit reason; quote the whole entry"
                    )));
                }
            }
            check_subset_scalar(item, lineno)?;
            // A `key:value` shape inside a list item is not a mapping
            // in YAML either — it loads as the plain scalar, so for
            // lists whose entries cannot contain a colon it fails
            // fast here like a top-level `key:value` line does.
            if let Some(key) = list_key
                && list_item_colon_is_typo(key, item)
            {
                return Err(ConfigError(format!(
                    "line {lineno}: ':' in a {shown_key} list item is not a mapping, got {shown:?}",
                    shown_key = shown_config_key(key),
                    shown = redact_url_for_error(item)
                )));
            }
            continue;
        }
        if trimmed == "-" {
            return Err(ConfigError(format!("line {lineno}: empty list item")));
        }
        if indented && !section_open {
            return Err(ConfigError(format!(
                "line {lineno}: unexpected indentation (only list items may be indented)"
            )));
        }
        let Some((key, value)) = line.split_once(':') else {
            // No colon: not a key line. Inside a section this would
            // be a plain-scalar continuation; at the top level it is
            // not a `key: value` line at all.
            if indented {
                return Err(ConfigError(format!(
                    "line {lineno}: expected 'subkey: value', got {shown:?}",
                    shown = shown_config_line(trimmed)
                )));
            }
            return Err(ConfigError(format!(
                "line {lineno}: expected 'key: value', got {shown:?}",
                shown = shown_config_line(trimmed)
            )));
        };
        // `key:value` with no space after the colon is not a
        // mapping in YAML — it is a plain scalar — so it must fail
        // here with the line number instead of reaching the library
        // and failing (or folding) as a generic error.
        if !value.is_empty() && !value.starts_with(' ') {
            return Err(ConfigError(format!(
                "line {lineno}: expected a space after the colon in 'key: value', got {shown:?}",
                shown = shown_config_line(trimmed)
            )));
        }
        let key = key.trim();
        if key.is_empty() {
            return Err(ConfigError(format!("line {lineno}: empty key")));
        }
        if key.starts_with(['&', '*', '!']) {
            return Err(ConfigError(format!(
                "line {lineno}: anchors/tags are not in the config subset"
            )));
        }
        if key.starts_with('"') || key.starts_with('\'') {
            return Err(ConfigError(format!(
                "line {lineno}: quoted keys are not in the config subset"
            )));
        }
        if key.contains(' ') {
            return Err(ConfigError(format!(
                "line {lineno}: invalid key {shown:?}",
                shown = shown_config_key(key)
            )));
        }
        if in_package_overrides {
            // The `package_overrides:` section nests one map per
            // package, and a `track:` map inside it — three levels
            // the flat section machine never allowed, so this
            // section has its own depth rules instead of the flat
            // duplicate and list state below: package keys at 2
            // spaces, override fields at 4, track fields and
            // allowlist items at 6. The shared
            // value check below still runs for the field values.
            let trimmed_value = value.trim();
            let indent = line.len() - line.trim_start().len();
            match indent {
                2 => {
                    // A package key opens its override map: it
                    // takes no value, and a second entry for the
                    // same package is a duplicate.
                    if !trimmed_value.is_empty() {
                        return Err(ConfigError(format!(
                            "line {lineno}: package_overrides entries must be mappings (a package name followed by indented fields), got {shown:?}",
                            shown = shown_config_line(trimmed)
                        )));
                    }
                    if let Some(first) = seen_packages.insert(key.to_string(), lineno) {
                        // The key is a package name, not a
                        // snake_case config key: name the entry
                        // and both lines, echoing no arbitrary
                        // input.
                        return Err(ConfigError(format!(
                            "line {lineno}: duplicate package_overrides entry (first defined on line {first})",
                            first = first
                        )));
                    }
                    seen_override_fields.clear();
                    seen_track_fields.clear();
                    in_package = true;
                    in_track = false;
                    in_allow_list = false;
                    list_open = false;
                    list_key = None;
                }
                4 => {
                    if !in_package {
                        return Err(ConfigError(format!(
                            "line {lineno}: package_overrides field {shown:?} without a package above it",
                            shown = shown_config_key(key)
                        )));
                    }
                    if let Some(first) = seen_override_fields.insert(key.to_string(), lineno) {
                        return Err(ConfigError(format!(
                            "line {lineno}: duplicate package_overrides field {shown:?} (first defined on line {first})",
                            first = first,
                            shown = shown_config_key(key)
                        )));
                    }
                    // `track:` opens a nested map and
                    // `track:` opens a nested map and
                    // `source_binaries_allow:` /
                    // `soname_removal_allow:` a list; every
                    // other field takes its value on the line.
                    if trimmed_value.is_empty() {
                        if key != "track"
                            && key != "source_binaries_allow"
                            && key != "soname_removal_allow"
                        {
                            return Err(ConfigError(format!(
                                "line {lineno}: package_overrides field {shown:?} needs a value",
                                shown = shown_config_key(key)
                            )));
                        }
                        seen_track_fields.clear();
                        in_track = key == "track";
                        in_allow_list =
                            key == "source_binaries_allow" || key == "soname_removal_allow";
                    } else {
                        in_track = false;
                        in_allow_list = false;
                    }
                    list_open = false;
                    list_key = None;
                }
                6 => {
                    if in_allow_list {
                        return Err(ConfigError(format!(
                            "line {lineno}: allowlist items must be list items"
                        )));
                    }
                    if !in_track {
                        return Err(ConfigError(format!(
                            "line {lineno}: package_overrides track field {shown:?} without a track: above it",
                            shown = shown_config_key(key)
                        )));
                    }
                    if let Some(first) = seen_track_fields.insert(key.to_string(), lineno) {
                        return Err(ConfigError(format!(
                            "line {lineno}: duplicate package_overrides track field {shown:?} (first defined on line {first})",
                            first = first,
                            shown = shown_config_key(key)
                        )));
                    }
                    if trimmed_value.is_empty() {
                        return Err(ConfigError(format!(
                            "line {lineno}: package_overrides track field {shown:?} needs a value",
                            shown = shown_config_key(key)
                        )));
                    }
                    list_open = false;
                    list_key = None;
                }
                _ => {
                    return Err(ConfigError(format!(
                        "line {lineno}: unexpected indentation in package_overrides (package keys at 2 spaces, fields at 4, track fields and allowlist items at 6)"
                    )));
                }
            }
        } else if indented {
            if let Some(first) = seen_section.insert(key, lineno) {
                return Err(ConfigError(format!(
                    "line {lineno}: duplicate key {shown} (first defined on line {first})",
                    first = first,
                    shown = shown_config_key(key)
                )));
            }
        } else if let Some(first) = seen_top.insert(key, lineno) {
            return Err(ConfigError(format!(
                "line {lineno}: duplicate key {shown} (first defined on line {first})",
                first = first,
                shown = shown_config_key(key)
            )));
        }
        let value = value.trim();
        if !indented {
            list_open = false;
            section_open = false;
            list_key = None;
            in_package_overrides = false;
            in_package = false;
            in_track = false;
            in_allow_list = false;
            if value.is_empty() {
                if key == "observer" || key == "planner" || key == "agent" {
                    section_open = true;
                    seen_section.clear();
                } else if key == "package_overrides" {
                    section_open = true;
                    in_package_overrides = true;
                    seen_packages.clear();
                    seen_override_fields.clear();
                    seen_track_fields.clear();
                    in_allow_list = false;
                } else {
                    list_open = true;
                    list_key = Some(key);
                }
            }
        } else if !in_package_overrides {
            // A section subkey with no value starts a list;
            // `subkey: value` closes it.
            list_open = value.is_empty();
            list_key = if list_open { Some(key) } else { None };
        }
        if !value.is_empty() {
            // An explicit null after a list/section key is not an
            // empty value: the parser would read it as Null, which
            // the converter cannot tell from a genuinely empty
            // `key:`, so it would silently mean "empty/default".
            if is_null_scalar(value) && is_list_or_section_key(key, indented) {
                return Err(ConfigError(format!(
                    "line {lineno}: {shown}: explicit null is not allowed here",
                    shown = shown_config_key(key)
                )));
            }
            check_subset_scalar(value, lineno)?;
        }
    }
    Ok(())
}

/// The YAML spellings of null.
fn is_null_scalar(value: &str) -> bool {
    matches!(value, "null" | "Null" | "NULL" | "~")
}

/// Whether `key` takes a list or a section value: the top-level
/// list keys and the four sections, plus the indented list keys
/// `prices:` (inside `observer:`) and the
/// `source_binaries_allow:` / `soname_removal_allow:` lists
/// (inside a `package_overrides:` entry); `indented` says the
/// key line is indented, not which section it sits in.
fn is_list_or_section_key(key: &str, indented: bool) -> bool {
    if indented {
        key == "prices" || key == "source_binaries_allow" || key == "soname_removal_allow"
    } else {
        matches!(
            key,
            "packages"
                | "exclusions"
                | "targets"
                | "leap_cves"
                | "hygiene_projects"
                | "forges"
                | "bugzilla_assignees"
                | "jira_assignees"
                | "jira_projects"
                | "redmine_assignees"
                | "github_repos"
                | "priority_overrides"
                | "downgrade_overrides"
                | "package_overrides"
                | "observer"
                | "planner"
                | "agent"
        )
    }
}

/// Whether the `:` inside a list item is a typo that fails fast:
/// for lists whose entries cannot contain a colon it always is — the
/// item loads as a plain scalar, so a `key:value` shape there is
/// almost certainly a mistyped mapping. Quoted items are literal and
/// exempt, like in `check_subset_scalar`. `packages:` entries may be
/// qualified `project/package` repositories, whose project side
/// legitimately contains a colon (`devel:foo/foo`), so there a `:`
/// only fails fast without a `/`. Lists whose entries legitimately
/// contain a colon (`forges:`, `hygiene_projects:`,
/// `priority_overrides:`, `prices:`) never trip this.
/// `jira_projects:` entries are `[A-Z][A-Z0-9]+` keys, so a `:` there
/// is a typo too. `jira_assignees:` stays out — accountIds contain
/// a colon (`557058:<uuid>`), so a `:` there is legitimate.
fn list_item_colon_is_typo(key: &str, item: &str) -> bool {
    if !matches!(
        key,
        "packages"
            | "exclusions"
            | "bugzilla_assignees"
            | "targets"
            | "jira_projects"
            | "redmine_assignees"
    ) {
        return false;
    }
    let item = item.trim();
    if item.len() >= 2
        && ((item.starts_with('"') && item.ends_with('"'))
            || (item.starts_with(char::from(39)) && item.ends_with(char::from(39))))
    {
        return false;
    }
    if !item.contains(':') {
        return false;
    }
    !(key == "packages" && item.contains('/'))
}

/// The text after a quoted scalar's closing quote, or
/// `None` when the quote never closes. Double-quoted
/// scalars escape with a backslash, single-quoted by
/// doubling the quote — the same spellings the YAML
/// library reads, so a `\"` or `''` inside does not end
/// the scalar early.
fn quoted_scalar_trailing(item: &str) -> Option<&str> {
    let quote = item.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut chars = item.char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if quote == '"' && c == '\\' {
            chars.next();
        } else if c == quote {
            if quote == '\'' && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                chars.next();
            } else {
                return Some(&item[i + quote.len_utf8()..]);
            }
        }
    }
    None
}

/// Reject scalar shapes the subset never allowed. Quoted scalars are
/// left alone: their content is literal (escapes follow YAML — see
/// the module docs). Anything else is one unquoted scalar, so flow
/// brackets, a leading `+` on an integer, YAML 1.1 booleans,
/// non-decimal integers, anchors/aliases/tags and block scalars are
/// all refused here, as is an unquoted `': '` inside the value (it
/// is not valid YAML, and the library would fail the whole document
/// with a generic error instead of naming the line).
fn check_subset_scalar(raw: &str, lineno: usize) -> Result<(), ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(());
    }
    // Quoted: content is literal.
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return Ok(());
    }
    if raw.contains('[') || raw.contains(']') || raw.contains('{') || raw.contains('}') {
        return Err(ConfigError(format!(
            "line {lineno}: unsupported value syntax: {:?}",
            redact_url_for_error(raw)
        )));
    }
    if raw.starts_with(['&', '*', '!', '|', '>']) {
        return Err(ConfigError(format!(
            "line {lineno}: unsupported value syntax: {:?}",
            redact_url_for_error(raw)
        )));
    }
    // The four refused spellings are known literals, so the
    // diagnostic names the matched one directly: redacting
    // it would hide which casing to fix, and a finite known
    // set carries no credential.
    if raw == "True" || raw == "TRUE" || raw == "False" || raw == "FALSE" {
        return Err(ConfigError(format!(
            "line {lineno}: unsupported boolean {raw:?} (use true/false, or quote it as a string)"
        )));
    }
    if raw.ends_with(':') {
        return Err(ConfigError(format!(
            "line {lineno}: ':' at the end of an unquoted value must be quoted: {:?}",
            redact_url_for_error(raw)
        )));
    }
    if contains_unquoted_colon_space(raw) {
        return Err(ConfigError(format!(
            "line {lineno}: ':' inside an unquoted value must be quoted: {:?}",
            redact_url_for_error(raw)
        )));
    }
    // A `+` sign is only an integer spelling when every character
    // after it is a digit (`+3`); `+3abc` is a string in YAML 1.2
    // and in the subset. The branch proves the shape, so the
    // diagnostic names the spelling directly, like the boolean
    // literals above: sign+digits carries no credential.
    if let Some(rest) = raw.strip_prefix('+')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return Err(ConfigError(format!(
            "line {lineno}: unsupported value syntax: {raw:?}"
        )));
    }
    // Non-decimal integers (`0x`, `0o`, `0b`, with an optional `-`):
    // the parser would read them as numbers; the subset reads them
    // as strings, so they must be refused here. Only genuinely
    // numeric spellings trip this: an invalid spelling (`0xZZ`,
    // `0o89`, `0b102`) is a plain string in YAML and in the
    // subset, so it falls through to `validate`.
    // Underscores are not digits in YAML 1.2 — the library reads
    // `0x1_2` as a string — so a spelling with one never trips this.
    let digits = raw.strip_prefix(['-', '+']).unwrap_or(raw);
    if digits.len() >= 3
        && digits.starts_with('0')
        && matches!(
            digits.as_bytes()[1] as char,
            'x' | 'X' | 'o' | 'O' | 'b' | 'B'
        )
    {
        let is_digit: fn(char) -> bool = match digits.as_bytes()[1] as char {
            'x' | 'X' => |c| c.is_ascii_hexdigit(),
            'o' | 'O' => |c| ('0'..='7').contains(&c),
            _ => |c| c == '0' || c == '1',
        };
        let tail = &digits[2..];
        if !tail.is_empty() && tail.chars().all(is_digit) {
            // Shape-proven numeric spelling: named directly.
            return Err(ConfigError(format!(
                "line {lineno}: unsupported value syntax: {raw:?}"
            )));
        }
    }
    // Leading-zero integers (`010`, `-010`): YAML reads them as
    // strings, so without this refusal string fields and list
    // items would silently load them; the subset allows neither
    // the string nor the integer reading. A lone `0` and a scalar
    // that merely starts with `0` (`0.5`, `010abc`) are untouched.
    if digits.len() >= 2
        && digits.starts_with('0')
        && digits[1..].chars().all(|c| c.is_ascii_digit())
    {
        // Shape-proven numeric spelling: named directly.
        return Err(ConfigError(format!(
            "line {lineno}: leading-zero integer {raw:?} is not in the config subset"
        )));
    }
    Ok(())
}

/// Whether `raw` contains a `": "` outside quotes: a colon followed
/// by a space ends a plain scalar in YAML, so it cannot appear inside
/// an unquoted value.
fn contains_unquoted_colon_space(raw: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        match bytes[i] as char {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double && bytes[i + 1] == b' ' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Render a mapping key as a plain string. noyalib's mapping keys
/// are already strings, so this is the identity -- kept as a helper
/// so the unknown-key checks read the same.
fn key_as_str(key: &str) -> String {
    key.to_owned()
}

fn require_list(map: &serde_yaml::Mapping, name: &str) -> Result<Vec<String>, ConfigError> {
    require_list_shown(map, name, name)
}

/// [`require_list`] with the diagnostic name separated from the
/// lookup key: a dynamic key derived from untrusted text (the
/// per-host `github_repos_<HOST>` key spells the host through
/// `host_suffix`) must not echo raw through the list-shape
/// errors when its shown form redacts the suffix.
fn require_list_shown(
    map: &serde_yaml::Mapping,
    name: &str,
    shown_name: &str,
) -> Result<Vec<String>, ConfigError> {
    match map.get(name) {
        None => Ok(Vec::new()),
        Some(serde_yaml::Value::Null) => Ok(Vec::new()),
        Some(serde_yaml::Value::Sequence(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_yaml::Value::String(s) => {
                        if s.is_empty() {
                            return Err(ConfigError(format!(
                                "{shown_name}: entries must be non-empty strings",
                                shown_name = shown_name
                            )));
                        }
                        out.push(s.clone());
                    }
                    _ => {
                        return Err(ConfigError(format!(
                            "{shown_name}: list entries must be strings",
                            shown_name = shown_name
                        )));
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(ConfigError(format!(
            "{shown_name}: expected a list",
            shown_name = shown_name
        ))),
    }
}

fn require_targets(map: &serde_yaml::Mapping) -> Result<Vec<Target>, ConfigError> {
    match map.get("targets") {
        None => Ok(vec![Target::Factory]),
        // A bare `targets:` is Null, not an empty list: it gets the
        // precise must-list error, not the generic expected-a-list.
        Some(serde_yaml::Value::Null) => Err(ConfigError(
            "targets: must list at least one target".to_string(),
        )),
        Some(serde_yaml::Value::Sequence(items)) => {
            // Unreachable via `load_config_text`: the pre-pass refuses
            // flow brackets, so `targets: []` never reaches here, and
            // a bare `targets:` is Null. Kept as defence-in-depth for
            // a directly built mapping.
            if items.is_empty() {
                return Err(ConfigError(
                    "targets: must list at least one target".to_string(),
                ));
            }
            let mut targets = Vec::new();
            for item in items {
                let item = match item {
                    serde_yaml::Value::String(s) => s,
                    _ => {
                        return Err(ConfigError(
                            "targets: list entries must be strings".to_string(),
                        ));
                    }
                };
                targets
                    .push(Target::parse(item).map_err(|e| ConfigError(format!("targets: {e}")))?);
            }
            Ok(targets)
        }
        Some(_) => Err(ConfigError("targets: expected a list".to_string())),
    }
}

/// An integer config value in `[minimum, maximum]`. The upper bound
/// is load-bearing: callers cast the result to `u32` / `u64`, and
/// without it a value above the target width wraps silently (`as`
/// truncates) instead of failing the load.
/// The shared integer rule: absent means `default`, a number is
/// range-checked, anything else errors. The label is the name the
/// errors carry: the top-level keys use the bare key name, the
/// section keys carry their section prefix (`agent max_run_secs`).
fn require_int_labelled(
    map: &serde_yaml::Mapping,
    name: &str,
    label: &str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ConfigError> {
    match map.get(name) {
        None => Ok(default),
        Some(serde_yaml::Value::Number(n)) => {
            let Some(n) = n.as_i64() else {
                return Err(ConfigError(format!("{label}: expected an integer")));
            };
            if n < minimum {
                return Err(ConfigError(format!(
                    "{label}: must be >= {minimum}, got {n}"
                )));
            }
            if n > maximum {
                return Err(ConfigError(format!(
                    "{label}: must be <= {maximum}, got {n}"
                )));
            }
            Ok(n)
        }
        Some(_) => Err(ConfigError(format!("{label}: expected an integer"))),
    }
}

/// The section integer rule: like `require_int_labelled`, with
/// the label built from the section prefix — an empty prefix
/// reads as the bare name (`poll_interval_seconds`), a prefix
/// reads as `prefix name` (`agent max_run_secs`).
fn require_section_int(
    section: &serde_yaml::Mapping,
    name: &str,
    prefix: &str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ConfigError> {
    let label = if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix} {name}")
    };
    require_int_labelled(section, name, &label, default, minimum, maximum)
}

/// The unknown-keys rule, shared by the top-level validator and
/// the three section validators: every key must be known, or start
/// with one of the allowed prefixes (the top level allows
/// `github_repos_<HOST>`; the sections allow none). The label is
/// the section the errors name (`config`, `observer`, `planner`,
/// `agent`).
fn check_unknown_keys(
    map: &serde_yaml::Mapping,
    known: &[&str],
    label: &str,
    allowed_prefixes: &[&str],
) -> Result<(), ConfigError> {
    let unknown: Vec<String> = map
        .keys()
        .map(|k| key_as_str(k))
        .filter(|k| {
            !known.contains(&k.as_str()) && !allowed_prefixes.iter().any(|p| k.starts_with(p))
        })
        .collect();
    if !unknown.is_empty() {
        // An unknown key is arbitrary operator text, never
        // echoed: a credential pasted as a key name is a plain
        // alphanumeric/underscore label that URL redaction
        // preserves verbatim. The count rides (one placeholder
        // per key); the operator finds the key in their file.
        let shown: Vec<String> = unknown.iter().map(|_| "<redacted>".to_string()).collect();
        return Err(ConfigError(format!(
            "unknown {label} keys: {}",
            shown.join(", ")
        )));
    }
    Ok(())
}

/// The section string rule: absent reads as empty, a string is
/// the value, anything else errors with the section prefix
/// (`observer budget_file`, `agent model`). An empty prefix reads
/// as the bare name — the top-level `require_string` delegates
/// here with `""`.
fn require_section_string(
    section: &serde_yaml::Mapping,
    name: &str,
    prefix: &str,
) -> Result<String, ConfigError> {
    match section.get(name) {
        None => Ok(String::new()),
        Some(serde_yaml::Value::String(s)) => Ok(s.clone()),
        Some(_) => {
            let label = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix} {name}")
            };
            Err(ConfigError(format!("{label}: expected a string")))
        }
    }
}

fn require_int(
    map: &serde_yaml::Mapping,
    name: &str,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ConfigError> {
    let default = match name {
        "concurrency" => DEFAULT_CONCURRENCY as i64,
        "batch_min_size" => 8,
        "review_canary_size" => DEFAULT_REVIEW_CANARY_SIZE as i64,
        "handoff_max_respawns" => 1,
        "llm_outage_packages" => crate::dispatcher::LLM_OUTAGE_PACKAGES as i64,
        "cleanup_interval_hours" => 168,
        "ui_port" => DEFAULT_UI_PORT as i64,
        "api_port" => DEFAULT_API_PORT as i64,
        _ => 0,
    };
    require_int_labelled(map, name, name, default, minimum, maximum)
}

/// An optional count: absent or 0 means unset (None), a positive
/// integer is the count, anything else errors — the observer caps'
/// shape (0 counts as unset).
fn require_opt_u32(map: &serde_yaml::Mapping, name: &str) -> Result<Option<u32>, ConfigError> {
    match map.get(name) {
        None => Ok(None),
        Some(serde_yaml::Value::Number(n)) => {
            let Some(n) = n.as_i64() else {
                return Err(ConfigError(format!("{name}: expected an integer")));
            };
            if n < 0 {
                return Err(ConfigError(format!("{name}: must be >= 0, got {n}")));
            }
            if n > u32::MAX as i64 {
                return Err(ConfigError(format!(
                    "{name}: must be <= {}, got {n}",
                    u32::MAX
                )));
            }
            Ok(if n == 0 { None } else { Some(n as u32) })
        }
        Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
    }
}

/// A capped count with a default: absent means the default, an
/// explicit 0 means unlimited (`None`), a positive integer is the
/// cap — the observer caps' shape (0 counts as unset), with a
/// default for an absent key. The present-key path delegates to
/// `require_opt_u32`; a negative or over-wide value errors, like
/// `require_int`.
fn require_capped_u32(
    map: &serde_yaml::Mapping,
    name: &str,
    default: u32,
) -> Result<Option<u32>, ConfigError> {
    match map.get(name) {
        None => Ok(Some(default)),
        Some(_) => require_opt_u32(map, name),
    }
}

fn require_bool(map: &serde_yaml::Mapping, name: &str, default: bool) -> Result<bool, ConfigError> {
    match map.get(name) {
        None => Ok(default),
        Some(serde_yaml::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConfigError(format!("{name}: expected a boolean"))),
    }
}

fn require_string(map: &serde_yaml::Mapping, name: &str) -> Result<String, ConfigError> {
    require_section_string(map, name, "")
}

/// The releaser mode: absent is disabled, `dry-run` is the
/// only enabling value, and `live` refuses at load —
/// execution is not proven, so a config asking for it
/// fails instead of starting a daemon that claims a
/// release authority it cannot exercise. A present empty
/// value is a typo and refuses like any unknown spelling;
/// only an absent key defaults.
fn require_releaser_mode(map: &serde_yaml::Mapping) -> Result<ReleaserMode, ConfigError> {
    if map.get("releaser_mode").is_none() {
        return Ok(ReleaserMode::Disabled);
    }
    let mode = ReleaserMode::parse(&require_string(map, "releaser_mode")?)
        .map_err(|detail| ConfigError(format!("releaser_mode: {detail}")))?;
    mode.validate_config()
        .map_err(|detail| ConfigError(format!("releaser_mode: {detail}")))?;
    Ok(mode)
}

/// Validate a parsed mapping into a Config.
fn validate(map: &serde_yaml::Mapping) -> Result<Config, ConfigError> {
    // Per-host `github_repos_<HOST>` keys pass this filter: they
    // are validated against the configured GitHub hosts below, where
    // a key for an unconfigured host fails.
    check_unknown_keys(map, KNOWN_KEYS, "config", &["github_repos_"])?;

    let forges = validate_forges(require_list(map, "forges")?)?;
    let github_repos_by_host = validate_github_repos_by_host(map, &forges)?;
    let jira_search = validate_jira_search(require_string(map, "jira_search")?)?;
    let jira_assignees = validate_jira_assignees(require_list(map, "jira_assignees")?)?;
    let jira_projects = validate_jira_projects(require_list(map, "jira_projects")?)?;
    let jira_base_url = validate_jira_base_url(require_string(map, "jira_base_url")?)?;
    let redmine_assignees = validate_redmine_assignees(require_list(map, "redmine_assignees")?)?;
    let redmine_base_url = validate_redmine_base_url(require_string(map, "redmine_base_url")?)?;
    let ui_base_url = validate_ui_base_url(require_string(map, "ui_base_url")?)?;
    validate_jira_built_jql_len(&jira_search, &jira_projects, &jira_assignees)?;
    let observer = require_observer(map)?;
    let agent = require_agent(map, &observer)?;
    let batch_min_size = require_int(map, "batch_min_size", 0, u32::MAX as i64)? as u32;
    if batch_min_size == 1 {
        return Err(ConfigError(
            "batch_min_size: must be 0 (disabled) or at least 2".to_string(),
        ));
    }
    let packages = validate_packages(require_list(map, "packages")?)?;
    let exclusions = validate_exclusions(require_list(map, "exclusions")?)?;
    let package_overrides = validate_package_overrides(map, &packages, &exclusions)?;
    let home_project = validate_home_project(require_string(map, "home_project")?)?;
    let factory_project =
        validate_factory_project(require_string(map, "factory_project")?, &home_project)?;
    let deprecated_ui_keys = ["ui_bind", "ui_port"]
        .into_iter()
        .filter(|key| map.contains_key(key))
        .collect();

    let config = Config {
        packages,
        exclusions,
        targets: require_targets(map)?,
        leap_cves: validate_leap_cves(require_list(map, "leap_cves")?)?,
        concurrency: require_int(map, "concurrency", 1, u32::MAX as i64)? as u32,
        daily_sr_cap: require_capped_u32(map, "daily_sr_cap", 10)?,
        batch_min_size,
        max_review_actions_per_run: require_capped_u32(
            map,
            "max_review_actions_per_run",
            DEFAULT_MAX_REVIEW_ACTIONS_PER_RUN,
        )?,
        max_review_actions_per_day: require_capped_u32(
            map,
            "max_review_actions_per_day",
            DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY,
        )?,
        max_comment_actions_per_run: require_capped_u32(
            map,
            "max_comment_actions_per_run",
            DEFAULT_MAX_COMMENT_ACTIONS_PER_RUN,
        )?,
        max_comment_actions_per_day: require_capped_u32(
            map,
            "max_comment_actions_per_day",
            DEFAULT_MAX_COMMENT_ACTIONS_PER_DAY,
        )?,
        max_request_changes_actions_per_run: require_capped_u32(
            map,
            "max_request_changes_actions_per_run",
            DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_RUN,
        )?,
        max_request_changes_actions_per_day: require_capped_u32(
            map,
            "max_request_changes_actions_per_day",
            DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_DAY,
        )?,
        max_follow_up_actions_per_run: require_capped_u32(
            map,
            "max_follow_up_actions_per_run",
            DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_RUN,
        )?,
        max_follow_up_actions_per_day: require_capped_u32(
            map,
            "max_follow_up_actions_per_day",
            DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_DAY,
        )?,
        max_accept_actions_per_run: require_capped_u32(
            map,
            "max_accept_actions_per_run",
            DEFAULT_MAX_ACCEPT_ACTIONS_PER_RUN,
        )?,
        max_accept_actions_per_day: require_capped_u32(
            map,
            "max_accept_actions_per_day",
            DEFAULT_MAX_ACCEPT_ACTIONS_PER_DAY,
        )?,
        review_canary_size: require_int(map, "review_canary_size", 0, u32::MAX as i64)? as u32,
        handoff_max_respawns: require_int(map, "handoff_max_respawns", 0, u32::MAX as i64)? as u32,
        llm_outage_packages: require_int(map, "llm_outage_packages", 1, u32::MAX as i64)? as usize,
        kill_switch: require_bool(map, "kill_switch", false)?,
        watch_all_packages: require_bool(map, "watch_all_packages", false)?,
        report_only: require_bool(map, "report_only", true)?,
        dry_run: require_bool(map, "dry_run", true)?,
        testing: require_bool(map, "testing", false)?,
        testing_graduate_after: require_opt_u32(map, "testing_graduate_after")?,
        home_project,
        factory_project,
        review_comment_stage: require_bool(map, "review_comment_stage", false)?,
        review_request_changes_stage: require_bool(map, "review_request_changes_stage", false)?,
        review_accept_stage: require_bool(map, "review_accept_stage", false)?,
        review_follow_up_stage: require_bool(map, "review_follow_up_stage", false)?,
        releaser_mode: require_releaser_mode(map)?,
        hygiene_projects: validate_hygiene_projects(require_list(map, "hygiene_projects")?)?,
        build_cycle_allowlist: validate_build_cycle_allowlist(require_list(
            map,
            "build_cycle_allowlist",
        )?)?,
        observer,
        planner: require_planner(map)?,
        agent,
        forges,
        maintenance_gitea_host: validate_maintenance_gitea_host(require_string(
            map,
            "maintenance_gitea_host",
        )?)?,
        bugzilla_search: require_string(map, "bugzilla_search")?,
        bugzilla_assignees: validate_bugzilla_assignees(require_list(map, "bugzilla_assignees")?)?,
        jira_search,
        jira_assignees,
        jira_projects,
        jira_base_url,
        redmine_assignees,
        redmine_base_url,
        github_repos: validate_github_repos("github_repos", require_list(map, "github_repos")?)?,
        github_repos_by_host,
        cleanup_interval_hours: require_int(map, "cleanup_interval_hours", 0, u32::MAX as i64)?
            as u32,
        cleanup_usage_items_threshold: require_int(
            map,
            "cleanup_usage_items_threshold",
            0,
            u32::MAX as i64,
        )? as u32,
        cleanup_usage_bytes_threshold: require_int(
            map,
            "cleanup_usage_bytes_threshold",
            0,
            i64::MAX,
        )? as u64,
        priority_overrides: validate_priority_overrides(require_list(map, "priority_overrides")?)?,
        package_overrides,
        downgrade_overrides: validate_downgrade_overrides(require_list(
            map,
            "downgrade_overrides",
        )?)?,
        ui_bind: validate_ui_bind(require_string(map, "ui_bind")?)?,
        ui_port: require_int(map, "ui_port", 1, 65535)? as u16,
        deprecated_ui_keys,
        api_bind: validate_bind(
            require_string(map, "api_bind")?,
            "api_bind",
            DEFAULT_API_BIND,
        )?,
        api_port: require_int(map, "api_port", 0, 65535)? as u16,
        ui_base_url,
        path: String::new(),
    };
    validate_home_lab(&config)?;
    Ok(config)
}

/// The structural home-lab bound (`factory_project:` set):
/// the run can only ever name the listed bare packages on
/// the OBS forge, with every surface that could write
/// outside the home project off — review stages, the
/// releaser, watch-all discovery. The forward leg and the
/// cleanup sweeps check the same bound at their own entry.
fn validate_home_lab(config: &Config) -> Result<(), ConfigError> {
    if !config.home_lab() {
        return Ok(());
    }
    let refuse = |what: &str| Err(ConfigError(format!("factory_project: the home lab {what}")));
    if config.packages.is_empty() || config.packages.iter().any(|package| package.contains('/')) {
        return refuse("needs a non-empty packages list of bare package names");
    }
    if config.watch_all_packages {
        return refuse("refuses watch_all_packages");
    }
    if config.forges.len() != 1 || config.forges[0].kind() != Some(ForgeKind::Obs) {
        return refuse("runs the obs forge only");
    }
    if config.review_comment_stage
        || config.review_request_changes_stage
        || config.review_accept_stage
        || config.review_follow_up_stage
    {
        return refuse("refuses review-queue stages");
    }
    if config.releaser_mode != ReleaserMode::Disabled {
        return refuse("refuses the releaser");
    }
    Ok(())
}

/// Validate the deprecated `ui_bind` value at config load:
/// empty means the legacy default; otherwise an IP literal
/// (v4 or v6). The daemon ignores the value after validation,
/// but retaining the validation keeps a malformed legacy
/// config from silently looking migrated.
fn validate_ui_bind(value: String) -> Result<String, ConfigError> {
    validate_bind(value, "ui_bind", DEFAULT_UI_BIND)
}

/// Validate a bind value at config load: empty means the
/// default loopback bind; otherwise an IP literal (v4 or v6).
/// A hostname is a config error — the API bind is resolved once
/// at startup, and a name that failed to resolve must not
/// silently bind somewhere else.
fn validate_bind(value: String, key: &str, default: &str) -> Result<String, ConfigError> {
    if value.is_empty() {
        return Ok(default.to_string());
    }
    value.parse::<std::net::IpAddr>().map_err(|_| {
        ConfigError(format!(
            "{key}: expected an IP address, got {shown:?}",
            shown = redact_url_for_error(&value)
        ))
    })?;
    Ok(value)
}

/// Validate the `ui_base_url` value at config load:
/// empty means no UI link line in notifications; otherwise an
/// `http(s)://` base URL — the scheme check is case-insensitive
/// (RFC 3986), like `is_http_base` — with a non-empty authority,
/// no userinfo, and no query, fragment, or quote/angle character.
/// Trailing slashes are stripped, so the base joins the `/item?...`
/// path cleanly.
fn validate_ui_base_url(raw: String) -> Result<Option<String>, ConfigError> {
    let shown = redact_url_for_error(&raw);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let base = trimmed.trim_end_matches('/');
    let lower = base.to_ascii_lowercase();
    let Some(_) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    else {
        return Err(ConfigError(format!(
            "ui_base_url: expected an http:// or https:// URL, got {shown:?}"
        )));
    };
    // The authority structure comes from the `url` crate: a
    // non-numeric port is not a host; a hand split would
    // accept it. WHATWG skips extra slashes after the scheme,
    // so the authority must be non-empty on the raw spelling:
    // `https:///evil` has no host, and the link line would point
    // at a path the scheme only pretends to name.
    // The parse rejects an empty or invalid host or port;
    // the raw authority check below catches the empty-authority
    // spelling the parser collapses.
    url::Url::parse(base).map_err(|_| {
        ConfigError(format!(
            "ui_base_url: expected a host after the scheme, got {shown:?}"
        ))
    })?;
    let authority = raw_authority(base);
    if authority.is_empty() {
        return Err(ConfigError(format!(
            "ui_base_url: expected a host after the scheme, got {shown:?}"
        )));
    }
    // No userinfo: `https://user@host` names a host the authority
    // only pretends to — `is_http_base` rejects it, so the config
    // check must too. Userinfo always carries an at-sign in the
    // raw authority, including the empty userinfo the parser
    // normalizes away and a password-only userinfo, so the raw
    // authority carries the check.
    if authority.contains('@') {
        return Err(ConfigError(format!(
            "ui_base_url: expected a host with no userinfo, got {shown:?}"
        )));
    }
    if base.chars().any(|c| c.is_whitespace() || c == '\\')
        || base.contains(['?', '#', '"', '<', '>'])
    {
        return Err(ConfigError(format!(
            "ui_base_url: expected a base URL with no whitespace, backslash, query, fragment, or quote/angle character, got {shown:?}"
        )));
    }
    Ok(Some(base.to_string()))
}

/// Validate the `leap_cves` value at config load: every entry
/// is `package:CVE-YYYY-NNNN` (public) or
/// `package:CVE-YYYY-NNNN:embargoed` (embargoed, not yet
/// disclosed), the package a valid OBS name, the CVE parsed
/// through geectl's `CveId` and stored in its normalized
/// spelling. Duplicates collapse: one entry per (package, CVE).
/// The same (package, CVE) listed with both markings refuses:
/// the embargo state is unjudgeable and never defaults to
/// public. An unknown suffix refuses the same way. Error text
/// never echoes the entry: a malformed embargoed entry is
/// still embargoed detail, and logs must not name it.
fn validate_leap_cves(entries: Vec<String>) -> Result<Vec<LeapCve>, ConfigError> {
    let mut out: Vec<LeapCve> = Vec::new();
    for entry in &entries {
        let Some((package, rest)) = entry.split_once(':') else {
            return Err(ConfigError(
                "invalid leap_cves entry: expected 'package:CVE-YYYY-NNNN' or \
                 'package:CVE-YYYY-NNNN:embargoed'"
                    .to_string(),
            ));
        };
        if !valid_bare_package_name(package) {
            return Err(ConfigError(
                "invalid leap_cves entry: the package must be a valid OBS package name".to_string(),
            ));
        }
        let (cve, embargoed) = match rest.split_once(':') {
            None => (rest, false),
            Some((cve, "embargoed")) => (cve, true),
            Some(_) => {
                return Err(ConfigError(
                    "invalid leap_cves entry: the only suffix is ':embargoed'; \
                     an unread embargo marking refuses, never defaults to public"
                        .to_string(),
                ));
            }
        };
        let cve = crate::cve::CveId::parse(cve).map_err(|_| {
            ConfigError("invalid leap_cves entry: expected a CVE id (CVE-YYYY-NNNN)".to_string())
        })?;
        let leap_cve = LeapCve {
            package: package.to_string(),
            cve: cve.as_str().to_string(),
            embargoed,
        };
        if let Some(existing) = out
            .iter()
            .find(|e| e.package == leap_cve.package && e.cve == leap_cve.cve)
        {
            if existing.embargoed != leap_cve.embargoed {
                return Err(ConfigError(
                    "leap_cves: one listed CVE carries both public and embargoed \
                     markings; refusing to guess its disclosure state"
                        .to_string(),
                ));
            }
        } else {
            out.push(leap_cve);
        }
    }
    Ok(out)
}

/// Validate the `priority_overrides` value at config load: every
/// entry is `handle:priority` (see `PriorityOverride`) — the
/// priority word after the LAST colon, so a review ref carrying
/// colons (`obs:123`, `gitea:owner/repo#1`) still parses. The
/// handle must be non-empty with no whitespace; the word must be
/// `security` | `hotfix` | `routine`. Duplicate handles are
/// dropped, first-seen wins (like `forges`).
fn validate_priority_overrides(
    overrides: Vec<String>,
) -> Result<Vec<PriorityOverride>, ConfigError> {
    let mut entries: Vec<PriorityOverride> = Vec::new();
    // Seen handle identities: first-seen wins, decided by set
    // membership instead of re-folding every kept handle.
    let mut seen: HashSet<String> = HashSet::new();
    for entry in &overrides {
        let (handle, word) = match entry.rsplit_once(':') {
            Some((handle, word)) => (handle, word),
            None => {
                return Err(ConfigError(format!(
                    "invalid priority_overrides entry {shown:?}: expected 'handle:priority'",
                    shown = redact_label_for_error(entry)
                )));
            }
        };
        if !valid_override_handle(handle) {
            return Err(ConfigError(format!(
                "invalid priority_overrides entry {shown:?}: the handle must be non-empty with no whitespace",
                shown = redact_label_for_error(entry)
            )));
        }
        let Some(priority) = Priority::parse(word) else {
            return Err(ConfigError(format!(
                "invalid priority_overrides entry {shown:?}: expected a priority of security, hotfix, or routine",
                shown = redact_label_for_error(entry)
            )));
        };
        let override_entry = PriorityOverride {
            handle: handle.to_string(),
            priority,
        };
        if seen.insert(identity_reference(&override_entry.handle)) {
            entries.push(override_entry);
        }
    }
    Ok(entries)
}

/// Validate the `downgrade_overrides` value at config load:
/// every entry is
/// `package@target-project filed-evr over target-evr by who -- reason`
/// (see `DowngradeOverride`). Every field is required and the
/// reason must be non-empty: an override without its audit
/// record is a config error, never a silent allow. Both EVRs
/// must spell a judgeable EVR and the filed one must actually
/// be older than the target — an entry naming no downgrade is
/// stale or typo'd and fails load instead of sitting armed
/// or silently never applying. A duplicate entry (same
/// package, target, and EVR pair) fails the same way.
fn validate_downgrade_overrides(
    overrides: Vec<String>,
) -> Result<Vec<DowngradeOverride>, ConfigError> {
    let mut entries: Vec<DowngradeOverride> = Vec::new();
    for entry in &overrides {
        let shown_entry = redact_label_for_error(entry);
        let invalid = |why: &str| {
            ConfigError(format!(
                "invalid downgrade_overrides entry {shown_entry:?}: {why}; expected 'package@target-project filed-evr over target-evr by who -- reason'"
            ))
        };
        let (head, reason) = entry
            .split_once(" -- ")
            .ok_or_else(|| invalid("the reason after ' -- ' is required"))?;
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(invalid("the reason must be non-empty"));
        }
        let fields: Vec<&str> = head.split_whitespace().collect();
        let [binding, filed_evr, over, target_evr, by, decided_by] = fields.as_slice() else {
            return Err(invalid("expected exactly six fields before ' -- '"));
        };
        if *over != "over" || *by != "by" {
            return Err(invalid("expected 'filed-evr over target-evr by who'"));
        }
        let (package, target_project) = binding
            .rsplit_once('@')
            .ok_or_else(|| invalid("expected 'package@target-project'"))?;
        if !valid_obs_name(package) {
            return Err(invalid("the package must be a valid OBS package name"));
        }
        if target_project.is_empty() || !target_project.split(':').all(valid_obs_name) {
            return Err(invalid("the target project is not a project name"));
        }
        if decided_by.is_empty()
            || !decided_by
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return Err(invalid("the decider must be a plain handle"));
        }
        let filed = parse_override_evr(filed_evr)
            .ok_or_else(|| invalid("the filed EVR must spell [epoch:]version[-release]"))?;
        let target = parse_override_evr(target_evr)
            .ok_or_else(|| invalid("the target EVR must spell [epoch:]version[-release]"))?;
        // A downgrade, or the epoch-bump sibling: EVR newer by
        // epoch while the version goes backwards. The
        // full-EVR judgement passes the sibling, so its entry
        // authorizes nothing; it still loads, so a decision
        // recorded before that judgement landed does not
        // break config load on upgrade. Anything else names
        // no refusal and fails load.
        let version_lower = crate::version::compare_versions(&filed.version, &target.version)
            == std::cmp::Ordering::Less;
        if filed.compare(&target) != Some(std::cmp::Ordering::Less) && !version_lower {
            return Err(invalid(
                "the filed EVR is not older than the target EVR, so the entry names no downgrade",
            ));
        }
        let override_entry = DowngradeOverride {
            package: package.to_string(),
            target_project: target_project.to_string(),
            filed_evr: filed.to_string(),
            target_evr: target.to_string(),
            decided_by: decided_by.to_string(),
            reason: reason.to_string(),
        };
        if entries.iter().any(|other: &DowngradeOverride| {
            other.package == override_entry.package
                && other.target_project == override_entry.target_project
                && other.filed_evr == override_entry.filed_evr
                && other.target_evr == override_entry.target_evr
        }) {
            return Err(invalid("duplicate entry for the same downgrade"));
        }
        entries.push(override_entry);
    }
    Ok(entries)
}

/// One EVR spelling from a `downgrade_overrides` entry, read
/// through the spec EVR reader so the stored spelling
/// is its canonical spelling: `[epoch:]version[-release]`. The
/// release may be concrete, the build-counter placeholder,
/// any malformed spelling verbatim (it decides nothing when
/// epoch or version already decides), ambiguous — spelled
/// `version-?` — or absent, spelled plain `version`. A
/// literal all-`?` release carries one extra `?` in the
/// entry (`version-??` is a literal `Release: ?`), so the
/// ambiguous and literal spellings never collide. A leading
/// `0:` epoch canonicalizes
/// away. `None` for anything else — the entry then fails
/// config load.
fn parse_override_evr(spelling: &str) -> Option<crate::version::SpecEvr> {
    // Epoch only when the prefix is digits: a malformed
    // release may carry ':' itself (`%(echo:1)`). Version
    // carries no '-', so the first '-' splits the release,
    // which may carry '-' too (`%(echo-1)`).
    let (epoch, rest) = match spelling.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            (Some(epoch), rest)
        }
        _ => (None, spelling),
    };
    let (version, release) = match rest.split_once('-') {
        Some((version, release)) => (version, Some(release)),
        None => (rest, None),
    };
    if let Some(release) = release
        && !release.is_empty()
        && release.chars().all(|c| c == '?')
    {
        // An ambiguous release spells `version-?`
        // and an absent one as plain `version`: distinct
        // spellings, distinct entries. Two or more `?` is the
        // escaped literal all-`?` release, one `?` shorter.
        let mut evr = parse_override_evr(&match epoch {
            Some(epoch) => format!("{epoch}:{version}"),
            None => version.to_string(),
        })?;
        evr.release = if release.len() == 1 {
            crate::version::SpecRelease::Ambiguous
        } else {
            crate::version::SpecRelease::Malformed("?".repeat(release.len() - 1))
        };
        return Some(evr);
    }
    let mut spec = String::from("Name: override\n");
    if let Some(epoch) = epoch {
        spec.push_str(&format!("Epoch: {epoch}\n"));
    }
    spec.push_str(&format!("Version: {version}\n"));
    if let Some(release) = release {
        spec.push_str(&format!("Release: {release}\n"));
    }
    let evr = crate::version::parse_spec_evr(&spec).ok()?;
    if matches!(evr.release, crate::version::SpecRelease::Ambiguous) {
        return None;
    }
    // The round trip must reproduce the canonical spelling
    // (leading-zero epoch dropped): a version the reader
    // rewrites is not a spelling a judgement will ever print,
    // so the entry could never match and must not load.
    let canonical = match epoch {
        Some(epoch) => {
            let epoch = epoch.trim_start_matches('0');
            if epoch.is_empty() {
                rest.to_string()
            } else {
                format!("{epoch}:{rest}")
            }
        }
        None => spelling.to_string(),
    };
    (evr.to_string() == canonical).then_some(evr)
}

/// The known keys of one `package_overrides:` entry.
const OVERRIDE_KEYS: &[&str] = &[
    "track",
    "pin",
    "lockstep_with",
    "skip",
    "source_binaries_allow",
    "soname_removal_allow",
];

/// The known keys of a `track:` map. `subdirectory` is known
/// but unsupported — `parse_track` rejects it outright, so a
/// config asking for it fails loudly instead of loading as if
/// the field did not exist.
const TRACK_KEYS: &[&str] = &[
    "registry",
    "forge",
    "repo",
    "tag_prefix",
    "tag_regex",
    "subdirectory",
];

/// The collectors a `track registry:` may name, exactly as
/// `Collector::name` reports them. Repology, Anitya and
/// Distrowatch run for every package. PyPI, npm and crates.io
/// normally run only when the spec's `Source0:` names one, but a
/// package whose `Source0:` is a local service-generated tarball
/// — a `_service` tar_scm package — names no registry in the
/// spec, so the track is how the operator names the registry
/// that supplies its candidate; the watcher then runs that
/// collector by package name. A track naming a different
/// registry than `Source0:` routes around it.
const TRACK_REGISTRIES: &[&str] = &["repology", "anitya", "pypi", "npm", "crates", "distrowatch"];

/// Validate the `package_overrides` section at config load: one
/// override per package, each a mapping of the known override
/// keys (see `PackageOverride`). Unknown override or track keys
/// fail; a `track` field the watcher cannot honour
/// (`subdirectory`) fails with its own message, never silently.
/// `lockstep_with` is checked in a second pass, once every
/// override is known: the partner must be a valid package name,
/// not the package itself, not excluded, not skipped, and — when
/// `packages` names the watch list — a member of it. The
/// overridden package itself gets the same membership check in
/// that pass, so a typo'd override name fails load instead of
/// silently never applying. With an empty `packages` list the
/// load cannot know the Factory list, so any valid name passes
/// and a partner with no surviving entry in the sweep notes at runtime.
fn validate_package_overrides(
    map: &serde_yaml::Mapping,
    packages: &[String],
    exclusions: &[String],
) -> Result<Vec<PackageOverride>, ConfigError> {
    let Some(section) = map.get("package_overrides") else {
        return Ok(Vec::new());
    };
    if matches!(section, serde_yaml::Value::Null) {
        return Ok(Vec::new());
    }
    let serde_yaml::Value::Mapping(section) = section else {
        return Err(ConfigError(
            "package_overrides: expected a section".to_string(),
        ));
    };
    let mut overrides: Vec<PackageOverride> = Vec::new();
    for (key, value) in section {
        let package = key_as_str(key);
        if !valid_bare_package_name(&package) {
            return Err(ConfigError(format!(
                "package_overrides {shown:?}: expected a valid OBS package name",
                shown = redact_label_for_error(&package)
            )));
        }
        let shown_package = redact_label_for_error(&package);
        let serde_yaml::Value::Mapping(override_map) = value else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package}: expected an override mapping"
            )));
        };
        check_unknown_keys(
            override_map,
            OVERRIDE_KEYS,
            &format!("package_overrides {shown_package}"),
            &[],
        )?;
        let track = parse_track(&package, override_map.get("track"))?;
        let pin = match override_map.get("pin") {
            None => None,
            Some(value) => Some(require_pin(&package, value)?),
        };
        let lockstep_with = match override_map.get("lockstep_with") {
            None => None,
            Some(serde_yaml::Value::String(s)) => {
                let partner = s.trim();
                if !valid_bare_package_name(partner) {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} lockstep_with: expected a valid OBS package name, got {shown:?}",
                        shown = redact_label_for_error(s)
                    )));
                }
                Some(partner.to_string())
            }
            Some(_) => {
                return Err(ConfigError(format!(
                    "package_overrides {shown_package} lockstep_with: expected a string"
                )));
            }
        };
        if let Some(partner) = &lockstep_with
            && partner == &package
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} lockstep_with: a package cannot lockstep with itself"
            )));
        }
        let skip = match override_map.get("skip") {
            None => None,
            Some(serde_yaml::Value::String(s)) => {
                let reason = s.trim();
                if reason.is_empty() {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} skip: the reason must be non-empty"
                    )));
                }
                Some(reason.to_string())
            }
            Some(_) => {
                return Err(ConfigError(format!(
                    "package_overrides {shown_package} skip: expected a string"
                )));
            }
        };
        let source_binaries_allow =
            require_source_binaries_allow(&package, override_map.get("source_binaries_allow"))?;
        let soname_removal_allow =
            require_soname_removal_allow(&package, override_map.get("soname_removal_allow"))?;
        if track.is_none()
            && pin.is_none()
            && lockstep_with.is_none()
            && skip.is_none()
            && source_binaries_allow.is_empty()
            && soname_removal_allow.is_empty()
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package}: the override names no field (pin, track, lockstep_with, skip, source_binaries_allow, or soname_removal_allow)"
            )));
        }
        overrides.push(PackageOverride {
            package,
            track,
            pin,
            lockstep_with,
            skip,
            source_binaries_allow,
            soname_removal_allow,
        });
    }
    // Membership prepared once: the checks below ask per
    // override, never re-scanning the configured lists.
    let excluded: HashSet<&str> = exclusions.iter().map(String::as_str).collect();
    let watched: HashSet<&str> = packages.iter().map(String::as_str).collect();
    let skipped: HashSet<&str> = overrides
        .iter()
        .filter(|other| other.skip.is_some())
        .map(|other| other.package.as_str())
        .collect();
    for entry in &overrides {
        // The overridden package itself must not be excluded: an
        // excluded package never yields a candidate (watched() is
        // false for exclusions), so the override would load fine
        // and silently never apply — the same failure mode the
        // lockstep-partner check below rejects.
        if excluded.contains(entry.package.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {}: package is excluded and can never yield a candidate",
                redact_label_for_error(&entry.package)
            )));
        }
        // The overridden package itself must be watched when the
        // list names one: a typo'd name (say `ffmpeg4:` for
        // `ffmpeg-4:`) would otherwise load fine and silently
        // never apply, leaving the package queued or bumped as if
        // unprotected. Same rule as the lockstep partner below.
        if !packages.is_empty() && !watched.contains(entry.package.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {}: package is not a watched package",
                redact_label_for_error(&entry.package)
            )));
        }
        let Some(partner) = &entry.lockstep_with else {
            continue;
        };
        if excluded.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is excluded and can never yield a candidate",
                redact_label_for_error(&entry.package),
                shown_partner = redact_label_for_error(partner)
            )));
        }
        if skipped.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is skipped and can never yield a candidate",
                redact_label_for_error(&entry.package),
                shown_partner = redact_label_for_error(partner)
            )));
        }
        if !packages.is_empty() && !watched.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is not a watched package",
                redact_label_for_error(&entry.package),
                shown_partner = redact_label_for_error(partner)
            )));
        }
    }
    Ok(overrides)
}

/// The `pin:` value: a version string. A bare `4.7` parses as a
/// YAML float, not a string, so a number is accepted too and read
/// via its Display — a pin is a version, and quoting every `x.y`
/// pin would be a footgun. The spelling is lost at parse time for
/// trailing-zero decimals (a bare `4.70` reads as `4.7`), so quote
/// pins like that. Anything else errors.
fn require_pin(package: &str, value: &serde_yaml::Value) -> Result<String, ConfigError> {
    let raw = match value {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} pin: expected a string",
                shown_package = redact_label_for_error(package)
            )));
        }
    };
    let pin = raw.trim();
    if pin.is_empty() || pin.contains(char::is_whitespace) {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} pin: expected a non-empty version with no whitespace, got {shown:?}",
            shown_package = redact_label_for_error(package),
            shown = redact_label_for_error(&raw)
        )));
    }
    Ok(pin.to_string())
}

/// The `source_binaries_allow:` value: the exact source file
/// names the daemon `source-binaries` gate leg allows for this
/// package. Exact names only — no globs, no paths — so the
/// exemption stays auditable and a typo fails load instead of
/// silently exempting nothing (or everything): a name is
/// non-empty, carries no path separator, newline, control
/// character, or glob metacharacter, and no duplicate name
/// loads. An empty list names no file and fails too. A dead
/// entry fails load as well: listing metadata the scan never
/// judges, the service-generated `_service:<service>:<file>`
/// form (the leg matches the plain name), and any name that
/// is not a prebuilt binary artifact the scan judges.
fn require_source_binaries_allow(
    package: &str,
    value: Option<&serde_yaml::Value>,
) -> Result<Vec<String>, ConfigError> {
    let shown_package = redact_label_for_error(package);
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let serde_yaml::Value::Sequence(items) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} source_binaries_allow: expected a list of exact file names"
        )));
    };
    if items.is_empty() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} source_binaries_allow: the list must name at least one file"
        )));
    }
    let mut names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let serde_yaml::Value::String(name) = item else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: expected a string file name"
            )));
        };
        let shown_name = redact_label_for_error(name);
        if name.trim() != name
            || name.is_empty()
            || name == "."
            || name == ".."
            || name.chars().any(|ch| {
                ch == '/' || ch == '\\' || ch.is_control() || matches!(ch, '*' | '?' | '[' | ']')
            })
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is not an exact file name (no paths, globs, or surrounding whitespace)"
            )));
        }
        if name.starts_with("_service:") {
            // Recommend the plain name only when it would pass
            // this same validation: a generated metadata or
            // non-artifact name (`_service:...:_link`) is a dead
            // entry either way, so the fix is removal, not
            // listing a name the next check rejects.
            let hint = match generated_plain_name(name) {
                Some(plain)
                    if listing_metadata(plain).is_none()
                        && is_prebuilt_binary_artifact(plain)
                        && plain.trim() == plain
                        && !plain.chars().any(|ch| {
                            ch == '/'
                                || ch == '\\'
                                || ch.is_control()
                                || matches!(ch, '*' | '?' | '[' | ']')
                        }) =>
                {
                    format!("list the plain file name {:?} instead", redact_label_for_error(plain))
                }
                Some(_) => {
                    "the plain name it generates is listing metadata or not a prebuilt binary artifact the scan judges; remove the entry".to_string()
                }
                None => {
                    "remove it, or list the plain artifact file name it generates".to_string()
                }
            };
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is the service-generated form; {hint}"
            )));
        }
        if listing_metadata(name).is_some() {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is listing metadata the source-binaries scan never judges; remove it"
            )));
        }
        if !is_prebuilt_binary_artifact(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is not a prebuilt binary artifact name the source-binaries scan judges; it would exempt nothing"
            )));
        }
        if names.contains(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: duplicate file name {shown_name:?}"
            )));
        }
        names.push(name.clone());
    }
    Ok(names)
}

/// The `soname_removal_allow:` value: the exact sonames the
/// daemon `soname-abi` gate leg allows this package to stop
/// providing. Exact names only — qualifiers as judged, no
/// globs — so the exemption stays auditable and a typo fails
/// load instead of silently exempting nothing (or
/// everything): every entry must be a soname the leg judges
/// ([`crate::gates::judged_soname`], the grammar the surface
/// read uses), so a bare devel symlink name, a path, or a
/// glob is a dead entry and fails load, as do duplicates
/// and an empty list.
fn require_soname_removal_allow(
    package: &str,
    value: Option<&serde_yaml::Value>,
) -> Result<Vec<String>, ConfigError> {
    let shown_package = redact_label_for_error(package);
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let serde_yaml::Value::Sequence(items) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} soname_removal_allow: expected a list of exact soname names"
        )));
    };
    if items.is_empty() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} soname_removal_allow: the list must name at least one soname"
        )));
    }
    let mut names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let serde_yaml::Value::String(name) = item else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: expected a string soname name"
            )));
        };
        let shown_name = redact_label_for_error(name);
        if crate::gates::judged_soname(name).as_deref() != Some(name.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: {shown_name:?} is not an exact judged soname name (qualifiers as recorded, no paths, globs, or surrounding whitespace); it would exempt nothing"
            )));
        }
        if names.contains(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: duplicate soname name {shown_name:?}"
            )));
        }
        names.push(name.clone());
    }
    Ok(names)
}

/// Validate one `track:` map (see `Track`): unknown sub-keys
/// fail; `registry` must name a collector, `forge` only
/// `github`, `forge` and `repo` need each other, `tag_prefix`
/// and `tag_regex` are alternatives, and `subdirectory` is
/// rejected outright — no collector reads subdirectory versions,
/// so accepting it would silently ignore the operator's intent.
/// An empty map names no stream and fails too.
fn parse_track(
    package: &str,
    value: Option<&serde_yaml::Value>,
) -> Result<Option<Track>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let shown_package = redact_label_for_error(package);
    let serde_yaml::Value::Mapping(track) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: expected a mapping"
        )));
    };
    check_unknown_keys(
        track,
        TRACK_KEYS,
        &format!("package_overrides {shown_package} track"),
        &[],
    )?;
    // Unsupported first: the config asks for something the
    // watcher cannot honour, whatever else the track says.
    if track.get("subdirectory").is_some() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track subdirectory: not supported by the watcher — no collector reads subdirectory versions"
        )));
    }
    let string_field = |name: &str| -> Result<Option<String>, ConfigError> {
        match track.get(name) {
            None => Ok(None),
            Some(serde_yaml::Value::String(s)) => {
                let value = s.trim();
                if value.is_empty() {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} track {name}: must be non-empty"
                    )));
                }
                Ok(Some(value.to_string()))
            }
            Some(_) => Err(ConfigError(format!(
                "package_overrides {shown_package} track {name}: expected a string"
            ))),
        }
    };
    let registry = string_field("registry")?;
    if let Some(registry) = &registry
        && !TRACK_REGISTRIES.contains(&registry.as_str())
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track registry: unknown collector {shown:?} (expected repology, anitya, pypi, npm, crates, or distrowatch)",
            shown = redact_label_for_error(registry)
        )));
    }
    let forge = string_field("forge")?;
    if let Some(forge) = &forge
        && forge != "github"
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track forge: unknown forge {shown:?} (track forge supports github only; a GitLab checker comes from the spec URL)",
            shown = redact_label_for_error(forge)
        )));
    }
    let repo = string_field("repo")?;
    if let Some(repo) = &repo
        && !is_owner_repo(repo)
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track repo: expected owner/repo, got {shown:?}",
            shown = redact_label_for_error(repo)
        )));
    }
    match (&forge, &repo) {
        (Some(_), None) => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} track forge: a forge needs a repo (owner/repo)"
            )));
        }
        (None, Some(_)) => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} track repo: a repo needs a forge"
            )));
        }
        _ => {}
    }
    let tag_prefix = string_field("tag_prefix")?;
    let tag_regex = string_field("tag_regex")?;
    if let Some(pattern) = &tag_regex
        && regex::Regex::new(pattern).is_err()
    {
        // The regex error echoes the pattern (snippet and
        // caret), so it never rides along: the redacted
        // pattern and the field name are the diagnostic.
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track tag_regex: invalid regex {shown:?}",
            shown = redact_url_for_error(pattern)
        )));
    }
    if tag_prefix.is_some() && tag_regex.is_some() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: tag_prefix and tag_regex are alternatives, set one"
        )));
    }
    if registry.is_none()
        && forge.is_none()
        && repo.is_none()
        && tag_prefix.is_none()
        && tag_regex.is_none()
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: the track names no field (registry, forge, tag_prefix, or tag_regex)"
        )));
    }
    Ok(Some(Track {
        registry,
        forge,
        repo,
        tag_prefix,
        tag_regex,
    }))
}

/// The one handle rule for priority overrides: non-empty with no
/// whitespace. The validator (`validate_priority_overrides`), the
/// upsert matcher (`override_line_handle`), and
/// `set_priority_override` all read it here, so a handle the matcher
/// would accept but the validator rejects (or the reverse) cannot
/// arise.
pub fn valid_override_handle(handle: &str) -> bool {
    !handle.is_empty() && !handle.contains(char::is_whitespace)
}

/// Upsert one priority override into config file text, preserving
/// every other line: replace the entry for `handle` when the
/// `priority_overrides:` list already has one, append a line to
/// the list when it does not, or append the whole list at the end
/// of the file when the key is absent. The result is validated by
/// the caller with `load_config_text` — this function only moves
/// text, it never decides validity. A list item for another handle
/// is never touched. The entry for the handle is found by parsing
/// each list line (see `override_line_handle`), so a hand-written
/// item at any indentation is replaced in place (keeping its
/// indent), a handle that merely prefixes another
/// (`gitea` vs `gitea:owner/repo#1`) is never confused with it,
/// and any later duplicates for the handle are dropped. A trailing
/// comment on the replaced entry is kept.
/// The handle an override list line names, if the line is an
/// override entry: the indent and `- ` stripped, the comment
/// stripped, split on the last colon, the trailing word a
/// priority. Anything else — another handle (including one that
/// has this handle as a colon-prefix), a malformed line — names
/// no handle. The handle rule is the shared one (see
/// `valid_override_handle`): a whitespace handle names nothing.
fn override_line_handle(line: &str) -> Option<&str> {
    let item = strip_comment(line).trim_start().strip_prefix("- ")?;
    let item = unquote(item.trim());
    let (handle, word) = item.rsplit_once(':')?;
    if !valid_override_handle(handle) || Priority::parse(word).is_none() {
        return None;
    }
    Some(handle)
}

/// Strip one pair of matching surrounding quotes, mirroring YAML
/// quoting: `"vim:routine"` and `'vim:routine'` both name
/// `vim:routine`. A lone quote, or mismatched quotes, is left alone.
fn unquote(item: &str) -> &str {
    if item.len() >= 2
        && ((item.starts_with('"') && item.ends_with('"'))
            || (item.starts_with('\'') && item.ends_with('\'')))
    {
        &item[1..item.len() - 1]
    } else {
        item
    }
}

pub fn upsert_priority_override(text: &str, handle: &str, priority: Priority) -> String {
    let entry = format!("  - {handle}:{}", priority.as_str());
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // The list header, if the key is present at the top level:
    // a 0-indent line whose comment-stripped form splits on the
    // first `:` into key `priority_overrides` with an empty
    // remainder — exactly how the loader parses a key, so a space
    // before the colon still matches and an indented occurrence
    // (an `observer:` subkey) never does.
    let header = lines.iter().position(|l| {
        !l.starts_with(' ')
            && !l.starts_with('\t')
            && match strip_comment(l).split_once(':') {
                Some((key, rest)) => key.trim() == "priority_overrides" && rest.trim().is_empty(),
                None => false,
            }
    });
    let Some(header) = header else {
        // No list: append it at the end of the file.
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("priority_overrides:".to_string());
        lines.push(entry);
        return join_config_lines(&lines);
    };
    // The list runs from the header to the next top-level key or
    // the end of the file. A list item is a line whose trimmed
    // form starts with `- `, at any indentation — the loader
    // accepts 0-indent items too, so the end must not stop at one.
    // The loader strips comments first, so a comment-only line is
    // skipped, not a key: judge the stripped line.
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(header + 1) {
        let stripped = strip_comment(line);
        let trimmed = stripped.trim_start();
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented && !trimmed.is_empty() && !trimmed.starts_with("- ") {
            end = i;
            break;
        }
    }
    // Replace the entry for this handle, if one is already listed.
    // The handle is parsed out of the line (see
    // `override_line_handle`): a prefix match would mistake
    // `gitea:owner/repo#1` for `gitea`. Any later duplicates for
    // the handle are dropped with the replace.
    // The entry for the handle, under the identity fold: a
    // folding-forge entry spelled in another case is the
    // same override, replaced in place, never duplicated
    // behind the first match the lookup would keep reading.
    let handle_identity = identity_reference(handle);
    let names_handle = |line: &str| {
        override_line_handle(line).is_some_and(|found| identity_reference(found) == handle_identity)
    };
    if let Some(i) = lines[header + 1..end]
        .iter()
        .position(|l| names_handle(l))
        .map(|p| header + 1 + p)
    {
        let indent_len = lines[i].len() - lines[i].trim_start().len();
        // A trailing comment on the replaced entry is kept: the
        // part of the line after what `strip_comment` returns.
        let stripped_len = strip_comment(&lines[i]).len();
        let comment = &lines[i][stripped_len..];
        lines[i] = format!(
            "{}{}{}",
            &lines[i][..indent_len],
            entry.trim_start(),
            comment
        );
        let mut j = i + 1;
        while j < end {
            if names_handle(&lines[j]) {
                lines.remove(j);
                end -= 1;
            } else {
                j += 1;
            }
        }
        return join_config_lines(&lines);
    }
    lines.insert(end, entry);
    join_config_lines(&lines)
}

/// Store one priority override in the config file at `path`: read,
/// upsert, validate, read back, atomic write — the one sequence the
/// CLI (`freshcrab prioritize`) and the future web handler share, so
/// a `POST /api/priority` stores exactly what the CLI stores. The
/// handle rule is the shared one (see `valid_override_handle`); the
/// write is refused when the result would not validate or would not
/// read back at the stored priority. Returns the stored priority.
pub fn set_priority_override(
    path: &std::path::Path,
    handle: &str,
    priority: Priority,
) -> Result<Priority, ConfigError> {
    if !valid_override_handle(handle) {
        return Err(ConfigError(format!(
            "invalid handle {shown:?}: must be non-empty with no whitespace",
            shown = redact_label_for_error(handle)
        )));
    }
    // Read before the guard: a missing config (including a
    // non-UTF-8 name APFS cannot hold) reports as unreadable,
    // not as a guard-lock failure on a derived sidecar name.
    // The authoritative text is re-read under the guard.
    read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    let _guard = crate::atomic::guard_lock(path).map_err(ConfigError)?;
    let text = read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    load_config_text(&text)?;
    let updated = upsert_priority_override(&text, handle, priority);
    let config = load_config_text(&updated)
        .map_err(|e| ConfigError(format!("prioritize would leave the config invalid: {e}")))?;
    if config.priority_override(handle) != Some(priority) {
        return Err(ConfigError(format!(
            "prioritize would leave {shown} at another priority: refusing to write",
            shown = redact_label_for_error(handle)
        )));
    }
    replace_config(path, &text, &updated)
        .map_err(|e| ConfigError(format!("cannot write config file {path:?}: {e}")))?;
    Ok(priority)
}

fn open_config_file(
    path: &std::path::Path,
    write: bool,
    follow: bool,
) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NONBLOCK | if follow { 0 } else { libc::O_NOFOLLOW })
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub(crate) fn read_editable_config(path: &std::path::Path) -> std::io::Result<String> {
    std::io::read_to_string(open_config_file(path, false, false)?)
}

// Mode bits encode the mask, not the owning group's access, on extended ACLs.
fn require_plain_permissions(file: &fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let plain = calcifer_macos_acl::read_acl(std::os::fd::AsFd::as_fd(file))?.is_empty();
    #[cfg(not(target_os = "macos"))]
    let plain = match rustix::fs::fgetxattr_query(file, "system.posix_acl_access") {
        Err(rustix::io::Errno::NODATA) => true,
        Err(e) => return Err(e.into()),
        Ok(_) => false,
    };
    if !plain {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "config replacement cannot preserve extended ACLs",
        ));
    }
    Ok(())
}

/// Extended attributes of an open file, excluding the POSIX
/// ACL attributes `require_plain_permissions` already refuses.
fn extended_attributes(file: &fs::File) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let size = rustix::fs::flistxattr_query(file)?;
    let mut names = vec![0u8; size];
    let len = rustix::fs::flistxattr(file, &mut names[..])?;
    names.truncate(len);
    let mut attributes = Vec::new();
    for name in names.split(|byte| *byte == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        if name == "system.posix_acl_access" || name == "system.posix_acl_default" {
            continue;
        }
        let size = rustix::fs::fgetxattr_query(file, &name)?;
        let mut value = vec![0u8; size];
        let len = rustix::fs::fgetxattr(file, &name, &mut value[..])?;
        value.truncate(len);
        attributes.push((name, value));
    }
    attributes.sort();
    Ok(attributes)
}

/// Caller holds guard_lock from before reading `original` through replacement.
pub(crate) fn replace_config(
    path: &std::path::Path,
    original: &str,
    updated: &str,
) -> std::io::Result<()> {
    replace_config_with(path, original, updated, |tmp, path| {
        crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
    })
}

fn replace_config_with(
    path: &std::path::Path,
    original: &str,
    updated: &str,
    persist: impl FnOnce(&std::path::Path, &std::path::Path) -> Result<(), String>,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt;
    // Rename alone would allow replacing a read-only file in a writable directory.
    let source = open_config_file(path, true, false)?;
    let meta = source.metadata()?;
    if meta.permissions().readonly() || meta.nlink() != 1 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    require_plain_permissions(&source)?;
    let (tmp, file) = crate::atomic::write_private_tmp_file(path, updated).map_err(Error::other)?;
    let check = || {
        let fresh = file.metadata()?;
        if (fresh.uid(), fresh.gid()) != (meta.uid(), meta.gid()) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // A directory default ACL can also grant unintended access on chmod.
        require_plain_permissions(&file)?;
        file.set_permissions(meta.permissions())?;
        file.sync_all()?;
        let current = open_config_file(path, false, false)?;
        require_plain_permissions(&current)?;
        // The rename drops any extended attribute or MAC label
        // the replacement does not carry; refuse instead of
        // silently losing it, as with extended ACLs.
        if extended_attributes(&current)? != extended_attributes(&file)? {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "config replacement cannot preserve extended attributes",
            ));
        }
        let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.mode(), m.nlink(), m.uid(), m.gid());
        if identity(&current.metadata()?) != identity(&meta)
            || std::io::read_to_string(current)? != original
        {
            return Err(Error::new(ErrorKind::InvalidData, "config changed"));
        }
        Ok(())
    };
    if let Err(e) = check() {
        if let (Ok(checked), Ok(named)) = (file.metadata(), fs::symlink_metadata(&tmp))
            && (named.dev(), named.ino()) == (checked.dev(), checked.ino())
        {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }
    persist_checked_config(&file, &tmp, path, meta.mode(), persist)
}

fn persist_checked_config(
    file: &fs::File,
    tmp: &std::path::Path,
    path: &std::path::Path,
    expected_mode: u32,
    persist: impl FnOnce(&std::path::Path, &std::path::Path) -> Result<(), String>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // The guard serializes our writers, but rename still resolves a pathname.
    let checked = file.metadata()?;
    let named = fs::symlink_metadata(tmp)?;
    if (named.dev(), named.ino()) != (checked.dev(), checked.ino()) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    // chmod can succeed while silently dropping setgid.
    if named.nlink() != 1 || named.mode() & 0o7777 != expected_mode & 0o7777 {
        let _ = fs::remove_file(tmp);
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    persist(tmp, path).map_err(std::io::Error::other)
}

/// Join config lines back into file text. The output always
/// ends with a trailing newline (when non-empty).
fn join_config_lines(lines: &[String]) -> String {
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Validate the `home_project` value at config load (fail early, not
/// at filing time): empty means "derive it from the acting OBS login";
/// otherwise it must be exactly `home:<name>` where `<name>` is a valid
/// OBS name with no colon. A stray `:` (e.g. `home:foo:bar`) or a
/// missing name would only fail at the OBS API, after the update was
/// built. A whitespace-only value is treated as unset.
pub(crate) fn validate_home_project(raw: String) -> Result<String, ConfigError> {
    let Some(trimmed) = trimmed_nonempty(&raw) else {
        return Ok(String::new());
    };
    let Some(name) = trimmed.strip_prefix("home:") else {
        return Err(ConfigError(format!(
            "invalid home_project {shown:?}: expected \"home:<username>\" (or empty to derive it from the acting OBS login)",
            shown = redact_label_for_error(&raw)
        )));
    };
    if !valid_bare_package_name(name) {
        return Err(ConfigError(format!(
            "invalid home_project {shown:?}: expected \"home:<username>\" with a valid OBS username",
            shown = redact_label_for_error(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `factory_project` lab value at config load:
/// empty means the real `openSUSE:Factory`. A non-empty value
/// must be a strict subproject of the configured
/// `home_project` (`home:<login>:<segment>[:<segment>...]`,
/// every segment a valid OBS name) — the bound that keeps a
/// lab run's writes inside the home project is checked here,
/// before any daemon cycle can act on it.
pub(crate) fn validate_factory_project(
    raw: String,
    home_project: &str,
) -> Result<String, ConfigError> {
    let Some(trimmed) = trimmed_nonempty(&raw) else {
        return Ok(String::new());
    };
    let shown = redact_label_for_error(&raw);
    if home_project.is_empty() {
        return Err(ConfigError(format!(
            "invalid factory_project {shown:?}: the home lab needs home_project named first"
        )));
    }
    let Some(rest) = trimmed
        .strip_prefix(home_project)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return Err(ConfigError(format!(
            "invalid factory_project {shown:?}: expected a strict subproject of home_project {home_project:?}"
        )));
    };
    if rest.is_empty()
        || rest
            .split(':')
            .any(|segment| !valid_bare_package_name(segment))
    {
        return Err(ConfigError(format!(
            "invalid factory_project {shown:?}: expected a strict subproject of home_project {home_project:?} with valid OBS name segments"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `maintenance_gitea_host` value at config load: the
/// geectl alias of the pool host, or empty (unset). A non-empty
/// value with whitespace can never match an instance alias, so it
/// fails the config.
pub(crate) fn validate_maintenance_gitea_host(raw: String) -> Result<String, ConfigError> {
    let Some(trimmed) = trimmed_nonempty(&raw) else {
        return Ok(String::new());
    };
    if !no_whitespace(trimmed) {
        return Err(ConfigError(format!(
            "invalid maintenance_gitea_host {:?}: expected a geectl alias with no whitespace (or empty to leave the pool host unnamed)",
            redact_label_for_error(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `packages` value at config load: every entry must
/// be a valid OBS package name, or a qualified repository. A dot
/// segment (`.` or `..`) would otherwise reach the collectors
/// verbatim and request a different resource than the one named (a
/// front end normalizes a dot segment away even when percent-encoded).
pub(crate) fn validate_packages(packages: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        packages,
        "packages",
        "a valid OBS package name or a qualified repository (project/package, or a nested path)",
        false,
        false,
        valid_package_entry,
    )
}

/// A `packages` entry is a bare package name, or a qualified
/// repository: `project/package` (OBS), `owner/repo` (Gitea,
/// GitHub), or a nested GitLab path (`group/subgroup/project`).
/// The bare arm reads the bare-name judge, so a project-shaped
/// entry (`devel:foo`) is refused: it is neither form and
/// matches nothing the watch reads. The qualified leaf reads
/// the same bare-name judge — it is a package/repository name,
/// never a project-shaped one (`devel:foo/devel:bar` names no
/// package) — while the prefix reads the project judge: one
/// segment may carry colons (`devel:foo/foo`), a nested prefix
/// is a GitLab group path and each segment is a bare name. The
/// qualified form is what `watched_repository` matches
/// against, so rejecting it here would break narrowing the
/// watch to one repository.
pub(crate) fn valid_package_entry(entry: &str) -> bool {
    if valid_bare_package_name(entry) {
        return true;
    }
    let Some((prefix, leaf)) = entry.rsplit_once('/') else {
        return false;
    };
    valid_bare_package_name(leaf)
        && if prefix.contains('/') {
            prefix.split('/').all(valid_bare_package_name)
        } else {
            valid_project_name(prefix)
        }
}

/// True when `name` is an OBS project name: colon-separated
/// bare-name parts (`devel:languages:python`, `openSUSE:Leap:15.6`).
/// `valid_obs_name` alone also accepts a punctuation-only name
/// (`---`) and an empty colon part (`devel:`, `devel::foo`),
/// which name no project. The one project judge the qualified
/// `packages` prefix and the hygiene project lists share.
pub(crate) fn valid_project_name(name: &str) -> bool {
    name.split(':').all(valid_bare_package_name)
}

/// True when `name` is an `exclusions` entry: a bare package
/// name, or a single bug component / product-only name, whose
/// words are bare names separated by single spaces, a word
/// optionally parenthesised (`openSUSE Tumbleweed`,
/// `SUSE Studio`, `KDE Workspace (Plasma)`). Exclusions are
/// read against all three, so the judge admits all three.
/// A qualified entry (`foo/bar`) or a project-shaped one
/// (`foo:bar`) is refused even though the Redmine whole-name
/// match and a colon-bearing component could spell one: the
/// list is shared, and a slash/colon entry reads as the
/// qualified package exclusion the package and bug paths
/// never match — admitting it would restore the silent
/// never-excludes entry for those paths. A Redmine project
/// name containing `/` and a component name outside this
/// grammar therefore cannot be excluded through this list.
pub(crate) fn valid_exclusion_entry(name: &str) -> bool {
    name.split(' ').all(|word| {
        // A parenthesised word carries exactly one balanced pair
        // (`(Plasma)`); an unbalanced or doubled paren names no
        // component and is refused, not trimmed into one.
        let inner = match word.strip_prefix('(') {
            Some(rest) => match rest.strip_suffix(')') {
                Some(inner) => inner,
                None => return false,
            },
            None if word.contains(')') => return false,
            None => word,
        };
        valid_bare_package_name(inner)
    })
}

/// True when `name` is a bare package name: a valid OBS name
/// with no colon and at least one ASCII alphanumeric.
/// `valid_obs_name` alone also accepts a project-shaped name
/// (`devel:foo`) and punctuation-only names (`---`, `...`),
/// which can never match the bare package name the package
/// overrides and the build-cycle allowlist are read against,
/// nor name a qualified entry's leaf — such an entry would
/// load and silently never apply. The one bare-name judge the
/// scope-entry judges above are built from.
pub fn valid_bare_package_name(name: &str) -> bool {
    !name.contains(':')
        && name.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && valid_obs_name(name)
}

/// Validate the `exclusions` value at config load: every entry
/// must be a bare package name or a single bug component /
/// product-only name (`valid_exclusion_entry`, which states
/// why qualified and project-shaped entries are refused).
pub(crate) fn validate_exclusions(exclusions: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        exclusions,
        "exclusions",
        "a bare package name or a single bug component/product name (no project or repository qualifier)",
        false,
        false,
        valid_exclusion_entry,
    )
}

/// Validate the `hygiene_projects` value at config load: every
/// entry must be a valid OBS project name (colons allowed:
/// `devel:languages:python`). The list is the exclusion list for
/// the auto-populated sweep; an empty list excludes
/// nothing.
pub(crate) fn validate_hygiene_projects(projects: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        projects,
        "hygiene_projects",
        "a valid OBS project name",
        false,
        false,
        valid_project_name,
    )
}

/// Validate the `build_cycle_allowlist` value at config load:
/// one entry per intentional build cycle the `build-cycle`
/// gate leg may let close, each entry the cycle's member
/// package names comma-separated (`- gcc, glibc`; a single
/// name is a self-cycle). Members are stored sorted. Every
/// member must be an exact OBS package name — no globs, paths
/// or project forms — and dead entries fail the load, the
/// `source_binaries_allow` discipline: a duplicate member, a
/// duplicate entry, and an entry contained in another (it
/// exempts nothing the larger entry does not, under the
/// leg's subset semantics) are config errors, never silent
/// no-ops. Whether a named cycle exists in a target graph is
/// not load-time evidence; an entry naming packages no graph
/// carries simply never matches.
pub fn validate_build_cycle_allowlist(
    entries: Vec<String>,
) -> Result<Vec<Vec<String>>, ConfigError> {
    let mut allowlist: Vec<Vec<String>> = Vec::with_capacity(entries.len());
    for entry in &entries {
        // The entry echoes member by member through the label
        // redactor: plain package names name themselves, a
        // credential pasted as a member never rides along.
        let shown_entry = entry
            .split(',')
            .map(|member| redact_label_for_error(member.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut members: Vec<String> = Vec::new();
        for member in entry.split(',') {
            let member = member.trim();
            if !valid_bare_package_name(member) {
                return Err(ConfigError(format!(
                    "invalid build_cycle_allowlist entry {shown_entry:?}: {shown_member:?} is not an exact package name",
                    shown_member = redact_label_for_error(member)
                )));
            }
            if members.iter().any(|seen| seen == member) {
                return Err(ConfigError(format!(
                    "invalid build_cycle_allowlist entry {shown_entry:?}: duplicate member {shown_member:?}",
                    shown_member = redact_label_for_error(member)
                )));
            }
            members.push(member.to_string());
        }
        members.sort();
        if allowlist.contains(&members) {
            return Err(ConfigError(format!(
                "invalid build_cycle_allowlist entry {shown_entry:?}: duplicate entry"
            )));
        }
        allowlist.push(members);
    }
    for (index, entry) in allowlist.iter().enumerate() {
        if allowlist.iter().enumerate().any(|(other, larger)| {
            other != index
                && entry.len() < larger.len()
                && entry.iter().all(|member| larger.contains(member))
        }) {
            return Err(ConfigError(format!(
                "invalid build_cycle_allowlist entry {:?}: contained in another entry, it would exempt nothing",
                entry
                    .iter()
                    .map(|member| redact_label_for_error(member))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    Ok(allowlist)
}

/// The observer section's subkeys.
const OBSERVER_KEYS: &[&str] = &[
    "token_cap",
    "money_cap_micros",
    "budget_file",
    "prices",
    "action_unit_model",
    "action_unit_estimate_input_tokens",
    "action_unit_estimate_output_tokens",
    "batch_per_package_estimate_input_tokens",
    "batch_per_package_estimate_output_tokens",
];

const PLANNER_KEYS: &[&str] = &["poll_interval_seconds"];

/// Parse a decimal USD amount (e.g. `1.25`) into micro-dollars
/// (1,250,000): exact fixed-point, no floats. Up to 6 fractional
/// digits; anything else is rejected.
fn parse_decimal_micros(raw: &str) -> Result<u64, ConfigError> {
    let (whole, frac) = match raw.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (raw, None),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(ConfigError(format!(
            "invalid decimal amount {shown:?}",
            shown = redact_url_for_error(raw)
        )));
    }
    let mut micros: u64 = whole
        .parse::<u64>()
        .map_err(|_| {
            ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = redact_url_for_error(raw)
            ))
        })?
        .checked_mul(MICROS_PER_MILLION)
        .ok_or_else(|| {
            ConfigError(format!(
                "decimal amount {shown:?} is too large",
                shown = redact_url_for_error(raw)
            ))
        })?;
    if let Some(frac) = frac {
        if frac.is_empty() || frac.len() > 6 || !frac.chars().all(|c| c.is_ascii_digit()) {
            return Err(ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = redact_url_for_error(raw)
            )));
        }
        let mut digits = frac.to_string();
        while digits.len() < 6 {
            digits.push('0');
        }
        let frac_micros: u64 = digits.parse().map_err(|_| {
            ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = redact_url_for_error(raw)
            ))
        })?;
        micros = micros.checked_add(frac_micros).ok_or_else(|| {
            ConfigError(format!(
                "decimal amount {shown:?} is too large",
                shown = redact_url_for_error(raw)
            ))
        })?;
    }
    Ok(micros)
}

/// Whether `name` is a usable model name: no whitespace, `:`, or
/// `=`. The one character rule the three model-name checks read —
/// `parse_model_price`, the observer `action_unit_model`, and the
/// agent `model`. Empty is the caller's decision: the price entry
/// and the agent model reject it, the observer model allows it.
fn valid_model_name(name: &str) -> bool {
    !name.contains(char::is_whitespace) && !name.contains(':') && !name.contains('=')
}

/// Parse one `model=input:output` price entry: decimal USD per
/// 1M tokens, input then output, into micro-dollars.
fn parse_model_price(raw: &str) -> Result<(String, ModelPrice), ConfigError> {
    let (model, prices) = raw.split_once('=').ok_or_else(|| {
        ConfigError(format!(
            "invalid observer price {shown:?}: expected \"model=input:output\"",
            shown = redact_url_for_error(raw)
        ))
    })?;
    if model.is_empty() || !valid_model_name(model) {
        return Err(ConfigError(format!(
            "invalid observer price model {shown:?}",
            shown = redact_label_for_error(model)
        )));
    }
    let (input, output) = prices.split_once(':').ok_or_else(|| {
        ConfigError(format!(
            "invalid observer price {shown:?}: expected \"model=input:output\"",
            shown = redact_url_for_error(raw)
        ))
    })?;
    Ok((
        model.to_string(),
        ModelPrice {
            input_per_million_micros: parse_decimal_micros(input)?,
            output_per_million_micros: parse_decimal_micros(output)?,
        },
    ))
}

/// Validate the `observer:` section into `ObserverSettings`.
/// Absent means unlimited (the default). A zero cap means
/// unlimited too; a cap must be a non-negative integer, and
/// prices must be `model=input:output` decimals.
fn require_observer(map: &serde_yaml::Mapping) -> Result<ObserverSettings, ConfigError> {
    let Some(section) = map.get("observer") else {
        return Ok(ObserverSettings::default());
    };
    if matches!(section, serde_yaml::Value::Null) {
        return Ok(ObserverSettings::default());
    }
    let serde_yaml::Value::Mapping(section) = section else {
        return Err(ConfigError("observer: expected a section".to_string()));
    };
    check_unknown_keys(section, OBSERVER_KEYS, "observer", &[])?;
    let cap = |name: &str| -> Result<Option<u64>, ConfigError> {
        match section.get(name) {
            None => Ok(None),
            Some(serde_yaml::Value::Number(n)) => {
                let Some(n) = n.as_i64() else {
                    return Err(ConfigError(format!("{name}: expected an integer")));
                };
                if n < 0 {
                    return Err(ConfigError(format!("{name}: must be >= 0, got {n}")));
                }
                Ok(if n == 0 { None } else { Some(n as u64) })
            }
            Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
        }
    };
    let token_cap = cap("token_cap")?;
    let money_cap_micros = cap("money_cap_micros")?;
    let budget_file = require_section_string(section, "budget_file", "observer")?;
    let mut model_prices = BTreeMap::new();
    if let Some(prices) = section.get("prices") {
        // `prices:` with no entries is an empty price list (a Null
        // here can only come from a genuinely empty `prices:`, since
        // the pre-scan rejects an explicit `prices: null`).
        if let serde_yaml::Value::Sequence(entries) = prices {
            for entry in entries {
                let serde_yaml::Value::String(entry) = entry else {
                    return Err(ConfigError(
                        "observer prices: list entries must be strings".to_string(),
                    ));
                };
                let (model, price) = parse_model_price(entry)?;
                if model_prices.insert(model.clone(), price).is_some() {
                    return Err(ConfigError(format!(
                        "observer prices: duplicate model {shown:?}",
                        shown = redact_label_for_error(&model)
                    )));
                }
            }
        } else if !matches!(prices, serde_yaml::Value::Null) {
            return Err(ConfigError("observer prices: expected a list".to_string()));
        }
    }
    let action_unit_model = require_section_string(section, "action_unit_model", "observer")?;
    if !action_unit_model.is_empty() && !valid_model_name(&action_unit_model) {
        return Err(ConfigError(format!(
            "observer action_unit_model: invalid model {shown:?}",
            shown = redact_label_for_error(&action_unit_model)
        )));
    }
    let count = |name: &str| -> Result<u64, ConfigError> {
        match section.get(name) {
            None => Ok(0),
            Some(serde_yaml::Value::Number(n)) => {
                let Some(n) = n.as_i64() else {
                    return Err(ConfigError(format!("{name}: expected an integer")));
                };
                if n < 0 {
                    return Err(ConfigError(format!("{name}: must be >= 0, got {n}")));
                }
                Ok(n as u64)
            }
            Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
        }
    };
    let action_unit_estimate_input_tokens = count("action_unit_estimate_input_tokens")?;
    let action_unit_estimate_output_tokens = count("action_unit_estimate_output_tokens")?;
    let batch_per_package_estimate_input_tokens = count("batch_per_package_estimate_input_tokens")?;
    let batch_per_package_estimate_output_tokens =
        count("batch_per_package_estimate_output_tokens")?;
    // A nonzero estimate needs a priced model, or the spend
    // cannot be accounted: fail at load, not mid-batch when the
    // dispatcher takes the first reservation.
    if action_unit_estimate_input_tokens
        + action_unit_estimate_output_tokens
        + batch_per_package_estimate_input_tokens
        + batch_per_package_estimate_output_tokens
        > 0
    {
        if action_unit_model.is_empty() {
            return Err(ConfigError(
                "observer action_unit_model: a nonzero action-unit estimate needs a model"
                    .to_string(),
            ));
        }
        if !model_prices.contains_key(&action_unit_model) {
            return Err(ConfigError(format!(
                "observer action_unit_model: no price configured for model {shown:?}",
                shown = redact_label_for_error(&action_unit_model)
            )));
        }
    }
    Ok(ObserverSettings {
        token_cap,
        money_cap_micros,
        model_prices,
        budget_file,
        action_unit_model,
        action_unit_estimate_input_tokens,
        action_unit_estimate_output_tokens,
        batch_per_package_estimate_input_tokens,
        batch_per_package_estimate_output_tokens,
    })
}

/// Validate the `planner:` section at config load: only
/// `poll_interval_seconds` is known, and it must be a positive
/// integer (a zero interval would spin the poll loop with no
/// pause). Absent (or an empty section) means the default.
fn require_planner(map: &serde_yaml::Mapping) -> Result<PlannerSettings, ConfigError> {
    let Some(section) = map.get("planner") else {
        return Ok(PlannerSettings::default());
    };
    if matches!(section, serde_yaml::Value::Null) {
        return Ok(PlannerSettings::default());
    }
    let serde_yaml::Value::Mapping(section) = section else {
        return Err(ConfigError("planner: expected a section".to_string()));
    };
    check_unknown_keys(section, PLANNER_KEYS, "planner", &[])?;
    let poll_interval_seconds = require_section_int(
        section,
        "poll_interval_seconds",
        "",
        PlannerSettings::default().poll_interval_seconds as i64,
        1,
        i64::MAX,
    )? as u64;
    Ok(PlannerSettings {
        poll_interval_seconds,
    })
}

/// The `agent:` section's subkeys.
const AGENT_KEYS: &[&str] = &[
    "command",
    "model",
    "container_image",
    "workdir_root",
    "max_run_secs",
    "backend",
    "agent",
    "grader_prefix",
    "muse_claim_window_secs",
    "external_claim_window_secs",
    "egress_allowlist",
];

/// Validate the `agent:` section into `AgentSettings`. Absent
/// (or an empty section) means the live executor is not
/// configured: `None`, and live mode keeps refusing. A present
/// section requires a model, a container image, and a workdir
/// root — unless `backend` is a handover backend (`muse`,
/// `external`), which runs no container and prices nothing,
/// so those three are optional and ignored there;
/// `auto` requires them like `opencode` does (it needs the
/// opencode path available as a fallback). The model must have
/// a price entry in `observer:` prices, or the spend cannot be
/// accounted — the same fail-fast rule as the observer's
/// action-unit model. A model name cannot contain whitespace,
/// `:`, or `=` — the price entry spells it as
/// `model=input:output`, so those characters cannot be priced.
/// `command` defaults to `opencode` (an empty or
/// whitespace-only value means the default, like `ui_bind`);
/// `container_image` and `workdir_root` are trimmed before the
/// required checks, so a whitespace-only value is rejected at
/// load; `max_run_secs` defaults to 6 hours and must be >= 1;
/// `muse_claim_window_secs` and `external_claim_window_secs`
/// default to 20 minutes and must be >= 1;
/// `egress_allowlist` lists the host/port pairs the worker
/// container may reach through the daemon egress proxy
/// (a `*.suffix` entry matches exactly one label, and
/// redirect targets need their own entries) and is
/// required non-empty for `opencode`/`auto`, and for a
/// handover backend whose valid model, container image, and
/// workdir root configure the opencode fallback — without a
/// list that fallback would silently vanish and a watcher
/// outage would select the dry-run executor instead, so
/// load refuses and names the choice (list the hosts, or
/// drop the fallback fields for a handover-only section).
/// `backend` defaults to `opencode`
/// (`opencode | muse | external | auto`). `external` requires
/// a `grader_prefix`: the review-agent identity the daemon
/// renders into the handover file as `{prefix}:{run_id}` — a
/// blank prefix, or one containing whitespace or `:`, fails
/// at load, so a misconfigured watcher can never collect.
/// A container backend (`opencode`/`auto`) also requires the
/// command itself to be opencode (a path ending in
/// `opencode` included): the daemon grader drives the
/// opencode CLI on it, so a wrapper command fails at load
/// instead of selecting the unavailable grader per grade.
fn require_agent(
    map: &serde_yaml::Mapping,
    observer: &ObserverSettings,
) -> Result<Option<AgentSettings>, ConfigError> {
    let model_prices = &observer.model_prices;
    let Some(section) = map.get("agent") else {
        return Ok(None);
    };
    if matches!(section, serde_yaml::Value::Null) {
        return Ok(None);
    }
    let serde_yaml::Value::Mapping(section) = section else {
        return Err(ConfigError("agent: expected a section".to_string()));
    };
    check_unknown_keys(section, AGENT_KEYS, "agent", &[])?;
    // Blank (whitespace-only) reads as empty, like `ui_bind`: a
    // blank command means the default, not a command of spaces
    // the spawner would fail on late.
    let command = require_section_string(section, "command", "agent")?;
    let command = command.trim().to_string();
    let command = if command.is_empty() {
        DEFAULT_AGENT_COMMAND.to_string()
    } else {
        command
    };
    let backend = match require_section_string(section, "backend", "agent")?.as_str() {
        "" => AgentBackend::Opencode,
        "opencode" => AgentBackend::Opencode,
        "muse" => AgentBackend::Muse,
        "external" => AgentBackend::External,
        "auto" => AgentBackend::Auto,
        other => {
            return Err(ConfigError(format!(
                "agent backend: unknown backend {shown:?} (opencode | muse | external | auto)",
                shown = redact_label_for_error(other)
            )));
        }
    };
    // The opencode agent name: blank reads as
    // absent, like a blank command reads as the default — the
    // flag is omitted and the default agent runs.
    let agent = require_section_string(section, "agent", "agent")?;
    let agent = agent.trim().to_string();
    let agent = if agent.is_empty() {
        None
    } else {
        if agent.contains(char::is_whitespace) {
            return Err(ConfigError(format!(
                "agent agent: invalid agent {shown:?}",
                shown = redact_label_for_error(&agent)
            )));
        }
        Some(agent)
    };
    // The opencode path needs a priced model, a container image,
    // and a workdir root; a handover backend needs none of the
    // three (no container, no priced model) and ignores them.
    let model = require_section_string(section, "model", "agent")?;
    // Trimmed before the required checks below: a whitespace-only
    // image or workdir is blank and rejected at load, instead of
    // failing late in the spawner.
    let container_image = require_section_string(section, "container_image", "agent")?
        .trim()
        .to_string();
    let workdir_root = require_section_string(section, "workdir_root", "agent")?
        .trim()
        .to_string();
    if !backend.is_handover() {
        if model.is_empty() {
            return Err(ConfigError(
                "agent model: required when the agent: section is present".to_string(),
            ));
        }
        if !valid_model_name(&model) {
            return Err(ConfigError(format!(
                "agent model: invalid model {shown:?}",
                shown = redact_label_for_error(&model)
            )));
        }
        if !model_prices.contains_key(&model) {
            return Err(ConfigError(format!(
                "agent model: no price configured for model {shown:?}",
                shown = redact_label_for_error(&model)
            )));
        }
        if container_image.is_empty() {
            return Err(ConfigError(
                "agent container_image: required when the agent: section is present".to_string(),
            ));
        }
        if workdir_root.is_empty() {
            return Err(ConfigError(
                "agent workdir_root: required when the agent: section is present".to_string(),
            ));
        }
    }
    // The external backend's grader identity: the review
    // agent the verdict sidecar must name. Required when the
    // backend is `external` — without it the daemon could not
    // tell the watcher which grader to expect, and collect
    // would have nothing to bind the sidecar to. A prefix
    // containing whitespace or `:` cannot render as
    // `{prefix}:{run_id}`, so it fails at load like a bad
    // model name. Other backends ignore it.
    let grader_prefix = require_section_string(section, "grader_prefix", "agent")?;
    let grader_prefix = grader_prefix.trim().to_string();
    let grader_prefix = if backend == AgentBackend::External {
        if grader_prefix.is_empty() {
            return Err(ConfigError(
                "agent grader_prefix: required when backend is external".to_string(),
            ));
        }
        if grader_prefix.contains(char::is_whitespace) || grader_prefix.contains(':') {
            return Err(ConfigError(format!(
                "agent grader_prefix: invalid grader prefix {shown:?}",
                shown = redact_label_for_error(&grader_prefix)
            )));
        }
        Some(grader_prefix)
    } else if grader_prefix.is_empty() {
        None
    } else {
        Some(grader_prefix)
    };
    let max_run_secs = require_section_int(
        section,
        "max_run_secs",
        "agent",
        DEFAULT_AGENT_MAX_RUN_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    let muse_claim_window_secs = require_section_int(
        section,
        "muse_claim_window_secs",
        "agent",
        DEFAULT_CLAIM_WINDOW_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    let external_claim_window_secs = require_section_int(
        section,
        "external_claim_window_secs",
        "agent",
        DEFAULT_CLAIM_WINDOW_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    // The egress allowlist parses on every backend, so a bad
    // entry fails at load even where the list is ignored; the
    // container-bearing backends require it non-empty, because
    // the worker and daemon-grader containers have no network
    // and the daemon proxy is their only egress. A handover
    // backend whose model,
    // image, and workdir would otherwise configure the
    // opencode fallback requires it too: without a list the
    // fallback is unavailable, and that loss is explicit at
    // load instead of surfacing as a dry-run refusal during a
    // watcher outage. A handover-only section (no fallback
    // fields, partial fields, or a model shape that never
    // selected the fallback) needs no list.
    let egress_entries = require_list(section, "egress_allowlist")
        .map_err(|e| ConfigError(e.0.replacen("egress_allowlist", "agent egress_allowlist", 1)))?;
    let egress_allowlist = crate::worker_egress::parse_allowlist(&egress_entries)
        .map_err(|e| ConfigError(format!("agent egress_allowlist: {e}")))?;
    if egress_allowlist.is_empty() {
        if backend.container_bearing() {
            return Err(ConfigError(
                "agent egress_allowlist: required when backend is opencode or auto (the worker and daemon-grader containers have no network; list the model provider and upstream hosts they may reach)"
                    .to_string(),
            ));
        }
        if backend.is_handover()
            && opencode_fields_configured(&model, &container_image, &workdir_root)
        {
            return Err(ConfigError(format!(
                "agent egress_allowlist: required when backend is {} and model, container_image, and workdir_root configure the opencode fallback (the worker and daemon-grader containers have no network; list the model provider and upstream hosts they may reach, or remove the fallback fields for a handover-only setup)",
                backend.as_str()
            )));
        }
    }
    let settings = AgentSettings {
        command,
        model,
        container_image,
        workdir_root,
        max_run_secs,
        backend,
        agent,
        grader_prefix,
        muse_claim_window_secs,
        external_claim_window_secs,
        egress_allowlist,
    };
    // A configured daemon grader reserves and meters a
    // nonzero estimate at the agent model's price, whatever
    // the worker backend: a handover backend with the
    // opencode container fields set grades with that model,
    // so an unpriced model fails at load instead of denying
    // every fresh grade at collect time. Both estimates zero
    // reserves and records nothing and needs no grader price
    // (`check_grader` still enforces budget eligibility, but
    // prices nothing), so no grader price is required then;
    // the opencode/auto backend price requirement above stands
    // either way.
    // A container backend (`opencode`/`auto`) requires the
    // daemon grader for live filing, and the grader drives
    // the opencode CLI on the configured command: a wrapper
    // command would load and then select the unavailable
    // grader on every fresh grade, discovered one completed
    // job at a time. Refuse it at load, naming the command
    // shape that grades. A handover backend keeps its own
    // command (`muse`, an external watcher); its grader
    // simply stays unconfigured unless the command is
    // opencode.
    if settings.backend.container_bearing() && !settings.grader_configured() {
        return Err(ConfigError(format!(
            "agent command: {:?} cannot run the daemon grader a {} backend requires (the grader drives the opencode CLI; name the opencode command itself, a path ending in opencode included, not a wrapper)",
            settings.command,
            settings.backend.as_str()
        )));
    }
    let estimate_nonzero = observer.action_unit_estimate_input_tokens > 0
        || observer.action_unit_estimate_output_tokens > 0;
    if settings.grader_configured()
        && estimate_nonzero
        && !model_prices.contains_key(&settings.model)
    {
        return Err(ConfigError(format!(
            "agent model: no price configured for daemon grader model {:?}",
            settings.model
        )));
    }
    Ok(Some(settings))
}

/// One configured forge: the forge name and the instance label
/// the queue handle keys on. The label is the part after `:` in
/// the config entry (`obs:api.opensuse.org`), or the forge name
/// when the entry names no instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeEntry {
    /// The forge name, e.g. `obs`.
    pub forge: String,
    /// The instance label, e.g. `api.opensuse.org`.
    pub instance: String,
}

impl ForgeEntry {
    /// The forge this entry names, parsed the one way the
    /// registry parses it: an unparsable name names no forge
    /// (the config loader rejects it; a directly built entry
    /// is skipped the same way everywhere). Every
    /// configured-forge check reads this, never the raw
    /// string, so status, discovery, and the poll cannot
    /// disagree about what is configured.
    pub fn kind(&self) -> Option<ForgeKind> {
        self.forge.parse().ok()
    }
}

/// Validate a string list at config load: every entry judged
/// by `valid`, stored trimmed when `trim` (a padded entry never
/// matches what the poll compares against) or verbatim when
/// not, duplicates dropped first-seen when `dedup`. The error
/// names `label` and the `expected` shape; the shown entry is
/// redacted. The one list-validator loop the assignee/project/
/// repo/package/exclusion lists share — each keeps its own
/// judge, label and storage policy as parameters.
fn validate_string_list(
    entries: Vec<String>,
    label: &str,
    expected: &str,
    trim: bool,
    dedup: bool,
    valid: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ConfigError> {
    let mut out: Vec<String> = Vec::new();
    for entry in &entries {
        let judged = if trim { entry.trim() } else { entry.as_str() };
        if !valid(judged) {
            return Err(ConfigError(format!(
                "invalid {label} entry {shown:?}: expected {expected}",
                shown = redact_label_for_error(entry),
                label = label,
                expected = expected
            )));
        }
        let stored = judged.to_string();
        if !dedup || !out.contains(&stored) {
            out.push(stored);
        }
    }
    Ok(out)
}

/// Validate the `bugzilla_assignees` value at config load: every
/// entry is an assignee email the bugwarden poll selects for.
/// An entry that is not an email address can never
/// match a Bugzilla `assigned_to`, so it fails here, not as a
/// poll that silently selects nothing. Entries are trimmed — a
/// padded address never matches either — and a bare `@`, an
/// empty entry, or an entry with more than one `@` (`a@b@c`,
/// `a@@b`) is rejected the same way: the poll matches with
/// `eq_ignore_ascii_case`, so a double-`@` entry would poll
/// silently-empty instead of failing here.
pub(crate) fn validate_bugzilla_assignees(
    assignees: Vec<String>,
) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        assignees,
        "bugzilla_assignees",
        "an email address",
        true,
        false,
        is_email_like,
    )
}

/// The longest JQL the Jira source may execute, in bytes: the
/// base fragment plus the invariant clauses.
/// The bound is on the wire size, not the character count — the
/// executed query travels as a URL query parameter, so a multi-byte
/// character costs its UTF-8 bytes. The bound is fail-closed at
/// config load: a selection that would build a longer query is a
/// config error, not a poll that fails every cycle. 4096 stays far
/// above any real selection — a base fragment plus full project
/// and assignee lists — while keeping the GET form inside
/// practical URL limits.
pub const MAX_JIRA_BUILT_JQL_BYTES: usize = 4096;

/// A JQL string literal: double-quoted, with backslash and double
/// quote escaped (the JQL escaping rules). Assignees render through
/// this so an accountId can never break out of the `IN (...)`
/// list — a comma would split the list, a paren would break the
/// containment. Load-time validation rejects those characters
/// outright (see `validate_jira_assignees`); the quoting is the
/// second half, so a value cannot break out of the quoted literal
/// even for a caller that bypasses validation — only `"` and `\`
/// can terminate a double-quoted JQL literal, and both are escaped
/// here. Control characters are escaped too — `\t`, `\n`, `\r` in
/// their short forms, any other control character as `\uXXXX`
/// (JQL's valid escape forms) — so a raw control character never
/// reaches the wire: Jira rejects one inside a quoted literal.
fn jql_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                // JQL's remaining valid escape form for a control
                // character with no short form.
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The JQL the Jira source executes for this config: the base
/// fragment, parenthesised so an operator `OR`
/// cannot escape the appended clauses, plus the invariant clauses
/// the source owns (project scope, open rule, assignee rule). A
/// clause with nothing to select is omitted, not rendered empty:
/// `()` and `IN ()` are not valid JQL. Assignees render as quoted
/// JQL string literals (`jql_quote`), so a value can never split
/// the `IN` list. This is the single definition of the built
/// shape: the load-time length bound checks this string, and the
/// poll executes it.
pub(crate) fn build_jira_jql(base: &str, projects: &[String], assignees: &[String]) -> String {
    let mut clauses = Vec::new();
    if !base.is_empty() {
        clauses.push(format!("({base})"));
    }
    if !projects.is_empty() {
        clauses.push(format!("project IN ({})", projects.join(", ")));
    }
    clauses.push("statusCategory != Done".to_string());
    if !assignees.is_empty() {
        let quoted: Vec<String> = assignees.iter().map(|a| jql_quote(a)).collect();
        clauses.push(format!("assignee IN ({})", quoted.join(", ")));
    }
    clauses.join(" AND ")
}

/// Validate the `jira_search` value at config load: the base JQL
/// fragment, trimmed. A whitespace-only base is empty, not
/// configured — the poll gates on `is_empty()`, so a blank base
/// must not count as one. Trimming is safe: JQL ignores
/// surrounding whitespace. The builder wraps the base in parens,
/// so an unbalanced paren would break out of that containment and
/// widen the query (`X) OR (Y` turns the appended clauses into one
/// arm of the `OR`): parens must balance outside string literals,
/// and a string literal must close. The scan is quote-aware — a
/// paren inside `'...'` or `"..."` is literal, and a backslash
/// escapes the next character — so a fragment like
/// `summary ~ "foo ("` still loads. A backslash outside a
/// string literal is rejected: JQL allows a backslash escape only
/// inside a quoted string, so a bare or trailing backslash would
/// fail at Jira poll time.
fn validate_jira_search(raw: String) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let mut depth: i32 = 0;
    let mut string: Option<char> = None;
    let mut escaped = false;
    for c in trimmed.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match string {
            Some(q) => {
                if c == '\\' {
                    escaped = true;
                } else if c == q {
                    string = None;
                }
            }
            None => match c {
                '\\' => {
                    return Err(ConfigError(format!(
                        "invalid jira_search {shown:?}: backslash outside a string literal in the base JQL fragment — JQL allows a backslash escape only inside a quoted string, so a bare backslash fails at Jira poll time",
                        shown = redact_url_for_error(&raw)
                    )));
                }
                '\'' | '"' => string = Some(c),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(ConfigError(format!(
                            "invalid jira_search {shown:?}: unbalanced ')' in the base JQL fragment — the builder wraps the base in parens, so an unbalanced paren breaks out of that containment",
                            shown = redact_url_for_error(&raw)
                        )));
                    }
                }
                _ => {}
            },
        }
    }
    if let Some(q) = string {
        return Err(ConfigError(format!(
            "invalid jira_search {shown:?}: unterminated {q} string in the base JQL fragment",
            q = q,
            shown = redact_url_for_error(&raw)
        )));
    }
    if depth != 0 {
        return Err(ConfigError(format!(
            "invalid jira_search {shown:?}: unbalanced '(' in the base JQL fragment — the builder wraps the base in parens, so an unbalanced paren breaks out of that containment",
            shown = redact_url_for_error(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `jira_assignees` value at config load: every entry
/// is a Jira accountId the Jira poll selects for. An entry
/// that is not an accountId — empty, whitespace, an email address,
/// or carrying a JQL metacharacter — can never match a JQL assignee,
/// so it fails here, not as a poll that silently selects nothing.
/// A comma would split the `IN` list, parens would break the base
/// containment, and a quote or backslash would break out of the
/// quoted literal the builder renders; a colon stays allowed, since
/// accountIds carry one (`557058:<uuid>`). Entries are trimmed —
/// a padded accountId never matches either. This mirrors
/// `validate_bugzilla_assignees` with the Jira shape: the
/// accountId has no `@`, and no email form is accepted.
pub(crate) fn validate_jira_assignees(assignees: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        assignees,
        "jira_assignees",
        "a Jira accountId (no whitespace, no '@', and no JQL metacharacters — ',', '(', ')', quotes, or backslash)",
        true,
        false,
        |trimmed| {
            let has_metachar = trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, ',' | '(' | ')' | '"' | '\'' | '\\'));
            !trimmed.is_empty() && no_whitespace(trimmed) && !trimmed.contains('@') && !has_metachar
        },
    )
}

/// Validate the `jira_projects` value at config load: every entry
/// is a Jira project key the Jira poll selects for. A key
/// is at least two characters, starts with an uppercase letter,
/// and contains only uppercase letters and digits
/// (`[A-Z][A-Z0-9]+`) — the Jira Cloud key shape; a shorter,
/// digit-leading, lowercase, or punctuated key can never match a
/// JQL `project IN`, so it fails here, not as a poll that
/// silently selects nothing. Entries are trimmed.
pub(crate) fn validate_jira_projects(projects: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        projects,
        "jira_projects",
        "a Jira project key ([A-Z][A-Z0-9]+)",
        true,
        false,
        is_project_key,
    )
}

/// Validate the `jira_base_url` value at config load: the Jira
/// Cloud instance base URL, or empty (unset). A non-empty value
/// must be an `https` URL with a bare host — no path, query,
/// fragment, userinfo, port, backslash, %-encoding, or whitespace
/// — so the stored value is always join-ready for the
/// search path appended to it. The scheme
/// check is case-insensitive (RFC 3986); `http://` is rejected
/// explicitly with its own message, like the `forges` check — the
/// loader never upgrades it to https. A trailing slash is stripped.
fn validate_jira_base_url(raw: String) -> Result<String, ConfigError> {
    validate_bare_https_base(&raw, "jira_base_url", "Jira")
}

/// Validate a bare-https instance base URL (`jira_base_url` /
/// `redmine_base_url`): empty is unset; a non-empty value must
/// be an `https` URL with a bare host — no path, query,
/// fragment, userinfo, port, backslash, %-encoding, or
/// whitespace — so the stored value is join-ready for the path
/// appended to it. `http://` is rejected with its own message;
/// the loader never upgrades it. A trailing slash is stripped
/// by `validate_https_base`. `label` names the config key,
/// `instance` the unnamed-instance wording.
fn validate_bare_https_base(raw: &str, label: &str, instance: &str) -> Result<String, ConfigError> {
    let shown = redact_url_for_error(raw);
    let base = validate_https_base(raw).map_err(|error| {
        let detail = match error {
            HttpsBaseError::HttpRejected => {
                "expected an https:// URL (http:// is not accepted)".to_string()
            }
            HttpsBaseError::NotHttps => format!(
                "expected an https:// URL (or empty to leave the {instance} instance unnamed)",
                instance = instance
            ),
            HttpsBaseError::NotBareHost => "expected an https:// URL with a bare host (no path, query, fragment, userinfo, port, backslash, %-encoding, or whitespace)".to_string(),
        };
        ConfigError(format!(
            "invalid {label} {shown:?}: {detail}",
            label = label
        ))
    })?;
    // Stricter than a generic https base: a bare host only — no
    // userinfo, port, backslash, or %-encoding. The shared
    // helper allows those (a forge host may carry a port), so
    // they are rejected here, with the same message.
    let host = base.strip_prefix("https://").unwrap_or(&base);
    if host.chars().any(|c| matches!(c, '@' | ':' | '\\' | '%')) {
        return Err(ConfigError(format!(
            "invalid {label} {shown:?}: expected an https:// URL with a bare host (no path, query, fragment, userinfo, port, backslash, %-encoding, or whitespace)",
            label = label
        )));
    }
    Ok(base)
}

/// Validate the `redmine_assignees` value at config load: every
/// entry is a Redmine user id the Redmine poll selects for, as a
/// quoted decimal string (the list loader takes strings only).
/// An entry that is not a positive integer — a login, an email,
/// zero — can never match an `assigned_to_id`, so it fails here,
/// not as a poll that silently selects nothing. Entries are
/// trimmed and duplicates dropped, first-seen wins: a doubled id
/// would poll the same leg twice.
pub(crate) fn validate_redmine_assignees(assignees: Vec<String>) -> Result<Vec<u64>, ConfigError> {
    let mut entries: Vec<u64> = Vec::new();
    for assignee in &assignees {
        let trimmed = assignee.trim();
        let parsed = trimmed.parse::<u64>().ok().filter(|id| *id > 0);
        let Some(id) = parsed else {
            return Err(ConfigError(format!(
                "invalid redmine_assignees entry {shown:?}: expected a Redmine user id (a quoted positive integer)",
                shown = redact_label_for_error(assignee)
            )));
        };
        if !entries.contains(&id) {
            entries.push(id);
        }
    }
    Ok(entries)
}

/// Validate the `redmine_base_url` value at config load: the
/// Redmine instance base URL, or empty (unset). A non-empty
/// value must be an `https` URL with a bare host — no path,
/// query, fragment, userinfo, port, backslash, %-encoding, or
/// whitespace — so the stored value is always join-ready for
/// the issue-list path appended to it. The scheme check is
/// case-insensitive (RFC 3986); `http://` is rejected
/// explicitly with its own message — the loader never upgrades
/// it to https, and the API key never travels over plain http.
/// A trailing slash is stripped.
fn validate_redmine_base_url(raw: String) -> Result<String, ConfigError> {
    validate_bare_https_base(&raw, "redmine_base_url", "Redmine")
}

/// Check the built Jira JQL against `MAX_JIRA_BUILT_JQL_BYTES`
/// at config load: the executed query stays
/// short — base plus the short invariant clauses — and a bound breach is
/// a config error, not a poll that fails every cycle.
fn validate_jira_built_jql_len(
    base: &str,
    projects: &[String],
    assignees: &[String],
) -> Result<(), ConfigError> {
    let built = build_jira_jql(base, projects, assignees);
    if built.len() > MAX_JIRA_BUILT_JQL_BYTES {
        return Err(ConfigError(format!(
            "invalid Jira selection: the built JQL is {} bytes, over the {} limit — shorten the base fragment (jira_search) or the project/assignee lists",
            built.len(),
            MAX_JIRA_BUILT_JQL_BYTES
        )));
    }
    Ok(())
}

/// Validate a `github_repos` value at config load (`shown_key`
/// names the key being validated, already redacted by the caller
/// when its host suffix may not echo, so a per-host failure
/// names its key): every entry is an `owner/repo` spelling the GitHub source polls. An
/// entry that is not `owner/repo` can never match a pull request
/// target, so it fails here, not as a poll that silently selects
/// nothing. Entries are trimmed, and duplicates are dropped,
/// first-seen wins (like `forges`).
pub(crate) fn validate_github_repos(
    shown_key: &str,
    repos: Vec<String>,
) -> Result<Vec<String>, ConfigError> {
    validate_string_list(repos, shown_key, "owner/repo", true, true, is_owner_repo)
}

/// Validate the per-host `github_repos_<HOST>` keys at config load:
/// one key per configured GitHub host, the host spelled the way the
/// per-host token variables spell it. The default host reads
/// `github_repos`, never a suffixed key; a key for a host the
/// `forges` list does not configure fails here, not as a list that
/// silently polls nothing; two hosts spelling to one key fail here
/// too. Two entries for one host spelled differently are one host,
/// not a collision. Each list validates exactly as
/// `validate_github_repos` validates the single list.
fn validate_github_repos_by_host(
    map: &serde_yaml::Mapping,
    forges: &[ForgeEntry],
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    // The expected key per configured non-default GitHub host.
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for entry in forges {
        if entry.kind() != Some(ForgeKind::GitHub) {
            continue;
        }
        let host = ForgeKind::GitHub.normalize_host(&entry.instance);
        if host == crate::sources::github::DEFAULT_HOST {
            continue;
        }
        let key = format!("github_repos_{}", crate::sources::host_suffix(&host));
        if let Some(first) = expected.insert(key.clone(), host.clone()) {
            // Two forges entries normalizing to the same host are
            // one host spelled twice, not a collision: the second
            // spelling is dropped, first-seen wins (like `forges`
            // duplicates). Only genuinely different hosts spelling
            // to one key fail here.
            if first != host {
                let (shown_first, shown_host, shown_key) =
                    shown_host_collision(&first, &host, &key, "github_repos");
                return Err(ConfigError(format!(
                    "hosts {shown_first:?} and {shown_host:?} spell the same github_repos key {shown_key:?}"
                )));
            }
        }
    }
    // A suffixed key for the default host is a mistake: the default
    // host reads `github_repos`.
    let default_key = format!(
        "github_repos_{}",
        crate::sources::host_suffix(crate::sources::github::DEFAULT_HOST)
    );
    if map.get(default_key.as_str()).is_some() {
        return Err(ConfigError(format!(
            "key {shown:?} is unused: the default host reads github_repos, never a suffixed key",
            shown = redact_label_for_error(&default_key)
        )));
    }
    let mut by_host = BTreeMap::new();
    for key in map.keys().map(|k| key_as_str(k)) {
        if !key.starts_with("github_repos_") {
            continue;
        }
        let Some(host) = expected.get(&key) else {
            return Err(ConfigError(format!(
                "key {shown:?} names no configured GitHub host; add a github:<host> forges entry or drop the key",
                // The suffix is arbitrary operator text (it
                // matched no configured host): only the known
                // prefix rides.
                shown = "github_repos_<redacted>"
            )));
        };
        // The key spells the host through `host_suffix`: it
        // names the list only when the host itself may echo.
        let shown_key = if redact_label_for_error(host).contains("<redacted>") {
            "github_repos_<redacted>".to_string()
        } else {
            key.clone()
        };
        let repos = validate_github_repos(&shown_key, require_list_shown(map, &key, &shown_key)?)?;
        by_host.insert(host.clone(), repos);
    }
    Ok(by_host)
}

/// Validate the `forges` value at config load: every entry must
/// name a forge kind the source registry knows (`ForgeKind`'s
/// parser is the one spelling table), with an optional
/// `:instance` label after the name. Only `obs`, `gitea`,
/// `github`, and `gitlab` take an instance; the label must
/// be non-empty with no colon or whitespace, and a bare host (no
/// userinfo, path, or backslash). Duplicate entries
/// (same forge, same instance) are dropped, first-seen order kept.
/// `github` and `gitlab` take one host per entry, and any number of
/// entries: each host polls with its own token, so a second host
/// loads. An unknown name fails here, not at the first poll cycle.
fn validate_forges(forges: Vec<String>) -> Result<Vec<ForgeEntry>, ConfigError> {
    let mut entries = Vec::new();
    for forge in &forges {
        let shown = redact_url_for_error(forge);
        let (name, instance) = match forge.split_once(':') {
            Some((name, instance)) => (name, Some(instance)),
            None => (forge.as_str(), None),
        };
        // The parser is the one spelling table: a newly
        // supported forge kind validates here without a
        // second list drifting behind it.
        let kind: ForgeKind = name.parse().map_err(|_| {
            ConfigError(format!(
                "invalid forges entry {shown:?}: expected one of {}",
                ForgeKind::ALL.map(|kind| kind.as_str()).join(", ")
            ))
        })?;
        // An `http://` label is rejected explicitly, with its own
        // message: the normalizer never upgrades it to https, and
        // the colon check below would otherwise reject it with a
        // misleading message about colons.
        if matches!(kind, ForgeKind::GitHub | ForgeKind::GitLab)
            && instance.is_some_and(|label| label.to_ascii_lowercase().starts_with("http://"))
        {
            return Err(ConfigError(format!(
                "invalid forges entry {shown:?}: http:// labels are not accepted; use the bare host (https only)"
            )));
        }
        let instance = match instance {
            Some(label) => {
                if label.is_empty() || label.contains(':') || label.contains(char::is_whitespace) {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: the instance after ':' must be non-empty with no colon or whitespace"
                    )));
                }
                if !matches!(
                    kind,
                    ForgeKind::Obs | ForgeKind::Gitea | ForgeKind::GitHub | ForgeKind::GitLab
                ) {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: only obs, gitea, github and gitlab entries take an instance label"
                    )));
                }
                // A label is a bare host: userinfo or a path in it
                // would build a base that polls the wrong host — a
                // `user@` label sends the bearer token to the host
                // after the `@`, and a `/` or `\` builds a path
                // under a host the label only pretends to name.
                // The normalizer's own tolerance (a trailing slash,
                // the API suffix) is already folded in, so the
                // check reads the normalized host, not the raw
                // label.
                let normalized = kind.normalize_host(label);
                let bare = normalized.trim_end_matches('/');
                if bare.contains('@') || bare.contains('/') || bare.contains('\\') {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: the instance after ':' must be a bare host (no userinfo, path, or backslash)"
                    )));
                }
                label.to_string()
            }
            None => name.to_string(),
        };
        let entry = ForgeEntry {
            forge: name.to_string(),
            instance,
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    // Two hosts of one forge spelling to one host-suffix
    // credential key are a collision: `ghe.example.com` and
    // `ghe-example.com` both read `GITHUB_TOKEN_GHE_EXAMPLE_COM`,
    // so one host's token would be presented to the other.
    // Reject at load, like the `github_repos_<HOST>` key
    // collision. The default host reads the plain variable and
    // cannot collide with a suffixed one.
    for (kind, base, default_host) in [
        (
            ForgeKind::GitHub,
            crate::sources::github::TOKEN_ENV,
            crate::sources::github::DEFAULT_HOST,
        ),
        (
            ForgeKind::GitLab,
            crate::sources::gitlab::TOKEN_ENV,
            crate::sources::gitlab::DEFAULT_HOST,
        ),
    ] {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for entry in &entries {
            if entry.kind() != Some(kind) {
                continue;
            }
            let host = kind.normalize_host(&entry.instance);
            if host == default_host {
                continue;
            }
            let var = crate::sources::token_var_for_host(base, default_host, &host);
            if let Some(first) = seen.insert(var.clone(), host.clone())
                && first != host
            {
                let (shown_first, shown_host, shown_var) =
                    shown_host_collision(&first, &host, &var, base);
                return Err(ConfigError(format!(
                    "hosts {shown_first:?} and {shown_host:?} spell the same credential variable {shown_var:?}"
                )));
            }
        }
    }
    Ok(entries)
}

/// The mode boundary: the most restrictive operating mode the
/// process has effectively run in, as a ratchet. A config
/// reload may move only toward safe, never away from it:
/// `dry_run`, `report_only`, `kill_switch`, and `testing` may
/// turn on but not off; the review stages may turn off but
/// not on; the releaser mode may move only toward
/// disabled. The boundary is seeded from the startup config
/// with the startup dry-run/testing overrides substituted
/// (so an explicit `--live` / `--no-testing` startup is the
/// boundary, not the config field it overrode, and a
/// `--testing` startup holds testing even when the config
/// says otherwise), and every clamped reload ratchets it
/// toward safe for the process lifetime: once a reload has
/// moved toward safe, a later reload cannot move back.
/// Leaving a safe mode — going live, leaving report-only,
/// lifting the kill switch, ending testing, enabling a
/// review stage — takes a restart, where the startup config
/// and the explicit flag/env overrides are the operator's
/// deliberate choice; a config file edit alone never flips a
/// running daemon live. The target list is held the same way:
/// switching the filing targets mid-run would strand queue
/// entries keyed by target, so a reload naming other targets
/// is refused and the startup targets stand. The Leap scope is
/// held with it: the listed `leap_cves` always, and the
/// `packages` list (explicit, or empty for the
/// maintained-only Leap scope) when a startup target is
/// Leap — changing either on reload would defeat the
/// startup gate (`Config::validate_targets`) and re-bound
/// the Leap sweep mid-run. An
/// exclusion naming a listed Leap package is refused the same
/// way: the startup gate rejects that combination, so a reload
/// must not smuggle it in and silently drop the package from
/// the sweep. Changing the Leap scope takes a restart. Every
/// other field reloads as written.
/// The boundary moves the operating gate only: the state
/// namespace (live or `.dry-run` shadow fork) is fixed at
/// startup, so a dry-on reload over a live daemon stops
/// filing and live writes at once while the shadow preview
/// persists only after a restart into that namespace.
#[derive(Debug, Clone)]
pub struct ModeBoundary {
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    dry_run: bool,
    report_only: bool,
    kill_switch: bool,
    testing: bool,
    review_comment_stage: bool,
    review_request_changes_stage: bool,
    review_accept_stage: bool,
    review_follow_up_stage: bool,
    releaser_mode: ReleaserMode,
    /// The startup home-lab bound: a reload naming another
    /// home or factory project is refused, so the lab bound
    /// cannot widen mid-run.
    home_project: String,
    factory_project: String,
    /// The startup target list: a reload naming other targets
    /// is refused (see the boundary doc).
    targets: Vec<Target>,
    /// The startup Leap CVE list: a reload naming other CVEs is
    /// refused (see the boundary doc).
    leap_cves: Vec<LeapCve>,
    /// The startup package list, held only when a startup
    /// target is Leap (see the boundary doc).
    leap_packages: Option<Vec<String>>,
    /// The refused set last logged, shared by every holder:
    /// a refusal logs once per distinct set process-wide,
    /// not once per holder or per reload. Seeded with the
    /// startup override mismatch, which is the operator's
    /// deliberate choice, not a refused flip.
    refused_logged: Vec<&'static str>,
}

impl ModeBoundary {
    /// Seed the boundary from the startup config and the
    /// startup dry-run/testing overrides (CLI flag > env var,
    /// fixed for the run): the effective startup mode is the
    /// boundary.
    pub fn new(
        startup: &Config,
        dry_run_override: Option<bool>,
        testing_override: Option<bool>,
    ) -> Self {
        let mut boundary = ModeBoundary {
            dry_run_override,
            testing_override,
            dry_run: dry_run_override.unwrap_or(startup.dry_run),
            report_only: startup.report_only,
            kill_switch: startup.kill_switch,
            testing: testing_override.unwrap_or(startup.testing),
            review_comment_stage: startup.review_comment_stage,
            review_request_changes_stage: startup.review_request_changes_stage,
            review_accept_stage: startup.review_accept_stage,
            review_follow_up_stage: startup.review_follow_up_stage,
            releaser_mode: startup.releaser_mode,
            home_project: startup.home_project.clone(),
            factory_project: startup.factory_project.clone(),
            targets: startup.targets.clone(),
            leap_cves: startup.leap_cves.clone(),
            leap_packages: startup
                .targets
                .iter()
                .any(Target::is_leap)
                .then(|| startup.packages.clone()),
            refused_logged: Vec::new(),
        };
        // A startup override that disagrees with the file is
        // the deliberate choice, not a refused reload flip:
        // pre-log that set so the first reload holding the
        // same mismatch stays quiet.
        let mut startup = startup.clone();
        boundary.refused_logged = boundary.enforce(&mut startup);
        boundary
    }

    /// Record a refused set; true when it differs from the
    /// last logged set and is non-empty, so the caller logs
    /// it once. Only a fresh load (`fresh_load`) re-arms on
    /// an empty set: enforcing an already-clamped cached
    /// config refuses nothing, and letting that clear the
    /// tracker would re-log the same refusal on the next
    /// fresh load, once per cycle.
    fn note_refused(&mut self, refused: &[&'static str], fresh_load: bool) -> bool {
        if refused.is_empty() && !fresh_load {
            return false;
        }
        if refused == self.refused_logged {
            return false;
        }
        self.refused_logged = refused.to_vec();
        !refused.is_empty()
    }

    /// The gate this boundary resolves to: the ratcheted
    /// safe-mode flags as one `LiveGate`, testing included.
    /// The shared broker state publishes it, so a flip the
    /// API or daemon reload observes binds running brokers.
    pub fn gate(&self) -> crate::live_gate::LiveGate {
        use crate::live_gate::LiveGate;
        if self.kill_switch {
            LiveGate::KillSwitch
        } else if self.dry_run {
            LiveGate::DryRun
        } else if self.report_only {
            LiveGate::ReportOnly
        } else if self.testing {
            LiveGate::Testing
        } else {
            LiveGate::Live
        }
    }

    /// Hold `config` to the boundary without ratcheting:
    /// every away-from-safe field is forced back to the
    /// boundary value. Returns the names of the fields that
    /// were refused, in a stable order, so the caller can log
    /// the refusal. Serving a cached config goes through
    /// this too, so a boundary another holder ratcheted binds
    /// a config loaded before the ratchet.
    pub fn enforce(&self, config: &mut Config) -> Vec<&'static str> {
        let mut refused = Vec::new();
        let mut toward_on = |name: &'static str, boundary_on: bool, field: &mut bool| {
            if boundary_on && !*field {
                *field = true;
                refused.push(name);
            }
        };
        toward_on("dry_run", self.dry_run, &mut config.dry_run);
        toward_on("report_only", self.report_only, &mut config.report_only);
        toward_on("kill_switch", self.kill_switch, &mut config.kill_switch);
        toward_on("testing", self.testing, &mut config.testing);
        let mut toward_off = |name: &'static str, boundary_on: bool, field: &mut bool| {
            if !boundary_on && *field {
                *field = false;
                refused.push(name);
            }
        };
        toward_off(
            "review_comment_stage",
            self.review_comment_stage,
            &mut config.review_comment_stage,
        );
        toward_off(
            "review_request_changes_stage",
            self.review_request_changes_stage,
            &mut config.review_request_changes_stage,
        );
        toward_off(
            "review_accept_stage",
            self.review_accept_stage,
            &mut config.review_accept_stage,
        );
        toward_off(
            "review_follow_up_stage",
            self.review_follow_up_stage,
            &mut config.review_follow_up_stage,
        );
        // The releaser mode ratchets toward disabled: a
        // reload naming a more permissive mode than the
        // boundary holds is refused and the boundary mode
        // stands, so dry-run cannot be enabled — and live
        // cannot be smuggled past the load refusal — by a
        // file edit alone.
        if config.releaser_mode.rank() > self.releaser_mode.rank() {
            config.releaser_mode = self.releaser_mode;
            refused.push("releaser_mode");
        }
        // The home bound is restart-only only while the lab
        // is armed; without factory_project a home_project
        // reload keeps its existing operator behaviour.
        if !self.factory_project.is_empty() && config.home_project != self.home_project {
            config.home_project = self.home_project.clone();
            refused.push("home_project");
        }
        if config.factory_project != self.factory_project {
            config.factory_project = self.factory_project.clone();
            refused.push("factory_project");
        }
        if config.targets != self.targets {
            config.targets = self.targets.clone();
            refused.push("targets");
        }
        if config.leap_cves != self.leap_cves {
            config.leap_cves = self.leap_cves.clone();
            refused.push("leap_cves");
        }
        if let Some(packages) = &self.leap_packages
            && config.packages != *packages
        {
            config.packages = packages.clone();
            refused.push("packages");
        }
        if self.leap_packages.is_some() {
            let before = config.exclusions.len();
            config
                .exclusions
                .retain(|package| !self.leap_cves.iter().any(|entry| &entry.package == package));
            if config.exclusions.len() != before {
                refused.push("exclusions");
            }
        }
        refused
    }

    /// Clamp a reloaded config to the boundary and ratchet
    /// the boundary toward the clamped result: a toward-safe
    /// flip in the reload becomes the new boundary. The
    /// dry-run/testing ratchet reads the effective mode, so a
    /// startup override pins its side — a `--live` daemon
    /// stays live when the file flips `dry_run` on and off,
    /// and a `--no-testing` daemon never ratchets into
    /// testing from the file.
    pub fn clamp_reload(&mut self, reloaded: &mut Config) -> Vec<&'static str> {
        let refused = self.enforce(reloaded);
        self.dry_run = self.dry_run_override.unwrap_or(reloaded.dry_run);
        self.report_only |= reloaded.report_only;
        self.kill_switch |= reloaded.kill_switch;
        self.testing = self.testing_override.unwrap_or(reloaded.testing);
        self.review_comment_stage &= reloaded.review_comment_stage;
        self.review_request_changes_stage &= reloaded.review_request_changes_stage;
        self.review_accept_stage &= reloaded.review_accept_stage;
        self.review_follow_up_stage &= reloaded.review_follow_up_stage;
        self.releaser_mode = self.releaser_mode.safer(reloaded.releaser_mode);
        refused
    }
}

/// The one mode boundary shared by the daemon loop and the
/// API server thread: a safe window either side observes on
/// reload ratchets the boundary for both, so the API never
/// serves live after the daemon has seen safe (or the
/// reverse), however the file flips between a cycle and a
/// request. Cloning shares the same ratchet.
#[derive(Debug, Clone)]
pub struct SharedModeBoundary(std::sync::Arc<std::sync::Mutex<ModeBoundary>>);

impl SharedModeBoundary {
    /// The boundary's current gate; a poisoned boundary
    /// resolves to the kill switch, never toward live.
    pub fn gate(&self) -> crate::live_gate::LiveGate {
        self.0
            .lock()
            .map(|boundary| boundary.gate())
            .unwrap_or(crate::live_gate::LiveGate::KillSwitch)
    }

    /// Whether a background writer may write into the
    /// startup namespace (`namespace_shadow` is that
    /// namespace's fork) under the boundary's current
    /// gate: dry over shadow and live/report-only/testing
    /// over live may write; dry over live, live over
    /// shadow, and the kill switch over either pause.
    /// Namespace-aware, so a flip the API reload ratchets
    /// binds the next background attempt at once instead
    /// of at the next daemon cycle.
    pub fn allows_namespace_writes(&self, namespace_shadow: bool) -> bool {
        use crate::live_gate::LiveGate;
        match self.gate() {
            LiveGate::KillSwitch => false,
            LiveGate::DryRun => namespace_shadow,
            LiveGate::ReportOnly | LiveGate::Testing | LiveGate::Live => !namespace_shadow,
        }
    }

    /// Seed the shared boundary from the startup config and
    /// the startup dry-run/testing overrides.
    pub fn new(
        startup: &Config,
        dry_run_override: Option<bool>,
        testing_override: Option<bool>,
    ) -> Self {
        SharedModeBoundary(std::sync::Arc::new(std::sync::Mutex::new(
            ModeBoundary::new(startup, dry_run_override, testing_override),
        )))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ModeBoundary> {
        // A poisoned boundary still holds the ratchet; serving
        // the last boundary beats dropping it.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Clamp a reloaded config and ratchet the shared
    /// boundary (see `ModeBoundary::clamp_reload`). A
    /// refused flip logs once per distinct refused set,
    /// whichever holder observes it first.
    pub fn clamp_reload(&self, reloaded: &mut Config) -> Vec<&'static str> {
        // Decide the log line under the lock, print it after
        // dropping the guard: a blocked stderr (a full log
        // pipe) must not hold the shared boundary and stall
        // the other holder with it.
        let (refused, log_line) = {
            let mut boundary = self.lock();
            let refused = boundary.clamp_reload(reloaded);
            let log_line = refused_log_line(&mut boundary, &refused, true);
            (refused, log_line)
        };
        if let Some(line) = log_line {
            eprintln!("{line}");
        }
        refused
    }

    /// Hold a config to the shared boundary without
    /// ratcheting (see `ModeBoundary::enforce`), logging a
    /// refused flip once per distinct refused set.
    pub fn enforce(&self, config: &mut Config) -> Vec<&'static str> {
        // As in `clamp_reload`: the decision is made under
        // the lock, the print happens after it is dropped.
        let (refused, log_line) = {
            let mut boundary = self.lock();
            let refused = boundary.enforce(config);
            let log_line = refused_log_line(&mut boundary, &refused, false);
            (refused, log_line)
        };
        if let Some(line) = log_line {
            eprintln!("{line}");
        }
        refused
    }
}

/// The log line for a refused mode flip when its set is new
/// (see `ModeBoundary::note_refused`), or `None` when the
/// set was already logged. Deciding is separate from
/// printing so the caller prints after dropping the shared
/// boundary lock.
fn refused_log_line(
    boundary: &mut ModeBoundary,
    refused: &[&'static str],
    fresh_load: bool,
) -> Option<String> {
    boundary.note_refused(refused, fresh_load).then(|| {
        format!(
            "config reload refused to move away from safe mode ({}): \
             the effective mode holds until a restart",
            refused.join(", ")
        )
    })
}

impl Default for SharedModeBoundary {
    /// The default config's boundary, for callers with no
    /// startup config to seed from (tests).
    fn default() -> Self {
        SharedModeBoundary::new(&Config::default(), None, None)
    }
}

/// Load and validate the config file at `path`.
pub fn load_config(path: &str) -> Result<Config, ConfigError> {
    let text = open_config_file(std::path::Path::new(path), false, true)
        .and_then(std::io::read_to_string)
        .map_err(|e| ConfigError(format!("cannot read config file {path}: {e}")))?;
    let mut config = load_config_text(&text)?;
    config.path = path.to_string();
    Ok(config)
}

/// Load and validate config from a YAML string (used by the tests).
pub fn load_config_text(text: &str) -> Result<Config, ConfigError> {
    // A config with no real content (empty, or comments only) is
    // the default config; the parser would parse it as `Null`,
    // which is not a mapping, so the empty case is handled here.
    if !text
        .lines()
        .any(|line| !strip_comment(line).trim().is_empty())
    {
        return Ok(Config::default());
    }
    check_subset_syntax(text)?;
    let parsed: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| {
        // The parser message can echo config text (a key, an
        // anchor, a snippet), so only its location rides
        // along — the pre-pass already names the subset
        // shapes with line numbers.
        match e.location() {
            Some(location) => {
                ConfigError(format!("invalid config: YAML parse error at {location}"))
            }
            None => ConfigError("invalid config: YAML parse error".to_string()),
        }
    })?;
    let serde_yaml::Value::Mapping(map) = parsed else {
        return Err(ConfigError(
            "config must be a mapping of key: value pairs".to_string(),
        ));
    };
    validate(&map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_boundary_namespace_writes_are_gate_and_namespace_aware() {
        // Background writers (the Repology prefetch) check
        // the boundary itself: dry over shadow and
        // live/report-only/testing over live may write;
        // dry over live, live over shadow, and the kill
        // switch over either pause.
        let boundary = |dry_run, report_only, kill_switch, testing| {
            SharedModeBoundary::new(
                &Config {
                    dry_run,
                    report_only,
                    kill_switch,
                    testing,
                    ..Config::default()
                },
                None,
                None,
            )
        };
        assert!(boundary(false, false, false, false).allows_namespace_writes(false));
        assert!(!boundary(false, false, false, false).allows_namespace_writes(true));
        assert!(boundary(true, false, false, false).allows_namespace_writes(true));
        assert!(!boundary(true, false, false, false).allows_namespace_writes(false));
        assert!(boundary(false, true, false, false).allows_namespace_writes(false));
        assert!(boundary(false, false, false, true).allows_namespace_writes(false));
        assert!(!boundary(false, false, true, false).allows_namespace_writes(false));
        assert!(!boundary(true, false, true, false).allows_namespace_writes(true));
    }

    #[test]
    fn mode_boundary_refuses_every_away_from_safe_flip() {
        let mut boundary = ModeBoundary::new(
            &Config {
                dry_run: true,
                report_only: true,
                kill_switch: true,
                testing: true,
                ..Config::default()
            },
            None,
            None,
        );
        let mut reloaded = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            review_comment_stage: true,
            review_request_changes_stage: true,
            review_accept_stage: true,
            review_follow_up_stage: true,
            releaser_mode: ReleaserMode::DryRun,
            concurrency: 9,
            targets: vec![Target::Leap {
                version: "16.0".to_string(),
            }],
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(
            refused,
            [
                "dry_run",
                "report_only",
                "kill_switch",
                "testing",
                "review_comment_stage",
                "review_request_changes_stage",
                "review_accept_stage",
                "review_follow_up_stage",
                "releaser_mode",
                "targets",
            ]
        );
        // The startup target list stands: a reload cannot
        // switch the filing target mid-run.
        assert_eq!(reloaded.targets, vec![Target::Factory]);
        assert!(reloaded.dry_run && reloaded.report_only);
        assert!(reloaded.kill_switch && reloaded.testing);
        assert!(!reloaded.review_comment_stage);
        assert!(!reloaded.review_request_changes_stage);
        assert!(!reloaded.review_accept_stage);
        assert!(!reloaded.review_follow_up_stage);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        // Non-mode fields reload as written.
        assert_eq!(reloaded.concurrency, 9);
    }

    #[test]
    fn mode_boundary_holds_the_leap_scope() {
        // The Leap scope is part of the startup verdict: a
        // reload emptying packages or leap_cves (or naming
        // others) is refused, so the bounded Leap sweep cannot
        // become the maintained-only or watch-all Factory scope
        // mid-run. Changing it takes a restart.
        let leap_cve = LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        };
        let startup = Config {
            testing: true,
            targets: vec![Target::Leap {
                version: "16.0".to_string(),
            }],
            packages: vec!["foo".to_string()],
            leap_cves: vec![leap_cve.clone()],
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&startup, None, None);
        let mut reloaded = Config {
            testing: true,
            targets: vec![Target::Leap {
                version: "16.0".to_string(),
            }],
            packages: Vec::new(),
            leap_cves: Vec::new(),
            exclusions: vec!["foo".to_string(), "bar".to_string()],
            watch_all_packages: true,
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(refused, ["leap_cves", "packages", "exclusions"]);
        assert_eq!(reloaded.packages, vec!["foo".to_string()]);
        assert_eq!(reloaded.leap_cves, vec![leap_cve]);
        // The exclusion naming the listed Leap package is
        // refused (the startup gate rejects that combination);
        // other exclusions reload as written, and the Leap
        // package stays watched.
        assert_eq!(reloaded.exclusions, vec!["bar".to_string()]);
        assert!(reloaded.watched("foo"));
        // A Factory startup holds the (empty) CVE list the same
        // way: a reload cannot arm Leap CVEs the factory target
        // would never read, to fire on a later restart's gate.
        let mut boundary = ModeBoundary::new(&Config::default(), None, None);
        let mut reloaded = Config {
            leap_cves: vec![LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }],
            ..Config::default()
        };
        assert_eq!(boundary.clamp_reload(&mut reloaded), ["leap_cves"]);
        assert!(reloaded.leap_cves.is_empty());
        // Factory packages still reload as written.
        let mut reloaded = Config {
            packages: vec!["bar".to_string()],
            ..Config::default()
        };
        assert!(boundary.clamp_reload(&mut reloaded).is_empty());
        assert_eq!(reloaded.packages, vec!["bar".to_string()]);
    }

    #[test]
    fn mode_boundary_allows_toward_safe_flips_and_ratchets() {
        let live = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            review_comment_stage: true,
            review_request_changes_stage: true,
            review_accept_stage: true,
            review_follow_up_stage: true,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&live, None, None);
        let mut reloaded = Config {
            dry_run: true,
            report_only: true,
            kill_switch: true,
            testing: true,
            ..Config::default()
        };
        assert!(boundary.clamp_reload(&mut reloaded).is_empty());
        assert!(reloaded.dry_run && reloaded.report_only);
        assert!(reloaded.kill_switch && reloaded.testing);
        assert!(!reloaded.review_comment_stage);
        // The ratchet: the safe reload is now the boundary, so a
        // flip back is refused even though startup was live.
        let mut back = live;
        let refused = boundary.clamp_reload(&mut back);
        assert!(back.dry_run && back.report_only && back.kill_switch);
        assert!(!refused.is_empty());
    }

    #[test]
    fn mode_label_names_the_most_restrictive_mode() {
        let live = Config {
            dry_run: false,
            report_only: false,
            ..Config::default()
        };
        assert_eq!(live.mode_label(false, false), "live");
        assert_eq!(live.mode_label(true, false), "dry-run");
        // The testing override labels testing even when the
        // config field is off, and suppresses it when on.
        assert_eq!(live.mode_label(false, true), "testing");
        let report = Config {
            report_only: true,
            ..live.clone()
        };
        assert_eq!(report.mode_label(false, false), "report-only");
        assert_eq!(report.mode_label(true, false), "dry-run");
        let testing = Config {
            testing: true,
            ..live.clone()
        };
        assert_eq!(testing.mode_label(false, true), "testing");
        assert_eq!(testing.mode_label(false, false), "live");
        let killed = Config {
            kill_switch: true,
            ..live
        };
        assert_eq!(killed.mode_label(false, false), "kill-switch");
        assert_eq!(killed.mode_label(true, true), "kill-switch");
        // The label is the enum's label, never a second
        // spelling: the API serves the enum, text surfaces
        // serve `mode_label`, and they agree by construction.
        assert_eq!(killed.operating_mode(true, true), OperatingMode::KillSwitch);
        assert_eq!(
            report.operating_mode(false, false),
            OperatingMode::ReportOnly
        );
    }

    #[test]
    fn operating_mode_matches_the_live_gate_for_every_combination() {
        // The API config view and the dispatch/collect gate
        // resolve the same mode: for every kill/report/dry/
        // testing combination the served mode is the gate's
        // mode, label included.
        for kill_switch in [false, true] {
            for report_only in [false, true] {
                for dry_run in [false, true] {
                    for testing in [false, true] {
                        let config = Config {
                            kill_switch,
                            report_only,
                            ..Config::default()
                        };
                        let gate = crate::live_gate::LiveGate::resolve(
                            &config,
                            &crate::dry_run::DryRun::new(dry_run),
                            testing,
                        );
                        assert_eq!(
                            config.mode_label(dry_run, testing),
                            gate.as_str(),
                            "kill={kill_switch} report={report_only} dry={dry_run} testing={testing}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn refused_log_line_decides_without_printing() {
        // The decision (new set or already logged) is made
        // under the shared lock; the line is returned for
        // the caller to print after dropping the guard, so
        // a blocked stderr cannot stall the other holder.
        let live = Config {
            dry_run: false,
            report_only: false,
            testing: false,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&live, None, None);
        let line = refused_log_line(&mut boundary, &["dry_run", "testing"], true)
            .expect("first refused set logs");
        assert!(line.contains("dry_run, testing"), "{line}");
        assert!(refused_log_line(&mut boundary, &["dry_run", "testing"], true).is_none());
        assert!(refused_log_line(&mut boundary, &[], true).is_none());
        assert!(refused_log_line(&mut boundary, &["dry_run", "testing"], true).is_some());
    }

    #[test]
    fn shared_mode_boundary_ratchets_across_holders() {
        // One ratchet for the daemon loop and the API thread:
        // a safe window one holder observes binds the other,
        // however the file flips in between.
        let live = Config {
            dry_run: false,
            report_only: false,
            ..Config::default()
        };
        let daemon_side = SharedModeBoundary::new(&live, None, None);
        let api_side = daemon_side.clone();
        let mut safe = Config {
            dry_run: true,
            report_only: true,
            kill_switch: true,
            testing: true,
            ..live.clone()
        };
        assert!(daemon_side.clamp_reload(&mut safe).is_empty());
        let mut back = live.clone();
        let refused = api_side.clamp_reload(&mut back);
        assert!(back.dry_run && back.report_only);
        assert!(back.kill_switch && back.testing);
        assert_eq!(
            refused,
            ["dry_run", "report_only", "kill_switch", "testing"]
        );
        // Enforcing a cached live config holds it too, with
        // no reload in between.
        let mut cached = live;
        api_side.enforce(&mut cached);
        assert!(cached.dry_run && cached.report_only && cached.kill_switch);
    }

    #[test]
    fn mode_boundary_seeds_and_pins_the_startup_overrides() {
        // --testing over a config that says no testing: the
        // boundary holds testing from startup.
        let config = Config {
            dry_run: false,
            report_only: false,
            testing: false,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&config, None, Some(true));
        let mut reloaded = config.clone();
        assert_eq!(boundary.clamp_reload(&mut reloaded), ["testing"]);
        assert!(reloaded.testing);
        // --no-testing over a config that says testing, and
        // --live over a config that says dry-run: the
        // overrides pin their side, so file flips neither
        // refuse nor ratchet.
        let config = Config {
            dry_run: true,
            report_only: false,
            testing: true,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&config, Some(false), Some(false));
        let mut reloaded = config.clone();
        assert!(boundary.clamp_reload(&mut reloaded).is_empty());
        let mut flipped = Config {
            dry_run: false,
            testing: false,
            ..config
        };
        assert!(boundary.clamp_reload(&mut flipped).is_empty());
        assert!(!flipped.dry_run && !flipped.testing);
    }

    #[test]
    fn mode_boundary_logs_each_refused_set_once() {
        // The tracker is in the boundary, so both holders
        // share it: the same refused set notes once, a
        // changed set notes again, and an empty set re-arms.
        let live = Config {
            dry_run: false,
            report_only: false,
            testing: false,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&live, None, Some(true));
        // --testing over testing: false is the startup
        // choice, pre-logged: the first reload holding that
        // mismatch does not log a refusal.
        assert!(!boundary.note_refused(&["testing"], true));
        assert!(boundary.note_refused(&["dry_run", "testing"], true));
        assert!(!boundary.note_refused(&["dry_run", "testing"], true));
        // A cached-config enforce between fresh loads
        // refuses nothing and must not re-arm: the same
        // refusal on the next fresh load stays quiet.
        assert!(!boundary.note_refused(&[], false));
        assert!(!boundary.note_refused(&["dry_run", "testing"], true));
        // A fresh load with nothing refused re-arms.
        assert!(!boundary.note_refused(&[], true));
        assert!(boundary.note_refused(&["dry_run", "testing"], true));
    }

    #[test]
    fn valid_model_name_rejects_the_forbidden_characters() {
        // The one character rule: whitespace, `:` and `=` are
        // out; everything else — including the empty name, whose
        // rejection is the caller's decision — passes.
        assert!(valid_model_name("claude-opus-4-5"));
        assert!(valid_model_name("gpt-5.1"));
        assert!(valid_model_name(""));
        for bad in [
            "has space",
            "has\ttab",
            "has:colon",
            "has=equals",
            "a b:c=d",
        ] {
            assert!(!valid_model_name(bad), "{bad:?} must be invalid");
        }
    }

    #[test]
    fn all_three_model_name_checks_reject_the_same_bad_name() {
        // The one character rule, read at all three sites: the
        // same bad name is rejected at the price entry, the
        // observer model, and the agent model alike. A site that
        // re-spelled the rule (or forgot one of the three
        // characters) lets its bad name through here.
        // A `=` in the name cannot reach the price site's model
        // check: the entry splits on the first `=`, so it lands in
        // the price part and fails as a decimal first. The `=`
        // character is covered at the other two sites and by the
        // predicate test.
        for bad in ["has space", "has:colon"] {
            let err = load_config_text(&format!("observer:\n  prices:\n    - \"{bad}=1:2\"\n"))
                .unwrap_err();
            assert!(
                err.0.contains("invalid observer price model"),
                "unexpected error: {err}"
            );
        }
        for bad in ["has space", "has:colon", "has=equals"] {
            let err = load_config_text(&format!("observer:\n  action_unit_model: \"{bad}\"\n"))
                .unwrap_err();
            assert!(err.0.contains("invalid model"), "unexpected error: {err}");
            let err = load_config_text(&format!("agent:\n  model: \"{bad}\"\n")).unwrap_err();
            assert!(
                err.0.contains("agent model: invalid model"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn unknown_keys_are_rejected_in_every_section() {
        // The one unknown-keys rule, read by the top-level
        // validator and all three section validators: an unknown
        // key fails in each section with that section's label.
        // A validator that re-spelled the rule lets its key
        // through here.
        for (text, label) in [
            ("bogus: 1\n", "unknown config keys: <redacted>"),
            (
                "observer:\n  bogus: 1\n",
                "unknown observer keys: <redacted>",
            ),
            ("planner:\n  bogus: 1\n", "unknown planner keys: <redacted>"),
            ("agent:\n  bogus: 1\n", "unknown agent keys: <redacted>"),
        ] {
            let err = load_config_text(text).unwrap_err();
            assert!(err.0.contains(label), "unexpected error: {err}");
        }
    }

    #[test]
    fn section_int_bounds_are_shared_between_planner_and_agent() {
        // The one section-int rule: both section integers reject
        // 0 with `>= 1` and a non-integer with `expected an
        // integer`, each under its own label. The agent case
        // carries a valid model, price, image and workdir so the
        // validator reaches the max_run_secs check.
        let err = load_config_text("planner:\n  poll_interval_seconds: 0\n").unwrap_err();
        assert!(
            err.0.contains("poll_interval_seconds: must be >= 1, got 0"),
            "unexpected error: {err}"
        );
        let err = load_config_text("planner:\n  poll_interval_seconds: fast\n").unwrap_err();
        assert!(
            err.0.contains("poll_interval_seconds: expected an integer"),
            "unexpected error: {err}"
        );
        let agent_prefix = "observer:\n  prices:\n    - \"test-model=1:2\"\nagent:\n  model: test-model\n  container_image: img\n  workdir_root: /tmp/wd\n  egress_allowlist:\n    - api.example.com\n";
        let err = load_config_text(&format!("{agent_prefix}  max_run_secs: 0\n")).unwrap_err();
        assert!(
            err.0.contains("agent max_run_secs: must be >= 1, got 0"),
            "unexpected error: {err}"
        );
        let err = load_config_text(&format!("{agent_prefix}  max_run_secs: fast\n")).unwrap_err();
        assert!(
            err.0.contains("agent max_run_secs: expected an integer"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn section_string_type_errors_carry_the_section_prefix() {
        // The one section-string rule: a non-string value fails
        // with the section prefix at the observer and agent
        // sites alike.
        let err = load_config_text("observer:\n  budget_file: 5\n").unwrap_err();
        assert!(
            err.0.contains("observer budget_file: expected a string"),
            "unexpected error: {err}"
        );
        let err = load_config_text("agent:\n  model: 5\n").unwrap_err();
        assert!(
            err.0.contains("agent model: expected a string"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn empty_config_uses_defaults() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn full_config() {
        let cfg = load_config_text("packages: [foo]\n");
        // Inline flow lists are NOT in the subset.
        assert!(cfg.is_err());
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\nexclusions:\n  - gcc\n  - qemu\nconcurrency: 5\ndaily_sr_cap: 20\nkill_switch: true\nreport_only: false\n",
        )
        .unwrap();
        assert_eq!(cfg.packages, vec!["foo", "bar"]);
        assert_eq!(cfg.exclusions, vec!["gcc", "qemu"]);
        assert_eq!(cfg.concurrency, 5);
        assert_eq!(cfg.daily_sr_cap, Some(20));
        assert!(cfg.kill_switch);
        assert!(!cfg.report_only);
        assert!(!cfg.watch_all_packages);
    }

    #[test]
    fn watch_all_packages_defaults_off_and_parses() {
        assert!(!load_config_text("").unwrap().watch_all_packages);
        assert!(
            load_config_text("watch_all_packages: true\n")
                .unwrap()
                .watch_all_packages
        );
        assert!(
            !load_config_text("watch_all_packages: false\n")
                .unwrap()
                .watch_all_packages
        );
    }

    #[test]
    fn targets_default_is_factory() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.targets, vec![Target::Factory]);
    }

    #[test]
    fn targets_parse() {
        let cfg = load_config_text("targets:\n  - factory\n").unwrap();
        assert_eq!(cfg.targets, vec![Target::Factory]);

        // A Leap target parses beside Factory; the startup
        // gate refuses this pair only because no leap_cves
        // or packages bound the Leap sweep, and a maintained
        // Leap release is implemented.
        let cfg = load_config_text("targets:\n  - factory\n  - leap-16.0\n").unwrap();
        assert_eq!(
            cfg.targets,
            vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string()
                }
            ]
        );
        assert!(cfg.targets[1].is_implemented());
        assert!(cfg.validate_targets(true).is_err());
    }

    #[test]
    fn targets_rejected() {
        assert!(load_config_text("targets: factory\n").is_err());
        assert!(load_config_text("targets:\n").is_err());
        assert!(load_config_text("targets:\n  - sles\n").is_err());
    }

    #[test]
    fn leap_cves_parse_and_normalize() {
        let cfg = load_config_text(
            "targets:\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:cve-2026-12345\n  - foo:CVE-2026-12345\n  - foo:CVE-2026-99999\n",
        )
        .unwrap();
        assert_eq!(
            cfg.leap_cves,
            vec![
                LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: false,
                },
            ]
        );
        assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets);
        // Testing mode is the gate: without it the Leap
        // target refuses.
        let err = cfg.validate_targets(false).unwrap_err();
        assert!(err.contains("testing mode only"), "{err}");
    }

    #[test]
    fn leap_cves_embargoed_marking() {
        let cfg = load_config_text(
            "targets:\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345:embargoed\n  - foo:CVE-2026-99999\n",
        )
        .unwrap();
        assert_eq!(cfg.leap_cves.len(), 2);
        assert!(cfg.leap_cves[0].embargoed);
        assert!(!cfg.leap_cves[1].embargoed);
        // The same CVE with both markings is unjudgeable: it
        // refuses, never defaults to public, and the error names
        // neither the package nor the CVE.
        let err = load_config_text(
            "leap_cves:\n  - foo:CVE-2026-12345\n  - foo:CVE-2026-12345:embargoed\n",
        )
        .unwrap_err();
        assert!(!err.0.contains("CVE-2026-12345"), "{err}");
        assert!(!err.0.contains("foo"), "{err}");
        // An unknown suffix (a mistyped marking) refuses the
        // same way, redacted.
        let err = load_config_text("leap_cves:\n  - foo:CVE-2026-12345:embargod\n").unwrap_err();
        assert!(!err.0.contains("CVE-2026-12345"), "{err}");
        assert!(!err.0.contains("foo"), "{err}");
    }

    #[test]
    fn leap_cves_rejected() {
        for text in [
            "leap_cves:\n  - foo\n",
            "leap_cves:\n  - foo:not-a-cve\n",
            "leap_cves:\n  - ---:CVE-2026-12345\n",
            "leap_cves: foo:CVE-2026-12345\n",
        ] {
            assert!(load_config_text(text).is_err(), "{text}");
        }
    }

    #[test]
    fn validate_targets_bounds() {
        // Factory with listed CVEs: the list would never read.
        let cfg =
            load_config_text("packages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n").unwrap();
        assert!(cfg.validate_targets(true).is_err());
        // Leap with no listed CVE, an explicit list missing
        // the listed package, no explicit list on a release
        // with no proven maintained set (15.6, alone or
        // beside a git-maintained release), and an
        // end-of-life release each refuse.
        for text in [
            "targets:\n  - leap-16.0\npackages:\n  - foo\n",
            "targets:\n  - leap-15.6\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - leap-15.6\n  - leap-16.0\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - leap-16.0\npackages:\n  - bar\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - leap-15.5\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
            // An excluded leap_cves package would never queue.
            "targets:\n  - leap-16.0\npackages:\n  - foo\nexclusions:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            assert!(cfg.validate_targets(true).is_err(), "{text}");
        }
        // Plain Factory validates with no testing.
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.validate_targets(false).unwrap(), vec![Target::Factory]);
        // No explicit list on git-maintained Leap releases:
        // the maintained set bounds the Leap sweep, so the
        // startup gate accepts it in testing mode — Leap
        // alone, beside Factory, and two Leap 16.x releases.
        for text in [
            "targets:\n  - leap-16.0\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - factory\n  - leap-16.1\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - leap-16.0\n  - leap-16.1\nleap_cves:\n  - foo:CVE-2026-12345\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets, "{text}");
            assert!(cfg.validate_targets(false).is_err(), "{text}");
        }
        // An excluded listed package refuses on the
        // maintained bound too: it would never queue.
        let cfg = load_config_text(
            "targets:\n  - leap-16.0\nexclusions:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        )
        .unwrap();
        assert!(cfg.validate_targets(true).is_err());
    }

    #[test]
    fn validate_targets_allows_several_targets_in_testing() {
        // Factory beside Leap, and two Leap releases, run
        // together in testing mode with the bounded scope.
        for text in [
            "targets:\n  - factory\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
            "targets:\n  - leap-15.6\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets, "{text}");
            // Any Leap target keeps the whole run in testing.
            assert!(cfg.validate_targets(false).is_err(), "{text}");
        }
        // A duplicated target sweeps the same work twice.
        let cfg = load_config_text("targets:\n  - factory\n  - factory\n").unwrap();
        let err = cfg.validate_targets(true).unwrap_err();
        assert!(err.contains("listed twice"), "{err}");
        let cfg = load_config_text(
            "targets:\n  - leap-16.0\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        )
        .unwrap();
        assert!(cfg.validate_targets(true).is_err());
    }

    #[test]
    fn unknown_key_rejected() {
        assert!(load_config_text("bogus_key: 1\n").is_err());
    }

    #[test]
    fn packages_must_be_a_list() {
        assert!(load_config_text("packages: foo\n").is_err());
    }

    #[test]
    fn packages_dot_segment_rejected() {
        // A dot segment would reach the collectors verbatim and
        // request a different resource than the one named.
        assert!(load_config_text("packages:\n  - .\n").is_err());
        assert!(load_config_text("packages:\n  - ..\n").is_err());
        // A qualified repository entry loads: the review queue
        // matches it against full repositories.
        let cfg = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
        assert_eq!(cfg.packages, vec!["devel:foo/foo"]);
        // Malformed qualified forms are rejected, not passed through.
        assert!(load_config_text("packages:\n  - /foo\n").is_err());
        assert!(load_config_text("packages:\n  - foo/\n").is_err());
        // A nested path loads: it names a repository in a nested
        // group, like the two-segment form.
        let cfg = load_config_text("packages:\n  - a/b/c\n").unwrap();
        assert_eq!(cfg.packages, vec!["a/b/c"]);
        // A project-shaped bare entry is neither a bare package
        // name nor a qualified repository: it matches nothing
        // watched() or watched_repository() reads, so it fails
        // the load instead of silently watching nothing. Quoted,
        // so the entry reaches the packages judge itself.
        let err = load_config_text("packages:\n  - \"devel:foo\"\n").unwrap_err();
        assert!(err.to_string().contains("packages"), "{err}");
        // A punctuation-only bare entry names no package either.
        assert!(load_config_text("packages:\n  - ---\n").is_err());
        assert!(load_config_text("packages:\n  - ...\n").is_err());
        // The qualified leaf is a package/repository name, never
        // a project-shaped one: a colon-bearing project segment
        // loads, a colon-bearing leaf (or a punctuation-only
        // segment anywhere) names nothing the watch reads.
        assert!(load_config_text("packages:\n  - devel:foo/devel:bar\n").is_err());
        assert!(load_config_text("packages:\n  - group/sub/devel:bar\n").is_err());
        assert!(load_config_text("packages:\n  - devel:foo/---\n").is_err());
        assert!(load_config_text("packages:\n  - ---/foo\n").is_err());
        assert!(load_config_text("packages:\n  - group/---/foo\n").is_err());
        assert!(load_config_text("packages:\n  - devel:foo:bar/foo\n").is_ok());
        assert!(load_config_text("packages:\n  - group/subgroup/project\n").is_ok());
    }

    #[test]
    fn concurrency_must_be_positive_int() {
        assert!(load_config_text("concurrency: 0\n").is_err());
        assert!(load_config_text("concurrency: -1\n").is_err());
        assert!(load_config_text("concurrency: three\n").is_err());
        assert!(load_config_text("concurrency: true\n").is_err());
        // A leading `+` fails the config-integer check (Rust's parser would
        // accept it; the subset rejects it).
        assert!(load_config_text("concurrency: +3\n").is_err());
    }

    #[test]
    fn testing_key_defaults_off_and_loads() {
        let cfg = load_config_text("").unwrap();
        assert!(!cfg.testing);
        let cfg = load_config_text("testing: true\n").unwrap();
        assert!(cfg.testing);
        let cfg = load_config_text("testing: false\n").unwrap();
        assert!(!cfg.testing);
    }

    #[test]
    fn testing_graduate_after_defaults_unset_and_loads() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.testing_graduate_after, None);
        let cfg = load_config_text("testing_graduate_after: 3\n").unwrap();
        assert_eq!(cfg.testing_graduate_after, Some(3));
        // 0 counts as unset, like the observer caps.
        let cfg = load_config_text("testing_graduate_after: 0\n").unwrap();
        assert_eq!(cfg.testing_graduate_after, None);
        assert!(load_config_text("testing_graduate_after: -1\n").is_err());
        assert!(load_config_text("testing_graduate_after: three\n").is_err());
        // Above u32::MAX refuses the load instead of wrapping
        // through the `as u32` cast (cf. review_action_caps).
        let cfg = load_config_text("testing_graduate_after: 4294967295\n").unwrap();
        assert_eq!(cfg.testing_graduate_after, Some(u32::MAX));
        assert!(load_config_text("testing_graduate_after: 4294967296\n").is_err());
    }

    #[test]
    fn daily_sr_cap_must_be_non_negative_int() {
        assert!(load_config_text("daily_sr_cap: -1\n").is_err());
        let cfg = load_config_text("daily_sr_cap: 0\n").unwrap();
        assert_eq!(cfg.daily_sr_cap, None);
    }

    #[test]
    fn daily_sr_cap_zero_is_unlimited() {
        // 0 means unlimited (None), like the observer caps; absent
        // means the default 10; a positive value is the cap.
        assert_eq!(
            load_config_text("daily_sr_cap: 0\n").unwrap().daily_sr_cap,
            None
        );
        assert_eq!(load_config_text("").unwrap().daily_sr_cap, Some(10));
        assert_eq!(
            load_config_text("daily_sr_cap: 20\n").unwrap().daily_sr_cap,
            Some(20)
        );
    }

    #[test]
    fn batch_min_size_defaults_to_eight_and_validates() {
        assert_eq!(load_config_text("").unwrap().batch_min_size, 8);
        assert_eq!(Config::default().batch_min_size, 8);
        assert_eq!(
            load_config_text("batch_min_size: 8\n")
                .unwrap()
                .batch_min_size,
            8
        );
        assert_eq!(
            load_config_text("batch_min_size: 0\n")
                .unwrap()
                .batch_min_size,
            0
        );
        assert!(load_config_text("batch_min_size: 1\n").is_err());
        assert!(load_config_text("batch_min_size: -1\n").is_err());
        assert!(load_config_text("batch_min_size: many\n").is_err());
    }

    #[test]
    fn review_action_caps_zero_is_unlimited() {
        // An explicit 0 means unlimited for that cap; the caps
        // left absent keep their defaults.
        let cfg =
            load_config_text("max_review_actions_per_run: 0\nmax_comment_actions_per_day: 0\n")
                .unwrap();
        assert_eq!(cfg.max_review_actions_per_run, None);
        assert_eq!(cfg.max_comment_actions_per_day, None);
        assert_eq!(
            cfg.max_review_actions_per_day,
            Some(DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY)
        );
    }

    #[test]
    fn review_action_caps_default_to_current_constants() {
        // The totals, per-kind caps and canary size default to
        // the constants the budget used before config carried
        // them.
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.max_review_actions_per_run, Some(25));
        assert_eq!(cfg.max_review_actions_per_day, Some(100));
        assert_eq!(cfg.max_comment_actions_per_run, Some(15));
        assert_eq!(cfg.max_comment_actions_per_day, Some(60));
        assert_eq!(cfg.max_request_changes_actions_per_run, Some(10));
        assert_eq!(cfg.max_request_changes_actions_per_day, Some(40));
        assert_eq!(cfg.max_follow_up_actions_per_run, Some(5));
        assert_eq!(cfg.max_follow_up_actions_per_day, Some(20));
        assert_eq!(cfg.max_accept_actions_per_run, Some(15));
        assert_eq!(cfg.max_accept_actions_per_day, Some(60));
        assert_eq!(cfg.review_canary_size, 3);
    }

    #[test]
    fn review_action_caps_parse() {
        let cfg = load_config_text(
            "max_review_actions_per_run: 1\nmax_review_actions_per_day: 2\nmax_comment_actions_per_run: 3\nmax_comment_actions_per_day: 4\nmax_request_changes_actions_per_run: 5\nmax_request_changes_actions_per_day: 6\nmax_follow_up_actions_per_run: 7\nmax_follow_up_actions_per_day: 8\nmax_accept_actions_per_run: 9\nmax_accept_actions_per_day: 10\nreview_canary_size: 11\n",
        )
        .unwrap();
        assert_eq!(cfg.max_review_actions_per_run, Some(1));
        assert_eq!(cfg.max_review_actions_per_day, Some(2));
        assert_eq!(cfg.max_comment_actions_per_run, Some(3));
        assert_eq!(cfg.max_comment_actions_per_day, Some(4));
        assert_eq!(cfg.max_request_changes_actions_per_run, Some(5));
        assert_eq!(cfg.max_request_changes_actions_per_day, Some(6));
        assert_eq!(cfg.max_follow_up_actions_per_run, Some(7));
        assert_eq!(cfg.max_follow_up_actions_per_day, Some(8));
        assert_eq!(cfg.max_accept_actions_per_run, Some(9));
        assert_eq!(cfg.max_accept_actions_per_day, Some(10));
        assert_eq!(cfg.review_canary_size, 11);
    }

    #[test]
    fn review_action_caps_must_be_non_negative_int() {
        // Mirror `daily_sr_cap_must_be_non_negative_int`: a
        // negative value refuses the run, zero loads.
        for key in [
            "max_review_actions_per_run",
            "max_review_actions_per_day",
            "max_comment_actions_per_run",
            "max_comment_actions_per_day",
            "max_request_changes_actions_per_run",
            "max_request_changes_actions_per_day",
            "max_follow_up_actions_per_run",
            "max_follow_up_actions_per_day",
            "review_canary_size",
        ] {
            assert!(
                load_config_text(&format!("{key}: -1\n")).is_err(),
                "{key} must reject -1"
            );
            assert!(
                load_config_text(&format!("{key}: 0\n")).is_ok(),
                "{key} must accept 0"
            );
        }
    }

    #[test]
    fn review_action_caps_overflow_rejected() {
        // Above u32::MAX refuses the load instead of wrapping
        // through the `as u32` cast; u32::MAX itself loads.
        for key in [
            "max_review_actions_per_run",
            "max_review_actions_per_day",
            "max_comment_actions_per_run",
            "max_comment_actions_per_day",
            "max_request_changes_actions_per_run",
            "max_request_changes_actions_per_day",
            "max_follow_up_actions_per_run",
            "max_follow_up_actions_per_day",
            "review_canary_size",
        ] {
            assert!(
                load_config_text(&format!("{key}: 4294967296\n")).is_err(),
                "{key} must reject 4294967296"
            );
        }
        let cfg = load_config_text("max_review_actions_per_run: 4294967295\n").unwrap();
        assert_eq!(cfg.max_review_actions_per_run, Some(u32::MAX));
    }

    #[test]
    fn config_int_upper_bounds_rejected() {
        // The upper bound is load-bearing: callers cast the result
        // to u32, so a value above it would wrap silently (`as`
        // truncates) instead of failing the load. The lower bounds
        // are pinned by `concurrency_must_be_positive_int` and
        // `daily_sr_cap_must_be_non_negative_int` above.
        assert!(load_config_text("concurrency: 4294967296\n").is_err());
        assert!(load_config_text("daily_sr_cap: 4294967296\n").is_err());
        assert!(load_config_text("cleanup_interval_hours: 4294967296\n").is_err());
        assert!(load_config_text("cleanup_usage_items_threshold: 4294967296\n").is_err());
        // At the bound is fine.
        let cfg = load_config_text("concurrency: 4294967295\n").unwrap();
        assert_eq!(cfg.concurrency, u32::MAX);
    }

    #[test]
    fn handoff_max_respawns_defaults_to_one_respawn() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.handoff_max_respawns, 1);
        let cfg = load_config_text("handoff_max_respawns: 0\n").unwrap();
        assert_eq!(cfg.handoff_max_respawns, 0);
        let cfg = load_config_text("handoff_max_respawns: 3\n").unwrap();
        assert_eq!(cfg.handoff_max_respawns, 3);
        assert!(load_config_text("handoff_max_respawns: -1\n").is_err());
        assert!(load_config_text("handoff_max_respawns: 4294967296\n").is_err());
    }

    #[test]
    fn llm_outage_packages_defaults_to_three_packages() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.llm_outage_packages, 3);
        let cfg = load_config_text("llm_outage_packages: 1\n").unwrap();
        assert_eq!(cfg.llm_outage_packages, 1);
        let cfg = load_config_text("llm_outage_packages: 5\n").unwrap();
        assert_eq!(cfg.llm_outage_packages, 5);
        assert!(load_config_text("llm_outage_packages: 0\n").is_err());
        assert!(load_config_text("llm_outage_packages: 4294967296\n").is_err());
    }

    #[test]
    fn kill_switch_must_be_bool() {
        assert!(load_config_text("kill_switch: yes\n").is_err());
    }

    #[test]
    fn ui_bind_and_port_default_to_loopback() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.ui_bind, "127.0.0.1");
        assert_eq!(cfg.ui_port, 8080);
        let cfg = Config::default();
        assert_eq!(cfg.ui_bind, "127.0.0.1");
        assert_eq!(cfg.ui_port, 8080);
    }

    #[test]
    fn ui_bind_and_port_parse() {
        let cfg = load_config_text("ui_bind: 0.0.0.0\nui_port: 9000\n").unwrap();
        assert_eq!(cfg.ui_bind, "0.0.0.0");
        assert_eq!(cfg.ui_port, 9000);
        let cfg = load_config_text("ui_bind: ::1\n").unwrap();
        assert_eq!(cfg.ui_bind, "::1");
    }

    #[test]
    fn legacy_ui_keys_are_deprecated_and_ignored() {
        let cfg = load_config_text("").unwrap();
        assert!(cfg.deprecated_ui_keys.is_empty());
        assert_eq!(cfg.legacy_ui_warning(), None);

        // The exact upgrade shape from the split review: the
        // legacy dashboard port equals the daemon API default. The
        // legacy key is accepted for migration, but it does not
        // describe a second daemon listener.
        let cfg = load_config_text("ui_port: 8081\n").unwrap();
        assert_eq!(cfg.ui_port, 8081);
        assert_eq!(cfg.api_bind, "127.0.0.1");
        assert_eq!(cfg.api_port, 8081);
        assert_eq!(cfg.deprecated_ui_keys, ["ui_port"]);
        let warning = cfg.legacy_ui_warning().unwrap();
        assert!(warning.contains("ui_port: 8081"), "{warning}");
        assert!(warning.contains("deprecated and ignored"), "{warning}");
        assert!(warning.contains("freshcrab-ui"), "{warning}");
        assert!(warning.contains("--bind/--port"), "{warning}");

        // The live shape: an off-loopback dashboard bind from
        // before the split keeps loading and warns once.
        let cfg = load_config_text("ui_bind: 0.0.0.0\n").unwrap();
        assert_eq!(cfg.deprecated_ui_keys, ["ui_bind"]);
        assert!(cfg.legacy_ui_warning().is_some());

        // Presence matters, not whether the values differ from
        // the defaults: an explicit legacy pair still warns.
        let cfg = load_config_text("ui_bind: 127.0.0.1\nui_port: 8080\n").unwrap();
        assert_eq!(cfg.deprecated_ui_keys, ["ui_bind", "ui_port"]);
        let warning = cfg.legacy_ui_warning().unwrap();
        assert!(warning.contains("ui_bind: 127.0.0.1"), "{warning}");
        assert!(warning.contains("ui_port: 8080"), "{warning}");
    }

    #[test]
    fn ui_base_url_defaults_to_no_ui_line() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.ui_base_url, None);
        let cfg = Config::default();
        assert_eq!(cfg.ui_base_url, None);
    }

    #[test]
    fn ui_base_url_parses_and_strips_trailing_slash() {
        let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example\n").unwrap();
        assert_eq!(
            cfg.ui_base_url.as_deref(),
            Some("https://freshcrab.lab.example")
        );
        let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example/\n").unwrap();
        assert_eq!(
            cfg.ui_base_url.as_deref(),
            Some("https://freshcrab.lab.example")
        );
        // A repeated trailing slash strips too:
        // one strip_suffix left "https://host/", which rendered
        // the link with a double slash.
        let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example//\n").unwrap();
        assert_eq!(
            cfg.ui_base_url.as_deref(),
            Some("https://freshcrab.lab.example")
        );
        let cfg = load_config_text("ui_base_url: http://host:8080\n").unwrap();
        assert_eq!(cfg.ui_base_url.as_deref(), Some("http://host:8080"));
        // The scheme check is case-insensitive: an
        // uppercase scheme is a usable base, stored as written.
        let cfg = load_config_text("ui_base_url: HTTPS://freshcrab.lab.example\n").unwrap();
        assert_eq!(
            cfg.ui_base_url.as_deref(),
            Some("HTTPS://freshcrab.lab.example")
        );
        // Empty is unset, like an absent key.
        let cfg = load_config_text("ui_base_url: ''\n").unwrap();
        assert_eq!(cfg.ui_base_url, None);
    }

    #[test]
    fn ui_base_url_rejects_non_http_and_embedded_junk() {
        assert!(load_config_text("ui_base_url: ftp://host.example\n").is_err());
        assert!(load_config_text("ui_base_url: host.example\n").is_err());
        assert!(load_config_text("ui_base_url: https://\n").is_err());
        // An empty authority is no host at all:
        // `https:///evil` would link a path, not a host.
        assert!(load_config_text("ui_base_url: https:///evil\n").is_err());
        assert!(load_config_text("ui_base_url: http:///evil\n").is_err());
        assert!(load_config_text("ui_base_url: HTTPS://\n").is_err());
        assert!(load_config_text("ui_base_url: 'https://host.example/a b'\n").is_err());
        assert!(load_config_text("ui_base_url: 'https://host.example/?x=1'\n").is_err());
        assert!(load_config_text("ui_base_url: 'https://host.example/#frag'\n").is_err());
        // Userinfo and quote/angle characters are rejected to match
        // `is_http_base`: a `user@` authority
        // names a host it only pretends to, and `"<`>` would break
        // (or inject lines into) the link line.
        assert!(load_config_text("ui_base_url: https://user@host.example\n").is_err());
        assert!(load_config_text("ui_base_url: https://user:pass@host.example\n").is_err());
        // A password-only userinfo has an empty username: only
        // the raw at-sign check rejects it.
        assert!(load_config_text("ui_base_url: https://:pass@host.example\n").is_err());
        // The validation error never echoes the credential.
        let err = load_config_text("ui_base_url: SECRETmarker1234567890\n").unwrap_err();
        assert!(
            !err.to_string().contains("SECRETmarker1234567890"),
            "got: {err}"
        );
        let err = load_config_text("ui_base_url: https://user:SECRET@host.example\n")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRET"), "{err}");
        let err = load_config_text("jira_base_url: https://user:SECRET@host.example\n")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRET"), "{err}");
        let err = load_config_text("forges:\n  - github:http://user:SECRET@host.example\n")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRET"), "{err}");
        // Malformed lines never echo the whole line or item:
        // the syntax pre-pass redacts like the validators.
        // Every validator that echoes a value is in the matrix:
        // a credential-shaped spelling in any field errors
        // without the credential reaching the message.
        for text in [
            "ui_base_url:https://user:SECRET@host.example\n",
            "SECRETTOKEN\n",
            "packages:\n  - user:SECRET@host.example\n",
            "bad key SECRET: value\n",
            "package_overrides:\n  vim: SECRET\n",
            "home_project: https://user:SECRET@host.example\n",
            // Unknown keys, every section and nesting level.
            // A token-shaped key without URL punctuation (plain
            // alphanumeric/underscore) must not echo either.
            "SECRET_token_1234567890abcdef: 1\n",
            "observer:\n  SECRET_token_1234567890abcdef: 1\n",
            "planner:\n  SECRET_token_1234567890abcdef: 1\n",
            "agent:\n  SECRET_token_1234567890abcdef: 1\n",
            "package_overrides:\n  foo:\n    SECRET_token_1234567890abcdef: 1\n",
            "package_overrides:\n  foo:\n    track:\n      SECRET_token_1234567890abcdef: 1\n",
            "user@SECRET.example: 1\n",
            "observer:\n  user@SECRET.example: 1\n",
            "planner:\n  user@SECRET.example: 1\n",
            "agent:\n  user@SECRET.example: 1\n",
            "package_overrides:\n  foo:\n    user@SECRET.example: 1\n",
            "package_overrides:\n  foo:\n    track:\n      user@SECRET.example: 1\n",
            // Duplicate keys, pre-pass.
            "user@SECRET.example: 1\nuser@SECRET.example: 2\n",
            "package_overrides:\n  user@SECRET.example:\n    pin: 1\n  user@SECRET.example:\n    pin: 2\n",
            // Targets.
            "targets:\n  - 'https://user:SECRET@host.example'\n",
            // jira_search: every rejection branch.
            "jira_search: 'x\\SECRET'\n",
            "jira_search: 'SECRET)'\n",
            "jira_search: '(SECRET'\n",
            "jira_search: \"'SECRET\"\n",
            // Assignees.
            "bugzilla_assignees:\n  - 'user:SECRET@host@evil.example'\n",
            "jira_assignees:\n  - 'user@SECRET.example'\n",
            "redmine_assignees:\n  - 'user:SECRET@host.example'\n",
            // Observer price and model.
            "observer:\n  prices:\n    - 'https://user:SECRET@host.example'\n",
            "observer:\n  prices:\n    - 'user:SECRET=1:2'\n",
            "observer:\n  prices:\n    - 'model=SECRET'\n",
            "observer:\n  prices:\n    - 'user@SECRET.example=1:2'\n    - 'user@SECRET.example=1:2'\n",
            "observer:\n  action_unit_model: 'user:SECRET'\n",
            "observer:\n  action_unit_model: 'user@SECRET.example'\n  action_unit_estimate_input_tokens: 1\n",
            // Agent backend, agent, model, grader_prefix.
            "agent:\n  backend: 'https://user:SECRET@host.example'\n",
            "agent:\n  agent: 'a SECRET'\n",
            "agent:\n  model: 'user:SECRET'\n",
            "agent:\n  model: 'user@SECRET.example'\n",
            "agent:\n  backend: external\n  grader_prefix: 'user:SECRET'\n",
            // tag_regex pattern and the regex error behind it.
            "package_overrides:\n  foo:\n    track:\n      tag_regex: '(SECRET'\n",
            "package_overrides:\n  foo:\n    track:\n      tag_regex: 'token:SECRET('\n",
            // A YAML parse failure past the pre-pass.
            "packages:\n  - \"SECRET\n",
        ] {
            let err = load_config_text(text).unwrap_err().to_string();
            assert!(!err.contains("SECRET"), "{text:?} -> {err}");
        }
        // The priority handle is operator text too.
        let err = set_priority_override(
            std::path::Path::new("unused"),
            "a SECRET",
            Priority::Security,
        )
        .unwrap_err()
        .to_string();
        assert!(!err.contains("SECRET"), "{err}");
        // An empty userinfo is normalized away by the parser:
        // `https://@host` keeps the `@` in the stored spelling.
        assert!(load_config_text("ui_base_url: https://@host.example\n").is_err());
        // A backslash before `@` in the raw authority is a path
        // separator to the parser, not part of the host.
        assert!(load_config_text("ui_base_url: https://host.example\\@evil.example\n").is_err());
        // A backslash anywhere is rejected, not only before `@`:
        // in the path, and trailing after the host.
        assert!(load_config_text("ui_base_url: https://host.example/a\\b\n").is_err());
        assert!(load_config_text("ui_base_url: https://host.example\\\n").is_err());
        assert!(load_config_text("ui_base_url: https://host.example/<x>\n").is_err());
        assert!(load_config_text("ui_base_url: 'https://host.example/\"q\"'\n").is_err());
        // A non-numeric port is not a host: the `url` crate
        // rejects it; a hand split would accept it.
        assert!(load_config_text("ui_base_url: https://host.example:abc\n").is_err());
        // An empty host with a port: the raw authority is
        // non-empty, so only the parse rejects it.
        assert!(load_config_text("ui_base_url: https://:8080\n").is_err());
        // A `://` in the path is not a scheme delimiter: the
        // retained raw prefix check rejects it before the
        // authority split ever runs.
        assert!(load_config_text("ui_base_url: https:example.org/path://other\n").is_err());
    }

    #[test]
    fn ui_base_url_accepts_at_in_path() {
        // The `@` check is scoped to the authority only: a path
        // segment may carry `@`. A future
        // over-broadening to `base.contains('@')` must fail here.
        let cfg = load_config_text("ui_base_url: https://host.example/@user\n").unwrap();
        assert_eq!(
            cfg.ui_base_url.as_deref(),
            Some("https://host.example/@user")
        );
    }

    #[test]
    fn api_bind_and_port_default_and_parse() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.api_bind, "127.0.0.1");
        assert_eq!(cfg.api_port, 8081);
        let cfg = load_config_text("api_bind: 0.0.0.0\napi_port: 9001\n").unwrap();
        assert_eq!(cfg.api_bind, "0.0.0.0");
        assert_eq!(cfg.api_port, 9001);
        // api_port: 0 disables the API listener (headless).
        let cfg = load_config_text("api_port: 0\n").unwrap();
        assert_eq!(cfg.api_port, 0);
        assert!(load_config_text("api_bind: localhost\n").is_err());
        assert!(load_config_text("api_port: 65536\n").is_err());
    }

    #[test]
    fn ui_bind_rejects_hostnames_and_port_bounds() {
        assert!(load_config_text("ui_bind: localhost\n").is_err());
        assert!(load_config_text("ui_bind: 999.1.1.1\n").is_err());
        assert!(load_config_text("ui_port: 0\n").is_err());
        assert!(load_config_text("ui_port: 65536\n").is_err());
        assert!(load_config_text("ui_port: notaport\n").is_err());
    }

    #[test]
    fn review_stages_default_off() {
        let cfg = load_config_text("").unwrap();
        assert!(!cfg.review_comment_stage);
        assert!(!cfg.review_request_changes_stage);
        assert!(!cfg.review_accept_stage);
        assert!(!cfg.review_follow_up_stage);
        let cfg = load_config_text(
            "review_comment_stage: true\nreview_request_changes_stage: true\nreview_accept_stage: true\nreview_follow_up_stage: true\n",
        )
        .unwrap();
        assert!(cfg.review_comment_stage);
        assert!(cfg.review_request_changes_stage);
        assert!(cfg.review_accept_stage);
        assert!(cfg.review_follow_up_stage);
        assert!(load_config_text("review_comment_stage: yes\n").is_err());
    }

    #[test]
    fn downgrade_overrides_parse_and_validate() {
        // Credential-shaped operator text in the new config
        // surfaces redacts in diagnostics, never echoes raw.
        for text in [
            "downgrade_overrides:\n  - bogus https://user:secretpass@example.com/x\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - https://user:secretpass@example.com/x.bin\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - https://user:secretpass@example.com/libfoo.so.1\n",
        ] {
            let err = load_config_text(text).unwrap_err();
            assert!(!err.to_string().contains("secretpass"), "{err}");
        }
        let cfg = load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad upstream release\n  - bar@devel:languages:python 1:1.0-<CI_CNT>.<B_CNT> over 2:9.9-0 by ondrej -- coordinated epoch removal\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides.len(), 2);
        assert_eq!(cfg.downgrade_overrides[0].package, "foo");
        assert_eq!(
            cfg.downgrade_overrides[0].target_project,
            "openSUSE:Factory"
        );
        assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-0");
        assert_eq!(cfg.downgrade_overrides[0].target_evr, "2.0-0");
        assert_eq!(cfg.downgrade_overrides[0].decided_by, "tom");
        assert_eq!(cfg.downgrade_overrides[0].reason, "bad upstream release");
        assert_eq!(
            cfg.downgrade_overrides[1].filed_evr,
            "1:1.0-<CI_CNT>.<B_CNT>"
        );
        // Absent/malformed releases and a zero epoch spell
        // the canonical printing; the epoch-bump sibling
        // (newer epoch, older version) records too.
        let cfg = load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0 over 2.0-0 by tom -- absent release\n  - bar@openSUSE:Factory 1.0-%(echo1) over 2.0-0 by tom -- malformed release\n  - baz@openSUSE:Factory 0:1.0-0 over 2.0-0 by tom -- zero epoch\n  - qux@openSUSE:Factory 1:1.0-0 over 2.0-0 by tom -- epoch bump, version back\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0");
        assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1.0-%(echo1)");
        assert_eq!(cfg.downgrade_overrides[2].filed_evr, "1.0-0");
        assert_eq!(cfg.downgrade_overrides[3].filed_evr, "1:1.0-0");
        let cfg = load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-%(echo-1) over 2.0-0 by tom -- dash macro\n  - bar@openSUSE:Factory 01:1.0-0 over 2:9.9-0 by tom -- leading zero epoch\n  - baz@openSUSE:Factory 1.0-? over 2.0-0 by tom -- ambiguous release\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-%(echo-1)");
        assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1:1.0-0");
        assert_eq!(cfg.downgrade_overrides[2].filed_evr, "1.0-?");
        // A literal all-`?` release escapes with one extra
        // `?`: `1.0-??` records a literal `Release: ?` and
        // `1.0-???` a literal `Release: ??`, never the
        // ambiguous spelling above.
        let cfg = load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-?? over 2.0-0 by tom -- literal qmark\n  - bar@openSUSE:Factory 1.0-??? over 2.0-0 by tom -- literal two qmarks\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-??");
        assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1.0-???");
        // An unquoted ` #` in the reason fails load instead
        // of truncating the audit record; quoted, the full
        // reason loads. A glued `#` is not a comment.
        assert!(load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad #1234 release\n",
        )
        .is_err());
        let cfg = load_config_text(
            "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad #1234 release\"\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].reason, "bad #1234 release");
        let cfg = load_config_text(
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad#1234 release\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].reason, "bad#1234 release");
        // A quoted entry with trailing text after the closing
        // quote truncates the same way: YAML reads the rest as
        // a comment. Both quote forms refuse; a hash inside
        // the quotes (above) and an escaped quote before it
        // load whole.
        for bad in [
            "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad\" #1234 release\n",
            "downgrade_overrides:\n  - 'foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad' #1234 release\n",
            "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad\" trailing\n",
        ] {
            assert!(load_config_text(bad).is_err(), "{bad}");
        }
        let cfg = load_config_text(
            "downgrade_overrides:\n  - 'foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- it''s bad #1234'\n",
        )
        .unwrap();
        assert_eq!(cfg.downgrade_overrides[0].reason, "it's bad #1234");
        // No audit record, no override: reason and decider are
        // required, and an entry naming no downgrade, a
        // malformed EVR, or the same downgrade twice fails
        // load instead of sitting armed or never applying.
        for bad in [
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 -- bad release\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory 2.0-0 over 1.0-0 by tom -- not a downgrade\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory 2.0-0 over 2.0-0 by tom -- equal\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory x/y over 2.0-0 by tom -- malformed\n",
            "downgrade_overrides:\n  - foo 1.0-0 over 2.0-0 by tom -- no target\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- one\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- duplicate\n",
            "downgrade_overrides: null\n",
            "downgrade_overrides: ~\n",
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by !!! -- bad decider\n",
            "downgrade_overrides:\n  - foo@.. 1.0-0 over 2.0-0 by tom -- bad target\n",
        ] {
            assert!(load_config_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let cfg =
            load_config_text("# a comment\n\npackages:\n  - foo # trailing comment\n").unwrap();
        assert_eq!(cfg.packages, vec!["foo"]);
    }

    #[test]
    fn tabs_rejected() {
        assert!(load_config_text("packages:\n\t- foo\n").is_err());
    }

    #[test]
    fn duplicate_key_rejected() {
        assert!(load_config_text("concurrency: 3\nconcurrency: 4\n").is_err());
    }

    #[test]
    fn exclusions_must_be_bare_package_or_single_component_names() {
        // A qualified or project-shaped exclusion is refused:
        // on the package and bug paths it matches nothing, so
        // it would silently never exclude there.
        for entry in [
            "foo/bar",
            "\"foo:bar\"",
            "devel:foo/foo",
            "''",
            "..",
            "---",
            "...",
            "+",
            "\"foo  bar\"",
            "\" foo\"",
            "\"foo \"",
            "\"--- ---\"",
            "KDE (Plasma",
            "KDE Plasma)",
            "KDE ((Plasma))",
        ] {
            let err = load_config_text(&format!("exclusions:\n  - {entry}\n")).unwrap_err();
            assert!(err.to_string().contains("exclusions"), "{entry}: {err}");
        }
        // A credential-shaped entry is refused without echoing
        // the credential into the load error, like every other
        // validator value echo.
        let err = load_config_text("exclusions:\n  - \"https://user:SECRET@host.example\"\n")
            .unwrap_err();
        assert!(!err.to_string().contains("SECRET"), "{err}");
        assert!(err.to_string().contains("https://host.example"), "{err}");
        let err = load_config_text("exclusions:\n  - \"label:SECRET\"\n").unwrap_err();
        assert!(!err.to_string().contains("SECRET"), "{err}");
        assert!(err.to_string().contains("<redacted>"), "{err}");
        let cfg = load_config_text("exclusions:\n  - gcc\n  - gcc-c++\n").unwrap();
        assert_eq!(cfg.exclusions, ["gcc", "gcc-c++"]);
        // A single bug component or product-only target may carry
        // spaces: the exclusion names it exactly and still
        // excludes the corresponding bugs.
        let cfg =
            load_config_text("exclusions:\n  - openSUSE Tumbleweed\n  - SUSE Studio\n").unwrap();
        assert_eq!(cfg.exclusions, ["openSUSE Tumbleweed", "SUSE Studio"]);
        assert!(!cfg.watched_bug("openSUSE Tumbleweed"));
        assert!(!cfg.watched_bug("Some Product/SUSE Studio"));
        assert!(cfg.watched_bug("Some Product/other"));
        // A parenthesised component word is a component name too.
        let cfg = load_config_text("exclusions:\n  - KDE Workspace (Plasma)\n").unwrap();
        assert!(!cfg.watched_bug("Some Product/KDE Workspace (Plasma)"));
        // The same bare-name judge reads the package overrides:
        // a project-shaped override or lockstep partner can
        // never name the bare package it would apply to.
        assert!(load_config_text("package_overrides:\n  \"foo:bar\":\n    pin: 1.0\n").is_err());
        assert!(
            load_config_text(
                "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: \"foo:bar\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn watched() {
        let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched("foo"));
        assert!(!cfg.watched("gcc"));

        let cfg = load_config_text("packages:\n  - foo\n  - bar\nexclusions:\n  - bar\n").unwrap();
        assert!(cfg.watched("foo"));
        assert!(!cfg.watched("bar"));
        assert!(!cfg.watched("baz"));

        // Exclusion beats the package list.
        let cfg = load_config_text("packages:\n  - gcc\nexclusions:\n  - gcc\n").unwrap();
        assert!(!cfg.watched("gcc"));
    }

    #[test]
    fn watched_repository() {
        // An empty watch list is the broad default: any
        // repository that names a package is in scope.
        let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched_repository("devel:foo/foo"));
        assert!(cfg.watched_repository("home:alice/foo"));
        assert!(!cfg.watched_repository("devel:gcc/gcc"));
        // A project-only target names no package.
        assert!(!cfg.watched_repository("openSUSE:Factory"));
        // A leading slash names no project, and an empty segment
        // names no package.
        assert!(!cfg.watched_repository("/foo"));
        assert!(!cfg.watched_repository("a/b/"));
        assert!(!cfg.watched_repository("a//b"));
        // A GitLab nested-group path names its project: the
        // package is the last segment, so the exclusions still
        // match on it.
        assert!(cfg.watched_repository("group/subgroup/project"));
        assert!(!cfg.watched_repository("group/subgroup/gcc"));

        // A non-empty watch list matches qualified repositories
        // only: the same basename in another project is out.
        let cfg = load_config_text("packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched_repository("devel:foo/foo"));
        assert!(!cfg.watched_repository("home:alice/foo"));
        assert!(!cfg.watched_repository("devel:bar/bar"));
        // A nested-group path matches only on its full path.
        assert!(!cfg.watched_repository("group/subgroup/project"));
        // A bare entry matches no repository.
        let cfg = load_config_text("packages:\n  - foo\n").unwrap();
        assert!(!cfg.watched_repository("devel:foo/foo"));
    }

    #[test]
    fn watched_bug_applies_exclusions_only() {
        // The package list never filters bugs: a bug target is a
        // `product/component`, never an OBS `project/package`, so
        // only the exclusions list applies, on the component name.
        let cfg =
            load_config_text("packages:\n  - openSUSE:Factory/somepkg\nexclusions:\n  - gcc\n")
                .unwrap();
        assert!(cfg.watched_bug("openSUSE Tumbleweed/foo"));
        assert!(!cfg.watched_bug("openSUSE Tumbleweed/gcc"));
        // A product-only target names the product as its last
        // segment; an empty target names nothing.
        assert!(cfg.watched_bug("openSUSE Tumbleweed"));
        assert!(!cfg.watched_bug(""));
    }

    #[test]
    fn watched_jira_project_admits_listed_keys_only() {
        // A Jira target is a bare project key, never an OBS
        // `project/package`: the package list cannot name it, so
        // only the configured `jira_projects` list admits it —
        // even with `packages:` non-empty, when the shared
        // repository check would drop every Jira issue.
        let cfg = load_config_text("packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\n")
            .unwrap();
        assert!(cfg.watched_jira_project("FACTORY"));
        assert!(!cfg.watched_jira_project("OTHER"));
        assert!(!cfg.watched_jira_project(""));
        // An empty list admits nothing: Jira is off unless keys
        // are configured, whatever the package list says.
        let cfg = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
        assert!(!cfg.watched_jira_project("FACTORY"));
    }

    #[test]
    fn admits_target_folds_gitea_case_only() {
        // GitHub/Gitea/GitLab identity folds case, admission
        // included; OBS project names stay exact, and a
        // folded exclusion still excludes on a folding forge.
        let cfg = load_config_text("packages:\n  - opensuse/foo\n").unwrap();
        assert!(cfg.admits_target(ForgeKind::Gitea, "openSUSE/foo"));
        assert!(cfg.admits_target(ForgeKind::GitHub, "openSUSE/foo"));
        assert!(!cfg.admits_target(ForgeKind::Obs, "openSUSE/foo"));
        let cfg = load_config_text("packages:\n  - group/sub/project\n").unwrap();
        assert!(cfg.admits_target(ForgeKind::GitLab, "Group/Sub/Project"));
        assert!(!cfg.admits_target(ForgeKind::Obs, "Group/Sub/Project"));
        let cfg = load_config_text("packages:\n  - openSUSE/foo\nexclusions:\n  - FOO\n").unwrap();
        assert!(!cfg.admits_target(ForgeKind::Gitea, "openSUSE/foo"));
        assert!(!cfg.admits_target(ForgeKind::GitHub, "openSUSE/foo"));
        // Broad default: a folded exclusion excludes on a
        // folding forge and stays exact on OBS.
        let cfg = load_config_text("exclusions:\n  - FOO\n").unwrap();
        assert!(!cfg.admits_target(ForgeKind::GitHub, "owner/foo"));
        assert!(!cfg.admits_target(ForgeKind::GitLab, "group/foo"));
        assert!(cfg.admits_target(ForgeKind::Obs, "devel:bar/foo"));
    }

    #[test]
    fn priority_override_folds_folding_forge_handles() {
        // A priority override spelled in another case names
        // the same GitHub/Gitea/GitLab item; OBS and bare
        // package handles stay exact. The load dedup and the
        // upsert read the same fold, so a case-variant entry
        // is one override, replaced in place.
        let cfg = load_config_text(
            "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n  - github:Owner/Repo#2:hotfix\n  - Vim:routine\n",
        )
        .unwrap();
        assert_eq!(
            cfg.priority_override("gitea:opensuse/foo#1"),
            Some(Priority::Security)
        );
        assert_eq!(
            cfg.priority_override("github:owner/repo#2"),
            Some(Priority::Hotfix)
        );
        assert_eq!(cfg.priority_override("vim"), None);
        let cfg = load_config_text(
            "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n  - gitea:opensuse/foo#1:routine\n",
        )
        .unwrap();
        assert_eq!(cfg.priority_overrides.len(), 1);
        assert_eq!(
            cfg.priority_override("gitea:OPENSUSE/FOO#1"),
            Some(Priority::Security)
        );
        let updated = upsert_priority_override(
            "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n",
            "gitea:opensuse/foo#1",
            Priority::Routine,
        );
        assert_eq!(
            updated,
            "priority_overrides:\n  - gitea:opensuse/foo#1:routine\n"
        );
    }

    #[test]
    fn prepared_priority_overrides_first_wins_and_folds() {
        let cfg = Config {
            priority_overrides: vec![
                PriorityOverride {
                    handle: "gitea:OpenSUSE/Foo#1".to_string(),
                    priority: Priority::Security,
                },
                PriorityOverride {
                    handle: "gitea:opensuse/foo#1".to_string(),
                    priority: Priority::Routine,
                },
                PriorityOverride {
                    handle: "obs:42".to_string(),
                    priority: Priority::Hotfix,
                },
            ],
            ..Default::default()
        };
        let prepared = cfg.prepare_priority_overrides();
        // First configured override for an identity wins; a
        // folding-forge handle in another case names it; OBS
        // stays exact.
        assert_eq!(
            prepared.get("gitea:opensuse/FOO#1"),
            Some(Priority::Security)
        );
        assert_eq!(prepared.get("obs:42"), Some(Priority::Hotfix));
        // The forge prefix canonicalizes; the OBS id stays exact.
        assert_eq!(prepared.get("OBS:42"), Some(Priority::Hotfix));
        assert_eq!(prepared.get("obs:43"), None);
        assert_eq!(
            prepared.effective_with_override("other", Priority::Routine),
            (Priority::Routine, false)
        );
    }

    #[test]
    fn prepared_watch_scope_reads_packages_and_exclusions() {
        let cfg = load_config_text("packages:\n  - Owner/Repo\n  - bare\nexclusions:\n  - GCC\n")
            .unwrap();
        let github = cfg.prepare_scope(ForgeKind::GitHub);
        assert!(github.repository_in_scope("owner/repo", None));
        assert!(github.repository_in_scope("other/thing", Some("bare")));
        assert!(!github.repository_in_scope("owner/gcc", None));
        assert!(github.excludes_name("gcc"));
        let obs = cfg.prepare_scope(ForgeKind::Obs);
        assert!(!obs.repository_in_scope("owner/repo", None));
        assert!(obs.watched("bare"));
        assert!(!obs.excludes_name("gcc"));
    }

    #[test]
    fn admits_target_dispatches_per_forge() {
        // The one per-forge scope rule: Jira admits only its
        // configured keys, Bugwarden only the exclusions, every
        // other forge the shared watch scope — the poll scope and
        // the ingest filter both read this, so the dispatch is
        // pinned here, not in either half.
        let cfg = load_config_text(
            "packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\njira_projects:\n  - FACTORY\n",
        )
        .unwrap();
        assert!(cfg.admits_target(ForgeKind::Jira, "FACTORY"));
        assert!(!cfg.admits_target(ForgeKind::Jira, "OTHER"));
        assert!(!cfg.admits_target(ForgeKind::Jira, ""));
        assert!(cfg.admits_target(ForgeKind::Redmine, "openSUSE Factory"));
        assert!(!cfg.admits_target(ForgeKind::Redmine, "gcc"));
        assert!(!cfg.admits_target(ForgeKind::Redmine, ""));
        // The whole project name decides, never the last
        // segment: a project named with a slash is excluded
        // only by its full name.
        assert!(cfg.admits_target(ForgeKind::Redmine, "Foo/gcc"));
        assert!(cfg.admits_target(ForgeKind::Redmine, "Foo/"));
        assert!(cfg.admits_target(ForgeKind::Bugwarden, "openSUSE Tumbleweed/foo"));
        assert!(!cfg.admits_target(ForgeKind::Bugwarden, "openSUSE Tumbleweed/gcc"));
        assert!(cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
        assert!(!cfg.admits_target(ForgeKind::Obs, "home:alice/foo"));
        assert!(!cfg.admits_target(ForgeKind::GitHub, "owner/repo"));
        // The broad default: with no `packages:` list the shared
        // forges admit any repository that names a package.
        let cfg = load_config_text("exclusions:\n  - gcc\njira_projects:\n  - FACTORY\n").unwrap();
        assert!(cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
        assert!(!cfg.admits_target(ForgeKind::Obs, "devel:gcc/gcc"));
        assert!(cfg.admits_target(ForgeKind::Jira, "FACTORY"));
        assert!(!cfg.admits_target(ForgeKind::Jira, "OTHER"));
    }

    #[test]
    fn packages_accept_nested_paths() {
        // A nested GitLab path narrows the watch to one
        // repository, like a two-segment path: the broad default
        // watches it, so the load must too.
        let cfg = load_config_text("packages:\n  - group/subgroup/project\n").unwrap();
        assert!(cfg.watched_repository("group/subgroup/project"));
        assert!(!cfg.watched_repository("group/other/project"));
        // A four-segment path loads the same way.
        load_config_text("packages:\n  - a/b/c/d\n").unwrap();
        // An empty segment names no repository, so it still fails
        // at load, as before.
        assert!(load_config_text("packages:\n  - group//project\n").is_err());
        assert!(load_config_text("packages:\n  - group/project/\n").is_err());
        assert!(load_config_text("packages:\n  - /group/project\n").is_err());
        // A dot segment still fails at load.
        assert!(load_config_text("packages:\n  - group/./project\n").is_err());
        // The OBS forms are unchanged: a two-segment entry and a
        // bare name still load.
        load_config_text("packages:\n  - devel:foo/foo\n  - foo\n").unwrap();
    }

    #[test]
    fn forges_accept_a_second_github_or_gitlab_host() {
        // One host per entry, any number of entries: each host
        // polls with its own token, so a second host loads.
        let cfg = load_config_text("forges:\n  - github:github.com\n  - github:ghe.example.com\n")
            .unwrap();
        assert_eq!(cfg.forges.len(), 2);
        load_config_text("forges:\n  - gitlab:gitlab.com\n  - gitlab:gitlab.example.com\n")
            .unwrap();
        // The same host under two spellings is one host, not two.
        let cfg = load_config_text("forges:\n  - github\n  - github:github.com\n").unwrap();
        assert_eq!(cfg.forges.len(), 2);
        // A trailing slash is the same spelling, not a second host.
        load_config_text("forges:\n  - github\n  - github:github.com/\n").unwrap();
        // Case and the cloud API host are the same host too.
        load_config_text("forges:\n  - github:GitHub.COM\n  - github:api.github.com\n").unwrap();
        // An `http://` label is rejected with its own message, not
        // the colon message.
        let err = load_config_text("forges:\n  - github:http://ghe.example.com\n").unwrap_err();
        assert!(
            err.to_string().contains("http:// labels are not accepted"),
            "unexpected error: {err}"
        );
        // A respelled second host loads too: it is a second host,
        // not a second spelling of the first.
        load_config_text("forges:\n  - github:ghe.example.com/\n  - github:other.example.com\n")
            .unwrap();
        // One host per forge each is fine.
        load_config_text("forges:\n  - github:ghe.example.com\n  - gitlab:gitlab.example.com\n")
            .unwrap();
        // OBS and Gitea stay multi-instance.
        load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:other.example.com\n").unwrap();
    }

    #[test]
    fn forges_reject_userinfo_and_path_labels() {
        // A label is a bare host: a `user@` label would send the
        // bearer token to the host after the `@`, and a `/` or `\`
        // builds a path under a host the label only pretends to
        // name. The same rule covers every forge that takes an
        // instance label.
        for entry in [
            "github:api.github.com@evil.example",
            "gitlab:gitlab.example.com@evil.example",
            "obs:api.opensuse.org@evil.example",
            "github:ghe.example.com/evil",
            "github:ghe.example.com\\evil",
        ] {
            assert!(
                load_config_text(&format!("forges:\n  - {entry}\n")).is_err(),
                "{entry} must not load"
            );
        }
        // The normalizer's own tolerance stays: a trailing slash
        // and the API suffix spell the same host.
        load_config_text("forges:\n  - github:github.com//api/v3\n").unwrap();
    }

    #[test]
    fn repo_config_loads() {
        // The repo config.yaml lives next to the crate root; the test
        // runs with the crate root as the working directory.
        let cfg = load_config("config.yaml").unwrap();
        assert!(cfg.packages.is_empty());
        assert!(cfg.exclusions.iter().any(|i| i == "gcc"));
        assert!(cfg.exclusions.iter().any(|i| i == "qemu"));
        assert!(cfg.exclusions.iter().any(|i| i == "kernel"));
        assert_eq!(cfg.targets, vec![Target::Factory]);
        assert!(cfg.report_only);
        assert!(!cfg.kill_switch);
        // The shipped example carries the confirmed
        // initial search; the assignees stay empty — addresses are
        // deployment config, seeded with the operator account only.
        assert_eq!(cfg.bugzilla_search, "product:openSUSE Tumbleweed");
        assert!(cfg.bugzilla_assignees.is_empty());
    }

    #[test]
    fn forge_keys_default_off() {
        let cfg = load_config_text("").unwrap();
        assert!(cfg.forges.is_empty());
        assert_eq!(cfg.bugzilla_search, "");
        assert_eq!(cfg.bugzilla_assignees, Vec::<String>::new());
        assert_eq!(cfg.cleanup_interval_hours, 168);
        assert_eq!(cfg.cleanup_usage_items_threshold, 0);
        assert_eq!(cfg.cleanup_usage_bytes_threshold, 0);
    }

    #[test]
    fn forge_keys_parse() {
        let cfg = load_config_text(
            "forges:\n  - obs\n  - gitea\n  - bugwarden\n  - github\n  - gitlab\n  - jira\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n  - bob@example.com\ncleanup_interval_hours: 168\ncleanup_usage_items_threshold: 5000\ncleanup_usage_bytes_threshold: 104857600\n",
        )
        .unwrap();
        assert_eq!(
            cfg.forges,
            vec![
                ForgeEntry {
                    forge: "obs".to_string(),
                    instance: "obs".to_string(),
                },
                ForgeEntry {
                    forge: "gitea".to_string(),
                    instance: "gitea".to_string(),
                },
                ForgeEntry {
                    forge: "bugwarden".to_string(),
                    instance: "bugwarden".to_string(),
                },
                ForgeEntry {
                    forge: "github".to_string(),
                    instance: "github".to_string(),
                },
                ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "gitlab".to_string(),
                },
                ForgeEntry {
                    forge: "jira".to_string(),
                    instance: "jira".to_string(),
                },
            ]
        );
        assert_eq!(cfg.bugzilla_search, "product:openSUSE Tumbleweed");
        assert_eq!(
            cfg.bugzilla_assignees,
            vec![
                "alice@example.com".to_string(),
                "bob@example.com".to_string()
            ]
        );
        assert_eq!(cfg.cleanup_interval_hours, 168);
        assert_eq!(cfg.cleanup_usage_items_threshold, 5000);
        assert_eq!(cfg.cleanup_usage_bytes_threshold, 104857600);
    }

    #[test]
    fn forge_keys_rejected() {
        assert!(load_config_text("forges:\n  - bitbucket\n").is_err());
        assert!(load_config_text("forges: obs\n").is_err());
        assert!(load_config_text("bugzilla_search: 42\n").is_err());
        assert!(load_config_text("bugzilla_assignees: alice@example.com\n").is_err());
        assert!(load_config_text("bugzilla_assignees:\n  - not-an-email\n").is_err());
        assert!(load_config_text("cleanup_interval_hours: -1\n").is_err());
        assert!(load_config_text("cleanup_usage_items_threshold: -1\n").is_err());
        assert!(load_config_text("cleanup_usage_bytes_threshold: -1\n").is_err());
        assert!(load_config_text("cleanup_interval_hours: three\n").is_err());
    }

    #[test]
    fn bugzilla_assignees_trimmed_and_rejected() {
        // A padded entry is stored trimmed: the poll matches
        // `assigned_to` case-insensitively with no trim of its own.
        let cfg = load_config_text("bugzilla_assignees:\n  - ' alice@example.com '\n").unwrap();
        assert_eq!(
            cfg.bugzilla_assignees,
            vec!["alice@example.com".to_string()]
        );
        assert!(load_config_text("bugzilla_assignees:\n  - '@'\n").is_err());
        assert!(load_config_text("bugzilla_assignees:\n  - 'a@b@c'\n").is_err());
        assert!(load_config_text("bugzilla_assignees:\n  - 'a@@b'\n").is_err());
        assert!(load_config_text("bugzilla_assignees:\n  - '   '\n").is_err());
        assert!(load_config_text("bugzilla_assignees:\n  - alice\n").is_err());
    }

    #[test]
    fn jira_keys_default_off() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.jira_search, "");
        assert_eq!(cfg.jira_assignees, Vec::<String>::new());
        assert_eq!(cfg.jira_projects, Vec::<String>::new());
        assert_eq!(cfg.jira_base_url, "");
    }

    #[test]
    fn redmine_keys_default_off() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.redmine_assignees, Vec::<u64>::new());
        assert_eq!(cfg.redmine_base_url, "");
    }

    #[test]
    fn redmine_keys_parse() {
        let cfg = load_config_text(
            "forges:\n  - redmine\nredmine_assignees:\n  - '7'\n  - ' 9 '\n  - '7'\nredmine_base_url: https://progress.example.org/\n",
        )
        .unwrap();
        assert_eq!(
            cfg.forges,
            vec![ForgeEntry {
                forge: "redmine".to_string(),
                instance: "redmine".to_string(),
            }]
        );
        // Trimmed, parsed to ids, duplicates dropped first-seen.
        assert_eq!(cfg.redmine_assignees, vec![7, 9]);
        assert_eq!(cfg.redmine_base_url, "https://progress.example.org");
    }

    #[test]
    fn redmine_keys_rejected() {
        // A login or email can never match an assigned_to_id.
        assert!(load_config_text("redmine_assignees:\n  - alice\n").is_err());
        assert!(load_config_text("redmine_assignees:\n  - 'alice@example.com'\n").is_err());
        assert!(load_config_text("redmine_assignees:\n  - '0'\n").is_err());
        assert!(load_config_text("redmine_assignees:\n  - '-1'\n").is_err());
        assert!(load_config_text("redmine_assignees:\n  - '7.5'\n").is_err());
        // An unquoted integer is not a string list entry.
        assert!(load_config_text("redmine_assignees:\n  - 7\n").is_err());
        // The API key never travels over plain http, and the base
        // is a bare host so the issue-list path joins cleanly.
        assert!(load_config_text("redmine_base_url: http://progress.example.org\n").is_err());
        assert!(
            load_config_text("redmine_base_url: https://progress.example.org/redmine\n").is_err()
        );
        assert!(load_config_text("redmine_base_url: https://user@progress.example.org\n").is_err());
        // Redmine takes no instance label, like Jira.
        assert!(load_config_text("forges:\n  - redmine:progress.example.org\n").is_err());
        assert!(load_config_text("redmine_base_url: https://progress_example.org\n").is_err());
    }

    #[test]
    fn jira_keys_parse() {
        let cfg = load_config_text(
            "jira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\n  - 5b10ac8d82e05b22cc7d4ef5\njira_projects:\n  - FACTORY\n  - OBS42\njira_base_url: https://example.atlassian.net\n",
        )
        .unwrap();
        assert_eq!(cfg.jira_search, "issuetype = Bug");
        assert_eq!(
            cfg.jira_assignees,
            vec![
                "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0".to_string(),
                "5b10ac8d82e05b22cc7d4ef5".to_string()
            ]
        );
        assert_eq!(
            cfg.jira_projects,
            vec!["FACTORY".to_string(), "OBS42".to_string()]
        );
        assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
        // The built JQL shape is exact.
        assert_eq!(
            build_jira_jql(&cfg.jira_search, &cfg.jira_projects, &cfg.jira_assignees),
            "(issuetype = Bug) AND project IN (FACTORY, OBS42) AND statusCategory != Done AND assignee IN (\"557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\", \"5b10ac8d82e05b22cc7d4ef5\")"
        );
    }

    #[test]
    fn jira_assignees_trimmed_and_rejected() {
        // A padded entry is stored trimmed: the poll matches the
        // accountId exactly with no trim of its own.
        let cfg = load_config_text("jira_assignees:\n  - ' 5b10ac8d82e05b22cc7d4ef5 '\n").unwrap();
        assert_eq!(
            cfg.jira_assignees,
            vec!["5b10ac8d82e05b22cc7d4ef5".to_string()]
        );
        assert!(load_config_text("jira_assignees:\n  - ''\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - '   '\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - 'alice@example.com'\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - '5b10 ac8d'\n").is_err());
        // JQL metacharacters fail at load: a comma would split the
        // IN list, parens would break the containment, and a quote
        // or backslash would break out of the quoted literal.
        assert!(load_config_text("jira_assignees:\n  - 'a,b'\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - 'a(b)'\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - 'a)b'\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - 'a\"b'\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - \"a'b\"\n").is_err());
        assert!(load_config_text("jira_assignees:\n  - \"a\\\\b\"\n").is_err());
        // A colon stays allowed: accountIds carry one.
        let cfg = load_config_text("jira_assignees:\n  - 557058:f14b7e17\n").unwrap();
        assert_eq!(cfg.jira_assignees, vec!["557058:f14b7e17".to_string()]);
    }

    #[test]
    fn jira_assignees_are_quoted_in_built_jql() {
        // The builder quotes every assignee as a JQL string
        // literal, so even a value that bypasses load-time
        // validation cannot split the IN list or break out of it.
        assert_eq!(
            build_jira_jql("", &[], &["557058:f14b7e17".to_string()]),
            "statusCategory != Done AND assignee IN (\"557058:f14b7e17\")"
        );
        assert_eq!(
            build_jira_jql("", &[], &["a\"b\\c".to_string()]),
            "statusCategory != Done AND assignee IN (\"a\\\"b\\\\c\")"
        );
    }

    #[test]
    fn jql_quote_escapes_control_characters() {
        // A control character inside a quoted literal must be
        // escaped, not emitted raw: Jira rejects a raw newline (or
        // any other control character) inside a JQL string literal
        // at poll time. JQL's valid escapes are \t, \n, \r and
        // \uXXXX.
        assert_eq!(
            build_jira_jql("", &[], &["a\nb\tc\x01d".to_string()]),
            "statusCategory != Done AND assignee IN (\"a\\nb\\tc\\u0001d\")"
        );
    }

    #[test]
    fn jira_projects_rejected() {
        assert!(load_config_text("jira_projects:\n  - factory\n").is_err());
        assert!(load_config_text("jira_projects:\n  - 'FACTORY-1'\n").is_err());
        assert!(load_config_text("jira_projects:\n  - ''\n").is_err());
        assert!(load_config_text("jira_projects:\n  - 'FACTORY PROJ'\n").is_err());
        // A Jira Cloud key is at least two characters and starts
        // with an uppercase letter: digit-leading and single
        // characters can never match a real project.
        assert!(load_config_text("jira_projects:\n  - '42'\n").is_err());
        assert!(load_config_text("jira_projects:\n  - '4FACTORY'\n").is_err());
        assert!(load_config_text("jira_projects:\n  - 'A'\n").is_err());
    }

    #[test]
    fn jira_search_trimmed_to_empty() {
        // A whitespace-only base is empty, not configured: the
        // poll gates on is_empty(), so a blank base must not
        // count as one.
        let cfg = load_config_text("jira_search: '   '\n").unwrap();
        assert_eq!(cfg.jira_search, "");
        let cfg = load_config_text("jira_search: ' issuetype = Bug '\n").unwrap();
        assert_eq!(cfg.jira_search, "issuetype = Bug");
    }

    #[test]
    fn jira_search_rejects_unbalanced_parens() {
        // The builder wraps the base in parens: an unbalanced
        // paren would break out of that containment and widen the
        // query (X) OR (Y turns the appended clauses into one arm
        // of the OR), so it fails at load.
        assert!(load_config_text("jira_search: 'X) OR (Y'\n").is_err());
        assert!(load_config_text("jira_search: '(issuetype = Bug'\n").is_err());
        assert!(load_config_text("jira_search: 'issuetype = Bug)'\n").is_err());
        assert!(load_config_text("jira_search: '((a = 1)'\n").is_err());
        // Balanced parens stay fine, including inside a string
        // literal, where they are literal, not structure.
        let cfg = load_config_text("jira_search: '(a = 1) OR (b = 2)'\n").unwrap();
        assert_eq!(cfg.jira_search, "(a = 1) OR (b = 2)");
        let cfg = load_config_text("jira_search: 'summary ~ \"foo (\"'\n").unwrap();
        assert_eq!(cfg.jira_search, "summary ~ \"foo (\"");
        // An unterminated string literal fails at load too: the
        // built JQL would not parse at Jira.
        assert!(load_config_text("jira_search: 'summary ~ \"foo'\n").is_err());
        assert!(load_config_text("jira_search: \"summary ~ 'foo\"\n").is_err());
    }

    #[test]
    fn jira_search_rejects_backslash_outside_literal() {
        // JQL allows a backslash escape only inside a quoted
        // string: a backslash outside a literal — trailing, or
        // escaping a paren — fails at Jira poll time, so it fails
        // at load instead.
        assert!(load_config_text("jira_search: 'issuetype = Bug\\'\n").is_err());
        assert!(load_config_text("jira_search: 'a = b\\)'\n").is_err());
        assert!(load_config_text("jira_search: '\\'\n").is_err());
        // A backslash inside a string literal stays fine: it
        // escapes the next character there, including the quote
        // itself.
        let cfg = load_config_text("jira_search: 'summary ~ \"a\\nb\"'\n").unwrap();
        assert_eq!(cfg.jira_search, "summary ~ \"a\\nb\"");
        let cfg = load_config_text("jira_search: 'summary ~ \"foo\\\\\"'\n").unwrap();
        assert_eq!(cfg.jira_search, "summary ~ \"foo\\\\\"");
        let cfg = load_config_text("jira_search: 'summary ~ \"foo\\\"bar\"'\n").unwrap();
        assert_eq!(cfg.jira_search, "summary ~ \"foo\\\"bar\"");
    }

    #[test]
    fn jira_base_url_rejected() {
        assert!(load_config_text("jira_base_url: http://example.atlassian.net\n").is_err());
        assert!(load_config_text("jira_base_url: example.atlassian.net\n").is_err());
        assert!(load_config_text("jira_base_url: https://\n").is_err());
        assert!(load_config_text("jira_base_url: 'https://example.atlassian.net/a b'\n").is_err());
        // A path, query, or fragment after the host is not a bare
        // host: the search path is joined onto the stored value.
        assert!(load_config_text("jira_base_url: https://example.atlassian.net/jira\n").is_err());
        assert!(load_config_text("jira_base_url: 'https://example.atlassian.net?x=1'\n").is_err());
        // Userinfo, a port, a backslash, and %-encoding are not a bare host.
        assert!(
            load_config_text("jira_base_url: https://user:pass@example.atlassian.net\n").is_err()
        );
        assert!(load_config_text("jira_base_url: https://example.atlassian.net:8443\n").is_err());
        assert!(
            load_config_text("jira_base_url: 'https://example.atlassian.net\\jira'\n").is_err()
        );
        // A %-encoded host is not a bare host either.
        assert!(load_config_text("jira_base_url: https://example%2Ecom\n").is_err());
        // Whitespace inside the host is rejected too.
        assert!(load_config_text("jira_base_url: 'https://exa mple.atlassian.net'\n").is_err());
        // A trailing slash is stripped, not rejected.
        let cfg = load_config_text("jira_base_url: https://example.atlassian.net/\n").unwrap();
        assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
        // The scheme is case-insensitive; the stored scheme is
        // lowercase, the host kept as typed.
        let cfg = load_config_text("jira_base_url: HTTPS://example.atlassian.net\n").unwrap();
        assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
    }

    #[test]
    fn jira_built_jql_length_bound() {
        // At the bound exactly: the base fills what the fixed
        // clauses leave. One byte more fails at load. The framing
        // is the bytes around a one-byte base, so the arithmetic
        // holds whatever the clauses render as.
        let framing = build_jira_jql("x", &[], &[]).len() - 1;
        let at_bound = "x".repeat(MAX_JIRA_BUILT_JQL_BYTES - framing);
        assert!(load_config_text(&format!("jira_search: {at_bound}\n")).is_ok());
        let over_bound = "x".repeat(MAX_JIRA_BUILT_JQL_BYTES - framing + 1);
        assert!(load_config_text(&format!("jira_search: {over_bound}\n")).is_err());
        // The lists count toward the bound too.
        let many = "a".repeat(MAX_JIRA_BUILT_JQL_BYTES);
        assert!(load_config_text(&format!("jira_assignees:\n  - {many}\n")).is_err());
        // The bound counts bytes, not characters: a base of
        // two-byte characters whose character count is far under
        // the bound still fails once its bytes cross it.
        let multibyte_at = "\u{e9}".repeat((MAX_JIRA_BUILT_JQL_BYTES - framing) / 2);
        assert!(load_config_text(&format!("jira_search: {multibyte_at}\n")).is_ok());
        let multibyte_over = "\u{e9}".repeat((MAX_JIRA_BUILT_JQL_BYTES - framing) / 2 + 1);
        assert!(load_config_text(&format!("jira_search: {multibyte_over}\n")).is_err());
    }

    #[test]
    fn jira_built_jql_empty_inputs() {
        // Empty inputs build valid JQL: a clause with nothing to
        // select is omitted, not rendered as `()` or `IN ()`.
        assert_eq!(build_jira_jql("", &[], &[]), "statusCategory != Done");
        assert_eq!(
            build_jira_jql("", &["FACTORY".to_string()], &[]),
            "project IN (FACTORY) AND statusCategory != Done"
        );
        assert_eq!(
            build_jira_jql("", &[], &["5b10ac8d82e05b22cc7d4ef5".to_string()]),
            "statusCategory != Done AND assignee IN (\"5b10ac8d82e05b22cc7d4ef5\")"
        );
        assert_eq!(
            build_jira_jql("issuetype = Bug", &[], &[]),
            "(issuetype = Bug) AND statusCategory != Done"
        );
    }

    #[test]
    fn maintenance_gitea_host_loads_and_rejects_whitespace() {
        let config = load_config_text("maintenance_gitea_host: pool-gitea\n").unwrap();
        assert_eq!(config.maintenance_gitea_host, "pool-gitea");
        assert!(
            load_config_text("maintenance_gitea_host: ''\n")
                .unwrap()
                .maintenance_gitea_host
                .is_empty()
        );
        assert!(load_config_text("maintenance_gitea_host: 'has space'\n").is_err());
    }

    #[test]
    fn github_repos_validated() {
        // A padded entry is stored trimmed, and a duplicate is
        // dropped, first-seen wins: a doubled repo never
        // double-polls.
        let cfg = load_config_text(
            "github_repos:\n  - geckonia/freshcrab\n  - ' geckonia/geectl '\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        assert_eq!(
            cfg.github_repos,
            vec![
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string()
            ]
        );
        assert!(load_config_text("github_repos:\n  - just-a-name\n").is_err());
        assert!(load_config_text("github_repos:\n  - owner/repo?per_page=1\n").is_err());
        assert!(load_config_text("github_repos:\n  - ../repo\n").is_err());
        assert!(load_config_text("github_repos:\n  - owner/..\n").is_err());
        assert!(load_config_text("github_repos:\n  - owner/\n").is_err());
        assert!(load_config_text("github_repos:\n  - /repo\n").is_err());
        assert!(load_config_text("github_repos:\n  - a/b/c\n").is_err());
        assert!(load_config_text("github_repos:\n  - 'a b/c'\n").is_err());
        assert!(load_config_text("github_repos: geckonia/freshcrab\n").is_err());
    }

    #[test]
    fn github_repos_per_host() {
        // A second host reads its own suffixed list; the default
        // host still reads `github_repos`; a host with no list
        // polls nothing.
        let cfg = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n  - ' geckonia/geectl '\n  - geckonia/other\n",
        )
        .unwrap();
        assert_eq!(
            cfg.github_repos_for_host("github.com"),
            vec!["geckonia/freshcrab".to_string()]
        );
        // An unnormalized default-host spelling still reads
        // `github_repos`.
        assert_eq!(
            cfg.github_repos_for_host("https://GitHub.COM/"),
            vec!["geckonia/freshcrab".to_string()]
        );
        // One host spelled twice (case, trailing slash) is one
        // host, not a collision: the list loads and serves the
        // normalized host.
        let same_host = load_config_text(
            "forges:\n  - github:GHE.EXAMPLE.COM\n  - github:ghe.example.com/\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n",
        )
        .unwrap();
        assert_eq!(
            same_host.github_repos_for_host("ghe.example.com"),
            vec!["geckonia/other".to_string()]
        );
        // A padded entry is stored trimmed, and a duplicate is
        // dropped, first-seen wins — the same rule as the single
        // list.
        assert_eq!(
            cfg.github_repos_for_host("ghe.example.com"),
            vec!["geckonia/other".to_string(), "geckonia/geectl".to_string()]
        );
        // A repo listed for host A is never returned for host B.
        assert!(
            !cfg.github_repos_for_host("ghe.example.com")
                .iter()
                .any(|i| i == "geckonia/freshcrab")
        );
        // A host with no list polls nothing, even when the default
        // list is set: the default list never leaks to a second host.
        let cfg = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        assert!(cfg.github_repos_for_host("ghe.example.com").is_empty());
        // An Enterprise owner named like a github.com top-level
        // route is a real owner on that host: the route list
        // names github.com paths, not explicit repositories.
        let cfg = load_config_text(
            "forges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM:\n  - mobile/foo\n",
        )
        .unwrap();
        assert_eq!(
            cfg.github_repos_for_host("ghe.example.com"),
            vec!["mobile/foo".to_string()]
        );
    }

    #[test]
    fn host_suffix_credential_collision_rejected_at_load() {
        // `ghe.example.com` and `ghe-example.com` spell one
        // credential variable: one host's token would be
        // presented to the other, so the config fails at load.
        // The GitLab pair is the same rule.
        for text in [
            "forges:\n  - github:ghe.example.com\n  - github:ghe-example.com\n",
            "forges:\n  - gitlab:gl.example.com\n  - gitlab:gl-example.com\n",
        ] {
            let err = load_config_text(text).unwrap_err();
            assert!(
                err.to_string().contains("credential variable"),
                "{text}: {err}"
            );
        }
        // A punctuation-bearing host segment is refused
        // without echoing it in any spelling: the derived
        // credential variable uppercases the host through
        // `host_suffix`, and the colliding host spells the
        // same segment with a hyphen, so the complete
        // message carries no marker case-insensitively.
        let err = load_config_text(
            "forges:\n  - github:a;SECRETmarker.example.com\n  - github:a-SECRETmarker.example.com\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("credential variable"), "{err}");
        assert!(
            !err.to_string()
                .to_ascii_lowercase()
                .contains("secretmarker"),
            "{err}"
        );
        assert!(err.to_string().contains("<redacted>"), "{err}");
        // The github_repos key collision is the same derived
        // suffix: neither host nor the key echoes the marker.
        let entries = vec![
            ForgeEntry {
                forge: "github".to_string(),
                instance: "a;SECRETmarker.example.com".to_string(),
            },
            ForgeEntry {
                forge: "github".to_string(),
                instance: "a-SECRETmarker.example.com".to_string(),
            },
        ];
        let err = validate_github_repos_by_host(&serde_yaml::Mapping::new(), &entries).unwrap_err();
        assert!(err.to_string().contains("github_repos key"), "{err}");
        assert!(
            !err.to_string()
                .to_ascii_lowercase()
                .contains("secretmarker"),
            "{err}"
        );
        // A per-host list error names its key only when the
        // host itself may echo: a punctuation-bearing host
        // keeps the derived suffix out of the message.
        let err = load_config_text(
            "forges:\n  - github:a;SECRETmarker.example.com\ngithub_repos_A_SECRETMARKER_EXAMPLE_COM:\n  - not-a-repo\n",
        )
        .unwrap_err();
        assert!(
            !err.to_string()
                .to_ascii_lowercase()
                .contains("secretmarker"),
            "{err}"
        );
        assert!(err.to_string().contains("github_repos_<redacted>"), "{err}");
        // The list-shape errors name the same key: scalar,
        // non-string and empty entries keep the suffix out too.
        for value in ["not-a-list", "\n  - 3", "\n  - ''"] {
            let err = load_config_text(&format!(
                "forges:\n  - github:a;SECRETmarker.example.com\ngithub_repos_A_SECRETMARKER_EXAMPLE_COM: {value}\n"
            ))
            .unwrap_err();
            assert!(
                !err.to_string()
                    .to_ascii_lowercase()
                    .contains("secretmarker"),
                "{value}: {err}"
            );
            assert!(err.to_string().contains("github_repos_<redacted>"), "{err}");
        }
        // The same host spelled twice is one host, not a
        // collision.
        assert!(
            load_config_text("forges:\n  - github:GHE.EXAMPLE.COM\n  - github:ghe.example.com\n")
                .is_ok()
        );
    }

    #[test]
    fn github_repos_per_host_rejects() {
        // A suffixed key for a host the forges list does not
        // configure fails: the list would silently poll nothing.
        assert!(
            load_config_text(
                "forges:\n  - github\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n"
            )
            .is_err()
        );
        // A suffixed key for the default host fails: the default
        // host reads `github_repos`.
        assert!(
            load_config_text("forges:\n  - github\ngithub_repos_GITHUB_COM:\n  - geckonia/other\n")
                .is_err()
        );
        // An invalid entry in a per-host list fails, naming the key.
        let err = load_config_text(
            "forges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM:\n  - not-a-repo\n",
        )
        .unwrap_err();
        assert!(
            err.0.contains("github_repos_GHE_EXAMPLE_COM"),
            "unexpected error: {}",
            err.0
        );
        // Two hosts spelling to one key fail: the key could not
        // serve both lists.
        assert!(
            load_config_text(
                "forges:\n  - github:a-b.example.com\n  - github:a.b-example.com\ngithub_repos_A_B_EXAMPLE_COM:\n  - geckonia/other\n"
            )
            .is_err()
        );
        // Any other unknown key still fails: the forges list is
        // present, so the failure is the unknown key, not the
        // missing forges list.
        let err = load_config_text("forges:\n  - github\ngithub_repos_FOO: geckonia/other\n")
            .unwrap_err();
        assert!(
            err.0.contains("names no configured GitHub host"),
            "unexpected error: {}",
            err.0
        );
    }

    #[test]
    fn forge_instances_parse_and_duplicates_drop() {
        // An entry may carry the instance after a colon, and the
        // queue handle keys on it.
        let cfg =
            load_config_text("forges:\n  - obs:api.opensuse.org\n  - gitea:src.opensuse.org\n")
                .unwrap();
        assert_eq!(
            cfg.forges,
            vec![
                ForgeEntry {
                    forge: "obs".to_string(),
                    instance: "api.opensuse.org".to_string(),
                },
                ForgeEntry {
                    forge: "gitea".to_string(),
                    instance: "src.opensuse.org".to_string(),
                },
            ]
        );
        // A doubled entry polls once: duplicates drop at load.
        let cfg = load_config_text("forges:\n  - obs\n  - obs\n").unwrap();
        assert_eq!(cfg.forges.len(), 1);
        let cfg = load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:api.opensuse.org\n")
            .unwrap();
        assert_eq!(cfg.forges.len(), 1);
        // Two instances of one forge are two entries, not a duplicate.
        let cfg =
            load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:staging.opensuse.org\n")
                .unwrap();
        assert_eq!(cfg.forges.len(), 2);
        // A bad instance fails at load: empty, a second colon, or
        // whitespace; an instance on a forge that takes none does too.
        assert!(load_config_text("forges:\n  - obs:\n").is_err());
        assert!(load_config_text("forges:\n  - obs:a:b\n").is_err());
        assert!(load_config_text("forges:\n  - obs:a b\n").is_err());
        assert!(load_config_text("forges:\n  - bugwarden:x\n").is_err());
        assert!(load_config_text("forges:\n  - jira:x\n").is_err());
        // GitHub and GitLab take a host label; the others that take
        // none still fail.
        let cfg =
            load_config_text("forges:\n  - github:gh.example.com\n  - gitlab:gitlab.example.com\n")
                .unwrap();
        assert_eq!(
            cfg.forges,
            vec![
                ForgeEntry {
                    forge: "github".to_string(),
                    instance: "gh.example.com".to_string(),
                },
                ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "gitlab.example.com".to_string(),
                },
            ]
        );
    }

    #[test]
    fn home_project_parses() {
        // Default: empty (derive from the acting OBS login).
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.home_project, "");
        let cfg = load_config_text("home_project: home:scarabeus_iv\n").unwrap();
        assert_eq!(cfg.home_project, "home:scarabeus_iv");
        // Not a string: rejected.
        assert!(load_config_text("home_project: 42\n").is_err());
        // Whitespace-only (quoted) is treated as unset.
        assert_eq!(
            load_config_text("home_project: \"   \"\n")
                .unwrap()
                .home_project,
            ""
        );
        // Surrounding whitespace is trimmed.
        assert_eq!(
            load_config_text("home_project:   home:scarabeus_iv  \n")
                .unwrap()
                .home_project,
            "home:scarabeus_iv"
        );
        // A second colon, a missing name, a missing home: prefix, or a
        // name with a space all fail at config load, not at the API.
        assert!(load_config_text("home_project: home:foo:bar\n").is_err());
        assert!(load_config_text("home_project: home:\n").is_err());
        let err = load_config_text("home_project: scarabeus_iv\n").unwrap_err();
        assert!(
            format!("{err}").contains("derive it from the acting OBS login"),
            "{err}"
        );
        assert!(load_config_text("home_project: home:foo bar\n").is_err());
    }

    #[test]
    fn factory_project_home_lab_bound() {
        let lab = "home_project: home:alice\n\
                   factory_project: home:alice:batch-proof-factory\n\
                   packages:\n  - proof-a\n  - proof-b\n  - proof-c\n\
                   forges:\n  - obs\ntesting: true\n";
        let cfg = load_config_text(lab).unwrap();
        assert!(cfg.home_lab());
        assert_eq!(
            cfg.effective_factory_project(),
            "home:alice:batch-proof-factory"
        );
        assert!(cfg.project_in_home("home:alice"));
        assert!(cfg.project_in_home("home:alice:branches:proof-1.2"));
        assert!(!cfg.project_in_home("home:alice2:branches:proof-1.2"));
        assert!(!cfg.project_in_home("devel:tools"));
        assert!(cfg.validate_targets(true).is_ok());
        // Testing is structural: a no-testing startup refuses.
        assert!(cfg.validate_targets(false).is_err());
        // The bound alone, for surfaces that return before
        // the target gate: lab refuses without testing, a
        // non-lab config passes either way.
        assert!(cfg.validate_home_lab_bound(true).is_ok());
        assert!(cfg.validate_home_lab_bound(false).is_err());
        let plain = load_config_text("").unwrap();
        assert!(plain.validate_home_lab_bound(false).is_ok());
        // Outside home, home itself, and no home named refuse.
        for bad in [
            "home_project: home:alice\nfactory_project: devel:tools\npackages:\n  - a\nforges:\n  - obs\n",
            "home_project: home:alice\nfactory_project: home:alice\npackages:\n  - a\nforges:\n  - obs\n",
            "factory_project: home:alice:lab\npackages:\n  - a\nforges:\n  - obs\n",
            "home_project: home:alice\nfactory_project: home:alice:bad segment\npackages:\n  - a\nforges:\n  - obs\n",
        ] {
            assert!(load_config_text(bad).is_err(), "{bad}");
        }
        // Surfaces that could write outside home refuse.
        for bad in [
            format!("{lab}watch_all_packages: true\n"),
            format!("{lab}review_comment_stage: true\n"),
            lab.replace("forges:\n  - obs\n", "forges:\n  - obs\n  - gitea\n"),
            lab.replace(
                "packages:\n  - proof-a\n",
                "packages:\n  - devel:tools/proof-a\n",
            ),
        ] {
            assert!(load_config_text(&bad).is_err(), "{bad}");
        }
        // A reload cannot widen the bound.
        let mut boundary = ModeBoundary::new(&cfg, None, None);
        let mut widened = cfg.clone();
        widened.factory_project = "home:alice:other".to_string();
        let refused = boundary.clamp_reload(&mut widened);
        assert!(refused.contains(&"factory_project"), "{refused:?}");
        assert_eq!(widened.factory_project, "home:alice:batch-proof-factory");
    }

    #[test]
    fn build_cycle_allowlist_parses_and_rejects_dead_entries() {
        // Absent: no cycle is pre-approved.
        assert!(
            load_config_text("concurrency: 4\n")
                .unwrap()
                .build_cycle_allowlist
                .is_empty()
        );
        // One entry names a whole intentional cycle, members
        // stored sorted; a single member names a self-cycle.
        let cfg = load_config_text("build_cycle_allowlist:\n  - glibc, gcc\n  - rust\n").unwrap();
        assert_eq!(
            cfg.build_cycle_allowlist,
            vec![
                vec!["gcc".to_string(), "glibc".to_string()],
                vec!["rust".to_string()],
            ]
        );
        // A credential pasted as a member never echoes in the
        // load error, like every other validator echo.
        let err = load_config_text(
            "build_cycle_allowlist:\n  - 'gcc, https://user:SECRETVALUE@host.example/x'\n",
        )
        .unwrap_err();
        assert!(!err.to_string().contains("SECRETVALUE"), "{err}");
        for bad in [
            // Empty member, trailing comma, duplicate member.
            "build_cycle_allowlist:\n  - gcc,,glibc\n",
            "build_cycle_allowlist:\n  - gcc,\n",
            "build_cycle_allowlist:\n  - gcc, gcc\n",
            // Not an exact package name: glob, path, project form.
            "build_cycle_allowlist:\n  - \"gcc*\"\n",
            "build_cycle_allowlist:\n  - devel/gcc\n",
            "build_cycle_allowlist:\n  - devel:gcc\n",
            // Duplicate entry (same set, other order) is dead.
            "build_cycle_allowlist:\n  - gcc, glibc\n  - glibc, gcc\n",
            // An entry contained in another exempts nothing the
            // larger entry does not: dead, rejected at load.
            "build_cycle_allowlist:\n  - gcc, glibc\n  - gcc\n",
            // Not a list of strings.
            "build_cycle_allowlist: gcc\n",
            "build_cycle_allowlist:\n  - 123\n",
        ] {
            assert!(load_config_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hygiene_projects_rejects_dot_segments() {
        // A dot segment is rejected at config load, before any
        // run or OBS call: `hygiene_projects: [".."]` never
        // reaches the first OBS call.
        assert!(load_config_text("hygiene_projects:\n  - ..\n").is_err());
        assert!(load_config_text("hygiene_projects:\n  - .\n").is_err());
        // A punctuation-only name or an empty colon part names
        // no project either.
        assert!(load_config_text("hygiene_projects:\n  - ---\n").is_err());
        assert!(load_config_text("hygiene_projects:\n  - \"devel:\"\n").is_err());
        assert!(load_config_text("hygiene_projects:\n  - \"devel::foo\"\n").is_err());
        // A dotted project name is fine.
        let cfg = load_config_text("hygiene_projects:\n  - devel:languages:python3.11\n").unwrap();
        assert_eq!(cfg.hygiene_projects, vec!["devel:languages:python3.11"]);
    }

    #[test]
    fn observer_defaults_to_unlimited() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.observer, ObserverSettings::default());
        assert!(cfg.observer.token_cap.is_none());
        assert!(cfg.observer.money_cap_micros.is_none());
        assert!(cfg.observer.model_prices.is_empty());
        assert!(cfg.observer.budget_file.is_empty());
    }

    #[test]
    fn observer_section_parses() {
        let cfg = load_config_text(
            "observer:\n  token_cap: 1000000\n  money_cap_micros: 5000000\n  budget_file: /tmp/budget.json\n  prices:\n    - test-model=1.25:10.00\n    - other=0.15:0.60\n",
        )
        .unwrap();
        assert_eq!(cfg.observer.token_cap, Some(1_000_000));
        assert_eq!(cfg.observer.money_cap_micros, Some(5_000_000));
        assert_eq!(cfg.observer.budget_file, "/tmp/budget.json");
        assert_eq!(
            cfg.observer.model_prices["test-model"],
            ModelPrice {
                input_per_million_micros: 1_250_000,
                output_per_million_micros: 10_000_000,
            }
        );
        assert_eq!(
            cfg.observer.model_prices["other"],
            ModelPrice {
                input_per_million_micros: 150_000,
                output_per_million_micros: 600_000,
            }
        );
    }

    #[test]
    fn observer_action_unit_estimate_parses() {
        // Absent: no model, no estimate.
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.observer.action_unit_model, "");
        assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 0);
        assert_eq!(cfg.observer.action_unit_estimate_output_tokens, 0);
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n  action_unit_estimate_input_tokens: 1000\n  action_unit_estimate_output_tokens: 500\n",
        )
        .unwrap();
        assert_eq!(cfg.observer.action_unit_model, "test-model");
        assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 1000);
        assert_eq!(cfg.observer.action_unit_estimate_output_tokens, 500);
        // A model with no estimate is fine: reservations are taken
        // with a zero estimate.
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n",
        )
        .unwrap();
        assert_eq!(cfg.observer.action_unit_model, "test-model");
        assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 0);
    }

    #[test]
    fn observer_action_unit_estimate_rejected() {
        // A nonzero estimate with no model: the spend cannot be
        // accounted.
        assert!(
            load_config_text("observer:\n  action_unit_estimate_input_tokens: 1000\n").is_err()
        );
        assert!(
            load_config_text("observer:\n  action_unit_estimate_output_tokens: 500\n").is_err()
        );
        // A nonzero estimate for an unpriced model.
        assert!(load_config_text(
            "observer:\n  action_unit_model: unpriced\n  action_unit_estimate_input_tokens: 1000\n"
        )
        .is_err());
        // Wrong types and shapes.
        assert!(load_config_text("observer:\n  action_unit_model: 42\n").is_err());
        assert!(load_config_text("observer:\n  action_unit_model: \"has space\"\n").is_err());
        assert!(load_config_text("observer:\n  action_unit_estimate_input_tokens: -1\n").is_err());
        assert!(
            load_config_text("observer:\n  action_unit_estimate_output_tokens: many\n").is_err()
        );
    }

    #[test]
    fn observer_zero_cap_is_unlimited() {
        let cfg = load_config_text("observer:\n  token_cap: 0\n  money_cap_micros: 0\n").unwrap();
        assert!(cfg.observer.token_cap.is_none());
        assert!(cfg.observer.money_cap_micros.is_none());
    }

    #[test]
    fn observer_section_rejected() {
        // Not a section.
        assert!(load_config_text("observer: 5\n").is_err());
        // Unknown subkey.
        assert!(load_config_text("observer:\n  bogus: 1\n").is_err());
        // Wrong types.
        assert!(load_config_text("observer:\n  token_cap: lots\n").is_err());
        assert!(load_config_text("observer:\n  token_cap: -1\n").is_err());
        assert!(load_config_text("observer:\n  budget_file: 42\n").is_err());
        assert!(load_config_text("observer:\n  prices: test-model=1.00:2.00\n").is_err());
        // Bad price entries.
        assert!(load_config_text("observer:\n  prices:\n    - test-model=1.00\n").is_err());
        assert!(
            load_config_text("observer:\n  prices:\n    - test-model=1.2345678:2.00\n").is_err()
        );
        assert!(load_config_text("observer:\n  prices:\n    - test-model=-1.00:2.00\n").is_err());
        // Duplicate model.
        assert!(
            load_config_text(
                "observer:\n  prices:\n    - test-model=1.00:2.00\n    - test-model=1.00:2.00\n"
            )
            .is_err()
        );
        // Duplicate subkey.
        assert!(load_config_text("observer:\n  token_cap: 1\n  token_cap: 2\n").is_err());
    }

    #[test]
    fn planner_defaults_to_ten_minutes() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.planner, PlannerSettings::default());
        assert_eq!(cfg.planner.poll_interval_seconds, 600);
    }

    #[test]
    fn planner_section_parses() {
        let cfg = load_config_text("planner:\n  poll_interval_seconds: 60\n").unwrap();
        assert_eq!(cfg.planner.poll_interval_seconds, 60);
        // An empty section means the default.
        let cfg = load_config_text("planner:\n").unwrap();
        assert_eq!(cfg.planner.poll_interval_seconds, 600);
    }

    #[test]
    fn planner_section_rejected() {
        // Not a section.
        assert!(load_config_text("planner: 5\n").is_err());
        // Unknown subkey.
        assert!(load_config_text("planner:\n  bogus: 1\n").is_err());
        // A zero interval would spin the loop with no pause.
        assert!(load_config_text("planner:\n  poll_interval_seconds: 0\n").is_err());
        assert!(load_config_text("planner:\n  poll_interval_seconds: -1\n").is_err());
        // Wrong type.
        assert!(load_config_text("planner:\n  poll_interval_seconds: often\n").is_err());
        // Duplicate subkey.
        assert!(
            load_config_text(
                "planner:\n  poll_interval_seconds: 60\n  poll_interval_seconds: 120\n"
            )
            .is_err()
        );
    }

    #[test]
    fn agent_absent_by_default() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.agent, None);
        assert!(!cfg.agent_configured());
        // Dry-run passes without agent config; live refuses.
        assert!(cfg.require_agent_for_live(false).is_ok());
        assert!(cfg.require_agent_for_live(true).is_err());
    }

    #[test]
    fn agent_section_parses() {
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        let agent = cfg.agent.clone().unwrap();
        assert_eq!(agent.command, "opencode");
        assert_eq!(agent.model, "test-model");
        assert_eq!(agent.container_image, "localhost/freshcrab-worker:latest");
        assert_eq!(agent.workdir_root, "/srv/freshcrab/runs");
        assert_eq!(agent.max_run_secs, 6 * 60 * 60);
        assert_eq!(agent.muse_claim_window_secs, 20 * 60);
        assert_eq!(agent.external_claim_window_secs, 20 * 60);
        assert_eq!(agent.claim_window_secs(AgentBackend::Muse), 20 * 60);
        assert_eq!(agent.claim_window_secs(AgentBackend::External), 20 * 60);
        assert!(cfg.agent_configured());
        assert!(cfg.require_agent_for_live(true).is_ok());
        // Command and backstop override.
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  command: opencode\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: 3600\n",
        )
        .unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().max_run_secs, 3600);
        // Claim windows override per backend.
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  muse_claim_window_secs: 300\n  external_claim_window_secs: 1800\n",
        )
        .unwrap();
        let agent = cfg.agent.as_ref().unwrap();
        assert_eq!(agent.muse_claim_window_secs, 300);
        assert_eq!(agent.external_claim_window_secs, 1800);
        assert_eq!(agent.claim_window_secs(AgentBackend::Muse), 300);
        assert_eq!(agent.claim_window_secs(AgentBackend::External), 1800);
        // A zero window is rejected at load, not late in the check.
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  muse_claim_window_secs: 0\n",
        )
        .is_err());
        // An empty section means not configured.
        let cfg = load_config_text("agent:\n").unwrap();
        assert_eq!(cfg.agent, None);
    }

    #[test]
    fn agent_egress_allowlist_required_for_container_backends() {
        let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n";
        // opencode (the default) and auto refuse an absent or
        // empty allowlist: the worker and daemon-grader
        // containers have no network and the proxy is their
        // only egress.
        for text in [
            base.to_string(),
            format!("{base}  egress_allowlist:\n"),
            base.replace("agent:\n", "agent:\n  backend: auto\n"),
        ] {
            let err = load_config_text(&text).unwrap_err();
            assert!(err.to_string().contains("agent egress_allowlist: required"));
            assert!(
                err.to_string()
                    .contains("auto (the worker and daemon-grader containers"),
                "single-spaced error: {err}"
            );
        }
        // Entries parse, normalize, and dedupe.
        let cfg = load_config_text(&format!(
            "{base}  egress_allowlist:\n    - api.anthropic.com\n    - '*.Example.com'\n    - downloads.example.org:80\n    - API.anthropic.com.\n"
        ))
        .unwrap();
        let rendered: Vec<String> = cfg
            .agent
            .as_ref()
            .unwrap()
            .egress_allowlist
            .iter()
            .map(|entry| entry.to_string())
            .collect();
        assert_eq!(
            rendered,
            vec![
                "api.anthropic.com",
                "*.example.com",
                "downloads.example.org:80"
            ]
        );
        // A bad entry fails at load on any backend, handover
        // included; a handover backend needs no list at all.
        // A credential pasted as an entry never echoes in the
        // load error, like every other validator echo.
        for bad in [
            "https://user:SECRETVALUE@api.example.com/x",
            "api.example.com:SECRETVALUE",
        ] {
            let err = load_config_text(&format!("{base}  egress_allowlist:\n    - '{bad}'\n"))
                .unwrap_err();
            assert!(!err.to_string().contains("SECRETVALUE"), "{err}");
        }
        for bad in [
            "localhost",
            "127.0.0.1",
            "https://example.com",
            "example.com:0",
        ] {
            let err = load_config_text(&format!("{base}  egress_allowlist:\n    - '{bad}'\n"))
                .unwrap_err();
            assert!(err.to_string().contains("agent egress_allowlist"), "{bad}");
        }
        assert!(load_config_text("agent:\n  backend: muse\n").is_ok());
        let err =
            load_config_text("agent:\n  backend: muse\n  egress_allowlist:\n    - localhost\n")
                .unwrap_err();
        assert!(err.to_string().contains("agent egress_allowlist"));
        // A non-list value fails as a list error.
        assert!(load_config_text(&format!("{base}  egress_allowlist: api.example.com\n")).is_err());
    }

    #[test]
    fn agent_handover_fallback_fields_require_egress_allowlist() {
        // A handover backend carrying a valid model, image, and
        // workdir configured the opencode fallback before the
        // allowlist existed; without one that fallback is gone,
        // so load refuses instead of silently selecting the
        // dry-run executor on a watcher outage.
        for backend in ["muse", "external"] {
            let grader = if backend == "external" {
                "  grader_prefix: skill-changes-review\n"
            } else {
                ""
            };
            for allowlist in ["", "  egress_allowlist:\n"] {
                let err = load_config_text(&format!(
                    "agent:\n  backend: {backend}\n{grader}  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n{allowlist}"
                ))
                .unwrap_err();
                assert!(
                    err.to_string().contains("agent egress_allowlist: required"),
                    "{backend}: {err}"
                );
                assert!(
                    err.to_string().contains("opencode fallback"),
                    "{backend}: {err}"
                );
            }
            // Priced: the fallback fields also configure the
            // daemon grader under the default opencode command.
            let cfg = load_config_text(&format!(
                "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n{grader}  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
            ))
            .unwrap();
            assert!(cfg.agent.as_ref().unwrap().opencode_configured());
        }
        // Handover-only setups stay valid: no fallback fields,
        // partial fields, and a model shape that never selected
        // the fallback all load without a list.
        for text in [
            "agent:\n  backend: muse\n",
            "agent:\n  backend: external\n  grader_prefix: skill-changes-review\n",
            "agent:\n  backend: muse\n  model: test-model\n",
            "agent:\n  backend: muse\n  model: 'test model'\n  container_image: img\n  workdir_root: /srv/freshcrab/runs\n",
            "agent:\n  backend: muse\n  model: '   '\n  container_image: img\n  workdir_root: /srv/freshcrab/runs\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            assert!(!cfg.agent.as_ref().unwrap().opencode_configured(), "{text}");
        }
    }

    #[test]
    fn agent_backend_defaults_to_opencode() {
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Opencode);
    }

    #[test]
    fn agent_blank_values_trimmed_or_rejected() {
        let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
        // A whitespace-only command reads as empty and means the default.
        let cfg =
            load_config_text(&base.replace("agent:\n", "agent:\n  command: '   '\n")).unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().command, "opencode");
        // A whitespace-only image or workdir is rejected at load,
        // not late in the spawner.
        assert!(
            load_config_text(&base.replace(
                "container_image: localhost/freshcrab-worker:latest",
                "container_image: '   '",
            ))
            .is_err()
        );
        assert!(
            load_config_text(
                &base.replace("workdir_root: /srv/freshcrab/runs", "workdir_root: '   '",)
            )
            .is_err()
        );
        // Padded values are stored trimmed.
        let cfg = load_config_text(&base.replace(
            "container_image: localhost/freshcrab-worker:latest",
            "container_image: '  localhost/freshcrab-worker:latest  '",
        ))
        .unwrap();
        assert_eq!(
            cfg.agent.as_ref().unwrap().container_image,
            "localhost/freshcrab-worker:latest"
        );
    }

    #[test]
    fn agent_whitespace_only_model_is_not_opencode_configured() {
        // A whitespace-only model in a `muse` section is stored
        // verbatim (the Muse backend needs no model, so load does
        // not reject it), but it must not select the opencode
        // fallback: the spawner gates on trim().is_empty() and
        // would fail fast there instead of refusing cleanly.
        let blank = " ".repeat(3);
        let cfg = load_config_text(&format!(
            "agent:\n  backend: muse\n  model: '{blank}'\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        ))
        .unwrap();
        let agent = cfg.agent.as_ref().unwrap();
        assert_eq!(agent.model, blank);
        assert!(!agent.opencode_configured());
    }

    #[test]
    fn agent_unpriceable_model_shape_is_not_opencode_configured() {
        // Under `muse` the model passes load unvalidated, so a
        // muse-configured model with the load-time shape
        // violation (whitespace, `:`, `=`) must not select the
        // opencode fallback: the spawner would die on it instead
        // of refusing cleanly.
        for model in ["test model", "a:b", "a=b"] {
            let cfg = load_config_text(&format!(
                "agent:\n  backend: muse\n  model: '{model}'\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
            ))
            .unwrap();
            let agent = cfg.agent.as_ref().unwrap();
            assert_eq!(agent.model, model);
            assert!(
                !agent.opencode_configured(),
                "model {model:?} must not select the opencode fallback"
            );
        }
        // A well-shaped priced model still selects the fallback.
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        assert!(cfg.agent.as_ref().unwrap().opencode_configured());
    }

    #[test]
    fn grader_configured_requires_the_opencode_command() {
        // The grader spec drives opencode CLI flags on the
        // configured command: a handover command with the
        // container fields set must not spawn as a grader.
        let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
        // The grader meters a nonzero estimate at the agent
        // model's price even under a handover backend; both
        // estimates zero needs no price (pinned in
        // `grader_price_required_only_for_a_nonzero_estimate`).
        let unpriced = "agent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
        let cfg = load_config_text(unpriced).unwrap();
        assert!(cfg.agent.as_ref().unwrap().grader_configured());
        let cfg = load_config_text(base).unwrap();
        assert!(
            cfg.agent.as_ref().unwrap().grader_configured(),
            "default command is opencode"
        );
        for command in ["/usr/local/bin/opencode", "opencode"] {
            let cfg = load_config_text(&format!("{base}  command: {command}\n")).unwrap();
            assert!(cfg.agent.as_ref().unwrap().grader_configured(), "{command}");
        }
        for command in ["muse", "external-watcher", "opencode run"] {
            let cfg = load_config_text(&format!("{base}  command: '{command}'\n")).unwrap();
            let agent = cfg.agent.as_ref().unwrap();
            assert!(agent.opencode_configured(), "{command}");
            assert!(!agent.grader_configured(), "{command}");
        }
    }

    #[test]
    fn container_backend_wrapper_command_fails_at_load() {
        // A container backend requires the daemon grader, and
        // the grader drives the opencode CLI on the configured
        // command: a wrapper loads no longer, instead of
        // selecting the unavailable grader on every fresh
        // grade. A path ending in opencode is the same
        // command and loads.
        for backend in ["opencode", "auto"] {
            let base = format!(
                "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
            );
            for command in [
                "opencode-wrapper",
                "/usr/local/bin/opencode-wrapper",
                "opencode run",
            ] {
                let err = load_config_text(&format!("{base}  command: '{command}'\n")).unwrap_err();
                assert!(
                    err.to_string().contains("daemon grader"),
                    "{backend} {command}: {err}"
                );
            }
            let cfg =
                load_config_text(&format!("{base}  command: /usr/local/bin/opencode\n")).unwrap();
            assert!(
                cfg.agent.as_ref().unwrap().grader_configured(),
                "{backend}: a path ending in opencode grades"
            );
        }
    }

    #[test]
    fn grader_price_required_only_for_a_nonzero_estimate() {
        // Both action-unit estimates zero: `check_grader`
        // reserves nothing and recording needs no price, so a
        // handover config whose grader model is unpriced
        // loads and the grader still configures.
        let zero = "agent:\n  backend: muse\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
        let cfg = load_config_text(zero).unwrap();
        assert!(cfg.agent.as_ref().unwrap().grader_configured());
        // A nonzero estimate (either side) reserves and
        // meters at the grader model's price: unpriced fails
        // at load even though the action-unit model itself
        // is priced.
        for estimate in [
            "  action_unit_estimate_input_tokens: 10\n",
            "  action_unit_estimate_output_tokens: 10\n",
        ] {
            let nonzero = format!(
                "observer:\n  prices:\n    - action-model=1.00:2.00\n  action_unit_model: action-model\n{estimate}agent:\n  backend: muse\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
            );
            let err = load_config_text(&nonzero).unwrap_err();
            assert!(err.to_string().contains("daemon grader model"), "{err}");
        }
        // The opencode backend's own price requirement is
        // independent of the estimate: zero estimates do not
        // waive it.
        let opencode = "agent:\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
        let err = load_config_text(opencode).unwrap_err();
        assert!(
            err.to_string()
                .contains("no price configured for model \"grader-model\""),
            "{err}"
        );
    }

    #[test]
    fn agent_backend_auto_requires_opencode_fields() {
        // `auto` needs the opencode path available as a fallback:
        // a bare `backend: auto` section is rejected at load,
        // like a bare opencode section.
        let err = load_config_text("agent:\n  backend: auto\n").unwrap_err();
        assert!(err.to_string().contains("agent model"), "{err}");
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: auto\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        let agent = cfg.agent.clone().unwrap();
        assert_eq!(agent.backend, AgentBackend::Auto);
        assert!(agent.opencode_configured());
        assert!(cfg.require_agent_for_live(true).is_ok());
        // A Muse section leaves the opencode fields blank, so the
        // fallback is unavailable there by construction.
        let cfg = load_config_text("agent:\n  backend: muse\n").unwrap();
        assert!(!cfg.agent.as_ref().unwrap().opencode_configured());
    }

    #[test]
    fn agent_backend_muse_needs_no_model_or_image() {
        // The Muse backend runs no container and prices nothing:
        // a bare `backend: muse` section is a complete config.
        let cfg = load_config_text("agent:\n  backend: muse\n").unwrap();
        let agent = cfg.agent.clone().unwrap();
        assert_eq!(agent.backend, AgentBackend::Muse);
        assert_eq!(agent.model, "");
        assert_eq!(agent.container_image, "");
        assert_eq!(agent.workdir_root, "");
        assert_eq!(agent.max_run_secs, 6 * 60 * 60);
        assert!(cfg.require_agent_for_live(true).is_ok());
        // An explicit opencode is the same as the default.
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: opencode\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Opencode);
        // auto needs the opencode path available, like opencode.
        assert!(load_config_text("agent:\n  backend: auto\n").is_err());
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: auto\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        )
        .unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Auto);
        // Unknown backend, wrong type.
        assert!(load_config_text("agent:\n  backend: carrier-pigeon\n").is_err());
        assert!(load_config_text("agent:\n  backend: 7\n").is_err());
    }

    #[test]
    fn agent_backend_external_needs_a_grader_prefix() {
        // The external backend runs no container and prices
        // nothing, like Muse — but it needs the review-agent
        // identity, so a bare `backend: external` section fails
        // at load instead of handing over a run no grader is
        // bound to.
        let err = load_config_text("agent:\n  backend: external\n").unwrap_err();
        assert!(err.to_string().contains("grader_prefix"), "{err}");
        let cfg = load_config_text(
            "agent:\n  backend: external\n  grader_prefix: skill-changes-review\n",
        )
        .unwrap();
        let agent = cfg.agent.clone().unwrap();
        assert_eq!(agent.backend, AgentBackend::External);
        assert_eq!(agent.model, "");
        assert_eq!(agent.container_image, "");
        assert_eq!(agent.workdir_root, "");
        assert_eq!(agent.grader_prefix.as_deref(), Some("skill-changes-review"));
        assert!(!agent.opencode_configured());
        assert!(cfg.require_agent_for_live(true).is_ok());
    }

    #[test]
    fn agent_backend_external_rejects_an_unrenderable_grader_prefix() {
        // A prefix that cannot render as `{prefix}:{run_id}`
        // fails at load: blank, whitespace, or a `:` in it.
        for prefix in ["", "   ", "has space", "has:colon"] {
            let err = load_config_text(&format!(
                "agent:\n  backend: external\n  grader_prefix: '{prefix}'\n",
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains("grader_prefix"),
                "prefix {prefix:?}: {err}"
            );
        }
    }

    #[test]
    fn agent_backend_external_spelling() {
        // The config spelling round-trips: `external` parses,
        // and `as_str` spells it back.
        assert_eq!(AgentBackend::External.as_str(), "external");
        let cfg = load_config_text(
            "agent:\n  backend: external\n  grader_prefix: skill-changes-review\n",
        )
        .unwrap();
        assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::External);
    }

    #[test]
    fn absolute_path_keeps_absolute_and_resolves_relative() {
        // The handover file carries the daemon's config and
        // queue paths for a watcher whose cwd is not the
        // daemon's, so they must be absolute. An absolute path
        // passes through; a relative one resolves against the
        // current directory.
        assert_eq!(
            crate::absolute_path("/srv/freshcrab/config.yaml")
                .to_str()
                .unwrap(),
            "/srv/freshcrab/config.yaml"
        );
        assert_eq!(
            crate::absolute_path("config.yaml"),
            std::env::current_dir().unwrap().join("config.yaml")
        );
        // An empty input stays empty: it is not resolved
        // against the working directory, so the caller's
        // absolute check refuses it instead of handing out the
        // cwd as the config or queue path.
        assert!(crate::absolute_path("").as_os_str().is_empty());
    }

    #[test]
    fn agent_section_rejected() {
        // Not a section.
        assert!(load_config_text("agent: opencode\n").is_err());
        // Unknown subkey.
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  bogus: 1\n"
        )
        .is_err());
        // A present section needs a model, an image, and a workdir.
        assert!(load_config_text(
            "agent:\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        )
        .is_err());
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        )
        .is_err());
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n"
        )
        .is_err());
        // The model must have a price entry, or the spend cannot be
        // accounted — the same fail-fast rule as the observer's
        // action-unit model.
        assert!(load_config_text(
            "agent:\n  model: unpriced-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        )
        .is_err());
        // A model name with whitespace cannot be priced.
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: \"test model\"\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        )
        .is_err());
        // A zero backstop would kill every run at once.
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: 0\n"
        )
        .is_err());
        // Wrong type.
        assert!(load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: soon\n"
        )
        .is_err());
    }

    #[test]
    fn indented_key_outside_observer_rejected() {
        assert!(load_config_text("packages:\n  - foo\n  stray: 1\n").is_err());
    }

    #[test]
    fn priority_overrides_parse() {
        let cfg = load_config_text(
            "priority_overrides:\n  - vim:security\n  - obs:123:hotfix\n  - gitea:owner/repo#1:routine\n",
        )
        .unwrap();
        assert_eq!(
            cfg.priority_overrides,
            vec![
                PriorityOverride {
                    handle: "vim".to_string(),
                    priority: Priority::Security,
                },
                PriorityOverride {
                    handle: "obs:123".to_string(),
                    priority: Priority::Hotfix,
                },
                PriorityOverride {
                    handle: "gitea:owner/repo#1".to_string(),
                    priority: Priority::Routine,
                },
            ]
        );
        // A duplicate handle is dropped, first-seen wins.
        let cfg =
            load_config_text("priority_overrides:\n  - vim:security\n  - vim:routine\n").unwrap();
        assert_eq!(cfg.priority_overrides.len(), 1);
        assert_eq!(cfg.priority_overrides[0].priority, Priority::Security);
        // A bad priority word, a missing colon, and a handle with
        // whitespace all fail at load.
        assert!(load_config_text("priority_overrides:\n  - vim:urgent\n").is_err());
        assert!(load_config_text("priority_overrides:\n  - vim\n").is_err());
        assert!(load_config_text("priority_overrides:\n  - my pkg:security\n").is_err());
        // Empty list is the default.
        assert!(load_config_text("").unwrap().priority_overrides.is_empty());
    }

    #[test]
    fn package_overrides_parse() {
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\n  - ffmpeg-4\n  - rust\n  - requests\n  - qux\n  - skipped\n  - both\npackage_overrides:\n  foo:\n    pin: 4.7.1\n  bar:\n    lockstep_with: foo\n  ffmpeg-4:\n    pin: 4.7\n  rust:\n    track:\n      forge: github\n      repo: rust-lang/rust\n      tag_prefix: rust-v\n  requests:\n    track:\n      registry: pypi\n  qux:\n    track:\n      tag_regex: ^qux-v\n  skipped:\n    skip: deliberately pinned upstream\n  both:\n    skip: skip wins over the pin\n    pin: 1.0\n",
        )
        .unwrap();
        assert_eq!(
            cfg.package_overrides,
            vec![
                PackageOverride {
                    package: "foo".to_string(),
                    track: None,
                    pin: Some("4.7.1".to_string()),
                    lockstep_with: None,
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "bar".to_string(),
                    track: None,
                    pin: None,
                    lockstep_with: Some("foo".to_string()),
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "ffmpeg-4".to_string(),
                    track: None,
                    pin: Some("4.7".to_string()),
                    lockstep_with: None,
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "rust".to_string(),
                    track: Some(Track {
                        registry: None,
                        forge: Some("github".to_string()),
                        repo: Some("rust-lang/rust".to_string()),
                        tag_prefix: Some("rust-v".to_string()),
                        tag_regex: None,
                    }),
                    pin: None,
                    lockstep_with: None,
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "requests".to_string(),
                    track: Some(Track {
                        registry: Some("pypi".to_string()),
                        forge: None,
                        repo: None,
                        tag_prefix: None,
                        tag_regex: None,
                    }),
                    pin: None,
                    lockstep_with: None,
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "qux".to_string(),
                    track: Some(Track {
                        registry: None,
                        forge: None,
                        repo: None,
                        tag_prefix: None,
                        tag_regex: Some("^qux-v".to_string()),
                    }),
                    pin: None,
                    lockstep_with: None,
                    skip: None,
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "skipped".to_string(),
                    track: None,
                    pin: None,
                    lockstep_with: None,
                    skip: Some("deliberately pinned upstream".to_string()),
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
                PackageOverride {
                    package: "both".to_string(),
                    track: None,
                    pin: Some("1.0".to_string()),
                    lockstep_with: None,
                    skip: Some("skip wins over the pin".to_string()),
                    source_binaries_allow: Vec::new(),
                    soname_removal_allow: Vec::new(),
                },
            ]
        );
        // A bare `4.7` pin parses as a YAML float and still loads.
        assert_eq!(
            cfg.package_override("ffmpeg-4").unwrap().pin.as_deref(),
            Some("4.7")
        );
        assert!(cfg.package_override("missing").is_none());
        // With no watch list, any valid lockstep partner loads: the
        // load cannot know the Factory list, so the sweep notes at
        // runtime when the partner has no surviving entry.
        let cfg = load_config_text("package_overrides:\n  foo:\n    lockstep_with: baz\n").unwrap();
        assert_eq!(
            cfg.package_overrides[0].lockstep_with.as_deref(),
            Some("baz")
        );
        // Empty section is the default.
        assert!(load_config_text("").unwrap().package_overrides.is_empty());
    }

    #[test]
    fn package_overrides_in_the_middle_of_the_config_loads() {
        // The section must not swallow top-level keys after it:
        // the section state resets on an indent-0 line, so
        // `package_overrides:` anywhere but last still loads,
        // including the runbook example (which puts
        // `concurrency:` after the section).
        // The runbook's own shape: packages, exclusions, the
        // section, then top-level keys.
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\n  - ffmpeg-4\nexclusions:\n  - gcc\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  ffmpeg-4:\n    pin: 4.7.1\nconcurrency: 4\ndaily_sr_cap: 20\n",
        )
        .unwrap();
        assert_eq!(cfg.concurrency, 4);
        assert_eq!(cfg.daily_sr_cap, Some(20));
        assert_eq!(cfg.package_overrides.len(), 2);
        assert_eq!(
            cfg.packages,
            vec!["foo".to_string(), "bar".to_string(), "ffmpeg-4".to_string()]
        );
    }

    #[test]
    fn package_overrides_followed_by_a_top_level_list_loads() {
        // Same stale-state class as the key case, via the
        // list-item branch: a top-level list after the section
        // must parse as a list, not error as a section item. The
        // items sit at indent 0, so the section state has to reset
        // before the list-item branch runs.
        let cfg =
            load_config_text("package_overrides:\n  foo:\n    pin: 1.0\npackages:\n- foo\n- bar\n")
                .unwrap();
        assert_eq!(cfg.packages, vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(cfg.package_overrides.len(), 1);
    }

    #[test]
    fn runbook_example_config_loads() {
        // The runbook's worked example is a whole config with
        // `package_overrides:` in the middle and top-level keys
        // after it: it must load as a whole, not just parse. The
        // example's packages list names every overridden package,
        // so the watch-list membership check passes too.
        let runbook = include_str!("../docs/runbook.md");
        let start = runbook.find("```yaml").expect("runbook example block") + "```yaml".len();
        let rest = &runbook[start..];
        let end = rest.find("\n```").expect("runbook example block end");
        let cfg = load_config_text(rest[..end].trim_start_matches('\n')).unwrap();
        assert_eq!(cfg.concurrency, 4);
        assert_eq!(cfg.package_overrides.len(), 8);
    }

    #[test]
    fn soname_removal_allow_parses_and_rejects() {
        // The allowlist alone is a valid override, combines
        // with other fields in either order, and the section
        // keeps parsing after the list (next package,
        // top-level key). Entries are exact judged sonames,
        // qualifiers kept.
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n      - libbar.so.3(V1)(64bit)\n    pin: 1.0\n  bar:\n    pin: 2.0\n    soname_removal_allow:\n      - libbaz.so()(32bit)\nconcurrency: 4\n",
        )
        .unwrap();
        assert_eq!(
            cfg.package_override("foo").unwrap().soname_removal_allow,
            vec![
                "libfoo.so.1()(64bit)".to_string(),
                "libbar.so.3(V1)(64bit)".to_string()
            ]
        );
        assert_eq!(
            cfg.package_override("bar").unwrap().soname_removal_allow,
            vec!["libbaz.so()(32bit)".to_string()]
        );
        assert_eq!(cfg.concurrency, 4);
        // The list composes with a `track:` map in either
        // order, and comments/blank lines inside it load.
        for text in [
            "package_overrides:\n  foo:\n    track:\n      registry: pypi\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      # gone upstream\n      - libfoo.so.1()(64bit)\n\n    track:\n      registry: pypi\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            let entry = cfg.package_override("foo").unwrap();
            assert_eq!(
                entry.soname_removal_allow,
                vec!["libfoo.so.1()(64bit)".to_string()]
            );
            assert!(entry.track.is_some());
        }
        // Malformed, duplicate and dead entries fail load: an
        // entry the judge never sees (a bare devel symlink
        // name, a path, a glob, a non-numeric suffix) would
        // exempt nothing and must not load silently.
        for text in [
            "package_overrides:\n  foo:\n    soname_removal_allow:\n    pin: 1.0\n",
            "package_overrides:\n  foo:\n    soname_removal_allow: libfoo.so.1()(64bit)\n",
            "package_overrides:\n  foo:\n    soname_removal_allow: null\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n      - libfoo.so.1()(64bit)\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"libfoo.so.*\"\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"/usr/lib64/libfoo.so.1\"\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.txt\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"libfoo.so.1 (64bit)\"\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"\"\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      - 123\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n      libfoo.so.1: 1\n",
            "package_overrides:\n  foo:\n    soname_removal_allow:\n    - libfoo.so.1()(64bit)\n",
        ] {
            assert!(load_config_text(text).is_err(), "{text:?} must not load");
        }
    }

    #[test]
    fn package_overrides_rejects_unwatched_package() {
        // A typo'd override name loads fine and silently never
        // applies when the watch list names packages: it must
        // fail load, like a lockstep partner outside the list.
        assert!(
            load_config_text(
                "packages:\n  - ffmpeg-4\npackage_overrides:\n  ffmpeg4:\n    pin: 1.0\n"
            )
            .is_err()
        );
        // With no watch list the load cannot know the Factory
        // list, so any valid name passes.
        assert!(load_config_text("package_overrides:\n  ffmpeg4:\n    pin: 1.0\n").is_ok());
    }

    #[test]
    fn package_overrides_rejects_excluded_package() {
        // An override on an excluded package would load fine and
        // silently never apply (watched() is false for exclusions,
        // and the pipeline filters by it before check_packages) —
        // the same failure mode the lockstep-partner check already
        // rejects. Symmetric with the partner check.
        let err = load_config_text(
            "exclusions:\n  - foo\npackage_overrides:\n  foo:\n    track:\n      registry: pypi\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("excluded"),
            "error names the exclusion: {err}"
        );
    }

    #[test]
    fn unquoted_trailing_zero_pin_loses_spelling() {
        // A bare `4.70` parses as a YAML float, not a string: the
        // spelling is lost at parse time (serde_yaml keeps only
        // the f64), so the pin reads "4.7". Quote pins like 4.70.
        // The queue-time note names the effective pin, so the loss
        // is visible, not silent.
        let cfg = load_config_text("package_overrides:\n  foo:\n    pin: 4.70\n").unwrap();
        assert_eq!(
            cfg.package_override("foo").unwrap().pin.as_deref(),
            Some("4.7")
        );
    }

    #[test]
    fn package_overrides_rejects_unknown_keys() {
        // Unknown override key.
        assert!(load_config_text("package_overrides:\n  foo:\n    bogus: 1\n").is_err());
        // Unknown track key.
        assert!(
            load_config_text("package_overrides:\n  foo:\n    track:\n      bogus: x\n").is_err()
        );
        // A near-miss top-level key is still the allowlist's job.
        assert!(load_config_text("package_override:\n  foo:\n    pin: 1.0\n").is_err());
    }

    #[test]
    fn source_binaries_allow_parses_and_rejects() {
        // The allowlist alone is a valid override, combines with
        // other fields in either order, and the section keeps
        // parsing after the list (next package, top-level key).
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware.bin\n      - blob.fw\n    pin: 1.0\n  bar:\n    pin: 2.0\n    source_binaries_allow:\n      - only.mo\nconcurrency: 4\n",
        )
        .unwrap();
        assert_eq!(
            cfg.package_override("foo").unwrap().source_binaries_allow,
            vec!["firmware.bin".to_string(), "blob.fw".to_string()]
        );
        assert_eq!(
            cfg.package_override("bar").unwrap().source_binaries_allow,
            vec!["only.mo".to_string()]
        );
        assert_eq!(cfg.concurrency, 4);
        // The list composes with a `track:` map in either
        // order, and comments/blank lines inside it load.
        for text in [
            "package_overrides:\n  foo:\n    track:\n      registry: pypi\n    source_binaries_allow:\n      - firmware.bin\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      # shipped blob\n      - firmware.bin\n\n    track:\n      registry: pypi\n",
        ] {
            let cfg = load_config_text(text).unwrap();
            let entry = cfg.package_override("foo").unwrap();
            assert_eq!(
                entry.source_binaries_allow,
                vec!["firmware.bin".to_string()]
            );
            assert!(entry.track.is_some());
        }
        // A colon in an exact file name is a name, not a mapping.
        assert!(
            load_config_text(
                "package_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware:blob.bin\n"
            )
            .is_ok()
        );
        // Empty list, scalar value, duplicates, paths, globs,
        // empty/blank names, and non-string items all fail load.
        for text in [
            "package_overrides:\n  foo:\n    source_binaries_allow:\n    pin: 1.0\n",
            "package_overrides:\n  foo:\n    source_binaries_allow: firmware.bin\n",
            "package_overrides:\n  foo:\n    source_binaries_allow: null\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware.bin\n      - firmware.bin\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - sub/firmware.bin\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"sub\\\\firmware.bin\"\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"firmware\\n.bin\"\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"*.bin\"\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"\"\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - 123\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      firmware.bin: 1\n",
            "package_overrides:\n  foo:\n    source_binaries_allow:\n    - firmware.bin\n",
        ] {
            assert!(load_config_text(text).is_err(), "{text:?} must fail load");
        }
        // Dead entries fail load too: listing metadata the scan
        // never judges, the service-generated form (the leg
        // matches the plain name), and names that are not
        // prebuilt binary artifacts at all exempt nothing.
        for name in [
            "_link",
            "_aggregate",
            "_service",
            "_service:download_files:firmware.bin",
            "_service:download_files:_link",
            "foo.spec",
            "foo-2.0.tar.gz",
            "firmware.hex",
            "notes.txt",
        ] {
            let text =
                format!("package_overrides:\n  foo:\n    source_binaries_allow:\n      - {name}\n");
            assert!(load_config_text(&text).is_err(), "{name:?} must fail load");
        }
        // The generated form points at the plain name to list.
        let err = load_config_text(
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - _service:download_files:firmware.bin\n",
        )
        .unwrap_err();
        assert!(
            err.0.contains("plain file name") && err.0.contains("firmware.bin"),
            "{err}"
        );
        // A generated metadata/non-artifact name is dead in
        // plain form too: the diagnostic says remove it, never
        // recommends listing a name validation then rejects.
        for name in [
            "_service:download_files:_link",
            "_service:download_files:notes.txt",
        ] {
            let text =
                format!("package_overrides:\n  foo:\n    source_binaries_allow:\n      - {name}\n");
            let err = load_config_text(&text).unwrap_err();
            assert!(
                err.0.contains("remove the entry") && !err.0.contains("list the plain"),
                "{name}: {err}"
            );
        }
        // A misindented allowlist item names the required
        // indentation, for both allowlist fields.
        for field in ["source_binaries_allow", "soname_removal_allow"] {
            let text = format!("package_overrides:\n  foo:\n    {field}:\n    - firmware.bin\n");
            let err = load_config_text(&text).unwrap_err();
            assert!(
                err.0.contains("allowlist items must be indented 6 spaces"),
                "{field}: {err}"
            );
        }
    }

    #[test]
    fn package_overrides_rejects_malformed() {
        // An override that names no field.
        assert!(load_config_text("package_overrides:\n  foo:\n").is_err());
        // A track that names no field.
        assert!(load_config_text("package_overrides:\n  foo:\n    track:\n").is_err());
        // An empty skip reason.
        assert!(load_config_text("package_overrides:\n  foo:\n    skip: \"\"\n").is_err());
        // A bad regex.
        assert!(
            load_config_text("package_overrides:\n  foo:\n    track:\n      tag_regex: \"[\"\n")
                .is_err()
        );
        // An unknown registry.
        assert!(
            load_config_text("package_overrides:\n  foo:\n    track:\n      registry: bogus\n")
                .is_err()
        );
        // An unknown forge.
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: gitlab\n      repo: owner/repo\n"
        )
        .is_err());
        // A forge without a repo, and a repo without a forge.
        assert!(
            load_config_text("package_overrides:\n  foo:\n    track:\n      forge: github\n")
                .is_err()
        );
        assert!(
            load_config_text("package_overrides:\n  foo:\n    track:\n      repo: owner/repo\n")
                .is_err()
        );
        // A bad repo shape.
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: not-a-repo\n"
        )
        .is_err());
        // Repo segments the releases checker would reject fail
        // load too: the same grammar, enforced at config load —
        // a `?` would rewrite the checker's request URL, a
        // dot-only segment names no repository, `!` is not a
        // repository-name character.
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/repo?per_page=1\n"
        )
        .is_err());
        assert!(
            load_config_text(
                "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: ../repo\n"
            )
            .is_err()
        );
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/..\n"
        )
        .is_err());
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/repo!\n"
        )
        .is_err());
        // tag_prefix and tag_regex are alternatives.
        assert!(load_config_text(
            "package_overrides:\n  foo:\n    track:\n      tag_prefix: foo-v\n      tag_regex: ^foo-v\n"
        )
        .is_err());
        // A subdirectory track is known but unsupported.
        assert!(
            load_config_text(
                "package_overrides:\n  foo:\n    track:\n      subdirectory: crates/foo\n"
            )
            .is_err()
        );
        // A package cannot lockstep with itself.
        assert!(
            load_config_text(
                "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: foo\n"
            )
            .is_err()
        );
        // A lockstep partner outside the watch list.
        assert!(
            load_config_text(
                "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: baz\n"
            )
            .is_err()
        );
        // A lockstep partner that is excluded.
        assert!(load_config_text(
            "packages:\n  - foo\n  - bar\nexclusions:\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n"
        )
        .is_err());
        // A lockstep partner that is skipped.
        assert!(load_config_text(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  bar:\n    skip: never bump\n"
        )
        .is_err());
        // A pin with whitespace is not a version.
        assert!(load_config_text("package_overrides:\n  foo:\n    pin: \"4.7 beta\"\n").is_err());
        // A package entry must be a mapping, not a scalar.
        assert!(load_config_text("package_overrides:\n  foo: bar\n").is_err());
        // A duplicate package, and a duplicate field.
        assert!(
            load_config_text("package_overrides:\n  foo:\n    pin: 1.0\n  foo:\n    pin: 2.0\n")
                .is_err()
        );
        assert!(
            load_config_text("package_overrides:\n  foo:\n    pin: 1.0\n    pin: 2.0\n").is_err()
        );
        // A field at package depth is a package key with a value.
        assert!(load_config_text("package_overrides:\n  pin: 1.0\n").is_err());
        // List items are not mappings.
        assert!(load_config_text("package_overrides:\n  - foo\n").is_err());
    }

    #[test]
    fn effective_priority_with_override_reads_the_override_once() {
        let cfg = load_config_text("priority_overrides:\n  - vim:security\n").unwrap();
        assert_eq!(
            cfg.effective_priority_with_override("vim", Priority::Routine),
            (Priority::Security, true)
        );
        assert_eq!(
            cfg.effective_priority_with_override("other", Priority::Routine),
            (Priority::Routine, false)
        );
    }

    #[test]
    fn set_priority_override_stores_and_reads_back() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "").unwrap();
        let stored = set_priority_override(&path, "vim", Priority::Security).unwrap();
        assert_eq!(stored, Priority::Security);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("priority_overrides:"), "config was: {text}");
        assert!(text.contains("vim:security"), "config was: {text}");
        assert_eq!(
            load_config_text(&text).unwrap().priority_override("vim"),
            Some(Priority::Security)
        );
    }

    #[test]
    fn set_priority_override_refuses_a_whitespace_handle_without_touching_the_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "concurrency: 3\n").unwrap();
        assert!(set_priority_override(&path, "my pkg", Priority::Security).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "concurrency: 3\n");
    }

    #[test]
    fn set_priority_override_refuses_an_invalid_result_without_touching_the_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "priority_overrides:\n  - vim:urgent\n").unwrap();
        assert!(set_priority_override(&path, "kernel", Priority::Hotfix).is_err());
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("vim:urgent")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replace_config_refuses_to_drop_extended_attributes() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "packages: []\n").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        rustix::fs::fsetxattr(
            &file,
            "user.freshcrab_test",
            b"kept",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        drop(file);
        let err = replace_config(&path, "packages: []\n", "packages: [foo]\n").unwrap_err();
        assert!(err.to_string().contains("extended attributes"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "packages: []\n");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn config_writer_refuses_native_and_inherited_acls() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        replace_config(&path, "# original", "# plain").unwrap();
        let add_acl = |path: &std::path::Path, rule: &str| {
            assert!(
                std::process::Command::new("/bin/chmod")
                    .args(["+a", rule])
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        add_acl(&path, "everyone allow read");
        assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "# plain");

        let plain = dir.path().join("plain.yaml");
        fs::write(&plain, "# plain").unwrap();
        add_acl(dir.path(), "everyone allow read,file_inherit");
        assert!(replace_config(&plain, "# plain", "# changed").is_err());
        assert_eq!(fs::read_to_string(plain).unwrap(), "# plain");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn config_writer_refuses_extended_access_acl() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        let file = fs::File::open(&path).unwrap();
        // Linux POSIX ACL v2: owner rw, named user r, owning group none, mask r, other none.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, 65534),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        rustix::fs::fsetxattr(
            &file,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "# original");
        assert_eq!(
            rustix::fs::fgetxattr_query(fs::File::open(&path).unwrap(), "system.posix_acl_access")
                .unwrap(),
            acl.len()
        );
        // Only the replacement inherits this ACL; the existing file is plain.
        let plain = dir.path().join("plain.yaml");
        fs::write(&plain, "# plain").unwrap();
        rustix::fs::fsetxattr(
            fs::File::open(dir.path()).unwrap(),
            "system.posix_acl_default",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert!(replace_config(&plain, "# plain", "# changed").is_err());
        assert_eq!(fs::read_to_string(plain).unwrap(), "# plain");
    }

    #[test]
    fn config_fifo_is_rejected_without_waiting_for_a_peer() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        assert!(
            std::process::Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tx.send(
                load_config(path.to_str().unwrap()).is_err()
                    && set_priority_override(&path, "vim", Priority::Security).is_err()
                    && replace_config(&path, "", "# new").is_err(),
            )
            .unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn symlinked_config_loads_but_editors_refuse_it() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let link = dir.path().join("link.yaml");
        fs::write(&path, "packages:\n  - foo\n").unwrap();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            load_config(link.to_str().unwrap()).unwrap().packages,
            ["foo"]
        );
        assert!(read_editable_config(&link).is_err());
        assert!(set_priority_override(&link, "foo", Priority::Security).is_err());
        assert!(link.is_symlink());
        assert_eq!(fs::read_to_string(path).unwrap(), "packages:\n  - foo\n");
    }

    #[test]
    fn config_replacement_preserves_setgid() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o2640)).unwrap();
        replace_config(&path, "# original", "# new").unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o2640
        );
    }

    #[test]
    fn config_replacement_rejects_stripped_setgid() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        assert!(
            persist_checked_config(&file, &tmp, &path, 0o2640, |tmp, path| {
                crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
            })
            .is_err()
        );
        assert_eq!(fs::read_to_string(path).unwrap(), "# original");
        assert!(!tmp.try_exists().unwrap());
    }

    #[test]
    fn config_replacement_rejects_hardlinked_scratch_and_removes_only_its_name() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let link = dir.path().join("other");
        fs::write(&path, "# original").unwrap();
        let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
        fs::hard_link(&tmp, &link).unwrap();
        let err = persist_checked_config(&file, &tmp, &path, 0o600, |tmp, path| {
            crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(path).unwrap(), "# original");
        assert_eq!(fs::read_to_string(link).unwrap(), "# checked");
        assert!(!tmp.try_exists().unwrap());
    }

    #[test]
    fn config_replacement_rejects_swapped_scratch_path() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
        fs::remove_file(&tmp).unwrap();
        fs::write(&tmp, "# other").unwrap();
        assert!(
            persist_checked_config(&file, &tmp, &path, 0o600, |tmp, path| {
                crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
            })
            .is_err()
        );
        assert_eq!(fs::read_to_string(path).unwrap(), "# original");
        assert_eq!(fs::read_to_string(tmp).unwrap(), "# other");
    }

    #[test]
    fn failed_config_rename_preserves_original_and_cleans_scratch() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "# original").unwrap();
        assert!(
            replace_config_with(&path, "# original", "# new", |tmp, path| {
                assert_eq!(fs::read_to_string(tmp).unwrap(), "# new");
                crate::atomic::rename_tmp_file(tmp, &path.join("not-a-directory")).map(|_| ())
            })
            .is_err()
        );
        assert_eq!(fs::read_to_string(path).unwrap(), "# original");
        assert_eq!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path()).unwrap(),
            ["config.yaml"]
        );
    }

    #[test]
    fn set_priority_override_refuses_a_missing_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("missing.yaml");
        assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn override_line_handle_names_nothing_for_a_whitespace_handle() {
        // The matcher and the validator agree: a line naming a
        // whitespace handle is not an override entry, so the upsert
        // never replaces it in place.
        assert_eq!(override_line_handle("  - \"foo bar:routine\""), None);
        assert_eq!(override_line_handle("  - foo:routine"), Some("foo"));
        assert_eq!(override_line_handle("  - obs:123:hotfix"), Some("obs:123"));
    }

    #[test]
    fn effective_priority_override_wins() {
        let cfg = load_config_text("priority_overrides:\n  - vim:security\n").unwrap();
        assert_eq!(
            cfg.effective_priority("vim", Priority::Routine),
            Priority::Security
        );
        assert_eq!(
            cfg.effective_priority("other", Priority::Routine),
            Priority::Routine
        );
        assert_eq!(cfg.priority_override("vim"), Some(Priority::Security));
        assert_eq!(cfg.priority_override("other"), None);
    }

    #[test]
    fn upsert_priority_override_text() {
        // No list yet: the list is appended at the end of the file.
        let out = upsert_priority_override("", "vim", Priority::Security);
        assert_eq!(out, "priority_overrides:\n  - vim:security\n");
        assert!(load_config_text(&out).is_ok());
        // An existing list gains the entry after its last item,
        // and other keys are untouched.
        let out = upsert_priority_override(
            "concurrency: 3\npriority_overrides:\n  - kernel:hotfix\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "concurrency: 3\npriority_overrides:\n  - kernel:hotfix\n  - vim:security\n"
        );
        assert!(load_config_text(&out).is_ok());
        // Replacing the entry for a handle already listed.
        let out = upsert_priority_override(
            "priority_overrides:\n  - vim:routine\n  - kernel:hotfix\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:\n  - vim:security\n  - kernel:hotfix\n"
        );
        assert!(load_config_text(&out).is_ok());
        // A list followed by another key: the entry goes before
        // the next key, not at the end of the file.
        let out = upsert_priority_override(
            "priority_overrides:\n  - kernel:hotfix\nconcurrency: 3\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:\n  - kernel:hotfix\n  - vim:security\nconcurrency: 3\n"
        );
        assert!(load_config_text(&out).is_ok());
        // A review-ref handle (colons inside) round-trips.
        let out = upsert_priority_override("", "obs:123", Priority::Hotfix);
        assert_eq!(out, "priority_overrides:\n  - obs:123:hotfix\n");
        assert!(load_config_text(&out).is_ok());
        // A hand-written item at another indentation is replaced
        // in place, keeping its indent, not duplicated.
        let out = upsert_priority_override(
            "priority_overrides:\n    - vim:routine\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides:\n    - vim:security\n");
        assert_eq!(
            load_config_text(&out).unwrap().priority_override("vim"),
            Some(Priority::Security)
        );
        // A later duplicate for the handle is dropped with the replace.
        let out = upsert_priority_override(
            "priority_overrides:\n  - vim:routine\n  - kernel:hotfix\n  - vim:hotfix\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:\n  - vim:security\n  - kernel:hotfix\n"
        );
        assert!(load_config_text(&out).is_ok());
        // A 0-indent item is replaced in place too: the list
        // runs past it to the next top-level key.
        let out = upsert_priority_override(
            "priority_overrides:\n- vim:routine\nconcurrency: 3\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides:\n- vim:security\nconcurrency: 3\n");
        assert_eq!(
            load_config_text(&out).unwrap().priority_override("vim"),
            Some(Priority::Security)
        );
        // A handle that prefixes another handle is never confused
        // with it: `gitea` does not replace the
        // `gitea:owner/repo#1` entry.
        let out = upsert_priority_override(
            "priority_overrides:\n  - gitea:owner/repo#1:routine\n",
            "gitea",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:\n  - gitea:owner/repo#1:routine\n  - gitea:security\n"
        );
        let config = load_config_text(&out).unwrap();
        assert_eq!(config.priority_override("gitea"), Some(Priority::Security));
        assert_eq!(
            config.priority_override("gitea:owner/repo#1"),
            Some(Priority::Routine)
        );
        // A header carrying a trailing comment is still found:
        // the upsert replaces in place instead of appending a
        // second list.
        let out = upsert_priority_override(
            "priority_overrides:  # per-package priorities\n  - vim:routine\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:  # per-package priorities\n  - vim:security\n"
        );
        assert!(load_config_text(&out).is_ok());
        // A quoted entry names the same handle: the loader
        // unquotes list items, so the upsert must too.
        let out = upsert_priority_override(
            "priority_overrides:\n  - \"vim:routine\"\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides:\n  - vim:security\n");
        assert_eq!(
            load_config_text(&out).unwrap().priority_override("vim"),
            Some(Priority::Security)
        );
        let out = upsert_priority_override(
            "priority_overrides:\n  - 'vim:routine'\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides:\n  - vim:security\n");
        assert!(load_config_text(&out).is_ok());
        // A 0-indent comment line inside the list does not end
        // it: items below the comment still belong to the list.
        let out = upsert_priority_override(
            "priority_overrides:\n  - kernel:hotfix\n# keep vim low\n  - vim:routine\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "priority_overrides:\n  - kernel:hotfix\n# keep vim low\n  - vim:security\n"
        );
        assert!(load_config_text(&out).is_ok());
        // A space before the colon is still the list header:
        // the loader splits on the first colon and trims the key.
        let out = upsert_priority_override(
            "priority_overrides :\n  - vim:routine\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides :\n  - vim:security\n");
        assert!(load_config_text(&out).is_ok());
        // An indented `priority_overrides:` is an `observer:`
        // subkey, not the top-level list: the upsert leaves it
        // alone and appends the top-level list. (The fixture
        // itself fails load — `priority_overrides` is not an
        // observer key — so only the text is asserted here.)
        let out = upsert_priority_override(
            "observer:\n  priority_overrides:\n    - vim:routine\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(
            out,
            "observer:\n  priority_overrides:\n    - vim:routine\n\npriority_overrides:\n  - vim:security\n"
        );
        // A trailing comment on the replaced entry is kept.
        let out = upsert_priority_override(
            "priority_overrides:\n  - vim:routine  # pinned low\n",
            "vim",
            Priority::Security,
        );
        assert_eq!(out, "priority_overrides:\n  - vim:security  # pinned low\n");
        assert!(load_config_text(&out).is_ok());
    }

    /// Inputs outside the subset are rejected: the pre-pass and
    /// the parser together refuse them.
    #[test]
    fn subset_rejects_yaml_beyond_the_subset() {
        // Inline flow syntax is not in the subset (runbook).
        assert!(load_config_text("packages: [foo, bar]\n").is_err());
        assert!(load_config_text("observer: {token_cap: 1}\n").is_err());
        // A `+` sign is not an integer in the subset.
        assert!(load_config_text("concurrency: +3\n").is_err());
        // YAML 1.1 booleans are not booleans here.
        assert!(load_config_text("kill_switch: True\n").is_err());
        assert!(load_config_text("kill_switch: TRUE\n").is_err());
        assert!(load_config_text("kill_switch: False\n").is_err());
        // Non-decimal integers are not integers here.
        assert!(load_config_text("concurrency: 0x10\n").is_err());
        assert!(load_config_text("concurrency: 0o17\n").is_err());
        assert!(load_config_text("concurrency: 0b101\n").is_err());
        assert!(load_config_text("concurrency: -0x10\n").is_err());
        // Anchors, aliases, tags and block scalars are not in the subset.
        assert!(load_config_text("concurrency: &a 3\n").is_err());
        assert!(load_config_text("packages:\n  - &a foo\n  - *a\n").is_err());
        assert!(load_config_text("concurrency: !foo 3\n").is_err());
        assert!(load_config_text("home_project: |\n  home:foo\n").is_err());
        // Document markers are not in the subset.
        assert!(load_config_text("---\nconcurrency: 3\n").is_err());
        assert!(load_config_text("concurrency: 3\n...\n").is_err());
        // Quoted keys are not in the subset (the parser reads the
        // quotes as part of the key, so the key is unknown).
        assert!(load_config_text("\"concurrency\": 3\n").is_err());
        // An indented line outside a section is not a continuation:
        // a plain scalar does not fold onto the next line.
        assert!(load_config_text("bugzilla_search: product:openSUSE\n  Tumbleweed\n").is_err());
        // A bare null is not an integer here.
        assert!(load_config_text("concurrency: null\n").is_err());
        // A list entry must be a string, not a number.
        assert!(load_config_text("packages:\n  - 42\n").is_err());
    }

    /// Continuations and misplaced list items are rejected: a
    /// plain scalar never folds onto the next line.
    #[test]
    fn subset_rejects_continuations_and_misplaced_items() {
        // A plain scalar does not fold onto the next line, inside a
        // section or at the top level.
        assert!(load_config_text("observer:\n  budget_file: foo\n    bar\n").is_err());
        assert!(load_config_text("bugzilla_search: foo\n  - bar\n").is_err());
        // A list item needs a preceding `key:` with no value.
        assert!(load_config_text("- foo\n").is_err());
        assert!(load_config_text("concurrency: 3\n  - foo\n").is_err());
        assert!(load_config_text("observer:\n  - foo\n").is_err());
        // A bare list marker is not an item.
        assert!(load_config_text("packages:\n  -\n").is_err());
        // A line without `key: value` is not a continuation.
        assert!(load_config_text("concurrency: 3\n  Tumbleweed\n").is_err());
    }

    /// An explicit null is not an empty value: a list/section key
    /// with `null` fails, while a bare `key:` still means empty.
    #[test]
    fn subset_explicit_null_is_not_empty() {
        assert!(load_config_text("packages: null\n").is_err());
        assert!(load_config_text("packages: ~\n").is_err());
        assert!(load_config_text("observer: null\n").is_err());
        assert!(load_config_text("planner: null\n").is_err());
        assert!(load_config_text("observer:\n  prices: null\n").is_err());
        assert!(load_config_text("targets: null\n").is_err());
        // The Jira list keys are covered too: an explicit null
        // must fail, not fall through to a silent empty.
        assert!(load_config_text("jira_assignees: null\n").is_err());
        assert!(load_config_text("jira_projects: null\n").is_err());
        assert!(load_config_text("jira_projects: ~\n").is_err());
        let cfg = load_config_text("packages:\n").unwrap();
        assert!(cfg.packages.is_empty());
        let cfg = load_config_text("observer:\n").unwrap();
        assert_eq!(cfg.observer, ObserverSettings::default());
        // `prices:` with no entries is an empty price list.
        let cfg = load_config_text("observer:\n  prices:\n").unwrap();
        assert!(cfg.observer.model_prices.is_empty());
    }

    /// Inert YAML is not in the subset: an anchor line on its own
    /// and a byte-order mark both fail.
    #[test]
    fn subset_rejects_inert_yaml() {
        assert!(load_config_text("&a\nconcurrency: 3\n").is_err());
        assert!(load_config_text("\u{feff}concurrency: 3\n").is_err());
    }

    /// A complex key is rejected. noyalib's mapping keys are strings,
    /// so a sequence key fails at parse time and the error no longer
    /// names the key; the contract is the rejection, not the name.
    #[test]
    fn subset_complex_keys_are_rejected() {
        assert!(load_config_text("[foo]: 1\n").is_err());
    }

    /// Refused numeric spellings are named in the diagnostic:
    /// each branch has already proven the raw is sign+digits
    /// or a non-decimal integer, so no credential can ride
    /// there and the operator sees the spelling to fix.
    #[test]
    fn subset_refused_numeric_spellings_are_named() {
        for spelling in ["+3", "0x1F", "0o17", "0b101"] {
            let err = load_config_text(&format!("bugzilla_search: {spelling}\n")).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("unsupported value syntax: \"{spelling}\"")),
                "got: {err}"
            );
        }
    }

    /// Leading-zero integers are refused by the pre-pass in every
    /// position: YAML would read `010` as a string, so string
    /// fields and list items would silently load it without the
    /// refusal.
    #[test]
    fn subset_rejects_leading_zero_integers() {
        // Shape-proven refused spellings are named, like the
        // boolean literals: sign+digits carries no credential
        // and redacting it hides the spelling to fix.
        for spelling in ["010", "-010"] {
            let err = load_config_text(&format!("bugzilla_search: {spelling}\n")).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("leading-zero integer \"{spelling}\"")),
                "got: {err}"
            );
        }
        assert!(load_config_text("concurrency: 010\n").is_err());
        assert!(load_config_text("concurrency: -010\n").is_err());
        assert!(load_config_text("bugzilla_search: 010\n").is_err());
        assert!(load_config_text("packages:\n  - 010\n").is_err());
        // A lone `0` and a scalar that merely starts with `0` are untouched.
        assert!(load_config_text("concurrency: 10\n").is_ok());
        assert!(load_config_text("daily_sr_cap: 0\n").is_ok());
        assert!(load_config_text("concurrency: 0.5\n").is_err());
        assert!(load_config_text("bugzilla_search: 010abc\n").is_ok());
    }

    /// Anchors, aliases and tags on keys escape the value checks, so
    /// the pre-pass refuses them on the key itself.
    #[test]
    fn subset_rejects_anchors_and_tags_on_keys() {
        assert!(load_config_text("&a packages:\n  - foo\n").is_err());
        assert!(load_config_text("!tag packages:\n  - foo\n").is_err());
        assert!(load_config_text("*a packages:\n  - foo\n").is_err());
    }

    /// An empty key is named as such instead of surfacing as an
    /// unknown key `"null"`.
    #[test]
    fn subset_rejects_empty_key() {
        let err = load_config_text(": value\n").unwrap_err();
        assert!(err.to_string().contains("empty key"), "got: {err}");
    }

    /// An unbalanced quote is a parse error, never a literal
    /// string.
    #[test]
    fn subset_rejects_unbalanced_quotes() {
        assert!(load_config_text("bugzilla_search: \"abc\n").is_err());
        assert!(load_config_text("bugzilla_search: 'abc\n").is_err());
    }

    /// YAML 1.1 booleans are rejected even
    /// for string fields — the library reads them as booleans, so the
    /// pre-pass refuses them and a string field must quote them.
    /// (Without the branch, `True` would load as a boolean, so
    /// `kill_switch: True` would be accepted and
    /// `bugzilla_search: True` would fail with `expected a
    /// string` — the opposite of the subset rule.)
    #[test]
    fn subset_yaml11_booleans_must_be_quoted_for_strings() {
        // Every refused spelling is named in the diagnostic:
        // the four are known literals, never redacted away.
        for literal in ["True", "TRUE", "False", "FALSE"] {
            let err = load_config_text(&format!("bugzilla_search: {literal}\n")).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("unsupported boolean \"{literal}\"")),
                "got: {err}"
            );
        }
        // Quoted, it loads as a string.
        let cfg = load_config_text("bugzilla_search: \"True\"\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "True");
        // Boolean fields take only lowercase true/false.
        assert!(load_config_text("kill_switch: True\n").is_err());
        let cfg = load_config_text("kill_switch: true\n").unwrap();
        assert!(cfg.kill_switch);
    }

    /// An unquoted `: ` inside a value fails fast
    /// with a line number instead of failing the whole document in
    /// the library with a generic error.
    #[test]
    fn subset_colon_space_in_value_fails_with_line() {
        let err = load_config_text("home_project: foo: bar\n").unwrap_err();
        assert!(err.to_string().contains("line 1"), "got: {err}");
        let err = load_config_text("concurrency: 3\nbugzilla_search: a: b\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        // Quoted values may contain `: `.
        let cfg = load_config_text("bugzilla_search: \"a: b\"\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "a: b");
    }

    /// Document markers with trailing content and
    /// `%` directives are rejected in the pre-pass.
    #[test]
    fn subset_inline_markers_and_directives_rejected() {
        assert!(load_config_text("--- concurrency: 3\n").is_err());
        assert!(load_config_text("concurrency: 3\n... trailing\n").is_err());
        assert!(load_config_text("%TAG ! tag:example\nconcurrency: 3\n").is_err());
        assert!(load_config_text("%YAML 1.2\nconcurrency: 3\n").is_err());
    }

    /// Duplicate keys and spaced keys fail with a
    /// line number, at the top level and inside sections.
    #[test]
    fn subset_duplicate_and_spaced_keys_fail_with_line() {
        let err = load_config_text("concurrency: 3\nconcurrency: 4\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("line 2: duplicate key concurrency"),
            "got: {err}"
        );
        // A top-level key repeated after a section is still a duplicate.
        let err = load_config_text("concurrency: 3\nobserver:\n  token_cap: 1\nconcurrency: 4\n")
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("line 4: duplicate key concurrency"),
            "got: {err}"
        );
        let err = load_config_text("observer:\n  token_cap: 1\n  token_cap: 2\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("line 3: duplicate key token_cap (first defined on line 2)"),
            "got: {err}"
        );
        // A repeated package name is not a snake_case key: the
        // diagnostic names the package entry and both lines
        // instead of echoing the name as "<redacted>".
        let err = load_config_text(
            "package_overrides:\n  ffmpeg-4:\n    pin: 1\n  ffmpeg-4:\n    pin: 2\n",
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("line 4: duplicate package_overrides entry (first defined on line 2)"),
            "got: {err}"
        );
        assert!(!err.to_string().contains("<redacted>"), "got: {err}");
        // A repeated per-host key: host_suffix uppercases the
        // host, so the key is not snake_case either. The
        // diagnostic identifies the per-host setting and both
        // lines, keeping the suffix redacted.
        let err = load_config_text(
            "github_repos_GHE_EXAMPLE_COM:\n  - owner/repo\ngithub_repos_GHE_EXAMPLE_COM:\n  - owner/other\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "line 3: duplicate key github_repos_<redacted> (first defined on line 1)"
            ),
            "got: {err}"
        );
        assert!(!err.to_string().contains("GHE_EXAMPLE_COM"), "got: {err}");
        // Every duplicate diagnostic in the pre-pass locates
        // the pair: section, override-field and track-field
        // duplicates carry the first definition line too.
        let err =
            load_config_text("package_overrides:\n  foo:\n    pin: 1\n    pin: 2\n").unwrap_err();
        assert!(
            err.to_string().contains(
                "line 4: duplicate package_overrides field \"pin\" (first defined on line 3)"
            ),
            "got: {err}"
        );
        let err = load_config_text(
            "package_overrides:\n  foo:\n    track:\n      registry: pypi\n      registry: npm\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "line 5: duplicate package_overrides track field \"registry\" (first defined on line 4)"
            ),
            "got: {err}"
        );
        let err = load_config_text("my key: 3\n").unwrap_err();
        assert!(
            err.to_string().contains("line 1: invalid key"),
            "got: {err}"
        );
        let err = load_config_text("observer:\n  my key: 3\n").unwrap_err();
        assert!(
            err.to_string().contains("line 2: invalid key"),
            "got: {err}"
        );
    }

    /// The `+` guard only rejects valid integer
    /// spellings; `+3abc` is a string.
    #[test]
    fn subset_plus_guard_only_rejects_integers() {
        assert!(load_config_text("concurrency: +3\n").is_err());
        let cfg = load_config_text("bugzilla_search: +3abc\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "+3abc");
        let cfg = load_config_text("packages:\n  - +3abc\n").unwrap();
        assert_eq!(cfg.packages, vec!["+3abc".to_string()]);
        // `+`-signed non-decimal integers must fail
        // like their unsigned forms — the library resolves them.
        assert!(load_config_text("concurrency: +0x10\n").is_err());
        assert!(load_config_text("concurrency: +0o17\n").is_err());
        assert!(load_config_text("concurrency: +0b101\n").is_err());
    }

    /// A trailing `:` in an unquoted value
    /// fails fast with a line number, like an unquoted `: ` does.
    #[test]
    fn subset_trailing_colon_in_value_fails_with_line() {
        let err = load_config_text("home_project: foo:\n").unwrap_err();
        assert!(err.to_string().contains("line 1"), "got: {err}");
    }

    /// A `key:value`
    /// line with no space after the colon is not a mapping in YAML,
    /// so the pre-pass fails it fast with the line number instead of
    /// leaving it to the library.
    #[test]
    fn subset_colon_without_space_fails_with_line() {
        let err = load_config_text("concurrency:3\n").unwrap_err();
        assert!(err.to_string().contains("line 1"), "got: {err}");
        let err = load_config_text("bugzilla_search:foo\n").unwrap_err();
        assert!(err.to_string().contains("line 1"), "got: {err}");
        // The review's example: a `bar:baz` line inside a section.
        let err = load_config_text("observer:\n  budget_file: foo\n  bar:baz\n").unwrap_err();
        assert!(err.to_string().contains("line 3"), "got: {err}");
        // A colon without a space inside the value is still fine.
        let cfg = load_config_text("bugzilla_search: product:openSUSE\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "product:openSUSE");
        let cfg = load_config_text("bugzilla_search: \"a:b\"\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "a:b");
    }

    /// The non-decimal guard only
    /// rejects genuinely numeric spellings; invalid ones are plain
    /// strings in YAML and load as such.
    #[test]
    fn subset_non_decimal_guard_only_rejects_valid_spellings() {
        let cfg = load_config_text("bugzilla_search: 0xZZ\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0xZZ");
        let cfg = load_config_text("bugzilla_search: 0o89\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0o89");
        let cfg = load_config_text("bugzilla_search: 0b102\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0b102");
        let cfg = load_config_text("bugzilla_search: 0xG\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0xG");
        // Underscores are not digits in YAML 1.2 — the library reads
        // these as strings, so the guard lets them through.
        let cfg = load_config_text("bugzilla_search: 0x1_2\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0x1_2");
        let cfg = load_config_text("bugzilla_search: 0x1_\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0x1_");
        let cfg = load_config_text("bugzilla_search: 0x_1\n").unwrap();
        assert_eq!(cfg.bugzilla_search, "0x_1");
        // ...and in a numeric field they fall through to validate.
        let err = load_config_text("concurrency: 0x1_2\n").unwrap_err();
        assert!(
            err.to_string().contains("expected an integer"),
            "got: {err}"
        );
        let cfg = load_config_text("packages:\n  - 0xZZ\n").unwrap();
        assert_eq!(cfg.packages, vec!["0xZZ".to_string()]);
        // Valid spellings are still refused, signed or not.
        assert!(load_config_text("concurrency: 0x10\n").is_err());
        assert!(load_config_text("concurrency: 0X1f\n").is_err());
        assert!(load_config_text("concurrency: 0o17\n").is_err());
        assert!(load_config_text("concurrency: 0b101\n").is_err());
        assert!(load_config_text("concurrency: -0x10\n").is_err());
        assert!(load_config_text("concurrency: +0x10\n").is_err());
    }

    /// A bare `targets:` parses as Null and must get the
    /// precise must-list error, not the generic expected-a-list.
    #[test]
    fn targets_bare_null_gets_must_list_error() {
        let err = load_config_text("targets:\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("targets: must list at least one target"),
            "got: {err}"
        );
    }

    /// The empty-sequence arm of `require_targets` is
    /// unreachable via `load_config_text` — the pre-pass refuses the
    /// flow brackets — so pin the refusal instead of the arm.
    #[test]
    fn targets_empty_sequence_unreachable_via_load() {
        let err = load_config_text("targets: []\n").unwrap_err();
        assert!(err.to_string().contains("line 1"), "got: {err}");
    }

    /// A `key:value` shape inside a list item fails fast for
    /// lists whose entries cannot contain a colon, while lists whose
    /// entries legitimately contain one are untouched.
    #[test]
    fn subset_list_item_colon_fails_fast_for_colon_free_lists() {
        // Example: a package name with a colon.
        let err = load_config_text("packages:\n  - foo:bar\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        let err = load_config_text("targets:\n  - foo:bar\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        let err = load_config_text("exclusions:\n  - foo:bar\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        let err = load_config_text("bugzilla_assignees:\n  - alice:foo@example.com\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        // A Jira project key cannot contain a colon, so a `:` in a
        // jira_projects item is the same mistyped mapping.
        // The pre-pass names it, not the project-key validator
        // below: without the guard the load still fails, but with
        // the key-shape message instead of the line-numbered typo.
        let err = load_config_text("jira_projects:\n  - FACTORY:FOO\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "got: {err}");
        assert!(err.to_string().contains("is not a mapping"), "got: {err}");
        // An accountId legitimately contains a colon, so
        // jira_assignees stays out of the guard.
        let cfg = load_config_text("jira_assignees:\n  - 557058:f14b7e17\n").unwrap();
        assert_eq!(cfg.jira_assignees, vec!["557058:f14b7e17".to_string()]);
        // A quoted item is literal: it passes the pre-pass, and
        // the packages judge then refuses it as a project-shaped
        // bare entry (not the line-numbered typo message).
        let err = load_config_text("packages:\n  - \"foo:bar\"\n").unwrap_err();
        assert!(
            err.to_string().contains("invalid packages entry"),
            "got: {err}"
        );
        // Colon-bearing lists are untouched.
        let cfg = load_config_text("forges:\n  - obs:instance\n").unwrap();
        assert_eq!(cfg.forges.len(), 1);
        let cfg = load_config_text("hygiene_projects:\n  - home:foo\n").unwrap();
        assert_eq!(cfg.hygiene_projects, vec!["home:foo".to_string()]);
        let cfg = load_config_text("priority_overrides:\n  - obs:123:security\n").unwrap();
        assert_eq!(cfg.priority_overrides.len(), 1);
        let cfg = load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n",
        )
        .unwrap();
        assert!(cfg.observer.model_prices.contains_key("test-model"));
    }
}
