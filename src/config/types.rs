use super::*;

/// Error raised when the configuration is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

pub(crate) const KNOWN_KEYS: &[&str] = &[
    "packages",
    "exclusions",
    "watch_all_packages",
    "targets",
    "leap_cves",
    "concurrency",
    "daily_sr_cap",
    "batch_min_size",
    "git_snapshot_min_age_days",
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
    "review_comment_stage",
    "review_request_changes_stage",
    "review_accept_stage",
    "review_follow_up_stage",
    "incoming_poll",
    "releaser_mode",
    "trust",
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
    "github_queue_orgs",
    "github_queue_repos",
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

/// How far one surface may go without a human: `agent`
/// acts autonomously, `audit` prepares the exact act with
/// its evidence and waits for a human click, `human`
/// escalates and acts on nothing. The `trust:` section
/// sets one per surface; defaults preserve the behaviour
/// before the section existed. A reload may move a
/// surface only toward `human` (see `ModeBoundary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustMode {
    Agent,
    Audit,
    Human,
}

impl TrustMode {
    pub fn label(self) -> &'static str {
        match self {
            TrustMode::Agent => "agent",
            TrustMode::Audit => "audit",
            TrustMode::Human => "human",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "agent" => Ok(TrustMode::Agent),
            "audit" => Ok(TrustMode::Audit),
            "human" => Ok(TrustMode::Human),
            other => Err(format!(
                "expected agent, audit, or human, got {:?}",
                shown_config_label(other)
            )),
        }
    }

    /// Permissiveness rank for the reload boundary.
    pub(crate) fn rank(self) -> u8 {
        match self {
            TrustMode::Human => 0,
            TrustMode::Audit => 1,
            TrustMode::Agent => 2,
        }
    }

    pub(crate) fn safer(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }

    /// The releaser surface is the existing releaser mode
    /// under trust names: disabled is human, dry-run is
    /// audit, live is agent.
    pub fn from_releaser(mode: ReleaserMode) -> Self {
        match mode {
            ReleaserMode::Disabled => TrustMode::Human,
            ReleaserMode::DryRun => TrustMode::Audit,
            ReleaserMode::Live => TrustMode::Agent,
        }
    }

    pub fn releaser_mode(self) -> ReleaserMode {
        match self {
            TrustMode::Human => ReleaserMode::Disabled,
            TrustMode::Audit => ReleaserMode::DryRun,
            TrustMode::Agent => ReleaserMode::Live,
        }
    }
}

/// The `trust:` section: one [`TrustMode`] per surface.
/// `incoming` and `decide` refuse `agent` at load: the
/// incoming poll is escalate-only and decisions are
/// human-only, so no transport exists to enable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustSettings {
    pub updater: TrustMode,
    pub review: TrustMode,
    pub releaser: TrustMode,
    pub notify: TrustMode,
    pub incoming: TrustMode,
    pub decide: TrustMode,
    pub unknown: TrustMode,
    pub mutations: TrustMode,
}

impl Default for TrustSettings {
    fn default() -> Self {
        TrustSettings {
            updater: TrustMode::Agent,
            review: TrustMode::Agent,
            releaser: TrustMode::Human,
            notify: TrustMode::Agent,
            incoming: TrustMode::Human,
            decide: TrustMode::Human,
            unknown: TrustMode::Agent,
            mutations: TrustMode::Agent,
        }
    }
}

impl TrustSettings {
    /// Every surface at `agent`: the identity for the
    /// safer-merge, and the published restriction's seed
    /// before any reload publishes a tighter surface.
    pub(crate) fn all_agent() -> Self {
        TrustSettings {
            updater: TrustMode::Agent,
            review: TrustMode::Agent,
            releaser: TrustMode::Agent,
            notify: TrustMode::Agent,
            incoming: TrustMode::Agent,
            decide: TrustMode::Agent,
            unknown: TrustMode::Agent,
            mutations: TrustMode::Agent,
        }
    }

    /// Every surface at `human`: the fail-closed reading
    /// when the ratcheted trust cannot be read at all.
    pub(crate) fn all_human() -> Self {
        TrustSettings {
            updater: TrustMode::Human,
            review: TrustMode::Human,
            releaser: TrustMode::Human,
            notify: TrustMode::Human,
            incoming: TrustMode::Human,
            decide: TrustMode::Human,
            unknown: TrustMode::Human,
            mutations: TrustMode::Human,
        }
    }

    pub(crate) fn safer(self, other: Self) -> Self {
        TrustSettings {
            updater: self.updater.safer(other.updater),
            review: self.review.safer(other.review),
            releaser: self.releaser.safer(other.releaser),
            notify: self.notify.safer(other.notify),
            incoming: self.incoming.safer(other.incoming),
            decide: self.decide.safer(other.decide),
            unknown: self.unknown.safer(other.unknown),
            mutations: self.mutations.safer(other.mutations),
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
    pub(crate) by_identity: BTreeMap<String, Priority>,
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
/// backend through a handover file — the daemon spawns no
/// worker container, and cleans specs itself in the
/// configured container image's isolated spec-cleaner
/// container (no worker variant cleans);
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
/// `anthropic/claude-opus-4-1`). Which fields a backend may
/// omit: `container_image` is required on every backend
/// (the daemon cleans specs with it; see the field), while
/// the handover backends (`muse`, `external`) may omit
/// `model`, `workdir_root`, and `egress_allowlist` for a
/// handover-only section — setting `model` and
/// `workdir_root` (with a valid model shape) alongside the
/// always-required image configures the opencode fallback
/// and then requires a non-empty `egress_allowlist` too.
/// `opencode` and `auto` require all of them, and their
/// model must have a price entry in `observer:` prices, or
/// the spend cannot be accounted.
/// No `Default` impl on purpose: a default value would carry
/// empty required fields that `require_agent` itself rejects, so
/// the only way to build one is through `require_agent` (tests
/// construct it literally with an explicit backend).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSettings {
    /// The agent command. Default `opencode`.
    pub command: String,
    /// The model the agent runs on, provider/model form. Required
    /// (valid shape, priced) for `opencode` and `auto`; a
    /// handover backend (`muse`, `external`) may omit it for a
    /// handover-only section, and setting it (valid shape)
    /// with `workdir_root` configures the opencode fallback.
    pub model: String,
    /// The container image. Required on every backend:
    /// opencode/auto run the agent in it, and the daemon
    /// cleans specs with its spec-cleaner in an isolated
    /// container for every backend (no worker variant
    /// cleans, so muse and external need it too).
    pub container_image: String,
    /// The root the spawner creates per-run workdirs under.
    /// Required for `opencode` and `auto`; a handover backend
    /// (`muse`, `external`) may omit it for a handover-only
    /// section, and setting it with a valid-shape `model`
    /// configures the opencode fallback.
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
    /// their own entries. A `127.0.0.1:<port>` entry lists a
    /// model server on the daemon host: plain-HTTP model API
    /// paths only, never CONNECT. Listing a host trusts it
    /// with whatever the worker sends, the provider key
    /// included.
    pub egress_allowlist: Vec<crate::worker_egress::EgressAllowEntry>,
}

/// Whether the three opencode fields configure the fallback
/// path, before the egress allowlist is considered: a valid
/// model shape, a container image, and a workdir root, none
/// blank. The one spelling `opencode_configured` and config
/// load share, so load can refuse a handover section whose
/// fallback fields are present but whose allowlist is not.
pub(crate) fn opencode_fields_configured(
    model: &str,
    container_image: &str,
    workdir_root: &str,
) -> bool {
    !model.trim().is_empty()
        && valid_model_name(model)
        && !container_image.trim().is_empty()
        && !workdir_root.trim().is_empty()
}

impl AgentSettings {
    /// Whether the opencode path can run from this section:
    /// a model, a container image, a workdir root, and a
    /// non-empty egress allowlist all present.
    /// A handover-only section (`muse`, `external`) leaves
    /// `model`, `workdir_root`, and the egress allowlist
    /// blank by design — `container_image` is still required
    /// on every backend for the daemon spec-cleaner step —
    /// so it answers false; the fallback to opencode is only
    /// available when those three are set (valid model shape)
    /// alongside the image.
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
        // `model` and `workdir_root` pass load unvalidated
        // (`container_image` is required non-blank on every
        // backend), so a handover-configured model like
        // `test model` or `a:b`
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
/// The default minimum age of a git snapshot update: HEAD
/// must sit this many days past the packaged snapshot
/// before a new snapshot queues. One home for the number:
/// the `Config::default` value, the `require_int` absent-key
/// default, and the watcher's own default read this.
pub const DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS: u32 = 30;

/// Validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub packages: Vec<String>,
    pub exclusions: Vec<String>,
    /// Scan all of Factory when the `packages` list is empty:
    /// `true` is the explicit broad opt-in, for the update
    /// poll, queue ingestion, and review discovery alike.
    /// Default `false`: with an empty `packages` list the
    /// scope is everything the acting user is involved in —
    /// maintained packages (direct or through a group), the
    /// incoming/review/declined queues, queued work, and the
    /// configured forge lists; see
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
    /// Minimum age of a git snapshot update, in days: a
    /// manual/localonly `tar_scm` package queues a new
    /// snapshot only when upstream HEAD's committer epoch is
    /// at least this far past the packaged snapshot's. The
    /// default is 30; 0 queues any moved HEAD whose epoch is
    /// not older than the packaged snapshot's.
    pub git_snapshot_min_age_days: u32,
    /// The most review actions one run may post, across both
    /// stages: the total bound the per-kind caps sit
    /// inside. Default: 25; 0 means unlimited (`None`); `Some(0)` must not be
    /// constructed — it denies all actions.
    pub max_review_actions_per_run: Option<u32>,
    /// The most review actions one day may post, across all runs.
    /// Default: 100; 0 means unlimited (`None`); `Some(0)` must not be constructed — it
    /// denies all actions.
    pub max_review_actions_per_day: Option<u32>,
    /// The most comments one run may post. Default: 15; 0 means unlimited (`None`);
    /// `Some(0)` must not be constructed — it denies all actions.
    pub max_comment_actions_per_run: Option<u32>,
    /// The most comments one day may post, across all runs.
    /// Default: 60; 0 means unlimited (`None`); `Some(0)` must not be constructed — it
    /// denies all actions.
    pub max_comment_actions_per_day: Option<u32>,
    /// The most request-changes reviews one run may post.
    /// Default: 10; 0 means unlimited (`None`); `Some(0)` must not be constructed — it
    /// denies all actions.
    pub max_request_changes_actions_per_run: Option<u32>,
    /// The most request-changes reviews one day may post, across
    /// all runs. Default: 40; 0 means unlimited (`None`); `Some(0)` must not be
    /// constructed — it denies all actions.
    pub max_request_changes_actions_per_day: Option<u32>,
    /// The most trivial-fix follow-ups one run may post.
    /// Default: 5; 0 means unlimited (`None`); `Some(0)` must not be constructed — it
    /// denies all actions.
    pub max_follow_up_actions_per_run: Option<u32>,
    /// The most trivial-fix follow-ups one day may post, across
    /// all runs. Default: 20; 0 means unlimited (`None`); `Some(0)` must not be
    /// constructed — it denies all actions.
    pub max_follow_up_actions_per_day: Option<u32>,
    /// The most accept-trivial accepts one run may post. Default: 15; 0 means unlimited
    /// (`None`); `Some(0)` must not be constructed — it denies all actions.
    pub max_accept_actions_per_run: Option<u32>,
    /// The most accept-trivial accepts one day may post, across
    /// all runs. Default: 60; 0 means unlimited (`None`); `Some(0)` must not be
    /// constructed — it denies all actions.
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
    /// The review-queue action stages. Each stage is off by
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
    /// The OBS incoming poll (`incoming_poll:`): each run
    /// reads the acting login's incoming-request queue and
    /// notifications through geectl and escalates every new
    /// request, comment, and review to the human with a
    /// proposed action. Escalate-only: the poll accepts,
    /// declines, comments on, and marks read nothing, so
    /// unlike the acting stages above it defaults on — a
    /// missed reviewer comment is the failure it exists to
    /// prevent, and reading is the whole of its authority.
    /// It runs wherever OBS credentials resolve for an
    /// instance, including `report_only`; the kill switch
    /// pauses it like every stage. A config reload may turn
    /// it off or on: neither direction grants a write, so
    /// no mode boundary latches it. Default: true.
    pub incoming_poll: bool,
    /// The releaser role mode (`releaser_mode:`): disabled
    /// by default, dry-run turns gate-passing typed
    /// decisions into would-do lines and writes nothing to
    /// the forge, and live executes gate-passing accept,
    /// decline, supersede, rebuild, and staging-workflow
    /// (stage, unstage, accept-staging, exclude, unexclude,
    /// register-staging) decisions (see `crate::releaser`
    /// and `docs/releaser.md`). A config reload may move
    /// only toward disabled; enabling a less-safe mode
    /// takes a restart or the audited loopback operator
    /// switch (see `ModeBoundary`).
    pub releaser_mode: ReleaserMode,
    /// The `trust:` section: per-surface agent/audit/human
    /// (see `docs/review-queue.md`). `trust.releaser`
    /// always mirrors `releaser_mode`; setting both in
    /// disagreement fails the load.
    pub trust: TrustSettings,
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
    /// Owners whose open unassigned queue the incoming
    /// poll escalates on the default host
    /// (`github_queue_orgs:`): an organization or a user
    /// login, wholesale across every repo that owner
    /// has, excluding the acting login's own items and
    /// anything assigned to someone else. Empty (the
    /// default) adds no owner; the acting login's
    /// involvement queue escalates regardless. Prefer
    /// tracking repos (`github_queue_repos`) unless the
    /// whole owner queue really is the triage scope.
    pub github_queue_orgs: Vec<String>,
    /// Per-host `github_queue_orgs_<HOST>` lists, keyed by
    /// normalized host, like `github_repos_by_host`: a
    /// non-default host reads only its own key.
    pub github_queue_orgs_by_host: BTreeMap<String, Vec<String>>,
    /// Tracking repos on the default host
    /// (`github_queue_repos:`, `owner/repo`): every open
    /// unassigned issue and pull request in each named
    /// repo escalates for triage, excluding the acting
    /// login's own items and anything assigned to
    /// someone else. Empty adds none; `github_repos`
    /// (the reviewer poll list) does not name tracking
    /// scope.
    pub github_queue_repos: Vec<String>,
    /// Per-host `github_queue_repos_<HOST>` lists, like
    /// `github_queue_orgs_by_host`.
    pub github_queue_repos_by_host: BTreeMap<String, Vec<String>>,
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
            git_snapshot_min_age_days: DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS,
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
            review_comment_stage: false,
            review_request_changes_stage: false,
            review_accept_stage: false,
            review_follow_up_stage: false,
            incoming_poll: true,
            releaser_mode: ReleaserMode::Disabled,
            trust: TrustSettings::default(),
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
            github_queue_orgs: Vec::new(),
            github_queue_orgs_by_host: BTreeMap::new(),
            github_queue_repos: Vec::new(),
            github_queue_repos_by_host: BTreeMap::new(),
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
    pub(crate) forge: ForgeKind,
    pub(crate) packages: IdentityMembership,
    pub(crate) exclusions: IdentityMembership,
    pub(crate) jira_projects: std::collections::BTreeSet<String>,
    pub(crate) watch_all_packages: bool,
}

impl PreparedWatchScope {
    /// The forge whose identity rule this scope reads.
    pub fn forge(&self) -> ForgeKind {
        self.forge
    }

    /// True when the configured package list is empty: the
    /// maintained/involvement scope. Empty alone admits no
    /// repository; involvement enters through the maintained
    /// resolution, the incoming poll, queued work, and the
    /// configured forge lists.
    pub fn packages_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// True only on the explicit broad opt-in: an empty
    /// `packages` list with `watch_all_packages: true` watches
    /// every repository the exclusions do not name. Without
    /// the opt-in an empty list is never all of Factory.
    pub fn broad(&self) -> bool {
        self.packages.is_empty() && self.watch_all_packages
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

    /// True if the bare package is a watch candidate: not
    /// excluded, and listed or the list is empty. An empty
    /// list leaves the candidate set to the maintained
    /// resolution (or the broad opt-in), so callers admitting
    /// work on this reading alone must narrow by membership
    /// first. The bare package is an OBS package name, so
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
    /// Only the explicit broad opt-in (an empty package list
    /// with `watch_all_packages: true`) watches everything
    /// except the exclusions; an empty list without it admits
    /// no repository, so queue ingestion and review discovery
    /// fail closed to the involvement scope. A
    /// GitHub/Gitea/GitLab owner/repo folds case; OBS names
    /// stay exact.
    pub fn repository_in_scope(&self, repository: &str, work_package: Option<&str>) -> bool {
        if work_package.is_some_and(|name| name.is_empty() || name.contains('/'))
            || !self.repository_target_admissible(repository)
        {
            return false;
        }
        if work_package.is_some_and(|name| self.excludes_name(name)) {
            return false;
        }
        self.broad()
            || self.packages.contains(repository)
            || work_package.is_some_and(|name| self.packages.contains(name))
    }

    /// True when already-bound work targeting `repository`
    /// is in scope: `repository_in_scope`, or the
    /// maintained/involvement scope (empty `packages`, no
    /// broad opt-in) where the caller has already established
    /// involvement — maintained membership, a queued entry —
    /// and only the exclusions remain to judge. New targets
    /// never enter through this reading; admission of a
    /// repository nobody is bound to is
    /// `repository_in_scope` / `admits_target`.
    pub fn bound_repository_in_scope(&self, repository: &str, work_package: Option<&str>) -> bool {
        if self.repository_in_scope(repository, work_package) {
            return true;
        }
        self.packages_empty()
            && !self.watch_all_packages
            && self.repository_target_admissible(repository)
            && work_package.is_some_and(|name| {
                !name.is_empty() && !name.contains('/') && !self.excludes_name(name)
            })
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
            // GitHub polls only its configured repos, so that
            // configured list is the involvement scope and
            // admission judges the exclusions only — the OBS
            // package list must not starve a configured repo,
            // and an unconfigured repo never polls. GitLab
            // polls globally, so the shared watch scope is
            // its filter, like OBS/Gitea.
            ForgeKind::GitHub => self.repository_target_admissible(target),
            // Admission reads the forge's identity rule, the
            // same fold discovery identity keys on:
            // Gitea/GitLab fold, OBS stays exact.
            _ => self.repository_in_scope(target, None),
        }
    }

    /// True when a repository `target` is in scope counting
    /// bound work: `admits_target`'s repository reading, or
    /// a pending or in-progress queue entry binding the
    /// target's package under the involvement scope (an empty
    /// list) or a bare package selector. The one bound-work
    /// predicate: ingest admission and the acting scope both
    /// read it, so a listed target the acting stage would
    /// process never retires at ingest. The acting stage
    /// still applies its own maintenance and pool refusals
    /// before this reading. Exclusions
    /// always win. The active-package leg is OBS, Gitea, and
    /// GitLab only: GitHub involvement is its configured
    /// repo/org list on the record's host (plus a qualified
    /// packages entry or the broad opt-in, above), so a
    /// pending same-name package never admits an
    /// unconfigured GitHub repository through its basename,
    /// and the trackers name no repository target.
    pub fn admits_bound_target(&self, target: &str, active_packages: &IdentityMembership) -> bool {
        if !self.repository_target_admissible(target) {
            return false;
        }
        if self.broad() || self.packages_contain(target) {
            return true;
        }
        if !matches!(
            self.forge,
            ForgeKind::Obs | ForgeKind::Gitea | ForgeKind::GitLab
        ) {
            return false;
        }
        let package = last_segment_package(target);
        active_packages.contains(package)
            && (self.packages_empty() || self.packages_contain(package))
    }
}

/// The host-aware GitHub involvement scope, prepared once:
/// repositories the operator configured (`github_repos` /
/// `github_queue_repos`) and owners whose whole queue the
/// operator configured (`github_queue_orgs`), keyed by
/// normalized host. Per-host lists exist to keep hosts
/// apart, so a repo configured on one host never admits a
/// same-named record on another. The acting stage and the
/// routed-entry scope both read this one preparation, so a
/// record admitted for routing stays selectable as routed
/// work under the same configuration. Exclusions are the
/// caller's half, judged on the prepared watch scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedGitHubScope {
    targets: BTreeMap<String, IdentityMembership>,
    orgs: BTreeMap<String, std::collections::BTreeSet<String>>,
}

impl PreparedGitHubScope {
    pub(crate) fn new(config: &Config) -> Self {
        // Every host any per-host list names, plus the
        // default host the base lists serve. The per-host
        // accessors own which list a host reads; this only
        // folds them once per host.
        let hosts: std::collections::BTreeSet<String> =
            std::iter::once(crate::sources::github::DEFAULT_HOST.to_string())
                .chain(config.github_repos_by_host.keys().cloned())
                .chain(config.github_queue_repos_by_host.keys().cloned())
                .chain(config.github_queue_orgs_by_host.keys().cloned())
                .map(|host| ForgeKind::GitHub.normalize_host(&host))
                .collect();
        Self {
            targets: hosts
                .iter()
                .map(|host| {
                    (
                        host.clone(),
                        IdentityMembership::prepare(
                            ForgeKind::GitHub,
                            config
                                .github_repos_for_host(host)
                                .iter()
                                .chain(config.github_queue_repos_for_host(host).iter())
                                .map(String::as_str),
                        ),
                    )
                })
                .collect(),
            orgs: hosts
                .iter()
                .map(|host| {
                    (
                        host.clone(),
                        config
                            .github_queue_orgs_for_host(host)
                            .iter()
                            .map(|org| ForgeKind::GitHub.normalize_login(org))
                            .collect(),
                    )
                })
                .collect(),
        }
    }

    /// True when `target` (`owner/repo`) is configured on
    /// the record's own host: a configured repository, or
    /// any repository under a configured queue org. The
    /// record's instance is its host label; a legacy
    /// `default`/empty instance falls back to the instance
    /// URL, and with neither the record names no host and
    /// matches no configured list — never the default
    /// host's.
    pub(crate) fn admits(&self, instance: &str, instance_url: &str, target: &str) -> bool {
        let Some(host) = github_record_host(instance, instance_url) else {
            return false;
        };
        let configured_repo = self
            .targets
            .get(&host)
            .is_some_and(|targets| targets.contains(target));
        let configured_org = target.split_once('/').is_some_and(|(owner, _)| {
            self.orgs
                .get(&host)
                .is_some_and(|orgs| orgs.contains(&ForgeKind::GitHub.normalize_login(owner)))
        });
        configured_repo || configured_org
    }
}

/// The normalized GitHub host a record belongs to: its
/// instance is the host label the poll keyed it under. A
/// legacy `default` or empty instance names no host, so the
/// instance URL decides then; with neither, the record
/// names no host at all — `None`, never the default host,
/// so it matches no configured list.
fn github_record_host(instance: &str, instance_url: &str) -> Option<String> {
    let instance = instance.trim();
    if instance.is_empty() || instance.eq_ignore_ascii_case("default") {
        let url = instance_url.trim();
        if url.is_empty() {
            return None;
        }
        return Some(ForgeKind::GitHub.normalize_host(url));
    }
    Some(ForgeKind::GitHub.normalize_host(instance))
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

/// One per-host GitHub list read: the default host reads
/// the base list, any other host only its suffixed key.
fn github_list_for_host<'a>(
    host: &str,
    base: &'a [String],
    by_host: &'a BTreeMap<String, Vec<String>>,
) -> &'a [String] {
    let host = ForgeKind::GitHub.normalize_host(host);
    if host == crate::sources::github::DEFAULT_HOST {
        return base;
    }
    by_host.get(&host).map(Vec::as_slice).unwrap_or(&[])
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

    /// Whether a Factory poll runs: Factory is a configured
    /// target, or the list is empty (a hand-built config
    /// reading as Factory alone, see [`Config::target`]).
    /// A Leap-only config runs no Factory poll, so nothing
    /// resolves the Factory maintainer scope or fetches the
    /// Factory package list for it.
    pub fn has_factory_target(&self) -> bool {
        self.targets.is_empty() || self.targets.contains(&Target::Factory)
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
    /// (16.0/16.1), whose composition the leaf reads; an
    /// implemented release with no proven maintained set
    /// would still need the explicit list. `leap_cves` without
    /// a Leap target is refused: nothing would read the list.
    pub fn validate_targets(&self, testing: bool) -> Result<Vec<Target>, String> {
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
                "packages: a Leap target with no proven maintained set needs an explicit package list naming the leap_cves packages; the maintained-only scope covers git-maintained Leap 16.0/16.1"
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
        github_list_for_host(host, &self.github_repos, &self.github_repos_by_host)
    }

    /// The queue owners for `host`: the default host reads
    /// `github_queue_orgs`, any other host only its own
    /// `github_queue_orgs_<HOST>` key — an owner named for
    /// one host is never searched on another.
    pub fn github_queue_orgs_for_host(&self, host: &str) -> &[String] {
        github_list_for_host(
            host,
            &self.github_queue_orgs,
            &self.github_queue_orgs_by_host,
        )
    }

    /// The queue repos for `host`, scoped like
    /// [`Config::github_queue_orgs_for_host`].
    pub fn github_queue_repos_for_host(&self, host: &str) -> &[String] {
        github_list_for_host(
            host,
            &self.github_queue_repos,
            &self.github_queue_repos_by_host,
        )
    }

    /// The watch scope for `forge`, prepared for per-row
    /// questions: a loop asking once per row prepares once
    /// and reads [`PreparedWatchScope`] instead of re-scanning
    /// the configured lists per row.
    pub fn prepare_scope(&self, forge: ForgeKind) -> PreparedWatchScope {
        PreparedWatchScope {
            forge,
            packages: IdentityMembership::prepare(forge, self.packages.iter().map(String::as_str)),
            exclusions: IdentityMembership::prepare(
                forge,
                self.exclusions.iter().map(String::as_str),
            ),
            jira_projects: self.jira_projects.iter().cloned().collect(),
            watch_all_packages: self.watch_all_packages,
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
    /// repository; only the explicit broad opt-in (an empty
    /// `packages` list with `watch_all_packages: true`) watches
    /// everything except the exclusions, which are still
    /// matched on the bare package name.
    pub fn watched_repository(&self, repository: &str) -> bool {
        self.repository_in_scope(repository, None)
    }

    /// Why the package list admits no repository, when it
    /// does: a non-empty `packages` list whose entries admit
    /// no repository on any forge — bare names only, or
    /// qualified entries whose packages are all excluded.
    /// Configured selections beside the list (GitHub
    /// repos/orgs, and Bugzilla, Jira, or Redmine selections
    /// with every selection field populated, each with its
    /// `forges:` entry) may still watch, so with any set the
    /// warning scopes itself to the repository forges
    /// instead of claiming nothing is watched. This reads
    /// selection fields only, never credentials or source
    /// health, so it names a configured selection rather
    /// than claiming active coverage. A partial tracker
    /// selection, or a retained selection with no `forges:`
    /// entry, polls nothing and never scopes the warning.
    /// The warning names the actual cause and fix; `None`
    /// when a qualified entry admits or the list is empty
    /// (the maintained/involvement scope, where the incoming
    /// poll and queued work carry the queue).
    /// `watch_all_packages` broadens the scope only for an
    /// empty list; with a non-empty bare-only list it admits
    /// no repository, so it never suppresses this warning.
    pub fn watch_scope_warning(&self) -> Option<String> {
        if self.packages.is_empty() {
            return None;
        }
        // Selections beside the package list: configured
        // GitHub repos/orgs on their own hosts, and the
        // tracker selections (Bugzilla, Jira, Redmine) with
        // every selection field populated. Credentials and
        // source health are not read here, so a selection
        // counts as configured, never as proven coverage.
        // Every leg also needs its `forges:` entry: a
        // retained selection with no entry builds no source
        // and polls nothing, so neither shape ever counts.
        // With any leg set, the queue does not watch
        // nothing, and the warning names the configured
        // selection instead.
        let mut beside: Vec<&str> = Vec::new();
        // Per configured host, the same normalized host the
        // registry builds its source for: a list naming a
        // host no entry builds (the base lists beside only
        // an enterprise entry, say) polls nothing and never
        // counts as a watch.
        let github_watched = self.forges.iter().any(|entry| {
            entry.kind() == Some(ForgeKind::GitHub) && {
                let host = ForgeKind::GitHub.normalize_host(&entry.instance);
                !self.github_repos_for_host(&host).is_empty()
                    || !self.github_queue_repos_for_host(&host).is_empty()
                    || !self.github_queue_orgs_for_host(&host).is_empty()
            }
        });
        if github_watched {
            beside.push("a configured GitHub repo/org selection");
        }
        if self.has_forge(ForgeKind::Bugwarden)
            && !self.bugzilla_search.trim().is_empty()
            && !self.bugzilla_assignees.is_empty()
        {
            beside.push("a configured Bugzilla selection");
        }
        if self.has_forge(ForgeKind::Jira)
            && !self.jira_search.trim().is_empty()
            && !self.jira_projects.is_empty()
            && !self.jira_assignees.is_empty()
            && !self.jira_base_url.trim().is_empty()
        {
            beside.push("a configured Jira selection");
        }
        if self.has_forge(ForgeKind::Redmine)
            && !self.redmine_assignees.is_empty()
            && !self.redmine_base_url.trim().is_empty()
        {
            beside.push("a configured Redmine selection");
        }
        let nothing = if beside.is_empty() {
            "the review queue watches nothing".to_string()
        } else {
            format!(
                "the review queue watches no OBS, Gitea, or GitLab repository; beside the list, {} may still watch",
                beside.join(", ")
            )
        };
        let forges = [
            ForgeKind::Obs,
            ForgeKind::Gitea,
            ForgeKind::GitHub,
            ForgeKind::GitLab,
        ];
        if forges
            .iter()
            .any(|forge| !self.qualified_entries_for(*forge).is_empty())
        {
            return None;
        }
        let qualified: Vec<&str> = forges
            .iter()
            .flat_map(|forge| self.qualified_shaped_entries_for(*forge))
            .collect();
        if qualified.is_empty() {
            return Some(format!(
                "watch list carries only bare package names ({}): {nothing} — qualify entries as project/package or owner/repo, or clear the list for the maintained scope",
                self.packages.join(", ")
            ));
        }
        let mut qualified: Vec<&str> = qualified;
        qualified.sort_unstable();
        qualified.dedup();
        Some(format!(
            "watch list entries are qualified ({}) but every qualified entry is excluded ({}): {nothing} — clear the exclusion or qualify an entry that is not excluded",
            qualified.join(", "),
            self.exclusions.join(", ")
        ))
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
            // The configured repos are the scope; the poll
            // listing never leaves them.
            ForgeKind::GitHub => ForgeScope::ExclusionsOnly,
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
        self.qualified_shaped_entries_for(forge)
            .into_iter()
            .filter(|entry| {
                let Some((_, package)) = crate::ident::split_repository(forge, entry) else {
                    return false;
                };
                !scope.excludes_name(package)
            })
            .collect()
    }

    /// The `packages` entries whose shape names a
    /// repository on `forge`, excluded or not: the shape
    /// half of [`Config::qualified_entries_for`], so the
    /// watch warning can tell a bare-only list from a
    /// qualified-but-all-excluded one.
    pub(crate) fn qualified_shaped_entries_for(&self, forge: ForgeKind) -> Vec<&str> {
        self.packages
            .iter()
            .map(String::as_str)
            .filter(|entry| {
                crate::ident::split_repository(forge, entry).is_some()
                    && (forge == ForgeKind::Obs || !entry.contains(':'))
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
/// name, so only the exclusions apply; a Redmine target is a
/// project name, exclusions on the whole name; a Jira target is
/// a bare project key, so only the configured key list admits
/// it; GitHub polls only its configured repos, so admission is
/// exclusions-only over that list; OBS, Gitea, and GitLab poll
/// and ingest in the shared watch scope (GitLab globally, with
/// ingest as the filter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForgeScope<'a> {
    /// Exclusions only (Bugwarden, GitHub): the poll is broad
    /// over its own configured list or quicksearch, and the
    /// ingest filter judges the exclusions — `watched_bug` on
    /// the component (last segment) of a `product/component`
    /// target for Bugwarden, the repository's package segment
    /// for GitHub.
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

/// Config text safe to echo in a diagnostic: the line
/// number or field name locates it, so the echo only needs
/// its shape. [`redact_url_for_error`] keeps a per-host
/// key spelling's family with the host suffix redacted and
/// redacts anything else to scheme+host or the label
/// alone. The family check lives in the shared redactor,
/// so delegated parsers outside this module redact the
/// same way.
pub(crate) fn shown_config_line(trimmed: &str) -> String {
    redact_url_for_error(trimmed)
}

/// An identifier label from config text safe to echo in a
/// diagnostic, through [`redact_label_for_error`]: a
/// per-host key spelling in label position keeps its
/// family with the host suffix redacted, so a bare entry
/// or a `label:value` entry naming that spelling cannot
/// echo the suffix the key diagnostics redact.
pub(crate) fn shown_config_label(raw: &str) -> String {
    redact_label_for_error(raw)
}

/// A config key safe to echo in an error: only the config-key
/// shape (lowercase snake_case, no digits, bounded length —
/// every static known key fits) echoes, plus the known
/// prefix of a dynamic per-host key
/// (`GITHUB_PER_HOST_KEY_PREFIXES`, the host uppercased by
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
pub(crate) fn shown_config_key(key: &str) -> String {
    if let Some(prefix) = per_host_key_prefix(key) {
        format!("{prefix}<redacted>")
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
pub(crate) fn shown_host_collision(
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
pub(crate) fn check_subset_syntax(text: &str) -> Result<(), ConfigError> {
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
                    shown = shown_config_line(item)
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
                if key == "observer" || key == "planner" || key == "agent" || key == "trust" {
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
pub(crate) fn is_null_scalar(value: &str) -> bool {
    matches!(value, "null" | "Null" | "NULL" | "~")
}

/// Whether `key` takes a list or a section value: the top-level
/// list keys and the five sections, plus the indented list keys
/// `prices:` (inside `observer:`) and the
/// `source_binaries_allow:` / `soname_removal_allow:` lists
/// (inside a `package_overrides:` entry); `indented` says the
/// key line is indented, not which section it sits in.
pub(crate) fn is_list_or_section_key(key: &str, indented: bool) -> bool {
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
                | "build_cycle_allowlist"
                | "forges"
                | "bugzilla_assignees"
                | "jira_assignees"
                | "jira_projects"
                | "redmine_assignees"
                | "github_repos"
                | "github_queue_orgs"
                | "github_queue_repos"
                | "priority_overrides"
                | "downgrade_overrides"
                | "package_overrides"
                | "observer"
                | "planner"
                | "agent"
                | "trust"
        ) || GITHUB_PER_HOST_KEY_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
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
pub(crate) fn list_item_colon_is_typo(key: &str, item: &str) -> bool {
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
pub(crate) fn quoted_scalar_trailing(item: &str) -> Option<&str> {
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
pub(crate) fn check_subset_scalar(raw: &str, lineno: usize) -> Result<(), ConfigError> {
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
            shown_config_line(raw)
        )));
    }
    if raw.starts_with(['&', '*', '!', '|', '>']) {
        return Err(ConfigError(format!(
            "line {lineno}: unsupported value syntax: {:?}",
            shown_config_line(raw)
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
            shown_config_line(raw)
        )));
    }
    if contains_unquoted_colon_space(raw) {
        return Err(ConfigError(format!(
            "line {lineno}: ':' inside an unquoted value must be quoted: {:?}",
            shown_config_line(raw)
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
pub(crate) fn contains_unquoted_colon_space(raw: &str) -> bool {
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
pub(crate) fn key_as_str(key: &str) -> String {
    key.to_owned()
}

pub(crate) fn require_list(
    map: &serde_yaml::Mapping,
    name: &str,
) -> Result<Vec<String>, ConfigError> {
    require_list_shown(map, name, name)
}

/// [`require_list`] with the diagnostic name separated from the
/// lookup key: a dynamic key derived from untrusted text (the
/// per-host `github_repos_<HOST>` key spells the host through
/// `host_suffix`) must not echo raw through the list-shape
/// errors when its shown form redacts the suffix.
pub(crate) fn require_list_shown(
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

pub(crate) fn require_targets(map: &serde_yaml::Mapping) -> Result<Vec<Target>, ConfigError> {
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
pub(crate) fn require_int_labelled(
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
pub(crate) fn require_section_int(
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
pub(crate) fn check_unknown_keys(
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
pub(crate) fn require_section_string(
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

pub(crate) fn require_int(
    map: &serde_yaml::Mapping,
    name: &str,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ConfigError> {
    let default = match name {
        "concurrency" => DEFAULT_CONCURRENCY as i64,
        "batch_min_size" => 8,
        "git_snapshot_min_age_days" => DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS as i64,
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
pub(crate) fn require_opt_u32(
    map: &serde_yaml::Mapping,
    name: &str,
) -> Result<Option<u32>, ConfigError> {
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
pub(crate) fn require_capped_u32(
    map: &serde_yaml::Mapping,
    name: &str,
    default: u32,
) -> Result<Option<u32>, ConfigError> {
    match map.get(name) {
        None => Ok(Some(default)),
        Some(_) => require_opt_u32(map, name),
    }
}

pub(crate) fn require_bool(
    map: &serde_yaml::Mapping,
    name: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    match map.get(name) {
        None => Ok(default),
        Some(serde_yaml::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConfigError(format!("{name}: expected a boolean"))),
    }
}

pub(crate) fn require_string(map: &serde_yaml::Mapping, name: &str) -> Result<String, ConfigError> {
    require_section_string(map, name, "")
}

/// The releaser mode: absent is disabled; `dry-run` and
/// `live` are explicit operator opt-ins. A present empty
/// value is a typo and refuses like any unknown spelling;
/// only an absent key defaults.
pub(crate) fn require_releaser_mode(
    map: &serde_yaml::Mapping,
) -> Result<ReleaserMode, ConfigError> {
    if map.get("releaser_mode").is_none() {
        return Ok(ReleaserMode::Disabled);
    }
    ReleaserMode::parse(&require_string(map, "releaser_mode")?)
        .map_err(|detail| ConfigError(format!("releaser_mode: {detail}")))
}

/// Validate a parsed mapping into a Config.
pub(crate) fn validate(map: &serde_yaml::Mapping) -> Result<Config, ConfigError> {
    // Per-host `github_*_<HOST>` keys pass this filter: they
    // are validated against the configured GitHub hosts below, where
    // a key for an unconfigured host fails.
    check_unknown_keys(map, KNOWN_KEYS, "config", GITHUB_PER_HOST_KEY_PREFIXES)?;

    let forges = validate_forges(require_list(map, "forges")?)?;
    let github_repos_by_host = validate_github_repos_by_host(map, &forges)?;
    let github_queue_orgs_by_host = validate_github_queue_orgs_by_host(map, &forges)?;
    let github_queue_repos_by_host = validate_github_queue_repos_by_host(map, &forges)?;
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
    let targets = require_targets(map)?;
    // The broad opt-in only takes effect on an empty package
    // list; beside a non-empty list it is inert, so the
    // factory-target requirement binds only where it scans.
    if packages.is_empty()
        && require_bool(map, "watch_all_packages", false)?
        && !targets
            .iter()
            .any(|target| matches!(target, Target::Factory))
    {
        return Err(ConfigError(
            "watch_all_packages: true scans all of Factory and needs a factory target; remove it or add factory to targets"
                .to_string(),
        ));
    }
    let package_overrides = validate_package_overrides(map, &packages, &exclusions)?;
    let (mut trust, trust_releaser) = require_trust(map)?;
    let releaser_mode = require_releaser_mode(map)?;
    let releaser_mode = match (map.get("releaser_mode").is_some(), trust_releaser) {
        (true, Some(named)) if named.releaser_mode() != releaser_mode => {
            return Err(ConfigError(
                "trust releaser: disagrees with releaser_mode; set one".to_string(),
            ));
        }
        (false, Some(named)) => named.releaser_mode(),
        _ => releaser_mode,
    };
    trust.releaser = TrustMode::from_releaser(releaser_mode);
    let deprecated_ui_keys = ["ui_bind", "ui_port"]
        .into_iter()
        .filter(|key| map.contains_key(key))
        .collect();

    Ok(Config {
        packages,
        exclusions,
        targets,
        leap_cves: validate_leap_cves(require_list(map, "leap_cves")?)?,
        concurrency: require_int(map, "concurrency", 1, u32::MAX as i64)? as u32,
        daily_sr_cap: require_capped_u32(map, "daily_sr_cap", 10)?,
        batch_min_size,
        git_snapshot_min_age_days: require_int(map, "git_snapshot_min_age_days", 0, 3650)? as u32,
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
        home_project: validate_home_project(require_string(map, "home_project")?)?,
        review_comment_stage: require_bool(map, "review_comment_stage", false)?,
        review_request_changes_stage: require_bool(map, "review_request_changes_stage", false)?,
        review_accept_stage: require_bool(map, "review_accept_stage", false)?,
        review_follow_up_stage: require_bool(map, "review_follow_up_stage", false)?,
        incoming_poll: require_bool(map, "incoming_poll", true)?,
        releaser_mode,
        trust,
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
        github_queue_orgs: validate_github_queue_orgs(
            "github_queue_orgs",
            require_list(map, "github_queue_orgs")?,
        )?,
        github_queue_orgs_by_host,
        github_queue_repos: validate_github_repos(
            "github_queue_repos",
            require_list(map, "github_queue_repos")?,
        )?,
        github_queue_repos_by_host,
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
    })
}

/// Validate the deprecated `ui_bind` value at config load:
/// empty means the legacy default; otherwise an IP literal
/// (v4 or v6). The daemon ignores the value after validation,
/// but retaining the validation keeps a malformed legacy
/// config from silently looking migrated.
pub(crate) fn validate_ui_bind(value: String) -> Result<String, ConfigError> {
    validate_bind(value, "ui_bind", DEFAULT_UI_BIND)
}

/// Validate a bind value at config load: empty means the
/// default loopback bind; otherwise an IP literal (v4 or v6).
/// A hostname is a config error — the API bind is resolved once
/// at startup, and a name that failed to resolve must not
/// silently bind somewhere else.
pub(crate) fn validate_bind(
    value: String,
    key: &str,
    default: &str,
) -> Result<String, ConfigError> {
    if value.is_empty() {
        return Ok(default.to_string());
    }
    value.parse::<std::net::IpAddr>().map_err(|_| {
        ConfigError(format!(
            "{key}: expected an IP address, got {shown:?}",
            shown = shown_config_line(&value)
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
pub(crate) fn validate_ui_base_url(raw: String) -> Result<Option<String>, ConfigError> {
    let shown = shown_config_line(&raw);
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
pub(crate) fn validate_leap_cves(entries: Vec<String>) -> Result<Vec<LeapCve>, ConfigError> {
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
