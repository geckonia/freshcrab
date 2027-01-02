//! The releaser role: accept, decline, supersede, rebuild,
//! and staging-workflow decisions as typed data, judged by
//! named gates and recorded in an audit trail.
//!
//! Decisions come from the operator producer
//! ([`run_decision`], driven by the `releaser` subcommand)
//! and the daemon's bounded autonomous source (supersede
//! only; accept, decline, and accept-staging stay human).
//! The path judges the gates it can read from the forge,
//! records
//! every outcome through [`judge_and_record`], and executes
//! through the [`ReleaserForge`] seam only in live mode with
//! every required gate passing. Accept judges the request's
//! action shape: a submit requires the merged-repo gates
//! (installcheck, build cycles, duplicated binaries,
//! downgrade guard), plus an `accept-effects` gate when it
//! carries updatelink, cleanup of a source that is not
//! a home branch, or
//! makeoriginolder; a package, project, or repository
//! delete, an add-role, set-bugowner, or change-devel, and
//! a maintenance incident, maintenance release, or release
//! each require their one shape gate. Several actions of
//! one non-submit shape judge aggregated in that gate;
//! several submits or mixed shapes refuse UNJUDGED, because
//! per-candidate evidence does not judge sibling submits
//! landing together. A shape or read the gates cannot judge
//! refuses UNJUDGED, and a verdict set mixing gate sets
//! refuses. Decline, supersede, and rebuild judge from
//! forge state reads. Disabled refuses without forge
//! contact; dry-run records a would-do line and writes
//! nothing. Deserializing a mode or a decision authorizes
//! nothing: run_decision is the only path from a decision
//! to an outcome, and it judges mode and gates before any
//! forge write.
use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::Path;

/// A freshcrab role. The updater files updates, the
/// maintainer reviews them, and the releaser owns release
/// decisions. Only the releaser has mode and decision types
/// here; the other roles keep their existing surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Updater,
    Maintainer,
    Releaser,
}

impl Role {
    /// Every role, in pipeline order.
    pub const ALL: [Role; 3] = [Role::Updater, Role::Maintainer, Role::Releaser];

    /// The stable lowercase label config and status use.
    pub fn label(self) -> &'static str {
        match self {
            Role::Updater => "updater",
            Role::Maintainer => "maintainer",
            Role::Releaser => "releaser",
        }
    }
}

/// How far the releaser role may go. Disabled is the
/// default and refuses every decision. Dry-run turns a
/// decision every required gate passed into a would-do
/// line — a failed, unproven, or missing gate refuses —
/// and writes nothing to the forge. Live executes through
/// [`run_decision`] only when every required gate passed;
/// [`execute`] alone never touches a forge. Recording the
/// outcome is [`judge_and_record`]'s audit append.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaserMode {
    #[default]
    Disabled,
    DryRun,
    Live,
}

impl ReleaserMode {
    /// The stable label config and status use.
    pub fn label(self) -> &'static str {
        match self {
            ReleaserMode::Disabled => "disabled",
            ReleaserMode::DryRun => "dry-run",
            ReleaserMode::Live => "live",
        }
    }

    /// Parse a config value. Anything but the three labels
    /// refuses, naming the expected values; an unknown
    /// spelling never reads as a mode, and empty refuses
    /// like any other typo — an absent key is the config
    /// loader's default, never a parsed value.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "disabled" => Ok(ReleaserMode::Disabled),
            "dry-run" => Ok(ReleaserMode::DryRun),
            "live" => Ok(ReleaserMode::Live),
            other => Err(format!(
                "expected disabled, dry-run, or live, got {shown:?}",
                shown = crate::url::redact_label_for_error(other)
            )),
        }
    }

    /// Permissiveness rank for the config reload boundary:
    /// a reload may move only toward disabled, never away.
    pub(crate) fn rank(self) -> u8 {
        match self {
            ReleaserMode::Disabled => 0,
            ReleaserMode::DryRun => 1,
            ReleaserMode::Live => 2,
        }
    }

    /// The effective mode under the global dry-run
    /// boundary: a global dry run caps live at dry-run, so
    /// a live releaser config never executes from a
    /// dry-run invocation; disabled and dry-run stand.
    pub fn effective(self, global_dry_run: bool) -> Self {
        if global_dry_run {
            self.safer(ReleaserMode::DryRun)
        } else {
            self
        }
    }

    /// The safer of two modes, by rank.
    pub(crate) fn safer(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }
}

/// The highest-priority closed boundary outside
/// `releaser_mode` that capped the effective mode.
/// Recorded on the audit record so a refusal or would-do
/// names the boundary that held it, never just the capped
/// mode — a kill-switch refusal is not a disabled role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModeCap {
    /// The global kill switch: refuses outright.
    KillSwitch,
    /// A global dry-run invocation caps live at dry-run.
    GlobalDryRun,
    /// Report-only caps live at dry-run.
    ReportOnly,
    /// Testing mode caps live at dry-run.
    Testing,
    /// No explicit `--live` flag: config alone never
    /// lifts a forge write.
    MissingLiveFlag,
}

/// One typed releaser decision, as data. Constructing a
/// decision authorizes nothing: run_decision is the
/// only path from a decision to an outcome, and it judges
/// mode and gates before any forge write.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum ReleaserDecision {
    /// Accept a submit request into its target project.
    Accept {
        /// The request id, as the forge spells it.
        request: String,
    },
    /// Decline a submit request, with the reason the
    /// submitter reads. The reason is required: a decline
    /// without one is invalid data, not a terse decline.
    Decline {
        /// The request id, as the forge spells it.
        request: String,
        /// Why the request is declined.
        reason: String,
    },
    /// Supersede a submit request with a newer one.
    Supersede {
        /// The request being superseded.
        request: String,
        /// The request that replaces it.
        superseded_by: String,
    },
    /// Trigger a rebuild of one package in one project
    /// cell. The repository and arch name the cell the
    /// forge rebuilds; a rebuild without them names no
    /// build to trigger.
    Rebuild {
        /// The project holding the package.
        project: String,
        /// The package to rebuild.
        package: String,
        /// The repository of the cell to rebuild.
        repository: String,
        /// The architecture of the cell to rebuild.
        arch: String,
    },
    /// Stage a request into a staging project of a staging
    /// workflow (the select step).
    Stage {
        /// The workflow project (`openSUSE:Factory`).
        workflow_project: String,
        /// The staging project (`openSUSE:Factory:Staging:A`).
        staging: String,
        /// The request id to stage.
        request: String,
    },
    /// Remove a request from a staging project, returning
    /// it to the workflow backlog (the unselect step).
    Unstage {
        /// The workflow project.
        workflow_project: String,
        /// The staging project.
        staging: String,
        /// The request id to unstage.
        request: String,
    },
    /// Accept a staging project into its workflow project:
    /// every staged request the server judges acceptable
    /// lands. Never forced past the staging checks.
    AcceptStaging {
        /// The workflow project.
        workflow_project: String,
        /// The staging project to accept.
        staging: String,
    },
    /// Exclude a request from a staging workflow backlog,
    /// with the recorded reason.
    Exclude {
        /// The workflow project.
        workflow_project: String,
        /// The request id to exclude.
        request: String,
        /// Why it is excluded; required, like a decline.
        reason: String,
    },
    /// Return an excluded request to the workflow backlog.
    Unexclude {
        /// The workflow project.
        workflow_project: String,
        /// The request id to unexclude.
        request: String,
    },
    /// Register an existing project as a staging project
    /// of a staging workflow.
    RegisterStaging {
        /// The workflow project.
        workflow_project: String,
        /// The project to register as staging.
        staging: String,
    },
}

/// Shape bounds for decision and gate fields: generous for
/// forge ids, gate names, and a decline reason or gate
/// detail, finite so no persisted field is unbounded.
const MAX_ID_CHARS: usize = 256;
const MAX_TEXT_CHARS: usize = 4096;
/// The most gate verdicts one audit record carries.
const MAX_GATE_VERDICTS: usize = 64;

/// Control or Unicode format (Cf — bidi overrides,
/// zero-width) characters, which can forge lines in a log
/// or visually spoof a target or an auditor's rendering.
fn has_control_or_format(value: &str) -> bool {
    let categories =
        icu_properties::CodePointMapData::<icu_properties::props::GeneralCategory>::new();
    value.chars().any(|c| {
        c.is_control() || categories.get(c) == icu_properties::props::GeneralCategory::Format
    })
}

impl ReleaserDecision {
    /// The stable kind label status and logs use.
    pub fn kind(&self) -> &'static str {
        match self {
            ReleaserDecision::Accept { .. } => "accept",
            ReleaserDecision::Decline { .. } => "decline",
            ReleaserDecision::Supersede { .. } => "supersede",
            ReleaserDecision::Rebuild { .. } => "rebuild",
            ReleaserDecision::Stage { .. } => "stage",
            ReleaserDecision::Unstage { .. } => "unstage",
            ReleaserDecision::AcceptStaging { .. } => "accept-staging",
            ReleaserDecision::Exclude { .. } => "exclude",
            ReleaserDecision::Unexclude { .. } => "unexclude",
            ReleaserDecision::RegisterStaging { .. } => "register-staging",
        }
    }

    /// Refuse decision data no forge could act on: an
    /// empty or whitespace-bearing id, a self-supersede,
    /// a staging decision naming its workflow project as
    /// the staging project, or a decline with no reason.
    /// Control and format characters (Unicode Cf — bidi overrides, zero-width)
    /// refuse everywhere, so a decision can never forge
    /// lines in a log or status view or visually spoof its
    /// target, and field lengths are bounded so a would-do
    /// line cannot flood the dry-run plan. Validation
    /// judges shape only; whether the request exists is a
    /// forge read execution does not have yet.
    pub fn validate(&self) -> Result<(), ReleaserRefusal> {
        let invalid = |detail: String| Err(ReleaserRefusal::Invalid(detail));
        let id = |name: &str, value: &str| -> Result<(), ReleaserRefusal> {
            if value.is_empty() {
                return invalid(format!("{name} must not be empty"));
            }
            if value.chars().count() > MAX_ID_CHARS {
                return invalid(format!("{name} must be at most {MAX_ID_CHARS} characters"));
            }
            if value.chars().any(|c| c.is_whitespace()) || has_control_or_format(value) {
                return invalid(format!(
                    "{name} must not contain whitespace, control, or format characters"
                ));
            }
            Ok(())
        };
        match self {
            ReleaserDecision::Accept { request } => id("request", request),
            ReleaserDecision::Decline { request, reason } => {
                id("request", request)?;
                if reason.trim().is_empty() {
                    return invalid("decline reason must not be empty".to_string());
                }
                if reason.chars().count() > MAX_TEXT_CHARS {
                    return invalid(format!(
                        "decline reason must be at most {MAX_TEXT_CHARS} characters"
                    ));
                }
                if has_control_or_format(reason) {
                    return invalid(
                        "decline reason must not contain control or format characters".to_string(),
                    );
                }
                Ok(())
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => {
                id("request", request)?;
                id("superseded_by", superseded_by)?;
                if request == superseded_by {
                    return invalid("a request cannot supersede itself".to_string());
                }
                Ok(())
            }
            ReleaserDecision::Rebuild {
                project,
                package,
                repository,
                arch,
            } => {
                id("project", project)?;
                id("package", package)?;
                id("repository", repository)?;
                id("arch", arch)
            }
            ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            }
            | ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => {
                id("workflow_project", workflow_project)?;
                id("staging", staging)?;
                id("request", request)?;
                if workflow_project == staging {
                    return invalid(
                        "the staging project must not be the workflow project itself".to_string(),
                    );
                }
                Ok(())
            }
            ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            }
            | ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => {
                id("workflow_project", workflow_project)?;
                id("staging", staging)?;
                if workflow_project == staging {
                    return invalid(
                        "the staging project must not be the workflow project itself".to_string(),
                    );
                }
                Ok(())
            }
            ReleaserDecision::Exclude {
                workflow_project,
                request,
                reason,
            } => {
                id("workflow_project", workflow_project)?;
                id("request", request)?;
                if reason.trim().is_empty() {
                    return invalid("exclude reason must not be empty".to_string());
                }
                if reason.chars().count() > MAX_TEXT_CHARS {
                    return invalid(format!(
                        "exclude reason must be at most {MAX_TEXT_CHARS} characters"
                    ));
                }
                if has_control_or_format(reason) {
                    return invalid(
                        "exclude reason must not contain control or format characters".to_string(),
                    );
                }
                Ok(())
            }
            ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => {
                id("workflow_project", workflow_project)?;
                id("request", request)
            }
        }
    }

    /// The would-do line a dry run records. Crate-private:
    /// [`execute`] is the only path from a decision to an
    /// outcome, and it validates and mode-checks before
    /// this line exists, so no caller can record a would-do
    /// line for an invalid decision or under a refusing
    /// mode.
    pub(crate) fn plan_line(&self) -> String {
        match self {
            ReleaserDecision::Accept { request } => {
                format!("releaser would accept request {request}")
            }
            ReleaserDecision::Decline { request, reason } => {
                format!(
                    "releaser would decline request {request}: {}",
                    reason.trim()
                )
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => format!("releaser would supersede request {request} with {superseded_by}"),
            ReleaserDecision::Rebuild {
                project,
                package,
                repository,
                arch,
            } => {
                format!("releaser would rebuild {package} in {project} ({repository}/{arch})")
            }
            ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            } => format!(
                "releaser would stage request {request} into {staging} of {workflow_project}"
            ),
            ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => format!(
                "releaser would remove request {request} from staging {staging} of {workflow_project}"
            ),
            ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            } => format!("releaser would accept staging {staging} into {workflow_project}"),
            ReleaserDecision::Exclude {
                workflow_project,
                request,
                reason,
            } => format!(
                "releaser would exclude request {request} from the {workflow_project} staging backlog: {}",
                reason.trim()
            ),
            ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => format!(
                "releaser would return excluded request {request} to the {workflow_project} staging backlog"
            ),
            ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => format!(
                "releaser would register {staging} as a staging project of {workflow_project}"
            ),
        }
    }
}

impl ReleaserDecision {
    /// The executed line the audit trail records after the
    /// forge accepted the decision. Crate-private like
    /// [`ReleaserDecision::plan_line`]: only the execution
    /// path and the audit consistency check derive it.
    pub(crate) fn executed_line(&self) -> String {
        match self {
            ReleaserDecision::Accept { request } => {
                format!("releaser accepted request {request}")
            }
            ReleaserDecision::Decline { request, reason } => {
                format!("releaser declined request {request}: {}", reason.trim())
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => format!("releaser superseded request {request} with {superseded_by}"),
            ReleaserDecision::Rebuild {
                project,
                package,
                repository,
                arch,
            } => {
                format!("releaser rebuilt {package} in {project} ({repository}/{arch})")
            }
            ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            } => format!("releaser staged request {request} into {staging} of {workflow_project}"),
            ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => format!(
                "releaser removed request {request} from staging {staging} of {workflow_project}"
            ),
            ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            } => format!("releaser accepted staging {staging} into {workflow_project}"),
            ReleaserDecision::Exclude {
                workflow_project,
                request,
                reason,
            } => format!(
                "releaser excluded request {request} from the {workflow_project} staging backlog: {}",
                reason.trim()
            ),
            ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => format!(
                "releaser returned excluded request {request} to the {workflow_project} staging backlog"
            ),
            ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => {
                format!("releaser registered {staging} as a staging project of {workflow_project}")
            }
        }
    }

    /// The gate sets a decision may carry, one of which
    /// must stand complete and all passing before it may
    /// would-do or execute. Accept has one set per
    /// judged request shape: a submit carries the
    /// merged-repo inventory, a submit carrying accept
    /// effects carries that inventory plus the
    /// accept-effects gate, and a package, project, or
    /// repository delete, an add-role, set-bugowner, or
    /// change-devel, a maintenance incident or release,
    /// or a release carries its one shape gate beside
    /// request-state; the set stated names the shape,
    /// and verdicts mixing sets refuse. The
    /// other decisions carry one set each and judge from
    /// forge state. A missing required gate refuses as
    /// unjudged, never as judged.
    pub fn required_gate_sets(&self) -> &'static [&'static [&'static str]] {
        match self {
            ReleaserDecision::Accept { .. } => &ACCEPT_REQUIRED_GATE_SETS,
            ReleaserDecision::Decline { .. } => &DECLINE_REQUIRED_GATE_SETS,
            ReleaserDecision::Supersede { .. } => &SUPERSEDE_REQUIRED_GATE_SETS,
            ReleaserDecision::Rebuild { .. } => &REBUILD_REQUIRED_GATE_SETS,
            ReleaserDecision::Stage { .. } => &STAGE_REQUIRED_GATE_SETS,
            ReleaserDecision::Unstage { .. } => &UNSTAGE_REQUIRED_GATE_SETS,
            ReleaserDecision::AcceptStaging { .. } => &ACCEPT_STAGING_REQUIRED_GATE_SETS,
            ReleaserDecision::Exclude { .. } => &EXCLUDE_REQUIRED_GATE_SETS,
            ReleaserDecision::Unexclude { .. } => &UNEXCLUDE_REQUIRED_GATE_SETS,
            ReleaserDecision::RegisterStaging { .. } => &REGISTER_STAGING_REQUIRED_GATE_SETS,
        }
    }
}

/// Build a typed decision from operator arguments: the
/// kind names the decision and each kind requires exactly
/// its own fields — a field another kind does not take is
/// a usage error, never silently dropped, and a missing
/// required field names itself. Shape validation is
/// [`ReleaserDecision::validate`]'s, run here so a built
/// decision is always well-formed.
#[allow(clippy::too_many_arguments)]
pub fn operator_decision(
    kind: &str,
    request: Option<&str>,
    reason: Option<&str>,
    superseded_by: Option<&str>,
    project: Option<&str>,
    package: Option<&str>,
    repository: Option<&str>,
    arch: Option<&str>,
    workflow_project: Option<&str>,
    staging: Option<&str>,
) -> Result<ReleaserDecision, String> {
    let fields: [(&str, Option<&str>); 9] = [
        ("--request", request),
        ("--reason", reason),
        ("--by", superseded_by),
        ("--project", project),
        ("--package", package),
        ("--repository", repository),
        ("--arch", arch),
        ("--workflow-project", workflow_project),
        ("--staging", staging),
    ];
    let required: &[&str] = match kind {
        "accept" => &["--request"],
        "decline" => &["--request", "--reason"],
        "supersede" => &["--request", "--by"],
        "rebuild" => &["--project", "--package", "--repository", "--arch"],
        "stage" | "unstage" => &["--workflow-project", "--staging", "--request"],
        "accept-staging" | "register-staging" => &["--workflow-project", "--staging"],
        "exclude" => &["--workflow-project", "--request", "--reason"],
        "unexclude" => &["--workflow-project", "--request"],
        other => {
            return Err(format!(
                "unknown releaser decision {other:?}: expected accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, or register-staging"
            ));
        }
    };
    for (name, value) in fields {
        if required.contains(&name) && value.is_none() {
            return Err(format!("releaser {kind} requires {name}"));
        }
        if !required.contains(&name) && value.is_some() {
            return Err(format!("releaser {kind} does not take {name}"));
        }
    }
    let decision = match kind {
        "accept" => ReleaserDecision::Accept {
            request: request.expect("required checked").to_string(),
        },
        "decline" => ReleaserDecision::Decline {
            request: request.expect("required checked").to_string(),
            reason: reason.expect("required checked").to_string(),
        },
        "supersede" => ReleaserDecision::Supersede {
            request: request.expect("required checked").to_string(),
            superseded_by: superseded_by.expect("required checked").to_string(),
        },
        "rebuild" => ReleaserDecision::Rebuild {
            project: project.expect("required checked").to_string(),
            package: package.expect("required checked").to_string(),
            repository: repository.expect("required checked").to_string(),
            arch: arch.expect("required checked").to_string(),
        },
        "stage" => ReleaserDecision::Stage {
            workflow_project: workflow_project.expect("required checked").to_string(),
            staging: staging.expect("required checked").to_string(),
            request: request.expect("required checked").to_string(),
        },
        "unstage" => ReleaserDecision::Unstage {
            workflow_project: workflow_project.expect("required checked").to_string(),
            staging: staging.expect("required checked").to_string(),
            request: request.expect("required checked").to_string(),
        },
        "accept-staging" => ReleaserDecision::AcceptStaging {
            workflow_project: workflow_project.expect("required checked").to_string(),
            staging: staging.expect("required checked").to_string(),
        },
        "exclude" => ReleaserDecision::Exclude {
            workflow_project: workflow_project.expect("required checked").to_string(),
            request: request.expect("required checked").to_string(),
            reason: reason.expect("required checked").to_string(),
        },
        "unexclude" => ReleaserDecision::Unexclude {
            workflow_project: workflow_project.expect("required checked").to_string(),
            request: request.expect("required checked").to_string(),
        },
        "register-staging" => ReleaserDecision::RegisterStaging {
            workflow_project: workflow_project.expect("required checked").to_string(),
            staging: staging.expect("required checked").to_string(),
        },
        other => {
            return Err(format!(
                "unknown releaser decision {other:?}: expected accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, or register-staging"
            ));
        }
    };
    decision.validate().map_err(|refusal| refusal.to_string())?;
    Ok(decision)
}

/// Why a decision did not execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaserRefusal {
    /// The role is disabled, the default.
    Disabled,
    /// Execution through the forge failed; the detail is
    /// the forge error. The decision may or may not have
    /// landed — the forge error is the only evidence, so
    /// the outcome records as a refusal naming it, never
    /// as executed.
    ForgeFailed(String),
    /// A gate judged the decision and it failed; the
    /// detail names the gate and its verdict detail.
    GateFailed(String),
    /// A gate could not judge the decision; the detail
    /// names the gate and its verdict detail. Unproven is
    /// a refusal, never a silent pass.
    GateUnjudged(String),
    /// The decision data is invalid; the detail names why.
    Invalid(String),
}

impl fmt::Display for ReleaserRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaserRefusal::Disabled => write!(f, "releaser role is disabled"),
            ReleaserRefusal::ForgeFailed(detail) => {
                write!(f, "releaser forge execution failed: {detail}")
            }
            ReleaserRefusal::GateFailed(detail) => {
                write!(f, "releaser gate failed: {detail}")
            }
            ReleaserRefusal::GateUnjudged(detail) => {
                write!(f, "releaser gate unjudged: {detail}")
            }
            ReleaserRefusal::Invalid(detail) => write!(f, "invalid releaser decision: {detail}"),
        }
    }
}

impl std::error::Error for ReleaserRefusal {}

/// The audit reason for a refusal on the pre-execution
/// re-read: "stale" only when a gate actually failed on
/// the re-read (the first read passed, the moved target
/// failed); an unjudged re-read (a forge read error, an
/// omitted verdict) is unknown, never stale, so it
/// carries the neutral label. Producer and
/// validator share this one derivation, so the record
/// the writer emits is exactly the record the reader
/// accepts.
fn reread_refusal_reason(refusal: &ReleaserRefusal) -> String {
    match refusal {
        ReleaserRefusal::GateFailed(_) => {
            format!("stale gate verdict on re-read before execution: {refusal}")
        }
        _ => {
            format!("gate verdict not proven on re-read before execution: {refusal}")
        }
    }
}

/// A dry-run outcome: the would-do line, and nothing
/// written. The type carries no forge result because no
/// forge was touched. Construction is crate-private —
/// [`execute`] is the only constructor — so a would-do
/// outcome cannot be forged outside the mode check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaserWouldDo {
    /// The would-do line for the dry-run plan.
    pub(crate) line: String,
}

/// Decide what a decision may do under `mode`, judged by
/// `gates`. Pure: no client, no file, no state. Invalid
/// decision or gate data refuses under every mode, and a
/// decision judged by no gate refuses as invalid data:
/// unjudged never reads as judged. Disabled refuses
/// whatever the gates said. Dry-run and live both require
/// one required gate set complete and passing, and no
/// verdict from another set beside it: a missing required
/// gate refuses as unjudged, a failed gate
/// refuses as failed, and an unproven gate refuses as
/// unjudged, fail first when several stand. The returned
/// would-do line is the dry-run outcome; in live mode it
/// is the permission [`run_decision`] executes under, and
/// nothing here touches a forge. A caller that records
/// the outcome does so through [`judge_and_record`].
pub fn execute(
    mode: ReleaserMode,
    decision: &ReleaserDecision,
    gates: &[GateVerdict],
) -> Result<ReleaserWouldDo, ReleaserRefusal> {
    execute_with_gate_sets(mode, decision, gates, decision.required_gate_sets())
}

/// [`execute`] judged against stated gate sets instead of
/// the decision's current ones: the historical audit
/// validation path judges a pre-`staging-lock` record
/// against the sets in force when it was written. New
/// decisions never take this path.
fn execute_with_gate_sets(
    mode: ReleaserMode,
    decision: &ReleaserDecision,
    gates: &[GateVerdict],
    sets: &[&[&str]],
) -> Result<ReleaserWouldDo, ReleaserRefusal> {
    decision.validate()?;
    validate_gates(gates)?;
    match mode {
        ReleaserMode::Disabled => Err(ReleaserRefusal::Disabled),
        ReleaserMode::DryRun | ReleaserMode::Live => {
            if let Some(gate) = gates
                .iter()
                .find(|gate| gate.verdict == GateVerdictKind::Fail)
            {
                return Err(ReleaserRefusal::GateFailed(format!(
                    "{}: {}",
                    gate.gate,
                    gate.detail.trim()
                )));
            }
            // One required set must stand complete and
            // contain every stated gate: for accept, the
            // set stated is the judged request shape, so a
            // submit verdict beside a delete verdict states
            // no shape and refuses. A stated gate in no set
            // at all is not mixed but outside the judged
            // set, refused below naming it.
            let mixed = gates
                .iter()
                .all(|gate| sets.iter().any(|set| set.contains(&gate.gate.as_str())))
                && !sets
                    .iter()
                    .any(|set| gates.iter().all(|gate| set.contains(&gate.gate.as_str())));
            if mixed {
                return Err(ReleaserRefusal::GateUnjudged(
                    "gate verdicts mix required gate sets; the judged shape is ambiguous"
                        .to_string(),
                ));
            }
            // An unjudged verdict refuses naming its own
            // detail before any missing gate: an accept
            // stating only an unjudged request-state never
            // stated its shape, so naming a missing submit
            // gate would invent one.
            if let Some(gate) = gates
                .iter()
                .find(|gate| gate.verdict == GateVerdictKind::Unjudged)
            {
                return Err(ReleaserRefusal::GateUnjudged(format!(
                    "{}: {}",
                    gate.gate,
                    gate.detail.trim()
                )));
            }
            // The set the verdicts state: the one carrying
            // the most required gates, the first on a tie.
            // An accept stating only a passing request-state
            // names the first missing gate of the submit
            // set; a failing request-state refuses on its
            // own verdict above.
            let present_count = |set: &[&str]| {
                set.iter()
                    .filter(|required| gates.iter().any(|gate| gate.gate == **required))
                    .count()
            };
            let mut stated = sets[0];
            for set in &sets[1..] {
                if present_count(set) > present_count(stated) {
                    stated = set;
                }
            }
            for required in stated {
                if !gates.iter().any(|gate| gate.gate == *required) {
                    return Err(ReleaserRefusal::GateUnjudged(format!(
                        "{required}: required gate verdict missing"
                    )));
                }
            }
            if let Some(extra) = gates
                .iter()
                .find(|gate| !stated.contains(&gate.gate.as_str()))
            {
                return Err(ReleaserRefusal::GateUnjudged(format!(
                    "{}: gate verdict outside the judged gate set",
                    extra.gate
                )));
            }
            Ok(ReleaserWouldDo {
                line: decision.plan_line(),
            })
        }
    }
}

/// The gate-verdict shape bound, shared by [`execute`] and
/// the audit record: at least one verdict, at most
/// [`MAX_GATE_VERDICTS`], one per gate, each field bounded
/// like a decision field.
fn validate_gates(gates: &[GateVerdict]) -> Result<(), ReleaserRefusal> {
    // A record with no gate verdicts reads as judged when
    // nothing judged it; the trail records verdicts or it
    // does not record.
    if gates.is_empty() {
        return Err(ReleaserRefusal::Invalid(
            "a decision must carry at least one gate verdict".to_string(),
        ));
    }
    if gates.len() > MAX_GATE_VERDICTS {
        return Err(ReleaserRefusal::Invalid(format!(
            "a decision must carry at most {MAX_GATE_VERDICTS} gate verdicts"
        )));
    }
    let mut seen = std::collections::HashSet::new();
    for gate in gates {
        gate.validate()?;
        if !seen.insert(gate.gate.as_str()) {
            return Err(ReleaserRefusal::Invalid(format!(
                "duplicate gate verdict for {}",
                gate.gate
            )));
        }
    }
    Ok(())
}

/// Every gate a submit accept must carry, in audit order:
/// the producer, judge, and missing-verdict check share
/// this list, so adding a gate updates all three.
pub(crate) const SUBMIT_ACCEPT_REQUIRED_GATES: [&str; 5] = [
    "request-state",
    "installcheck",
    "build-cycles",
    "duplicated-binaries",
    "downgrade-guard",
];

/// The merged-repo submit accept gates: the tail of
/// [`SUBMIT_ACCEPT_REQUIRED_GATES`] after request-state.
pub(crate) const SUBMIT_ACCEPT_GATES: &[&str] = SUBMIT_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a package-delete accept must carry, in
/// audit order.
pub(crate) const DELETE_ACCEPT_REQUIRED_GATES: [&str; 2] = ["request-state", "delete-rdeps"];

/// The delete accept gate: the tail of
/// [`DELETE_ACCEPT_REQUIRED_GATES`] after request-state.
pub(crate) const DELETE_ACCEPT_GATES: &[&str] = DELETE_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate an add-role accept must carry, in audit
/// order.
pub(crate) const ADD_ROLE_ACCEPT_REQUIRED_GATES: [&str; 2] = ["request-state", "add-role"];

/// The add-role accept gate: the tail of
/// [`ADD_ROLE_ACCEPT_REQUIRED_GATES`] after request-state.
pub(crate) const ADD_ROLE_ACCEPT_GATES: &[&str] = ADD_ROLE_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a set-bugowner accept must carry, in audit
/// order.
pub(crate) const SET_BUGOWNER_ACCEPT_REQUIRED_GATES: [&str; 2] = ["request-state", "set-bugowner"];

/// The set-bugowner accept gate: the tail of
/// [`SET_BUGOWNER_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const SET_BUGOWNER_ACCEPT_GATES: &[&str] =
    SET_BUGOWNER_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a change-devel accept must carry, in audit
/// order.
pub(crate) const CHANGE_DEVEL_ACCEPT_REQUIRED_GATES: [&str; 2] = ["request-state", "change-devel"];

/// The change-devel accept gate: the tail of
/// [`CHANGE_DEVEL_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const CHANGE_DEVEL_ACCEPT_GATES: &[&str] =
    CHANGE_DEVEL_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a submit accept carrying accept effects
/// (updatelink, cleanup of a source that is not a home
/// branch, or
/// makeoriginolder) must carry, in audit order: the
/// merged-repo inventory plus the effects gate, so an
/// effect is judged beside the landing, never inherited
/// silently from the request options.
pub(crate) const SUBMIT_EFFECTS_ACCEPT_REQUIRED_GATES: [&str; 6] = [
    "request-state",
    "installcheck",
    "build-cycles",
    "duplicated-binaries",
    "downgrade-guard",
    "accept-effects",
];

/// The accept-effects gate: the tail of
/// [`SUBMIT_EFFECTS_ACCEPT_REQUIRED_GATES`].
pub(crate) const SUBMIT_EFFECTS_ACCEPT_GATES: &[&str] =
    SUBMIT_EFFECTS_ACCEPT_REQUIRED_GATES.split_at(5).1;

/// Every gate a project-delete accept must carry, in
/// audit order.
pub(crate) const DELETE_PROJECT_ACCEPT_REQUIRED_GATES: [&str; 2] =
    ["request-state", "delete-project"];

/// The project-delete gate: the tail of
/// [`DELETE_PROJECT_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const DELETE_PROJECT_ACCEPT_GATES: &[&str] =
    DELETE_PROJECT_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a repository-delete accept must carry, in
/// audit order.
pub(crate) const DELETE_REPOSITORY_ACCEPT_REQUIRED_GATES: [&str; 2] =
    ["request-state", "delete-repository"];

/// The repository-delete gate: the tail of
/// [`DELETE_REPOSITORY_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const DELETE_REPOSITORY_ACCEPT_GATES: &[&str] =
    DELETE_REPOSITORY_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a maintenance-incident accept must carry,
/// in audit order.
pub(crate) const MAINTENANCE_INCIDENT_ACCEPT_REQUIRED_GATES: [&str; 2] =
    ["request-state", "maintenance-incident"];

/// The maintenance-incident gate: the tail of
/// [`MAINTENANCE_INCIDENT_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const MAINTENANCE_INCIDENT_ACCEPT_GATES: &[&str] =
    MAINTENANCE_INCIDENT_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a maintenance-release accept must carry,
/// in audit order.
pub(crate) const MAINTENANCE_RELEASE_ACCEPT_REQUIRED_GATES: [&str; 2] =
    ["request-state", "maintenance-release"];

/// The maintenance-release gate: the tail of
/// [`MAINTENANCE_RELEASE_ACCEPT_REQUIRED_GATES`] after
/// request-state.
pub(crate) const MAINTENANCE_RELEASE_ACCEPT_GATES: &[&str] =
    MAINTENANCE_RELEASE_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// Every gate a release accept must carry, in audit
/// order.
pub(crate) const RELEASE_ACCEPT_REQUIRED_GATES: [&str; 2] = ["request-state", "release"];

/// The release gate: the tail of
/// [`RELEASE_ACCEPT_REQUIRED_GATES`] after request-state.
pub(crate) const RELEASE_ACCEPT_GATES: &[&str] = RELEASE_ACCEPT_REQUIRED_GATES.split_at(1).1;

/// The single shape gates: an accept stating exactly one
/// of these beside request-state states that shape, and
/// stating one beside any other shape gate refuses.
pub(crate) const SINGLE_GATE_ACCEPT_GATES: [&str; 9] = [
    DELETE_ACCEPT_GATES[0],
    ADD_ROLE_ACCEPT_GATES[0],
    SET_BUGOWNER_ACCEPT_GATES[0],
    CHANGE_DEVEL_ACCEPT_GATES[0],
    DELETE_PROJECT_ACCEPT_GATES[0],
    DELETE_REPOSITORY_ACCEPT_GATES[0],
    MAINTENANCE_INCIDENT_ACCEPT_GATES[0],
    MAINTENANCE_RELEASE_ACCEPT_GATES[0],
    RELEASE_ACCEPT_GATES[0],
];

/// The accept gate sets, one per judged request shape.
/// The plain submit set stands before the effects set:
/// verdicts stating only the merged-repo inventory read
/// as the plain shape on the present-count tie.
const ACCEPT_REQUIRED_GATE_SETS: [&[&str]; 11] = [
    &SUBMIT_ACCEPT_REQUIRED_GATES,
    &SUBMIT_EFFECTS_ACCEPT_REQUIRED_GATES,
    &DELETE_ACCEPT_REQUIRED_GATES,
    &ADD_ROLE_ACCEPT_REQUIRED_GATES,
    &SET_BUGOWNER_ACCEPT_REQUIRED_GATES,
    &CHANGE_DEVEL_ACCEPT_REQUIRED_GATES,
    &DELETE_PROJECT_ACCEPT_REQUIRED_GATES,
    &DELETE_REPOSITORY_ACCEPT_REQUIRED_GATES,
    &MAINTENANCE_INCIDENT_ACCEPT_REQUIRED_GATES,
    &MAINTENANCE_RELEASE_ACCEPT_REQUIRED_GATES,
    &RELEASE_ACCEPT_REQUIRED_GATES,
];

const DECLINE_REQUIRED_GATES: [&str; 1] = ["request-state"];
const DECLINE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&DECLINE_REQUIRED_GATES];
const SUPERSEDE_REQUIRED_GATES: [&str; 2] = ["request-state", "superseding-request-state"];
const SUPERSEDE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&SUPERSEDE_REQUIRED_GATES];
const REBUILD_REQUIRED_GATES: [&str; 1] = ["rebuild-target"];
const REBUILD_REQUIRED_GATE_SETS: [&[&str]; 1] = [&REBUILD_REQUIRED_GATES];
/// Staging-workflow gate sets: the forge states each
/// verdict from the typed staging reads (request state,
/// staging status sections, exclusion list), normalized
/// to exactly the required set like the accept gates.
pub(crate) const STAGE_REQUIRED_GATES: [&str; 3] =
    ["request-state", "staging-target", "staging-lock"];
const STAGE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&STAGE_REQUIRED_GATES];
pub(crate) const UNSTAGE_REQUIRED_GATES: [&str; 2] = ["staging-membership", "staging-lock"];
const UNSTAGE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&UNSTAGE_REQUIRED_GATES];
pub(crate) const ACCEPT_STAGING_REQUIRED_GATES: [&str; 2] = ["staging-acceptable", "staging-lock"];
const ACCEPT_STAGING_REQUIRED_GATE_SETS: [&[&str]; 1] = [&ACCEPT_STAGING_REQUIRED_GATES];
pub(crate) const EXCLUDE_REQUIRED_GATES: [&str; 3] =
    ["request-state", "staging-exclusion", "staging-lock"];
const EXCLUDE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&EXCLUDE_REQUIRED_GATES];
pub(crate) const UNEXCLUDE_REQUIRED_GATES: [&str; 2] = ["staging-exclusion", "staging-lock"];
const UNEXCLUDE_REQUIRED_GATE_SETS: [&[&str]; 1] = [&UNEXCLUDE_REQUIRED_GATES];
pub(crate) const REGISTER_STAGING_REQUIRED_GATES: [&str; 2] =
    ["staging-registration", "staging-lock"];
const REGISTER_STAGING_REQUIRED_GATE_SETS: [&[&str]; 1] = [&REGISTER_STAGING_REQUIRED_GATES];

/// The staging gate sets as written before the
/// `staging-lock` gate existed. Audit records carrying
/// exactly one of these sets are history judged under the
/// rules of their time and stay readable; new decisions
/// and new records always require the current sets above,
/// lock included. Only [`AuditRecord::validate_historical`]
/// reads these, and only for records already in the trail.
const STAGE_LEGACY_GATES: [&str; 2] = ["request-state", "staging-target"];
const STAGE_LEGACY_GATE_SETS: [&[&str]; 1] = [&STAGE_LEGACY_GATES];
const UNSTAGE_LEGACY_GATES: [&str; 1] = ["staging-membership"];
const UNSTAGE_LEGACY_GATE_SETS: [&[&str]; 1] = [&UNSTAGE_LEGACY_GATES];
const ACCEPT_STAGING_LEGACY_GATES: [&str; 1] = ["staging-acceptable"];
const ACCEPT_STAGING_LEGACY_GATE_SETS: [&[&str]; 1] = [&ACCEPT_STAGING_LEGACY_GATES];
const EXCLUDE_LEGACY_GATES: [&str; 2] = ["request-state", "staging-exclusion"];
const EXCLUDE_LEGACY_GATE_SETS: [&[&str]; 1] = [&EXCLUDE_LEGACY_GATES];
const UNEXCLUDE_LEGACY_GATES: [&str; 1] = ["staging-exclusion"];
const UNEXCLUDE_LEGACY_GATE_SETS: [&[&str]; 1] = [&UNEXCLUDE_LEGACY_GATES];
const REGISTER_STAGING_LEGACY_GATES: [&str; 1] = ["staging-registration"];
const REGISTER_STAGING_LEGACY_GATE_SETS: [&[&str]; 1] = [&REGISTER_STAGING_LEGACY_GATES];

/// The pre-`staging-lock` gate sets for a staging
/// decision, `None` for every other decision.
fn legacy_gate_sets(decision: &ReleaserDecision) -> Option<&'static [&'static [&'static str]]> {
    match decision {
        ReleaserDecision::Stage { .. } => Some(&STAGE_LEGACY_GATE_SETS),
        ReleaserDecision::Unstage { .. } => Some(&UNSTAGE_LEGACY_GATE_SETS),
        ReleaserDecision::AcceptStaging { .. } => Some(&ACCEPT_STAGING_LEGACY_GATE_SETS),
        ReleaserDecision::Exclude { .. } => Some(&EXCLUDE_LEGACY_GATE_SETS),
        ReleaserDecision::Unexclude { .. } => Some(&UNEXCLUDE_LEGACY_GATE_SETS),
        ReleaserDecision::RegisterStaging { .. } => Some(&REGISTER_STAGING_LEGACY_GATE_SETS),
        _ => None,
    }
}

/// One gate's verdict on a decision, as recorded in the
/// audit trail. [`judge_gates`] produces the verdicts for
/// the gates it can read; an accept shape or read the
/// gates cannot judge records UNJUDGED, never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateVerdictKind {
    /// The gate judged the decision and it passed.
    Pass,
    /// The gate judged the decision and it failed.
    Fail,
    /// The gate could not judge; the decision is unproven
    /// under it, never a silent pass. The alias reads audit
    /// records written with the previous wire spelling.
    #[serde(alias = "not-proven")]
    Unjudged,
}

impl GateVerdictKind {
    /// The stable label the audit rendering uses, matching
    /// the wire spelling.
    pub fn label(self) -> &'static str {
        match self {
            GateVerdictKind::Pass => "pass",
            GateVerdictKind::Fail => "fail",
            GateVerdictKind::Unjudged => "unjudged",
        }
    }
}

/// A named gate verdict with the detail an auditor reads.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateVerdict {
    /// The gate name, as the gate spells it.
    pub gate: String,
    /// What the gate judged.
    pub verdict: GateVerdictKind,
    /// Why, in one line.
    pub detail: String,
}

impl GateVerdict {
    fn validate(&self) -> Result<(), ReleaserRefusal> {
        // The same shape bound the decision fields carry:
        // a persisted gate name or detail must not spoof an
        // auditor's rendering or bloat the store unbounded.
        let invalid = |detail: String| Err(ReleaserRefusal::Invalid(detail));
        if self.gate.is_empty()
            || self.gate.chars().count() > MAX_ID_CHARS
            || self.gate.chars().any(|c| c.is_whitespace())
            || has_control_or_format(&self.gate)
        {
            return invalid(format!(
                "gate name must be one non-empty token of at most {MAX_ID_CHARS} characters, \
                 without whitespace, control, or format characters"
            ));
        }
        if self.detail.trim().is_empty() {
            return invalid(format!(
                "gate {} verdict detail must not be empty",
                self.gate
            ));
        }
        if self.detail.chars().count() > MAX_TEXT_CHARS {
            return invalid(format!(
                "gate {} verdict detail must be at most {MAX_TEXT_CHARS} characters",
                self.gate
            ));
        }
        if has_control_or_format(&self.detail) {
            return invalid(format!(
                "gate {} verdict detail must not contain control or format characters",
                self.gate
            ));
        }
        Ok(())
    }
}

/// What a recorded decision did: executed on the forge
/// in live mode, a would-do line in dry-run, or a refusal
/// with its reason. The audit trail says exactly which.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum DecisionOutcome {
    /// Live: the forge accepted the decision; the line
    /// names what executed.
    Executed {
        /// The executed line.
        line: String,
    },
    /// Dry-run: the would-do line, nothing written to a forge.
    WouldDo {
        /// The would-do line the dry run recorded.
        line: String,
    },
    /// Refused under the recorded mode, with the reason.
    Refused {
        /// Why the decision refused.
        reason: String,
    },
}

/// One auditable releaser decision: when it was judged, the
/// mode it was judged under, the typed decision, every gate
/// verdict, and the outcome. Persisted one JSON object per
/// line by [`append_audit_record`]; read back fail-closed by
/// [`load_audit_records`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Unix seconds when the decision was recorded.
    pub recorded_at: u64,
    /// The mode the decision was judged under.
    pub mode: ReleaserMode,
    /// The boundary that capped the configured mode to
    /// `mode`, when one did. Absent on records judged
    /// under the configured mode itself, and on records
    /// written before caps were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_cap: Option<ModeCap>,
    /// The typed decision.
    pub decision: ReleaserDecision,
    /// Gate verdicts, one per gate, in judgement order.
    pub gates: Vec<GateVerdict>,
    /// What the decision did under `mode`.
    pub outcome: DecisionOutcome,
}

/// Whether a mode cap can stand under `mode`: the kill
/// switch only under disabled, every other cap never
/// under live. Shared by the audit record and the
/// pre-execution check, so an inconsistent cap refuses
/// before forge contact instead of after execution.
fn mode_cap_consistent(mode: ReleaserMode, mode_cap: Option<ModeCap>) -> bool {
    match mode_cap {
        Some(ModeCap::KillSwitch) => mode == ReleaserMode::Disabled,
        Some(_) => mode != ReleaserMode::Live,
        None => true,
    }
}

impl AuditRecord {
    /// Validate a record being written now: the current
    /// gate sets apply, `staging-lock` included.
    fn validate(&self) -> Result<(), ReleaserRefusal> {
        self.validate_judged(None)
    }

    /// Validate a record already in the trail: current
    /// rules first, so a current refusal for a missing
    /// `staging-lock` verdict stays the refusal it was
    /// recorded as. Only a staging record carrying no
    /// lock verdict whose outcome the current rules
    /// cannot explain falls back to the pre-lock gate
    /// sets in force when it was written, so upgrading
    /// does not make pre-lock history unreadable.
    fn validate_historical(&self) -> Result<(), ReleaserRefusal> {
        match self.validate() {
            Ok(()) => Ok(()),
            Err(current) => match legacy_gate_sets(&self.decision) {
                Some(sets)
                    if !self.gates.iter().any(|gate| gate.gate == "staging-lock")
                        && self.validate_judged(Some(sets)).is_ok() =>
                {
                    Ok(())
                }
                _ => Err(current),
            },
        }
    }

    fn validate_judged(&self, legacy_sets: Option<&[&[&str]]>) -> Result<(), ReleaserRefusal> {
        // The outcome must be one the mode, decision, and
        // gate verdicts allow: a would-do only in dry-run
        // with every required gate passing, an executed
        // line only in live with every required gate
        // passing and the line the decision derives, and a
        // refusal only where judging refuses — or, in live
        // with gates passing, a forge failure, which only
        // the forge could have reported. Anything else is
        // forged history and refuses. Invalid decision or
        // gate data refuses here too.
        // A cap record must stand under the mode its cap
        // produces: the kill switch only under disabled,
        // every other cap never under live. Anything else
        // mislabels why the decision was held.
        let cap_consistent = mode_cap_consistent(self.mode, self.mode_cap);
        if !cap_consistent {
            return Err(ReleaserRefusal::Invalid(
                "audit mode cap does not match the recorded mode".to_string(),
            ));
        }
        let judged = match legacy_sets {
            Some(sets) => execute_with_gate_sets(self.mode, &self.decision, &self.gates, sets),
            None => execute(self.mode, &self.decision, &self.gates),
        };
        let allowed = match (&judged, &self.outcome) {
            (Ok(would), DecisionOutcome::WouldDo { line }) => {
                self.mode == ReleaserMode::DryRun && *line == would.line
            }
            (Ok(_), DecisionOutcome::Executed { line }) => {
                self.mode == ReleaserMode::Live && *line == self.decision.executed_line()
            }
            (Ok(_), DecisionOutcome::Refused { reason }) => {
                self.mode == ReleaserMode::Live
                    && reason.starts_with("releaser forge execution failed: ")
                    && reason.len() > "releaser forge execution failed: ".len()
            }
            (Err(ReleaserRefusal::Invalid(detail)), _) => {
                return Err(ReleaserRefusal::Invalid(detail.clone()));
            }
            (Err(refusal), DecisionOutcome::Refused { reason }) => {
                // The plain refusal, or the live re-read
                // refusal: gates passed on the first read
                // and refused the pre-execution re-read,
                // whose verdicts the record carries. The
                // shared derivation labels a failed
                // re-read stale and an unjudged one
                // neutrally, never stale.
                *reason == refusal.to_string()
                    || (self.mode == ReleaserMode::Live
                        && *reason == reread_refusal_reason(refusal))
            }
            _ => false,
        };
        if !allowed {
            return Err(ReleaserRefusal::Invalid(
                "audit outcome does not match the mode and decision".to_string(),
            ));
        }
        Ok(())
    }
}

/// Judge `decision` under `mode` with its `gates` verdicts
/// and return the audit record for a non-executing
/// outcome: a dry-run would-do or a refusal. Pure:
/// persisting is [`append_audit_record`]'s step. A live
/// decision whose gates pass has no outcome here — it
/// executes through [`run_decision`], which records the
/// executed or forge-failed outcome — so that shape
/// refuses as invalid caller data and records nothing.
/// Invalid decision or gate data refuses likewise.
pub fn record_decision(
    recorded_at: u64,
    mode: ReleaserMode,
    decision: ReleaserDecision,
    gates: Vec<GateVerdict>,
) -> Result<AuditRecord, ReleaserRefusal> {
    let outcome = match execute(mode, &decision, &gates) {
        Ok(would) if mode == ReleaserMode::DryRun => DecisionOutcome::WouldDo { line: would.line },
        Ok(_) => {
            return Err(ReleaserRefusal::Invalid(
                "a live decision with passing gates executes through run_decision, \
                 it does not record a would-do"
                    .to_string(),
            ));
        }
        Err(ReleaserRefusal::Invalid(detail)) => {
            return Err(ReleaserRefusal::Invalid(detail));
        }
        Err(refusal) => DecisionOutcome::Refused {
            reason: refusal.to_string(),
        },
    };
    let record = AuditRecord {
        recorded_at,
        mode,
        mode_cap: None,
        decision,
        gates,
        outcome,
    };
    record.validate()?;
    Ok(record)
}

/// Append one audit record as a JSON line, fsynced before
/// returning: an audit trail that loses its last record to a
/// crash is worse than none. The file is created `0600` on
/// Unix and its parent directory fsynced on the first record;
/// existing content is never rewritten. The record itself
/// must carry the current gate sets; the existing store
/// is validated first — a torn, malformed, forged, or
/// oversized trail refuses the append loud, never an `Ok`
/// into a store [`load_audit_records`] would refuse whole,
/// and a record older than the trail's last refuses so the
/// trail stays in recorded order. A write or fsync failure
/// after validation may leave the record written, whole or
/// torn, with its durability unconfirmed; it is reported
/// as an error, never as no record. Appends are the single
/// writer's step: a caller serializes them, as the daemon
/// will when a decision path records.
pub fn append_audit_record(path: &Path, record: &AuditRecord) -> Result<(), String> {
    record.validate().map_err(|refusal| refusal.to_string())?;
    let mut line = serde_json::to_string(record).map_err(|err| err.to_string())?;
    line.push('\n');
    // One opened fd carries validation and the append: the
    // path is never reopened between checking the trail and
    // writing to it, so an entry swapped in the state
    // directory after validation (a symlink to a file
    // elsewhere, a FIFO) cannot redirect the record or its
    // chmod. `O_NOFOLLOW` refuses a symlink at open,
    // `O_NONBLOCK` keeps a FIFO from blocking it, and the
    // fstat re-check judges the opened file, not the name.
    let mut options = std::fs::OpenOptions::new();
    options.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(path)
        .map_err(|err| format!("open releaser audit {}: {err}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|err| format!("stat releaser audit {}: {err}", path.display()))?;
    if !opened.file_type().is_file() {
        return Err(format!(
            "releaser audit {} is not a regular file",
            path.display()
        ));
    }
    let existing_len = opened.len();
    if existing_len > MAX_AUDIT_BYTES {
        return Err(format!(
            "releaser audit {} exceeds {MAX_AUDIT_BYTES} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::take(&mut file, MAX_AUDIT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read releaser audit {}: {err}", path.display()))?;
    let existing = parse_audit_records(path, bytes)?;
    if let Some(last) = existing.last()
        && record.recorded_at < last.recorded_at
    {
        return Err(format!(
            "releaser audit {}: record at {} predates the trail's last record at {}",
            path.display(),
            record.recorded_at,
            last.recorded_at
        ));
    }
    if existing_len + line.len() as u64 > MAX_AUDIT_BYTES {
        return Err(format!(
            "releaser audit {} would exceed {MAX_AUDIT_BYTES} bytes; refusing to append",
            path.display()
        ));
    }
    // An empty pre-existing file needs the parent fsync
    // as much as a created one: its first record is the
    // one a crash could lose with the directory entry.
    let first_record = existing_len == 0;
    // A pre-existing store with looser permissions is
    // tightened to the creation mode, never left readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod releaser audit {}: {err}", path.display()))?;
    }
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("append releaser audit {}: {err}", path.display()))?;
    if first_record && !crate::atomic::sync_parent(path) {
        return Err(format!(
            "append releaser audit {}: parent directory fsync failed; \
             record written, durability unconfirmed",
            path.display()
        ));
    }
    Ok(())
}

/// The largest audit store [`load_audit_records`] reads and
/// [`append_audit_record`] grows. Past it both refuse
/// rather than serving or extending a partial history as
/// the whole trail.
const MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;

/// Read the audit store back, oldest first. A missing file
/// is an empty trail; anything else unreadable — oversized
/// (judged from metadata before any read, so the cap bounds
/// memory), not a regular file, a torn last line with no
/// trailing newline, a malformed line, an unknown field, a
/// record whose outcome does not match its mode and
/// decision (a staging record written before the
/// `staging-lock` gate is judged against the gate sets of
/// its time), or records out of recorded order — refuses
/// whole, never a partial history presented as complete.
/// The outcome check is consistency, not authentication: a
/// hand-written consistent record or deleted lines are not
/// detectable, and the trail does not claim otherwise.
pub fn load_audit_records(path: &Path) -> Result<Vec<AuditRecord>, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("stat releaser audit {}: {err}", path.display())),
    };
    if !metadata.file_type().is_file() {
        return Err(format!(
            "releaser audit {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_AUDIT_BYTES {
        return Err(format!(
            "releaser audit {} exceeds {MAX_AUDIT_BYTES} bytes",
            path.display()
        ));
    }
    // The pre-check above judges the name; the open must
    // judge the file: `O_NOFOLLOW` refuses an entry swapped
    // for a symlink after the check, `O_NONBLOCK` keeps a
    // swapped-in FIFO from blocking, and the fstat re-check
    // refuses anything the swap left non-regular.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|err| format!("open releaser audit {}: {err}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|err| format!("stat releaser audit {}: {err}", path.display()))?;
    if !opened.file_type().is_file() {
        return Err(format!(
            "releaser audit {} is not a regular file",
            path.display()
        ));
    }
    if opened.len() > MAX_AUDIT_BYTES {
        return Err(format!(
            "releaser audit {} exceeds {MAX_AUDIT_BYTES} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::take(file, MAX_AUDIT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read releaser audit {}: {err}", path.display()))?;
    parse_audit_records(path, bytes)
}

/// Parse and validate audit-store bytes read from an opened
/// regular file: torn, malformed, forged, oversized, or
/// out-of-order trails refuse whole.
fn parse_audit_records(path: &Path, bytes: Vec<u8>) -> Result<Vec<AuditRecord>, String> {
    if bytes.len() as u64 > MAX_AUDIT_BYTES {
        return Err(format!(
            "releaser audit {} exceeds {MAX_AUDIT_BYTES} bytes",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("releaser audit {} is not UTF-8", path.display()))?;
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(format!(
            "releaser audit {} ends in a torn line with no trailing newline",
            path.display()
        ));
    }
    let mut records: Vec<AuditRecord> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let record: AuditRecord = serde_json::from_str(line).map_err(|err| {
            format!(
                "releaser audit {} line {}: {err}",
                path.display(),
                index + 1
            )
        })?;
        record.validate_historical().map_err(|refusal| {
            format!(
                "releaser audit {} line {}: {refusal}",
                path.display(),
                index + 1
            )
        })?;
        if let Some(previous) = records.last()
            && record.recorded_at < previous.recorded_at
        {
            return Err(format!(
                "releaser audit {} line {}: recorded_at {} predates the previous record at {}",
                path.display(),
                index + 1,
                record.recorded_at,
                previous.recorded_at
            ));
        }
        records.push(record);
    }
    Ok(records)
}

/// Take the audit trail's cross-process lock: the one
/// serialization point every recording seam holds across
/// judge, execute, and append.
fn lock_audit(path: &Path) -> Result<std::fs::File, String> {
    let lock_path = crate::atomic::suffixed_path(path, ".lock");
    crate::atomic::blocking_lock(&lock_path, &mut || {})
        .map_err(|error| format!("lock releaser audit {}: {error}", lock_path.display()))
}

/// Judge `decision` under `mode` and `gates` and append
/// the audit record to the store at `path`, returning the
/// record persisted. The one caller seam a decision path
/// records through, so a decision cannot be judged
/// without being recorded or recorded without being
/// judged: invalid data records nothing, a refusal is
/// recorded as the refusal it is, and a torn, malformed,
/// forged, or oversized trail refuses before anything is
/// written, so no caller reports a decision recorded into
/// a store that cannot be read back. A failure during or
/// after the write itself — a partial write, the file
/// fsync, or the parent-directory fsync on the first
/// record — is different: the record may already stand in
/// the trail, whole or torn, with its durability
/// unconfirmed, so a caller must read the trail back
/// before retrying, never retry blind and duplicate it.
/// Judge and append serialize under the same audit lock
/// [`run_decision`] takes, so the two seams cannot
/// interleave records. Nothing here contacts a forge; a
/// would-do record is a dry-run plan line, not an action.
pub fn judge_and_record(
    path: &Path,
    recorded_at: u64,
    mode: ReleaserMode,
    decision: ReleaserDecision,
    gates: Vec<GateVerdict>,
) -> Result<AuditRecord, String> {
    let _lock = lock_audit(path)?;
    let record = record_decision(recorded_at, mode, decision, gates)
        .map_err(|refusal| refusal.to_string())?;
    append_audit_record(path, &record)?;
    Ok(record)
}

/// The forge surface a releaser decision judges and
/// executes through: state reads for the gates, and the
/// four decision writes. The OBS implementation is
/// `SshObsClient` in `crate::credential_policy`, over the
/// geectl typed leaves; tests drive a fake. Errors are
/// plain strings naming the failure — a read error judges
/// its gate unjudged, a write error records as a forge
/// failure, and neither is ever a pass.
pub trait ReleaserForge {
    /// The state name of request `request` (`new`,
    /// `review`, `accepted`, `declined`, `revoked`,
    /// `superseded`, `deleted`), or why it could not be
    /// read.
    fn request_state(&self, request: &str) -> Result<String, String>;
    /// Whether the rebuild cell has a known build status,
    /// or why that could not be read.
    fn rebuild_target(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
    ) -> Result<bool, String>;
    /// The accept gate verdicts for request `request`,
    /// judged from forge evidence: the four merged-repo
    /// gates (`installcheck`, `build-cycles`,
    /// `duplicated-binaries`, `downgrade-guard`) for a
    /// submit action, those four plus `accept-effects`
    /// for a submit carrying accept effects, or the one
    /// shape gate (`delete-rdeps`, `add-role`,
    /// `set-bugowner`, `change-devel`, `delete-project`,
    /// `delete-repository`, `maintenance-incident`,
    /// `maintenance-release`, `release`) for an action of
    /// that shape, aggregated over several actions of
    /// the one shape. A shape the gates cannot judge
    /// states its shape's gates UNJUDGED.
    /// [`judge_gates`] normalizes the set: a missing,
    /// duplicated, unknown, or mixed-shape gate judges
    /// UNJUDGED, never a pass the forge did not state.
    fn accept_gates(&self, request: &str) -> Vec<GateVerdict>;
    /// The staging-workflow gate verdicts for a staging
    /// decision (stage, unstage, accept-staging, exclude,
    /// unexclude, register-staging), judged from the typed
    /// staging reads: request state, the staging project's
    /// status sections, and the exclusion list. A read the
    /// gates cannot judge states its gates UNJUDGED;
    /// [`judge_gates`] normalizes to exactly the required
    /// set, so a missing, duplicated, or unknown gate
    /// judges UNJUDGED, never a pass.
    fn staging_gates(&self, decision: &ReleaserDecision) -> Vec<GateVerdict>;
    /// Execute a gate-passing decision on the forge.
    fn execute_decision(&self, decision: &ReleaserDecision) -> Result<(), String>;
}

/// Forge error text bounded and stripped of control and
/// format characters, so an error carrying newlines or
/// bidi overrides still records as one auditable detail
/// instead of refusing the record as invalid data.
pub(crate) fn clean_forge_error(error: &str) -> String {
    let categories =
        icu_properties::CodePointMapData::<icu_properties::props::GeneralCategory>::new();
    let cleaned: String = error
        .chars()
        .filter(|c| {
            !c.is_control() && categories.get(*c) != icu_properties::props::GeneralCategory::Format
        })
        .take(512)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        "forge error with no readable detail".to_string()
    } else {
        cleaned
    }
}

fn verdict(gate: &str, kind: GateVerdictKind, detail: String) -> GateVerdict {
    GateVerdict {
        gate: gate.to_string(),
        verdict: kind,
        detail,
    }
}

/// Judge the required gates for `decision` from forge
/// reads. Request-state gates pass only from a state the
/// decision may act on; an unreadable request judges
/// unjudged and a settled one fails, and an accept whose
/// request-state does not pass carries that verdict
/// alone — its shape gates were never stated. The
/// accept gates are
/// the forge's request-scoped verdicts, normalized to
/// exactly one required set: that shape's set when the
/// forge states exactly one single shape gate, the
/// submit-effects set when it states the merged-repo
/// gates plus the effects gate, the submit set
/// otherwise, with a mixed or unknown stated gate
/// poisoning the submit set UNJUDGED. A `None`
/// forge judges every gate unjudged
/// without contact, for the disabled mode.
pub fn judge_gates(
    forge: Option<&dyn ReleaserForge>,
    decision: &ReleaserDecision,
) -> Vec<GateVerdict> {
    let state_gate = |gate: &str, request: &str, allowed: &[&str]| -> GateVerdict {
        let Some(forge) = forge else {
            return verdict(
                gate,
                GateVerdictKind::Unjudged,
                format!("request {request} state not read: no forge contact"),
            );
        };
        match forge.request_state(request) {
            Ok(state) if allowed.contains(&state.as_str()) => verdict(
                gate,
                GateVerdictKind::Pass,
                format!("request {request} is {state}"),
            ),
            Ok(state) => verdict(
                gate,
                GateVerdictKind::Fail,
                format!("request {request} is {state}, not {}", allowed.join("/")),
            ),
            Err(error) => verdict(
                gate,
                GateVerdictKind::Unjudged,
                format!(
                    "request {request} state unreadable: {}",
                    clean_forge_error(&error)
                ),
            ),
        }
    };
    match decision {
        ReleaserDecision::Accept { request } => {
            let state = state_gate(SUBMIT_ACCEPT_REQUIRED_GATES[0], request, &["new", "review"]);
            if state.verdict != GateVerdictKind::Pass {
                // A settled or unreadable request needs no
                // accept evidence read, and its shape was
                // never stated: the audit carries
                // request-state alone, never a submit set
                // invented for a delete or release shape.
                // The failing or unjudged state refuses.
                return vec![state];
            }
            let mut gates = vec![state];
            // An unknown stated gate name poisons the set
            // rather than being dropped.
            let stated = forge.map(|forge| forge.accept_gates(request));
            // Exactly one single shape gate states that
            // shape; anything beside it is a mixed or
            // unknown stated set and poisons below.
            if let Some([only]) = stated.as_deref()
                && SINGLE_GATE_ACCEPT_GATES.contains(&only.gate.as_str())
            {
                gates.push(only.clone());
                return gates;
            }
            // The merged-repo gates plus exactly the
            // effects gate state the submit-effects shape:
            // each gate once, no other stated gate. Any
            // other combination falls through to the
            // submit normalization, which poisons an
            // unknown or duplicated stated gate UNJUDGED.
            if let Some(stated) = stated.as_deref()
                && stated.len() == SUBMIT_ACCEPT_GATES.len() + 1
                && SUBMIT_ACCEPT_GATES
                    .iter()
                    .chain(SUBMIT_EFFECTS_ACCEPT_GATES)
                    .all(|gate| {
                        stated
                            .iter()
                            .filter(|verdict| verdict.gate == *gate)
                            .count()
                            == 1
                    })
            {
                for gate in SUBMIT_ACCEPT_GATES
                    .iter()
                    .chain(SUBMIT_EFFECTS_ACCEPT_GATES)
                {
                    let only = stated
                        .iter()
                        .find(|verdict| verdict.gate == *gate)
                        .expect("count checked");
                    gates.push(only.clone());
                }
                return gates;
            }
            let unknown_stated = stated
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|verdict| !SUBMIT_ACCEPT_GATES.contains(&verdict.gate.as_str()));
            for gate in SUBMIT_ACCEPT_GATES.iter().copied() {
                let matches: Vec<&GateVerdict> = stated
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|verdict| verdict.gate == gate)
                    .collect();
                gates.push(match matches.as_slice() {
                    _ if unknown_stated => verdict(
                        gate,
                        GateVerdictKind::Unjudged,
                        "forge stated an unknown or mixed-shape gate verdict".to_string(),
                    ),
                    [only] => (*only).clone(),
                    [] => verdict(
                        gate,
                        GateVerdictKind::Unjudged,
                        if forge.is_none() {
                            "merged-repo evidence not read: no forge contact".to_string()
                        } else {
                            "forge stated no verdict for this gate".to_string()
                        },
                    ),
                    _ => verdict(
                        gate,
                        GateVerdictKind::Unjudged,
                        "forge stated duplicate verdicts for this gate".to_string(),
                    ),
                });
            }
            gates
        }
        ReleaserDecision::Decline { request, .. } => {
            vec![state_gate("request-state", request, &["new", "review"])]
        }
        ReleaserDecision::Supersede {
            request,
            superseded_by,
        } => vec![
            state_gate("request-state", request, &["new", "review", "declined"]),
            state_gate(
                "superseding-request-state",
                superseded_by,
                &["new", "review", "accepted"],
            ),
        ],
        ReleaserDecision::Rebuild {
            project,
            package,
            repository,
            arch,
        } => {
            let gate = match forge {
                None => verdict(
                    "rebuild-target",
                    GateVerdictKind::Unjudged,
                    format!("{project}/{package} cell not read: no forge contact"),
                ),
                Some(forge) => match forge.rebuild_target(project, package, repository, arch) {
                    Ok(true) => verdict(
                        "rebuild-target",
                        GateVerdictKind::Pass,
                        format!(
                            "{project}/{package} has a known build status in {repository}/{arch}"
                        ),
                    ),
                    Ok(false) => verdict(
                        "rebuild-target",
                        GateVerdictKind::Fail,
                        format!(
                            "{project}/{package} has no known {repository}/{arch} build status"
                        ),
                    ),
                    Err(error) => verdict(
                        "rebuild-target",
                        GateVerdictKind::Unjudged,
                        format!(
                            "{project}/{package} cell unreadable: {}",
                            clean_forge_error(&error)
                        ),
                    ),
                },
            };
            vec![gate]
        }
        ReleaserDecision::Stage { .. }
        | ReleaserDecision::Unstage { .. }
        | ReleaserDecision::AcceptStaging { .. }
        | ReleaserDecision::Exclude { .. }
        | ReleaserDecision::Unexclude { .. }
        | ReleaserDecision::RegisterStaging { .. } => {
            let required = decision.required_gate_sets()[0];
            let stated = forge.map(|forge| forge.staging_gates(decision));
            let unknown_stated = stated
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|verdict| !required.contains(&verdict.gate.as_str()));
            required
                .iter()
                .copied()
                .map(|gate| {
                    let matches: Vec<&GateVerdict> = stated
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .filter(|verdict| verdict.gate == gate)
                        .collect();
                    match matches.as_slice() {
                        _ if unknown_stated => verdict(
                            gate,
                            GateVerdictKind::Unjudged,
                            "forge stated an unknown staging gate verdict".to_string(),
                        ),
                        [only] => (*only).clone(),
                        [] => verdict(
                            gate,
                            GateVerdictKind::Unjudged,
                            if forge.is_none() {
                                "staging evidence not read: no forge contact".to_string()
                            } else {
                                "forge stated no verdict for this gate".to_string()
                            },
                        ),
                        _ => verdict(
                            gate,
                            GateVerdictKind::Unjudged,
                            "forge stated duplicate verdicts for this gate".to_string(),
                        ),
                    }
                })
                .collect()
        }
    }
}

/// Whether a trail of `existing_len` bytes can still take
/// one more record: the reserve bounds a record (bounded
/// ids, reason, and gate details) with room to spare, so
/// preflight refuses a near-cap trail before execution
/// instead of executing unaudited.
fn audit_append_reserve_ok(existing_len: u64) -> bool {
    existing_len + 64 * 1024 <= MAX_AUDIT_BYTES
}

/// Whether the trail can take the record this decision
/// will append, judged on the serialized worst-case
/// outcome for the judged gates: gate details are
/// char-bounded, not byte-bounded, so a fixed reserve
/// under-counts multibyte and escaped text. Checked
/// after judging and before execution, so a record
/// that cannot fit refuses instead of executing
/// unaudited.
fn audit_record_fits(
    existing_len: u64,
    recorded_at: u64,
    mode: ReleaserMode,
    mode_cap: Option<ModeCap>,
    decision: &ReleaserDecision,
    gates: &[GateVerdict],
) -> bool {
    let outcomes = [
        DecisionOutcome::Executed {
            line: decision.executed_line(),
        },
        DecisionOutcome::WouldDo {
            line: decision.plan_line(),
        },
        // The refusal reason repeats a judged gate detail
        // (char-bounded, multibyte) or a forge error bounded
        // to 512 chars; model both at their widest so the
        // fit check never passes a record that then refuses
        // to append after execution.
        DecisionOutcome::Refused {
            reason: format!(
                "releaser forge execution failed: {} {}",
                gates
                    .iter()
                    .map(|gate| gate.detail.as_str())
                    .max_by_key(|detail| detail.len())
                    .unwrap_or_default(),
                "\u{10000}".repeat(512)
            ),
        },
    ];
    outcomes.iter().all(|outcome| {
        let record = AuditRecord {
            recorded_at,
            mode,
            mode_cap,
            decision: decision.clone(),
            gates: gates.to_vec(),
            outcome: outcome.clone(),
        };
        serde_json::to_string(&record)
            .map(|line| existing_len + (line.len() as u64) < MAX_AUDIT_BYTES)
            .unwrap_or(false)
    })
}

/// Run one operator decision end to end: judge its gates,
/// act under `mode`, and append the audit record at
/// `path`, returning the record persisted. Disabled
/// records the refusal without forge contact (`forge` may
/// be `None` only then; a dry-run or live decision with
/// no forge judges every gate unjudged and refuses).
/// Dry-run records the would-do line. Live executes only
/// with every required gate passing, then records the
/// executed line; a forge error records as a refusal
/// naming it. The audit append runs after execution, so
/// an append failure after a live execution is reported
/// as an error naming that the decision executed — the
/// caller reads the trail back before retrying, never
/// retries blind. Invalid decision data records nothing.
pub fn run_decision(
    path: &Path,
    recorded_at: u64,
    mode: ReleaserMode,
    mode_cap: Option<ModeCap>,
    decision: ReleaserDecision,
    forge: Option<&dyn ReleaserForge>,
) -> Result<AuditRecord, String> {
    decision.validate().map_err(|refusal| refusal.to_string())?;
    if !mode_cap_consistent(mode, mode_cap) {
        return Err(
            "audit mode cap does not match the recorded mode; refusing before execution"
                .to_string(),
        );
    }
    // Serialize judge, execute, and append across processes
    // and preflight the trail before any forge contact: a
    // torn, forged, oversized, or out-of-order trail refuses
    // here, never after a live write landed unaudited.
    let _lock = lock_audit(path)?;
    let existing = load_audit_records(path)?;
    let existing_len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if !audit_append_reserve_ok(existing_len) {
        return Err(format!(
            "releaser audit {} has no room for another record within {MAX_AUDIT_BYTES} bytes; refusing before execution",
            path.display()
        ));
    }
    if let Some(last) = existing.last()
        && recorded_at < last.recorded_at
    {
        return Err(format!(
            "releaser audit {}: record at {recorded_at} predates the trail's last record at {}",
            path.display(),
            last.recorded_at
        ));
    }
    let mut gates = judge_gates(
        if mode == ReleaserMode::Disabled {
            None
        } else {
            forge
        },
        &decision,
    );
    if !audit_record_fits(existing_len, recorded_at, mode, mode_cap, &decision, &gates) {
        return Err(format!(
            "releaser audit {} has no room for this decision's record within {MAX_AUDIT_BYTES} bytes; refusing before execution",
            path.display()
        ));
    }
    let judged = execute(mode, &decision, &gates);
    let outcome = match judged {
        Ok(would) if mode == ReleaserMode::DryRun => DecisionOutcome::WouldDo { line: would.line },
        Ok(_) => {
            // Live with every required gate passing: the
            // forge is present, because gates judged
            // without one are unjudged and refuse above.
            // Passing gates were read from a forge, so one
            // is present; refuse rather than panic if a
            // future gate source breaks that invariant.
            let Some(forge) = forge else {
                return Err(
                    "releaser gates passed without a forge; refusing to execute".to_string()
                );
            };
            // Re-judge immediately before executing: the
            // request's own action and pinned source are
            // fixed, but the target side moves — another
            // accept landing a higher EVR, a package
            // gaining a dependent — and the first read
            // must not bind an accept the moved target
            // never judged. The audit record carries the
            // re-read verdicts, the ones the act (or the
            // re-read refusal) actually judged. The re-read
            // narrows the race to the execute call itself;
            // it cannot close it (see docs/releaser.md).
            gates = judge_gates(Some(forge), &decision);
            match execute(mode, &decision, &gates) {
                Ok(_) => match forge.execute_decision(&decision) {
                    Ok(()) => DecisionOutcome::Executed {
                        line: decision.executed_line(),
                    },
                    Err(error) => DecisionOutcome::Refused {
                        reason: ReleaserRefusal::ForgeFailed(clean_forge_error(&error)).to_string(),
                    },
                },
                Err(refusal) => DecisionOutcome::Refused {
                    reason: reread_refusal_reason(&refusal),
                },
            }
        }
        Err(refusal) => DecisionOutcome::Refused {
            reason: refusal.to_string(),
        },
    };
    let executed = matches!(outcome, DecisionOutcome::Executed { .. });
    let record = AuditRecord {
        recorded_at,
        mode,
        mode_cap,
        decision,
        gates,
        outcome,
    };
    record.validate().map_err(|refusal| refusal.to_string())?;
    append_audit_record(path, &record).map_err(|error| {
        if executed {
            format!("decision executed on the forge but its audit record failed: {error}")
        } else {
            error
        }
    })?;
    Ok(record)
}

/// The audit store path beside the queue store: a sibling
/// `releaser-audit.jsonl`, in the `.dry-run` shadow fork
/// when `shadow` selects that namespace, like the queue
/// store and the budget ledger beside it. One spelling,
/// shared by the status read and any decision path that
/// records, so the trail read is the trail written.
pub fn audit_path_for_mode(queue_path: &str, shadow: bool) -> std::path::PathBuf {
    let live = Path::new(queue_path).with_file_name("releaser-audit.jsonl");
    if shadow {
        crate::dry_run::shadow_path(&live)
    } else {
        live
    }
}

/// The audit line the status section carries: how many
/// decisions the trail records and what the last one did,
/// or the unreadable trail named as such — never an empty
/// trail presented where a torn one stands. Both the error
/// text and the last outcome flatten through
/// `notify::strip_newlines`, the status verdict's strip:
/// validated fields are control- and format-free but may
/// carry U+2028/U+2029 line separators (a decline reason, a
/// gate detail), and a path in the error may carry
/// anything, so neither can forge a status line.
pub fn audit_status_line(trail: &Result<Vec<AuditRecord>, String>) -> String {
    match trail {
        Err(error) => format!(
            "audit: unreadable: {}\n",
            crate::notify::strip_newlines(error)
        ),
        Ok(records) if records.is_empty() => "audit: no records recorded\n".to_string(),
        Ok(records) => {
            let last = records.last().expect("non-empty trail checked above");
            let outcome = crate::notify::strip_newlines(&match &last.outcome {
                DecisionOutcome::Executed { line } => line.clone(),
                DecisionOutcome::WouldDo { line } => line.clone(),
                DecisionOutcome::Refused { reason } => format!("refused: {reason}"),
            });
            format!(
                "audit: {} record(s); last: {} at {}: {outcome}\n",
                records.len(),
                last.decision.kind(),
                last.recorded_at,
            )
        }
    }
}

/// What execution does under a mode, stated plainly and
/// shared by the CLI status section and the dashboard
/// Roles tab. Live names its caps: the mode alone never
/// executes while a cap holds, so the wording must not
/// read as unconditional execution.
pub fn execution_wording(mode: ReleaserMode) -> &'static str {
    match mode {
        ReleaserMode::Disabled => "refused (role disabled)",
        ReleaserMode::DryRun => "dry-run only (would-do, no writes)",
        ReleaserMode::Live => {
            "live (gate-passing accept, decline, supersede, rebuild, stage, \
             unstage, accept-staging, exclude, unexclude, register-staging \
             execute unless capped: kill switch refuses; global dry-run or \
             missing `--live`, report-only, and testing cap at dry-run)"
        }
    }
}

/// The status section for the role: the configured mode
/// and what execution does under it, stated plainly. The
/// section renders under every mode, disabled included,
/// so a missing releaser never reads as a missing section.
pub fn status_section(mode: ReleaserMode) -> String {
    let execution = execution_wording(mode);
    format!(
        "== releaser ==\nrole: {}\nmode: {}\nexecution: {execution}\ndecisions: accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, register-staging (typed, gate-bound, audited)\n",
        Role::Releaser.label(),
        mode.label(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_decisions() -> Vec<ReleaserDecision> {
        vec![
            ReleaserDecision::Accept {
                request: "123".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "does not build".to_string(),
            },
            ReleaserDecision::Supersede {
                request: "123".to_string(),
                superseded_by: "124".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: "foo".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            },
            ReleaserDecision::Stage {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:A".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::Unstage {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:A".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::AcceptStaging {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:A".to_string(),
            },
            ReleaserDecision::Exclude {
                workflow_project: "openSUSE:Factory".to_string(),
                request: "123".to_string(),
                reason: "broken".to_string(),
            },
            ReleaserDecision::Unexclude {
                workflow_project: "openSUSE:Factory".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::RegisterStaging {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:B".to_string(),
            },
        ]
    }

    fn passing_gates() -> Vec<GateVerdict> {
        passing_gates_for(&sample_decisions().remove(0))
    }

    fn passing_gates_for(decision: &ReleaserDecision) -> Vec<GateVerdict> {
        decision.required_gate_sets()[0]
            .iter()
            .map(|gate| GateVerdict {
                gate: gate.to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "judged clean".to_string(),
            })
            .collect()
    }

    #[test]
    fn roles_label_in_pipeline_order() {
        let labels: Vec<&str> = Role::ALL.iter().map(|role| role.label()).collect();
        assert_eq!(labels, vec!["updater", "maintainer", "releaser"]);
    }

    #[test]
    fn default_mode_is_disabled_and_refuses_every_decision() {
        assert_eq!(ReleaserMode::default(), ReleaserMode::Disabled);
        for decision in sample_decisions() {
            assert_eq!(
                execute(ReleaserMode::Disabled, &decision, &passing_gates()),
                Err(ReleaserRefusal::Disabled),
                "{} must refuse while disabled",
                decision.kind()
            );
        }
    }

    #[test]
    fn live_mode_is_gate_bound() {
        for decision in sample_decisions() {
            // Every required gate passing permits execution;
            // execute itself touches no forge.
            assert!(
                execute(ReleaserMode::Live, &decision, &passing_gates_for(&decision)).is_ok(),
                "{} with passing gates must permit live",
                decision.kind()
            );
            // A missing required gate refuses UNJUDGED.
            assert!(
                matches!(
                    execute(ReleaserMode::Live, &decision, &[]),
                    Err(ReleaserRefusal::Invalid(_))
                ),
                "unjudged {} must refuse",
                decision.kind()
            );
            let mut gates = passing_gates_for(&decision);
            gates.pop();
            if !gates.is_empty() {
                assert!(
                    matches!(
                        execute(ReleaserMode::Live, &decision, &gates),
                        Err(ReleaserRefusal::GateUnjudged(_))
                    ),
                    "{} missing a required gate must refuse",
                    decision.kind()
                );
            }
        }
    }

    #[test]
    fn dry_run_would_does_and_writes_nothing() {
        // A sentinel file stands in for every write target:
        // execute takes no client or path, and the sentinel
        // proves the dry run left the filesystem alone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let sentinel = dir.path().join("sentinel");
        std::fs::write(&sentinel, "untouched").unwrap();
        // The tempdir carries its own marker files; the
        // entry set before the dry run is the baseline.
        let entries = |dir: &std::path::Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = entries(dir.path());
        let dry = crate::dry_run::DryRun::new(true);
        for decision in sample_decisions() {
            let would = execute(
                ReleaserMode::DryRun,
                &decision,
                &passing_gates_for(&decision),
            )
            .unwrap();
            assert_eq!(would.line, decision.plan_line());
            assert!(would.line.starts_with("releaser would "), "{}", would.line);
            dry.note(&would.line);
        }
        assert_eq!(dry.plan().len(), sample_decisions().len());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "untouched");
        assert_eq!(entries(dir.path()), before, "dry-run created a file");
    }

    #[test]
    fn invalid_decisions_refuse_under_every_mode() {
        let invalid = vec![
            ReleaserDecision::Accept {
                request: String::new(),
            },
            ReleaserDecision::Accept {
                request: "12 3".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "  ".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "bad\nforged line".to_string(),
            },
            ReleaserDecision::Supersede {
                request: "123".to_string(),
                superseded_by: "123".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: String::new(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            },
        ];
        for decision in invalid {
            for mode in [
                ReleaserMode::Disabled,
                ReleaserMode::DryRun,
                ReleaserMode::Live,
            ] {
                assert!(
                    matches!(
                        execute(mode, &decision, &passing_gates()),
                        Err(ReleaserRefusal::Invalid(_))
                    ),
                    "{decision:?} must refuse under {}",
                    mode.label()
                );
            }
        }
    }

    #[test]
    fn staging_decisions_refuse_the_workflow_project_itself() {
        // Every staging shape naming the workflow project as
        // its own staging project refuses in validate, before
        // any gate or forge read: a self-registration would
        // otherwise pass its gate (the project exists and is
        // not listed) and reach the forge malformed.
        let self_staging = vec![
            ReleaserDecision::Stage {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::Unstage {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::AcceptStaging {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory".to_string(),
            },
            ReleaserDecision::RegisterStaging {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory".to_string(),
            },
        ];
        for decision in &self_staging {
            assert!(
                matches!(
                    decision.validate(),
                    Err(ReleaserRefusal::Invalid(detail))
                        if detail.contains("must not be the workflow project itself")
                ),
                "{decision:?} must refuse as self-staging"
            );
        }
        // Distinct workflow and staging projects validate.
        for decision in [
            ReleaserDecision::Stage {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:A".to_string(),
                request: "123".to_string(),
            },
            ReleaserDecision::RegisterStaging {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: "openSUSE:Factory:Staging:A".to_string(),
            },
        ] {
            assert!(decision.validate().is_ok(), "{decision:?} must validate");
        }
    }

    #[test]
    fn mode_parse_is_exact_and_empty_refuses() {
        assert!(ReleaserMode::parse("").is_err(), "empty must refuse");
        assert_eq!(ReleaserMode::parse("disabled"), Ok(ReleaserMode::Disabled));
        assert_eq!(ReleaserMode::parse("dry-run"), Ok(ReleaserMode::DryRun));
        assert_eq!(ReleaserMode::parse("live"), Ok(ReleaserMode::Live));
        for bad in ["dry_run", "DryRun", "enabled", "true", " dry-run"] {
            assert!(ReleaserMode::parse(bad).is_err(), "{bad:?} must refuse");
        }
    }

    #[test]
    fn config_defaults_disabled_and_live_loads_as_opt_in() {
        let config = crate::config::load_config_text("").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::Disabled);
        let config = crate::config::load_config_text("releaser_mode: dry-run\n").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
        let config = crate::config::load_config_text("releaser_mode: live\n").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::Live);
        let err = crate::config::load_config_text("releaser_mode: enabled\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        let err = crate::config::load_config_text("releaser_mode: \"\"\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        let err = crate::config::load_config_text("releaser_mode: true\n").unwrap_err();
        assert!(err.0.contains("expected a string"), "{}", err.0);
    }

    #[test]
    fn reload_may_only_move_toward_disabled() {
        use crate::config::{Config, ModeBoundary};
        // Startup disabled: a reload naming dry-run is
        // refused and disabled stands.
        let mut boundary = ModeBoundary::new(&Config::default(), None, None);
        let mut reloaded = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        assert!(refused.contains(&"releaser_mode"), "{refused:?}");
        // Startup dry-run: disabling on reload stands and
        // ratchets, so re-enabling after it refuses.
        let startup = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&startup, None, None);
        let mut reloaded = Config::default();
        boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        let mut reloaded = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        assert!(refused.contains(&"releaser_mode"), "{refused:?}");
    }

    #[test]
    fn format_chars_and_overlong_fields_refuse() {
        // Bidi overrides, zero-width and isolate format
        // characters (Unicode Cf) can visually spoof a
        // would-do line's target; they refuse in ids and in
        // the decline reason alike.
        let spoofed = vec![
            ReleaserDecision::Accept {
                request: "12\u{202e}34".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "bad\u{200b}reason".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "\u{2066}forged\u{2069}".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: "foo\u{feff}bar".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            },
        ];
        for decision in spoofed {
            for mode in [
                ReleaserMode::Disabled,
                ReleaserMode::DryRun,
                ReleaserMode::Live,
            ] {
                assert!(
                    matches!(
                        execute(mode, &decision, &passing_gates()),
                        Err(ReleaserRefusal::Invalid(_))
                    ),
                    "{decision:?} must refuse under {}",
                    mode.label()
                );
            }
        }
        // Lengths are bounded: an overlong id or reason
        // refuses instead of flooding the dry-run plan.
        let overlong = vec![
            ReleaserDecision::Accept {
                request: "1".repeat(257),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "x".repeat(4097),
            },
        ];
        for decision in overlong {
            assert!(
                matches!(
                    execute(ReleaserMode::DryRun, &decision, &passing_gates()),
                    Err(ReleaserRefusal::Invalid(_))
                ),
                "{decision:?} must refuse as overlong"
            );
        }
        // The bounds themselves are accepted shape.
        let at_bound = ReleaserDecision::Decline {
            request: "1".repeat(256),
            reason: "x".repeat(4096),
        };
        assert!(
            execute(
                ReleaserMode::DryRun,
                &at_bound,
                &passing_gates_for(&at_bound)
            )
            .is_ok()
        );
    }

    #[test]
    fn unknown_decision_fields_refuse_and_deserialization_authorizes_nothing() {
        // An unknown field is refused, never ignored: a
        // decision carrying a stray authority-shaped field
        // does not deserialize.
        let err = serde_json::from_str::<ReleaserDecision>(
            r#"{"kind":"accept","request":"1","live":true}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
        let decision: ReleaserDecision =
            serde_json::from_str(r#"{"kind":"accept","request":"1"}"#).unwrap();
        assert_eq!(
            decision,
            ReleaserDecision::Accept {
                request: "1".to_string()
            }
        );
        // Deserializing a mode authorizes nothing: live
        // still needs every required gate, and a live
        // would-do record refuses — execution records
        // through run_decision only.
        let mode: ReleaserMode = serde_json::from_str(r#""live""#).unwrap();
        assert_eq!(mode, ReleaserMode::Live);
        assert!(matches!(
            execute(mode, &decision, &passing_gates()[..1]),
            Err(ReleaserRefusal::GateUnjudged(_))
        ));
        assert!(
            record_decision(1, mode, decision.clone(), passing_gates()).is_err(),
            "live passing gates must not record a would-do"
        );
        assert!(serde_json::from_str::<ReleaserMode>(r#""enabled""#).is_err());
        assert!(serde_json::from_str::<Role>(r#""admin""#).is_err());
    }

    #[test]
    fn unjudged_verdict_kind_reads_the_previous_wire_spelling() {
        // Audit records written before the rename carry the
        // previous spelling; reading them gives the same
        // verdict kind, and writing uses the current one.
        let kind: GateVerdictKind = serde_json::from_str(r#""not-proven""#).unwrap();
        assert_eq!(kind, GateVerdictKind::Unjudged);
        assert_eq!(
            serde_json::to_string(&GateVerdictKind::Unjudged).unwrap(),
            r#""unjudged""#
        );
        assert_eq!(GateVerdictKind::Unjudged.label(), "unjudged");
    }

    #[test]
    fn audit_record_round_trips_through_the_store() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        assert_eq!(load_audit_records(&path).unwrap(), Vec::new());
        let gates = vec![
            GateVerdict {
                gate: "installcheck".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "merged repo installs clean".to_string(),
            },
            GateVerdict {
                gate: "build-cycles".to_string(),
                verdict: GateVerdictKind::Unjudged,
                detail: "no cycle evidence yet".to_string(),
            },
        ];
        let dry = record_decision(
            1_700_000_000,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            passing_gates(),
        )
        .unwrap();
        assert!(matches!(dry.outcome, DecisionOutcome::WouldDo { .. }));
        let refused = record_decision(
            1_700_000_060,
            ReleaserMode::Disabled,
            sample_decisions().remove(3),
            gates,
        )
        .unwrap();
        assert!(matches!(refused.outcome, DecisionOutcome::Refused { .. }));
        append_audit_record(&path, &dry).unwrap();
        append_audit_record(&path, &refused).unwrap();
        assert_eq!(load_audit_records(&path).unwrap(), vec![dry, refused]);
    }

    #[test]
    fn audit_trail_written_before_staging_lock_gate_stays_readable() {
        // Records for all six staging decisions written
        // before the staging-lock gate existed carry only
        // the pre-lock gate set. The trail must still load,
        // and a new record carrying the lock gate must
        // append to it; a new record without the lock gate
        // must still refuse, so history stays readable
        // without reopening the gate for new executions.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let staging: Vec<ReleaserDecision> = sample_decisions().into_iter().skip(4).collect();
        assert_eq!(staging.len(), 6);
        let mut historical = Vec::new();
        for (index, decision) in staging.iter().enumerate() {
            let gates: Vec<GateVerdict> = passing_gates_for(decision)
                .into_iter()
                .filter(|gate| gate.gate != "staging-lock")
                .collect();
            assert!(!gates.is_empty(), "{}", decision.kind());
            // Alternate executed and would-do history: both
            // all-pass shapes replayed the gate set.
            let (mode, outcome) = if index % 2 == 0 {
                (
                    ReleaserMode::Live,
                    DecisionOutcome::Executed {
                        line: decision.executed_line(),
                    },
                )
            } else {
                (
                    ReleaserMode::DryRun,
                    DecisionOutcome::WouldDo {
                        line: decision.plan_line(),
                    },
                )
            };
            historical.push(AuditRecord {
                recorded_at: 1_700_000_000 + index as u64,
                mode,
                mode_cap: None,
                decision: decision.clone(),
                gates,
                outcome,
            });
        }
        let mut text = String::new();
        for record in &historical {
            text.push_str(&serde_json::to_string(record).unwrap());
            text.push('\n');
        }
        std::fs::write(&path, &text).unwrap();
        assert_eq!(load_audit_records(&path).unwrap(), historical);
        // A pre-lock shape is history, not a new record:
        // appending one refuses and writes nothing.
        let replay = AuditRecord {
            recorded_at: 1_700_000_100,
            ..historical[0].clone()
        };
        assert!(append_audit_record(&path, &replay).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        // The same decision carrying the lock gate appends.
        let current = record_decision(
            1_700_000_100,
            ReleaserMode::DryRun,
            staging[0].clone(),
            passing_gates_for(&staging[0]),
        )
        .unwrap();
        append_audit_record(&path, &current).unwrap();
        let loaded = load_audit_records(&path).unwrap();
        assert_eq!(loaded.len(), historical.len() + 1);
        assert_eq!(loaded.last().unwrap(), &current);
        // Judging a new decision on the pre-lock gates
        // refuses for the missing lock verdict.
        let refused = record_decision(
            1_700_000_200,
            ReleaserMode::DryRun,
            staging[0].clone(),
            historical[0].gates.clone(),
        )
        .unwrap();
        assert!(
            matches!(&refused.outcome, DecisionOutcome::Refused { reason }
                if reason.contains("staging-lock")),
            "{:?}",
            refused.outcome
        );
        // That refusal is a current record, not history:
        // it must survive a reload and leave the trail
        // appendable, not be rejudged as a pre-lock
        // success the legacy gates would have allowed.
        append_audit_record(&path, &refused).unwrap();
        let loaded = load_audit_records(&path).unwrap();
        assert_eq!(loaded.last().unwrap(), &refused);
        let after = record_decision(
            1_700_000_300,
            ReleaserMode::DryRun,
            staging[0].clone(),
            passing_gates_for(&staging[0]),
        )
        .unwrap();
        append_audit_record(&path, &after).unwrap();
        let loaded = load_audit_records(&path).unwrap();
        assert_eq!(loaded.len(), historical.len() + 3);
        assert_eq!(loaded.last().unwrap(), &after);
    }

    #[cfg(unix)]
    #[test]
    fn audit_store_refuses_a_symlink_or_fifo_entry() {
        // The audit path sits in the state directory: an
        // entry swapped for a symlink must never redirect
        // the append (or its chmod) to the link target, and
        // a FIFO must refuse instead of blocking the open.
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "untouched\n").unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let record = record_decision(
            100,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            passing_gates(),
        )
        .unwrap();
        assert!(append_audit_record(&path, &record).is_err());
        assert!(load_audit_records(&path).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        std::fs::remove_file(&path).unwrap();
        //  has no safe std wrapper; coreutils is
        // the test fixture, as elsewhere in the crate.
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        assert!(append_audit_record(&path, &record).is_err());
        assert!(load_audit_records(&path).is_err());
    }

    #[test]
    fn audit_store_refuses_forged_or_malformed_history() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        // A would-do claimed while disabled is forged: the
        // append refuses it and writes nothing.
        let gate = GateVerdict {
            gate: "installcheck".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        };
        let forged = AuditRecord {
            recorded_at: 1,
            mode: ReleaserMode::Disabled,
            mode_cap: None,
            decision: sample_decisions().remove(0),
            gates: vec![gate.clone()],
            outcome: DecisionOutcome::WouldDo {
                line: "releaser would accept request 123".to_string(),
            },
        };
        assert!(append_audit_record(&path, &forged).is_err());
        assert_eq!(load_audit_records(&path).unwrap(), Vec::new());
        // A malformed line refuses the whole load.
        std::fs::write(&path, "{not json}\n").unwrap();
        assert!(load_audit_records(&path).is_err());
        // Duplicate gate verdicts refuse at record time.
        assert!(
            record_decision(
                1,
                ReleaserMode::DryRun,
                sample_decisions().remove(0),
                vec![gate.clone(), gate],
            )
            .is_err()
        );
    }

    #[test]
    fn audit_append_refuses_a_torn_malformed_or_oversized_store() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let gates = vec![GateVerdict {
            gate: "installcheck".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        }];
        let record = record_decision(
            100,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            gates,
        )
        .unwrap();
        append_audit_record(&path, &record).unwrap();
        let good = std::fs::read_to_string(&path).unwrap();
        // A torn last line (crash mid-append) refuses both
        // the load and the next append, byte-identical: the
        // append never concatenates onto the torn line and
        // reports success into an unreadable trail.
        std::fs::write(&path, good.trim_end_matches('\n')).unwrap();
        assert!(load_audit_records(&path).is_err());
        let torn = std::fs::read(&path).unwrap();
        assert!(append_audit_record(&path, &record).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), torn);
        // A malformed existing store refuses the append too.
        std::fs::write(&path, "{not json}\n").unwrap();
        assert!(append_audit_record(&path, &record).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not json}\n");
        // An oversized store refuses from metadata, before
        // any read: a sparse file past the cap is enough.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_AUDIT_BYTES + 1).unwrap();
        drop(file);
        let err = load_audit_records(&path).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        assert!(append_audit_record(&path, &record).is_err());
        // A record older than the trail's last refuses, so
        // the trail stays in recorded order.
        std::fs::write(&path, &good).unwrap();
        let older = AuditRecord {
            recorded_at: 99,
            ..record.clone()
        };
        assert!(append_audit_record(&path, &older).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
    }

    #[test]
    fn audit_records_refuse_unknown_fields_and_unjudged_shapes() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let gate = GateVerdict {
            gate: "installcheck".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        };
        // No gate verdicts: judged by nothing, records
        // nothing.
        assert!(
            record_decision(
                1,
                ReleaserMode::DryRun,
                sample_decisions().remove(0),
                Vec::new()
            )
            .is_err()
        );
        // Format characters and overlong text refuse in a
        // gate name and detail, the decision-field bound.
        for bad_gate in [
            GateVerdict {
                gate: "install\u{202e}check".to_string(),
                ..gate.clone()
            },
            GateVerdict {
                detail: "bad\u{200b}detail".to_string(),
                ..gate.clone()
            },
            GateVerdict {
                detail: "x".repeat(MAX_TEXT_CHARS + 1),
                ..gate.clone()
            },
        ] {
            assert!(
                record_decision(
                    1,
                    ReleaserMode::DryRun,
                    sample_decisions().remove(0),
                    vec![bad_gate],
                )
                .is_err()
            );
        }
        // Unknown fields refuse at every level of a stored
        // record: a stray executed flag never loads dropped.
        let record = record_decision(
            1,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            vec![gate],
        )
        .unwrap();
        let value = serde_json::to_value(&record).unwrap();
        for mutate in [
            |v: &mut serde_json::Value| v["executed"] = serde_json::json!(true),
            |v: &mut serde_json::Value| v["gates"][0]["executed"] = serde_json::json!(true),
            |v: &mut serde_json::Value| v["outcome"]["executed"] = serde_json::json!(true),
        ] {
            let mut forged = value.clone();
            mutate(&mut forged);
            std::fs::write(&path, format!("{forged}\n")).unwrap();
            assert!(load_audit_records(&path).is_err(), "{forged}");
        }
        // Out-of-order recorded_at refuses the whole load.
        let later = AuditRecord {
            recorded_at: 2,
            ..record.clone()
        };
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&later).unwrap(),
                serde_json::to_string(&record).unwrap()
            ),
        )
        .unwrap();
        assert!(load_audit_records(&path).is_err());
    }

    #[test]
    fn dry_run_refuses_when_a_gate_fails_or_is_unjudged() {
        // A would-do under a failed or unproven gate is
        // fail-open: dry-run judges only when every gate
        // passed, and the refusal is what the trail records.
        for verdict in [GateVerdictKind::Fail, GateVerdictKind::Unjudged] {
            let record = record_decision(
                1,
                ReleaserMode::DryRun,
                sample_decisions().remove(0),
                vec![GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict,
                    detail: "merged repo does not install".to_string(),
                }],
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::Refused { .. }),
                "{verdict:?} must refuse, got {:?}",
                record.outcome
            );
        }
        // Fail stands before unjudged whatever the order,
        // and the recorded reason names the failing gate.
        let record = record_decision(
            2,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            vec![
                GateVerdict {
                    gate: "build-cycles".to_string(),
                    verdict: GateVerdictKind::Unjudged,
                    detail: "no cycle evidence yet".to_string(),
                },
                GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict: GateVerdictKind::Fail,
                    detail: "merged repo does not install".to_string(),
                },
            ],
        )
        .unwrap();
        assert_eq!(
            record.outcome,
            DecisionOutcome::Refused {
                reason: "releaser gate failed: installcheck: merged repo does not install"
                    .to_string(),
            }
        );
        // A would-do claimed under a failed gate is forged
        // history: the append refuses it and writes nothing.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let forged = AuditRecord {
            outcome: DecisionOutcome::WouldDo {
                line: "releaser would accept request 123".to_string(),
            },
            ..record
        };
        assert!(append_audit_record(&path, &forged).is_err());
        assert_eq!(load_audit_records(&path).unwrap(), Vec::new());
        // Ungated is unjudged: no verdicts refuses as
        // invalid data under dry-run too, never a would-do.
        assert!(matches!(
            execute(ReleaserMode::DryRun, &sample_decisions().remove(0), &[]),
            Err(ReleaserRefusal::Invalid(_))
        ));
    }

    #[test]
    fn judge_and_record_persists_the_outcome_or_refuses_before_writing() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        // Dry-run all-pass: the would-do record persists
        // and reads back as the trail.
        let would = judge_and_record(
            &path,
            100,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            passing_gates(),
        )
        .unwrap();
        assert!(matches!(would.outcome, DecisionOutcome::WouldDo { .. }));
        // Disabled: the refusal persists as a refusal.
        let refused = judge_and_record(
            &path,
            160,
            ReleaserMode::Disabled,
            sample_decisions().remove(3),
            passing_gates(),
        )
        .unwrap();
        assert!(matches!(refused.outcome, DecisionOutcome::Refused { .. }));
        assert_eq!(load_audit_records(&path).unwrap(), vec![would, refused]);
        let good = std::fs::read(&path).unwrap();
        // Invalid data records nothing, byte-identical.
        assert!(
            judge_and_record(
                &path,
                200,
                ReleaserMode::DryRun,
                ReleaserDecision::Accept {
                    request: String::new(),
                },
                passing_gates(),
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), good);
        // A torn trail refuses before writing: no record
        // reported recorded into a store that cannot be
        // read back, and the trail stands untouched.
        std::fs::write(&path, "{torn").unwrap();
        assert!(
            judge_and_record(
                &path,
                200,
                ReleaserMode::DryRun,
                sample_decisions().remove(0),
                passing_gates(),
            )
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{torn");
    }

    #[test]
    fn audit_path_sits_beside_the_queue_store_and_shadows_with_it() {
        assert_eq!(
            audit_path_for_mode("/state/queue.json", false),
            std::path::PathBuf::from("/state/releaser-audit.jsonl")
        );
        assert_eq!(
            audit_path_for_mode("/state/queue.json", true),
            std::path::PathBuf::from("/state/releaser-audit.jsonl.dry-run")
        );
        assert_eq!(
            audit_path_for_mode("queue.json", false),
            std::path::PathBuf::from("releaser-audit.jsonl")
        );
    }

    #[test]
    fn audit_status_line_names_empty_last_and_unreadable_trails() {
        assert_eq!(
            audit_status_line(&Ok(Vec::new())),
            "audit: no records recorded\n"
        );
        let record = record_decision(
            100,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            passing_gates(),
        )
        .unwrap();
        assert_eq!(
            audit_status_line(&Ok(vec![record])),
            "audit: 1 record(s); last: accept at 100: releaser would accept request 123\n"
        );
        // An unreadable trail never reads as an empty one,
        // and its error cannot forge a status line: line
        // separators U+2028/U+2029 flatten with the controls
        // and bidi overrides, not only the latter.
        let line = audit_status_line(&Err(
            "torn\nforged\u{202e}\u{2028}still\u{2029}: ok".to_string()
        ));
        assert_eq!(line, "audit: unreadable: tornforgedstill: ok\n");
        // A validated decline reason may carry U+2028/U+2029
        // (neither control nor format), so the last outcome
        // flattens them too, would-do and refused alike.
        let decline_decision = ReleaserDecision::Decline {
            request: "123".to_string(),
            reason: "not\u{2028}ready\u{2029}yet".to_string(),
        };
        let decline = record_decision(
            100,
            ReleaserMode::DryRun,
            decline_decision.clone(),
            passing_gates_for(&decline_decision),
        )
        .unwrap();
        assert_eq!(
            audit_status_line(&Ok(vec![decline])),
            "audit: 1 record(s); last: decline at 100: \
             releaser would decline request 123: notreadyyet\n"
        );
        let refused = record_decision(
            100,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            vec![GateVerdict {
                gate: "installcheck".to_string(),
                verdict: GateVerdictKind::Fail,
                detail: "broken\u{2028}repo\u{2029}here".to_string(),
            }],
        )
        .unwrap();
        assert_eq!(
            audit_status_line(&Ok(vec![refused])),
            "audit: 1 record(s); last: accept at 100: refused: \
             releaser gate failed: installcheck: brokenrepohere\n"
        );
    }

    #[test]
    fn status_section_states_mode_and_refusal_plainly() {
        let section = status_section(ReleaserMode::Disabled);
        assert!(section.contains("== releaser ==\n"), "{section}");
        assert!(section.contains("mode: disabled\n"), "{section}");
        assert!(
            section.contains("execution: refused (role disabled)\n"),
            "{section}"
        );
        let section = status_section(ReleaserMode::DryRun);
        assert!(section.contains("mode: dry-run\n"), "{section}");
        assert!(
            section.contains("execution: dry-run only (would-do, no writes)\n"),
            "{section}"
        );
        let section = status_section(ReleaserMode::Live);
        assert!(section.contains("mode: live\n"), "{section}");
        assert!(section.contains("gate-passing accept"), "{section}");
        for cap in [
            "kill switch",
            "global dry-run",
            "missing `--live`",
            "report-only",
            "testing",
        ] {
            assert!(section.contains(cap), "missing cap {cap} in {section}");
        }
        assert!(section.contains("gate-bound, audited"), "{section}");
    }

    #[derive(Default)]
    struct FakeForge {
        states: std::collections::HashMap<String, Result<String, String>>,
        target: Option<Result<bool, String>>,
        executed: std::cell::RefCell<Vec<String>>,
        execute_error: Option<String>,
        accept: Vec<GateVerdict>,
        staging: Vec<GateVerdict>,
        /// Accept verdicts from the second read on: the
        /// target moved between the first judge and the
        /// pre-execution re-read.
        accept_after_first: Option<Vec<GateVerdict>>,
        accept_reads: std::cell::Cell<usize>,
        reads: std::cell::Cell<usize>,
    }

    impl ReleaserForge for FakeForge {
        fn request_state(&self, request: &str) -> Result<String, String> {
            self.reads.set(self.reads.get() + 1);
            self.states
                .get(request)
                .cloned()
                .unwrap_or_else(|| Err("no such request".to_string()))
        }
        fn rebuild_target(
            &self,
            _project: &str,
            _package: &str,
            _repository: &str,
            _arch: &str,
        ) -> Result<bool, String> {
            self.reads.set(self.reads.get() + 1);
            self.target.clone().unwrap_or(Ok(false))
        }
        fn accept_gates(&self, _request: &str) -> Vec<GateVerdict> {
            self.reads.set(self.reads.get() + 1);
            let read = self.accept_reads.get();
            self.accept_reads.set(read + 1);
            if read > 0
                && let Some(moved) = &self.accept_after_first
            {
                return moved.clone();
            }
            self.accept.clone()
        }
        fn staging_gates(&self, _decision: &ReleaserDecision) -> Vec<GateVerdict> {
            self.reads.set(self.reads.get() + 1);
            self.staging.clone()
        }
        fn execute_decision(&self, decision: &ReleaserDecision) -> Result<(), String> {
            if let Some(error) = &self.execute_error {
                return Err(error.clone());
            }
            self.executed.borrow_mut().push(decision.kind().to_string());
            Ok(())
        }
    }

    fn forge_with(states: &[(&str, &str)]) -> FakeForge {
        FakeForge {
            states: states
                .iter()
                .map(|(id, state)| (id.to_string(), Ok(state.to_string())))
                .collect(),
            target: Some(Ok(true)),
            accept: SUBMIT_ACCEPT_GATES
                .iter()
                .map(|gate| GateVerdict {
                    gate: gate.to_string(),
                    verdict: GateVerdictKind::Pass,
                    detail: "judged clean".to_string(),
                })
                .collect(),
            ..FakeForge::default()
        }
    }

    #[test]
    fn run_decision_rejudges_before_live_execution() {
        // The target moves between the first judge and
        // execution (a higher EVR accepted meanwhile):
        // the pre-execution re-read refuses stale, the
        // forge never executes, and the audit record
        // carries the re-read verdicts.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let mut forge = forge_with(&[("123", "review")]);
        forge.accept_after_first = Some(
            SUBMIT_ACCEPT_GATES
                .iter()
                .map(|gate| GateVerdict {
                    gate: gate.to_string(),
                    verdict: if *gate == "downgrade-guard" {
                        GateVerdictKind::Fail
                    } else {
                        GateVerdictKind::Pass
                    },
                    detail: "target moved".to_string(),
                })
                .collect(),
        );
        let record = run_decision(
            &path,
            100,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(0),
            Some(&forge),
        )
        .unwrap();
        assert!(
            matches!(&record.outcome, DecisionOutcome::Refused { reason }
                if reason.contains("stale gate verdict on re-read")),
            "{:?}",
            record.outcome
        );
        assert!(forge.executed.borrow().is_empty(), "nothing executed");
        assert!(
            record.gates.iter().any(|gate| {
                gate.gate == "downgrade-guard" && gate.verdict == GateVerdictKind::Fail
            }),
            "audit carries the re-read verdicts: {:?}",
            record.gates
        );
        // Dry-run judges once: no act to bind, no re-read.
        let mut forge = forge_with(&[("123", "review")]);
        forge.accept_after_first = Some(Vec::new());
        let record = run_decision(
            &path,
            160,
            ReleaserMode::DryRun,
            None,
            sample_decisions().remove(0),
            Some(&forge),
        )
        .unwrap();
        assert!(
            matches!(record.outcome, DecisionOutcome::WouldDo { .. }),
            "{:?}",
            record.outcome
        );
        assert_eq!(forge.accept_reads.get(), 1, "dry-run reads gates once");
        // An unjudged re-read is unknown, not stale: the
        // forge read fails on the second read, so the
        // audit reason carries the neutral
        // label and the validator rejects the stale
        // spelling for the same verdicts.
        let mut forge = forge_with(&[("123", "review")]);
        forge.accept_after_first = Some(
            SUBMIT_ACCEPT_GATES
                .iter()
                .map(|gate| GateVerdict {
                    gate: gate.to_string(),
                    verdict: if *gate == "downgrade-guard" {
                        GateVerdictKind::Unjudged
                    } else {
                        GateVerdictKind::Pass
                    },
                    detail: "forge read failed".to_string(),
                })
                .collect(),
        );
        let record = run_decision(
            &path,
            220,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(0),
            Some(&forge),
        )
        .unwrap();
        assert!(
            matches!(&record.outcome, DecisionOutcome::Refused { reason }
                if reason.contains("gate verdict not proven on re-read")
                    && !reason.contains("stale")),
            "{:?}",
            record.outcome
        );
        assert!(forge.executed.borrow().is_empty(), "nothing executed");
        let mut forged = record.clone();
        forged.outcome = DecisionOutcome::Refused {
            reason: format!(
                "stale gate verdict on re-read before execution: {}",
                ReleaserRefusal::GateUnjudged("downgrade-guard: forge read failed".to_string())
            ),
        };
        assert!(
            forged.validate().is_err(),
            "stale label on an unjudged re-read must not validate"
        );
        assert_eq!(load_audit_records(&path).unwrap().len(), 3);
    }

    #[test]
    fn run_decision_executes_gate_passing_live_and_audits_it() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let mut forge = forge_with(&[("123", "review"), ("124", "new")]);
        // Every decision kind executes live gate-passing,
        // staging kinds included: the fake states exactly
        // the decision's required staging verdicts.
        let samples = sample_decisions();
        let kinds: Vec<&str> = samples.iter().map(|decision| decision.kind()).collect();
        for (index, decision) in samples.into_iter().enumerate() {
            forge.staging = passing_gates_for(&decision);
            let record = run_decision(
                &path,
                100 + index as u64 * 60,
                ReleaserMode::Live,
                None,
                decision,
                Some(&forge),
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::Executed { .. }),
                "{:?}",
                record.outcome
            );
        }
        assert_eq!(*forge.executed.borrow(), kinds);
        assert_eq!(load_audit_records(&path).unwrap().len(), kinds.len());
        // A forge stating no, duplicate, or failing
        // merged-repo verdicts refuses accept: the
        // normalization never invents a pass.
        for accept in [
            Vec::new(),
            vec![
                GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict: GateVerdictKind::Pass,
                    detail: "clean".to_string(),
                };
                2
            ],
            vec![GateVerdict {
                gate: "installcheck".to_string(),
                verdict: GateVerdictKind::Fail,
                detail: "unresolved requirement".to_string(),
            }],
            vec![GateVerdict {
                gate: "bogus-gate".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "clean".to_string(),
            }],
        ] {
            let mut forge = forge_with(&[("123", "review")]);
            forge.accept = accept;
            let record = run_decision(
                &path,
                700,
                ReleaserMode::Live,
                None,
                sample_decisions().remove(0),
                Some(&forge),
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::Refused { .. }),
                "{:?}",
                record.outcome
            );
            assert!(forge.executed.borrow().is_empty());
        }
        // The same normalization binds every staging kind:
        // no, duplicate, unknown, or failing stated staging
        // verdicts refuse live and execute nothing.
        let mut at = 760;
        for decision in sample_decisions().into_iter().skip(4) {
            let required = decision.required_gate_sets()[0][0];
            for staging in [
                Vec::new(),
                vec![
                    GateVerdict {
                        gate: required.to_string(),
                        verdict: GateVerdictKind::Pass,
                        detail: "clean".to_string(),
                    };
                    2
                ],
                vec![GateVerdict {
                    gate: "bogus-gate".to_string(),
                    verdict: GateVerdictKind::Pass,
                    detail: "clean".to_string(),
                }],
                vec![GateVerdict {
                    gate: required.to_string(),
                    verdict: GateVerdictKind::Fail,
                    detail: "absent".to_string(),
                }],
            ] {
                let mut forge = forge_with(&[("123", "review")]);
                forge.staging = staging;
                let record = run_decision(
                    &path,
                    {
                        at += 60;
                        at
                    },
                    ReleaserMode::Live,
                    None,
                    decision.clone(),
                    Some(&forge),
                )
                .unwrap();
                assert!(
                    matches!(record.outcome, DecisionOutcome::Refused { .. }),
                    "{}: {:?}",
                    decision.kind(),
                    record.outcome
                );
                assert!(forge.executed.borrow().is_empty());
            }
            // Disabled refuses a staging kind without forge
            // contact; dry-run would-does it gate-passing
            // and writes nothing.
            let mut forge = forge_with(&[("123", "review")]);
            forge.staging = passing_gates_for(&decision);
            let record = run_decision(
                &path,
                {
                    at += 60;
                    at
                },
                ReleaserMode::Disabled,
                None,
                decision.clone(),
                Some(&forge),
            )
            .unwrap();
            assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
            assert_eq!(forge.reads.get(), 0);
            let record = run_decision(
                &path,
                {
                    at += 60;
                    at
                },
                ReleaserMode::DryRun,
                None,
                decision.clone(),
                Some(&forge),
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::WouldDo { .. }),
                "{}: {:?}",
                decision.kind(),
                record.outcome
            );
            assert!(forge.executed.borrow().is_empty());
        }
    }

    #[test]
    fn run_decision_preflights_trail_before_any_execution() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        std::fs::write(&path, "{torn").unwrap();
        let forge = forge_with(&[("123", "review")]);
        let err = run_decision(
            &path,
            100,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap_err();
        assert!(err.contains("torn"), "{err}");
        assert!(forge.executed.borrow().is_empty());
        assert_eq!(forge.reads.get(), 0);
        assert!(audit_append_reserve_ok(0));
        assert!(audit_append_reserve_ok(MAX_AUDIT_BYTES - 64 * 1024));
        assert!(!audit_append_reserve_ok(MAX_AUDIT_BYTES - 64 * 1024 + 1));
        assert!(!audit_append_reserve_ok(MAX_AUDIT_BYTES - 100));
        // An inconsistent mode cap refuses before any forge
        // contact, never after a live execution.
        let forge = forge_with(&[("123", "review")]);
        let err = run_decision(
            &path,
            100,
            ReleaserMode::Live,
            Some(ModeCap::KillSwitch),
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap_err();
        assert!(err.contains("mode cap"), "{err}");
        assert!(forge.executed.borrow().is_empty());
        assert_eq!(forge.reads.get(), 0);
        // The exact-fit check counts serialized bytes:
        // multibyte gate details past the fixed reserve
        // refuse where the reserve alone would pass.
        let decision = sample_decisions().remove(1);
        let gates: Vec<GateVerdict> = (0..MAX_GATE_VERDICTS)
            .map(|index| GateVerdict {
                gate: format!("gate-{index}"),
                verdict: GateVerdictKind::Pass,
                detail: "é".repeat(MAX_TEXT_CHARS),
            })
            .collect();
        assert!(!audit_record_fits(
            MAX_AUDIT_BYTES - 64 * 1024,
            100,
            ReleaserMode::Live,
            None,
            &decision,
            &gates,
        ));
        assert!(audit_record_fits(
            0,
            100,
            ReleaserMode::Live,
            None,
            &decision,
            &gates,
        ));
        // An unknown extra passing gate refuses even for a
        // single-gate-set decision.
        let mut gates = passing_gates_for(&decision);
        gates.push(GateVerdict {
            gate: "unknown-gate".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "judged clean".to_string(),
        });
        assert!(matches!(
            execute(ReleaserMode::Live, &decision, &gates),
            Err(ReleaserRefusal::GateUnjudged(_))
        ));
    }

    #[test]
    fn run_decision_refuses_settled_unreadable_and_forge_failure() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        // Settled request: gate fails, no execution.
        let forge = forge_with(&[("123", "accepted")]);
        let record = run_decision(
            &path,
            100,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        assert!(forge.executed.borrow().is_empty());
        // A settled accept audits only request-state: the
        // shape gates were never stated, so no submit set
        // is invented for a delete or release shape.
        let mut forge = forge_with(&[("123", "accepted")]);
        forge.accept = vec![GateVerdict {
            gate: "delete-rdeps".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        }];
        let record = run_decision(
            &path,
            130,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(0),
            Some(&forge),
        )
        .unwrap();
        assert_eq!(record.gates.len(), 1, "{:?}", record.gates);
        assert_eq!(record.gates[0].gate, "request-state");
        assert_eq!(record.gates[0].verdict, GateVerdictKind::Fail);
        assert_eq!(forge.reads.get(), 1, "accept evidence not read");
        assert!(forge.executed.borrow().is_empty());
        // Unreadable request: unjudged, no execution.
        let forge = forge_with(&[]);
        let record = run_decision(
            &path,
            160,
            ReleaserMode::DryRun,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        // Forge write failure records as a refusal naming
        // it, and the trail still reads back.
        let mut forge = forge_with(&[("123", "new")]);
        forge.execute_error = Some("403 forbidden".to_string());
        let record = run_decision(
            &path,
            220,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap();
        assert!(
            matches!(&record.outcome, DecisionOutcome::Refused { reason }
                if reason == "releaser forge execution failed: 403 forbidden"),
            "{:?}",
            record.outcome
        );
        assert_eq!(load_audit_records(&path).unwrap().len(), 4);
    }

    #[test]
    fn run_decision_disabled_and_dry_run_never_execute() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let forge = forge_with(&[("123", "new")]);
        // Disabled: refusal recorded, forge never read.
        let record = run_decision(
            &path,
            100,
            ReleaserMode::Disabled,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        assert_eq!(forge.reads.get(), 0);
        // Dry-run: gates read, would-do recorded, no write.
        let record = run_decision(
            &path,
            160,
            ReleaserMode::DryRun,
            None,
            sample_decisions().remove(1),
            Some(&forge),
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::WouldDo { .. }));
        assert!(forge.executed.borrow().is_empty());
        // No forge in live: gates unjudged, refusal.
        let record = run_decision(
            &path,
            220,
            ReleaserMode::Live,
            None,
            sample_decisions().remove(1),
            None,
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        // A forged executed record under dry-run refuses.
        let forged = AuditRecord {
            mode: ReleaserMode::DryRun,
            outcome: DecisionOutcome::Executed {
                line: "releaser declined request 123: does not build".to_string(),
            },
            ..record
        };
        assert!(append_audit_record(&path, &forged).is_err());
    }
    #[test]
    fn mode_cap_records_the_boundary_and_forged_caps_refuse() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        // Kill switch: mode disabled, cap named, so the
        // refusal never reads as a disabled role.
        let record = run_decision(
            &path,
            100,
            ReleaserMode::Disabled,
            Some(ModeCap::KillSwitch),
            sample_decisions().remove(1),
            None,
        )
        .unwrap();
        assert_eq!(record.mode_cap, Some(ModeCap::KillSwitch));
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        // A cap under live is forged history.
        let forged = AuditRecord {
            mode: ReleaserMode::Live,
            mode_cap: Some(ModeCap::ReportOnly),
            ..record.clone()
        };
        assert!(append_audit_record(&path, &forged).is_err());
        // Kill switch under any mode but disabled likewise.
        let forged = AuditRecord {
            mode: ReleaserMode::DryRun,
            ..record
        };
        assert!(append_audit_record(&path, &forged).is_err());
        // Records written before caps load with no cap.
        let legacy = std::fs::read_to_string(&path).unwrap();
        let legacy = legacy.replace(",\"mode_cap\":\"kill-switch\"", "");
        std::fs::write(&path, legacy).unwrap();
        assert_eq!(load_audit_records(&path).unwrap()[0].mode_cap, None);
    }

    #[test]
    fn delete_accept_judges_by_the_delete_gate_set() {
        let accept = sample_decisions().remove(0);
        let delete_gates = vec![
            GateVerdict {
                gate: "request-state".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "request 123 is review".to_string(),
            },
            GateVerdict {
                gate: "delete-rdeps".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "no package build-requires foo".to_string(),
            },
        ];
        // The delete set alone permits dry-run and live;
        // the submit set beside it states no shape.
        assert!(execute(ReleaserMode::DryRun, &accept, &delete_gates).is_ok());
        assert!(execute(ReleaserMode::Live, &accept, &delete_gates).is_ok());
        let mut mixed = delete_gates.clone();
        mixed.extend(passing_gates().into_iter().skip(1));
        assert_eq!(
            execute(ReleaserMode::Live, &accept, &mixed).unwrap_err(),
            ReleaserRefusal::GateUnjudged(
                "gate verdicts mix required gate sets; the judged shape is ambiguous".to_string()
            )
        );
        // A partial mix refuses as mixed, not as a missing
        // gate of either shape.
        let partial_mix = vec![
            delete_gates[0].clone(),
            delete_gates[1].clone(),
            GateVerdict {
                gate: "installcheck".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "clean".to_string(),
            },
        ];
        assert_eq!(
            execute(ReleaserMode::Live, &accept, &partial_mix).unwrap_err(),
            ReleaserRefusal::GateUnjudged(
                "gate verdicts mix required gate sets; the judged shape is ambiguous".to_string()
            )
        );
        // Request-state alone reads as the submit shape:
        // the missing gate named is a merged-repo gate.
        let refusal = execute(ReleaserMode::Live, &accept, &delete_gates[..1]).unwrap_err();
        assert!(refusal.to_string().contains("installcheck"), "{refusal}");
        // An unjudged request-state alone refuses naming
        // its own detail, never a missing submit gate:
        // the shape was never stated.
        let unjudged_state = vec![GateVerdict {
            gate: "request-state".to_string(),
            verdict: GateVerdictKind::Unjudged,
            detail: "request 123 state unreadable: boom".to_string(),
        }];
        let refusal = execute(ReleaserMode::Live, &accept, &unjudged_state).unwrap_err();
        assert!(refusal.to_string().contains("request-state"), "{refusal}");
        assert!(refusal.to_string().contains("unreadable"), "{refusal}");
        assert!(!refusal.to_string().contains("installcheck"), "{refusal}");
        // A verdict outside the delete set refuses, and a
        // delete verdict without request-state names the
        // missing gate.
        let mut extra = delete_gates.clone();
        extra.push(GateVerdict {
            gate: "bogus-gate".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        });
        assert_eq!(
            execute(ReleaserMode::Live, &accept, &extra).unwrap_err(),
            ReleaserRefusal::GateUnjudged(
                "bogus-gate: gate verdict outside the judged gate set".to_string()
            )
        );
        let refusal = execute(ReleaserMode::Live, &accept, &delete_gates[1..]).unwrap_err();
        assert!(refusal.to_string().contains("request-state"), "{refusal}");
        // A failing delete-rdeps verdict fails the accept.
        let mut failing = delete_gates.clone();
        failing[1].verdict = GateVerdictKind::Fail;
        failing[1].detail = "bar still build-requires foo".to_string();
        assert!(matches!(
            execute(ReleaserMode::Live, &accept, &failing),
            Err(ReleaserRefusal::GateFailed(_))
        ));
        // The forge stating exactly delete-rdeps runs a
        // live delete accept end to end and audits it;
        // stating it beside a submit gate refuses.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let mut forge = forge_with(&[("123", "review")]);
        forge.accept = vec![delete_gates[1].clone()];
        let record = run_decision(
            &path,
            100,
            ReleaserMode::Live,
            None,
            accept.clone(),
            Some(&forge),
        )
        .unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Executed { .. }));
        assert_eq!(record.gates, delete_gates);
        assert_eq!(load_audit_records(&path).unwrap(), vec![record]);
        forge.accept.push(GateVerdict {
            gate: "installcheck".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        });
        let record =
            run_decision(&path, 160, ReleaserMode::Live, None, accept, Some(&forge)).unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Refused { .. }));
        // The mixed forge state audits the submit set
        // unjudged, not just any refusal.
        assert_eq!(
            record
                .gates
                .iter()
                .map(|verdict| verdict.gate.as_str())
                .collect::<Vec<_>>(),
            SUBMIT_ACCEPT_REQUIRED_GATES
        );
        assert!(
            record.gates[1..]
                .iter()
                .all(|verdict| verdict.verdict == GateVerdictKind::Unjudged),
            "mixed verdicts must judge unjudged: {:?}",
            record.gates
        );
        assert_eq!(forge.executed.borrow().len(), 1);
    }

    #[test]
    fn single_gate_accept_shapes_judge_by_their_own_gate_set() {
        let accept = sample_decisions().remove(0);
        // Every single-gate shape, named literally: the
        // forge-to-gate selection below must state each
        // one, so dropping a shape from the selection set
        // fails here rather than silently judging it as a
        // submit.
        for gate in [
            "delete-rdeps",
            "add-role",
            "set-bugowner",
            "change-devel",
            "delete-project",
            "delete-repository",
            "maintenance-incident",
            "maintenance-release",
            "release",
        ] {
            let gates = vec![
                GateVerdict {
                    gate: "request-state".to_string(),
                    verdict: GateVerdictKind::Pass,
                    detail: "request 123 is review".to_string(),
                },
                GateVerdict {
                    gate: gate.to_string(),
                    verdict: GateVerdictKind::Pass,
                    detail: "judged clean".to_string(),
                },
            ];
            assert!(
                execute(ReleaserMode::Live, &accept, &gates).is_ok(),
                "{gate} set must permit live accept"
            );
            let other = if gate == "delete-rdeps" {
                "add-role"
            } else {
                "delete-rdeps"
            };
            let mut mixed = gates.clone();
            mixed.push(GateVerdict {
                gate: other.to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "clean".to_string(),
            });
            // Exact mixed-set refusal: a fallthrough to the
            // outside-the-judged-set refusal must fail here,
            // not pass as a generic error.
            assert_eq!(
                execute(ReleaserMode::Live, &accept, &mixed).unwrap_err(),
                ReleaserRefusal::GateUnjudged(
                    "gate verdicts mix required gate sets; the judged shape is ambiguous"
                        .to_string()
                ),
                "{gate} beside {other} must refuse as mixed"
            );
            // The forge stating exactly this gate runs a
            // live accept end to end and audits exactly
            // this shape's set; stating it beside a submit
            // gate refuses unjudged and executes nothing.
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("releaser-audit.jsonl");
            let mut forge = forge_with(&[("123", "review")]);
            forge.accept = vec![gates[1].clone()];
            let record = run_decision(
                &path,
                100,
                ReleaserMode::Live,
                None,
                accept.clone(),
                Some(&forge),
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::Executed { .. }),
                "{gate} alone must execute: {:?}",
                record.outcome
            );
            assert_eq!(record.gates, gates, "{gate} audit set");
            assert_eq!(forge.executed.borrow().len(), 1, "{gate} executions");
            forge.accept.push(GateVerdict {
                gate: "installcheck".to_string(),
                verdict: GateVerdictKind::Pass,
                detail: "clean".to_string(),
            });
            let record = run_decision(
                &path,
                160,
                ReleaserMode::Live,
                None,
                accept.clone(),
                Some(&forge),
            )
            .unwrap();
            assert!(
                matches!(record.outcome, DecisionOutcome::Refused { .. }),
                "{gate} beside a submit gate must refuse: {:?}",
                record.outcome
            );
            assert_eq!(
                record
                    .gates
                    .iter()
                    .map(|verdict| verdict.gate.as_str())
                    .collect::<Vec<_>>(),
                SUBMIT_ACCEPT_REQUIRED_GATES,
                "{gate} mixed audit set"
            );
            assert!(
                record.gates[1..]
                    .iter()
                    .all(|verdict| verdict.verdict == GateVerdictKind::Unjudged),
                "{gate} mixed verdicts must judge unjudged: {:?}",
                record.gates
            );
            assert_eq!(forge.executed.borrow().len(), 1, "{gate} executions");
            assert_eq!(load_audit_records(&path).unwrap().len(), 2);
        }
    }

    #[test]
    fn submit_effects_accept_judges_by_the_effects_gate_set() {
        let accept = sample_decisions().remove(0);
        let mut gates = vec![GateVerdict {
            gate: "request-state".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "request 123 is review".to_string(),
        }];
        gates.extend(passing_gates().into_iter().skip(1));
        gates.push(GateVerdict {
            gate: "accept-effects".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "updatelink moves the devel link".to_string(),
        });
        // The effects set permits dry-run and live; the
        // plain submit set beside the effects gate is the
        // same stated shape, and an effects verdict beside
        // a single shape gate mixes sets and refuses.
        assert!(execute(ReleaserMode::DryRun, &accept, &gates).is_ok());
        assert!(execute(ReleaserMode::Live, &accept, &gates).is_ok());
        let mut mixed = gates.clone();
        mixed.push(GateVerdict {
            gate: "delete-rdeps".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "clean".to_string(),
        });
        assert_eq!(
            execute(ReleaserMode::Live, &accept, &mixed).unwrap_err(),
            ReleaserRefusal::GateUnjudged(
                "gate verdicts mix required gate sets; the judged shape is ambiguous".to_string()
            )
        );
        // An unjudged effects gate refuses as unjudged,
        // naming the gate.
        let mut unjudged = gates.clone();
        unjudged.last_mut().unwrap().verdict = GateVerdictKind::Unjudged;
        unjudged.last_mut().unwrap().detail = "makeoriginolder not judged".to_string();
        let refusal = execute(ReleaserMode::Live, &accept, &unjudged).unwrap_err();
        assert!(refusal.to_string().contains("accept-effects"), "{refusal}");
        // The forge stating the merged-repo gates plus the
        // effects gate runs a live accept end to end and
        // audits exactly the effects set.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("releaser-audit.jsonl");
        let mut forge = forge_with(&[("123", "review")]);
        forge.accept = gates[1..].to_vec();
        let record =
            run_decision(&path, 100, ReleaserMode::Live, None, accept, Some(&forge)).unwrap();
        assert!(matches!(record.outcome, DecisionOutcome::Executed { .. }));
        assert_eq!(record.gates, gates);
        assert_eq!(load_audit_records(&path).unwrap(), vec![record]);
    }

    #[test]
    fn operator_decision_requires_exactly_its_fields() {
        assert!(
            operator_decision(
                "accept",
                Some("1"),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None
            )
            .is_ok()
        );
        assert!(
            operator_decision(
                "decline",
                Some("1"),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None
            )
            .unwrap_err()
            .contains("--reason")
        );
        assert!(
            operator_decision(
                "accept",
                Some("1"),
                Some("why"),
                None,
                None,
                None,
                None,
                None,
                None,
                None
            )
            .unwrap_err()
            .contains("does not take --reason")
        );
        assert!(
            operator_decision(
                "rebuild",
                None,
                None,
                None,
                Some("p"),
                Some("foo"),
                None,
                None,
                None,
                None
            )
            .unwrap_err()
            .contains("--repository")
        );
        assert!(
            operator_decision(
                "merge",
                Some("1"),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None
            )
            .unwrap_err()
            .contains("unknown releaser decision")
        );
        // Staging decisions require exactly their fields.
        assert!(matches!(
            operator_decision(
                "accept-staging",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some("openSUSE:Factory"),
                Some("openSUSE:Factory:Staging:A")
            ),
            Ok(ReleaserDecision::AcceptStaging { .. })
        ));
        assert!(
            operator_decision(
                "stage",
                Some("1"),
                None,
                None,
                None,
                None,
                None,
                None,
                Some("openSUSE:Factory"),
                None
            )
            .unwrap_err()
            .contains("--staging")
        );
        assert!(
            operator_decision(
                "exclude",
                Some("1"),
                None,
                None,
                None,
                None,
                None,
                None,
                Some("openSUSE:Factory"),
                None
            )
            .unwrap_err()
            .contains("--reason")
        );
        assert!(matches!(
            operator_decision(
                "register-staging",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some("openSUSE:Factory"),
                Some("openSUSE:Factory:Staging:B")
            ),
            Ok(ReleaserDecision::RegisterStaging { .. })
        ));
        // The global dry-run boundary caps live only.
        assert_eq!(ReleaserMode::Live.effective(true), ReleaserMode::DryRun);
        assert_eq!(ReleaserMode::Live.effective(false), ReleaserMode::Live);
        assert_eq!(
            ReleaserMode::Disabled.effective(false),
            ReleaserMode::Disabled
        );
        assert_eq!(ReleaserMode::DryRun.effective(false), ReleaserMode::DryRun);
    }
}
