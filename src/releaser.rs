//! The releaser role: staging accept, decline, supersede, and
//! rebuild decisions as typed data.
//!
//! Scaffold only. The role exists beside the updater and the
//! maintainer so config, status, and decision types have one
//! home, but no decision executes: the mode is disabled by
//! default, dry-run records a would-do line only when every
//! gate verdict passed, and live mode refuses at config load
//! and again in [`execute`]. There is no OBS client in this
//! module, so a decision cannot reach a forge from here.
//! [`judge_and_record`] is the one caller seam a decision
//! path records through: it judges under the gate verdicts
//! and appends the audit record; invalid data and an
//! unreadable trail refuse before anything is written, and
//! a write or fsync failure after that may leave the record
//! written, whole or torn, with its durability unconfirmed,
//! reported as an error, never a clean no-record. No daemon
//! decision source calls it yet, and the gate checks
//! themselves are unproven seams, tracked from the releaser
//! issue; nothing here claims them.
//! Deserializing a mode or a decision authorizes nothing:
//! config load still refuses live, and [`execute`] still
//! refuses live and invalid data, however the values were
//! constructed.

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
/// decision every gate passed into a would-do line — a
/// failed or unproven gate refuses — and writes nothing
/// itself; recording that outcome is [`judge_and_record`]'s
/// audit append. Live is named so the refusal is typed,
/// not a missing variant:
/// config load refuses it and [`execute`] refuses it, until
/// execution is proven and the refusal is lifted in code.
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
                "expected disabled, dry-run, or live, got {other:?}"
            )),
        }
    }

    /// Refuse a mode config may not carry. Live execution
    /// is not proven, so a config asking for it fails at
    /// load instead of starting a daemon that claims a
    /// release authority it cannot exercise.
    pub fn validate_config(self) -> Result<(), String> {
        match self {
            ReleaserMode::Disabled | ReleaserMode::DryRun => Ok(()),
            ReleaserMode::Live => {
                Err("live releaser execution is not proven; use disabled or dry-run".to_string())
            }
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

    /// The safer of two modes, by rank.
    pub(crate) fn safer(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }
}

/// One typed releaser decision, as data. Constructing a
/// decision authorizes nothing: [`execute`] is the only
/// path from a decision to an outcome, and it refuses or
/// would-does, never writes.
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
    /// Trigger a rebuild of one package in one project.
    Rebuild {
        /// The project holding the package.
        project: String,
        /// The package to rebuild.
        package: String,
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
        }
    }

    /// Refuse decision data no forge could act on: an
    /// empty or whitespace-bearing id, a self-supersede,
    /// or a decline with no reason. Control and format
    /// characters (Unicode Cf — bidi overrides, zero-width)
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
            ReleaserDecision::Rebuild { project, package } => {
                id("project", project)?;
                id("package", package)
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
            ReleaserDecision::Rebuild { project, package } => {
                format!("releaser would rebuild {package} in {project}")
            }
        }
    }
}

/// Why a decision did not execute. Every variant is a
/// refusal: there is no executed outcome to construct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaserRefusal {
    /// The role is disabled, the default.
    Disabled,
    /// Live execution is not proven.
    NotProven,
    /// A gate judged the decision and it failed; the
    /// detail names the gate and its verdict detail.
    GateFailed(String),
    /// A gate could not judge the decision; the detail
    /// names the gate and its verdict detail. Unproven is
    /// a refusal, never a silent pass.
    GateNotProven(String),
    /// The decision data is invalid; the detail names why.
    Invalid(String),
}

impl fmt::Display for ReleaserRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaserRefusal::Disabled => write!(f, "releaser role is disabled"),
            ReleaserRefusal::NotProven => {
                write!(f, "releaser live execution is not proven; refusing")
            }
            ReleaserRefusal::GateFailed(detail) => {
                write!(f, "releaser gate failed: {detail}")
            }
            ReleaserRefusal::GateNotProven(detail) => {
                write!(f, "releaser gate not proven: {detail}")
            }
            ReleaserRefusal::Invalid(detail) => write!(f, "invalid releaser decision: {detail}"),
        }
    }
}

impl std::error::Error for ReleaserRefusal {}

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
/// unjudged never reads as judged. Disabled refuses and
/// live refuses as not proven whatever the gates said.
/// Dry-run would-does only when every gate passed: a
/// failed gate refuses as failed and an unproven gate
/// refuses as not proven, fail first when both stand, so
/// no would-do line exists for a decision a gate did not
/// pass. A caller that records the outcome does so
/// through [`judge_and_record`].
pub fn execute(
    mode: ReleaserMode,
    decision: &ReleaserDecision,
    gates: &[GateVerdict],
) -> Result<ReleaserWouldDo, ReleaserRefusal> {
    decision.validate()?;
    validate_gates(gates)?;
    match mode {
        ReleaserMode::Disabled => Err(ReleaserRefusal::Disabled),
        ReleaserMode::Live => Err(ReleaserRefusal::NotProven),
        ReleaserMode::DryRun => {
            for wanted in [GateVerdictKind::Fail, GateVerdictKind::NotProven] {
                if let Some(gate) = gates.iter().find(|gate| gate.verdict == wanted) {
                    let detail = format!("{}: {}", gate.gate, gate.detail.trim());
                    return Err(match wanted {
                        GateVerdictKind::Fail => ReleaserRefusal::GateFailed(detail),
                        _ => ReleaserRefusal::GateNotProven(detail),
                    });
                }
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

/// One gate's verdict on a decision, as recorded in the
/// audit trail. The gates themselves (installcheck, build
/// cycles, and the rest of the release-tools inventory) are
/// the execution leaf's work; this type is the shape their
/// verdicts land in, so a dry-run decision judged today
/// reads the same after execution exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateVerdictKind {
    /// The gate judged the decision and it passed.
    Pass,
    /// The gate judged the decision and it failed.
    Fail,
    /// The gate could not judge; the decision is unproven
    /// under it, never a silent pass.
    NotProven,
}

impl GateVerdictKind {
    /// The stable label the audit rendering uses, matching
    /// the wire spelling.
    pub fn label(self) -> &'static str {
        match self {
            GateVerdictKind::Pass => "pass",
            GateVerdictKind::Fail => "fail",
            GateVerdictKind::NotProven => "not-proven",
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

/// What a recorded decision did. There is no executed
/// variant: until live execution is proven, a decision
/// would-does in dry-run or refuses, and the audit trail
/// says exactly that.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum DecisionOutcome {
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
    /// The typed decision.
    pub decision: ReleaserDecision,
    /// Gate verdicts, one per gate, in judgement order.
    pub gates: Vec<GateVerdict>,
    /// What the decision did under `mode`.
    pub outcome: DecisionOutcome,
}

impl AuditRecord {
    fn validate(&self) -> Result<(), ReleaserRefusal> {
        // The outcome must be the one `execute` derives for
        // this mode, decision, and gate verdicts: a record
        // claiming a would-do while disabled or under a
        // failed or unproven gate, or a refusal dry-run
        // would not make, is forged history and refuses.
        // Invalid decision or gate data refuses here too,
        // through the same derivation.
        let expected = match execute(self.mode, &self.decision, &self.gates) {
            Ok(would) => DecisionOutcome::WouldDo { line: would.line },
            Err(ReleaserRefusal::Invalid(detail)) => {
                return Err(ReleaserRefusal::Invalid(detail));
            }
            Err(refusal) => DecisionOutcome::Refused {
                reason: refusal.to_string(),
            },
        };
        if self.outcome != expected {
            return Err(ReleaserRefusal::Invalid(
                "audit outcome does not match the mode and decision".to_string(),
            ));
        }
        Ok(())
    }
}

/// Judge `decision` under `mode` with its `gates` verdicts
/// and return the audit record. Pure: persisting is
/// [`append_audit_record`]'s step, so a caller records
/// exactly what it judged. At least one gate verdict is
/// required; invalid decision or gate data refuses and
/// records nothing.
pub fn record_decision(
    recorded_at: u64,
    mode: ReleaserMode,
    decision: ReleaserDecision,
    gates: Vec<GateVerdict>,
) -> Result<AuditRecord, ReleaserRefusal> {
    let outcome = match execute(mode, &decision, &gates) {
        Ok(would) => DecisionOutcome::WouldDo { line: would.line },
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
/// existing content is never rewritten. The existing store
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
/// decision, or records out of recorded order — refuses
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
        record.validate().map_err(|refusal| {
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
/// Appends are the single writer's step: a caller
/// serializes them. Nothing here contacts a forge; a
/// would-do record is a dry-run plan line, not an action.
pub fn judge_and_record(
    path: &Path,
    recorded_at: u64,
    mode: ReleaserMode,
    decision: ReleaserDecision,
    gates: Vec<GateVerdict>,
) -> Result<AuditRecord, String> {
    let record = record_decision(recorded_at, mode, decision, gates)
        .map_err(|refusal| refusal.to_string())?;
    append_audit_record(path, &record)?;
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

/// The status section for the role: the configured mode
/// and what execution does under it, stated plainly. The
/// section renders under every mode, disabled included,
/// so a missing releaser never reads as a missing section.
pub fn status_section(mode: ReleaserMode) -> String {
    let execution = match mode {
        ReleaserMode::Disabled => "refused (role disabled)",
        ReleaserMode::DryRun => "dry-run only (would-do, no writes)",
        ReleaserMode::Live => "refused (live execution not proven)",
    };
    format!(
        "== releaser ==\nrole: {}\nmode: {}\nexecution: {execution}\ndecisions: accept, decline, supersede, rebuild (typed, not executed)\n",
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
            },
        ]
    }

    fn passing_gates() -> Vec<GateVerdict> {
        vec![GateVerdict {
            gate: "installcheck".to_string(),
            verdict: GateVerdictKind::Pass,
            detail: "merged repo installs clean".to_string(),
        }]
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
    fn live_mode_refuses_every_decision_as_not_proven() {
        for decision in sample_decisions() {
            assert_eq!(
                execute(ReleaserMode::Live, &decision, &passing_gates()),
                Err(ReleaserRefusal::NotProven),
                "{} must refuse live",
                decision.kind()
            );
        }
        // Config refuses live before a daemon starts.
        assert!(ReleaserMode::Live.validate_config().is_err());
        assert!(ReleaserMode::Disabled.validate_config().is_ok());
        assert!(ReleaserMode::DryRun.validate_config().is_ok());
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
            let would = execute(ReleaserMode::DryRun, &decision, &passing_gates()).unwrap();
            assert_eq!(would.line, decision.plan_line());
            assert!(would.line.starts_with("releaser would "), "{}", would.line);
            dry.note(&would.line);
        }
        assert_eq!(dry.plan().len(), 4);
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
    fn config_defaults_disabled_and_live_refuses_at_load() {
        let config = crate::config::load_config_text("").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::Disabled);
        let config = crate::config::load_config_text("releaser_mode: dry-run\n").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
        let err = crate::config::load_config_text("releaser_mode: live\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        assert!(err.0.contains("not proven"), "{}", err.0);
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
        assert!(execute(ReleaserMode::DryRun, &at_bound, &passing_gates()).is_ok());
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
        // still refuses at config validation and in execute.
        let mode: ReleaserMode = serde_json::from_str(r#""live""#).unwrap();
        assert_eq!(mode, ReleaserMode::Live);
        assert!(mode.validate_config().is_err());
        assert_eq!(
            execute(mode, &decision, &passing_gates()),
            Err(ReleaserRefusal::NotProven)
        );
        assert!(serde_json::from_str::<ReleaserMode>(r#""enabled""#).is_err());
        assert!(serde_json::from_str::<Role>(r#""admin""#).is_err());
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
                verdict: GateVerdictKind::NotProven,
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
    fn dry_run_refuses_when_a_gate_fails_or_is_not_proven() {
        // A would-do under a failed or unproven gate is
        // fail-open: dry-run judges only when every gate
        // passed, and the refusal is what the trail records.
        for verdict in [GateVerdictKind::Fail, GateVerdictKind::NotProven] {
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
        // Fail stands before not-proven whatever the order,
        // and the recorded reason names the failing gate.
        let record = record_decision(
            2,
            ReleaserMode::DryRun,
            sample_decisions().remove(0),
            vec![
                GateVerdict {
                    gate: "build-cycles".to_string(),
                    verdict: GateVerdictKind::NotProven,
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
        let decline = record_decision(
            100,
            ReleaserMode::DryRun,
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "not\u{2028}ready\u{2029}yet".to_string(),
            },
            passing_gates(),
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
        assert!(
            section.contains("execution: refused (live execution not proven)\n"),
            "{section}"
        );
        assert!(section.contains("not executed"), "{section}");
    }
}
