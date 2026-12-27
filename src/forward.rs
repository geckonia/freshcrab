//! Submitter forward rules: the packaging skill's
//! `forward-check.py` verdicts and `autoforward-gate.sh` eligibility,
//! reimplemented as pure functions over the single store's inputs.
//!
//! This module computes; it does not persist. The daemon core wires
//! the verdicts into the single queue store later (the queue area
//! owns all record fields); the submitter queue acts on them. The
//! decision logic runs over the store (with re-discovery and
//! cooldown) and geectl-library reads, not over shell + `osc` CLI +
//! batch files + exit-code signalling: the gate's exits are a
//! verdict enum here, not exit codes.
//!
//! Two rules the skill's summary gets wrong, kept right here:
//!
//! - The gate checks no request ownership at all; the own-request
//!   rule is the caller's (its routing sends a request you filed
//!   to the eligible-accept path and someone else's to the
//!   foreign-accept path). The gate decides unattended accept +
//!   forward of an own request; it neither accepts nor forwards
//!   anything.
//! - A forward is filed only on DUE, or on MINE-DECLINED once the
//!   decline is fixed. A FOREIGN-DECLINED older forward means ask,
//!   never supersede.

use geectl::obs::Owner;
use geectl::obs::is_plausible_devel_target;

#[cfg(test)]
use geectl::obs::NamedRole;

/// The forward verdict for one package, by the skill's spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardVerdict {
    /// Already forwarded.
    Forwarded,
    /// One of your forwards is open.
    MineOpen,
    /// The package is in Factory (current files): nothing to do.
    InFactory,
    /// Your forward was declined and the decline is not fixed.
    MineDeclined,
    /// A forward by someone else was declined and it carries the
    /// current revision: ask, never supersede — the skill returns
    /// FOREIGN-DECLINED only for an *older* declined forward.
    Declined,
    /// An older forward by someone else was declined: ask, never
    /// supersede.
    ForeignDeclined,
    /// Submitted but not landed.
    NotLanded,
    /// The devel project declined the request.
    DevelDeclined,
    /// The package is gone.
    Gone,
    /// The project is not Factory's devel project for the package.
    WrongDevel,
    /// New to Factory, and the first revision was not created by
    /// an accepted request of yours: ask before submitting.
    NewInFactory,
    /// New to Factory, and the devel pair's effective
    /// bugowner/maintainer roles do not both carry a live
    /// holder: the package would land unowned, so ask
    /// instead of filing the introduction.
    Ownership,
    /// Due: file the forward.
    Due,
    /// A FIXABLE review verdict holds the forward: the target
    /// still equals the reviewed source (or always, for a PR
    /// hold — see `fixable_holds` in the review queue). Freshcrab-
    /// native: the skill's forward-check.py has no hold verdict,
    /// so this spelling is ours, not the skill's. Nothing is filed
    /// on HOLD.
    Hold,
    /// A maintainer must decide (a reviewer role blocks the gate,
    /// or the caller holds no maintainership the gate accepts).
    Maintainers,
    /// Cannot decide from the inputs (unreadable, or the
    /// first-revision check is unknown). Fail-closed: nothing is
    /// filed on UNKNOWN.
    Unknown,
}

impl ForwardVerdict {
    /// The skill's spelling of the verdict.
    pub fn as_str(&self) -> &'static str {
        match self {
            ForwardVerdict::Forwarded => "FORWARDED",
            ForwardVerdict::MineOpen => "MINE-OPEN",
            ForwardVerdict::InFactory => "IN-FACTORY",
            ForwardVerdict::MineDeclined => "MINE-DECLINED",
            ForwardVerdict::Declined => "DECLINED",
            ForwardVerdict::ForeignDeclined => "FOREIGN-DECLINED",
            ForwardVerdict::NotLanded => "NOT-LANDED",
            ForwardVerdict::DevelDeclined => "DEVEL-DECLINED",
            ForwardVerdict::Gone => "GONE",
            ForwardVerdict::WrongDevel => "WRONG-DEVEL",
            ForwardVerdict::NewInFactory => "NEW-IN-FACTORY",
            ForwardVerdict::Ownership => "OWNERSHIP",
            ForwardVerdict::Due => "DUE",
            ForwardVerdict::Hold => "HOLD",
            ForwardVerdict::Maintainers => "MAINTAINERS",
            ForwardVerdict::Unknown => "UNKNOWN",
        }
    }

    /// Parse the skill's spelling back into a verdict; None for
    /// an unknown spelling (a store written by hand). The inverse
    /// of [`as_str`]: callers match the enum, never the string, so
    /// a renamed variant fails to compile instead of silently
    /// changing the UI's behavior.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "FORWARDED" => ForwardVerdict::Forwarded,
            "MINE-OPEN" => ForwardVerdict::MineOpen,
            "IN-FACTORY" => ForwardVerdict::InFactory,
            "MINE-DECLINED" => ForwardVerdict::MineDeclined,
            "DECLINED" => ForwardVerdict::Declined,
            "FOREIGN-DECLINED" => ForwardVerdict::ForeignDeclined,
            "NOT-LANDED" => ForwardVerdict::NotLanded,
            "DEVEL-DECLINED" => ForwardVerdict::DevelDeclined,
            "GONE" => ForwardVerdict::Gone,
            "WRONG-DEVEL" => ForwardVerdict::WrongDevel,
            "NEW-IN-FACTORY" => ForwardVerdict::NewInFactory,
            "OWNERSHIP" => ForwardVerdict::Ownership,
            "DUE" => ForwardVerdict::Due,
            "HOLD" => ForwardVerdict::Hold,
            "MAINTAINERS" => ForwardVerdict::Maintainers,
            "UNKNOWN" => ForwardVerdict::Unknown,
            _ => return None,
        })
    }

    /// True when the verdict files a forward.
    pub fn is_due(&self) -> bool {
        matches!(self, ForwardVerdict::Due)
    }

    /// True when the verdict is a decline of one of our forwards:
    /// our own declined forward, a current-revision foreign
    /// decline, or a devel decline. An older foreign declined
    /// forward (`FOREIGN-DECLINED`) is not one of ours, so it does
    /// not count here.
    pub fn is_declined_to_us(&self) -> bool {
        matches!(
            self,
            ForwardVerdict::MineDeclined | ForwardVerdict::Declined | ForwardVerdict::DevelDeclined
        )
    }

    /// True when the verdict is an UNKNOWN outcome: it cannot be
    /// decided from its inputs, so nothing is filed on it. The
    /// inherent twin of `CheckOutcome::is_unknown`: each domain
    /// carries its own inherent method, because an inherent
    /// method always wins over a trait method, so a shared trait
    /// impl for a domain with an inherent twin is unreachable.
    pub fn is_unknown(&self) -> bool {
        matches!(self, ForwardVerdict::Unknown)
    }

    /// True when the verdict is a blocking forward state: DUE is
    /// not reachable while one holds. Only DUE files a forward, so
    /// every other verdict blocks it — the predicate is the
    /// complement of [`may_file`], by construction, never a
    /// separate list that can drift from it.
    pub fn blocks_due(&self) -> bool {
        !may_file(*self)
    }
}

/// The existing forward state for a package, as the store knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardState {
    /// No forward exists.
    None,
    /// One of your forwards is open.
    OpenOwn,
    /// Your forward was declined. `fixed` is true once the decline
    /// is fixed (the second filing case).
    DeclinedOwn { fixed: bool },
    /// An older forward by someone else was declined.
    DeclinedForeign,
    /// A forward by someone else was declined and it carries the
    /// current revision: DECLINED, not FOREIGN-DECLINED — the skill
    /// returns FOREIGN-DECLINED only for an *older* declined
    /// forward, after the gate is ELIGIBLE.
    DeclinedForeignCurrent,
    /// Already forwarded.
    Forwarded,
}

/// Where an explicit reviewer role is set, when one is. A reviewer
/// role blocks the autoforward gate at any of these levels, and for
/// scmsync projects the `workflow.config` reviewers count too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewerRole {
    /// No reviewer role is set.
    None,
    /// A reviewer role on the package.
    Package,
    /// A reviewer role on the project.
    Project,
    /// A reviewer role on a group.
    Group,
    /// Reviewers named in a scmsync project's `workflow.config`.
    ScmsyncWorkflow,
}

/// The autoforward gate's verdict, as an enum — not exit codes.
/// The skill's exits map: 0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5
/// UNREADABLE, 6 WRONG-DEVEL, 2 usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoforwardVerdict {
    /// Unattended accept + forward of an own request may proceed.
    Eligible,
    /// An explicit reviewer role is set (package, project, group,
    /// or scmsync `workflow.config`).
    Blocked,
    /// The caller holds no maintainership the gate accepts.
    NotYours,
    /// The project or package cannot be read.
    Unreadable,
    /// The project is not Factory's devel project for the package
    /// (with the `_link` exception).
    WrongDevel,
    /// The gate was called wrong (an empty project or package).
    UsageError,
}

impl AutoforwardVerdict {
    /// The skill's spelling of the verdict.
    pub fn as_str(&self) -> &'static str {
        match self {
            AutoforwardVerdict::Eligible => "ELIGIBLE",
            AutoforwardVerdict::Blocked => "BLOCKED",
            AutoforwardVerdict::NotYours => "NOT_YOURS",
            AutoforwardVerdict::Unreadable => "UNREADABLE",
            AutoforwardVerdict::WrongDevel => "WRONG-DEVEL",
            AutoforwardVerdict::UsageError => "USAGE",
        }
    }

    /// The skill's exit code for the verdict: the
    /// `autoforward-gate.sh` mapping — 0 ELIGIBLE, 3 BLOCKED, 4
    /// NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage. One exit
    /// code per gate verdict, so a caller scripts on the exit code
    /// alone: `forward-check` exits with this code.
    pub fn exit_code(&self) -> u8 {
        match self {
            AutoforwardVerdict::Eligible => 0,
            AutoforwardVerdict::Blocked => 3,
            AutoforwardVerdict::NotYours => 4,
            AutoforwardVerdict::Unreadable => 5,
            AutoforwardVerdict::WrongDevel => 6,
            AutoforwardVerdict::UsageError => 2,
        }
    }
}

/// Whether the project is Factory's devel project for the
/// package, as the devel-of lookup left it. A bool cannot express
/// the script's third state: `devel-of.sh` exits 3 (not in
/// Factory) and 4 (in Factory, no devel named) are both "nothing
/// to contradict", and the gate proceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevelRelation {
    /// The project is Factory's devel project for the package.
    FactoryDevel,
    /// The project is not Factory's devel project (Factory
    /// develops it elsewhere, or under another spelling).
    NotFactoryDevel,
    /// No contradiction: the package is not in Factory, or Factory
    /// names no devel project for it (`devel-of.sh` exits 3/4),
    /// and the project is a known Factory devel project (a value
    /// in the devel-packages mapping or the `devel-whitelist`) —
    /// the gate proceeds as if the project were the devel project.
    /// A project that could never be a devel project (a home,
    /// branch, staging, release, or maintenance project) still
    /// reads WrongDevel: upstream check_source declines it.
    NoContradiction,
    /// No recorded devel, and the project is not a known Factory
    /// devel project: a plausible devel-shaped name is not
    /// membership, and upstream check_source declines a Factory
    /// filing from it. Reads WrongDevel, link exception or not —
    /// the exception covers a recorded devel elsewhere, never an
    /// unknown source project.
    UnknownDevelProject,
}

/// The input to the autoforward gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoforwardInput {
    /// The project the request would be accepted in.
    pub project: String,
    /// The package the request is about.
    pub package: String,
    /// True when the project and package read.
    pub readable: bool,
    /// Whether the project is Factory's devel project for the
    /// package (with a spelling check by the caller).
    pub devel: DevelRelation,
    /// True when the package is a `_link` (the WRONG-DEVEL
    /// exception).
    pub link_exception: bool,
    /// The explicit reviewer role set, if any.
    pub reviewer_role: ReviewerRole,
    /// True when the caller holds maintainer on the package.
    pub caller_package_maintainer: bool,
    /// True when the caller holds maintainer on the project.
    pub caller_project_maintainer: bool,
    /// True when the package has any maintainer at all.
    pub package_has_any_maintainer: bool,
}

/// The autoforward gate: decides unattended accept + forward of an
/// own request. It checks no request ownership — the own-request
/// rule is the caller's routing, not the gate's. It neither accepts
/// nor forwards anything.
///
/// Order: usage, unreadable, wrong-devel, reviewer role, then the
/// two eligibility legs — the caller holds maintainer on the
/// package, or the package has no maintainer at all and the caller
/// holds maintainer on the project. Anything else is NOT_YOURS. A
/// devel-of answer of "nothing to contradict" (`NoContradiction`)
/// is not wrong-devel from a project that could be a devel
/// project: the gate proceeds. From a home, branch, staging,
/// release, or maintenance project it is wrong-devel: no recorded
/// devel authorizes a Factory filing only from a devel project,
/// and upstream check_source declines the rest.
pub fn autoforward_gate(input: &AutoforwardInput) -> AutoforwardVerdict {
    if input.project.trim().is_empty() || input.package.trim().is_empty() {
        return AutoforwardVerdict::UsageError;
    }
    if !input.readable {
        return AutoforwardVerdict::Unreadable;
    }
    if input.devel == DevelRelation::NotFactoryDevel && !input.link_exception {
        return AutoforwardVerdict::WrongDevel;
    }
    if input.devel == DevelRelation::UnknownDevelProject {
        return AutoforwardVerdict::WrongDevel;
    }
    if input.devel == DevelRelation::NoContradiction && !is_plausible_devel_target(&input.project) {
        return AutoforwardVerdict::WrongDevel;
    }
    if input.reviewer_role != ReviewerRole::None {
        return AutoforwardVerdict::Blocked;
    }
    if input.caller_package_maintainer {
        return AutoforwardVerdict::Eligible;
    }
    if !input.package_has_any_maintainer && input.caller_project_maintainer {
        return AutoforwardVerdict::Eligible;
    }
    AutoforwardVerdict::NotYours
}

/// Build the autoforward gate's input from the package's owners:
/// the owner entries geectl's `owners` reads for the package
/// (`GET /search/owner`, one entry per level, each carrying the
/// project and — when the ownership is package-scoped — the
/// package), the project's maintainer logins (the OBS project-level
/// maintainer persons — the project and its ancestors, via the owner
/// search — plus the git `_maintainership.json` project maintainers),
/// the package's maintainer logins from the same file (via
/// `Maintainership::package_maintainers`), and the reviewer role
/// the caller read. Only package-scoped entries feed the package
/// legs: the caller holds maintainer on the package only when a
/// package-scoped entry names them as a person with role
/// `maintainer`; a bugowner or reviewer login is not a
/// maintainer,
/// and a project-level entry never feeds this leg — the flattened
/// `maintainers` union cannot tell the two apart, so a
/// project-only caller would read as a package maintainer. The
/// package has a maintainer when a package-scoped entry names
/// anyone with role `maintainer` — no package-scoped maintainer
/// leaves the second eligibility leg open. The wiring strips
/// proven-dead maintainer holders before this call (the
/// ownership leg's liveness rule: a `confirmed` person, or a
/// group with an active member; unread holders still count),
/// so a named-but-gone maintainer does not block here what
/// the ownership leg would refuse there. Scope still differs
/// by question: this gate's package leg is package-scoped
/// only, because project maintainership is its second leg;
/// the ownership leg judges effective holders at both scopes.
/// Identity matches
/// person entries only: a group id equal to the caller's login
/// never grants the first leg — groups carry no identity here,
/// even before any wiring. Groups still count for the
/// has-any-maintainer check, which needs no identity: a group
/// maintainer means the package has a maintainer. (The persons
/// and groups arrive as separate lists on `Owner`; the author
/// signal in the review queue flattens them and carries that as
/// a documented limitation. This gate simply never matches
/// identity against the group half.)
///
/// The git `_maintainership.json` package entry feeds leg 1
/// alongside the OBS package-scoped owners: a package entry
/// in that file is package
/// maintainership of this package, the same as an OBS
/// package-scoped owner entry, so a caller the file names for
/// this package holds the first leg, and a package the file
/// names anyone for has a maintainer. A package with no entry in
/// the file contributes nothing — the OBS side decides alone;
/// only a failed read of the file fails the gate (see the
/// must-fail-closed contract below). Both git lists arrive
/// group-expanded by the wiring (see below): a `@`-group in the
/// file contributes its members, never the group id.
/// This function takes pre-read data and cannot resolve
/// memberships itself. The surface to expand through is
/// geectl's `ObsClient::group_members` (geectl 0.3.3): the
/// wiring step that calls this function must resolve each
/// group entry's members and expand the resolved member
/// logins into the `Owner.persons` passed in, carrying the
/// group's role — no new parameter. An actual member then
/// grants through the person entry, while the group id
/// itself still never grants.
///
/// The inputs are reads that succeeded, and empty means
/// proven-absent: an empty `owners` means the owner search ran
/// and found no owner entries, an empty `project_maintainers`
/// means the maintainership file was read and names no
/// maintainer, and `ReviewerRole::None` means the reviewer-role
/// read ran and found no reviewer role. Never substitute an
/// empty input for a failed read: an empty owner list opens the
/// second eligibility leg, and a missing reviewer role unblocks
/// the gate, so a failed read passed as empty would grant on
/// nothing read. When any of these reads fails, the caller must
/// fail closed — escalate, never call this function with a
/// guessed input.
#[allow(clippy::too_many_arguments)]
pub fn gate_input_from_authority(
    project: &str,
    package: &str,
    readable: bool,
    devel: DevelRelation,
    link_exception: bool,
    caller: &str,
    owners: &[Owner],
    project_maintainers: &std::collections::BTreeSet<String>,
    git_package_maintainers: &std::collections::BTreeSet<String>,
    reviewer_role: ReviewerRole,
) -> AutoforwardInput {
    // Only package-scoped owner entries feed the package legs: an
    // entry scopes the package it names (`package == Some`), a
    // project-level entry carries no package. The owner search
    // walks the devel ancestry, so a package-scoped entry in a
    // devel project is still package maintainership of this
    // package — the project is not matched, the package is.
    let package_entries: Vec<&Owner> = owners
        .iter()
        .filter(|owner| owner.package.as_deref() == Some(package))
        .collect();
    // Identity matches person entries only: a group id equal to
    // the caller's login never grants — groups carry no identity
    // here, even before any wiring expands their members into
    // persons.
    let caller_package_maintainer = package_entries
        .iter()
        .flat_map(|owner| owner.persons.iter())
        .any(|role| role.role == "maintainer" && role.name == caller)
        // The git file's package entry is package maintainership
        // of this package too: a caller it names holds the first
        // leg alongside the OBS package-scoped owners.
        || git_package_maintainers.contains(caller);
    // Existence needs no identity: a group maintainer still
    // means the package has a maintainer.
    let package_has_any_maintainer = package_entries
        .iter()
        .flat_map(|owner| owner.persons.iter().chain(owner.groups.iter()))
        .any(|role| role.role == "maintainer")
        || !git_package_maintainers.is_empty();
    AutoforwardInput {
        project: project.to_string(),
        package: package.to_string(),
        readable,
        devel,
        link_exception,
        reviewer_role,
        caller_package_maintainer,
        caller_project_maintainer: project_maintainers.contains(caller),
        package_has_any_maintainer,
    }
}

/// The new-package ownership judgement for a forward that
/// would introduce the package to Factory, as the wiring
/// read it on the devel pair (the shared ownership judge:
/// each effective bugowner/maintainer role needs a live
/// holder). A package Factory already holds introduces
/// nothing and reads `Pass` without a judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOwnership {
    /// Both roles carry a live holder, or the package is
    /// already in Factory and introduces nothing.
    Pass,
    /// A role has no live holder: proven unowned, with the
    /// judge's reason naming the role and holders.
    Refused(String),
    /// A holder could not be read and no live holder proved
    /// the role: unknown, never a pass, with the reason.
    Unread(String),
}

/// The input to the forward decision, as the store knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardInput {
    /// True when the package still exists.
    pub package_exists: bool,
    /// True when Factory already holds the package.
    pub in_factory: bool,
    /// True when the Factory files are older than the forward
    /// (so DUE is reachable on gate-ELIGIBLE alone).
    pub factory_files_older: bool,
    /// Why the forward does not update Factory when the
    /// devel files are a proven downgrade of Factory's:
    /// `Some` only beside `in_factory` with
    /// `factory_files_older` false on a proven downgrade,
    /// naming the downgrading specs and EVRs. `None` when
    /// Factory's files are current (or newer) without a
    /// downgrade, when an override authorized the
    /// downgrade (then the files read older and DUE
    /// decides), and when Factory does not hold the
    /// package. The IN-FACTORY reason reads this instead
    /// of claiming current files over a downgrade.
    pub factory_downgrade_reason: Option<String>,
    /// The first-revision check for a new-to-Factory package:
    /// Some(true) when the first revision was created by an
    /// accepted request of yours, Some(false) when it was not,
    /// None when the check does not apply (Factory holds the
    /// package) or the devel log is empty. A failed log or show
    /// read is an error before this struct is built, never None.
    pub first_revision_by_own_accepted: Option<bool>,
    /// Whether openSUSE:Factory ever held the package: Some(false)
    /// when it never did, Some(true) when it held it before (the
    /// package was deleted from Factory, or it lives there under
    /// another name: ask before submitting it again), None when
    /// the check could not be read. None fails
    /// the new-to-Factory DUE path closed to UNKNOWN, like the
    /// skill's `yours_new()`, which raises Lookup whenever it
    /// cannot tell whether Factory ever held the package.
    pub factory_ever_held: Option<bool>,
    /// The existing forward state for the package.
    pub forward: ForwardState,
    /// True when an older forward by someone else was declined,
    /// beside whatever `forward` carries: the history can hold
    /// both an own decline and a foreign one, and collapsing
    /// them into one state dropped the foreign decline when
    /// the own decline read fixed. The sole-foreign spelling
    /// is `ForwardState::DeclinedForeign`; the decision reads
    /// either.
    pub declined_foreign: bool,
    /// True when a forward by someone else was declined and it
    /// carries the current revision, beside whatever `forward`
    /// carries. The sole-foreign spelling is
    /// `ForwardState::DeclinedForeignCurrent`; the decision
    /// reads either.
    pub declined_foreign_current: bool,
    /// True when the devel project declined the request.
    pub devel_declined: bool,
    /// True when the request was submitted but has not landed.
    pub submitted_not_landed: bool,
    /// True when a maintainer decision is needed.
    pub maintainer_decision_needed: bool,
    /// The autoforward gate's verdict for the package.
    pub gate: AutoforwardVerdict,
    /// The ownership judgement for introducing this package
    /// to Factory. Judged only on the new-to-Factory path:
    /// a refused ownership asks, an unread one is UNKNOWN,
    /// and neither files.
    pub ownership: ForwardOwnership,
    /// True when a FIXABLE review verdict holds this package's
    /// forward (the review record's `hold`, set by
    /// `record_verdict` while the target still equals the
    /// reviewed source — see `fixable_holds`). The feed is the
    /// submitter wiring: `evaluate_forward` takes the record's
    /// `hold` here, and `record_forward_verdict` stores the
    /// verdict. The per-run caller is the submitter queue (a
    /// separate build); until it runs, the hold is decided here
    /// but never consulted in production — without the feed, DUE
    /// would file past a FIXABLE verdict.
    pub fixable_hold: bool,
}

/// The inputs the forward decision judges from, built together
/// from the same live reads: the gate's input and the forward
/// decision's input. The gate reason needs the gate input, not
/// just its verdict, so the two travel together — a caller that
/// recomputed the gate input from the verdict alone would be
/// guessing at the deciding leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardInputs {
    /// The autoforward gate's input.
    pub gate: AutoforwardInput,
    /// The forward decision's input, carrying the gate's verdict.
    pub forward: ForwardInput,
}

impl ForwardInput {
    /// An older foreign declined forward exists, in either
    /// spelling (the sole-state variant or the beside-own fact).
    fn foreign_declined_older(&self) -> bool {
        self.declined_foreign || matches!(self.forward, ForwardState::DeclinedForeign)
    }

    /// A foreign declined forward carrying the current
    /// revision exists, in either spelling.
    fn foreign_declined_current(&self) -> bool {
        self.declined_foreign_current
            || matches!(self.forward, ForwardState::DeclinedForeignCurrent)
    }
}

/// Decide the forward verdict for one package. Pure: the same
/// input always gives the same verdict.
///
/// Precedence, the skill's `decide()` then `role()`: not-landed,
/// devel-declined, wrong-devel, gone, the open forwards, in-Factory
/// with current files, the current declined forwards
/// (MINE-DECLINED for your own, DECLINED for someone else's),
/// maintainer decision, then the gate (BLOCKED / NOT_YOURS is
/// MAINTAINERS, unreadable fails closed to UNKNOWN), then the
/// new-to-Factory guard (a new-to-Factory package is DUE only when
/// its first revision came from an accepted request of yours and
/// Factory never held it — otherwise NEW-IN-FACTORY ("ask before
/// submitting"), or UNKNOWN when the first-revision or ever-held
/// check could not be read), then an older foreign decline
/// (FOREIGN-DECLINED, beside a fixed own decline too), then the
/// fixed-decline fold (a fixed decline files only when the
/// package is otherwise DUE), then DUE:
/// with an ELIGIBLE gate, a Factory package with older files is DUE
/// on the gate alone, unless a FIXABLE hold applies: a held
/// package never files (HOLD), whatever else decided.
/// An older foreign declined forward means FOREIGN-DECLINED, but
/// only once the package is otherwise DUE — a BLOCKED gate yields
/// MAINTAINERS first, and a new-to-Factory package whose first
/// revision was not yours is NEW-IN-FACTORY, not FOREIGN-DECLINED.
pub fn decide_forward(input: &ForwardInput) -> ForwardVerdict {
    if input.submitted_not_landed {
        return ForwardVerdict::NotLanded;
    }
    if input.devel_declined {
        return ForwardVerdict::DevelDeclined;
    }
    if input.gate == AutoforwardVerdict::WrongDevel {
        return ForwardVerdict::WrongDevel;
    }
    if !input.package_exists {
        return ForwardVerdict::Gone;
    }
    match input.forward {
        ForwardState::Forwarded => return ForwardVerdict::Forwarded,
        ForwardState::OpenOwn => return ForwardVerdict::MineOpen,
        ForwardState::DeclinedForeignCurrent
        | ForwardState::DeclinedOwn { fixed: false }
        | ForwardState::DeclinedOwn { fixed: true }
        | ForwardState::DeclinedForeign
        | ForwardState::None => {}
    }
    // IN-FACTORY precedes the current-declined verdicts, as in
    // the skill's `decide()`: a declined forward on a package
    // Factory already holds with current files is IN-FACTORY.
    if input.in_factory && !input.factory_files_older {
        return ForwardVerdict::InFactory;
    }
    // A foreign decline carrying the current revision asks
    // before an unfixed own decline reads MINE-DECLINED: the
    // human must see the foreign decline of the current tree,
    // not a silent nothing.
    if input.foreign_declined_current() {
        return ForwardVerdict::Declined;
    }
    if matches!(input.forward, ForwardState::DeclinedOwn { fixed: false }) {
        return ForwardVerdict::MineDeclined;
    }
    if input.maintainer_decision_needed {
        return ForwardVerdict::Maintainers;
    }
    // The gate is not ELIGIBLE and nothing above decided: a human
    // with the role must act (BLOCKED: a reviewer role is set;
    // NOT_YOURS: the caller holds no maintainership). An unreadable
    // gate fails closed to UNKNOWN.
    match input.gate {
        AutoforwardVerdict::Blocked | AutoforwardVerdict::NotYours => {
            return ForwardVerdict::Maintainers;
        }
        AutoforwardVerdict::Unreadable | AutoforwardVerdict::UsageError => {
            return ForwardVerdict::Unknown;
        }
        AutoforwardVerdict::WrongDevel | AutoforwardVerdict::Eligible => {}
    }
    // DUE is reachable from here: Factory with older files on the
    // gate alone, or a new-to-Factory package whose first revision
    // came from an accepted request of yours and Factory never
    // held. Anything else is NEW-IN-FACTORY or UNKNOWN.
    if !input.in_factory {
        match input.first_revision_by_own_accepted {
            Some(true) => match input.factory_ever_held {
                Some(false) => {}
                Some(true) => return ForwardVerdict::NewInFactory,
                None => return ForwardVerdict::Unknown,
            },
            Some(false) => return ForwardVerdict::NewInFactory,
            None => return ForwardVerdict::Unknown,
        }
    }
    // The ownership judgement, after the new-to-Factory
    // guard: a package that would land unowned asks, and an
    // unread holder fails closed to UNKNOWN — the
    // introduction never files on either. It precedes the
    // foreign-decline and fixed-decline folds, so a fixed
    // decline cannot file an unowned package either.
    if !input.in_factory {
        match &input.ownership {
            ForwardOwnership::Refused(_) => return ForwardVerdict::Ownership,
            ForwardOwnership::Unread(_) => return ForwardVerdict::Unknown,
            ForwardOwnership::Pass => {}
        }
    }
    // The fixed-decline fold, after the new-to-Factory guard: a
    // fixed decline files only when the package is otherwise DUE —
    // the skill reaches DUE for an older own declined forward only
    // after `yours_new()` succeeds. A FIXABLE hold blocks the
    // fold too: the hold is checked here as well as before the
    // final DUE, because this fold returns DUE directly.
    // An older foreign declined forward: ask, never supersede —
    // only after the gate is ELIGIBLE and the package is otherwise
    // DUE. It precedes the fixed-decline fold: a fixed own
    // decline beside a foreign decline asks instead of filing
    // over it.
    if input.foreign_declined_older() {
        return ForwardVerdict::ForeignDeclined;
    }
    if matches!(input.forward, ForwardState::DeclinedOwn { fixed: true }) {
        if input.fixable_hold {
            return ForwardVerdict::Hold;
        }
        return ForwardVerdict::Due;
    }
    // A FIXABLE verdict holds the forward: the target still equals
    // the reviewed source (or always, for a PR hold). The hold is
    // checked last so it never masks a more specific verdict — a
    // gone package is GONE, a declined forward asks — but a held
    // package never files, whatever else decided.
    if input.fixable_hold {
        return ForwardVerdict::Hold;
    }
    ForwardVerdict::Due
}

/// True when the verdict files a forward: only DUE. The second
/// filing case (MINE-DECLINED once the decline is fixed) is folded
/// into DUE by [`decide_forward`], so it files here too. This is
/// the verdict-level predicate — whether this verdict ever files.
/// Whether a DUE files *now* is [`evaluate_forward`]: a DUE still
/// needs its proof (or Factory already holding the package).
pub fn may_file(verdict: ForwardVerdict) -> bool {
    verdict == ForwardVerdict::Due
}

/// The approval evidence a DUE filing needs: the approver identity,
/// the snapshot hash of the exact reviewed revision, and the head
/// commit it was read at — the review record's `approval_*` fields
/// (see `record_approval` in the review queue).
/// The server-side review-event id is recorded when the backend
/// supplies one (Gitea); OBS reviews carry none, so it is never
/// required here — the proof binds on approver + snapshot + head,
/// and a missing id is never an invented value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForwardProof {
    /// The login that approved on the forge.
    pub approver: Option<String>,
    /// The server-side review-event id, when geectl exposes one.
    pub review_id: Option<String>,
    /// The snapshot hash (classification fingerprint) of the exact
    /// reviewed revision the approval was read at.
    pub snapshot: Option<String>,
    /// The head commit the approval was read at.
    pub head: Option<String>,
}

/// True when the approval evidence proves an accepted own request
/// bound to the exact reviewed revision: an approver is named, the
/// acting login is known (non-empty), the approver is not the acting
/// account (a self-authored submission needs an independent human
/// approval), the snapshot hash equals the current classification
/// fingerprint, and the head equals the binding's source commit.
/// The review-event id is not required: OBS reviews carry none,
/// so requiring it would refuse every OBS proof; it rides along
/// when the backend supplies one.
pub fn proof_binds(
    proof: &ForwardProof,
    current_fingerprint: &str,
    binding_head: &str,
    acting_login: &str,
) -> bool {
    // An unknown acting identity binds nothing: a self-authored
    // submission must never pass on an unknown identity.
    if acting_login.is_empty() {
        return false;
    }
    let Some(approver) = proof.approver.as_deref() else {
        return false;
    };
    if approver.is_empty() || approver == acting_login {
        return false;
    }
    let Some(snapshot) = proof.snapshot.as_deref() else {
        return false;
    };
    if snapshot.is_empty() || snapshot != current_fingerprint {
        return false;
    }
    let Some(head) = proof.head.as_deref() else {
        return false;
    };
    if head.is_empty() {
        return false;
    }
    head == binding_head
}

/// What the submitter queue may do with a forward verdict. The
/// gate decides; this is the filing disposition, not the act: the
/// submitter queue files, this never files anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardFiling {
    /// File the forward.
    File,
    /// DUE but unproven: wait for proof of an accepted own request
    /// bound to the exact reviewed revision.
    WaitForProof,
    /// A FIXABLE verdict holds the forward: file nothing.
    Hold,
    /// Ask a human: a declined forward, a maintainer decision, or
    /// a new-to-Factory package that is not yours to file.
    Ask,
    /// Nothing to file and nothing to ask: already forwarded, open,
    /// in Factory, gone, wrong devel, or undecidable.
    Nothing,
}

/// The forward decision for one package: the verdict and what the
/// submitter queue may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardDecision {
    pub verdict: ForwardVerdict,
    pub filing: ForwardFiling,
}

/// Decide the forward verdict and the filing disposition for one
/// package: the verdict from [`decide_forward`], then the filing
/// rule. A DUE files only on proof of an accepted own request
/// bound to the exact reviewed revision — except when Factory
/// already holds the package with older files, where DUE rests on
/// gate ELIGIBLE alone (a DUE there passed the gate: a
/// non-ELIGIBLE gate returns MAINTAINERS or UNKNOWN before DUE is
/// reachable). A DUE without its proof waits: it never files on
/// an unproven approval, and the proof is never invented.
pub fn evaluate_forward(
    input: &ForwardInput,
    proof: &ForwardProof,
    current_fingerprint: &str,
    binding_head: &str,
    acting_login: &str,
) -> ForwardDecision {
    let verdict = decide_forward(input);
    let filing = match verdict {
        ForwardVerdict::Due => {
            if (input.in_factory && input.factory_files_older)
                || proof_binds(proof, current_fingerprint, binding_head, acting_login)
            {
                ForwardFiling::File
            } else {
                ForwardFiling::WaitForProof
            }
        }
        ForwardVerdict::Hold => ForwardFiling::Hold,
        ForwardVerdict::ForeignDeclined
        | ForwardVerdict::Declined
        | ForwardVerdict::Maintainers
        | ForwardVerdict::NewInFactory
        | ForwardVerdict::Ownership => ForwardFiling::Ask,
        // Exhaustive, no wildcard: the next verdict gets an
        // explicit decision instead of silently filing nothing.
        ForwardVerdict::Forwarded
        | ForwardVerdict::MineOpen
        | ForwardVerdict::InFactory
        | ForwardVerdict::MineDeclined
        | ForwardVerdict::NotLanded
        | ForwardVerdict::DevelDeclined
        | ForwardVerdict::Gone
        | ForwardVerdict::WrongDevel
        | ForwardVerdict::Unknown => ForwardFiling::Nothing,
    };
    ForwardDecision { verdict, filing }
}

/// The reason the gate reached its verdict, naming the deciding
/// fact: the reviewer role that blocks, the maintainership leg
/// that grants, or the read that failed. Mirrors
/// [`autoforward_gate`]'s order branch for branch — a reason
/// that names another branch than the verdict's is a bug, pinned
/// by the tests beside the gate's own. The verdict itself comes
/// from [`autoforward_gate`]; this only explains it.
pub fn gate_reason(input: &AutoforwardInput) -> String {
    if input.project.trim().is_empty() || input.package.trim().is_empty() {
        return "the gate was called with an empty project or package".to_string();
    }
    if !input.readable {
        return "the project or package could not be read".to_string();
    }
    if input.devel == DevelRelation::NotFactoryDevel && !input.link_exception {
        return format!(
            "{} is not Factory's devel project for {}",
            input.project, input.package
        );
    }
    if input.devel == DevelRelation::UnknownDevelProject {
        return format!(
            "no devel project is recorded for {} and {} is not a known Factory devel project",
            input.package, input.project
        );
    }
    if input.devel == DevelRelation::NoContradiction && !is_plausible_devel_target(&input.project) {
        return format!(
            "no devel project is recorded for {} and {} could never be one",
            input.package, input.project
        );
    }
    if input.reviewer_role != ReviewerRole::None {
        let level = match input.reviewer_role {
            ReviewerRole::Package => "the package",
            ReviewerRole::Project => "the project",
            ReviewerRole::Group => "a group",
            ReviewerRole::ScmsyncWorkflow => "the scmsync workflow",
            ReviewerRole::None => unreachable!(),
        };
        return format!("an explicit reviewer role is set on {level}");
    }
    if input.caller_package_maintainer {
        return "the caller holds maintainer on the package".to_string();
    }
    if !input.package_has_any_maintainer && input.caller_project_maintainer {
        return "the package has no maintainer and the caller holds maintainer on the project"
            .to_string();
    }
    "the caller holds no maintainership the gate accepts".to_string()
}

/// The reason the forward decision reached its verdict, naming
/// the deciding fact. Mirrors [`decide_forward`]'s precedence
/// branch for branch — a reason that names another branch than
/// the verdict's is a bug, pinned by the tests beside the
/// decision's own. The verdict itself comes from
/// [`decide_forward`]; this only explains it.
pub fn forward_reason(input: &ForwardInput) -> String {
    if input.submitted_not_landed {
        return "the request was submitted but has not landed".to_string();
    }
    if input.devel_declined {
        return "the devel project declined the request".to_string();
    }
    if input.gate == AutoforwardVerdict::WrongDevel {
        return "the project is not Factory's devel project for the package".to_string();
    }
    if !input.package_exists {
        return "the package is gone from the devel project".to_string();
    }
    match input.forward {
        ForwardState::Forwarded => return "already forwarded".to_string(),
        ForwardState::OpenOwn => return "one of your forwards is open".to_string(),
        ForwardState::DeclinedForeignCurrent
        | ForwardState::DeclinedOwn { fixed: false }
        | ForwardState::DeclinedOwn { fixed: true }
        | ForwardState::DeclinedForeign
        | ForwardState::None => {}
    }
    if input.in_factory && !input.factory_files_older {
        if let Some(reason) = &input.factory_downgrade_reason {
            return format!(
                "Factory already holds the package and the devel files downgrade it, so the forward does not file: {reason}"
            );
        }
        return "Factory already holds the package with current files".to_string();
    }
    if input.foreign_declined_current() {
        return "a forward by someone else was declined and it carries the current revision: ask, never supersede"
            .to_string();
    }
    if matches!(input.forward, ForwardState::DeclinedOwn { fixed: false }) {
        return "your forward was declined and the decline is not fixed".to_string();
    }
    if input.maintainer_decision_needed {
        return "a maintainer decision is needed".to_string();
    }
    match input.gate {
        AutoforwardVerdict::Blocked => {
            return "the gate is BLOCKED: a reviewer role is set".to_string();
        }
        AutoforwardVerdict::NotYours => {
            return "the gate is NOT_YOURS: the caller holds no maintainership the gate accepts"
                .to_string();
        }
        AutoforwardVerdict::Unreadable => {
            return "the gate is UNREADABLE: the forward state could not be read".to_string();
        }
        AutoforwardVerdict::UsageError => {
            return "the gate was called with an empty project or package".to_string();
        }
        AutoforwardVerdict::WrongDevel | AutoforwardVerdict::Eligible => {}
    }
    if !input.in_factory {
        match input.first_revision_by_own_accepted {
            Some(true) => match input.factory_ever_held {
                Some(false) => {}
                Some(true) => {
                    return "the package is new to Factory and Factory held it before: ask before submitting"
                        .to_string();
                }
                None => {
                    return "whether Factory ever held the package could not be read".to_string();
                }
            },
            Some(false) => {
                return "the package is new to Factory and its first revision was not an accepted request of yours: ask before submitting"
                    .to_string();
            }
            None => {
                return "the first revision could not be read".to_string();
            }
        }
    }
    if !input.in_factory {
        match &input.ownership {
            ForwardOwnership::Refused(reason) => {
                return format!("the package is new to Factory and would land unowned: {reason}");
            }
            ForwardOwnership::Unread(reason) => {
                return format!(
                    "the package is new to Factory and its ownership could not be read: {reason}"
                );
            }
            ForwardOwnership::Pass => {}
        }
    }
    if input.foreign_declined_older() {
        return "an older forward by someone else was declined: ask, never supersede".to_string();
    }
    if matches!(input.forward, ForwardState::DeclinedOwn { fixed: true }) {
        if input.fixable_hold {
            return "a FIXABLE review verdict holds the forward".to_string();
        }
        return "your forward was declined and the decline is fixed: file the forward".to_string();
    }
    if input.fixable_hold {
        return "a FIXABLE review verdict holds the forward".to_string();
    }
    if input.in_factory && input.factory_files_older {
        return "Factory holds older files and the gate is eligible: file the forward".to_string();
    }
    "the package is new to Factory, its first revision came from an accepted request of yours, and Factory never held it: file the forward"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate_input() -> AutoforwardInput {
        AutoforwardInput {
            project: "devel:languages:python".to_string(),
            package: "foo".to_string(),
            readable: true,
            devel: DevelRelation::FactoryDevel,
            link_exception: false,
            reviewer_role: ReviewerRole::None,
            caller_package_maintainer: true,
            caller_project_maintainer: false,
            package_has_any_maintainer: true,
        }
    }

    fn forward_input() -> ForwardInput {
        ForwardInput {
            package_exists: true,
            in_factory: false,
            factory_files_older: false,
            factory_downgrade_reason: None,
            first_revision_by_own_accepted: Some(true),
            factory_ever_held: Some(false),
            forward: ForwardState::None,
            declined_foreign: false,
            declined_foreign_current: false,
            devel_declined: false,
            submitted_not_landed: false,
            maintainer_decision_needed: false,
            gate: AutoforwardVerdict::Eligible,
            ownership: ForwardOwnership::Pass,
            fixable_hold: false,
        }
    }

    #[test]
    fn gate_eligible_on_package_maintainership() {
        assert_eq!(
            autoforward_gate(&gate_input()),
            AutoforwardVerdict::Eligible
        );
    }

    #[test]
    fn gate_eligible_on_project_maintainership_without_any_package_maintainer() {
        let mut input = gate_input();
        input.caller_package_maintainer = false;
        input.package_has_any_maintainer = false;
        input.caller_project_maintainer = true;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
    }

    #[test]
    fn gate_not_yours_without_maintainership() {
        let mut input = gate_input();
        input.caller_package_maintainer = false;
        input.caller_project_maintainer = false;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
        // A package maintainer on the project is not enough when
        // the package has a maintainer of its own.
        let mut input = gate_input();
        input.caller_package_maintainer = false;
        input.caller_project_maintainer = true;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
    }

    #[test]
    fn gate_blocked_by_a_reviewer_role_at_any_level() {
        for role in [
            ReviewerRole::Package,
            ReviewerRole::Project,
            ReviewerRole::Group,
            ReviewerRole::ScmsyncWorkflow,
        ] {
            let mut input = gate_input();
            input.reviewer_role = role;
            assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Blocked);
        }
    }

    #[test]
    fn gate_wrong_devel_unless_link() {
        let mut input = gate_input();
        input.devel = DevelRelation::NotFactoryDevel;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::WrongDevel);
        input.link_exception = true;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
    }

    #[test]
    fn gate_proceeds_when_devel_of_has_nothing_to_contradict() {
        // devel-of.sh exits 3 (not in Factory) and 4 (in Factory,
        // no devel named) are both "nothing to contradict": the
        // gate proceeds as if the project were the devel project.
        let mut input = gate_input();
        input.devel = DevelRelation::NoContradiction;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
    }

    #[test]
    fn gate_refuses_no_contradiction_from_a_non_devel_project() {
        // No recorded devel authorizes a Factory filing only from
        // a project that could be a devel project; upstream
        // check_source declines a home/non-devel source.
        for project in [
            "home:alice",
            "home:alice:branches:devel:tools",
            "branches:devel:tools",
            "openSUSE:Factory:Staging:A",
            "openSUSE:Leap:16.0",
            "openSUSE:Maintenance:123",
        ] {
            let mut input = gate_input();
            input.project = project.to_string();
            input.devel = DevelRelation::NoContradiction;
            assert_eq!(
                autoforward_gate(&input),
                AutoforwardVerdict::WrongDevel,
                "{project}"
            );
        }
    }

    #[test]
    fn gate_refuses_unknown_devel_project_without_recorded_devel() {
        // Strict membership: a plausible devel-shaped project
        // that is no known Factory devel project reads
        // WrongDevel, and the link exception does not rescue it.
        let mut input = gate_input();
        input.devel = DevelRelation::UnknownDevelProject;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::WrongDevel);
        assert!(
            gate_reason(&input).contains("not a known Factory devel project"),
            "{}",
            gate_reason(&input)
        );
        input.link_exception = true;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::WrongDevel);
    }

    #[test]
    fn gate_unreadable_and_usage() {
        let mut input = gate_input();
        input.readable = false;
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Unreadable);
        let mut input = gate_input();
        input.package = String::new();
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::UsageError);
        let mut input = gate_input();
        input.project = "   ".to_string();
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::UsageError);
    }

    #[test]
    fn due_on_new_to_factory_with_own_first_revision() {
        assert_eq!(decide_forward(&forward_input()), ForwardVerdict::Due);
        assert!(may_file(ForwardVerdict::Due));
    }

    #[test]
    fn due_on_factory_older_files_with_gate_alone() {
        let mut input = forward_input();
        input.in_factory = true;
        input.factory_files_older = true;
        input.first_revision_by_own_accepted = None;
        assert_eq!(decide_forward(&input), ForwardVerdict::Due);
    }

    #[test]
    fn new_in_factory_without_own_first_revision() {
        let mut input = forward_input();
        input.first_revision_by_own_accepted = Some(false);
        assert_eq!(decide_forward(&input), ForwardVerdict::NewInFactory);
        assert!(!may_file(ForwardVerdict::NewInFactory));
    }

    #[test]
    fn unknown_when_the_first_revision_check_is_unreadable() {
        let mut input = forward_input();
        input.first_revision_by_own_accepted = None;
        assert_eq!(decide_forward(&input), ForwardVerdict::Unknown);
        assert!(!may_file(ForwardVerdict::Unknown));
    }

    #[test]
    fn mine_declined_files_once_the_decline_is_fixed() {
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        assert_eq!(decide_forward(&input), ForwardVerdict::Due);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: false };
        assert_eq!(decide_forward(&input), ForwardVerdict::MineDeclined);
        // A fixed decline with a blocked gate does not file: a
        // BLOCKED gate yields MAINTAINERS first.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.gate = AutoforwardVerdict::Blocked;
        assert_eq!(decide_forward(&input), ForwardVerdict::Maintainers);
    }

    #[test]
    fn fixed_decline_files_only_when_nothing_else_decided() {
        // The fold sits after the other checks: a fixed decline
        // with a devel decline, a not-landed submission, current
        // Factory files, or a maintainer decision does not file.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.devel_declined = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::DevelDeclined);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.submitted_not_landed = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::NotLanded);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.in_factory = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::InFactory);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.maintainer_decision_needed = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::Maintainers);
    }

    #[test]
    fn fixed_decline_does_not_bypass_the_new_to_factory_guard() {
        // The fold sits after the new-to-Factory guard: a fixed
        // decline files on a package Factory does not hold only
        // when its first revision came from an accepted request of
        // yours and Factory never held it — the skill reaches DUE
        // for an older own declined forward only after
        // `yours_new()` succeeds.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.first_revision_by_own_accepted = Some(false);
        assert_eq!(decide_forward(&input), ForwardVerdict::NewInFactory);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.factory_ever_held = Some(true);
        assert_eq!(decide_forward(&input), ForwardVerdict::NewInFactory);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.first_revision_by_own_accepted = None;
        assert_eq!(decide_forward(&input), ForwardVerdict::Unknown);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.factory_ever_held = None;
        assert_eq!(decide_forward(&input), ForwardVerdict::Unknown);
    }

    #[test]
    fn fixable_hold_blocks_an_otherwise_due_forward() {
        // A FIXABLE verdict holds the forward: the target still
        // equals the reviewed source, so the forward never files
        // while the hold applies.
        let mut input = forward_input();
        input.fixable_hold = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::Hold);
        assert_eq!(ForwardVerdict::Hold.as_str(), "HOLD");
        assert!(!may_file(ForwardVerdict::Hold));
        assert!(ForwardVerdict::Hold.blocks_due());
        // Without the hold the same input files.
        let input = forward_input();
        assert_eq!(decide_forward(&input), ForwardVerdict::Due);
    }

    #[test]
    fn fixable_hold_blocks_a_fixed_decline() {
        // A fixed decline files only when the package is otherwise
        // DUE — and a held package is never DUE.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.fixable_hold = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::Hold);
    }

    #[test]
    fn foreign_declined_still_asks_when_held() {
        // The hold is checked last so it never masks a more
        // specific verdict: an older foreign declined forward
        // asks, never supersedes, held or not.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeign;
        input.fixable_hold = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::ForeignDeclined);
    }

    #[test]
    fn fixable_hold_does_not_mask_a_gone_package() {
        // The hold sits after the early verdicts: a gone package
        // is GONE, held or not.
        let mut input = forward_input();
        input.package_exists = false;
        input.fixable_hold = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::Gone);
    }

    #[test]
    fn blocks_due_is_the_complement_of_may_file() {
        // Every verdict except DUE blocks DUE: the predicate is
        // `may_file`'s complement, so no blocking state is ever
        // left off the list.
        for verdict in [
            ForwardVerdict::Forwarded,
            ForwardVerdict::MineOpen,
            ForwardVerdict::InFactory,
            ForwardVerdict::MineDeclined,
            ForwardVerdict::Declined,
            ForwardVerdict::ForeignDeclined,
            ForwardVerdict::NotLanded,
            ForwardVerdict::DevelDeclined,
            ForwardVerdict::Gone,
            ForwardVerdict::WrongDevel,
            ForwardVerdict::NewInFactory,
            ForwardVerdict::Due,
            ForwardVerdict::Hold,
            ForwardVerdict::Maintainers,
            ForwardVerdict::Unknown,
        ] {
            assert_eq!(verdict.blocks_due(), !may_file(verdict));
        }
        assert!(!ForwardVerdict::Due.blocks_due());
        assert!(ForwardVerdict::NotLanded.blocks_due());
        assert!(ForwardVerdict::InFactory.blocks_due());
        assert!(ForwardVerdict::Maintainers.blocks_due());
        assert!(ForwardVerdict::Unknown.blocks_due());
        assert!(ForwardVerdict::Gone.blocks_due());
        assert!(ForwardVerdict::WrongDevel.blocks_due());
        assert!(ForwardVerdict::NewInFactory.blocks_due());
    }

    #[test]
    fn parse_round_trips_every_spelling() {
        for verdict in [
            ForwardVerdict::Forwarded,
            ForwardVerdict::MineOpen,
            ForwardVerdict::InFactory,
            ForwardVerdict::MineDeclined,
            ForwardVerdict::Declined,
            ForwardVerdict::ForeignDeclined,
            ForwardVerdict::NotLanded,
            ForwardVerdict::DevelDeclined,
            ForwardVerdict::Gone,
            ForwardVerdict::WrongDevel,
            ForwardVerdict::NewInFactory,
            ForwardVerdict::Due,
            ForwardVerdict::Hold,
            ForwardVerdict::Maintainers,
            ForwardVerdict::Unknown,
        ] {
            assert_eq!(ForwardVerdict::parse(verdict.as_str()), Some(verdict));
        }
        assert_eq!(ForwardVerdict::parse("BOGUS"), None);
        assert_eq!(ForwardVerdict::parse("due"), None);
    }

    #[test]
    fn is_due_and_is_declined_to_us_cover_the_verdicts() {
        assert!(ForwardVerdict::Due.is_due());
        assert!(!ForwardVerdict::Hold.is_due());
        assert!(!ForwardVerdict::Unknown.is_due());
        for verdict in [
            ForwardVerdict::MineDeclined,
            ForwardVerdict::Declined,
            ForwardVerdict::DevelDeclined,
        ] {
            assert!(verdict.is_declined_to_us());
        }
        for verdict in [
            ForwardVerdict::Forwarded,
            ForwardVerdict::MineOpen,
            ForwardVerdict::InFactory,
            ForwardVerdict::ForeignDeclined,
            ForwardVerdict::NotLanded,
            ForwardVerdict::Gone,
            ForwardVerdict::WrongDevel,
            ForwardVerdict::NewInFactory,
            ForwardVerdict::Due,
            ForwardVerdict::Hold,
            ForwardVerdict::Maintainers,
            ForwardVerdict::Unknown,
        ] {
            assert!(!verdict.is_declined_to_us());
        }
    }

    #[test]
    fn foreign_decline_beside_a_fixed_own_decline_asks() {
        // Combined history: your decline is fixed, but an older
        // foreign decline also exists. The fixed fold must not
        // file over it — ask, never supersede.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        input.declined_foreign = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::ForeignDeclined);
        assert!(
            forward_reason(&input).contains("someone else was declined"),
            "reason was: {}",
            forward_reason(&input)
        );
        // A foreign decline carrying the current revision beside
        // the fixed own decline is DECLINED, before the gate.
        input.declined_foreign = false;
        input.declined_foreign_current = true;
        input.gate = AutoforwardVerdict::Blocked;
        assert_eq!(decide_forward(&input), ForwardVerdict::Declined);
        // Beside an unfixed own decline, the current foreign
        // decline still asks instead of reading MINE-DECLINED.
        input.forward = ForwardState::DeclinedOwn { fixed: false };
        assert_eq!(decide_forward(&input), ForwardVerdict::Declined);
        // An older foreign decline beside an unfixed own decline
        // stays MINE-DECLINED: nothing files meanwhile, and the
        // foreign decline asks once the own decline is fixed.
        input.declined_foreign_current = false;
        input.declined_foreign = true;
        input.gate = AutoforwardVerdict::Eligible;
        assert_eq!(decide_forward(&input), ForwardVerdict::MineDeclined);
    }

    #[test]
    fn foreign_declined_means_ask_never_supersede() {
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeign;
        assert_eq!(decide_forward(&input), ForwardVerdict::ForeignDeclined);
        assert!(ForwardVerdict::ForeignDeclined.blocks_due());
        assert!(!may_file(ForwardVerdict::ForeignDeclined));
    }

    #[test]
    fn current_foreign_declined_is_declined_not_foreign_declined() {
        // A foreign declined forward that carries the current
        // revision is DECLINED; FOREIGN-DECLINED is only for an
        // older one.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeignCurrent;
        assert_eq!(decide_forward(&input), ForwardVerdict::Declined);
        assert!(ForwardVerdict::Declined.blocks_due());
        assert!(!may_file(ForwardVerdict::Declined));
        // An unfixed MINE-DECLINED blocks DUE just as a
        // FOREIGN-DECLINED does.
        assert!(ForwardVerdict::MineDeclined.blocks_due());
        assert!(!may_file(ForwardVerdict::MineDeclined));
    }

    #[test]
    fn in_factory_precedes_the_current_declined_verdicts() {
        // The skill's `decide()` returns IN-FACTORY before it
        // looks at the declined forwards: a current-declined
        // forward on a package Factory already holds with current
        // files is IN-FACTORY, not DECLINED or MINE-DECLINED.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeignCurrent;
        input.in_factory = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::InFactory);
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: false };
        input.in_factory = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::InFactory);
    }

    #[test]
    fn older_foreign_declined_needs_an_eligible_gate() {
        // FOREIGN-DECLINED is returned only after the gate is
        // ELIGIBLE: a BLOCKED gate yields MAINTAINERS first.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeign;
        input.gate = AutoforwardVerdict::Blocked;
        assert_eq!(decide_forward(&input), ForwardVerdict::Maintainers);
        // And a new-to-Factory package whose first revision was
        // not yours is NEW-IN-FACTORY, not FOREIGN-DECLINED.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeign;
        input.first_revision_by_own_accepted = Some(false);
        assert_eq!(decide_forward(&input), ForwardVerdict::NewInFactory);
    }

    #[test]
    fn new_to_factory_due_needs_factory_never_having_held_it() {
        // The DUE path for a new-to-Factory package needs both the
        // first revision by your own accepted request and proof
        // Factory never held it.
        let mut input = forward_input();
        input.first_revision_by_own_accepted = Some(true);
        input.factory_ever_held = None;
        assert_eq!(decide_forward(&input), ForwardVerdict::Unknown);
        // Factory held it before: it was deleted, so ask before
        // submitting it again.
        let mut input = forward_input();
        input.first_revision_by_own_accepted = Some(true);
        input.factory_ever_held = Some(true);
        assert_eq!(decide_forward(&input), ForwardVerdict::NewInFactory);
    }

    #[test]
    fn blocking_states_and_precedence() {
        let mut input = forward_input();
        input.forward = ForwardState::Forwarded;
        assert_eq!(decide_forward(&input), ForwardVerdict::Forwarded);
        let mut input = forward_input();
        input.forward = ForwardState::OpenOwn;
        assert_eq!(decide_forward(&input), ForwardVerdict::MineOpen);
        let mut input = forward_input();
        input.devel_declined = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::DevelDeclined);
        let mut input = forward_input();
        input.submitted_not_landed = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::NotLanded);
        let mut input = forward_input();
        input.package_exists = false;
        assert_eq!(decide_forward(&input), ForwardVerdict::Gone);
        // GONE comes after NOT-LANDED and DEVEL-DECLINED, not
        // before them.
        let mut input = forward_input();
        input.package_exists = false;
        input.devel_declined = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::DevelDeclined);
        let mut input = forward_input();
        input.package_exists = false;
        input.submitted_not_landed = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::NotLanded);
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::WrongDevel;
        assert_eq!(decide_forward(&input), ForwardVerdict::WrongDevel);
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::Unreadable;
        assert_eq!(decide_forward(&input), ForwardVerdict::Unknown);
        // In Factory with current files: nothing to do.
        let mut input = forward_input();
        input.in_factory = true;
        assert_eq!(decide_forward(&input), ForwardVerdict::InFactory);
        // A blocked gate with nothing else decided: a maintainer acts.
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::Blocked;
        assert_eq!(decide_forward(&input), ForwardVerdict::Maintainers);
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::NotYours;
        assert_eq!(decide_forward(&input), ForwardVerdict::Maintainers);
    }

    fn proof() -> ForwardProof {
        ForwardProof {
            approver: Some("plusky".to_string()),
            review_id: None,
            snapshot: Some("fp-1".to_string()),
            head: Some("abc123".to_string()),
        }
    }

    fn evaluate(input: &ForwardInput, proof: &ForwardProof) -> ForwardDecision {
        evaluate_forward(input, proof, "fp-1", "abc123", "freshcrab")
    }

    #[test]
    fn due_files_on_gate_alone_when_factory_holds_older_files() {
        // Factory already holds the package with older files: DUE
        // rests on gate ELIGIBLE alone, no proof needed — and no
        // proof is read.
        let mut input = forward_input();
        input.in_factory = true;
        input.factory_files_older = true;
        input.first_revision_by_own_accepted = None;
        let decision = evaluate(&input, &ForwardProof::default());
        assert_eq!(decision.verdict, ForwardVerdict::Due);
        assert_eq!(decision.filing, ForwardFiling::File);
    }

    #[test]
    fn declined_and_unlanded_verdicts_file_nothing() {
        // The exhaustive Nothing arm: a declined or unlanded
        // forward files nothing and asks nothing — each verdict
        // named, so the next verdict gets an explicit decision.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: false };
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.verdict, ForwardVerdict::MineDeclined);
        assert_eq!(decision.filing, ForwardFiling::Nothing);
        let mut input = forward_input();
        input.devel_declined = true;
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.verdict, ForwardVerdict::DevelDeclined);
        assert_eq!(decision.filing, ForwardFiling::Nothing);
        let mut input = forward_input();
        input.submitted_not_landed = true;
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.verdict, ForwardVerdict::NotLanded);
        assert_eq!(decision.filing, ForwardFiling::Nothing);
    }

    #[test]
    fn due_waits_for_proof_otherwise() {
        // A new-to-Factory DUE files only on proof of an accepted
        // own request bound to the exact reviewed revision.
        let input = forward_input();
        let decision = evaluate(&input, &ForwardProof::default());
        assert_eq!(decision.verdict, ForwardVerdict::Due);
        assert_eq!(decision.filing, ForwardFiling::WaitForProof);
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.filing, ForwardFiling::File);
    }

    #[test]
    fn proof_binds_only_on_the_exact_reviewed_revision() {
        assert!(proof_binds(&proof(), "fp-1", "abc123", "freshcrab"));
        // No approver: nothing to bind.
        let mut p = proof();
        p.approver = None;
        assert!(!proof_binds(&p, "fp-1", "abc123", "freshcrab"));
        // The approver is the acting account: a self-authored
        // submission needs an independent human approval.
        let mut p = proof();
        p.approver = Some("freshcrab".to_string());
        assert!(!proof_binds(&p, "fp-1", "abc123", "freshcrab"));
        // An unknown acting identity binds nothing: an empty
        // acting login never passes, even for a real approver.
        assert!(!proof_binds(&proof(), "fp-1", "abc123", ""));
        // The snapshot moved since the approval: the head moved.
        assert!(!proof_binds(&proof(), "fp-2", "abc123", "freshcrab"));
        // The head is not the binding's source commit.
        assert!(!proof_binds(&proof(), "fp-1", "def456", "freshcrab"));
        // The review-event id is not required: OBS reviews carry
        // none, so requiring it would refuse every OBS proof. It
        // rides along when the backend supplies one.
        let mut p = proof();
        p.review_id = Some("review-7".to_string());
        assert!(proof_binds(&p, "fp-1", "abc123", "freshcrab"));
        // An empty snapshot or head binds nothing, even when the
        // compared value is empty too.
        let mut p = proof();
        p.snapshot = Some(String::new());
        assert!(!proof_binds(&p, "", "abc123", "freshcrab"));
        let mut p = proof();
        p.head = Some(String::new());
        assert!(!proof_binds(&p, "fp-1", "", "freshcrab"));
    }

    #[test]
    fn fixed_decline_files_only_with_proof() {
        // The MINE-DECLINED second case folds into DUE — and a DUE
        // that is not Factory-older still needs its proof.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedOwn { fixed: true };
        let decision = evaluate(&input, &ForwardProof::default());
        assert_eq!(decision.verdict, ForwardVerdict::Due);
        assert_eq!(decision.filing, ForwardFiling::WaitForProof);
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.filing, ForwardFiling::File);
    }

    #[test]
    fn filing_dispositions_follow_the_verdict() {
        // HOLD files nothing.
        let mut input = forward_input();
        input.fixable_hold = true;
        let decision = evaluate(&input, &proof());
        assert_eq!(decision.verdict, ForwardVerdict::Hold);
        assert_eq!(decision.filing, ForwardFiling::Hold);
        // Declined forwards and maintainer decisions ask a human.
        let mut input = forward_input();
        input.forward = ForwardState::DeclinedForeign;
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Ask);
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::Blocked;
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Ask);
        let mut input = forward_input();
        input.first_revision_by_own_accepted = Some(false);
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Ask);
        // The rest file nothing and ask nothing.
        let mut input = forward_input();
        input.forward = ForwardState::Forwarded;
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Nothing);
        let mut input = forward_input();
        input.package_exists = false;
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Nothing);
        let mut input = forward_input();
        input.gate = AutoforwardVerdict::Unreadable;
        assert_eq!(evaluate(&input, &proof()).filing, ForwardFiling::Nothing);
    }

    fn named_role(name: &str, role: &str) -> NamedRole {
        NamedRole {
            name: name.to_string(),
            role: role.to_string(),
            email: None,
            realname: None,
        }
    }

    /// One owner entry as geectl's `owners` reads it: `package`
    /// `Some` for package-scoped ownership, `None` for a
    /// project-level entry.
    fn owner(package: Option<&str>, persons: &[NamedRole]) -> Owner {
        owner_in("devel:languages:python", package, persons)
    }

    /// One owner entry in the given project: the search walks the
    /// devel ancestry, so entries arrive from projects other than
    /// the input project too.
    fn owner_in(project: &str, package: Option<&str>, persons: &[NamedRole]) -> Owner {
        Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: project.to_string(),
            package: package.map(str::to_string),
            persons: persons.to_vec(),
            groups: Vec::new(),
        }
    }

    /// One owner entry carrying group roles only: the groups
    /// flatten with the persons and no discriminator tells them
    /// apart.
    fn owner_groups(package: Option<&str>, groups: &[NamedRole]) -> Owner {
        Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "devel:languages:python".to_string(),
            package: package.map(str::to_string),
            persons: Vec::new(),
            groups: groups.to_vec(),
        }
    }

    fn authority_input(
        owners: &[Owner],
        project_maintainers: &[String],
        reviewer_role: ReviewerRole,
    ) -> AutoforwardInput {
        authority_input_with_git(owners, project_maintainers, &[], reviewer_role)
    }

    fn authority_input_with_git(
        owners: &[Owner],
        project_maintainers: &[String],
        git_package_maintainers: &[String],
        reviewer_role: ReviewerRole,
    ) -> AutoforwardInput {
        let project_maintainers: std::collections::BTreeSet<String> =
            project_maintainers.iter().cloned().collect();
        let git_package_maintainers: std::collections::BTreeSet<String> =
            git_package_maintainers.iter().cloned().collect();
        gate_input_from_authority(
            "devel:languages:python",
            "foo",
            true,
            DevelRelation::FactoryDevel,
            false,
            "alice",
            owners,
            &project_maintainers,
            &git_package_maintainers,
            reviewer_role,
        )
    }

    #[test]
    fn gate_input_from_package_owners() {
        // A package-scoped entry names the caller with role
        // maintainer: the first eligibility leg.
        let input = authority_input(
            &[owner(Some("foo"), &[named_role("alice", "maintainer")])],
            &[],
            ReviewerRole::None,
        );
        assert!(input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
        // No package maintainer at all plus project
        // maintainership: the second leg.
        let input = authority_input(&[], &["alice".to_string()], ReviewerRole::None);
        assert!(!input.caller_package_maintainer);
        assert!(!input.package_has_any_maintainer);
        assert!(input.caller_project_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
        // A project maintainer is not enough when the package has
        // a maintainer of its own — and the owner list the gate
        // feeds on names the project-level entry too, as the real
        // search does: leg 1 must not fire for a caller the
        // package-scoped entries never name.
        let input = authority_input(
            &[
                owner(Some("foo"), &[named_role("bob", "maintainer")]),
                owner(None, &[named_role("alice", "maintainer")]),
            ],
            &["alice".to_string()],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
        // A project-level-only maintainer leaves the second leg
        // open: the package has no maintainer of its own, so
        // project maintainership is enough.
        let input = authority_input(
            &[owner(None, &[named_role("alice", "maintainer")])],
            &["alice".to_string()],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(!input.package_has_any_maintainer);
        assert!(input.caller_project_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
        // A package-scoped entry in another project still counts:
        // the search walks the devel ancestry, so the project is
        // not matched — the package is.
        let input = authority_input(
            &[owner_in(
                "devel:languages:python:devel",
                Some("foo"),
                &[named_role("alice", "maintainer")],
            )],
            &[],
            ReviewerRole::None,
        );
        assert!(input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
    }

    #[test]
    fn group_id_equal_to_caller_login_does_not_grant() {
        // Identity matches person entries only: a group id equal
        // to the caller's login never grants the first leg. The
        // group still counts for the has-any-maintainer check, so
        // a maintainer group closes the second leg too.
        let input = authority_input(
            &[owner_groups(
                Some("foo"),
                &[named_role("alice", "maintainer")],
            )],
            &[],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
        let input = authority_input(
            &[owner_groups(
                Some("foo"),
                &[named_role("alice", "bugowner")],
            )],
            &[],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(!input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
        // The wiring-time expansion still grants: a member
        // expanded into persons matches, even with the colliding
        // group entry still present.
        let input = authority_input(
            &[
                owner(Some("foo"), &[named_role("alice", "maintainer")]),
                owner_groups(Some("foo"), &[named_role("alice", "maintainer")]),
            ],
            &[],
            ReviewerRole::None,
        );
        assert!(input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
    }

    #[test]
    fn bugowner_is_not_a_maintainer_for_the_gate() {
        // A bugowner login is not a package maintainer, and a
        // bugowner-only package entry leaves the second leg open:
        // the package has no maintainer role.
        let input = authority_input(
            &[owner(Some("foo"), &[named_role("alice", "bugowner")])],
            &["alice".to_string()],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(!input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
        // With no project maintainership either, the gate refuses.
        let input = authority_input(
            &[owner(Some("foo"), &[named_role("alice", "bugowner")])],
            &[],
            ReviewerRole::None,
        );
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
    }

    #[test]
    fn gate_input_git_package_maintainers_feed_leg_one() {
        // The git file names the caller for this package and the
        // OBS side names nobody: the first leg still holds — the
        // git entry is package maintainership of this package.
        let input = authority_input_with_git(&[], &[], &["alice".to_string()], ReviewerRole::None);
        assert!(input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Eligible);
        // The git entry names someone else: the caller holds
        // neither leg, and the package has a maintainer, so the
        // second leg stays shut.
        let input = authority_input_with_git(
            &[],
            &["alice".to_string()],
            &["bob".to_string()],
            ReviewerRole::None,
        );
        assert!(!input.caller_package_maintainer);
        assert!(input.package_has_any_maintainer);
        assert!(input.caller_project_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
        // No entry in the file contributes nothing: the OBS side
        // decides alone, and an empty git list never opens a leg
        // by itself.
        let input = authority_input_with_git(&[], &[], &[], ReviewerRole::None);
        assert!(!input.caller_package_maintainer);
        assert!(!input.package_has_any_maintainer);
        assert_eq!(autoforward_gate(&input), AutoforwardVerdict::NotYours);
    }

    #[test]
    fn gate_input_from_authority_blocks_on_any_reviewer_role() {
        for role in [
            ReviewerRole::Package,
            ReviewerRole::Project,
            ReviewerRole::Group,
            ReviewerRole::ScmsyncWorkflow,
        ] {
            let input = authority_input(
                &[owner(Some("foo"), &[named_role("alice", "maintainer")])],
                &[],
                role,
            );
            assert_eq!(autoforward_gate(&input), AutoforwardVerdict::Blocked);
        }
    }
    #[test]
    fn gate_exit_codes_are_the_skill_mapping() {
        assert_eq!(AutoforwardVerdict::Eligible.exit_code(), 0);
        assert_eq!(AutoforwardVerdict::Blocked.exit_code(), 3);
        assert_eq!(AutoforwardVerdict::NotYours.exit_code(), 4);
        assert_eq!(AutoforwardVerdict::Unreadable.exit_code(), 5);
        assert_eq!(AutoforwardVerdict::WrongDevel.exit_code(), 6);
        assert_eq!(AutoforwardVerdict::UsageError.exit_code(), 2);
    }

    #[test]
    fn gate_reason_names_the_deciding_branch() {
        // Every gate branch, with the verdict beside the reason:
        // a reason naming another branch than the verdict's fails
        // here, not in a caller's output.
        let cases: Vec<(AutoforwardInput, AutoforwardVerdict, &str)> = vec![
            (
                gate_input(),
                AutoforwardVerdict::Eligible,
                "caller holds maintainer",
            ),
            (
                {
                    let mut input = gate_input();
                    input.caller_package_maintainer = false;
                    input.package_has_any_maintainer = false;
                    input.caller_project_maintainer = true;
                    input
                },
                AutoforwardVerdict::Eligible,
                "no maintainer and the caller holds maintainer on the project",
            ),
            (
                {
                    let mut input = gate_input();
                    input.caller_package_maintainer = false;
                    input.caller_project_maintainer = false;
                    input
                },
                AutoforwardVerdict::NotYours,
                "no maintainership the gate accepts",
            ),
            (
                {
                    let mut input = gate_input();
                    input.reviewer_role = ReviewerRole::Package;
                    input
                },
                AutoforwardVerdict::Blocked,
                "reviewer role is set on the package",
            ),
            (
                {
                    let mut input = gate_input();
                    input.reviewer_role = ReviewerRole::ScmsyncWorkflow;
                    input
                },
                AutoforwardVerdict::Blocked,
                "reviewer role is set on the scmsync workflow",
            ),
            (
                {
                    let mut input = gate_input();
                    input.reviewer_role = ReviewerRole::Project;
                    input
                },
                AutoforwardVerdict::Blocked,
                "reviewer role is set on the project",
            ),
            (
                {
                    let mut input = gate_input();
                    input.reviewer_role = ReviewerRole::Group;
                    input
                },
                AutoforwardVerdict::Blocked,
                "reviewer role is set on a group",
            ),
            (
                {
                    let mut input = gate_input();
                    input.devel = DevelRelation::NotFactoryDevel;
                    input
                },
                AutoforwardVerdict::WrongDevel,
                "is not Factory's devel project",
            ),
            (
                {
                    let mut input = gate_input();
                    input.devel = DevelRelation::NotFactoryDevel;
                    input.link_exception = true;
                    input
                },
                AutoforwardVerdict::Eligible,
                "caller holds maintainer",
            ),
            (
                {
                    // NoContradiction from a project that could
                    // never be a devel project decides WrongDevel
                    // before the reviewer-role branch: the reason
                    // names that, not the reviewer role.
                    let mut input = gate_input();
                    input.project = "home:alice".to_string();
                    input.devel = DevelRelation::NoContradiction;
                    input.reviewer_role = ReviewerRole::Package;
                    input
                },
                AutoforwardVerdict::WrongDevel,
                "could never be one",
            ),
            (
                {
                    let mut input = gate_input();
                    input.devel = DevelRelation::NoContradiction;
                    input
                },
                AutoforwardVerdict::Eligible,
                "caller holds maintainer",
            ),
            (
                {
                    let mut input = gate_input();
                    input.readable = false;
                    input
                },
                AutoforwardVerdict::Unreadable,
                "could not be read",
            ),
            (
                {
                    let mut input = gate_input();
                    input.package = String::new();
                    input
                },
                AutoforwardVerdict::UsageError,
                "empty project or package",
            ),
        ];
        for (input, verdict, reason_part) in cases {
            assert_eq!(autoforward_gate(&input), verdict);
            assert!(
                gate_reason(&input).contains(reason_part),
                "reason for {verdict:?} must contain {reason_part:?}: {}",
                gate_reason(&input)
            );
        }
    }

    #[test]
    fn ownership_refused_asks_and_unread_is_unknown() {
        // A new-to-Factory package whose ownership is refused
        // asks instead of filing, even with binding proof; an
        // unread holder is UNKNOWN and files nothing. A
        // package Factory already holds is not judged.
        let proof = ForwardProof {
            approver: Some("bob".to_string()),
            review_id: None,
            snapshot: Some("fp-1".to_string()),
            head: Some("abc123".to_string()),
        };
        let mut input = forward_input();
        input.in_factory = false;
        input.factory_files_older = false;
        input.first_revision_by_own_accepted = Some(true);
        input.factory_ever_held = Some(false);
        input.ownership = ForwardOwnership::Refused("no live bugowner".to_string());
        let decision = evaluate_forward(&input, &proof, "fp-1", "abc123", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::Ownership);
        assert_eq!(decision.filing, ForwardFiling::Ask);
        assert!(
            forward_reason(&input).contains("would land unowned"),
            "{}",
            forward_reason(&input)
        );
        input.ownership = ForwardOwnership::Unread("holder unread".to_string());
        let decision = evaluate_forward(&input, &proof, "fp-1", "abc123", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::Unknown);
        assert_eq!(decision.filing, ForwardFiling::Nothing);
        // Already in Factory: ownership never decides.
        input.in_factory = true;
        input.factory_files_older = true;
        input.ownership = ForwardOwnership::Refused("no live bugowner".to_string());
        let decision = evaluate_forward(&input, &proof, "fp-1", "abc123", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::Due);
        assert_eq!(
            ForwardVerdict::parse("OWNERSHIP"),
            Some(ForwardVerdict::Ownership)
        );
        assert_eq!(ForwardVerdict::Ownership.as_str(), "OWNERSHIP");
    }

    #[test]
    fn forward_reason_names_the_deciding_branch() {
        // Every decide branch, with the verdict beside the reason.
        let cases: Vec<(ForwardInput, ForwardVerdict, &str)> = vec![
            (forward_input(), ForwardVerdict::Due, "new to Factory"),
            (
                {
                    let mut input = forward_input();
                    input.in_factory = true;
                    input.factory_files_older = true;
                    input.first_revision_by_own_accepted = None;
                    input
                },
                ForwardVerdict::Due,
                "older files",
            ),
            (
                {
                    let mut input = forward_input();
                    input.submitted_not_landed = true;
                    input
                },
                ForwardVerdict::NotLanded,
                "has not landed",
            ),
            (
                {
                    let mut input = forward_input();
                    input.devel_declined = true;
                    input
                },
                ForwardVerdict::DevelDeclined,
                "declined the request",
            ),
            (
                {
                    let mut input = forward_input();
                    input.gate = AutoforwardVerdict::WrongDevel;
                    input
                },
                ForwardVerdict::WrongDevel,
                "not Factory's devel project",
            ),
            (
                {
                    let mut input = forward_input();
                    input.package_exists = false;
                    input
                },
                ForwardVerdict::Gone,
                "gone from the devel project",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::Forwarded;
                    input
                },
                ForwardVerdict::Forwarded,
                "already forwarded",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::OpenOwn;
                    input
                },
                ForwardVerdict::MineOpen,
                "forwards is open",
            ),
            (
                {
                    let mut input = forward_input();
                    input.in_factory = true;
                    input
                },
                ForwardVerdict::InFactory,
                "holds the package with current files",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::DeclinedForeignCurrent;
                    input
                },
                ForwardVerdict::Declined,
                "carries the current revision",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::DeclinedOwn { fixed: false };
                    input
                },
                ForwardVerdict::MineDeclined,
                "decline is not fixed",
            ),
            (
                {
                    let mut input = forward_input();
                    input.maintainer_decision_needed = true;
                    input
                },
                ForwardVerdict::Maintainers,
                "maintainer decision is needed",
            ),
            (
                {
                    let mut input = forward_input();
                    input.gate = AutoforwardVerdict::Blocked;
                    input
                },
                ForwardVerdict::Maintainers,
                "gate is BLOCKED",
            ),
            (
                {
                    let mut input = forward_input();
                    input.gate = AutoforwardVerdict::NotYours;
                    input
                },
                ForwardVerdict::Maintainers,
                "gate is NOT_YOURS",
            ),
            (
                {
                    let mut input = forward_input();
                    input.gate = AutoforwardVerdict::Unreadable;
                    input
                },
                ForwardVerdict::Unknown,
                "gate is UNREADABLE",
            ),
            (
                {
                    let mut input = forward_input();
                    input.gate = AutoforwardVerdict::UsageError;
                    input
                },
                ForwardVerdict::Unknown,
                "empty project or package",
            ),
            (
                {
                    let mut input = forward_input();
                    input.first_revision_by_own_accepted = Some(false);
                    input
                },
                ForwardVerdict::NewInFactory,
                "first revision was not an accepted request",
            ),
            (
                {
                    let mut input = forward_input();
                    input.first_revision_by_own_accepted = None;
                    input
                },
                ForwardVerdict::Unknown,
                "first revision could not be read",
            ),
            (
                {
                    let mut input = forward_input();
                    input.factory_ever_held = Some(true);
                    input
                },
                ForwardVerdict::NewInFactory,
                "Factory held it before",
            ),
            (
                {
                    let mut input = forward_input();
                    input.factory_ever_held = None;
                    input
                },
                ForwardVerdict::Unknown,
                "whether Factory ever held",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::DeclinedOwn { fixed: true };
                    input
                },
                ForwardVerdict::Due,
                "decline is fixed",
            ),
            (
                {
                    let mut input = forward_input();
                    input.forward = ForwardState::DeclinedForeign;
                    input
                },
                ForwardVerdict::ForeignDeclined,
                "ask, never supersede",
            ),
            (
                {
                    let mut input = forward_input();
                    input.fixable_hold = true;
                    input
                },
                ForwardVerdict::Hold,
                "FIXABLE review verdict holds",
            ),
        ];
        for (input, verdict, reason_part) in cases {
            assert_eq!(decide_forward(&input), verdict);
            assert!(
                forward_reason(&input).contains(reason_part),
                "reason for {verdict:?} must contain {reason_part:?}: {}",
                forward_reason(&input)
            );
        }
    }
}
