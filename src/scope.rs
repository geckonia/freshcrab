//! Which OBS repo/arch counts, shared by observer and queues.
//! Devel validation judges in-scope cells by parity with the
//! previous version: already broken there does not block, newly
//! broken is a regression, broken with no previous evidence is
//! undetermined. Maintenance compares 1:1 across every arch, cell
//! and flavor of its specified repository, exact settled status
//! only. In scope: Factory repos and Leap 16 repos on x86_64 and
//! aarch64. Repository identity is project-aware (`standard` is
//! that project's own repo); maintenance matching is exact-shape
//! only, aliases earn no 1:1 credit. Widening patterns live here,
//! never per-consumer.
//!
//! Repo patterns are full matches; widening patterns are
//! searches. `OFF` is `disabled` only; `excluded` still counts.
//! Settled evidence is an allowlist (`published`, `unpublished`,
//! `building`, `publishing`); every other code is unsettled.
//! Broken/excluded cells are OBS-side no-evidence and `disabled`
//! is off: devel/review judges skip both under the duplicate
//! discipline (skipped duplicate beside a retained cell conflicts
//! Unknown; on the previous side it vanishes), the maintenance
//! judge skips neither and defers Pending, and hygiene keeps
//! `disabled` as an unsettled veto.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::LazyLock;

/// Factory repos: `openSUSE_Factory`, `openSUSE_Factory_<word>`,
/// `openSUSE_Tumbleweed`. Full match, ASCII only: repository
/// names carry no Unicode word characters, and the case fold
/// is the ASCII one.
static FACTORY_REPO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?i)\AopenSUSE_(?:Factory(?:_[A-Za-z0-9_]+)?|Tumbleweed)\z")
        .expect("literal Factory repo pattern")
});

/// Leap 16 repos: `16.<digits>`, with optional `openSUSE_Leap_` prefix.
/// Full match, ASCII only, like [`FACTORY_REPO`].
static LEAP16_REPO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?i)\A(?:openSUSE_Leap_)?16\.[0-9]+\z").expect("literal Leap 16 repo pattern")
});

/// Architectures that count by default.
const DEFAULT_ARCHES: &[&str] = &["x86_64", "aarch64"];

/// Build codes that mean a repo/arch is off: `disabled` only. An
/// `excluded` repo/arch still counts as judged, because exclusion
/// follows the spec the change may edit.
pub const OFF: &[&str] = &["disabled"];

/// One build cell's settled state for parity judging. A dirty cell
/// carries the previous build's statuses, so it is never settled
/// evidence for either version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellBuildState {
    Green,
    Broken,
    Building,
    Unknown,
}

/// The parity outcome for one candidate cell against the previous
/// version's same cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellParity {
    /// Green, or broken in both versions: does not block.
    Pass,
    /// Broken in the candidate, green in the previous version:
    /// our change broke it; determination required before filing.
    Regression,
    /// Broken in the candidate with no settled previous-version
    /// evidence: fail closed, never parity by assumption.
    Undetermined,
    Building,
    Unknown,
}

/// Judge one candidate cell by parity with the previous version.
pub fn cell_parity(candidate: CellBuildState, previous: Option<CellBuildState>) -> CellParity {
    match candidate {
        CellBuildState::Green => CellParity::Pass,
        CellBuildState::Broken => match previous {
            Some(CellBuildState::Broken) => CellParity::Pass,
            Some(CellBuildState::Green) => CellParity::Regression,
            _ => CellParity::Undetermined,
        },
        CellBuildState::Building => CellParity::Building,
        CellBuildState::Unknown => CellParity::Unknown,
    }
}

/// How completely a build judgement must compare candidate
/// against previous version. Two contexts, decided by the
/// filing kind at the shared layer, never by a call site
/// sampling repositories on its own:
///
/// * `Devel` — a devel-project update. Parity per cell over
///   the judged subset (Tumbleweed/Factory and Leap 16 arms,
///   x86_64 and aarch64): sampling repositories is a
///   validation economy here.
/// * `Maintenance` — a maintenance incident. A 100% 1:1
///   old/new comparison across every arch, cell and multibuild
///   flavor of the specified repository, zero regression,
///   exact same settled build status. No subset, no sampling,
///   and no parity-by-pre-existing-breakage beyond exact
///   settled-status equality: equality of unsettled cells is
///   no evidence. Every maintenance arm judges this way,
///   including the Gitea arm; a filing with no candidate or
///   baseline build matrix to compare defers undetermined
///   instead of filing on the gate stamp alone. An unknown
///   filing context judges as `Maintenance`: full comparison
///   is the fail-closed side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationContext {
    Devel,
    Maintenance,
}

impl ValidationContext {
    /// The context for a pending filing kind: `submit` is a
    /// devel update, every maintenance kind and anything
    /// unknown is full 1:1.
    pub fn for_filing_kind(kind: &str) -> Self {
        match kind {
            "submit" => ValidationContext::Devel,
            _ => ValidationContext::Maintenance,
        }
    }
}

/// Which judged arm a repository belongs to: the
/// Tumbleweed/Factory arm or the Leap 16 arm. One definition,
/// shared by every filter, key, judge and classify path: a
/// spelling list at a call site is how the arms drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryArm {
    Factory,
    Leap16,
}

/// The canonical identity of a repository name, or `None` when
/// the name is no judged repository. The same arm is spelled
/// differently by project shape: a home or branch project builds
/// against `openSUSE_Tumbleweed` and `openSUSE_Leap_16.0`, a
/// devel project against `openSUSE_Factory` and `16.0`,
/// `openSUSE:Factory` and `openSUSE:Tumbleweed` themselves
/// against `standard`, and an
/// `openSUSE:Leap:16.x` release project against its own
/// `standard`. All Factory spellings are one cell identity,
/// every Leap 16 spelling is one, and case folds. A suffixed
/// Factory repository (`openSUSE_Factory_ARM`) is its own
/// identity: it is a different repository from the Tumbleweed
/// arm, never merged into it. Project-aware: `standard` is a
/// judged arm only inside the project whose arm it is — a
/// Factory project (including `openSUSE:Factory:*`) or
/// `openSUSE:Tumbleweed` itself for Tumbleweed, a Leap 16
/// release project for Leap 16; in any other project it is
/// no judged repository and keeps its own
/// project-derived identity under [`repository_identity`],
/// never another arm's cell. This canonical identity is the
/// devel parity and classify model; maintenance 1:1
/// matching does not use it
/// ([`maintenance_repository_key`]).
pub fn canonical_repository(project: &str, repository: &str) -> Option<String> {
    let lower = repository.to_ascii_lowercase();
    if matches!(lower.as_str(), "opensuse_tumbleweed" | "opensuse_factory")
        || (lower == "standard" && standard_is_factory_arm(project))
    {
        return Some("opensuse_tumbleweed".to_string());
    }
    if lower == "standard"
        && let Some(minor) = leap16_release_project(project)
    {
        return Some(minor.to_string());
    }
    if FACTORY_REPO.is_match(repository) {
        // Only the suffixed Factory repositories reach here.
        return Some(lower);
    }
    if LEAP16_REPO.is_match(repository) {
        let minor = lower
            .strip_prefix("opensuse_leap_")
            .unwrap_or(lower.as_str());
        return Some(minor.to_string());
    }
    None
}

/// Which judged arm repository `repository` of project
/// `project` belongs to, or `None` when it is out of scope:
/// a Factory repository name, repo `standard` in an
/// `openSUSE:Factory` project (including `openSUSE:Factory:*`)
/// or in `openSUSE:Tumbleweed` itself, a Leap 16 repository
/// name, or repo `standard` in an
/// `openSUSE:Leap:16.x` release project. Project-aware,
/// because `standard` is an arm only inside the project whose
/// arm it is.
pub fn repository_arm(project: &str, repository: &str) -> Option<RepositoryArm> {
    if factory(project, repository) {
        Some(RepositoryArm::Factory)
    } else if is_leap16_repo(repository)
        || (repository.eq_ignore_ascii_case("standard")
            && leap16_release_project(project).is_some())
    {
        Some(RepositoryArm::Leap16)
    } else {
        None
    }
}

/// The Leap 16 version (`16.0`) when `project` is exactly that
/// release project (`openSUSE:Leap:16.0`), else `None`. A
/// subproject (`openSUSE:Leap:16.0:Update`) is a different
/// project with its own `standard` identity, never the
/// release arm by prefix.
fn leap16_release_project(project: &str) -> Option<&str> {
    let version = project.strip_prefix("openSUSE:Leap:")?;
    is_leap16_repo(version).then_some(version)
}

/// Whether repository `repository` of project `project` is in
/// the judged scope at all: either arm of [`repository_arm`].
pub fn repository_in_scope(project: &str, repository: &str) -> bool {
    repository_arm(project, repository).is_some()
}

/// The identity of a repository name for devel cell keying
/// and alias matching: the canonical identity when
/// the name is a judged repository (every spelling of one arm
/// is one identity, see [`canonical_repository`]); else, for
/// a project's `standard` repository, the project-derived
/// identity — the project name with `:` folded to `_`,
/// lowercased, which is exactly the specified-repository
/// spelling of that project ([`specified_repository`]); else
/// the lowercased name itself. So a release project's
/// `standard` (`openSUSE:Leap:15.6:Update`) and the candidate
/// branch project's specified repository
/// (`openSUSE_Leap_15.6_Update`) are one identity by
/// construction, generally for any release project, while a
/// home or devel project's `standard` keys as its own
/// project's repository, apart from the Tumbleweed arm, from
/// every specified Leap repository, and from every other
/// project's `standard`. A cell naming no project (written
/// before the project field existed) keys its `standard` as
/// `standard`: it earns no arm credit and matches no
/// specified repository. Maintenance 1:1 cells do not key
/// by this identity ([`maintenance_repository_key`]).
pub fn repository_identity(project: &str, repository: &str) -> String {
    if let Some(canonical) = canonical_repository(project, repository) {
        return canonical;
    }
    if repository.eq_ignore_ascii_case("standard") && !project.is_empty() {
        return specified_repository(project).to_ascii_lowercase();
    }
    repository.to_ascii_lowercase()
}

/// Every canonical spelling under which a candidate
/// repository can carry evidence for the landing cell
/// `project`/`repository`, in read order: the landing
/// repository itself, the Factory spellings, the Leap 16
/// spellings derived from the landing cell, `standard`,
/// and the specified repository of the project. The Leap
/// version comes from the landing cell's canonical
/// identity, never a hardcoded release: a Leap 16.1
/// release project's `standard` derives `16.1` beside
/// `openSUSE_Leap_16.1`, a devel `16.2` repository derives
/// the same pair for 16.2, and a landing cell with no Leap
/// 16 identity derives no Leap spelling at all. One
/// enumeration at the shared layer, so the spellings a
/// caller requests cannot drift from the identities
/// [`repository_identity`] binds. Duplicates are removed,
/// first occurrence kept; which spellings actually bind
/// to the landing cell is the caller's judgement.
pub fn candidate_repository_spellings(project: &str, repository: &str) -> Vec<String> {
    let mut spellings: Vec<String> = vec![
        repository.to_string(),
        "openSUSE_Factory".to_string(),
        "openSUSE_Tumbleweed".to_string(),
    ];
    if let Some(version) =
        canonical_repository(project, repository).filter(|identity| is_leap16_repo(identity))
    {
        spellings.push(version.clone());
        spellings.push(format!("openSUSE_Leap_{version}"));
    }
    spellings.push("standard".to_string());
    spellings.push(specified_repository(project));
    let mut seen: Vec<String> = Vec::new();
    spellings.retain(|spelling| {
        if seen.contains(spelling) {
            false
        } else {
            seen.push(spelling.clone());
            true
        }
    });
    spellings
}

/// The specified repository name for a release project: the
/// project name with `:` folded to `_`
/// (`openSUSE:Leap:15.6:Update` builds its maintenance
/// candidate in `openSUSE_Leap_15.6_Update`, while the release
/// project itself builds in `standard`). One derivation,
/// shared by the submitter's judge context and the worker
/// route that creates the repository in the candidate
/// project.
pub fn specified_repository(release_project: &str) -> String {
    release_project.replace(':', "_")
}

/// Which side of a maintenance 1:1 comparison a cell is on.
/// The sides have different production repository shapes, so
/// maintenance matching is side-aware: one exact shape per
/// side, never an alias spelling of either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceSide {
    Candidate,
    Previous,
}

/// The maintenance 1:1 key of repository `repository` of
/// project `project`, or `None` when the cell earns no
/// credit. With a specified repository, the candidate side
/// counts only the exact specified name — the repository
/// whose definition is verified at filing time against the
/// release project's `standard` — and the previous side
/// counts only `standard` in the release project whose
/// [`specified_repository`] equals the specified name, the
/// reference definition itself. Every alias spelling earns
/// nothing on either side: the bare Leap spelling (`16.0`
/// for `openSUSE_Leap_16.0`), a case variant, the
/// Factory/Tumbleweed cross-spelling, the exact specified
/// name inside the release project (a different repository
/// from its `standard`), and a candidate `standard` in any
/// project, the release project and a project whose name
/// folds to the specified spelling included. Their
/// definitions were never verified, so counting them would
/// build the 1:1 set on unverified evidence. Canonical
/// alias identity ([`repository_identity`]) stays the devel
/// parity and classify model, where no exact-definition
/// contract applies. With no specified repository, every
/// repository compares by its exact name, except the
/// previous side's `standard`, which keys as its project's
/// specified spelling so the production pair (candidate
/// specified name, release `standard`) is one cell and an
/// alias keys apart from both.
pub fn maintenance_repository_key(
    side: MaintenanceSide,
    project: &str,
    repository: &str,
    specified: Option<&str>,
) -> Option<String> {
    match specified {
        Some(specified) => match side {
            MaintenanceSide::Candidate if repository == specified => Some(specified.to_string()),
            MaintenanceSide::Previous
                if repository == "standard" && specified_repository(project) == specified =>
            {
                Some(specified.to_string())
            }
            _ => None,
        },
        None => Some(match side {
            MaintenanceSide::Previous if repository == "standard" && !project.is_empty() => {
                specified_repository(project)
            }
            _ => repository.to_string(),
        }),
    }
}

/// The identity a candidate cell shares with the previous
/// version's cell in the devel parity and classify judges:
/// the project-aware repository identity of
/// the cell's own project, arch and multibuild
/// flavor suffix, so every spelling of one arm keys the same
/// cell and a flavor never keys as the main package. An
/// out-of-scope name keys by its lowercased spelling: it never
/// earns credit, and two cells spelled alike still collide as
/// duplicates. Maintenance 1:1 cells key by
/// [`maintenance_repository_key`] instead.
pub fn cell_key(
    project: &str,
    repository: &str,
    arch: &str,
    flavor: &str,
) -> (String, String, String) {
    (
        repository_identity(project, repository),
        arch.to_string(),
        flavor.to_string(),
    )
}

/// The multibuild flavor identity of a build status for
/// `package`: `Some("")` for the main package, `Some(":flavor")`
/// for a flavor status (`package:flavor`), `None` for any other
/// package's status. The dotted branch package's flavor
/// (`foo.<repository>:flavor` against `foo.<repository>`) is
/// the same `:flavor` identity as the plain package's
/// (`foo:flavor` against `foo`), so candidate and baseline
/// flavors key alike.
pub fn flavor_suffix<'a>(status_package: &'a str, package: &str) -> Option<&'a str> {
    if package.is_empty() {
        return None;
    }
    if status_package == package {
        return Some("");
    }
    let suffix = status_package.strip_prefix(package)?;
    if suffix.starts_with(':') && suffix.len() > 1 {
        Some(suffix)
    } else {
        None
    }
}

/// Whether a repository code proves the repository state is
/// known for build-status purposes: `published`,
/// `unpublished`, `building` or `publishing`. The repository
/// code is aggregate scheduler activity — in a busy devel
/// project it reads `building` while unrelated packages are
/// scheduled, and `publishing` while binaries publish — so
/// it does not stale a non-dirty terminal package status;
/// the cell dirty flag is the stale marker. An allowlist,
/// like the settled package codes: `unknown` is a repository
/// the scheduler has not seen (its package states are not
/// yet updated), and `locked`, `disabled`, `broken`,
/// `excluded`, pending, empty and unrecognized codes prove
/// nothing about the package statuses they carry. Every
/// settle judge reads this one vocabulary.
pub fn repository_is_settled_evidence(code: &str) -> bool {
    matches!(
        code,
        "published" | "unpublished" | "building" | "publishing"
    )
}

/// Whether one build cell is settled evidence: not dirty, the
/// repository code is settled evidence
/// ([`repository_is_settled_evidence`]), and the package code
/// is a settled build status (`succeeded`, `failed`,
/// `unresolvable`, `broken`, `excluded`, `disabled`). Dirty
/// cells, pending package codes (geectl's waiting set:
/// blocked, scheduled, scheduling, dispatching, building,
/// signing, finished), `locked`, `unknown`, any unrecognized
/// package code, and a repository outside the settled
/// allowlist are unsettled: equality of two unsettled cells
/// is no evidence, never a 1:1 match. A `building` or
/// `publishing` repository is settled: that code is aggregate
/// activity from other packages, and a non-dirty terminal
/// package status is final for this package.
pub fn cell_is_settled_evidence(repository_code: &str, package_code: &str, dirty: bool) -> bool {
    !dirty
        && repository_is_settled_evidence(repository_code)
        && matches!(
            package_code,
            "succeeded" | "failed" | "unresolvable" | "broken" | "excluded" | "disabled"
        )
}

/// Whether repo `repo` of project `project` is a Tumbleweed/Factory
/// repository: a Factory repo name, or repo `standard` in an
/// `openSUSE:Factory` project (including `openSUSE:Factory:*`)
/// or in `openSUSE:Tumbleweed` itself.
pub fn factory(project: &str, repo: &str) -> bool {
    FACTORY_REPO.is_match(repo)
        || (repo.eq_ignore_ascii_case("standard") && standard_is_factory_arm(project))
}

/// Whether `project` is `openSUSE:Factory` or a project under
/// it.
fn is_factory_project(project: &str) -> bool {
    project == "openSUSE:Factory" || project.starts_with("openSUSE:Factory:")
}

/// Whether a project's `standard` repository is the
/// Tumbleweed/Factory arm: a Factory project (including
/// `openSUSE:Factory:*`) or `openSUSE:Tumbleweed` itself,
/// whose `standard` is that distribution's repository. One
/// definition for the arm filter, the canonical identity,
/// cell keys and classify credit, so the spellings cannot
/// drift apart. A home, devel or Tumbleweed-subproject
/// `standard` is that project's own repository, never this
/// arm.
fn standard_is_factory_arm(project: &str) -> bool {
    is_factory_project(project) || project == "openSUSE:Tumbleweed"
}

/// Whether repo `repo` is a Leap 16 repository.
pub fn is_leap16_repo(repo: &str) -> bool {
    LEAP16_REPO.is_match(repo)
}

/// Whether arch `arch` counts by default: x86_64 or aarch64.
pub fn is_default_arch(arch: &str) -> bool {
    DEFAULT_ARCHES.contains(&arch)
}

/// Whether build code `code` means the repo/arch is off: `disabled`
/// only. `excluded` still counts as judged.
pub fn is_off(code: &str) -> bool {
    OFF.contains(&code)
}

/// Whether a repository cell state carries no build evidence
/// in the judges that skip it: a `broken` repository (e.g.
/// unresolvable preinstalls in the repository itself) or an
/// `excluded` one is OBS-side state, not the package's build.
/// The devel bounded-wait judge and the review classify skip
/// such cells under the shared duplicate discipline
/// ([`cell_carries_no_evidence`], [`dedupe_duplicate_cells`])
/// on the candidate side: alone they vanish — neither green
/// credit nor a failure, and a devel matrix whose only cells
/// are skipped (or disabled-off) reads NoAnswer — beside a
/// retained cell of the same identity they conflict
/// Unknown; on the previous side they vanish beside
/// retained evidence too. The hygiene
/// sweep skips them for its long-broken listing, where a
/// healthy cell in the same repository still judges alone
/// and a repository with only such cells stays unproven.
/// The maintenance 1:1 judge never skips: it does not call
/// this, and a broken, excluded or disabled repository cell
/// is unsettled evidence there that defers Pending. This
/// skip vocabulary is distinct from settled evidence
/// ([`repository_is_settled_evidence`]): a repository that is
/// neither skipped/off nor settled (unknown, locked,
/// pending, unrecognized) defers the devel and
/// maintenance judges Pending and reads unknown in review;
/// it does not vanish.
pub fn repository_carries_no_evidence(code: &str) -> bool {
    matches!(code, "broken" | "excluded")
}

/// Whether one devel/review build cell is skipped evidence:
/// an off (`disabled`) or no-evidence (`broken`/`excluded`)
/// repository cell, whatever package code it carries, or an
/// `excluded`/`disabled`/`locked` package status in any
/// repository. The one skip vocabulary the bounded-wait
/// judge and the review classify share, fed to the one
/// duplicate discipline ([`dedupe_duplicate_cells`]) on the
/// candidate side: a skipped cell alone vanishes, a skipped
/// duplicate beside a retained cell of the same identity is
/// contradictory evidence and conflicts Unknown; on the
/// previous side a skipped duplicate vanishes. The
/// maintenance 1:1
/// judge never skips a cell, and the hygiene sweep reads
/// its own vocabulary for its listing purpose; neither
/// calls this.
pub fn cell_carries_no_evidence(repository_code: &str, package_code: &str) -> bool {
    is_off(repository_code)
        || repository_carries_no_evidence(repository_code)
        || matches!(package_code, "excluded" | "disabled" | "locked")
}

/// How two retained evidence cells of one identity relate
/// under the shared duplicate discipline
/// ([`dedupe_duplicate_cells`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateRelation {
    /// Identical duplicates: one cell.
    Equivalent,
    /// Two in-flight building codes: one building cell,
    /// canonicalized so whichever code came first never
    /// decides a queued-stuck or blocked-upstream reading.
    BuildingSynonyms,
    /// Conflicting duplicates: contradictory evidence reads
    /// as one canonical Unknown cell, never a coin flip —
    /// a green duplicate must not earn credit beside a
    /// broken, unknown or skipped one.
    Conflict,
}

/// Collapse duplicate candidate cells by identity under
/// the one discipline the devel bounded-wait judge and the
/// review classify share, so the same candidate matrix
/// cannot read settled in one and Unknown in the other
/// (previous-side skipped duplicates vanish before any
/// dedupe, in both judges):
///
/// * a skipped cell ([`cell_carries_no_evidence`], named by
///   `skipped`) alone vanishes;
/// * a skipped duplicate beside a retained cell of the same
///   identity, in either order, conflicts: `conflict`
///   canonicalizes the retained cell to Unknown;
/// * identical retained duplicates are one cell, building
///   synonyms canonicalize through `canonicalize_building`,
///   and conflicting retained duplicates conflict the same
///   way ([`DuplicateRelation`], judged by `relation`).
///
/// A third duplicate never flips a conflicted cell back:
/// the canonical Unknown cell conflicts with any later
/// evidence cell and with any later skipped duplicate.
pub fn dedupe_duplicate_cells<T, K, Key, Skipped, Relation, Canonicalize, Conflict>(
    cells: Vec<T>,
    key: Key,
    skipped: Skipped,
    relation: Relation,
    canonicalize_building: Canonicalize,
    conflict: Conflict,
) -> Vec<T>
where
    K: Eq + Hash,
    Key: Fn(&T) -> K,
    Skipped: Fn(&T) -> bool,
    Relation: Fn(&T, &T) -> DuplicateRelation,
    Canonicalize: Fn(&mut T),
    Conflict: Fn(&mut T),
{
    let mut deduped: Vec<T> = Vec::new();
    let mut index: HashMap<K, usize> = HashMap::new();
    // Identities a skipped cell named with no retained cell
    // yet: the skipped cell vanishes alone, but a retained
    // cell of the same identity arriving later conflicts
    // with it instead of standing on the surviving half.
    let mut skipped_keys: HashSet<K> = HashSet::new();
    for cell in cells {
        let key = key(&cell);
        if skipped(&cell) {
            match index.get(&key) {
                Some(&at) => conflict(&mut deduped[at]),
                None => {
                    skipped_keys.insert(key);
                }
            }
            continue;
        }
        match index.get(&key) {
            None => {
                let conflicted = skipped_keys.contains(&key);
                index.insert(key, deduped.len());
                deduped.push(cell);
                if conflicted {
                    conflict(deduped.last_mut().expect("cell just pushed"));
                }
            }
            Some(&at) => match relation(&deduped[at], &cell) {
                DuplicateRelation::Equivalent => {}
                DuplicateRelation::BuildingSynonyms => {
                    canonicalize_building(&mut deduped[at]);
                }
                DuplicateRelation::Conflict => conflict(&mut deduped[at]),
            },
        }
    }
    deduped
}

/// Whether repo/arch of a build in `project` counts under the default
/// scope: a Tumbleweed/Factory or Leap 16 repo on x86_64 or aarch64.
/// See [`Scope::judged`] for the widened form.
#[cfg(test)]
pub fn judged(project: &str, repo: &str, arch: &str) -> bool {
    Scope::default().judged(project, repo, arch)
}

/// The OBS scope: which repo/arch counts, with optional widening.
///
/// The default scope is the literal Factory/Leap scope: Factory repos
/// and Leap 16 repos on x86_64 and aarch64. Widening adds optional
/// extra repo/arch patterns, matched by search (not full match), in
/// this one place.
#[derive(Debug, Clone)]
pub struct Scope {
    /// Whether the Leap 16 arm counts. True by default; false disables
    /// it while the Factory arm and any widening still apply.
    leap: bool,
    /// Optional extra repo pattern, matched by search.
    extra_repos: Option<Regex>,
    /// Optional extra arch pattern, matched by search.
    extra_arches: Option<Regex>,
}

impl Default for Scope {
    /// The default scope: Leap on, no widening.
    fn default() -> Self {
        Self {
            leap: true,
            extra_repos: None,
            extra_arches: None,
        }
    }
}

impl Scope {
    /// The default scope: Leap on, no widening.
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether the Leap 16 arm counts.
    #[cfg(test)]
    pub fn with_leap(mut self, leap: bool) -> Self {
        self.leap = leap;
        self
    }

    /// Add an extra repo pattern, matched by search against the repo
    /// name. Fails on an invalid pattern.
    #[cfg(test)]
    pub fn with_extra_repos(mut self, pattern: &str) -> Result<Self, regex::Error> {
        self.extra_repos = Some(Regex::new(pattern)?);
        Ok(self)
    }

    /// Add an extra arch pattern, matched by search against the arch
    /// name. Fails on an invalid pattern.
    #[cfg(test)]
    pub fn with_extra_arches(mut self, pattern: &str) -> Result<Self, regex::Error> {
        self.extra_arches = Some(Regex::new(pattern)?);
        Ok(self)
    }

    /// Whether repo/arch of a build in `project` counts: a Tumbleweed
    /// or (with Leap on) Leap 16 repo (a Leap 16 release
    /// project's `standard` included), or one the extra repo pattern
    /// matches, on x86_64, aarch64 or an arch the extra arch pattern
    /// matches.
    pub fn judged(&self, project: &str, repo: &str, arch: &str) -> bool {
        let wanted = match repository_arm(project, repo) {
            Some(RepositoryArm::Factory) => true,
            Some(RepositoryArm::Leap16) => self.leap,
            None => false,
        } || self
            .extra_repos
            .as_ref()
            .is_some_and(|repos| repos.is_match(repo));
        wanted
            && (is_default_arch(arch)
                || self
                    .extra_arches
                    .as_ref()
                    .is_some_and(|arches| arches.is_match(arch)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_repo_names() {
        assert!(factory("openSUSE:Factory", "openSUSE_Factory"));
        assert!(factory("openSUSE:Factory", "openSUSE_Factory_ARM"));
        assert!(factory("openSUSE:Factory", "openSUSE_Tumbleweed"));
    }

    #[test]
    fn factory_repo_name_negatives() {
        // Trailing underscore with no word after it, a hyphenated
        // suffix, and Slowroll are not Factory repos.
        assert!(!factory("openSUSE:Factory", "openSUSE_Factory_"));
        assert!(!factory("openSUSE:Factory", "openSUSE_Factory_ARM-extra"));
        assert!(!factory("openSUSE:Factory", "openSUSE_FactoryX"));
        assert!(!factory("openSUSE:Slowroll", "openSUSE_Slowroll"));
        // Repository names are ASCII: a Unicode word character
        // in the suffix, or a Unicode case fold of the literal
        // name, is no Factory repository.
        assert!(!factory("openSUSE:Factory", "openSUSE_Factory_\u{c4}RM"));
        assert!(!factory("openSUSE:Factory", "openSU\u{17f}E_Factory"));
    }

    #[test]
    fn standard_repo_counts_in_factory_and_tumbleweed_projects() {
        assert!(factory("openSUSE:Factory", "standard"));
        assert!(factory("openSUSE:Factory:Staging:A", "standard"));
        assert!(factory("openSUSE:Factory:ARM", "standard"));
        assert!(factory("openSUSE:Tumbleweed", "standard"));
    }

    #[test]
    fn standard_repo_does_not_count_in_other_projects() {
        assert!(!factory("openSUSE:Leap:16.0", "standard"));
        assert!(!factory("home:foo", "standard"));
        // No colon: not `openSUSE:Factory` and not under it.
        assert!(!factory("openSUSE:FactoryX", "standard"));
    }

    #[test]
    fn leap16_repo_names() {
        assert!(is_leap16_repo("16.0"));
        assert!(is_leap16_repo("16.1"));
        assert!(is_leap16_repo("openSUSE_Leap_16.0"));
        assert!(is_leap16_repo("openSUSE_Leap_16.10"));
    }

    #[test]
    fn leap16_repo_name_negatives() {
        assert!(!is_leap16_repo("15.6"));
        assert!(!is_leap16_repo("openSUSE_Leap_15.6"));
        assert!(!is_leap16_repo("16"));
        assert!(!is_leap16_repo("16.0.1"));
        assert!(!is_leap16_repo("openSUSE_Leap_16"));
        assert!(!is_leap16_repo("openSUSE_Slowroll"));
        // A Unicode digit is no Leap minor version.
        assert!(!is_leap16_repo("16.\u{661}"));
        assert!(!is_leap16_repo("openSUSE_Leap_16.\u{661}"));
    }

    #[test]
    fn default_arches() {
        assert!(is_default_arch("x86_64"));
        assert!(is_default_arch("aarch64"));
        assert!(!is_default_arch("ppc64le"));
        assert!(!is_default_arch("s390x"));
        assert!(!is_default_arch("riscv64"));
    }

    #[test]
    fn judged_default_scope() {
        assert!(judged("openSUSE:Factory", "openSUSE_Tumbleweed", "x86_64"));
        assert!(judged("openSUSE:Factory", "openSUSE_Factory", "aarch64"));
        assert!(judged("home:alice", "openSUSE_Leap_16.0", "x86_64"));
        assert!(judged("openSUSE:Leap:16.0", "standard", "x86_64"));
        assert!(judged("openSUSE:Factory", "standard", "aarch64"));
        // A home or devel standard is no judged arm.
        assert!(!judged("home:alice", "standard", "x86_64"));
        assert!(!judged("devel:foo", "standard", "x86_64"));
        // Right repo, wrong arch; right arch, wrong repo.
        assert!(!judged(
            "openSUSE:Factory",
            "openSUSE_Tumbleweed",
            "ppc64le"
        ));
        assert!(!judged("openSUSE:Factory", "openSUSE_Slowroll", "x86_64"));
    }

    #[test]
    fn leap_false_disables_the_leap_arm_only() {
        let scope = Scope::new().with_leap(false);
        assert!(!scope.judged("home:alice", "openSUSE_Leap_16.0", "x86_64"));
        assert!(!scope.judged("openSUSE:Leap:16.0", "standard", "x86_64"));
        assert!(!scope.judged("devel:foo", "16.0", "x86_64"));
        assert!(scope.judged("openSUSE:Factory", "openSUSE_Tumbleweed", "x86_64"));
    }

    #[test]
    fn widening_extra_repos_match_by_search() {
        let scope = Scope::new()
            .with_leap(false)
            .with_extra_repos("Slowroll")
            .unwrap();
        assert!(scope.judged("openSUSE:Slowroll", "openSUSE_Slowroll", "x86_64"));
        // Search, not full match: a substring pattern counts.
        let scope = Scope::new()
            .with_leap(false)
            .with_extra_repos("15")
            .unwrap();
        assert!(scope.judged("home:alice", "openSUSE_Leap_15.6", "x86_64"));
        assert!(!scope.judged("home:alice", "openSUSE_Leap_16.0", "x86_64"));
    }

    #[test]
    fn widening_extra_arches_match_by_search() {
        let scope = Scope::new().with_extra_arches("ppc64").unwrap();
        assert!(scope.judged("openSUSE:Factory", "openSUSE_Tumbleweed", "ppc64le"));
        assert!(!scope.judged("openSUSE:Factory", "openSUSE_Tumbleweed", "s390x"));
        // Search, not full match: a substring pattern counts.
        let scope = Scope::new().with_extra_arches("riscv").unwrap();
        assert!(scope.judged("openSUSE:Factory", "openSUSE_Tumbleweed", "riscv64"));
    }

    #[test]
    fn widening_invalid_pattern_is_an_error() {
        assert!(Scope::new().with_extra_repos("[").is_err());
        assert!(Scope::new().with_extra_arches("(").is_err());
    }

    #[test]
    fn parity_broken_before_moves_broken_new_determines() {
        use CellBuildState::*;
        assert_eq!(cell_parity(Broken, Some(Broken)), CellParity::Pass);
        assert_eq!(cell_parity(Broken, Some(Green)), CellParity::Regression);
        assert_eq!(cell_parity(Broken, None), CellParity::Undetermined);
        assert_eq!(
            cell_parity(Broken, Some(Building)),
            CellParity::Undetermined
        );
        assert_eq!(cell_parity(Broken, Some(Unknown)), CellParity::Undetermined);
        assert_eq!(cell_parity(Green, Some(Broken)), CellParity::Pass);
        assert_eq!(cell_parity(Building, Some(Green)), CellParity::Building);
        assert_eq!(
            cell_key("home:alice", "openSUSE_Leap_16.0", "x86_64", ""),
            cell_key("devel:foo", "16.0", "x86_64", "")
        );
    }

    #[test]
    fn canonical_repository_unifies_arm_spellings() {
        for spelling in [
            "openSUSE_Tumbleweed",
            "openSUSE_Factory",
            "opensuse_tumbleweed",
            "OPENSUSE_FACTORY",
        ] {
            assert_eq!(
                canonical_repository("home:alice", spelling).as_deref(),
                Some("opensuse_tumbleweed"),
                "{spelling}"
            );
        }
        // standard in a Factory project is the Tumbleweed
        // arm; in a home or devel project it has no canonical
        // identity.
        assert_eq!(
            canonical_repository("openSUSE:Factory", "standard").as_deref(),
            Some("opensuse_tumbleweed")
        );
        assert_eq!(
            canonical_repository("openSUSE:Factory:Staging:A", "standard").as_deref(),
            Some("opensuse_tumbleweed")
        );
        assert_eq!(canonical_repository("home:alice", "standard"), None);
        assert_eq!(canonical_repository("devel:foo", "standard"), None);
        // standard in openSUSE:Tumbleweed itself is the
        // Tumbleweed arm, one identity with every Factory
        // spelling; a subproject's standard is its own.
        assert_eq!(
            canonical_repository("openSUSE:Tumbleweed", "standard").as_deref(),
            Some("opensuse_tumbleweed")
        );
        assert_eq!(
            canonical_repository("openSUSE:Tumbleweed:Staging", "standard"),
            None
        );
        for spelling in ["16.0", "openSUSE_Leap_16.0", "OPENSUSE_LEAP_16.0"] {
            assert_eq!(
                canonical_repository("devel:foo", spelling).as_deref(),
                Some("16.0"),
                "{spelling}"
            );
        }
        assert_eq!(
            canonical_repository("devel:foo", "openSUSE_Leap_16.1").as_deref(),
            Some("16.1")
        );
        // A suffixed Factory repository is its own identity.
        assert_eq!(
            canonical_repository("devel:foo", "openSUSE_Factory_ARM").as_deref(),
            Some("opensuse_factory_arm")
        );
        // Out of scope names have no canonical identity: staging
        // repositories, Leap 15, Slowroll.
        for spelling in [
            "openSUSE_Tumbleweed_staging",
            "openSUSE_Leap_16.0_staging",
            "openSUSE_Leap_15.6",
            "15.6",
            "openSUSE_Slowroll",
            "SLE_15_SP6",
        ] {
            assert_eq!(
                canonical_repository("home:alice", spelling),
                None,
                "{spelling}"
            );
        }
        // Every spelling of one arm keys the same cell.
        assert_eq!(
            cell_key("home:alice", "openSUSE_Tumbleweed", "x86_64", ""),
            cell_key("devel:foo", "openSUSE_Factory", "x86_64", "")
        );
        assert_eq!(
            cell_key("openSUSE:Factory", "standard", "aarch64", ""),
            cell_key("home:alice", "openSUSE_Tumbleweed", "aarch64", "")
        );
        // A home project's standard keys apart from Tumbleweed.
        assert_ne!(
            cell_key("home:alice", "standard", "aarch64", ""),
            cell_key("home:alice", "openSUSE_Tumbleweed", "aarch64", "")
        );
        assert_ne!(
            cell_key("devel:foo", "openSUSE_Factory_ARM", "aarch64", ""),
            cell_key("home:alice", "openSUSE_Tumbleweed", "aarch64", "")
        );
        // standard in openSUSE:Tumbleweed keys as the
        // Tumbleweed cell and matches the Tumbleweed
        // repository, like standard in a Factory project.
        assert_eq!(
            cell_key("openSUSE:Tumbleweed", "standard", "x86_64", ""),
            cell_key("home:alice", "openSUSE_Tumbleweed", "x86_64", "")
        );
        assert_eq!(
            repository_identity("openSUSE:Tumbleweed", "standard"),
            repository_identity("openSUSE:Tumbleweed", "openSUSE_Tumbleweed")
        );
    }

    #[test]
    fn repository_arm_is_project_aware_for_standard() {
        assert_eq!(
            repository_arm("devel:foo", "openSUSE_Factory"),
            Some(RepositoryArm::Factory)
        );
        assert_eq!(
            repository_arm("home:alice", "openSUSE_Tumbleweed"),
            Some(RepositoryArm::Factory)
        );
        assert_eq!(
            repository_arm("openSUSE:Factory", "standard"),
            Some(RepositoryArm::Factory)
        );
        assert_eq!(repository_arm("home:alice", "standard"), None);
        assert_eq!(
            repository_arm("devel:foo", "16.0"),
            Some(RepositoryArm::Leap16)
        );
        assert_eq!(
            repository_arm("home:alice", "openSUSE_Leap_16.1"),
            Some(RepositoryArm::Leap16)
        );
        assert_eq!(repository_arm("devel:foo", "openSUSE_Leap_15.6"), None);
        assert!(repository_in_scope("devel:foo", "16.1"));
        assert!(!repository_in_scope(
            "devel:foo",
            "openSUSE_Tumbleweed_staging"
        ));
    }

    #[test]
    fn off_is_disabled_only() {
        assert_eq!(OFF, &["disabled"]);
        assert!(is_off("disabled"));
        // Excluded still counts as judged: exclusion follows the spec
        // the change may edit.
        assert!(!is_off("excluded"));
        assert!(!is_off("succeeded"));
        assert!(!is_off(""));
    }

    #[test]
    fn flavor_suffix_names_main_and_flavors_only() {
        assert_eq!(flavor_suffix("foo", "foo"), Some(""));
        assert_eq!(flavor_suffix("foo:flavor", "foo"), Some(":flavor"));
        // The dotted branch package's flavor is the same
        // identity as the plain package's.
        assert_eq!(
            flavor_suffix(
                "foo.openSUSE_Leap_15.6_Update:flavor",
                "foo.openSUSE_Leap_15.6_Update"
            ),
            flavor_suffix("foo:flavor", "foo")
        );
        for status in ["bar", "bar:flavor", "foo2:flavor", "foo:", "foo-flavor", ""] {
            assert_eq!(flavor_suffix(status, "foo"), None, "{status}");
        }
        assert_eq!(flavor_suffix("foo", ""), None);
        // A flavor keys apart from the main package.
        assert_ne!(
            cell_key("devel:foo", "16.0", "x86_64", ":flavor"),
            cell_key("home:alice", "openSUSE_Leap_16.0", "x86_64", "")
        );
        assert_eq!(
            cell_key("devel:foo", "16.0", "x86_64", ":flavor"),
            cell_key("home:alice", "openSUSE_Leap_16.0", "x86_64", ":flavor")
        );
    }

    #[test]
    fn repository_identity_unifies_every_spelling_of_the_specified() {
        // Canonical alias identity, the devel parity and
        // classify model. Maintenance 1:1 matching does not
        // use it: see maintenance_repository_key.
        assert_eq!(
            repository_identity("devel:foo", "16.0"),
            repository_identity("devel:foo", "openSUSE_Leap_16.0")
        );
        assert_eq!(
            repository_identity("home:alice", "openSUSE_Leap_16.0"),
            repository_identity("home:alice", "16.0")
        );
        assert_eq!(
            repository_identity("home:alice", "opensuse_leap_15.6_update"),
            repository_identity("home:alice", "openSUSE_Leap_15.6_Update")
        );
        assert_ne!(
            repository_identity("devel:foo", "16.1"),
            repository_identity("devel:foo", "openSUSE_Leap_16.0")
        );
        assert_ne!(
            repository_identity("home:alice", "15.6"),
            repository_identity("home:alice", "openSUSE_Leap_15.6_Update")
        );
        assert_ne!(
            repository_identity("home:alice", "openSUSE_Leap_16.0_staging"),
            repository_identity("home:alice", "openSUSE_Leap_16.0")
        );
        // standard is the Tumbleweed identity in a Factory
        // project and in openSUSE:Tumbleweed itself, never in
        // a home project.
        assert_eq!(
            repository_identity("openSUSE:Factory", "standard"),
            repository_identity("openSUSE:Factory", "openSUSE_Tumbleweed")
        );
        assert_eq!(
            repository_identity("openSUSE:Tumbleweed", "standard"),
            repository_identity("openSUSE:Tumbleweed", "openSUSE_Tumbleweed")
        );
        assert_ne!(
            repository_identity("home:alice", "standard"),
            repository_identity("home:alice", "openSUSE_Tumbleweed")
        );
        assert_eq!(
            repository_identity("home:alice", "standard"),
            repository_identity("home:alice", "standard")
        );
    }

    #[test]
    fn standard_identity_is_project_aware() {
        // A release project's `standard` is that project's
        // specified repository: the identity derives from the
        // project name generally, not from a spelling list.
        assert_eq!(
            repository_identity("openSUSE:Leap:16.0", "standard"),
            repository_identity("openSUSE:Leap:16.0", "openSUSE_Leap_16.0")
        );
        assert_eq!(
            repository_identity("openSUSE:Leap:15.6:Update", "standard"),
            repository_identity("openSUSE:Leap:15.6:Update", "openSUSE_Leap_15.6_Update")
        );
        assert_eq!(
            repository_identity("openSUSE:Leap:16.1", "standard"),
            repository_identity("openSUSE:Leap:16.1", "openSUSE_Leap_16.1")
        );
        assert_ne!(
            repository_identity("openSUSE:Leap:15.6", "standard"),
            repository_identity("openSUSE:Leap:15.6", "openSUSE_Leap_15.6_Update")
        );
        // The Leap 16 release standard is the Leap 16 arm, one
        // cell with every candidate spelling of it.
        assert_eq!(
            repository_arm("openSUSE:Leap:16.0", "standard"),
            Some(RepositoryArm::Leap16)
        );
        assert!(repository_in_scope("openSUSE:Leap:16.0", "standard"));
        assert_eq!(
            cell_key("openSUSE:Leap:16.0", "standard", "x86_64", ""),
            cell_key("home:alice", "openSUSE_Leap_16.0", "x86_64", "")
        );
        assert_eq!(
            cell_key("openSUSE:Leap:15.6:Update", "standard", "x86_64", ""),
            cell_key("home:alice", "openSUSE_Leap_15.6_Update", "x86_64", "")
        );
        // A home or devel project's `standard` is its own
        // repository: never the Tumbleweed cell, never a
        // specified Leap repository, and two such projects'
        // standard cells never key alike.
        assert_ne!(
            repository_identity("home:alice", "standard"),
            repository_identity("home:alice", "openSUSE_Leap_16.0")
        );
        assert_ne!(
            repository_identity("devel:foo", "standard"),
            repository_identity("devel:foo", "openSUSE_Tumbleweed")
        );
        assert_eq!(repository_arm("devel:foo", "standard"), None);
        assert_ne!(
            cell_key("home:alice", "standard", "x86_64", ""),
            cell_key("devel:foo", "standard", "x86_64", "")
        );
        // Factory and Tumbleweed standard stay the Tumbleweed
        // arm.
        assert_eq!(
            repository_identity("openSUSE:Factory", "standard"),
            repository_identity("openSUSE:Factory", "openSUSE_Tumbleweed")
        );
        assert_eq!(
            specified_repository("openSUSE:Leap:15.6:Update"),
            "openSUSE_Leap_15.6_Update"
        );
        assert_eq!(
            specified_repository("openSUSE:Leap:16.0"),
            "openSUSE_Leap_16.0"
        );
        // Candidate spellings derive the Leap version from
        // the landing cell: every 16.x release derives its
        // own bare and prefixed pair, never a hardcoded
        // 16.0, and a non-Leap landing derives no Leap
        // spelling.
        assert_eq!(
            candidate_repository_spellings("openSUSE:Leap:16.1", "standard"),
            [
                "standard",
                "openSUSE_Factory",
                "openSUSE_Tumbleweed",
                "16.1",
                "openSUSE_Leap_16.1",
            ]
        );
        assert_eq!(
            candidate_repository_spellings("devel:foo", "16.2"),
            [
                "16.2",
                "openSUSE_Factory",
                "openSUSE_Tumbleweed",
                "openSUSE_Leap_16.2",
                "standard",
                "devel_foo",
            ]
        );
        assert_eq!(
            candidate_repository_spellings("devel:foo", "openSUSE_Tumbleweed"),
            [
                "openSUSE_Tumbleweed",
                "openSUSE_Factory",
                "standard",
                "devel_foo",
            ]
        );
        assert_eq!(
            candidate_repository_spellings("openSUSE:Leap:15.6:Update", "standard"),
            [
                "standard",
                "openSUSE_Factory",
                "openSUSE_Tumbleweed",
                "openSUSE_Leap_15.6_Update",
            ]
        );
    }

    #[test]
    fn maintenance_repository_key_is_exact_shape_per_side() {
        use MaintenanceSide::{Candidate, Previous};
        let specified = Some("openSUSE_Leap_16.0");
        // Candidate: the exact specified name only.
        assert_eq!(
            maintenance_repository_key(
                Candidate,
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                specified
            )
            .as_deref(),
            specified
        );
        for alias in ["16.0", "OPENSUSE_LEAP_16.0", "standard"] {
            assert_eq!(
                maintenance_repository_key(Candidate, "home:alice:branches:foo", alias, specified),
                None,
                "candidate {alias}"
            );
        }
        // Previous: `standard` in the release project only.
        assert_eq!(
            maintenance_repository_key(Previous, "openSUSE:Leap:16.0", "standard", specified)
                .as_deref(),
            specified
        );
        for alias in ["16.0", "openSUSE_Leap_16.0", "Standard"] {
            assert_eq!(
                maintenance_repository_key(Previous, "openSUSE:Leap:16.0", alias, specified),
                None,
                "previous {alias}"
            );
        }
        assert_eq!(
            maintenance_repository_key(Previous, "openSUSE:Leap:16.1", "standard", specified),
            None,
            "another release project's standard"
        );
        // No specified repository: exact names, previous
        // `standard` as its project's specified spelling.
        assert_eq!(
            maintenance_repository_key(Candidate, "home:alice", "16.0", None).as_deref(),
            Some("16.0")
        );
        assert_eq!(
            maintenance_repository_key(Previous, "openSUSE:Leap:16.0", "standard", None).as_deref(),
            specified
        );
        assert_eq!(
            maintenance_repository_key(Candidate, "openSUSE:Leap:16.0", "standard", None)
                .as_deref(),
            Some("standard")
        );
        // Previous with no specified repository: a non-`standard`
        // name keys by its exact name, never as the project's
        // specified spelling; `standard` with no project keys as
        // itself, never as an empty specified spelling.
        assert_eq!(
            maintenance_repository_key(Previous, "openSUSE:Leap:16.0", "16.0", None).as_deref(),
            Some("16.0")
        );
        assert_eq!(
            maintenance_repository_key(Previous, "", "standard", None).as_deref(),
            Some("standard")
        );
    }

    #[test]
    fn filing_kind_validation_context() {
        assert_eq!(
            ValidationContext::for_filing_kind("submit"),
            ValidationContext::Devel
        );
        for kind in ["maintenance", "maintenance_incident", "", "unknown"] {
            assert_eq!(
                ValidationContext::for_filing_kind(kind),
                ValidationContext::Maintenance,
                "{kind}"
            );
        }
    }

    #[test]
    fn settled_evidence_vocabulary() {
        for code in [
            "succeeded",
            "failed",
            "unresolvable",
            "broken",
            "excluded",
            "disabled",
        ] {
            assert!(cell_is_settled_evidence("published", code, false), "{code}");
        }
        for code in [
            "unknown",
            "locked",
            "blocked",
            "scheduled",
            "scheduling",
            "dispatching",
            "building",
            "signing",
            "finished",
            "frobnicate",
            "",
        ] {
            assert!(
                !cell_is_settled_evidence("published", code, false),
                "{code}"
            );
        }
        // Dirty unsettles even a settled package code. The
        // repository side is an allowlist: published,
        // unpublished, building and publishing prove the
        // repository state is known for build-status purposes
        // (building/publishing are aggregate activity from
        // other packages; a non-dirty terminal package status
        // is final for this package); every other repository
        // code unsettles, whatever package code it carries.
        assert!(!cell_is_settled_evidence("published", "succeeded", true));
        // Dirty unsettles a building/publishing repository too:
        // the dirty flag, not the aggregate code, is the stale
        // marker.
        assert!(!cell_is_settled_evidence("building", "succeeded", true));
        assert!(!cell_is_settled_evidence("publishing", "failed", true));
        assert!(cell_is_settled_evidence("unpublished", "succeeded", false));
        assert!(cell_is_settled_evidence("building", "unresolvable", false));
        assert!(cell_is_settled_evidence("publishing", "succeeded", false));
        for repository_code in [
            "broken",
            "excluded",
            "dispatching",
            "scheduling",
            "scheduled",
            "unknown",
            "locked",
            "disabled",
            "frobnicate",
            "",
        ] {
            assert!(
                !cell_is_settled_evidence(repository_code, "succeeded", false),
                "{repository_code}"
            );
        }
    }

    #[test]
    fn broken_and_excluded_repositories_carry_no_evidence() {
        assert!(repository_carries_no_evidence("broken"));
        assert!(repository_carries_no_evidence("excluded"));
        assert!(!repository_carries_no_evidence("published"));
        assert!(!repository_carries_no_evidence("building"));
        assert!(!repository_carries_no_evidence("disabled"));
        assert!(!repository_carries_no_evidence(""));
        // The shared skipped-cell vocabulary: off and
        // no-evidence repository cells whatever package code
        // they carry, and excluded/disabled/locked package
        // statuses in any repository. A settled or in-flight
        // package code in a settled or merely unsettled
        // repository is retained evidence.
        for (repository_code, package_code) in [
            ("disabled", "succeeded"),
            ("broken", "failed"),
            ("excluded", "building"),
            ("published", "excluded"),
            ("published", "disabled"),
            ("locked", "locked"),
        ] {
            assert!(
                cell_carries_no_evidence(repository_code, package_code),
                "{repository_code}/{package_code}"
            );
        }
        for (repository_code, package_code) in [
            ("published", "succeeded"),
            ("published", "failed"),
            ("published", "building"),
            ("locked", "succeeded"),
            ("unknown", "failed"),
            ("", "unknown"),
        ] {
            assert!(
                !cell_carries_no_evidence(repository_code, package_code),
                "{repository_code}/{package_code}"
            );
        }
    }
}
