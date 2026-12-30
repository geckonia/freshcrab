//! Repository identity: one split, one package read, one
//! nested-path policy.
//!
//! "Split a repository into project + package" has one
//! spelling here: several spellings would disagree on nested
//! paths — the strict split reads `group/sub/project` as
//! UNKNOWN while the last-segment split reads it as project
//! `group/sub`, package `project`. The policy, stated once
//! here:
//!
//! - OBS, Gitea, and GitHub name `project/package` with exactly
//!   one `/`: a second slash, an empty half, whitespace anywhere,
//!   or no slash at all names no repository — never a silently
//!   wrong split.
//! - GitLab names a project path, `group[/subgroup]/project`: the
//!   package is the last segment, the project is everything
//!   before it. Empty segments (a leading or trailing slash, a
//!   `//`) name no repository either, and neither does whitespace
//!   anywhere in the name.
//! - A name that fits neither shape names no package:
//!   [`package_of_target`] reads `""`, the fail-closed encoding
//!   the scope checks match to every package (an unparsable
//!   target is kept, never dropped on a guessed segment).
//!
//! The forge decides the shape: callers pass the forge they know,
//! never a guess. A site that genuinely does not know the forge
//! (the watch-scope exclusion match, which runs over every
//! forge's names) uses [`last_segment_package`] — the bare last
//! segment, for exclusion matching only, never as a split.
//!
//! Identity case is the forge's rule too, stated once on
//! `ForgeKind::folds_identity`: GitHub, Gitea, and GitLab
//! logins and repository names fold case, OBS names are exact,
//! and every other forge compares exactly. [`identity_name`],
//! [`identity_equal`], [`identity_reference`],
//! [`IdentityMembership`], and [`QueuedPackageMembership`] are
//! the one fold admission, poll scope, search plans, record
//! keys, and handle lookups read — a site spelling its own
//! lowercase compare is a second rule waiting to drift. A
//! membership question asked per row reads a prepared
//! [`IdentityMembership`]: the invariant side folds once when
//! the scope is prepared, never once per row.

use crate::sources::ForgeKind;
use std::collections::BTreeSet;

/// Split a repository into project + package, on the forge's
/// rule: exactly one `/` for OBS, Gitea, and GitHub; the last `/`
/// for GitLab, whose project paths nest. `None` when the name
/// fits no shape for that forge, or carries whitespace — never a
/// silently wrong split.
pub fn split_repository(forge: ForgeKind, repository: &str) -> Option<(&str, &str)> {
    // Whitespace names no repository on either arm: a trailing
    // space would otherwise split cleanly and the scope check
    // would drop it as out-of-scope instead of the "" keep-encoding
    // the module promises for unparsable targets.
    if repository.chars().any(char::is_whitespace) {
        return None;
    }
    match forge {
        ForgeKind::GitLab => {
            if repository.starts_with('/') || repository.ends_with('/') || repository.contains("//")
            {
                return None;
            }
            // The guard above rejects a leading or trailing
            // slash, so both sides of the last slash are
            // non-empty here.
            let (project, package) = repository.rsplit_once('/')?;
            Some((project, package))
        }
        _ => {
            let (project, package) = repository.split_once('/')?;
            if project.is_empty() || package.is_empty() || package.contains('/') {
                return None;
            }
            Some((project, package))
        }
    }
}

/// A name under the forge's identity rule: folded to
/// lowercase on a folding forge (GitHub, Gitea, GitLab),
/// exact on OBS and every other forge. The one fold for a
/// repository, a package segment, or a login spelled by a
/// caller who knows the forge.
pub fn identity_name(forge: ForgeKind, name: &str) -> String {
    if forge.folds_identity() {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

/// True when two names name the same identity on `forge`:
/// the forge's case rule, so a case-variant owner/repo on
/// GitHub, Gitea, or GitLab still matches and an OBS name
/// differing only in case never does.
pub fn identity_equal(forge: ForgeKind, left: &str, right: &str) -> bool {
    if forge.folds_identity() {
        left.to_lowercase() == right.to_lowercase()
    } else {
        // Exact forges compare the borrowed strings: copying
        // both names per comparison is pure allocation in the
        // config-exclusion and admission scans.
        left == right
    }
}

/// True when `candidate` names the identity `prepared` holds:
/// `prepared` is `identity_name(forge, invariant)` computed
/// once outside a scan, so the invariant side is never
/// re-folded per candidate. Exact forges compare borrowed.
pub fn identity_matches_prepared(forge: ForgeKind, candidate: &str, prepared: &str) -> bool {
    if forge.folds_identity() {
        candidate.to_lowercase() == prepared
    } else {
        candidate == prepared
    }
}

/// The identity a stored reference keys on: a GitHub, Gitea,
/// or GitLab reference folds case (the server lists one
/// spelling, a filing may store another, and they are one
/// pull request), every other reference is exact past its
/// prefix — an OBS project differing only in case is a
/// different project, and a bare package handle names an OBS
/// package. The prefix itself is the forge's name, spelled
/// canonically however the caller cased it (`Gitea:...` and
/// `gitea:...` are one handle; `JIRA:FACTORY-1` keeps its key
/// case). The forge is read from the handle prefix table, so
/// a prefix rename lands once. The one fold the queue index,
/// the record match, the load compaction, baseline keys, and
/// handle lookups read, so a case-variant record can never
/// duplicate.
pub fn identity_reference(reference: &str) -> String {
    for forge in ForgeKind::ALL {
        if let Some(rest) = forge.strip_handle_prefix(reference) {
            return if forge.folds_identity() {
                reference.to_lowercase()
            } else {
                format!("{}{rest}", forge.handle_prefix())
            };
        }
    }
    reference.to_string()
}

/// The Gitea repos a qualified entry list scopes a search to:
/// its `owner/repo` entries, deduplicated on the folded
/// owner/repo (a case-variant entry is the same repo, and
/// searching it twice lists every row twice). An OBS-shaped
/// `project/package` entry (colon project) scopes no Gitea
/// search, and a bare or malformed entry names no repo. The
/// one derivation both Gitea search sites read — review-queue
/// discovery and the registry poll — so the colon rule cannot
/// drift between them.
pub fn gitea_search_repos<'a>(entries: impl IntoIterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut repos: Vec<(String, String)> = Vec::new();
    // Seen folded pairs: the first original spelling is kept,
    // order is preserved, and no input re-folds every previous
    // pair to decide it is new.
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in entries {
        let Some((owner, repo)) = split_repository(ForgeKind::Gitea, entry) else {
            continue;
        };
        if owner.contains(':') {
            continue;
        }
        let folded = (
            identity_name(ForgeKind::Gitea, owner),
            identity_name(ForgeKind::Gitea, repo),
        );
        if seen.insert(folded) {
            repos.push((owner.to_string(), repo.to_string()));
        }
    }
    repos
}

/// The OBS targets a qualified entry list scopes a search to:
/// its `project/package` entries as exact pairs — OBS names
/// are exact, so a case-variant entry is a different target
/// and both search. A bare or malformed entry names no
/// target: an entry the qualified-entry judge refuses — a
/// project-shaped leaf (`devel:foo/devel:bar`), a
/// punctuation-only half — is dropped here, so one malformed
/// entry — a server-supplied devel record, say — cannot
/// fail the search for every other target. The one
/// derivation both OBS search sites read — review-queue
/// discovery and the registry poll — so the exact-pair rule
/// cannot drift between them.
pub fn obs_search_targets<'a>(entries: impl IntoIterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in entries {
        let Some((project, package)) = split_repository(ForgeKind::Obs, entry) else {
            continue;
        };
        if !crate::config::valid_package_entry(entry) {
            continue;
        }
        let pair = (project.to_string(), package.to_string());
        if seen.insert(pair.clone()) {
            targets.push(pair);
        }
    }
    targets
}

/// The most target pairs one OBS search carries.
pub const OBS_SEARCH_TARGETS_PER_QUERY: usize = 25;

/// The encoded-byte budget for one search's target clause:
/// geectl renders one predicate per pair into a GET
/// `/search/request?match=...` URL, so the clause — not
/// just the pair count — is what outgrows a front end's
/// request-line limit. The budget leaves the state clause
/// and the URL itself room under that limit.
const OBS_SEARCH_TARGET_BYTES_PER_QUERY: usize = 4096;

/// The target pairs of one OBS search, batched so no search
/// carries an unbounded list: at most
/// [`OBS_SEARCH_TARGETS_PER_QUERY`] pairs and at most the
/// encoded-byte budget per batch, order preserved, every
/// pair in exactly one batch. A pair too long for the
/// budget on its own searches alone, so its failure is
/// isolated to its batch. An empty list is no batches —
/// no search. The one batching both OBS search sites read,
/// so the bound cannot drift between them.
pub fn obs_search_target_batches(targets: Vec<(String, String)>) -> Vec<Vec<(String, String)>> {
    // One pair's encoded predicate, estimated from above:
    // `target[@project='..' and @package='..']` or-joined,
    // with the punctuation and any `:`/`+` in the names
    // percent-encoded (three bytes each).
    let cost = |(project, package): &(String, String)| {
        80usize.saturating_add(3usize.saturating_mul(project.len().saturating_add(package.len())))
    };
    let mut batches: Vec<Vec<(String, String)>> = Vec::new();
    let mut batch: Vec<(String, String)> = Vec::new();
    let mut bytes = 0usize;
    for target in targets {
        let pair_bytes = cost(&target);
        if !batch.is_empty()
            && (batch.len() >= OBS_SEARCH_TARGETS_PER_QUERY
                || bytes.saturating_add(pair_bytes) > OBS_SEARCH_TARGET_BYTES_PER_QUERY)
        {
            batches.push(std::mem::take(&mut batch));
            bytes = 0;
        }
        bytes = bytes.saturating_add(pair_bytes);
        batch.push(target);
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

/// The forge a stored backend string names: an unparsable backend
/// reads as OBS — the strict one-slash rule, never a guessed
/// nested split (the self-grade compare fails the same way: an
/// unparsed backend fails toward exact, never toward folding).
pub fn forge_of_backend(backend: &str) -> ForgeKind {
    backend.parse().unwrap_or(ForgeKind::Obs)
}

/// The package of a repository name: the package half of
/// [`split_repository`], or `""` when the name fits no shape for
/// that forge. The fail-closed encoding: a target naming no
/// package is kept by the scope checks, never dropped.
pub fn package_of_target(forge: ForgeKind, repository: &str) -> &str {
    split_repository(forge, repository)
        .map(|(_, package)| package)
        .unwrap_or("")
}

/// A set of names prepared for membership questions under one
/// forge's identity rule: folding forges hold the folded names,
/// exact forges hold them as spelled, and each question folds
/// only the name it asks about. The one prepared membership
/// watch scope, poll scope, exclusions, and queued-package
/// checks read, so a per-row scope question never re-scans or
/// re-folds the invariant list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMembership {
    forge: ForgeKind,
    members: BTreeSet<String>,
}

impl IdentityMembership {
    /// Prepare the membership for `forge` from `names`: folded
    /// once here on a folding forge, exact otherwise.
    pub fn prepare<'a>(forge: ForgeKind, names: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            forge,
            members: names
                .into_iter()
                .map(|name| identity_name(forge, name))
                .collect(),
        }
    }

    /// The forge whose identity rule this membership reads.
    pub fn forge(&self) -> ForgeKind {
        self.forge
    }

    /// True when no name was prepared.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// True when `name` is a member under the forge's identity
    /// rule: a case-variant spelling matches on GitHub, Gitea,
    /// and GitLab, and never on OBS or another exact forge.
    pub fn contains(&self, name: &str) -> bool {
        if self.forge.folds_identity() {
            self.members.contains(&identity_name(self.forge, name))
        } else {
            self.members.contains(name)
        }
    }
}

/// The queued packages one scope matches against, prepared
/// once per scope: exact forges keep the set as spelled (a
/// `contains`, never a scan), folding forges hold the folded
/// membership so each scoped row folds only its own package
/// instead of re-scanning and re-folding the whole set — the
/// discovery sort key and cap included. The one queued-set
/// match the discovery leg scope and the hoisted GitHub poll
/// scope read, so a case-variant repo segment the leg would
/// admit is never dropped before the poll that lists it; an
/// OBS package name stays exact.
pub struct QueuedPackageMembership {
    membership: IdentityMembership,
}

impl QueuedPackageMembership {
    /// Prepare the membership for `forge` from the queued set:
    /// folded once here on a folding forge, exact otherwise.
    pub fn prepare(forge: ForgeKind, packages: &BTreeSet<String>) -> Self {
        Self {
            membership: IdentityMembership::prepare(forge, packages.iter().map(String::as_str)),
        }
    }

    /// True when a repository's package is one of the queued
    /// packages, under the forge's identity rule — or the
    /// repository names no package at all (unparsable: it
    /// cannot be proven irrelevant, so it is kept).
    pub fn matches(&self, repository: &str) -> bool {
        let package = package_of_target(self.membership.forge(), repository);
        package.is_empty() || self.membership.contains(package)
    }
}

/// The package of a repository name by its last segment:
/// `group/sub/project` reads `project`, `owner/repo` reads
/// `repo`. Unlike [`split_repository`] this admits nested paths
/// on every forge — it is the forge-agnostic read the
/// watch-scope exclusion match needs, not a split: a name with a
/// leading or trailing slash, an empty segment, or no slash at
/// all names no package and reads `""`.
pub(crate) fn last_segment_package(repository: &str) -> &str {
    if repository.starts_with('/') || repository.ends_with('/') || repository.contains("//") {
        return "";
    }
    repository
        .rsplit_once('/')
        .map(|(_, package)| package)
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_forges_reject_nested_and_malformed_names() {
        for forge in [ForgeKind::Obs, ForgeKind::Gitea, ForgeKind::GitHub] {
            assert_eq!(
                split_repository(forge, "devel:foo/foo"),
                Some(("devel:foo", "foo"))
            );
            assert_eq!(split_repository(forge, "devel:foo"), None);
            assert_eq!(split_repository(forge, "a/b/c"), None);
            assert_eq!(split_repository(forge, "/foo"), None);
            assert_eq!(split_repository(forge, "devel:foo/"), None);
            assert_eq!(split_repository(forge, "proj/pkg "), None);
            assert_eq!(split_repository(forge, " proj/pkg"), None);
            assert_eq!(split_repository(forge, "proj/ pkg"), None);
            assert_eq!(split_repository(forge, "pro j/pkg"), None);
            assert_eq!(split_repository(forge, ""), None);
        }
    }

    #[test]
    fn gitlab_admits_nested_project_paths() {
        assert_eq!(
            split_repository(ForgeKind::GitLab, "group/sub/project"),
            Some(("group/sub", "project"))
        );
        assert_eq!(
            split_repository(ForgeKind::GitLab, "group/project"),
            Some(("group", "project"))
        );
        assert_eq!(
            split_repository(ForgeKind::GitLab, "owner/repo"),
            Some(("owner", "repo"))
        );
        assert_eq!(split_repository(ForgeKind::GitLab, "group/sub/"), None);
        assert_eq!(split_repository(ForgeKind::GitLab, "/group/project"), None);
        assert_eq!(split_repository(ForgeKind::GitLab, "group//project"), None);
        assert_eq!(
            split_repository(ForgeKind::GitLab, "group/sub/project "),
            None
        );
        assert_eq!(
            split_repository(ForgeKind::GitLab, "group /sub/project"),
            None
        );
        assert_eq!(split_repository(ForgeKind::GitLab, "project"), None);
        assert_eq!(split_repository(ForgeKind::GitLab, ""), None);
    }

    #[test]
    fn package_of_target_reads_empty_on_no_shape() {
        assert_eq!(package_of_target(ForgeKind::Obs, "devel:foo/foo"), "foo");
        assert_eq!(package_of_target(ForgeKind::Obs, "openSUSE:Factory"), "");
        assert_eq!(package_of_target(ForgeKind::GitHub, "owner/repo"), "repo");
        assert_eq!(
            package_of_target(ForgeKind::GitLab, "group/sub/project"),
            "project"
        );
        assert_eq!(
            package_of_target(ForgeKind::GitLab, "group/sub/other"),
            "other"
        );
        assert_eq!(package_of_target(ForgeKind::Obs, "a:b:c/pkg"), "pkg");
        assert_eq!(package_of_target(ForgeKind::Obs, ""), "");
        // A nested path on a strict forge names no package: kept,
        // never dropped on the guessed tail.
        assert_eq!(
            package_of_target(ForgeKind::GitHub, "group/sub/project"),
            ""
        );
        // Whitespace names no package either: the "" keep-encoding
        // holds, so the scope check keeps the target instead of
        // dropping it as out-of-scope on a split tail.
        assert_eq!(package_of_target(ForgeKind::Obs, "proj/pkg "), "");
    }

    #[test]
    fn gitea_search_repos_scopes_qualified_entries_only() {
        assert_eq!(
            gitea_search_repos([
                "openSUSE/foo",
                "devel:foo/foo",
                "tmux",
                "openSUSE/foo",
                "a/b/c",
                "opensuse/FOO",
                "openSUSE/bar",
            ]),
            vec![
                ("openSUSE".to_string(), "foo".to_string()),
                ("openSUSE".to_string(), "bar".to_string()),
            ]
        );
        assert!(gitea_search_repos(["devel:foo/foo", "tmux"]).is_empty());
    }

    #[test]
    fn obs_search_targets_scopes_exact_pairs_only() {
        // Exact pairs, order preserved, exact repeats deduped:
        // a case-variant entry is a different OBS target, and
        // a bare or nested entry names none.
        assert_eq!(
            obs_search_targets([
                "openSUSE:Factory/geectl",
                "devel:tools/geectl",
                "openSUSE:Factory/geectl",
                "openSUSE:Factory/Geectl",
                "tmux",
                "a/b/c",
                "openSUSE/foo",
            ]),
            vec![
                ("openSUSE:Factory".to_string(), "geectl".to_string()),
                ("devel:tools".to_string(), "geectl".to_string()),
                ("openSUSE:Factory".to_string(), "Geectl".to_string()),
                ("openSUSE".to_string(), "foo".to_string()),
            ]
        );
        assert!(obs_search_targets(["tmux", "a/b/c"]).is_empty());
        // A one-slash entry whose halves the qualified-entry
        // judge refuses names no target, so it cannot poison
        // the search for every other target.
        assert_eq!(
            obs_search_targets([
                "devel:tools/foo~bar",
                "devel:tools/..",
                "../foo",
                "devel:foo/devel:bar",
                "---/foo",
                "devel:tools/foo\u{1}bar",
                "devel:tools/geectl",
            ]),
            vec![("devel:tools".to_string(), "geectl".to_string())]
        );
    }

    #[test]
    fn obs_search_target_batches_bound_count_and_bytes() {
        // Count bound: 200 ordinary pairs batch at the pair
        // cap, order and membership preserved.
        let targets: Vec<(String, String)> = (0..200)
            .map(|i| ("openSUSE:Factory".to_string(), format!("pkg{i}")))
            .collect();
        let batches = obs_search_target_batches(targets.clone());
        assert_eq!(batches.len(), 8);
        assert!(
            batches
                .iter()
                .all(|batch| batch.len() <= OBS_SEARCH_TARGETS_PER_QUERY)
        );
        assert_eq!(batches.concat(), targets);
        // Byte bound: long names batch below the pair cap.
        let long: Vec<(String, String)> = (0..10)
            .map(|i| ("p".repeat(200), format!("{}-{i}", "k".repeat(200))))
            .collect();
        let batches = obs_search_target_batches(long.clone());
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![3, 3, 3, 1]
        );
        assert_eq!(batches.concat(), long);
        // A pair over the budget alone still searches, alone:
        // its failure cannot take a neighbour's batch with it.
        let huge = ("p".repeat(2000), "k".repeat(2000));
        let small = ("devel:tools".to_string(), "geectl".to_string());
        let batches = obs_search_target_batches(vec![small.clone(), huge, small.clone()]);
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1, 1, 1]
        );
        assert!(obs_search_target_batches(Vec::new()).is_empty());
        // Count boundary exactly: a full batch at the pair
        // cap stays together, the next pair opens a new one.
        let full: Vec<(String, String)> = (0..OBS_SEARCH_TARGETS_PER_QUERY)
            .map(|i| ("openSUSE:Factory".to_string(), format!("pkg{i}")))
            .collect();
        assert_eq!(obs_search_target_batches(full.clone()), vec![full.clone()]);
        let mut one_over = full;
        one_over.push(("openSUSE:Factory".to_string(), "pkg-extra".to_string()));
        assert_eq!(
            obs_search_target_batches(one_over)
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            vec![OBS_SEARCH_TARGETS_PER_QUERY, 1]
        );
        // Byte boundary exactly: a pair whose project and
        // package total 656 characters costs 80 + 3 * 656 =
        // 2048 estimated bytes, so two fill the 4096-byte
        // budget exactly and stay in one batch; the budget
        // is inclusive, only a pair past it splits.
        let pair = |total_len: usize| ("p".repeat(total_len - 1), "k".to_string());
        let exact = vec![pair(656), pair(656)];
        assert_eq!(obs_search_target_batches(exact.clone()), vec![exact]);
        // One character more on the second pair costs three
        // estimated bytes past the budget and splits.
        let past = vec![pair(656), pair(657)];
        assert_eq!(
            obs_search_target_batches(past.clone()),
            vec![vec![past[0].clone()], vec![past[1].clone()]]
        );
        // A batch filled to the budget exactly still splits
        // before the next pair, however small.
        let filled_then_small = vec![pair(656), pair(656), small.clone()];
        assert_eq!(
            obs_search_target_batches(filled_then_small)
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );
    }

    #[test]
    fn identity_reference_folds_folding_forges_only() {
        // GitHub/Gitea/GitLab identities fold case; OBS and
        // every other forge stay exact.
        assert_eq!(
            identity_reference("gitea:openSUSE/Foo#1"),
            "gitea:opensuse/foo#1"
        );
        assert_eq!(
            identity_reference("github:Owner/Repo#1"),
            "github:owner/repo#1"
        );
        assert_eq!(
            identity_reference("gitlab:Group/Sub/Project!1"),
            "gitlab:group/sub/project!1"
        );
        assert_eq!(identity_reference("obs:1400001"), "obs:1400001");
        assert_eq!(identity_reference("jira:FACTORY-1"), "jira:FACTORY-1");
        assert_eq!(identity_reference("vim"), "vim");
    }

    #[test]
    fn identity_reference_canonicalizes_prefix_case() {
        assert_eq!(
            identity_reference("Gitea:openSUSE/Foo#1"),
            identity_reference("gitea:opensuse/foo#1")
        );
        // An exact forge canonicalizes only the prefix: the
        // identity past it keeps its case.
        assert_eq!(identity_reference("OBS:1400001"), "obs:1400001");
        assert_eq!(identity_reference("JIRA:FACTORY-1"), "jira:FACTORY-1");
    }

    #[test]
    fn last_segment_package_reads_nested_paths() {
        assert_eq!(last_segment_package("group/sub/project"), "project");
        assert_eq!(last_segment_package("geckonia/freshcrab"), "freshcrab");
        assert_eq!(last_segment_package("devel:foo/foo"), "foo");
        assert_eq!(last_segment_package("a/b/c"), "c");
        assert_eq!(last_segment_package("devel:foo"), "");
        assert_eq!(last_segment_package("/foo"), "");
        assert_eq!(last_segment_package("devel:foo/"), "");
        assert_eq!(last_segment_package("a//b"), "");
        assert_eq!(last_segment_package(""), "");
    }

    #[test]
    fn identity_membership_folds_folding_forges_only() {
        for forge in [ForgeKind::GitHub, ForgeKind::Gitea, ForgeKind::GitLab] {
            let membership = IdentityMembership::prepare(forge, ["openSUSE/Foo", "bar"]);
            assert!(membership.contains("opensuse/foo"), "{forge:?}");
            assert!(membership.contains("BAR"), "{forge:?}");
            assert!(!membership.contains("opensuse/bar"), "{forge:?}");
            assert!(!membership.is_empty());
        }
        for forge in [ForgeKind::Obs, ForgeKind::Bugwarden, ForgeKind::Jira] {
            let membership = IdentityMembership::prepare(forge, ["openSUSE/Foo"]);
            assert!(membership.contains("openSUSE/Foo"), "{forge:?}");
            assert!(!membership.contains("opensuse/foo"), "{forge:?}");
        }
        assert!(IdentityMembership::prepare(ForgeKind::Gitea, []).is_empty());
    }
}
