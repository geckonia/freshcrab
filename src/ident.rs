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

use crate::sources::ForgeKind;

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
            let (project, package) = repository.rsplit_once('/')?;
            if project.is_empty() || package.is_empty() {
                return None;
            }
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
}
