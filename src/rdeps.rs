//! Reverse-dependency evaluation for package deletes.
//!
//! Deleting a package other packages still build-require breaks
//! every dependent's next build. This module is the one judge
//! for that question, shared by every delete surface freshcrab
//! owns (the gateway delete-request filing and the hygiene
//! direct delete) and reusable by the update-filing rdeps leg
//! (#1064) instead of a second judge there.
//!
//! Scope, stated: every repository in the target project's
//! meta, on every judged arch it carries (x86_64 and aarch64,
//! the shared default arch set — a judged arch present in the
//! meta is never sampled away). The repository scope is
//! deliberately not [`crate::scope::Scope::judged`]: that is
//! the devel-validation subset (the Factory and Leap 16 arms),
//! while a dependent in any other repository of the project —
//! a home or devel project's own `standard`, a Leap 15 or
//! custom repository — breaks on the delete exactly the same
//! way, and hygiene qualifies packages on those repositories.
//! Judging only the validation subset would refuse every
//! `standard`-only cleanup as unproven and, worse, clear a
//! delete whose only dependent sits in an unjudged repository
//! beside a clear judged one. Each cell is read through
//! geectl's typed `whatdependson` leaf
//! (`_builddepinfo?view=revpkgnames`), so the dependents named
//! are the packages whose build requirements resolve to the
//! delete target in that cell, alternative providers included
//! as OBS resolves them. Dependents on unjudged archs,
//! runtime-only requirements and consumers in other projects
//! are not daemon evidence here and no claim is made over
//! them.
//!
//! Fail-closed: an unread meta, no repository cell on a judged
//! arch in the meta, or an unread cell reads Unknown, never
//! Clear. A proven dependent reads Dependent and dominates an
//! unread sibling cell — every cell is read either way, so the
//! reason names the whole dependent set the reads proved. An
//! auth rejection propagates as an error instead of an
//! outcome: the caller stops presenting the credential, it
//! does not record a verdict from a refused read.

use crate::credential_policy::SshObsClient;
use geectl::error::{ErrorKind, GeectlError};
use std::collections::BTreeSet;

/// Dependents named in a Dependent reason before the rest fold
/// into a count: the reason is a refusal line, not a report.
const MAX_NAMED_DEPENDENTS: usize = 20;

/// The delete-rdeps verdict for one package: exactly the three
/// states the judge can prove, so each caller handles the
/// delete decisions exhaustively instead of catching outcomes
/// this judge never returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeleteRdepsOutcome {
    /// Every cell was read and none names a dependent other
    /// than the package itself.
    Clear,
    /// A cell names a dependent: a proven policy refusal.
    Dependent { reason: String },
    /// The evidence could not be read: unavailable, not a
    /// proven refusal, and never clear.
    Unknown { reason: String },
}

/// Why a project's cells could not be resolved, kept apart
/// from the reason text so the judge can name the package
/// being judged when it renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UnknownCells {
    /// The project meta could not be read.
    MetaUnread { error: String },
    /// The meta carries no repository cell on a judged arch.
    NoJudgedArchCell,
}

/// One project's resolved delete-rdeps cells: the
/// repository/arch cells to read per package, or why they
/// could not be resolved. Resolving reads the project meta
/// once; a sweep deleting several packages from one project
/// resolves once and judges each package against the same
/// cells, keeping the dependency reads per package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeleteRdepsCells {
    cells: BTreeSet<(String, String)>,
    unknown: Option<UnknownCells>,
}

/// Resolve the delete-rdeps cells of `project` from its meta:
/// every repository on every judged arch it carries. An
/// unread meta or a meta with no such cell resolves to
/// Unknown cells (the judge then refuses every package as
/// unproven, without re-reading the meta); only an auth
/// rejection is an error, which the caller must stop on.
pub(crate) fn resolve_delete_rdeps_cells(
    obs: &SshObsClient,
    project: &str,
) -> Result<DeleteRdepsCells, GeectlError> {
    let meta = match crate::error::guarded_geectl(|| obs.project_meta(project)) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
        Err(error) => {
            return Ok(DeleteRdepsCells {
                cells: BTreeSet::new(),
                unknown: Some(UnknownCells::MetaUnread {
                    error: error.to_string(),
                }),
            });
        }
    };
    let cells: BTreeSet<(String, String)> = meta
        .repositories
        .iter()
        .flat_map(|repo| {
            repo.arch
                .iter()
                .filter(|arch| crate::scope::is_default_arch(arch))
                .map(|arch| (repo.name.clone(), arch.clone()))
        })
        .collect();
    let unknown = cells.is_empty().then_some(UnknownCells::NoJudgedArchCell);
    Ok(DeleteRdepsCells { cells, unknown })
}

impl DeleteRdepsCells {
    /// Judge deleting `package` from `project` against these
    /// resolved cells. Clear only when every cell was read
    /// and none names a dependent other than the package
    /// itself (a self build-requirement dies with the
    /// package). Dependent when any cell names a dependent.
    /// Unknown when the cells could not be resolved or a cell
    /// cannot be read. `Err` only for an auth rejection,
    /// which the caller must stop on rather than judge past.
    pub(crate) fn judge(
        &self,
        obs: &SshObsClient,
        project: &str,
        package: &str,
    ) -> Result<DeleteRdepsOutcome, GeectlError> {
        if let Some(unknown) = &self.unknown {
            let reason = match unknown {
                UnknownCells::MetaUnread { error } => format!(
                    "delete-rdeps: project meta for {project} unread ({error}), so the cells for deleting {package} are unknown"
                ),
                UnknownCells::NoJudgedArchCell => format!(
                    "delete-rdeps: {project} meta carries no repository cell on a judged arch, so reverse dependencies of {package} are unproven"
                ),
            };
            return Ok(DeleteRdepsOutcome::Unknown { reason });
        }
        let mut dependents: BTreeSet<String> = BTreeSet::new();
        let mut unread: Vec<String> = Vec::new();
        for (repository, arch) in &self.cells {
            match crate::error::guarded_geectl(|| {
                obs.whatdependson(project, repository, arch, package)
            }) {
                Ok(deps) => {
                    for dep in deps {
                        // The package's own build-requirement on
                        // itself (or on a subpackage of its own
                        // source) dies with the delete; every
                        // other dependent breaks.
                        if dep.name == package || dep.source.as_deref() == Some(package) {
                            continue;
                        }
                        dependents.insert(format!("{} ({repository}/{arch})", dep.name));
                    }
                }
                Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
                Err(error) => unread.push(format!("{repository}/{arch} ({error})")),
            }
        }
        if !dependents.is_empty() {
            let named: Vec<&String> = dependents.iter().take(MAX_NAMED_DEPENDENTS).collect();
            let mut reason = format!(
                "delete-rdeps: {} still build-require {package} in {project}",
                named
                    .iter()
                    .map(|name| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if dependents.len() > MAX_NAMED_DEPENDENTS {
                reason.push_str(&format!(
                    ", and {} more",
                    dependents.len() - MAX_NAMED_DEPENDENTS
                ));
            }
            return Ok(DeleteRdepsOutcome::Dependent { reason });
        }
        if !unread.is_empty() {
            return Ok(DeleteRdepsOutcome::Unknown {
                reason: format!(
                    "delete-rdeps: reverse dependencies of {package} in {project} unread for {}",
                    unread.join(", ")
                ),
            });
        }
        Ok(DeleteRdepsOutcome::Clear)
    }
}

/// Judge deleting `package` from `project` in one call:
/// resolve the project's cells, then judge against them. A
/// caller deleting several packages from one project
/// resolves once with [`resolve_delete_rdeps_cells`] and
/// judges each package against the resolved cells instead.
pub(crate) fn delete_rdeps_outcome(
    obs: &SshObsClient,
    project: &str,
    package: &str,
) -> Result<DeleteRdepsOutcome, GeectlError> {
    resolve_delete_rdeps_cells(obs, project)?.judge(obs, project, package)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    fn meta_url(project: &str) -> String {
        format!("https://api.opensuse.org/source/{project}/_meta")
    }

    fn rdeps_url(project: &str, repo: &str, arch: &str, package: &str) -> String {
        format!(
            "https://api.opensuse.org/build/{project}/{repo}/{arch}/_builddepinfo?view=revpkgnames&package={package}"
        )
    }

    /// Factory meta: the `standard` repository on both judged
    /// archs plus an unjudged arch.
    fn factory_meta() -> &'static str {
        "<project name=\"openSUSE:Factory\"><repository name=\"standard\">\
         <path project=\"openSUSE:Factory\" repository=\"snapshot\"/>\
         <arch>x86_64</arch><arch>aarch64</arch><arch>ppc64le</arch>\
         </repository></project>"
    }

    #[test]
    fn clear_on_every_judged_arch_passes() {
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "foo"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap(),
            DeleteRdepsOutcome::Clear
        );
    }

    #[test]
    fn aarch64_only_dependent_fails() {
        // The upstream shape this leg fixes: x86_64 alone was
        // judged, so an aarch64-only dependent passed.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap() {
            DeleteRdepsOutcome::Dependent { reason } => {
                assert!(reason.contains("bar (standard/aarch64)"), "{reason}");
            }
            other => panic!("expected Dependent, got {other:?}"),
        }
    }

    #[test]
    fn unread_cell_is_unknown_never_clear() {
        // No canned aarch64 read: the cell is unread.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap() {
            DeleteRdepsOutcome::Unknown { reason } => {
                assert!(reason.contains("standard/aarch64"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn proven_dependent_dominates_unread_cell() {
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert!(matches!(
            delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap(),
            DeleteRdepsOutcome::Dependent { .. }
        ));
    }

    #[test]
    fn home_standard_only_clear_passes() {
        // Hygiene can qualify a home package whose only
        // repository is `standard`; the judge proves that
        // cell instead of refusing the cleanup as unproven.
        let http = FakeHttpClient::new()
            .with(
                &meta_url("home:alice"),
                "<project name=\"home:alice\"><repository name=\"standard\">\
                 <arch>x86_64</arch></repository></project>",
            )
            .with(
                &rdeps_url("home:alice", "standard", "x86_64", "foo"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap(),
            DeleteRdepsOutcome::Clear
        );
    }

    #[test]
    fn home_standard_dependent_blocks() {
        let http = FakeHttpClient::new()
            .with(
                &meta_url("home:alice"),
                "<project name=\"home:alice\"><repository name=\"standard\">\
                 <arch>x86_64</arch></repository></project>",
            )
            .with(
                &rdeps_url("home:alice", "standard", "x86_64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap() {
            DeleteRdepsOutcome::Dependent { reason } => {
                assert!(reason.contains("bar (standard/x86_64)"), "{reason}");
            }
            other => panic!("expected Dependent, got {other:?}"),
        }
    }

    #[test]
    fn unread_home_standard_cell_is_unknown_never_clear() {
        // Missing evidence in the widened scope stays
        // fail-closed: no canned standard read, no clear.
        let http = FakeHttpClient::new().with(
            &meta_url("home:alice"),
            "<project name=\"home:alice\"><repository name=\"standard\">\
             <arch>x86_64</arch></repository></project>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap() {
            DeleteRdepsOutcome::Unknown { reason } => {
                assert!(reason.contains("standard/x86_64"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn dependent_in_unjudged_repository_beside_clear_judged_one_blocks() {
        // The sibling of the standard-only case: a clear
        // Tumbleweed cell must not clear a delete whose only
        // dependent sits in a repository outside the
        // validation subset.
        let http = FakeHttpClient::new()
            .with(
                &meta_url("home:alice"),
                "<project name=\"home:alice\">\
                 <repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch></repository>\
                 <repository name=\"openSUSE_Leap_15.6\"><arch>x86_64</arch></repository>\
                 </project>",
            )
            .with(
                &rdeps_url("home:alice", "openSUSE_Tumbleweed", "x86_64", "foo"),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url("home:alice", "openSUSE_Leap_15.6", "x86_64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap() {
            DeleteRdepsOutcome::Dependent { reason } => {
                assert!(
                    reason.contains("bar (openSUSE_Leap_15.6/x86_64)"),
                    "{reason}"
                );
            }
            other => panic!("expected Dependent, got {other:?}"),
        }
    }

    #[test]
    fn meta_without_judged_arch_cell_is_unknown() {
        let http = FakeHttpClient::new().with(
            &meta_url("home:alice"),
            "<project name=\"home:alice\"><repository name=\"standard\">\
             <arch>ppc64le</arch></repository></project>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        assert!(matches!(
            delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap(),
            DeleteRdepsOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn unread_meta_is_unknown() {
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        assert!(matches!(
            delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap(),
            DeleteRdepsOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn resolved_cells_judge_each_package_without_refetching_meta() {
        let http = FakeHttpClient::new()
            .with(&meta_url("home:alice"), "<project name=\"home:alice\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>")
            .with(
                &rdeps_url("home:alice", "standard", "x86_64", "foo"),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url("home:alice", "standard", "x86_64", "bar"),
                "<builddepinfo><package name=\"baz\"><pkgdep>bar</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let cells = resolve_delete_rdeps_cells(&obs, "home:alice").unwrap();
        assert_eq!(
            cells.judge(&obs, "home:alice", "foo").unwrap(),
            DeleteRdepsOutcome::Clear
        );
        assert!(matches!(
            cells.judge(&obs, "home:alice", "bar").unwrap(),
            DeleteRdepsOutcome::Dependent { .. }
        ));
        let gets = http.authed_gets();
        assert_eq!(
            gets.iter()
                .filter(|url| *url == &meta_url("home:alice"))
                .count(),
            1,
            "meta fetched per package: {gets:?}"
        );
    }

    #[test]
    fn auth_rejection_propagates_from_meta_and_cell() {
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new().with_status(&meta_url("openSUSE:Factory"), 401, "");
        let obs = crate::test_support::test_obs_client(&http);
        let err = delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo")
            .expect_err("auth rejection on the meta must propagate");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let _ = crate::error::take_auth_rejection();

        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with_status(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                401,
                "",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let err = delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo")
            .expect_err("auth rejection on a cell must propagate");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn own_flavor_dependent_does_not_block() {
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo><package name=\"foo:tests\"><source>foo</source><pkgdep>foo</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "foo"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap(),
            DeleteRdepsOutcome::Clear
        );
    }

    #[test]
    fn dependents_in_two_cells_are_both_named() {
        // The same dependent in two cells is two breakages:
        // every cell is read and the reason names each cell,
        // so neither a stop at the first dependent cell nor a
        // dedup by dependent name alone can pass.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "foo"),
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap() {
            DeleteRdepsOutcome::Dependent { reason } => {
                assert!(reason.contains("bar (standard/x86_64)"), "{reason}");
                assert!(reason.contains("bar (standard/aarch64)"), "{reason}");
            }
            other => panic!("expected Dependent, got {other:?}"),
        }
    }

    #[test]
    fn dependent_reason_names_at_most_max_and_counts_the_rest() {
        // 25 dependents in one cell: the reason names the
        // first MAX_NAMED_DEPENDENTS (sorted) and folds the
        // remaining five into a count.
        let packages: String = (0..25)
            .map(|n| format!("<package name=\"dep{n:02}\"><pkgdep>foo</pkgdep></package>"))
            .collect();
        let body = format!("<builddepinfo>{packages}</builddepinfo>");
        let http = FakeHttpClient::new()
            .with(
                &meta_url("home:alice"),
                "<project name=\"home:alice\"><repository name=\"standard\">\
                 <arch>x86_64</arch></repository></project>",
            )
            .with(&rdeps_url("home:alice", "standard", "x86_64", "foo"), &body);
        let obs = crate::test_support::test_obs_client(&http);
        match delete_rdeps_outcome(&obs, "home:alice", "foo").unwrap() {
            DeleteRdepsOutcome::Dependent { reason } => {
                assert!(reason.contains("dep00 (standard/x86_64)"), "{reason}");
                assert!(reason.contains("dep19 (standard/x86_64)"), "{reason}");
                assert!(!reason.contains("dep20"), "{reason}");
                assert!(reason.contains(", and 5 more"), "{reason}");
            }
            other => panic!("expected Dependent, got {other:?}"),
        }
    }

    #[test]
    fn self_dependent_does_not_block() {
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "foo"),
                "<builddepinfo><package name=\"foo\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "foo"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            delete_rdeps_outcome(&obs, "openSUSE:Factory", "foo").unwrap(),
            DeleteRdepsOutcome::Clear
        );
    }
}
