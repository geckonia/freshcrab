//! Reverse-dependency evaluation for package deletes and for
//! the update-filing gate.
//!
//! Deleting a package other packages still build-require breaks
//! every dependent's next build, and so does an update that
//! drops a binary/subpackage name other packages still
//! build-require. This module is the one judge for that
//! question, shared by every delete surface freshcrab owns
//! (the gateway delete-request filing and the hygiene direct
//! delete) and by the `rdeps` gate leg, instead of a second
//! judge there. The gate leg judges only the dropped-name
//! case ([`dropped_names`]): a dependents list alone never
//! fails a filing, because every library has dependents —
//! the breakage is a name the target provides that the
//! candidate no longer does. No dropped name passes with no
//! `whatdependson` query at all. Virtual `Provides:` names
//! are not in the graph entries' subpackage lists, so a
//! dropped virtual provide is outside this leg's judged
//! scope and no claim is made over it.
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
//! them. The gate leg's derivation is deliberately narrower
//! than its judging: dropped names derive only from the
//! `standard` target graphs and the candidate entry on the
//! judged arch — `x86_64` where a non-empty `x86_64` graph
//! is readable, else `aarch64` (the worker's candidate graph
//! evidence, shared with `crate::build_cycle`; one arch,
//! never pooled). A name the target provides only outside
//! that cell — a subpackage only on the other arch or in a
//! non-`standard` repository — derives no drop, and a target
//! entry absent from a populated graph reads as a package
//! new to the target, so neither is judged even when
//! dependents exist in judged cells; an empty target graph
//! is missing evidence and reads Unknown, never a new
//! package. Judging every arch at once would need per-arch
//! candidate evidence plus absent-arch semantics, which
//! this leg does not have.
//!
//! Fail-closed: an unread meta, no repository cell on a judged
//! arch in the meta, or an unread cell reads Unknown, never
//! Clear. A name the submitted source and another source both
//! provide in the same target graph is not a proven drop — the
//! other provider remains — so a candidate omitting it reads
//! Unknown, never a judged drop that could fail the filing
//! over a name that still exists. A dropped name is judged
//! only in the project whose graph derived the drop: a
//! provider (and its dependents) in another target project
//! is not broken by this filing, so judging the union of the
//! dropped sets in every project would attribute that
//! project's still-existing name to the candidate. A project
//! whose cells cannot be resolved, and an unread cell, are
//! each reported once for the whole dropped set with a
//! bounded name summary, not once per name, and the other
//! projects are still judged for proven dependents. A proven
//! dependent reads Dependent and dominates an
//! unread sibling cell — every cell is read either way, so the
//! reason names the whole dependent set the reads proved. An
//! auth rejection propagates as an error instead of an
//! outcome: the caller stops presenting the credential, it
//! does not record a verdict from a refused read.

use crate::credential_policy::SshObsClient;
use crate::gates::CheckOutcome;
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs::PackageDeps;
use std::collections::{BTreeMap, BTreeSet};

/// Names named in a reason before the rest fold into a count:
/// the reason is a refusal line, not a report.
const MAX_NAMED_IN_REASON: usize = 20;

/// A bounded `a, b, and N more` summary of `names` for a
/// reason line.
fn bounded_name_summary<S: AsRef<str>>(names: &[S]) -> String {
    let named: Vec<&str> = names
        .iter()
        .take(MAX_NAMED_IN_REASON)
        .map(AsRef::as_ref)
        .collect();
    let mut summary = named.join(", ");
    if names.len() > MAX_NAMED_IN_REASON {
        summary.push_str(&format!(", and {} more", names.len() - MAX_NAMED_IN_REASON));
    }
    summary
}

/// The reverse-dependency verdict for one package name: exactly the three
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

/// One project's resolved reverse-dependency cells: the
/// repository/arch cells to read per package, or why they
/// could not be resolved. Resolving reads the project meta
/// once; a sweep deleting several packages from one project
/// resolves once and judges each package against the same
/// cells, keeping the dependency reads per package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RdepsCells {
    cells: BTreeSet<(String, String)>,
    unknown: Option<UnknownCells>,
}

/// Resolve the reverse-dependency cells of `project` from its meta:
/// every repository on every judged arch it carries. An
/// unread meta or a meta with no such cell resolves to
/// Unknown cells (the judge then refuses every package as
/// unproven, without re-reading the meta); only an auth
/// rejection is an error, which the caller must stop on.
pub(crate) fn resolve_rdeps_cells(
    obs: &SshObsClient,
    project: &str,
) -> Result<RdepsCells, GeectlError> {
    let meta = match obs.project_meta(project) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
        Err(error) => {
            return Ok(RdepsCells {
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
    Ok(RdepsCells { cells, unknown })
}

impl RdepsCells {
    /// Why these cells cannot judge `names` in `project`, when
    /// they could not be resolved: one reason for the whole
    /// name set, with a bounded name summary, so a caller
    /// judging several names reports the project failure once
    /// instead of repeating it per name. `None` when the cells
    /// resolved and each name judges against them.
    fn unknown_reason<S: AsRef<str>>(
        &self,
        project: &str,
        label: &str,
        names: &[S],
    ) -> Option<String> {
        let summary = bounded_name_summary(names);
        self.unknown.as_ref().map(|unknown| match unknown {
            UnknownCells::MetaUnread { error } => format!(
                "{label}: project meta for {project} unread ({error}), so the cells for {summary} are unknown"
            ),
            UnknownCells::NoJudgedArchCell => format!(
                "{label}: {project} meta carries no repository cell on a judged arch, so reverse dependencies of {summary} are unproven"
            ),
        })
    }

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
        self.judge_excluding(obs, project, package, package, "delete-rdeps")
    }

    /// Judge one name against these resolved cells, excluding
    /// dependents whose name or source is `exclude_source`
    /// (the submitted package's own flavors: their build
    /// requirement is rebuilt from the candidate, and the
    /// build leg judges that build). `label` prefixes the
    /// reason (`delete-rdeps` for deletes, `rdeps` for the
    /// gate leg). Clear only when every cell was read and none
    /// names another dependent. Dependent when any cell names
    /// one. Unknown when the cells could not be resolved or a
    /// cell cannot be read. `Err` only for an auth rejection,
    /// which the caller must stop on rather than judge past.
    pub(crate) fn judge_excluding(
        &self,
        obs: &SshObsClient,
        project: &str,
        package: &str,
        exclude_source: &str,
        label: &str,
    ) -> Result<DeleteRdepsOutcome, GeectlError> {
        let judged =
            self.judge_names(obs, project, &[package.to_string()], exclude_source, label)?;
        if !judged.failures.is_empty() {
            return Ok(DeleteRdepsOutcome::Dependent {
                reason: judged.failures.join("; "),
            });
        }
        if !judged.unknowns.is_empty() {
            return Ok(DeleteRdepsOutcome::Unknown {
                reason: judged.unknowns.join("; "),
            });
        }
        Ok(DeleteRdepsOutcome::Clear)
    }

    /// Judge every name in `names` against these resolved
    /// cells, excluding dependents whose name or source is
    /// `exclude_source`. A proven dependent is a failure naming
    /// it; a project whose cells cannot be resolved and each
    /// unread cell are reported once for the whole name set
    /// with a bounded name summary, never once per name. `Err`
    /// only for an auth rejection.
    fn judge_names(
        &self,
        obs: &SshObsClient,
        project: &str,
        names: &[String],
        exclude_source: &str,
        label: &str,
    ) -> Result<JudgedNames, GeectlError> {
        if let Some(reason) = self.unknown_reason(project, label, names) {
            return Ok(JudgedNames {
                failures: Vec::new(),
                unknowns: vec![reason],
            });
        }
        let mut failures: Vec<String> = Vec::new();
        // Unread cells by cell and error kind (the error text
        // names the package, so it differs per name), with the
        // names each one leaves unproven: one reason per unread
        // cell for the whole set, not one per name.
        let mut unread: BTreeMap<String, Vec<(ErrorKind, String, Vec<String>)>> = BTreeMap::new();
        for package in names {
            let mut dependents: BTreeSet<String> = BTreeSet::new();
            for (repository, arch) in &self.cells {
                match crate::error::guarded_geectl(|| {
                    obs.whatdependson(project, repository, arch, package)
                }) {
                    Ok(deps) => {
                        for dep in deps {
                            // The excluded source's own dependents
                            // are skipped: a self build-requirement
                            // dies with the delete / is rebuilt from
                            // the candidate. A dependent merely named
                            // like the dropped name, from another
                            // source, still breaks.
                            if dep.name == exclude_source
                                || dep.source.as_deref() == Some(exclude_source)
                            {
                                continue;
                            }
                            dependents.insert(format!("{} ({repository}/{arch})", dep.name));
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
                    Err(error) => {
                        let groups = unread.entry(format!("{repository}/{arch}")).or_default();
                        match groups.iter_mut().find(|(kind, _, _)| *kind == error.kind()) {
                            Some((_, _, names)) => names.push(package.clone()),
                            None => groups.push((
                                error.kind(),
                                error.to_string(),
                                vec![package.clone()],
                            )),
                        }
                    }
                }
            }
            if !dependents.is_empty() {
                let dependents: Vec<&String> = dependents.iter().collect();
                failures.push(format!(
                    "{label}: {} still build-require {package} in {project}",
                    bounded_name_summary(&dependents)
                ));
            }
        }
        let unknowns = unread
            .into_iter()
            .flat_map(|(cell, groups)| {
                groups.into_iter().map(move |(_, error, names)| {
                    format!(
                        "{label}: reverse dependencies of {} in {project} unread for {cell} ({error})",
                        bounded_name_summary(&names)
                    )
                })
            })
            .collect();
        Ok(JudgedNames { failures, unknowns })
    }
}

/// The judged verdicts for one project's name set: proven
/// dependents, and the evidence that could not be read. A
/// failure dominates an unknown at the caller.
struct JudgedNames {
    failures: Vec<String>,
    unknowns: Vec<String>,
}

/// Judge deleting `package` from `project` in one call:
/// resolve the project's cells, then judge against them. A
/// caller deleting several packages from one project
/// resolves once with [`resolve_rdeps_cells`] and
/// judges each package against the resolved cells instead.
pub(crate) fn delete_rdeps_outcome(
    obs: &SshObsClient,
    project: &str,
    package: &str,
) -> Result<DeleteRdepsOutcome, GeectlError> {
    resolve_rdeps_cells(obs, project)?.judge(obs, project, package)
}

/// The binary/subpackage names the target provides that the
/// candidate drops, one set per target graph in graph order:
/// each graph's submitted entry (the release project and, for
/// maintenance, its base) names that graph's target set — the
/// submitted name plus its subpackages — and the candidate
/// entry's subpackages name the candidate set, with the
/// candidate alias (a renamed devel package, a dotted
/// maintenance source) counting as providing the submitted
/// name. Each set is judged only in its own graph's project:
/// a name dropped in one project and provided by another
/// source in the other is still provided there, so judging
/// the union everywhere would fail the filing over the other
/// project's still-existing name and its dependents. A target
/// entry absent from a graph drops nothing in that graph; a
/// target entry absent from every graph is a package new to
/// the target. `Err` is the Unknown reason, never an empty drop
/// set: no graph at all, an empty target graph (a successful
/// read that named no packages is missing evidence, distinct
/// from a populated graph without the submitted package), a
/// duplicate target entry, an empty subpackage list on either
/// entry (the graph read named no binaries, so the name set
/// is unread, not empty), an empty name token, or a dropped
/// name another source also provides in the same graph (a
/// shared subpackage, a name matching another source, or the
/// submitted name itself claimed by another source): that
/// provider remains, so the drop is not proven and attributing
/// it to the candidate could fail a filing over a name that
/// still exists. A name the candidate still provides is no
/// drop, so its ambiguous target ownership does not block; a
/// provider in a different target graph provides the name in
/// that graph's project, where the name derives no drop and
/// is not judged, so it does not make this graph's drop
/// ambiguous either.
pub(crate) fn dropped_names(
    graphs: &[Vec<PackageDeps>],
    submitted: &str,
    candidate_subpackages: &[String],
    candidate_alias: &str,
) -> Result<Vec<Vec<String>>, String> {
    if submitted.is_empty() {
        return Err("no submitted package names the rdeps leg".to_string());
    }
    if graphs.is_empty() {
        return Err(format!(
            "no target build dependency graph names {submitted}: its provided names are unread, not empty"
        ));
    }
    if candidate_subpackages.is_empty() {
        return Err(format!(
            "candidate entry for {submitted} lists no subpackages: its provided names are unread, not empty"
        ));
    }
    if candidate_subpackages.iter().any(|name| name.is_empty()) {
        return Err(format!(
            "candidate entry for {submitted} lists an empty subpackage name"
        ));
    }
    let mut candidate_names: BTreeSet<&str> =
        candidate_subpackages.iter().map(String::as_str).collect();
    if candidate_names.contains(candidate_alias) {
        candidate_names.insert(submitted);
    }
    let mut dropped_per_graph: Vec<Vec<String>> = Vec::new();
    for graph in graphs {
        if graph.is_empty() {
            return Err(format!(
                "target build dependency graph is empty: the provided names of {submitted} are unread, not a package new to the target"
            ));
        }
        let mut entries = graph.iter().filter(|entry| entry.name == submitted);
        let Some(entry) = entries.next() else {
            dropped_per_graph.push(Vec::new());
            continue;
        };
        {
            if entries.next().is_some() {
                return Err(format!(
                    "target build dependency graph lists {submitted} twice"
                ));
            }
            if entry.subpackages.is_empty() {
                return Err(format!(
                    "target entry for {submitted} lists no subpackages: its provided names are unread, not empty"
                ));
            }
            if entry.subpackages.iter().any(|name| name.is_empty()) {
                return Err(format!(
                    "target entry for {submitted} lists an empty subpackage name"
                ));
            }
            let graph_target_names: BTreeSet<&str> = std::iter::once(submitted)
                .chain(entry.subpackages.iter().map(String::as_str))
                .collect();
            // Names of this graph's submitted entry that another
            // source in the same graph also provides, by name,
            // with the other providers: conflicting ownership,
            // as `crate::build_cycle` reads it.
            let mut ambiguous: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for other in graph.iter().filter(|other| other.name != submitted) {
                let provided = std::iter::once(other.name.as_str())
                    .chain(other.subpackages.iter().map(String::as_str));
                for name in provided {
                    if graph_target_names.contains(name) {
                        let owner = if other.name.is_empty() {
                            "an unnamed package".to_string()
                        } else {
                            other.name.clone()
                        };
                        ambiguous.entry(name.to_string()).or_default().insert(owner);
                    }
                }
            }
            let dropped: Vec<String> = graph_target_names
                .into_iter()
                .filter(|name| !candidate_names.contains(name))
                .map(str::to_string)
                .collect();
            for name in &dropped {
                if let Some(owners) = ambiguous.get(name) {
                    let owners: Vec<&String> = owners.iter().collect();
                    return Err(format!(
                        "{name} is claimed by both {submitted} and {} in the target graph, so dropping it is not proven",
                        bounded_name_summary(&owners)
                    ));
                }
            }
            dropped_per_graph.push(dropped);
        }
    }
    Ok(dropped_per_graph)
}

/// The `rdeps` gate outcome for one filing: each target
/// project's dropped names (`dropped_per_project`, aligned
/// with `projects`) judged through `whatdependson` in every
/// repository cell on a judged arch of that project only (the
/// same cell resolution as the delete judge), excluding the
/// submitted package's own dependents. A name dropped in one
/// project is not judged in another, where another source
/// may still provide it. A proven dependent on any dropped
/// name is Fail naming it and dominates unread evidence; an
/// unread meta or cell with no proven dependent is Unknown,
/// never Pass — each reported once for the project's whole
/// dropped set, with the other projects still judged; no
/// dropped name anywhere is Pass with no query; dropped sets
/// that do not align with the projects are Unknown, never
/// Pass over unjudged names. An auth rejection propagates as
/// an error.
pub(crate) fn dropped_names_outcome(
    obs: &SshObsClient,
    projects: &[String],
    submitted: &str,
    dropped_per_project: &[Vec<String>],
) -> Result<CheckOutcome, GeectlError> {
    if dropped_per_project.iter().all(|dropped| dropped.is_empty()) {
        return Ok(CheckOutcome::Pass);
    }
    if projects.len() != dropped_per_project.len() {
        return Ok(CheckOutcome::Unknown {
            reason: format!(
                "rdeps: {} dropped-name sets do not align with {} target projects for {submitted}, so reverse dependencies are unproven",
                dropped_per_project.len(),
                projects.len()
            ),
        });
    }
    let mut failures: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    for (project, dropped) in projects.iter().zip(dropped_per_project) {
        if dropped.is_empty() {
            continue;
        }
        let cells = resolve_rdeps_cells(obs, project)?;
        let judged = cells.judge_names(obs, project, dropped, submitted, "rdeps")?;
        failures.extend(judged.failures);
        unknowns.extend(judged.unknowns);
    }
    if !failures.is_empty() {
        return Ok(CheckOutcome::Fail {
            reason: failures.join("; "),
        });
    }
    if !unknowns.is_empty() {
        return Ok(CheckOutcome::Unknown {
            reason: unknowns.join("; "),
        });
    }
    Ok(CheckOutcome::Pass)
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
        let cells = resolve_rdeps_cells(&obs, "home:alice").unwrap();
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
        // first MAX_NAMED_IN_REASON (sorted) and folds the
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

    fn graph_pkg(name: &str, subpackages: &[&str]) -> PackageDeps {
        PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: Vec::new(),
            subpackages: subpackages.iter().map(|sub| sub.to_string()).collect(),
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn dropped_names_derives_the_dropped_set() {
        let graphs = vec![vec![
            graph_pkg("foo", &["foo", "libfoo1", "foo-devel"]),
            graph_pkg("bar", &["bar"]),
        ]];
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["foo", "foo-devel"]), "foo").unwrap(),
            vec![names(&["libfoo1"])]
        );
        // No drop: the candidate provides every target name.
        assert_eq!(
            dropped_names(
                &graphs,
                "foo",
                &names(&["foo", "libfoo1", "foo-devel", "libfoo2"]),
                "foo"
            )
            .unwrap(),
            vec![Vec::<String>::new()]
        );
        // New to the target: no entry, nothing dropped.
        assert_eq!(
            dropped_names(&graphs, "baz", &names(&["baz"]), "baz").unwrap(),
            vec![Vec::<String>::new()]
        );
        // A renamed candidate providing its alias name counts
        // as providing the submitted name, not as dropping it.
        assert_eq!(
            dropped_names(
                &graphs,
                "foo",
                &names(&["python-foo", "libfoo1", "foo-devel"]),
                "python-foo"
            )
            .unwrap(),
            vec![Vec::<String>::new()]
        );
        // Dropping the main binary name is a dropped name.
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["libfoo1", "foo-devel"]), "foo").unwrap(),
            vec![names(&["foo"])]
        );
    }

    #[test]
    fn dropped_names_unread_name_sets_are_unknown() {
        // No graph at all: no evidence was read, so the name
        // set is unread, not a new package with no drop.
        assert!(dropped_names(&[], "foo", &names(&["foo"]), "foo").is_err());
        let graphs = vec![vec![graph_pkg("foo", &["foo"])]];
        // Candidate lists no subpackages: unread, not empty.
        assert!(dropped_names(&graphs, "foo", &[], "foo").is_err());
        // Target entry lists no subpackages.
        let graphs = vec![vec![graph_pkg("foo", &[])]];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        // Duplicate target entry.
        let graphs = vec![vec![graph_pkg("foo", &["foo"]), graph_pkg("foo", &["foo"])]];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        // An empty target graph is a successful read that
        // named no packages: missing evidence, distinct from
        // a populated graph without the submitted package
        // (a package new to the target). Sole, and beside a
        // populated graph either way, it proves no drop set.
        let graphs = vec![Vec::new()];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        let graphs = vec![vec![graph_pkg("foo", &["foo", "libfoo1"])], Vec::new()];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        let graphs = vec![Vec::new(), vec![graph_pkg("bar", &["bar"])]];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        // Empty name tokens on either side.
        let graphs = vec![vec![graph_pkg("foo", &["foo", ""])]];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        let graphs = vec![vec![graph_pkg("foo", &["foo"])]];
        assert!(dropped_names(&graphs, "foo", &names(&["foo", ""]), "foo").is_err());
    }

    #[test]
    fn dropped_name_with_dependent_fails_naming_it() {
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                "<builddepinfo><package name=\"bar\"><pkgdep>libfoo1</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "libfoo1"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(
            &obs,
            &names(&["openSUSE:Factory"]),
            "foo",
            &[names(&["libfoo1"])],
        )
        .unwrap()
        {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("bar (standard/x86_64)"), "{reason}");
                assert!(reason.contains("libfoo1"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn dropped_name_unread_cell_is_unknown_never_pass() {
        // No canned aarch64 read: the cell is unread.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert!(matches!(
            dropped_names_outcome(
                &obs,
                &names(&["openSUSE:Factory"]),
                "foo",
                &[names(&["libfoo1"])]
            )
            .unwrap(),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn no_dropped_name_passes_with_no_query() {
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            dropped_names_outcome(&obs, &names(&["openSUSE:Factory"]), "foo", &[]).unwrap(),
            CheckOutcome::Pass
        );
        assert!(http.authed_gets().is_empty(), "{:?}", http.authed_gets());
    }

    #[test]
    fn own_dependent_on_dropped_name_does_not_block() {
        // The submitted package's own flavor build-requires the
        // dropped subpackage: rebuilt from the candidate, so
        // the build leg judges it, not this leg. A dependent
        // from another source named like the dropped name
        // still blocks.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                "<builddepinfo><package name=\"foo:tests\"><source>foo</source><pkgdep>libfoo1</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "libfoo1"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            dropped_names_outcome(
                &obs,
                &names(&["openSUSE:Factory"]),
                "foo",
                &[names(&["libfoo1"])]
            )
            .unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn dropped_names_are_per_target_graph() {
        // Maintenance shape: the release graph and the base
        // graph name different subpackages; each graph derives
        // its own dropped set, judged only in its project, so
        // a name only the base provides derives as dropped
        // there and nowhere else.
        let graphs = vec![
            vec![graph_pkg("foo", &["foo", "libfoo1"])],
            vec![graph_pkg("foo", &["foo", "libfoo-old", "foo-devel"])],
        ];
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["foo"]), "foo").unwrap(),
            vec![names(&["libfoo1"]), names(&["foo-devel", "libfoo-old"])]
        );
        // Absent from one graph, present in the other: no drop
        // in the absent graph, the drop in the present one.
        let graphs = vec![
            vec![graph_pkg("bar", &["bar"])],
            vec![graph_pkg("foo", &["foo", "libfoo1"])],
        ];
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["foo"]), "foo").unwrap(),
            vec![Vec::<String>::new(), names(&["libfoo1"])]
        );
    }

    #[test]
    fn dropped_names_ambiguous_provider_is_unknown() {
        // A name the submitted source and another source both
        // provide in the same graph is not a proven drop: the
        // other provider remains, so attributing the drop to
        // the candidate could fail a filing over a name that
        // still exists. Unknown, never a judged drop.
        // Shared subpackage.
        let graphs = vec![vec![
            graph_pkg("foo", &["foo", "libx"]),
            graph_pkg("bar", &["bar", "libx"]),
        ]];
        let err = dropped_names(&graphs, "foo", &names(&["foo"]), "foo").unwrap_err();
        assert!(err.contains("libx"), "{err}");
        assert!(err.contains("bar"), "{err}");
        // A dropped name matching another source package.
        let graphs = vec![vec![
            graph_pkg("foo", &["foo", "bar"]),
            graph_pkg("bar", &["bar"]),
        ]];
        let err = dropped_names(&graphs, "foo", &names(&["foo"]), "foo").unwrap_err();
        assert!(err.contains("bar"), "{err}");
        // The submitted name itself claimed by another source.
        let graphs = vec![vec![
            graph_pkg("foo", &["foo", "libfoo1"]),
            graph_pkg("bar", &["bar", "foo"]),
        ]];
        let err = dropped_names(&graphs, "foo", &names(&["libfoo1"]), "foo").unwrap_err();
        assert!(err.contains("foo"), "{err}");
        assert!(err.contains("bar"), "{err}");
        // Ambiguous in one target graph beside a clean one:
        // still not a proven drop.
        let graphs = vec![
            vec![graph_pkg("foo", &["foo", "libx"])],
            vec![
                graph_pkg("foo", &["foo", "libx"]),
                graph_pkg("bar", &["bar", "libx"]),
            ],
        ];
        assert!(dropped_names(&graphs, "foo", &names(&["foo"]), "foo").is_err());
        // A name the candidate still provides is no drop, so
        // its ambiguous target ownership proves nothing either
        // way and does not block the leg.
        let graphs = vec![vec![
            graph_pkg("foo", &["foo", "libx"]),
            graph_pkg("bar", &["bar", "libx"]),
        ]];
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["foo", "libx"]), "foo").unwrap(),
            vec![Vec::<String>::new()]
        );
        // Another provider in a different target graph (the
        // base project) provides the name there, where it
        // derives no drop and is not judged; this graph's
        // drop still derives for this graph's project only.
        let graphs = vec![
            vec![graph_pkg("foo", &["foo", "libx"])],
            vec![
                graph_pkg("foo", &["foo"]),
                graph_pkg("bar", &["bar", "libx"]),
            ],
        ];
        assert_eq!(
            dropped_names(&graphs, "foo", &names(&["foo"]), "foo").unwrap(),
            vec![names(&["libx"]), Vec::<String>::new()]
        );
        // The ambiguous-owner reason is bounded like every
        // other reason line: 30 owners, 20 named, 10 folded.
        let mut graph = vec![graph_pkg("foo", &["foo", "libx"])];
        for n in 0..30 {
            graph.push(graph_pkg(
                &format!("bar{n:02}"),
                &[&format!("bar{n:02}"), "libx"],
            ));
        }
        let err = dropped_names(&[graph], "foo", &names(&["foo"]), "foo").unwrap_err();
        assert!(err.contains("bar00"), "{err}");
        assert!(err.contains("bar19"), "{err}");
        assert!(!err.contains("bar20"), "{err}");
        assert!(err.contains("10 more"), "{err}");
    }

    #[test]
    fn unread_project_meta_is_reported_once_per_project() {
        // The unread project is one failure, not one per
        // dropped name: the reason carries the project error
        // once with a bounded name summary, and the other
        // project is still judged (clear here, so Unknown).
        let dropped: Vec<String> = (0..25).map(|n| format!("libfoo{n:02}")).collect();
        let mut http = FakeHttpClient::new().with(&meta_url("openSUSE:Factory"), factory_meta());
        for name in &dropped {
            for arch in ["x86_64", "aarch64"] {
                http = http.with(
                    &rdeps_url("openSUSE:Factory", "standard", arch, name),
                    "<builddepinfo/>",
                );
            }
        }
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(
            &obs,
            &names(&["openSUSE:Leap:16.0", "openSUSE:Factory"]),
            "foo",
            &[dropped, names(&["libfoo00"])],
        )
        .unwrap()
        {
            CheckOutcome::Unknown { reason } => {
                assert_eq!(reason.matches("project meta for").count(), 1, "{reason}");
                assert!(reason.contains("openSUSE:Leap:16.0"), "{reason}");
                assert!(reason.contains("libfoo00"), "{reason}");
                assert!(reason.contains("libfoo19"), "{reason}");
                assert!(!reason.contains("libfoo20"), "{reason}");
                assert!(reason.contains("5 more"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
        // The no-judged-arch-cell project failure is the same
        // per-project shape: once, with the names summarized.
        let http = FakeHttpClient::new().with(
            &meta_url("home:alice"),
            "<project name=\"home:alice\"><repository name=\"standard\">\
             <arch>ppc64le</arch></repository></project>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(
            &obs,
            &names(&["home:alice"]),
            "foo",
            &[names(&["libfoo1", "libfoo2", "foo-devel"])],
        )
        .unwrap()
        {
            CheckOutcome::Unknown { reason } => {
                assert_eq!(
                    reason
                        .matches("no repository cell on a judged arch")
                        .count(),
                    1,
                    "{reason}"
                );
                assert!(reason.contains("libfoo1"), "{reason}");
                assert!(reason.contains("foo-devel"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn dependent_named_like_dropped_name_from_other_source_blocks() {
        // The exclusion is by source, not by dependent name:
        // the submitted package's own flavor is skipped, but a
        // dependent named like the dropped name from another
        // source still breaks.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                "<builddepinfo>\
                 <package name=\"foo:tests\"><source>foo</source><pkgdep>libfoo1</pkgdep></package>\
                 <package name=\"libfoo1\"><source>bar</source><pkgdep>libfoo1</pkgdep></package>\
                 </builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "libfoo1"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(
            &obs,
            &names(&["openSUSE:Factory"]),
            "foo",
            &[names(&["libfoo1"])],
        )
        .unwrap()
        {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("libfoo1 (standard/x86_64)"), "{reason}");
                assert!(!reason.contains("foo:tests"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn multi_project_fail_dominates_unknown() {
        // Maintenance shape: the base project is unread (no
        // canned meta) and the release project proves a
        // dependent; the proven Fail dominates the Unknown
        // even though the unread project is judged first.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                "<builddepinfo><package name=\"bar\"><pkgdep>libfoo1</pkgdep></package></builddepinfo>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "libfoo1"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(
            &obs,
            &names(&["openSUSE:Leap:16.0", "openSUSE:Factory"]),
            "foo",
            &[names(&["libfoo1"]), names(&["libfoo1"])],
        )
        .unwrap()
        {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("bar (standard/x86_64)"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn dropped_name_is_judged_only_in_its_own_project() {
        // libx is dropped in Factory and provided by bar in
        // Leap, where it derives no drop: Leap is not judged
        // at all (no meta read), so a dependent on bar's
        // still-existing libx there cannot fail the filing.
        // The Factory drop judges clear, so the leg passes.
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libx"),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url("openSUSE:Factory", "standard", "aarch64", "libx"),
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert_eq!(
            dropped_names_outcome(
                &obs,
                &names(&["openSUSE:Factory", "openSUSE:Leap:16.0"]),
                "foo",
                &[names(&["libx"]), Vec::new()],
            )
            .unwrap(),
            CheckOutcome::Pass
        );
        assert!(
            !http
                .authed_gets()
                .iter()
                .any(|url| url.contains("openSUSE:Leap:16.0")),
            "{:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn unread_cell_is_reported_once_per_cell() {
        // The unread aarch64 cell leaves every dropped name
        // unproven: one reason naming the cell once with a
        // bounded name summary, not one reason per name.
        let dropped: Vec<String> = (0..25).map(|n| format!("libfoo{n:02}")).collect();
        let mut http = FakeHttpClient::new().with(&meta_url("openSUSE:Factory"), factory_meta());
        for name in &dropped {
            http = http.with(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", name),
                "<builddepinfo/>",
            );
        }
        let obs = crate::test_support::test_obs_client(&http);
        match dropped_names_outcome(&obs, &names(&["openSUSE:Factory"]), "foo", &[dropped]).unwrap()
        {
            CheckOutcome::Unknown { reason } => {
                assert_eq!(
                    reason.matches("unread for standard/aarch64").count(),
                    1,
                    "{reason}"
                );
                assert!(reason.contains("libfoo00"), "{reason}");
                assert!(reason.contains("libfoo19"), "{reason}");
                assert!(!reason.contains("libfoo20"), "{reason}");
                assert!(reason.contains("5 more"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn dropped_names_without_projects_is_unknown_never_pass() {
        // A dropped name with no project to judge it in is
        // unproven, never a pass over zero cells.
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        assert!(matches!(
            dropped_names_outcome(&obs, &[], "foo", &[names(&["libfoo1"])]).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
        assert!(http.authed_gets().is_empty(), "{:?}", http.authed_gets());
    }

    #[test]
    fn dropped_name_auth_rejection_propagates() {
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new()
            .with(&meta_url("openSUSE:Factory"), factory_meta())
            .with_status(
                &rdeps_url("openSUSE:Factory", "standard", "x86_64", "libfoo1"),
                401,
                "",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let err = dropped_names_outcome(
            &obs,
            &names(&["openSUSE:Factory"]),
            "foo",
            &[names(&["libfoo1"])],
        )
        .expect_err("auth rejection on a cell must propagate");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let _ = crate::error::take_auth_rejection();
    }
}
