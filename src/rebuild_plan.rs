//! Leaf rebuild-on-dependency-change planner: dry-run only.
//!
//! A package whose build dependencies changed since its last
//! successful build is stale. OBS marks the whole result cell
//! dirty (marked for re-scheduling, state may already be
//! stale), so a dirty cell carrying a `succeeded` package
//! status is the stale evidence this planner reads. A leaf
//! package — nothing in the same cell build-requires it, proven
//! through geectl's `whatdependson` leaf — is the safe rebuild
//! unit: rebuilding it cascades to nothing in that cell
//! (dependents in other cells or projects are not judged).
//!
//! This module plans and never triggers. The scheduler already
//! marks dirty cells for re-scheduling; whether it ever leaves
//! a stale leaf unbuilt long enough to justify an automated
//! trigger is NOT-PROVEN, so no trigger surface exists here.
//! The plan is capped and fail-closed: foreign or unsettled
//! cells, conflicting duplicate cells, and unread dependent
//! evidence never produce a candidate, and every exclusion is
//! counted in the plan instead of silently dropped.

use crate::credential_policy::SshObsClient;
use geectl::error::GeectlError;
use geectl::obs::{BuildResult, ResultsQuery};
use serde::Serialize;
use std::collections::BTreeMap;

/// Most leaf rebuilds one project plan lists. The cap bounds
/// the plan (and any future trigger batch) per project.
pub const MAX_LEAF_REBUILDS_PER_PROJECT: usize = 32;

/// Most stale candidates whose dependents are read per
/// project. Bounds the `whatdependson` fan-out; candidates
/// past the scan cap are counted truncated, never assumed
/// leaves.
pub const MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT: usize = 128;

/// One planned leaf rebuild: a stale succeeded package with no
/// dependents in its cell. Dry-run evidence only; nothing in
/// this crate triggers the rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeafRebuildCandidate {
    /// The swept project.
    pub project: String,
    /// The repository carrying the stale cell.
    pub repository: String,
    /// The architecture carrying the stale cell.
    pub arch: String,
    /// The stale leaf package (multibuild flavor kept).
    pub package: String,
}

/// The dry-run leaf rebuild plan for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeafRebuildPlan {
    /// The swept project.
    pub project: String,
    /// Always true: the planner triggers nothing.
    pub dry_run: bool,
    /// The cap applied to `candidates`.
    pub cap: usize,
    /// Proven stale leaves, sorted by repository, arch, then
    /// package, at most `cap` entries.
    pub candidates: Vec<LeafRebuildCandidate>,
    /// Stale candidates not listed because the plan cap or the
    /// dependent-check scan cap cut them.
    pub truncated: usize,
    /// Stale candidates excluded because dependents exist in
    /// the cell: not leaves, rebuilding would cascade.
    pub non_leaf: usize,
    /// Cells or statuses that carried no usable evidence:
    /// foreign project, unsettled repository state, or
    /// conflicting duplicate cells for one package.
    pub unproven: usize,
}

/// The stale candidates in one project's build-results matrix,
/// before leaf proof: dirty cells in a settled repository
/// state carrying a `succeeded` status. Every other shape is
/// excluded and, where the evidence is unusable rather than
/// merely not stale, counted unproven. Conflicting duplicates
/// (one package cell both stale-succeeded and anything else)
/// fail closed: excluded and counted unproven.
fn stale_candidates(project: &str, cells: &[BuildResult]) -> (Vec<LeafRebuildCandidate>, usize) {
    // (repository, arch, package) -> stale-succeeded sighting
    // and conflicting sighting. Conflict is order-independent:
    // any sighting of the identity that is not itself
    // stale-succeeded in a settled cell — another status, a
    // clean cell, or an unsettled repository state in the same
    // project — poisons the identity, before or after the
    // stale sighting. Foreign-project cells are not evidence
    // about this project and never poison it.
    let mut seen: BTreeMap<(String, String, String), (bool, bool)> = BTreeMap::new();
    let mut unproven = 0usize;
    for cell in cells {
        if cell.project != project {
            unproven += cell.statuses.len();
            continue;
        }
        let settled = crate::scope::repository_is_settled_evidence(&cell.code);
        for status in &cell.statuses {
            if status.package.is_empty() {
                unproven += 1;
                continue;
            }
            let key = (
                cell.repository.clone(),
                cell.arch.clone(),
                status.package.clone(),
            );
            let entry = seen.entry(key).or_insert((false, false));
            if settled && cell.dirty && status.code == "succeeded" {
                entry.0 = true;
            } else {
                if !settled {
                    unproven += 1;
                }
                entry.1 = true;
            }
        }
    }
    let mut candidates = Vec::new();
    for ((repository, arch, package), (stale, conflict)) in seen {
        if stale && conflict {
            unproven += 1;
        } else if stale {
            candidates.push(LeafRebuildCandidate {
                project: project.to_string(),
                repository,
                arch,
                package,
            });
        }
    }
    (candidates, unproven)
}

/// Plan leaf rebuilds for one project from its build-results
/// matrix, proving leaf status through `dependents` (the
/// reverse-dependency names in the candidate's cell). An empty
/// dependent list proves a leaf; a non-empty list excludes
/// the candidate as non-leaf; an error fails the whole plan —
/// unread evidence never reads as a leaf. At most
/// [`MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT`] candidates are
/// checked and at most `cap` (clamped to
/// [`MAX_LEAF_REBUILDS_PER_PROJECT`]) are listed; the rest are
/// counted truncated.
pub fn plan_leaf_rebuilds(
    project: &str,
    cells: &[BuildResult],
    cap: usize,
    dependents: impl Fn(&LeafRebuildCandidate) -> Result<Vec<String>, GeectlError>,
) -> Result<LeafRebuildPlan, GeectlError> {
    let cap = cap.min(MAX_LEAF_REBUILDS_PER_PROJECT);
    let (stale, unproven) = stale_candidates(project, cells);
    let mut plan = LeafRebuildPlan {
        project: project.to_string(),
        dry_run: true,
        cap,
        candidates: Vec::new(),
        truncated: 0,
        non_leaf: 0,
        unproven,
    };
    for (index, candidate) in stale.into_iter().enumerate() {
        if plan.candidates.len() >= cap || index >= MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT {
            plan.truncated += 1;
            continue;
        }
        if dependents(&candidate)?.is_empty() {
            plan.candidates.push(candidate);
        } else {
            plan.non_leaf += 1;
        }
    }
    Ok(plan)
}

/// The base package of a status name: multibuild flavors
/// travel as `pkg:flavor` and dependents are read for `pkg`.
fn base_package(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

/// Read one project's build results and plan its leaf
/// rebuilds, dry-run only. Credentials are required by the
/// client type (SSH-only policy at construction); every read
/// is a read — results matrix and `whatdependson` — and any
/// read failure fails the plan whole instead of planning on
/// partial evidence.
pub fn sweep_leaf_rebuild_plan(
    obs: &SshObsClient,
    project: &str,
) -> Result<LeafRebuildPlan, GeectlError> {
    let results = crate::error::guarded_geectl(|| {
        obs.results(
            project,
            &ResultsQuery {
                multibuild: true,
                locallink: true,
                ..Default::default()
            },
        )
    })?;
    plan_leaf_rebuilds(
        project,
        &results.results,
        MAX_LEAF_REBUILDS_PER_PROJECT,
        |candidate| {
            let deps = crate::error::guarded_geectl(|| {
                obs.whatdependson(
                    project,
                    &candidate.repository,
                    &candidate.arch,
                    base_package(&candidate.package),
                )
            })?;
            // A self build-requirement is not a dependent leaf
            // blocker: the package rebuilds from itself.
            let base = base_package(&candidate.package);
            Ok(deps
                .into_iter()
                .filter(|dep| dep.name != base && dep.source.as_deref() != Some(base))
                .map(|dep| dep.name)
                .collect())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::error::ErrorKind;
    use geectl::obs::PackageBuildStatus;

    fn cell(
        project: &str,
        repository: &str,
        code: &str,
        dirty: bool,
        statuses: &[(&str, &str)],
    ) -> BuildResult {
        BuildResult {
            project: project.to_string(),
            repository: repository.to_string(),
            arch: "x86_64".to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses: statuses
                .iter()
                .map(|(package, code)| PackageBuildStatus {
                    package: package.to_string(),
                    code: code.to_string(),
                    details: None,
                })
                .collect(),
        }
    }

    fn no_dependents(_: &LeafRebuildCandidate) -> Result<Vec<String>, GeectlError> {
        Ok(Vec::new())
    }

    #[test]
    fn dirty_succeeded_leaf_is_planned_clean_and_failed_are_not() {
        let cells = vec![
            cell(
                "devel:foo",
                "standard",
                "published",
                true,
                &[("leaf", "succeeded"), ("broken", "failed")],
            ),
            cell(
                "devel:foo",
                "other",
                "published",
                false,
                &[("fresh", "succeeded")],
            ),
        ];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert!(plan.dry_run);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].package, "leaf");
        assert_eq!(plan.truncated, 0);
        assert_eq!(plan.non_leaf, 0);
        assert_eq!(plan.unproven, 0);
    }

    #[test]
    fn non_leaf_and_unread_dependents_never_plan() {
        let cells = vec![cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("lib", "succeeded")],
        )];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            Ok(vec!["consumer".to_string()])
        })
        .unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.non_leaf, 1);
        // Unread dependent evidence fails the plan whole.
        let err = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            Err(GeectlError::new(
                ErrorKind::InternalError,
                "unread".to_string(),
            ))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InternalError);
    }

    #[test]
    fn foreign_unsettled_and_conflicting_cells_are_unproven() {
        let cells = vec![
            cell(
                "other:project",
                "standard",
                "published",
                true,
                &[("foreign", "succeeded")],
            ),
            cell(
                "devel:foo",
                "standard",
                "scheduling",
                true,
                &[("waiting", "succeeded")],
            ),
            // Same package cell stale-succeeded and clean:
            // conflicting evidence, excluded.
            cell(
                "devel:foo",
                "standard",
                "published",
                true,
                &[("dup", "succeeded")],
            ),
            cell(
                "devel:foo",
                "standard",
                "published",
                false,
                &[("dup", "succeeded")],
            ),
        ];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.unproven, 3);
    }

    #[test]
    fn plan_cap_and_scan_cap_truncate_with_counts() {
        let statuses: Vec<(String, String)> = (0..40)
            .map(|i| (format!("pkg{i:02}"), "succeeded".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = statuses
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        let cells = vec![cell("devel:foo", "standard", "published", true, &refs)];
        // Cap above the maximum clamps to the maximum.
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 1000, no_dependents).unwrap();
        assert_eq!(plan.cap, MAX_LEAF_REBUILDS_PER_PROJECT);
        assert_eq!(plan.candidates.len(), MAX_LEAF_REBUILDS_PER_PROJECT);
        assert_eq!(plan.truncated, 40 - MAX_LEAF_REBUILDS_PER_PROJECT);
        // A zero cap plans nothing and truncates everything.
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 0, no_dependents).unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.truncated, 40);
    }

    #[test]
    fn conflicting_duplicate_poisons_in_either_order() {
        for code in ["failed", "succeeded", "building", "disabled"] {
            for dirty_first in [true, false] {
                let stale = cell(
                    "devel:foo",
                    "standard",
                    "published",
                    true,
                    &[("dup", "succeeded")],
                );
                let other = cell(
                    "devel:foo",
                    "standard",
                    "published",
                    false,
                    &[("dup", code)],
                );
                let cells = if dirty_first {
                    vec![stale, other]
                } else {
                    vec![other, stale]
                };
                let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
                assert!(
                    plan.candidates.is_empty(),
                    "{code} dirty_first={dirty_first}"
                );
                assert_eq!(plan.unproven, 1, "{code} dirty_first={dirty_first}");
            }
        }
        // An unsettled same-project duplicate poisons too, in
        // either order; a foreign duplicate never does.
        let stale = cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("dup", "succeeded")],
        );
        let unsettled = cell(
            "devel:foo",
            "standard",
            "scheduling",
            true,
            &[("dup", "succeeded")],
        );
        for cells in [
            vec![stale.clone(), unsettled.clone()],
            vec![unsettled, stale.clone()],
        ] {
            let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
            assert!(plan.candidates.is_empty());
        }
        let foreign = cell(
            "other:project",
            "standard",
            "published",
            false,
            &[("dup", "failed")],
        );
        let plan = plan_leaf_rebuilds("devel:foo", &[foreign, stale], 32, no_dependents).unwrap();
        assert_eq!(plan.candidates.len(), 1);
    }

    #[test]
    fn dependent_check_scan_cap_bounds_fan_out() {
        let statuses: Vec<(String, String)> = (0..200)
            .map(|i| (format!("pkg{i:03}"), "succeeded".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = statuses
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        let cells = vec![cell("devel:foo", "standard", "published", true, &refs)];
        let checks = std::cell::Cell::new(0usize);
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            checks.set(checks.get() + 1);
            Ok(vec!["consumer".to_string()])
        })
        .unwrap();
        assert_eq!(checks.get(), MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
        assert_eq!(plan.non_leaf, MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
        assert_eq!(plan.truncated, 200 - MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
    }

    #[test]
    fn multibuild_flavor_is_kept_and_base_strips_flavor() {
        assert_eq!(base_package("foo:flavor"), "foo");
        let cells = vec![cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("foo:flavor", "succeeded")],
        )];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert_eq!(plan.candidates[0].package, "foo:flavor");
    }
}
