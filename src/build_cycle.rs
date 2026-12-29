//! Build-cycle gate leg: a submission must not close a build
//! dependency cycle in its target project.
//!
//! The daemon reads the target project's solver-resolved build
//! dependency graph (`_builddepinfo` through geectl's typed
//! `dependson` leaf) and the submitted package's own resolved
//! dependencies from the candidate branch project, then judges
//! the graph with the submitted package's outgoing edges
//! replaced by the submission's. A cycle is a strongly
//! connected component of more than one package, or a package
//! depending on itself.
//!
//! Only a cycle containing the submitted package judges the
//! submission, and only when the submission closes or enlarges
//! it: a component already present in the target graph before
//! substitution that the submission keeps or shrinks is
//! pre-existing and does not block an unrelated update to one
//! of its members. A cycle
//! the submission does close passes only when every member is
//! allowlisted together — the cycle is a subset of one
//! allowlist entry. One allowlisted member never masks the
//! rest (the any-member masking in the staging checker this
//! leg replaces). The allowlist is operator config
//! (`build_cycle_allowlist:` in config.yaml, validated at load
//! by `crate::config::validate_build_cycle_allowlist`), empty
//! by default: an intentional new cycle — a bootstrap cycle
//! is the real case — fails the gate until the operator names
//! the whole cycle in config, an explicit human decision that
//! needs no code change or redeploy, only a config edit the
//! next cycle reloads. A malformed or dead entry (duplicate
//! member or entry, an entry contained in another) fails
//! config load, never silently exempts nothing.
//!
//! Fail-closed bounds, stated: an empty graph, a duplicate or
//! empty package name, and a dependency token claimed as a
//! subpackage by two graph packages are Unknown, never Pass.
//! A dependency token naming no graph package and no
//! subpackage is an external leaf — it has no outgoing edges
//! in the judged project graph, so no cycle returns through
//! it inside this cell; a path back through another project's
//! graph is outside the judged cell and no claim is made over
//! it. The judged cell is deliberately one cell: the target
//! project's `standard` repository on `x86_64` (see the worker
//! wiring). Other repositories and architectures are not
//! judged by this leg, and no claim is made over them: an
//! arch-conditional cycle that exists only on, say, aarch64
//! passes this leg when a non-empty x86_64 graph is readable.
//! When no non-empty x86_64 graph is readable at all — an
//! aarch64-only instance carries no such cell — the same
//! repository on aarch64 is judged instead, target graph and
//! candidate entry from one arch, never pooled, a partial
//! aarch64 read judging under the same partial discipline. A
//! readable non-empty x86_64 graph stands even beside an
//! unread one and even when its candidate entry cannot be
//! read: that failure stays Unknown, never swapped for the
//! other arch.

use crate::gates::CheckOutcome;
use geectl::obs::PackageDeps;
use std::collections::{BTreeMap, BTreeSet};

/// Judge whether substituting `submitted_deps` as `submitted`'s
/// outgoing build dependencies in `graph` closes a build cycle.
/// `submitted_aliases` are the other whole-package names the
/// candidate entry carries (a renamed devel package, a dotted
/// maintenance source): a dependency naming one is an edge back
/// to the submission. `allowlist` entries are whole known
/// cycles; a closed cycle passes only as a subset of one entry.
pub fn build_cycle_outcome(
    graph: &[PackageDeps],
    submitted: &str,
    submitted_deps: &[String],
    submitted_subpackages: &[String],
    submitted_aliases: &[String],
    allowlist: &[Vec<String>],
) -> CheckOutcome {
    if submitted.is_empty() {
        return unknown("no submitted package names the build-cycle leg");
    }
    if graph.is_empty() {
        return unknown("target build dependency graph is empty: unread, not acyclic");
    }
    // Node index, plus subpackage token to owning node. A token
    // claimed by two owners cannot resolve: Unknown.
    let mut nodes: BTreeMap<&str, &PackageDeps> = BTreeMap::new();
    for package in graph {
        if package.name.is_empty() {
            return unknown("target build dependency graph carries an empty package name");
        }
        if nodes.insert(package.name.as_str(), package).is_some() {
            return unknown(&format!(
                "target build dependency graph lists {} twice",
                package.name
            ));
        }
    }
    let mut subpackage_owner: BTreeMap<&str, &str> = BTreeMap::new();
    for package in graph {
        for subpackage in &package.subpackages {
            if subpackage.is_empty() {
                return unknown(&format!(
                    "target build dependency graph lists an empty subpackage of {}",
                    package.name
                ));
            }
            if let Some(owner) = subpackage_owner.insert(subpackage.as_str(), package.name.as_str())
                && owner != package.name
            {
                return unknown(&format!(
                    "subpackage {subpackage} is claimed by both {owner} and {} in the target graph",
                    package.name
                ));
            }
        }
    }
    // Malformed tokens are Unknown, never external leaves, and a
    // candidate subpackage claiming a token another graph
    // package owns (or another package's name) is ambiguous:
    // resolving it to the submission would rewrite other
    // packages' edges.
    if submitted_deps.iter().any(|dep| dep.is_empty())
        || graph
            .iter()
            .any(|package| package.dependencies.iter().any(|dep| dep.is_empty()))
    {
        return unknown("build dependency graph carries an empty dependency token");
    }
    for subpackage in submitted_subpackages {
        if subpackage.is_empty() {
            return unknown("candidate entry lists an empty subpackage");
        }
        if let Some(owner) = subpackage_owner.get(subpackage.as_str())
            && *owner != submitted
        {
            return unknown(&format!(
                "candidate subpackage {subpackage} is already claimed by {owner} in the target graph"
            ));
        }
        if nodes.contains_key(subpackage.as_str()) && subpackage != submitted {
            return unknown(&format!(
                "candidate subpackage {subpackage} names another package in the target graph"
            ));
        }
    }
    // An alias claiming another graph package's name, or a
    // subpackage another package claims, is likewise ambiguous.
    for alias in submitted_aliases {
        if alias.is_empty() {
            return unknown("candidate entry lists an empty alias");
        }
        if nodes.contains_key(alias.as_str()) && alias != submitted {
            return unknown(&format!(
                "candidate alias {alias} names another package in the target graph"
            ));
        }
        if let Some(owner) = subpackage_owner.get(alias.as_str())
            && *owner != submitted
        {
            return unknown(&format!(
                "candidate alias {alias} is already claimed by {owner} in the target graph"
            ));
        }
    }
    // Before-graph resolution uses only the target graph's own
    // names; candidate subpackages and aliases resolve only in
    // the after graph, so a newly claimed subpackage cannot
    // rewrite the before graph into the same cycle and mask it.
    let resolve_before = |token: &str| -> Option<&str> {
        if token == submitted {
            Some(submitted)
        } else if let Some((name, _)) = nodes.get_key_value(token) {
            Some(name)
        } else {
            subpackage_owner.get(token).copied()
        }
    };
    let resolve = |token: &str| -> Option<&str> {
        if token == submitted
            || submitted_subpackages.iter().any(|sub| sub == token)
            || submitted_aliases.iter().any(|alias| alias == token)
        {
            // The submitted package itself, present in the graph
            // or new to it: a dependency naming it is an edge
            // back to the submission, never an external leaf.
            Some(submitted)
        } else if let Some((name, _)) = nodes.get_key_value(token) {
            Some(name)
        } else {
            // Stale target subpackages of the submitted package
            // do not resolve after substitution: only candidate
            // subpackages (checked above) name it.
            subpackage_owner
                .get(token)
                .copied()
                .filter(|owner| *owner != submitted)
        }
    };
    let edges = |submitted_edges: Option<&[String]>| -> BTreeMap<String, BTreeSet<String>> {
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for package in graph {
            if package.name == submitted && submitted_edges.is_some() {
                continue;
            }
            adjacency.insert(
                package.name.clone(),
                package
                    .dependencies
                    .iter()
                    .filter_map(|token| {
                        if submitted_edges.is_some() {
                            resolve(token)
                        } else {
                            resolve_before(token)
                        }
                        .map(str::to_string)
                    })
                    .collect(),
            );
        }
        if let Some(deps) = submitted_edges {
            adjacency.insert(
                submitted.to_string(),
                deps.iter()
                    .filter_map(|token| resolve(token).map(str::to_string))
                    .collect(),
            );
        }
        adjacency
    };
    let before = cycle_containing(&edges(None), submitted);
    let after = cycle_containing(&edges(Some(submitted_deps)), submitted);
    let Some(cycle) = after else {
        return CheckOutcome::Pass;
    };
    if before
        .as_ref()
        .is_some_and(|before| cycle.is_subset(before))
    {
        // The component already cycles in the target and the
        // submission keeps or shrinks it: it neither closes nor
        // enlarges a cycle.
        return CheckOutcome::Pass;
    }
    if allowlist
        .iter()
        .any(|entry| cycle.iter().all(|member| entry.contains(member)))
    {
        return CheckOutcome::Pass;
    }
    CheckOutcome::Fail {
        reason: format!(
            "submission closes a build cycle in the target: {}",
            cycle.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
    }
}

fn unknown(reason: &str) -> CheckOutcome {
    CheckOutcome::Unknown {
        reason: reason.to_string(),
    }
}

/// The cycle (strongly connected component of more than one
/// package, or a self-dependency) containing `package`, if the
/// package sits on one. Kosaraju over the judged graph; the
/// graph is one project's build dependencies, so plain
/// iterative DFS is the whole algorithm.
fn cycle_containing(
    adjacency: &BTreeMap<String, BTreeSet<String>>,
    package: &str,
) -> Option<BTreeSet<String>> {
    if !adjacency.contains_key(package) {
        return None;
    }
    // Reachable from `package`, and able to reach `package`:
    // the intersection is its strongly connected component.
    let forward = reachable(adjacency, package);
    let mut reversed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (from, tos) in adjacency {
        reversed.entry(from.clone()).or_default();
        for to in tos {
            reversed.entry(to.clone()).or_default().insert(from.clone());
        }
    }
    let backward = reachable(&reversed, package);
    let component: BTreeSet<String> = forward.intersection(&backward).cloned().collect();
    let self_loop = adjacency
        .get(package)
        .is_some_and(|deps| deps.contains(package));
    (component.len() > 1 || self_loop).then_some(component)
}

fn reachable(adjacency: &BTreeMap<String, BTreeSet<String>>, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(node) = stack.pop() {
        if seen.insert(node.clone())
            && let Some(deps) = adjacency.get(&node)
        {
            stack.extend(deps.iter().cloned());
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, deps: &[&str]) -> PackageDeps {
        PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: deps.iter().map(|dep| dep.to_string()).collect(),
            subpackages: Vec::new(),
        }
    }

    fn deps(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn acyclic_submission_passes() {
        let graph = vec![pkg("a", &["b"]), pkg("b", &[]), pkg("c", &["b"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["b", "c"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn closing_a_two_cycle_fails_naming_members() {
        let graph = vec![pkg("a", &[]), pkg("b", &["a"])];
        match build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]) {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("a, b"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn one_allowlisted_member_never_masks_the_cycle() {
        // The staging checker's any-member masking: `a` alone on
        // the allowlist must not pass the a-b cycle.
        let graph = vec![pkg("a", &[]), pkg("b", &["a"])];
        assert!(matches!(
            build_cycle_outcome(
                &graph,
                "a",
                &deps(&["b"]),
                &[],
                &[],
                &[vec!["a".to_string()]]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn subset_of_an_allowlist_entry_passes() {
        let graph = vec![pkg("a", &[]), pkg("b", &["a"]), pkg("c", &[])];
        assert_eq!(
            build_cycle_outcome(
                &graph,
                "a",
                &deps(&["b"]),
                &[],
                &[],
                &[vec!["a".to_string(), "b".to_string(), "c".to_string()]]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn pre_existing_identical_cycle_does_not_block_a_member() {
        let graph = vec![pkg("a", &["b"]), pkg("b", &["a"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn enlarging_a_pre_existing_cycle_fails() {
        let graph = vec![pkg("a", &["b"]), pkg("b", &["a"]), pkg("c", &["a"])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["b", "c"]), &[], &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn breaking_a_pre_existing_cycle_passes() {
        let graph = vec![pkg("a", &["b"]), pkg("b", &["a"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&[]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn self_dependency_fails() {
        let graph = vec![pkg("a", &[]), pkg("b", &[])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["a"]), &[], &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn new_package_closing_a_cycle_fails() {
        let graph = vec![pkg("b", &["a"])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn unrelated_cycle_does_not_block() {
        let graph = vec![pkg("a", &[]), pkg("x", &["y"]), pkg("y", &["x"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["x"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn subpackage_tokens_resolve_to_their_source() {
        let mut b = pkg("b", &["a"]);
        b.subpackages = vec!["libb1".to_string()];
        let graph = vec![pkg("a", &[]), b];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["libb1"]), &[], &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn empty_graph_is_unknown_never_pass() {
        assert!(matches!(
            build_cycle_outcome(&[], "a", &deps(&[]), &[], &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn duplicate_package_is_unknown() {
        let graph = vec![pkg("a", &[]), pkg("a", &[])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&[]), &[], &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn ambiguous_subpackage_is_unknown() {
        let mut b = pkg("b", &[]);
        b.subpackages = vec!["libx".to_string()];
        let mut c = pkg("c", &[]);
        c.subpackages = vec!["libx".to_string()];
        let graph = vec![pkg("a", &[]), b, c];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["libx"]), &[], &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn alias_self_dependency_fails() {
        // Renamed/dotted candidate: the self-dep token is the
        // candidate entry name, not the submitted target name.
        let graph = vec![pkg("foo", &[]), pkg("b", &[])];
        assert!(matches!(
            build_cycle_outcome(
                &graph,
                "foo",
                &deps(&["python-foo"]),
                &[],
                &deps(&["python-foo"]),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn newly_claimed_subpackage_cannot_mask_a_self_cycle() {
        // Candidate claims libx and depends on it: after is a
        // self-loop; the before graph must not resolve libx to
        // the submission and read as the identical cycle.
        let graph = vec![pkg("a", &["libx"]), pkg("b", &["a"])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["libx"]), &deps(&["libx"]), &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn candidate_subpackage_claiming_another_token_is_unknown() {
        let mut b = pkg("b", &[]);
        b.subpackages = vec!["libx".to_string()];
        let graph = vec![pkg("a", &[]), b];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&[]), &deps(&["libx"]), &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn shrinking_a_pre_existing_cycle_passes() {
        let graph = vec![pkg("a", &["c", "b"]), pkg("c", &["b"]), pkg("b", &["a"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn empty_dependency_token_is_unknown() {
        let graph = vec![pkg("a", &[]), pkg("b", &[])];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&[""]), &[], &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn alias_claiming_another_package_is_unknown() {
        let graph = vec![pkg("foo", &[]), pkg("bar", &[])];
        assert!(matches!(
            build_cycle_outcome(&graph, "foo", &deps(&[]), &[], &deps(&["bar"]), &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn dropped_subpackage_breaks_the_edge_not_a_cycle() {
        let mut a = pkg("a", &[]);
        a.subpackages = vec!["liba".to_string()];
        let graph = vec![a, pkg("b", &["liba"])];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }
}
