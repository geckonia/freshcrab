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
//! empty package name, and an empty dependency token are
//! Unknown, never Pass. A dependency token claimed as a
//! subpackage by two graph packages — the flavour packages
//! of one source each claiming its `-debugsource` is the
//! real shape — resolves to every claimant: an
//! over-approximation whose extra edges can only add a
//! cycle, never hide one, so a no-cycle Pass and an
//! allowlisted-cycle Pass stand, and a Fail stands when no
//! ambiguous edge is internal to the after-cycle. An
//! ambiguous edge internal to that cycle downgrades the
//! Fail to Unknown — the true edge may leave the component
//! — and one internal to the before-cycle downgrades a
//! pre-existing-subset Pass to Unknown, since the apparent
//! pre-existing cycle may be the over-approximation masking
//! a cycle the submission closes. A candidate subpackage
//! or alias claiming a token another package owns is
//! Unknown, except a claimant that is a flavour of the
//! submitted package (its name's base before `:` is the
//! submitted name, or its source is) counts as the
//! submission's own.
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
    // Node index, plus subpackage token to its owning nodes.
    // A token claimed by two owners resolves to both (see
    // the module bound): the edges are over-approximated and
    // only an ambiguous edge internal to the deciding
    // component downgrades the verdict to Unknown.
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
    let mut subpackage_owner: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in graph {
        for subpackage in &package.subpackages {
            if subpackage.is_empty() {
                return unknown(&format!(
                    "target build dependency graph lists an empty subpackage of {}",
                    package.name
                ));
            }
            subpackage_owner
                .entry(subpackage.as_str())
                .or_default()
                .insert(package.name.as_str());
        }
    }
    // A claimant that is a flavour of the submitted package
    // counts as the submission's own claim: the flavour
    // packages of the submitted source claim its subpackages
    // in the target graph (`foo:gtk2`/`foo:gtk3` claiming
    // `foo-debugsource`), and the candidate claiming the
    // same token is no ambiguity. Any other claimant is.
    let own_claimant = |owner: &str| {
        owner == submitted
            || owner.split(':').next() == Some(submitted)
            || nodes
                .get(owner)
                .and_then(|package| package.source.as_deref())
                == Some(submitted)
    };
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
        if let Some(owner) = subpackage_owner
            .get(subpackage.as_str())
            .and_then(|owners| owners.iter().find(|owner| !own_claimant(owner)))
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
        if let Some(owner) = subpackage_owner
            .get(alias.as_str())
            .and_then(|owners| owners.iter().find(|owner| !own_claimant(owner)))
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
    // A token claimed by several owners resolves to every
    // owner; the caller records those edges as ambiguous.
    let resolve_before = |token: &str| -> BTreeSet<&str> {
        if token == submitted {
            BTreeSet::from([submitted])
        } else if let Some((name, _)) = nodes.get_key_value(token) {
            BTreeSet::from([*name])
        } else {
            subpackage_owner.get(token).cloned().unwrap_or_default()
        }
    };
    let resolve = |token: &str| -> BTreeSet<&str> {
        if token == submitted
            || submitted_subpackages.iter().any(|sub| sub == token)
            || submitted_aliases.iter().any(|alias| alias == token)
        {
            // The submitted package itself, present in the graph
            // or new to it: a dependency naming it is an edge
            // back to the submission, never an external leaf.
            BTreeSet::from([submitted])
        } else if let Some((name, _)) = nodes.get_key_value(token) {
            BTreeSet::from([*name])
        } else {
            // Stale target subpackages of the submitted package
            // do not resolve after substitution: only candidate
            // subpackages (checked above) name it. The other
            // claimants of a multiply-claimed token still do,
            // and a lone remaining claimant is a definite edge.
            subpackage_owner
                .get(token)
                .map(|owners| {
                    owners
                        .iter()
                        .copied()
                        .filter(|owner| *owner != submitted)
                        .collect()
                })
                .unwrap_or_default()
        }
    };
    // Adjacency plus the ambiguous edges: edges from a token
    // resolving to more than one owner, where the true edge
    // goes to one claimant only.
    let edges = |submitted_edges: Option<&[String]>| {
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut ambiguous: BTreeSet<(String, String)> = BTreeSet::new();
        let add = |adjacency: &mut BTreeMap<String, BTreeSet<String>>,
                   ambiguous: &mut BTreeSet<(String, String)>,
                   from: &str,
                   tokens: &[String],
                   after: bool| {
            let targets = adjacency.entry(from.to_string()).or_default();
            for token in tokens {
                let owners = if after {
                    resolve(token)
                } else {
                    resolve_before(token)
                };
                for owner in &owners {
                    targets.insert(owner.to_string());
                    if owners.len() > 1 {
                        ambiguous.insert((from.to_string(), owner.to_string()));
                    }
                }
            }
        };
        for package in graph {
            if package.name == submitted && submitted_edges.is_some() {
                continue;
            }
            add(
                &mut adjacency,
                &mut ambiguous,
                &package.name,
                &package.dependencies,
                submitted_edges.is_some(),
            );
        }
        if let Some(deps) = submitted_edges {
            add(&mut adjacency, &mut ambiguous, submitted, deps, true);
        }
        (adjacency, ambiguous)
    };
    let ambiguous_internal = |ambiguous: &BTreeSet<(String, String)>,
                              component: &BTreeSet<String>| {
        ambiguous
            .iter()
            .any(|(from, to)| component.contains(from) && component.contains(to))
    };
    let (before_adjacency, before_ambiguous) = edges(None);
    let (after_adjacency, after_ambiguous) = edges(Some(submitted_deps));
    let before = cycle_containing(&before_adjacency, submitted);
    let after = cycle_containing(&after_adjacency, submitted);
    let Some(cycle) = after else {
        return CheckOutcome::Pass;
    };
    if let Some(before) = &before
        && cycle.is_subset(before)
    {
        if ambiguous_internal(&before_ambiguous, before) {
            // The apparent pre-existing cycle rests on an
            // ambiguous edge: it may be the
            // over-approximation masking a cycle the
            // submission closes, so the subset Pass is
            // unproven.
            return unknown(&format!(
                "pre-existing build cycle in the target rests on an ambiguous subpackage claim: {}",
                before.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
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
    if ambiguous_internal(&after_ambiguous, &cycle) {
        // The potential cycle rests on an ambiguous edge:
        // the true edge may leave the component, so the
        // cycle is unproven — Unknown, never Fail, and
        // never Pass over the claim either.
        return unknown(&format!(
            "submission may close a build cycle in the target through an ambiguous subpackage claim: {}",
            cycle.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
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
    fn ambiguous_subpackage_without_return_path_passes() {
        // The token resolves to both claimants, but neither
        // leads back to the submission: the
        // over-approximation adds edges and still no cycle,
        // so the Pass stands.
        let mut b = pkg("b", &[]);
        b.subpackages = vec!["libx".to_string()];
        let mut c = pkg("c", &[]);
        c.subpackages = vec!["libx".to_string()];
        let graph = vec![pkg("a", &[]), b, c];
        assert_eq!(
            build_cycle_outcome(&graph, "a", &deps(&["libx"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
        // The Factory shape: the flavour packages of one
        // source both claim its `-debugsource`, and an
        // unrelated submission is not refused over the
        // duplicate claim.
        let mut gtk2 = pkg("libayatana-appindicator:gtk2", &[]);
        gtk2.subpackages = vec!["libayatana-appindicator-debugsource".to_string()];
        let mut gtk3 = pkg("libayatana-appindicator:gtk3", &[]);
        gtk3.subpackages = vec!["libayatana-appindicator-debugsource".to_string()];
        let graph = vec![pkg("acpica", &[]), pkg("iasl", &[]), gtk2, gtk3];
        assert_eq!(
            build_cycle_outcome(&graph, "acpica", &deps(&["iasl"]), &[], &[], &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ambiguous_subpackage_on_a_potential_cycle_is_unknown() {
        // One claimant leads back to the submission, the
        // other does not: the true edge may leave the
        // component, so the potential cycle is unproven.
        let mut b = pkg("b", &["a"]);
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
    fn ambiguous_pre_existing_cycle_cannot_mask_a_closed_cycle() {
        // Before, `b` reaches the submission only through
        // one claimant of the ambiguous `libx` claim (the
        // other claimant leads nowhere), so the apparent
        // pre-existing cycle may not exist. After, the
        // candidate claims `libx` itself — the flavour
        // claimants count as
        // its own — and `b`'s edge back is definite: the
        // subset Pass over the apparent before-cycle would
        // mask the cycle the submission closes.
        let mut gtk = pkg("a:gtk", &["a"]);
        gtk.subpackages = vec!["libx".to_string()];
        let mut qt = pkg("a:qt", &[]);
        qt.subpackages = vec!["libx".to_string()];
        let graph = vec![pkg("a", &["b"]), pkg("b", &["libx"]), gtk, qt];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &deps(&["libx"]), &[], &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn real_cycle_beside_an_unused_duplicate_claim_fails() {
        // A definite cycle fails even beside a duplicate
        // claim no judged edge uses: the ambiguity is not
        // internal to the cycle.
        let mut gtk2 = pkg("libayatana-appindicator:gtk2", &[]);
        gtk2.subpackages = vec!["libayatana-appindicator-debugsource".to_string()];
        let mut gtk3 = pkg("libayatana-appindicator:gtk3", &[]);
        gtk3.subpackages = vec!["libayatana-appindicator-debugsource".to_string()];
        let graph = vec![pkg("a", &[]), pkg("b", &["a"]), gtk2, gtk3];
        assert!(matches!(
            build_cycle_outcome(&graph, "a", &deps(&["b"]), &[], &[], &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn candidate_claimed_by_submitted_flavours_is_not_unknown() {
        // The submitted source's flavour packages claim the
        // candidate's subpackage in the target graph, by
        // name base and by source: the candidate claiming
        // it is its own claim, not an ambiguity. An alias
        // claimed the same way likewise.
        let mut gtk2 = pkg("foo:gtk2", &[]);
        gtk2.subpackages = vec!["foo-debugsource".to_string()];
        let mut gtk3 = pkg("foo:gtk3", &[]);
        gtk3.subpackages = vec!["foo-debugsource".to_string()];
        let mut flavour = pkg("foo-flavour", &[]);
        flavour.source = Some("foo".to_string());
        flavour.subpackages = vec!["libfoo".to_string()];
        let graph = vec![pkg("foo", &[]), gtk2, gtk3, flavour];
        assert_eq!(
            build_cycle_outcome(
                &graph,
                "foo",
                &deps(&[]),
                &deps(&["foo-debugsource", "libfoo"]),
                &[],
                &[]
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            build_cycle_outcome(
                &graph,
                "foo",
                &deps(&[]),
                &[],
                &deps(&["foo-debugsource"]),
                &[]
            ),
            CheckOutcome::Pass
        );
        // A claimant that is no flavour of the submission
        // still makes the candidate claim Unknown, even
        // beside flavour claimants.
        let mut other = pkg("other", &[]);
        other.subpackages = vec!["foo-debugsource".to_string()];
        let mut gtk2 = pkg("foo:gtk2", &[]);
        gtk2.subpackages = vec!["foo-debugsource".to_string()];
        let graph = vec![pkg("foo", &[]), gtk2, other];
        assert!(matches!(
            build_cycle_outcome(
                &graph,
                "foo",
                &deps(&[]),
                &deps(&["foo-debugsource"]),
                &[],
                &[]
            ),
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
