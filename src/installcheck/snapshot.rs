use super::*;

impl Default for SnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn judge_cell(cell: &RepoCell, cache: &SnapshotCache) -> CellVerdict {
    judge_cell_inner(cell, None, Some(cache))
}

/// Judge one candidate-only cell against its pinned cached
/// target index: the target was read when the index was
/// built, so no target binaries are supplied here.
pub(crate) fn judge_cell_pinned(cell: &RepoCell, index: Arc<TargetIndex>) -> CellVerdict {
    judge_cell_inner(cell, Some(index), None)
}

pub(crate) fn judge_cell_inner(
    cell: &RepoCell,
    pinned: Option<Arc<TargetIndex>>,
    cache: Option<&SnapshotCache>,
) -> CellVerdict {
    if !cell.complete {
        return CellVerdict::Unknown(
            "merged-repo snapshot is not a complete repository read".to_string(),
        );
    }
    if cell.candidate.is_empty() {
        return CellVerdict::Unknown(
            "candidate set is empty, so the installcheck judged no submission".to_string(),
        );
    }
    if malformed_binary_arch(&cell.arch) {
        return CellVerdict::Unknown(format!(
            "cell arch {:?} is not a binary architecture",
            cell.arch
        ));
    }
    // Cell arch and candidate binaries validate before
    // the target index is touched: a cell reading Unknown
    // on its own evidence must not build, insert or evict
    // a cached snapshot index on its way there.
    // Candidate binaries are strict, once each; a
    // multilib candidate arch (i586 in an x86_64 cell) is
    // ordinary, a foreign arch (aarch64, src) means the
    // snapshot does not describe this cell's build and
    // reads Unknown. Target binaries are
    // the whole repository: multilib arches and duplicate
    // name+arch versions coexist there, and unparsable
    // capabilities parse leniently (recorded, not fatal).
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut candidate_caps: Vec<ParsedCaps> = Vec::new();
    for pkg in &cell.candidate {
        if !arch_in_cell(&cell.arch, &pkg.arch) {
            return CellVerdict::Unknown(format!(
                "candidate binary {} ({}) is outside the {} cell",
                pkg.name, pkg.arch, cell.arch
            ));
        }
        if !seen.insert((pkg.name.as_str(), pkg.arch.as_str())) {
            return CellVerdict::Unknown(format!(
                "duplicate candidate binary {} ({}) in the snapshot",
                pkg.name, pkg.arch
            ));
        }
        match parse_pkg(pkg) {
            Ok(caps) => candidate_caps.push(caps),
            Err(reason) => return CellVerdict::Unknown(reason),
        }
    }
    // The target index: cached under the snapshot
    // identity when the read carried one, built from the
    // supplied target otherwise. An identity that does
    // not bind this cell, or names a snapshot neither
    // cached nor supplied, is unread evidence: Unknown,
    // never a Pass on a stale index.
    let (index, overlay_needed): (Arc<TargetIndex>, bool) = match pinned {
        Some(index) => (index, !cell.target.is_empty()),
        None => match &cell.target_identity {
            Some(identity) => {
                if !identity.binds(cell) {
                    return CellVerdict::Unknown(
                    "merged-repo snapshot identity does not bind this cell with source checksums, so the target snapshot was not read whole"
                        .to_string(),
                );
                }
                match cache
                    .expect("unpinned judge carries the cache")
                    .index_for(identity, &cell.target)
                {
                    Some((index, built_from_supplied)) => (index, !built_from_supplied),
                    None => {
                        return CellVerdict::Unknown(
                        "target repository set is empty and no cached snapshot index names this identity, so the merged repo was not read"
                            .to_string(),
                    );
                    }
                }
            }
            None => {
                if cell.target.is_empty() {
                    return CellVerdict::Unknown(
                        "target repository set is empty, so the merged repo was not read"
                            .to_string(),
                    );
                }
                (
                    Arc::new(TargetIndex::build(None, cell.target.clone())),
                    false,
                )
            }
        },
    };
    if index.binaries.is_empty() {
        return CellVerdict::Unknown(
            "target repository set is empty, so the merged repo was not read".to_string(),
        );
    }
    let candidate: Vec<Parsed<'_>> = cell
        .candidate
        .iter()
        .zip(candidate_caps.iter())
        .map(|(pkg, caps)| parsed_view(pkg, caps, None))
        .collect();
    let target: Vec<Parsed<'_>> = index.parsed_views();

    // Replacement: same name on any arch (an arch switch
    // replaces, it does not co-install with itself), or
    // obsoleted by a candidate binary - by name or by a
    // provide it carries, the same naming co_installable
    // uses. Replaced target binaries leave the merged set.
    let candidate_names: HashSet<&str> = candidate
        .iter()
        .map(|cand| cand.pkg.name.as_str())
        .collect();
    let candidate_obsoletes: Vec<(&Parsed<'_>, &Capability)> = candidate
        .iter()
        .flat_map(|cand| cand.obsoletes.iter().map(move |cap| (cand, cap)))
        .collect();
    let replaced = |t: &Parsed<'_>| {
        candidate_names.contains(t.pkg.name.as_str())
            || candidate_obsoletes
                .iter()
                .any(|(owner, o)| cap_names(owner, o, t, &index) == Some(true))
    };
    // Proven dropped outputs: a target binary the
    // candidate neither replaces by name nor obsoletes,
    // whose recorded source identity is the exact source
    // build a replaced binary came from, where that
    // source is the candidate's own — the cell's source
    // package (a dotted maintenance or multibuild
    // spelling binds its base source name) or a source
    // name a candidate binary itself carries. Publishing
    // the candidate build removes the old build's other
    // outputs from the repository, so a proven dropped
    // output leaves the merged set with the replaced
    // binaries: it satisfies nothing, its own broken
    // requirement is not judged, and its files clash
    // with nothing, while a survivor requirement on a
    // capability it provided is a dropped capability
    // judged below. A sibling of a foreign source the
    // candidate merely obsoletes one binary of proves
    // nothing: that source stays in the repository. A
    // source identity without version and release, or
    // no source identity at all, proves no drop either;
    // the plausible-dropped reading below covers it.
    let candidate_source_names: HashSet<&str> = candidate
        .iter()
        .filter_map(|cand| cand.pkg.source.as_ref())
        .filter(|source| source.well_formed())
        .map(|source| source.name.as_str())
        .collect();
    let candidate_has_source = candidate.iter().any(|cand| cand.pkg.source.is_some());
    // A malformed candidate source identity whose name
    // is still usable (its version or release is the
    // malformed part) binds plausibly under its own
    // name below, never proven: the name is recorded
    // evidence, the exact build is not.
    let candidate_plausible_source_names: HashSet<&str> = candidate
        .iter()
        .filter_map(|cand| cand.pkg.source.as_ref())
        .filter(|source| !source.well_formed() && source.name_usable())
        .map(|source| source.name.as_str())
        .collect();
    // The candidate's recorded source names are
    // authoritative for a proven bind once it carries
    // any: the cell source name binds proven only as a
    // fallback for a candidate carrying no source
    // identity at all, exact or by the dotted/multibuild
    // prefix reading (foo.openSUSE_Leap_16.0_Update and
    // foo:flavor bind foo), so a dotted source in its
    // own right (foo.bar) never binds the foreign base
    // (foo) by prefix. A malformed-only candidate source
    // identity enables no proven fallback, and a cell
    // source name the recorded candidate source
    // contradicts proves no drop either; both bind only
    // plausibly below - the malformed identity under
    // its own usable name as well as the cell name - so
    // ownership reads Unknown rather than a proven
    // drop or an ordinary-survivor Pass.
    let cell_prefix_binds = |name: &str| {
        cell.source_package
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(['.', ':']))
    };
    let source_binds_cell = |name: &str| {
        candidate_source_names.contains(name)
            || (!candidate_has_source && (name == cell.source_package || cell_prefix_binds(name)))
    };
    let source_plausibly_binds_cell = |name: &str| {
        source_binds_cell(name)
            || candidate_plausible_source_names.contains(name)
            || (candidate_has_source
                && candidate_source_names.is_empty()
                && (name == cell.source_package || cell_prefix_binds(name)))
            || (!candidate_source_names.is_empty()
                && !candidate_source_names.contains(name)
                && (name == cell.source_package
                    || (cell_prefix_binds(name)
                        && !candidate_source_names.contains(cell.source_package.as_str()))))
    };
    let old_build_sources: HashSet<&SourceIdentity> = target
        .iter()
        .filter(|t| {
            replaced(t) && arch_in_cell(&cell.arch, &t.pkg.arch) && !malformed_identity(t.pkg)
        })
        .filter_map(|t| t.pkg.source.as_ref())
        .filter(|source| source.exact_build() && source_binds_cell(&source.name))
        .collect();
    let proven_dropped = |t: &Parsed<'_>| {
        arch_in_cell(&cell.arch, &t.pkg.arch)
            && !malformed_identity(t.pkg)
            && t.pkg
                .source
                .as_ref()
                .is_some_and(|source| old_build_sources.contains(source))
    };
    let survivor: Vec<bool> = target
        .iter()
        .map(|t| !replaced(t) && !proven_dropped(t))
        .collect();
    let survivors: Vec<&Parsed<'_>> = target
        .iter()
        .zip(survivor.iter())
        .filter(|(_, kept)| **kept)
        .map(|(t, _)| t)
        .collect();
    let replaced_pkgs: Vec<&Parsed<'_>> = target
        .iter()
        .zip(survivor.iter())
        .filter(|(_, kept)| !**kept)
        .map(|(t, _)| t)
        .collect();
    let lookup = ProviderLookup::new(&index, &candidate, &target, &survivor);
    // Capability names the replacement removes: only
    // survivor requirements on these can have been broken
    // by the candidate, so only those are rechecked. A
    // well-formed foreign or source row was never
    // installable in this cell, so its name, provides and
    // files are not replacement evidence here: a same-name
    // aarch64 binary's provide does not make an x86_64
    // requirement affected. A malformed arch is not
    // foreign and stays in.
    let replaced_names: HashSet<String> = replaced_pkgs
        .iter()
        .filter(|pkg| !foreign_arch(&cell.arch, pkg.pkg))
        .flat_map(|pkg| {
            pkg.provides
                .iter()
                .map(|cap| cap.name.clone())
                .chain(std::iter::once(pkg.pkg.name.clone()))
                .chain(
                    pkg.target_idx
                        .map(|idx| index.pkg_file_paths(idx))
                        .unwrap_or_default(),
                )
                .chain(
                    // First-token anchors of unparsable caps:
                    // touch anchors for whole-text matching,
                    // never proven replaced names on their own
                    // (the whole-text checks below judge the
                    // full spelling).
                    pkg.unparsable
                        .iter()
                        .filter_map(|raw| raw.text.split_whitespace().next())
                        .map(|tok| tok.trim_start_matches('(').to_string()),
                )
        })
        .collect();

    // Plausible dropped output: same-name replacement
    // and Obsoletes do not remove a subpackage the
    // source stops shipping, and only the exact old
    // source build proved a drop above. Where the
    // snapshot evidence plausibly binds a survivor to
    // the old build - its
    // name under the source, candidate or replaced name
    // at the replaced build's EVR, or pinned to or by the
    // old build at an exact EVR - ownership is unproven,
    // so a verdict resting on that survivor reads Unknown
    // below: sole satisfaction of a requirement here, and
    // its own broken requirement or file overlap where
    // those are judged. A survivor bound only by the old
    // build pinning it, with no name relation, is judged
    // on the satisfaction arm alone; it does not downgrade
    // a proven breakage of its own.
    let replaced_in_cell: Vec<&Parsed<'_>> = replaced_pkgs
        .iter()
        .copied()
        .filter(|pkg| arch_in_cell(&cell.arch, &pkg.pkg.arch) && !malformed_identity(pkg.pkg))
        .collect();
    let output_bases: BTreeSet<&str> = std::iter::once(cell.source_package.as_str())
        .chain(candidate.iter().map(|cand| cand.pkg.name.as_str()))
        .chain(replaced_in_cell.iter().map(|pkg| pkg.pkg.name.as_str()))
        .collect();
    let replaced_evrs: BTreeSet<&str> = replaced_in_cell
        .iter()
        .map(|pkg| pkg.pkg.evr.as_str())
        .collect();
    // Exact-EVR pins the old build carries on other
    // binaries, indexed once: the per-survivor check is a
    // lookup, never a scan of every replaced binary's
    // requirements for every survivor in the repository.
    let pinned_by_old: HashSet<(&str, &str)> = replaced_in_cell
        .iter()
        .flat_map(|old| old.requires.iter())
        .flat_map(|req| req.exact_pins())
        .collect();
    let mut plausible_dropped: Vec<&Parsed<'_>> = Vec::new();
    let mut plausible_dropped_providers: Vec<&Parsed<'_>> = Vec::new();
    let old_build_source_names: HashSet<&str> = old_build_sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    for surv in &survivors {
        if !arch_in_cell(&cell.arch, &surv.pkg.arch) || malformed_identity(surv.pkg) {
            continue;
        }
        // Recorded source identity decides ownership
        // where it speaks: a survivor built from another
        // source is an ordinary survivor however derived
        // its name or exact its pin, and a survivor built
        // from the candidate's source under a name the
        // candidate set does not carry is a plausible
        // dropped output however unrelated its name —
        // the exact old build already left above, so
        // this is another build of the source, or the
        // candidate build itself with the output absent
        // from the candidate set, and neither proves
        // whether publishing removes it. A usable source
        // name with a malformed version or release binds
        // plausibly under that name the same way, but a
        // malformed foreign name proves no ordinary
        // ownership: it falls through to the name/EVR/pin
        // plausibility below, as does a survivor with no
        // usable source name at all.
        if let Some(source) = surv.pkg.source.as_ref().filter(|s| s.name_usable()) {
            if source_plausibly_binds_cell(&source.name)
                || old_build_source_names.contains(source.name.as_str())
            {
                plausible_dropped.push(surv);
                plausible_dropped_providers.push(surv);
                continue;
            }
            if source.well_formed() {
                continue;
            }
        }
        // Derived subpackage names are not all `<base>-*`:
        // `libfoo1`, `libfoo1_0`, `libfoo-devel`,
        // `python3-foo` and `foo1` derive from source
        // `foo`; `libgtk-3-0` from `gtk3`, `libglib-2_0-0`
        // from `glib2`, `python3-requests-devel` from
        // candidate `python3-requests`. Judge the whole
        // name against each base: the `<base>-*` prefix, a
        // hyphen segment naming the base (lib-stripped,
        // digit suffix allowed), and the separator-free
        // form where the base carries only a digit suffix
        // (`gtk30` over `gtk3`). The EVR/pin bound below
        // keeps it from binding unrelated survivors;
        // `foobar`/`foo2bar` derive from nothing here.
        // Case and separator transforms derive too (below).
        let derived_name = |name: &str, base: &str| {
            // Derived naming transforms case and separators:
            // `typelib-1_0-Gtk-3_0` from `gtk3`, `perl-Foo-Bar`
            // from `foo-bar`, `foo_bar`/`foo+libs` beside
            // `foo-devel`. Judge lowercased, with `-`, `_` and
            // `+` all segment separators.
            let name = name.to_ascii_lowercase();
            let base = base.to_ascii_lowercase();
            let (name, base) = (name.as_str(), base.as_str());
            if name == base
                || name
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.len() > 1 && rest.starts_with(['-', '_', '+', '.']))
            {
                return true;
            }
            let normalized = |text: &str| -> String {
                text.chars()
                    .filter(|c| !matches!(c, '-' | '_' | '+' | '.'))
                    .collect()
            };
            // `lib` and its width spellings strip from a
            // segment wherever it sits: `mingw64-libfoo`,
            // `python3-libfoo-bar`, `lib64foo1`. Every
            // interpretation is tried: `lib64-bar` is both
            // the width spelling over `bar` and plain `lib`
            // over the numeric-leading base `64-bar`, and
            // returning only the first loses the second.
            fn lib_strips(text: &str) -> Vec<&str> {
                if matches!(text, "lib" | "lib32" | "lib64") {
                    return vec![text];
                }
                let strips: Vec<&str> = ["lib64", "lib32", "lib"]
                    .iter()
                    .filter_map(|prefix| text.strip_prefix(prefix))
                    .filter(|stripped| !stripped.is_empty())
                    .collect();
                if strips.is_empty() {
                    vec![text]
                } else {
                    strips
                }
            }
            // A version suffix on the base: digits, or digits
            // and one letter (`libfoo1a`); a digit-led word
            // (`foo2bar`) is not a suffix.
            let version_suffix = |rest: &str| {
                let rest = rest.trim_start_matches('_');
                let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                digits > 0
                    && (digits == rest.len()
                        || (digits + 1 == rest.len()
                            && rest[digits..].chars().all(|c| c.is_ascii_alphabetic())))
            };
            // A hyphenated base embedded in the derived
            // name spans segments: `libfoo-bar-devel` and
            // `python3-foo-bar` carry `foo-bar`, `libgtk-3`
            // carries `gtk3`. Judge every consecutive
            // segment window (first segment lib-stripped)
            // against the base, exact or version-suffixed.
            let segments: Vec<&str> = name.split(['-', '_', '+', '.']).collect();
            let base_norms: Vec<String> = lib_strips(base)
                .iter()
                .map(|stripped| normalized(stripped))
                .collect();
            for start in 0..segments.len() {
                for end in start + 1..=segments.len() {
                    let window = segments[start..end].join("-");
                    for window in lib_strips(&window) {
                        if window == base || window.strip_prefix(base).is_some_and(version_suffix) {
                            return true;
                        }
                        let window_norm = normalized(window);
                        if base_norms.iter().any(|base_norm| {
                            window_norm == *base_norm
                                || window_norm
                                    .strip_prefix(base_norm.as_str())
                                    .is_some_and(version_suffix)
                        }) {
                            return true;
                        }
                    }
                }
            }
            let name_norms: Vec<String> = lib_strips(name)
                .iter()
                .map(|stripped| normalized(stripped))
                .collect();
            if name_norms.iter().any(|name_norm| {
                base_norms.iter().any(|base_norm| {
                    name_norm
                        .strip_prefix(base_norm.as_str())
                        .is_some_and(version_suffix)
                })
            }) {
                return true;
            }
            // Sibling outputs of one stem share a
            // digit-ending prefix and differ in the word
            // after it: `libQt5Gui5`/`libQt5Concurrent5`
            // beside candidate `libQt5Core5`,
            // `libKF5ConfigGui5` beside
            // `libKF5ConfigCore5`, and a stem base itself
            // (`qt5`, `qt5-base`) beside `libQt5Gui5`. Any
            // digit-ending common prefix counts, not only
            // the maximal one (`qt5c` is not digit-ending,
            // `qt5` is). Two separator-carrying names are a
            // namespace, not a stem: `python3-foo1` beside
            // `python3-bar1` derives from nothing. The
            // EVR/pin bound below keeps a shared stem from
            // binding unrelated survivors on its own.
            let has_separator = |text: &str| text.contains(['-', '_', '+', '.']);
            if has_separator(name) && has_separator(base) {
                return false;
            }
            // The derived remainder is a word carrying its
            // own digit (`gui5`); the base remainder is
            // empty (the stem itself) or a word (`core5`,
            // `base`). A bare shared prefix
            // (`python3-foo`/`python3-bar`) is not a stem.
            let stem_word = |rest: &str| {
                rest.starts_with(|c: char| c.is_ascii_alphabetic())
                    && rest.ends_with(|c: char| c.is_ascii_digit())
            };
            name_norms.iter().any(|name_norm| {
                base_norms.iter().any(|base_norm| {
                    let limit = name_norm.len().min(base_norm.len());
                    (3..=limit).any(|common| {
                        name_norm.is_char_boundary(common)
                            && base_norm.is_char_boundary(common)
                            && name_norm[..common] == base_norm[..common]
                            && name_norm[..common].ends_with(|c: char| c.is_ascii_digit())
                            && stem_word(&name_norm[common..])
                            && (base_norm[common..].is_empty()
                                || base_norm[common..]
                                    .starts_with(|c: char| c.is_ascii_alphabetic()))
                    })
                })
            })
        };
        // Eligibility first: the EVR/pin evidence is cheap
        // and bounds the name relation, so a survivor with
        // none of it never pays the derived-name windows.
        // The pinned-by-old fallback below still applies to
        // an unrelated name: it needs no name relation.
        let same_evr = replaced_evrs.contains(surv.pkg.evr.as_str());
        let pin_to_old = surv.requires.iter().any(|req| {
            req.exact_pins()
                .any(|(name, evr)| output_bases.contains(name) && replaced_evrs.contains(evr))
        });
        let pinned_by_old =
            pinned_by_old.contains(&(surv.pkg.name.as_str(), surv.pkg.evr.as_str()));
        let name_relation = (same_evr || pin_to_old || pinned_by_old)
            && output_bases
                .iter()
                .any(|base| derived_name(&surv.pkg.name, base));
        if name_relation {
            plausible_dropped.push(surv);
            plausible_dropped_providers.push(surv);
        } else if pinned_by_old {
            plausible_dropped_providers.push(surv);
        }
    }
    let plausible_ptrs: HashSet<*const Parsed<'_>> = plausible_dropped
        .iter()
        .map(|pkg| *pkg as *const _)
        .collect();
    let plausible_provider_ptrs: HashSet<*const Parsed<'_>> = plausible_dropped_providers
        .iter()
        .map(|pkg| *pkg as *const _)
        .collect();
    // Sole satisfaction by a plausible dropped output: the
    // requirement resolves only on the stale copy, so the
    // cell is unproven, never a Pass. Judged after proven
    // failures below, which dominate it. The scan runs
    // only when a plausible dropped output exists, and
    // only over requirements naming what it provides.
    let dropped_unknown: Option<String> = if plausible_dropped_providers.is_empty() {
        None
    } else {
        let provided_names: BTreeSet<String> = plausible_dropped_providers
            .iter()
            .flat_map(|pkg| identity_names(pkg, &index))
            .collect();
        let mut reason = None;
        'requirers: for (requirer, req) in candidate
            .iter()
            .flat_map(|cand| cand.requires.iter().map(move |req| (cand, req)))
            .chain(
                survivors
                    .iter()
                    .copied()
                    .filter(|surv| {
                        arch_in_cell(&cell.arch, &surv.pkg.arch)
                            && !plausible_provider_ptrs.contains(&(*surv as *const _))
                    })
                    .flat_map(|surv| surv.requires.iter().map(move |req| (surv, req))),
            )
        {
            if !req
                .caps()
                .any(|cap| provided_names.contains(cap.name.as_str()))
            {
                continue;
            }
            let entries = lookup.providers_for(req, true);
            let grouped = group_providers(&entries);
            // Judge every branch that can be operative
            // in the merged set: a conditional whose
            // trigger cannot fire resolves vacuously
            // however its required capability is
            // provided, so it has no operative branch
            // and sole satisfaction by a plausible
            // dropped output is not unproven there; an
            // else requirement reads its fallback branch
            // alone then, its required branch alone when
            // the trigger definitely fires, and either
            // branch between those, so sole satisfaction
            // of either operative branch by a plausible
            // dropped output is unproven however clean
            // the other branch is.
            let branches = req.branches(
                conditional_trigger_absent(&cell.arch, req, &grouped),
                conditional_trigger_definite(&cell.arch, requirer, req, &grouped),
            );
            for branch in &branches {
                let satisfying: Vec<&Parsed<'_>> = grouped
                    .iter()
                    .filter(|(provider, caps)| {
                        arch_in_cell(&cell.arch, &provider.pkg.arch)
                            && branch.satisfied_by_provider(caps) == Some(true)
                            && (std::ptr::eq(*provider, requirer)
                                || co_installable(requirer, provider, &index) == Some(true))
                    })
                    .map(|(provider, _)| *provider)
                    .collect();
                if !satisfying.is_empty()
                    && satisfying
                        .iter()
                        .all(|provider| plausible_provider_ptrs.contains(&(*provider as *const _)))
                {
                    reason = Some(format!(
                        "{} requires {}, which only {} provides, a plausible dropped output of {} whose source ownership the snapshot does not establish",
                        requirer.pkg.name,
                        req.text(),
                        satisfying[0].pkg.name,
                        cell.source_package
                    ));
                    break 'requirers;
                }
            }
        }
        reason
    };

    // An unparsable target capability that touches a
    // replaced name, a candidate requirement or a
    // candidate-obsoleted name cannot be judged leniently:
    // Unknown. The touch set is per kind - a provide also
    // touches candidate conflicts (it can hide
    // co-installability), a conflict or obsolete also
    // touches the candidate identity (name, provides,
    // owned files). Requirer/provider and
    // requirer/replaced co-installability text is judged
    // pair-scoped below, never by a global requirer set a
    // third party or the requirer itself could poison.
    // This runs before the proven-failure
    // computation because those failures rely on the
    // absence of exactly this evidence. A well-formed
    // foreign or source arch survivor is not installable
    // in the cell and its text poisons nothing here.
    let candidate_req_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| {
            cand.requires
                .iter()
                .flat_map(|req| req.caps().map(|cap| cap.name.as_str()))
        })
        .collect();
    let candidate_obsoletes_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.obsoletes.iter().map(|cap| cap.name.as_str()))
        .collect();
    let candidate_conflicts_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| {
            cand.conflicts.iter().flat_map(|cap| {
                let inner = match otherproviders_inner(cap) {
                    Some(Some(inner)) => Some(inner),
                    _ => None,
                };
                [Some(cap.name.as_str()), inner].into_iter().flatten()
            })
        })
        .collect();
    let candidate_identity_names: BTreeSet<String> = candidate
        .iter()
        .flat_map(|cand| identity_names(cand, &index))
        .collect();
    // Requirers of a replaced capability: the survivors
    // whose broken-requirement verdict co-installability
    // evidence can hide, in either direction.
    let requirers: Vec<&Parsed<'_>> = survivors
        .iter()
        .copied()
        .filter(|surv| {
            arch_in_cell(&cell.arch, &surv.pkg.arch)
                && surv.requires.iter().any(|req| {
                    req.caps()
                        .any(|cap| replaced_names.contains(cap.name.as_str()))
                })
        })
        .collect();
    // A judged survivor conditional reads its trigger's
    // absence in the parsed provider index, so
    // unparsable text naming that trigger hides whether
    // it fires: the trigger name touches, scoped to the
    // conditionals this cell judges (naming a replaced
    // capability, or a plausible dropped output's
    // provided name), never every survivor conditional
    // in the repository. A candidate conditional's
    // trigger already touches through the candidate
    // requirement names above.
    let dropped_provided_names: BTreeSet<String> = plausible_dropped_providers
        .iter()
        .flat_map(|pkg| identity_names(pkg, &index))
        .collect();
    let conditional_trigger_names: BTreeSet<&str> = survivors
        .iter()
        .copied()
        .filter(|surv| arch_in_cell(&cell.arch, &surv.pkg.arch))
        .flat_map(|surv| surv.requires.iter())
        .filter(|req| {
            req.trigger.is_some()
                && req.caps().any(|cap| {
                    replaced_names.contains(cap.name.as_str())
                        || dropped_provided_names.contains(cap.name.as_str())
                })
        })
        .filter_map(|req| req.trigger.as_ref().map(|trigger| trigger.name.as_str()))
        .collect();
    // The touch sets, indexed once for the whole cell:
    // the base set carries every replaced file path, so
    // judging each survivor's raw text against it is a
    // lookup per atom form, never a scan of the set.
    let base_touch = TouchNames::new(
        replaced_names
            .iter()
            .map(|name| name.as_str())
            .chain(candidate_req_names.iter().copied())
            .chain(candidate_obsoletes_names.iter().copied())
            .chain(conditional_trigger_names.iter().copied()),
    );
    let conflicts_touch = TouchNames::new(candidate_conflicts_names.iter().copied());
    let identity_touch = TouchNames::new(candidate_identity_names.iter().map(|name| name.as_str()));
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        for raw in surv.unparsable {
            let touched = base_touch.touches(&raw.text)
                || match raw.kind {
                    "provides" => conflicts_touch.touches(&raw.text),
                    "conflicts" | "obsoletes" => identity_touch.touches(&raw.text),
                    _ => false,
                };
            if touched {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable {} capability {:?} touches the candidate replacement",
                    surv.pkg.name, raw.kind, raw.text
                ));
            }
        }
    }
    // A survivor file path spelled so it only lexically
    // names a candidate-required or replaced path hides
    // whether that requirement resolves: Unknown, never
    // a proven unresolved or dropped Fail. Malformed
    // identity evidence satisfies nothing, so its path
    // spelling hides no satisfaction and the Fail stands.
    // The index keys such spellings by the path they name,
    // so this is a lookup per required or replaced name,
    // never a scan of survivor files.
    {
        let mut first: Option<usize> = None;
        for name in candidate_req_names
            .iter()
            .copied()
            .chain(replaced_names.iter().map(|name| name.as_str()))
        {
            for at in index.normalized_entries(name) {
                let idx = index.files[*at as usize].pkg as usize;
                if survivor[idx]
                    && !foreign_arch(&cell.arch, &index.binaries[idx])
                    && !malformed_identity(&index.binaries[idx])
                {
                    first = Some(first.map_or(idx, |seen| seen.min(idx)));
                }
            }
        }
        if let Some(idx) = first {
            return CellVerdict::Unknown(format!(
                "{:?}: a survivor file path is spelled so it only lexically names a required path",
                index.binaries[idx].name
            ));
        }
    }
    // Pair-scoped co-installability text touches. A
    // requirer of a replaced capability against each
    // surviving provider satisfying that requirement, and
    // against each replaced binary: unparsable conflicts,
    // obsoletes or provides text on either side naming the
    // other hides whether the requirement resolves after
    // the replacement, or was ever satisfied before it -
    // Unknown, never a proven Pass or dropped Fail. The
    // provider set is the satisfying providers only, the
    // requirer itself excluded, so third-party and
    // version-unsatisfying text poisons nothing.
    let mut identity_cache: HashMap<usize, TouchNames> = HashMap::new();
    for requirer in &requirers {
        let mut providers: Vec<&Parsed<'_>> = Vec::new();
        for req in requirer.requires.iter().filter(|req| {
            req.caps()
                .any(|cap| replaced_names.contains(cap.name.as_str()))
        }) {
            let entries = lookup.providers_for(req, true);
            let grouped = group_providers(&entries);
            // Judge every branch that can be operative
            // in the merged set: a conditional whose
            // trigger cannot fire resolves vacuously, so
            // co-installability text beside a provider of
            // its required capability hides nothing; an
            // else requirement reads its fallback branch
            // alone then, its required branch alone when
            // the trigger definitely fires, and either
            // branch between those.
            let branches = req.branches(
                conditional_trigger_absent(&cell.arch, req, &grouped),
                conditional_trigger_definite(&cell.arch, requirer, req, &grouped),
            );
            for (provider, caps) in &grouped {
                if branches
                    .iter()
                    .any(|branch| branch.satisfied_by_provider(caps) == Some(true))
                    && !std::ptr::eq(*provider, *requirer)
                    && arch_in_cell(&cell.arch, &provider.pkg.arch)
                    && provider.target_idx.is_some_and(|idx| survivor[idx])
                    && !providers.iter().any(|seen| std::ptr::eq(*seen, *provider))
                {
                    providers.push(provider);
                }
            }
        }
        for provider in providers {
            if co_installability_text_touch(requirer, provider, &index, &mut identity_cache) {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable capability text hides co-installability with {}, the surviving provider of a replaced capability",
                    requirer.pkg.name, provider.pkg.name
                ));
            }
        }
        for pkg in &replaced_pkgs {
            if !foreign_arch(&cell.arch, pkg.pkg)
                && co_installability_text_touch(requirer, pkg, &index, &mut identity_cache)
            {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable capability text hides co-installability with {}, the replaced binary",
                    requirer.pkg.name, pkg.pkg.name
                ));
            }
        }
    }

    let mut problems: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    // Candidate requirements must resolve in the merged
    // set through a co-installable provider. An
    // unparsable comparison reads Unknown, never a
    // proven unresolved Fail or a guessed Pass.
    for cand in &candidate {
        for req in cand.requires {
            match requirement_satisfied(
                &cell.arch,
                cand,
                req,
                &lookup.providers_for(req, true),
                &index,
            ) {
                Some(true) => {}
                Some(false) => problems.push(format!(
                    "{} requires {}, which nothing co-installable in the merged repo provides",
                    cand.pkg.name,
                    req.text()
                )),
                None => unknowns.push(format!(
                    "{} requires {}, whose satisfaction comparison is unparsable",
                    cand.pkg.name,
                    req.text()
                )),
            }
        }
    }
    // Surviving target requirements the candidate broke:
    // on a replaced capability name, satisfied before,
    // unresolved after.
    for surv in &survivors {
        if !arch_in_cell(&cell.arch, &surv.pkg.arch) {
            continue;
        }
        for req in surv.requires {
            if !req
                .caps()
                .any(|cap| replaced_names.contains(cap.name.as_str()))
            {
                continue;
            }
            match (
                requirement_satisfied(
                    &cell.arch,
                    surv,
                    req,
                    &lookup.providers_for(req, false),
                    &index,
                ),
                requirement_satisfied(
                    &cell.arch,
                    surv,
                    req,
                    &lookup.providers_for(req, true),
                    &index,
                ),
            ) {
                (Some(true), Some(false)) if plausible_ptrs.contains(&(*surv as *const _)) => {
                    // A plausible dropped output may leave
                    // with the old build: its broken
                    // requirement is unproven, not a proven
                    // dropped Fail.
                    unknowns.push(format!(
                        "{} requires {}, which the candidate replacement drops, and {} is a plausible dropped output of {} whose source ownership the snapshot does not establish",
                        surv.pkg.name,
                        req.text(),
                        surv.pkg.name,
                        cell.source_package
                    ))
                }
                (Some(true), Some(false)) => problems.push(format!(
                    "{} requires {}, which the candidate replacement drops from the merged repo",
                    surv.pkg.name,
                    req.text()
                )),
                (Some(true), None) | (None, Some(false)) => unknowns.push(format!(
                    "{} requires {}, whose satisfaction comparison is unparsable",
                    surv.pkg.name,
                    req.text()
                )),
                _ => {}
            }
        }
    }
    // File conflicts: candidate files against co-installable
    // survivors and against each other. Survivor owners
    // come from the snapshot file index, one lookup per
    // candidate path, and only candidate entries are
    // paired - survivor-survivor pairs (shared directories
    // with tens of thousands of owners) are never
    // enumerated, and no survivor file list is scanned.
    let candidate_paths: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.pkg.files.iter().map(|file| file.path.as_str()))
        .collect();
    // Per-file identity the supplied target carries for
    // co-owning rows, keyed by the row, its recorded
    // source identity and the path it was read for. A
    // cached index was built from an earlier
    // submission's merged read, whose bounded identity
    // read covered that candidate's co-owners only, so
    // this candidate's co-owner identity arrives with
    // the supplied target and fills the cached entries'
    // missing identity below; identity the index already
    // carries stands. The overlay is built only when the
    // index was not built from this same supplied target
    // (a cache miss already carries its identity, a
    // candidate-only cell supplies none), and only for
    // the co-owner rows and paths the candidate touches:
    // supplied rows are scanned by row key, never every
    // supplied file. Duplicate supplied rows for one
    // needed key are ambiguous - which row the cached
    // entry is cannot be told apart - so they overlay
    // nothing, never last-row-wins.
    type RowKey<'a> = (&'a str, &'a str, &'a str, Option<&'a SourceIdentity>);
    let identity_overlay: HashMap<(RowKey<'_>, &str), Option<&PackageFile>> =
        if !overlay_needed || cell.target.is_empty() {
            HashMap::new()
        } else {
            let mut needed: HashMap<RowKey<'_>, HashSet<String>> = HashMap::new();
            for path in &candidate_paths {
                let alias =
                    usrmerge_alias(path).filter(|alias| !candidate_paths.contains(alias.as_str()));
                for lookup in std::iter::once(*path).chain(alias.as_deref()) {
                    for entry in index.files_for_path(lookup) {
                        let idx = entry.pkg as usize;
                        if !survivor[idx]
                            || !arch_in_cell(&cell.arch, &index.binaries[idx].arch)
                            || malformed_identity(&index.binaries[idx])
                        {
                            continue;
                        }
                        let row = (
                            index.binaries[idx].name.as_str(),
                            index.binaries[idx].arch.as_str(),
                            index.binaries[idx].evr.as_str(),
                            index.binaries[idx].source.as_ref(),
                        );
                        let owned_path = index.entry_path(entry);
                        let needed_paths = needed.entry(row).or_default();
                        if let Some(alias) = usrmerge_alias(&owned_path) {
                            needed_paths.insert(alias);
                        }
                        needed_paths.insert(owned_path);
                    }
                }
            }
            fn row_of<'a>(pkg: &'a BinaryPackage) -> RowKey<'a> {
                (
                    pkg.name.as_str(),
                    pkg.arch.as_str(),
                    pkg.evr.as_str(),
                    pkg.source.as_ref(),
                )
            }
            let mut seen_rows: HashSet<RowKey<'_>> = HashSet::new();
            let mut duplicate_rows: HashSet<RowKey<'_>> = HashSet::new();
            for pkg in &cell.target {
                let row = row_of(pkg);
                if needed.contains_key(&row) && !seen_rows.insert(row) {
                    duplicate_rows.insert(row);
                }
            }
            let mut overlay: HashMap<(RowKey<'_>, &str), Option<&PackageFile>> = HashMap::new();
            for pkg in &cell.target {
                let row = row_of(pkg);
                if duplicate_rows.contains(&row) {
                    continue;
                }
                // Needed paths grouped by row: the scan
                // looks each supplied path up borrowed in
                // its row's set, so a miss - every other
                // file of a large co-owner package -
                // allocates no temporary path.
                let Some(needed_paths) = needed.get(&row) else {
                    continue;
                };
                for file in &pkg.files {
                    if file.digest.is_none()
                        && file.link_target.is_none()
                        && file.mode.is_none()
                        && file.owner.is_none()
                    {
                        continue;
                    }
                    if !needed_paths.contains(file.path.as_str()) {
                        continue;
                    }
                    match overlay.entry((row, file.path.as_str())) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(Some(file));
                        }
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            entry.insert(None);
                        }
                    }
                }
            }
            overlay
        };
    let mut survivor_owners: BTreeMap<&str, Vec<(&Parsed<'_>, PackageFile)>> = BTreeMap::new();
    for path in &candidate_paths {
        // The exact path and its usrmerge alias are the
        // same file on a merged system, so a survivor
        // owning either spelling co-owns the candidate
        // path. The alias lookup is skipped when the
        // candidate owns the alias spelling itself: the
        // exact lookup for that path already pairs them.
        let alias = usrmerge_alias(path).filter(|alias| !candidate_paths.contains(alias.as_str()));
        for lookup in std::iter::once(*path).chain(alias.as_deref()) {
            for entry in index.files_for_path(lookup) {
                let idx = entry.pkg as usize;
                // A foreign-arch survivor cannot co-install in
                // this cell, so its files clash with nothing
                // here. A malformed-identity survivor stays out
                // of the proven index too: its conflicts and
                // obsoletes were stripped with its parsed
                // capabilities, so an overlapping candidate
                // path cannot prove a co-installable clash; the
                // deferred arm below reads the overlap Unknown.
                if !survivor[idx]
                    || !arch_in_cell(&cell.arch, &index.binaries[idx].arch)
                    || malformed_identity(&index.binaries[idx])
                {
                    continue;
                }
                let mut owned = index.entry_file(entry);
                // The exact spelling decides where the
                // supplied identity carries it (an
                // ambiguous exact entry overlays nothing);
                // the usrmerge alias spelling is the same
                // file and fills only where no exact entry
                // was supplied. A supplied file whose kind
                // disagrees with the cached entry -
                // directory, ghost, or symlink against a
                // proven real file either way - overlays
                // nothing: filling its digest, link, mode
                // or owner over the cached kind would
                // composite an identity no single read
                // carried and prove what the evidence does
                // not, so the co-owned identity stays
                // unproven on the cached entry alone.
                let row = (
                    index.binaries[idx].name.as_str(),
                    index.binaries[idx].arch.as_str(),
                    index.binaries[idx].evr.as_str(),
                    index.binaries[idx].source.as_ref(),
                );
                let overlay = match identity_overlay.get(&(row, owned.path.as_str())) {
                    Some(overlay) => *overlay,
                    None => usrmerge_alias(&owned.path)
                        .and_then(|alias| identity_overlay.get(&(row, alias.as_str())).copied())
                        .flatten(),
                };
                if let Some(overlay) = overlay.filter(|overlay| {
                    overlay.is_dir == owned.is_dir
                        && overlay.ghost == owned.ghost
                        && !(overlay.link_target.is_some() && proven_real_file(&owned))
                        && !(proven_real_file(overlay) && owned.link_target.is_some())
                }) {
                    if owned.digest.is_none() {
                        owned.digest = overlay.digest.clone();
                    }
                    if owned.link_target.is_none() {
                        owned.link_target = overlay.link_target.clone();
                    }
                    if owned.mode.is_none() {
                        owned.mode = overlay.mode.clone();
                    }
                    if owned.owner.is_none() {
                        owned.owner = overlay.owner.clone();
                    }
                }
                survivor_owners
                    .entry(path)
                    .or_default()
                    .push((&target[idx], owned));
            }
        }
    }
    let mut candidate_owners: BTreeMap<&str, Vec<(&Parsed<'_>, &PackageFile)>> = BTreeMap::new();
    for cand in &candidate {
        for file in &cand.pkg.files {
            candidate_owners
                .entry(file.path.as_str())
                .or_default()
                .push((cand, file));
        }
    }
    let check_pair = |a_pkg: &Parsed<'_>,
                      a_file: &PackageFile,
                      b_pkg: &Parsed<'_>,
                      b_file: &PackageFile,
                      problems: &mut Vec<String>,
                      unknowns: &mut Vec<String>| {
        if a_pkg.pkg.name == b_pkg.pkg.name && a_pkg.pkg.arch == b_pkg.pkg.arch {
            return;
        }
        // The co-ownership shapes a published repository
        // carries by construction pass before any clash
        // reading: ghost against ghost, an alternatives
        // link against an unproven co-owner, and a
        // `-32bit` pair at one EVR (see
        // `exempt_coownership`).
        if exempt_coownership(a_pkg, a_file, b_pkg, b_file) {
            return;
        }
        match co_installable(a_pkg, b_pkg, &index) {
            Some(true) => {}
            Some(false) => return,
            None => {
                // The shared path is proven; whether the
                // pair can co-install is not, so the clash
                // reads Unknown, never a proven Fail or a
                // silent Pass. Identical files and shared
                // directories clash with nothing either way.
                if !shared_dir(a_file, b_file) && !provably_identical(a_file, b_file) {
                    unknowns.push(format!(
                        "file {} is owned by both {} and {}, whose co-installability comparison is unparsable",
                        a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
                    ));
                }
                return;
            }
        }
        if shared_dir(a_file, b_file) || provably_identical(a_file, b_file) {
            return;
        }
        if [a_pkg, b_pkg]
            .iter()
            .any(|pkg| plausible_ptrs.contains(&(*pkg as *const _)))
        {
            // A plausible dropped output may leave with
            // the old build: the overlap is unproven, not
            // a proven clash.
            unknowns.push(format!(
                "file {} is owned by both {} and {}, and one is a plausible dropped output of {} whose source ownership the snapshot does not establish",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name, cell.source_package
            ));
            return;
        }
        if provably_different(a_file, b_file) {
            problems.push(format!(
                "file {} is owned by both {} and {}, which can co-install",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
            ));
        } else {
            // Co-owned, co-installable, and the snapshot
            // proves neither identity nor difference
            // (repodata carries no per-file digest, link
            // target, mode or owner for the target side):
            // unproven, never a proven Fail on unproven
            // difference and never a Pass on unproven
            // identity.
            unknowns.push(format!(
                "file {} is owned by both {} and {}, and {CO_OWNED_IDENTITY_UNKNOWN}",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
            ));
        }
    };
    for (path, entries) in &candidate_owners {
        for (i, (a_pkg, a_file)) in entries.iter().enumerate() {
            for (b_pkg, b_file) in &entries[i + 1..] {
                check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
            }
            if let Some(survivors_at_path) = survivor_owners.get(path) {
                for (b_pkg, b_file) in survivors_at_path {
                    check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
                }
            }
        }
        // Candidate binaries spelling one usrmerged path
        // both ways clash with each other exactly as they
        // would with a survivor. Judged once, from the
        // legacy spelling, so the pair is not reported
        // twice.
        if let Some(alias) = usrmerge_alias(path)
            && path < &alias.as_str()
            && let Some(alias_entries) = candidate_owners.get(alias.as_str())
        {
            for (a_pkg, a_file) in entries {
                for (b_pkg, b_file) in alias_entries {
                    check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
                }
            }
        }
    }
    if !problems.is_empty() {
        problems.sort();
        problems.dedup();
        return CellVerdict::Fail(problems);
    }
    if !unknowns.is_empty() {
        unknowns.sort();
        unknowns.dedup();
        return CellVerdict::Unknown(unknowns.join("; "));
    }
    if let Some(reason) = dropped_unknown {
        return CellVerdict::Unknown(reason);
    }
    // Deferred capability-text touches: evidence that can
    // hide a replacement or a dropped capability, judged
    // after proven failures because a proven Fail on
    // trustworthy evidence dominates it - a malformed
    // provider satisfies nothing and its unresolved
    // requirement fails above, it does not read Unknown
    // here. A replaced binary's unparsable provide naming
    // a survivor requirement, conflict or obsolete (whole
    // text, either direction against unparsable survivor
    // text, malformed-identity raw text alike), a
    // replaced file path spelled so it only lexically
    // names a survivor-required path, and a
    // malformed-identity survivor's raw requirement naming
    // a replaced or obsoleted capability or raw provide
    // naming an obsoleted capability all read Unknown,
    // never a surviving Pass. Malformed conflicts and
    // obsoletes hide co-installability only beside a file
    // or requirement touch, which is judged on its own
    // arm; alone they touch nothing.
    let needs_survivor_cap_names = replaced_pkgs.iter().any(|pkg| {
        !foreign_arch(&cell.arch, pkg.pkg)
            && (pkg.unparsable.iter().any(|raw| raw.kind == "provides")
                || pkg.target_idx.is_some_and(|idx| {
                    index
                        .pkg_file_paths(idx)
                        .iter()
                        .any(|path| normalized_path(path) != *path)
                }))
    });
    let survivor_cap_names: HashSet<&str> = if needs_survivor_cap_names {
        survivors
            .iter()
            .filter(|surv| arch_in_cell(&cell.arch, &surv.pkg.arch))
            .flat_map(|surv| {
                surv.requires
                    .iter()
                    .flat_map(|req| req.caps().map(|cap| cap.name.as_str()))
                    .chain(surv.conflicts.iter().map(|cap| cap.name.as_str()))
                    .chain(surv.obsoletes.iter().map(|cap| cap.name.as_str()))
            })
            .collect()
    } else {
        HashSet::new()
    };
    let survivor_cap_touch = TouchNames::new(survivor_cap_names.iter().copied());
    // Every survivor raw requirement/conflict/obsolete
    // text, unioned once: the replaced-side arms below
    // judge against the union, never a fresh scan of
    // every survivor per replaced capability or path.
    // Both raw-text collections: a valid survivor naming
    // a path inside a rich requirement carries it in
    // `unparsable`, a malformed-identity survivor in
    // `malformed_caps`; either spelling touches.
    let mut survivor_raw_forms = TextForms::default();
    if needs_survivor_cap_names {
        for surv in &survivors {
            if foreign_arch(&cell.arch, surv.pkg) {
                continue;
            }
            for other in surv.unparsable.iter().chain(surv.malformed_caps.iter()) {
                if matches!(other.kind, "requires" | "conflicts" | "obsoletes") {
                    survivor_raw_forms.add_text(&other.text);
                }
            }
        }
    }
    for pkg in &replaced_pkgs {
        if foreign_arch(&cell.arch, pkg.pkg) {
            continue;
        }
        for raw in pkg.unparsable {
            if raw.kind != "provides" {
                continue;
            }
            if survivor_cap_touch.touches(&raw.text) || survivor_raw_forms.touches_text(&raw.text) {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable provides capability {:?} touches a survivor capability",
                    pkg.pkg.name, raw.text
                ));
            }
        }
        for path in pkg
            .target_idx
            .map(|idx| index.pkg_file_paths(idx))
            .unwrap_or_default()
        {
            let normalized = normalized_path(&path);
            let text_touch = normalized != path && survivor_raw_forms.touches_name(&normalized);
            if normalized != path
                && (survivor_cap_names.contains(normalized.as_str()) || text_touch)
            {
                return CellVerdict::Unknown(format!(
                    "{:?}: a replaced file path is spelled so it only lexically names a required path",
                    pkg.pkg.name
                ));
            }
        }
    }
    let malformed_requires_touch = TouchNames::new(
        replaced_names
            .iter()
            .map(|name| name.as_str())
            .chain(candidate_obsoletes_names.iter().copied()),
    );
    let obsoletes_touch = TouchNames::new(candidate_obsoletes_names.iter().copied());
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        for raw in surv.malformed_caps {
            let touched = match raw.kind {
                "name" => base_touch.touches(&raw.text),
                "requires" => malformed_requires_touch.touches(&raw.text),
                "provides" => obsoletes_touch.touches(&raw.text),
                _ => false,
            };
            if touched {
                return CellVerdict::Unknown(format!(
                    "{:?}: malformed name, arch or EVR on a survivor whose {} capability {:?} touches the candidate replacement",
                    surv.pkg.name, raw.kind, raw.text
                ));
            }
        }
    }
    // Malformed identity evidence touching the candidate
    // replacement cannot be judged, and a proven failure
    // above already dominates it: a replaced binary whose
    // name, arch or EVR is malformed (what the replacement
    // removes cannot be read whole), a malformed survivor
    // whose name collapses to a candidate, replaced or
    // obsoleted name, whose recorded requirements name a
    // replaced capability, or whose files own a candidate
    // path, and any survivor file path spelled so it only
    // lexically names a candidate path. A malformed
    // survivor touching none of these stays lenient.
    if replaced_pkgs
        .iter()
        .any(|pkg| !foreign_arch(&cell.arch, pkg.pkg) && malformed_identity(pkg.pkg))
    {
        return CellVerdict::Unknown(
            "a replaced target binary carries a malformed name, arch or EVR, so what the replacement removes cannot be read whole"
                .to_string(),
        );
    }
    let touch_names: BTreeSet<&str> = candidate
        .iter()
        .map(|cand| cand.pkg.name.as_str())
        .chain(
            replaced_pkgs
                .iter()
                .filter(|pkg| !foreign_arch(&cell.arch, pkg.pkg))
                .map(|pkg| pkg.pkg.name.as_str()),
        )
        .chain(
            candidate
                .iter()
                .flat_map(|cand| cand.obsoletes.iter().map(|cap| cap.name.as_str())),
        )
        .collect();
    // Owner rows touching a candidate path, exact or by
    // malformed spelling, from the file index: one lookup
    // per candidate path, never a survivor file scan.
    let mut normalized_candidate_owners: BTreeSet<usize> = BTreeSet::new();
    let mut exact_candidate_owners: BTreeSet<usize> = BTreeSet::new();
    for path in &candidate_paths {
        // The usrmerge alias is the same file: a
        // malformed survivor owning either spelling
        // touches the candidate path.
        let alias = usrmerge_alias(path);
        for spelling in std::iter::once(path.to_string()).chain(alias) {
            for at in index.normalized_entries(&spelling) {
                normalized_candidate_owners.insert(index.files[*at as usize].pkg as usize);
            }
            for entry in index.files_for_path(&spelling) {
                exact_candidate_owners.insert(entry.pkg as usize);
            }
        }
    }
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        let malformed_path_touch = surv
            .target_idx
            .is_some_and(|idx| normalized_candidate_owners.contains(&idx));
        if malformed_path_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: a survivor file path is spelled so it only lexically names a candidate path",
                surv.pkg.name
            ));
        }
        if !malformed_identity(surv.pkg) {
            continue;
        }
        // Requirement-text touch is judged whole above over
        // the retained raw texts; name and file touch remain.
        let name_touch = touch_names.contains(normalized_name(&surv.pkg.name).as_str());
        let file_touch = surv
            .target_idx
            .is_some_and(|idx| exact_candidate_owners.contains(&idx));
        if name_touch || file_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: malformed name, arch or EVR on a survivor touching the candidate replacement",
                surv.pkg.name
            ));
        }
    }
    CellVerdict::Pass
}

/// The usrmerge alias of a path: `/bin`, `/sbin`, `/lib`
/// and `/lib64` are symlinks into `/usr` on a merged
/// system, so the two spellings name one file. `None`
/// for a path outside those trees (and for the tree
/// roots themselves, whose ownership is the filesystem
/// package's, not a clash between spellings).
pub(crate) fn usrmerge_alias(path: &str) -> Option<String> {
    for (legacy, merged) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib64/", "/usr/lib64/"),
        ("/lib/", "/usr/lib/"),
    ] {
        if let Some(rest) = path.strip_prefix(legacy) {
            return Some(format!("{merged}{rest}"));
        }
        if let Some(rest) = path.strip_prefix(merged) {
            return Some(format!("{legacy}{rest}"));
        }
    }
    None
}

/// A shared directory: not a conflict unless both sides
/// record a mode or owner and they differ.
pub(crate) fn shared_dir(a: &PackageFile, b: &PackageFile) -> bool {
    a.is_dir
        && b.is_dir
        && !matches!((&a.mode, &b.mode), (Some(x), Some(y)) if x != y)
        && !matches!((&a.owner, &b.owner), (Some(x), Some(y)) if x != y)
}

/// A symlink into the update-alternatives farm for its
/// own name: `/usr/bin/markdown` ->
/// `/etc/alternatives/markdown`, the link every
/// alternatives provider owns at the same path.
pub(crate) fn alternatives_link(file: &PackageFile) -> bool {
    let Some(target) = &file.link_target else {
        return false;
    };
    let Some(name) = file.path.rsplit('/').next() else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    if target == &format!("/etc/alternatives/{name}") {
        return true;
    }
    // A relative spelling into the farm resolves
    // against the file parent directory and must land
    // exactly on the farm path; a sibling tree proves
    // no shared shape.
    if target.starts_with(char::from(47u8)) {
        return false;
    }
    let mut parts: Vec<&str> = file
        .path
        .rsplit_once(char::from(47u8))
        .map(|(parent, _)| {
            parent
                .split(char::from(47u8))
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    for segment in target.split(char::from(47u8)) {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts == ["etc", "alternatives", name]
}

/// Metadata proving a real (non-link) file: a recorded
/// digest with no link target. A symlink's digest is
/// empty or absent in the header evidence, and repodata
/// records neither, so absence proves nothing.
pub(crate) fn proven_real_file(file: &PackageFile) -> bool {
    file.link_target.is_none()
        && file
            .digest
            .as_deref()
            .is_some_and(|digest| !digest.is_empty())
}

/// The co-ownership shapes a published repository
/// carries by construction, exempt from the file-clash
/// reading however the per-file identity evidence reads:
///
/// - ghost against ghost: the update-alternatives
///   managed link (`/etc/alternatives/*`, the ghost
///   soname and `java` links) every provider owns; the
///   payload is created by scriptlets, not shipped, so
///   co-ownership is the mechanism, not a clash;
/// - an alternatives link against a co-owner whose
///   metadata does not prove a real file at the path
///   (repodata proves nothing about the survivor's
///   link, and every provider spells the same link);
/// - a `-32bit` pair at the same EVR: the pair is
///   co-installable by construction and shares its
///   architecture-independent files (documentation,
///   configuration) from one build.
pub(crate) fn exempt_coownership(
    a_pkg: &Parsed<'_>,
    a_file: &PackageFile,
    b_pkg: &Parsed<'_>,
    b_file: &PackageFile,
) -> bool {
    // Proven difference defeats every exemption: the
    // shapes pass only while identity is unproven or
    // identical. Ghost link targets may spell
    // differently by construction (each provider
    // points the managed link at its own payload), so
    // that one variance is exempt; kind, mode, owner
    // and digest clashes are not.
    if a_file.ghost && b_file.ghost && !provably_different_ignoring_link(a_file, b_file) {
        return true;
    }
    if !provably_different(a_file, b_file)
        && ((alternatives_link(a_file) && !proven_real_file(b_file))
            || (alternatives_link(b_file) && !proven_real_file(a_file)))
    {
        return true;
    }
    a_pkg.pkg.evr == b_pkg.pkg.evr
        && !provably_different(a_file, b_file)
        && (a_pkg.pkg.name.strip_suffix("-32bit") == Some(b_pkg.pkg.name.as_str())
            || b_pkg.pkg.name.strip_suffix("-32bit") == Some(a_pkg.pkg.name.as_str()))
}

/// Whether the per-file evidence proves two co-owned
/// files different: a directory against a non-directory,
/// recorded digests, link targets, modes or owners that
/// disagree, or a proven symlink against a proven real
/// file. Missing metadata on either side proves
/// nothing: repodata carries no digest, link target,
/// mode or owner for the target side, so the ordinary
/// candidate-against-survivor co-ownership is unproven
/// identity, judged Unknown by the caller, never a
/// proven clash.
pub(crate) fn provably_different_ignoring_link(a: &PackageFile, b: &PackageFile) -> bool {
    // Kind still counts: a proven symlink against a
    // proven real file is a clash, only target against
    // target spelling is exempt.
    if (a.link_target.is_some() && proven_real_file(b))
        || (b.link_target.is_some() && proven_real_file(a))
    {
        return true;
    }
    let mut a = a.clone();
    let mut b = b.clone();
    a.link_target = None;
    b.link_target = None;
    provably_different(&a, &b)
}

pub(crate) fn provably_different(a: &PackageFile, b: &PackageFile) -> bool {
    if a.is_dir != b.is_dir {
        return true;
    }
    if matches!((&a.digest, &b.digest), (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() && x != y)
    {
        return true;
    }
    if matches!((&a.link_target, &b.link_target), (Some(x), Some(y)) if x != y) {
        return true;
    }
    if matches!((&a.mode, &b.mode), (Some(x), Some(y)) if x != y) {
        return true;
    }
    if matches!((&a.owner, &b.owner), (Some(x), Some(y)) if x != y) {
        return true;
    }
    (a.link_target.is_some() && proven_real_file(b))
        || (b.link_target.is_some() && proven_real_file(a))
}

pub(crate) fn provably_identical(a: &PackageFile, b: &PackageFile) -> bool {
    if a.is_dir || b.is_dir {
        return false;
    }
    // Mode and owner are part of identity: same digest
    // with a different mode or owner is a file conflict,
    // and a one-sided missing mode/owner proves nothing.
    if a.mode != b.mode || a.owner != b.owner {
        return false;
    }
    match (&a.digest, &b.digest) {
        (Some(x), Some(y)) if x == y && a.link_target == b.link_target => return true,
        _ => {}
    }
    match (&a.link_target, &b.link_target) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

pub(crate) fn cap_text(cap: &Capability) -> String {
    match (cap.op, &cap.evr) {
        (Some(op), Some(evr)) => {
            let op = match op {
                CapOp::Less => "<",
                CapOp::LessEq => "<=",
                CapOp::Equal => "=",
                CapOp::GreaterEq => ">=",
                CapOp::Greater => ">",
            };
            format!("{} {op} {evr}", cap.name)
        }
        _ => cap.name.clone(),
    }
}
