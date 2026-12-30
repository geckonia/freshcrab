use super::*;

impl<'a> Worker<'a> {
    /// The daemon `spec-notices` leg: download the built
    /// RPMs from the candidate project's judged build cells
    /// (the build leg's cell discipline) into a fresh temp
    /// dir and run the pinned rpmcrab over them plus the
    /// branch specs from the verified snapshot, with the
    /// listing's rpmlintrc filter files read from the branch
    /// and hash-verified against the stamped listing staged
    /// beside the specs. An
    /// incomplete RPM set, no candidate project, or no
    /// verified snapshot reads UNJUDGED naming why — never
    /// the executor's reported counters. An auth failure on
    /// the download propagates: it aborts the run, it does
    /// not escalate one package.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn daemon_spec_notices_leg(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        maintenance_target: Option<&MaintenanceTarget>,
        branch_package: &str,
        build_package: &str,
        context: ValidationContext,
        specified_repository: Option<&str>,
        local_snapshot: Option<&PackageSnapshot>,
        tree: &str,
        identity: &StampIdentity,
        effective_files: &BTreeMap<String, String>,
    ) -> Result<LegEvidence, GeectlError> {
        let Some(candidate_project) = plan.branch_project.as_deref() else {
            return Ok(LegEvidence::rpmcrab_unavailable(format!(
                "no candidate project names built RPMs for {}",
                plan.package
            )));
        };
        let Some(snapshot) = local_snapshot else {
            return Ok(LegEvidence::rpmcrab_unavailable(
                "no verified branch snapshot to judge beside the built RPMs".to_string(),
            ));
        };
        let specs: Vec<(String, String)> = snapshot
            .files
            .iter()
            .filter(|(name, _)| is_spec_file(name))
            .map(|(name, text)| (name.clone(), text.clone()))
            .collect();
        // The listing's rpmlintrc filters, read from the
        // branch source and verified against the stamped
        // listing hashes before any download spend: a filter
        // the daemon cannot read or verify leaves the leg
        // UNJUDGED instead of judging unfiltered.
        let mut filters: Vec<(String, String)> = Vec::new();
        let mut filter_bytes = 0usize;
        for (name, listed) in effective_files
            .iter()
            .filter(|(name, _)| is_rpmlintrc_file(name))
        {
            if listed == "-" {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "daemon rpmcrab cannot verify rpmlintrc {name:?}: the listing carries no hash"
                )));
            }
            let read = match maintenance_target {
                Some(MaintenanceTarget::Gitea { options, repo, .. }) => {
                    let Some((login, branch)) = options.head.split_once(':') else {
                        return Ok(LegEvidence::rpmcrab_unavailable(format!(
                            "daemon rpmcrab cannot read rpmlintrc {name:?}: malformed Gitea head {:?}",
                            options.head
                        )));
                    };
                    gateway
                        .gitea_file(login, repo, branch, name)
                        .map(|text| (text, gitea_blob_sha as fn(&str) -> String))
                }
                _ => gateway
                    .source_file(candidate_project, branch_package, name, None)
                    .map(|text| (text, obs_content_md5 as fn(&str) -> String)),
            };
            let (text, hash) = match read {
                Ok(read) => read,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(LegEvidence::rpmcrab_unavailable(format!(
                        "daemon rpmcrab cannot read rpmlintrc {name:?}: {e}"
                    )));
                }
            };
            if hash(&text) != *listed {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "rpmlintrc {name:?} moved between the tree read and the rpmcrab staging read"
                )));
            }
            filter_bytes += text.len();
            if filter_bytes > 2 * 1024 * 1024 {
                return Ok(LegEvidence::rpmcrab_unavailable(
                    "daemon rpmcrab cannot stage rpmlintrc files over 2097152 bytes".to_string(),
                ));
            }
            filters.push((name.clone(), text));
        }
        let dir = match tempfile::tempdir().map_err(|e| {
            LegEvidence::rpmcrab_unavailable(format!(
                "cannot stage built RPMs for {}: {e}",
                plan.package
            ))
        }) {
            Ok(dir) => dir,
            Err(leg) => return Ok(leg),
        };
        let rpms = match gateway.candidate_rpms(
            candidate_project,
            build_package,
            context,
            specified_repository,
            dir.path(),
        ) {
            Ok(rpms) => rpms,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "daemon built-RPM download failed for {}: {e}",
                    plan.package
                )));
            }
        };
        if !rpms.complete {
            return Ok(LegEvidence::rpmcrab_unavailable(
                rpms.incomplete_reason.unwrap_or_else(|| {
                    format!(
                        "built RPM set for {} in {candidate_project} is incomplete",
                        plan.package
                    )
                }),
            ));
        }
        Ok(daemon_spec_notices_evidence(
            self.rpmcrab,
            &rpms.files,
            &specs,
            &filters,
            tree,
            identity,
            effective_files,
        ))
    }

    /// The extra evidence the daemon grader stages beyond
    /// the spec/changes snapshots, with the target snapshot
    /// verified against the target listing it is staged
    /// beside: patches and other text in
    /// the exact listing, read by the daemon from the branch
    /// and verified against the listing hash, the same names
    /// read from the target as the diff base, deleted text
    /// files staged on the base side, the target listing
    /// itself, and every added/changed/deleted file whose
    /// contents are not staged, named. A deletion or a
    /// non-allowlist change is visible to the grader, never
    /// silently absent from both sides. `Ok(Err)` is
    /// grader-unavailable (a text file the daemon cannot
    /// read, verify, or stage within bounds — the leg stays
    /// UNJUDGED rather than grading a partial tree); an
    /// auth failure propagates as `Err`, aborting the run
    /// like every other daemon read.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grader_extra_files(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        maintenance_target: Option<&MaintenanceTarget>,
        changelog_target: Option<(&str, &str)>,
        branch_package: &str,
        effective_files: &BTreeMap<String, String>,
        local_snapshot: Option<&PackageSnapshot>,
        target_snapshot: Option<&PackageSnapshot>,
    ) -> Result<GraderExtraFiles, GeectlError> {
        const MAX_FILES: usize = 64;
        const MAX_BYTES: usize = 2 * 1024 * 1024;
        // The snapshots stage as text beside the extra files,
        // so the same binary check applies: a spec/changes
        // snapshot carrying NUL leaves the grader unavailable
        // instead of staging as text on either side.
        for (side, snapshot) in [("branch", local_snapshot), ("target", target_snapshot)] {
            if let Some(snapshot) = snapshot {
                for (name, text) in &snapshot.files {
                    if text.contains('\0') {
                        return Ok(Err(format!(
                            "daemon grader cannot stage {side} snapshot file {name:?} as text: binary content"
                        )));
                    }
                }
            }
        }
        let names: Vec<&String> = effective_files
            .keys()
            .filter(|name| {
                !local_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(*name))
                    && grader_text_file(name)
            })
            .collect();
        if names.len() > MAX_FILES {
            return Ok(Err(format!(
                "daemon grader cannot stage {} extra text files (bound {MAX_FILES})",
                names.len()
            )));
        }
        // The branch and target readers for this arm.
        enum Source<'a> {
            Obs {
                branch_project: &'a str,
                branch_package: &'a str,
                target: Option<(&'a str, &'a str)>,
            },
            Gitea {
                login: String,
                repo: &'a str,
                branch: String,
                base_owner: &'a str,
                base_branch: &'a str,
            },
        }
        let source = match maintenance_target {
            Some(MaintenanceTarget::Gitea {
                owner,
                repo,
                options,
            }) => {
                let Some((login, branch)) = options.head.split_once(':') else {
                    return Ok(Err(format!(
                        "daemon grader cannot stage a malformed Gitea head {:?}",
                        options.head
                    )));
                };
                Source::Gitea {
                    login: login.to_string(),
                    repo,
                    branch: branch.to_string(),
                    base_owner: owner,
                    base_branch: &options.base,
                }
            }
            _ => {
                let Some(branch_project) = plan.branch_project.as_deref() else {
                    return Ok(Err(
                        "daemon grader cannot stage without a branch project".to_string()
                    ));
                };
                Source::Obs {
                    branch_project,
                    branch_package,
                    target: changelog_target,
                }
            }
        };
        let read_branch = |name: &str| -> Result<String, GeectlError> {
            match &source {
                Source::Obs {
                    branch_project,
                    branch_package,
                    ..
                } => gateway.source_file(branch_project, branch_package, name, None),
                Source::Gitea {
                    login,
                    repo,
                    branch,
                    ..
                } => gateway.gitea_file(login, repo, branch, name),
            }
        };
        let read_target = |name: &str| -> Result<Option<String>, GeectlError> {
            let read = match &source {
                Source::Obs { target, .. } => match target {
                    Some((project, package)) => gateway.source_file(project, package, name, None),
                    None => return Ok(None),
                },
                Source::Gitea {
                    repo,
                    base_owner,
                    base_branch,
                    ..
                } => gateway.gitea_file(base_owner, repo, base_branch, name),
            };
            match read {
                Ok(text) => Ok(Some(text)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let hash = match &source {
            Source::Obs { .. } => obs_content_md5 as fn(&str) -> String,
            Source::Gitea { .. } => gitea_blob_sha as fn(&str) -> String,
        };
        // The target listing: the diff base the grader judges
        // additions, changes and deletions against. A target
        // naming no package is an absent base (a new package),
        // stated as such; any other failed read leaves the
        // leg UNJUDGED instead of grading without a base.
        let base_read = match &source {
            Source::Obs { target, .. } => target
                .as_ref()
                .map(|(project, package)| gateway.source_files(project, package)),
            Source::Gitea {
                repo,
                base_owner,
                base_branch,
                ..
            } => Some(gateway.gitea_branch_files(base_owner, repo, base_branch)),
        };
        let base_files: Option<BTreeMap<String, String>> = match base_read {
            None => None,
            Some(Ok(files)) => Some(
                files
                    .into_iter()
                    .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
                    .collect(),
            ),
            Some(Err(e)) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Some(Err(e)) if e.kind() == ErrorKind::NotFound => None,
            Some(Err(e)) => {
                return Ok(Err(format!(
                    "daemon grader cannot read the target listing: {e}"
                )));
            }
        };
        // The target snapshot stages as the diff base beside
        // the base listing, so it verifies against that
        // listing before any request is built: snapshot bytes
        // that do not hash to their listing entry, a snapshot
        // file beside no listing entry or beside an absent
        // base, and a branch spec/changes the listing carries
        // but the snapshot lacks are an unverified base, and
        // grading against it would judge a diff that is not
        // the filing's.
        if let Some(reason) =
            target_snapshot_mismatch(target_snapshot, local_snapshot, base_files.as_ref(), hash)
        {
            return Ok(Err(reason));
        }
        let mut extra_local = BTreeMap::new();
        let mut extra_target = BTreeMap::new();
        let mut unstaged_changes: Vec<String> = Vec::new();
        let mut total = 0usize;
        let stage_bytes = |total: &mut usize, text: &str| -> Result<(), String> {
            *total += text.len();
            if *total > MAX_BYTES {
                return Err(format!(
                    "daemon grader cannot stage extra text over {MAX_BYTES} bytes"
                ));
            }
            Ok(())
        };
        for name in names {
            let listed = &effective_files[name];
            if listed == "-" {
                return Ok(Err(format!(
                    "daemon grader cannot verify branch file {name:?}: the listing carries no hash"
                )));
            }
            let text = match read_branch(name) {
                Ok(text) => text,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(Err(format!(
                        "daemon grader cannot read branch file {name:?}: {e}"
                    )));
                }
            };
            if hash(&text) != *listed {
                return Ok(Err(format!(
                    "branch file {name:?} moved between the tree read and the grader staging read"
                )));
            }
            if text.contains('\0') {
                return Ok(Err(format!(
                    "daemon grader cannot stage branch file {name:?} as text: binary content"
                )));
            }
            if let Err(reason) = stage_bytes(&mut total, &text) {
                return Ok(Err(reason));
            }
            extra_local.insert(name.clone(), text);
            // The target side verifies against the base
            // listing like the branch side verifies against
            // the stamped listing: a target read that does not
            // hash to its listing entry — or a present target
            // beside no listing entry, or a missing target
            // beside one — is an unverified base, and grading
            // against it (or reading the file as new) would
            // judge a diff that is not the filing's.
            match read_target(name) {
                Ok(Some(text)) => {
                    let verified = base_files
                        .as_ref()
                        .and_then(|base| base.get(name))
                        .is_some_and(|base_hash| hash(&text) == *base_hash);
                    if !verified {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    if text.contains('\0') {
                        return Ok(Err(format!(
                            "daemon grader cannot stage target file {name:?} as text: binary content"
                        )));
                    }
                    if !target_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name)) {
                        if let Err(reason) = stage_bytes(&mut total, &text) {
                            return Ok(Err(reason));
                        }
                        extra_target.insert(name.clone(), text);
                    }
                }
                Ok(None) => {
                    if base_files
                        .as_ref()
                        .is_some_and(|base| base.contains_key(name))
                    {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing: the listing carries it but the read is absent"
                        )));
                    }
                }
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(Err(format!(
                        "daemon grader cannot read target file {name:?}: {e}"
                    )));
                }
            }
        }
        // Deletions and non-allowlist changes, judged against
        // the base listing. Deleted text stages on the base
        // side; a changed file outside the text allowlist
        // stages when its bytes read as verified text, and
        // otherwise names itself in `unstaged_changes` for
        // the brief's Low rule. Nothing changed is invisible.
        if let Some(base) = &base_files {
            let mut deleted_text = 0usize;
            for (name, base_hash) in base {
                if effective_files.contains_key(name)
                    || target_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name))
                {
                    continue;
                }
                if grader_text_file(name) || is_text_file(name) {
                    deleted_text += 1;
                    if deleted_text > MAX_FILES {
                        return Ok(Err(format!(
                            "daemon grader cannot stage {deleted_text} deleted text files (bound {MAX_FILES})"
                        )));
                    }
                    match read_target(name) {
                        Ok(Some(text)) if hash(&text) == *base_hash => {
                            if text.contains('\0') {
                                return Ok(Err(format!(
                                    "daemon grader cannot stage deleted file {name:?} as text: binary content"
                                )));
                            }
                            if let Err(reason) = stage_bytes(&mut total, &text) {
                                return Ok(Err(reason));
                            }
                            extra_target.insert(name.clone(), text);
                        }
                        Ok(_) => {
                            return Ok(Err(format!(
                                "daemon grader cannot verify deleted file {name:?} against the target listing"
                            )));
                        }
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(e) => {
                            return Ok(Err(format!(
                                "daemon grader cannot read deleted file {name:?}: {e}"
                            )));
                        }
                    }
                } else {
                    unstaged_changes.push(format!("{name} (deleted)"));
                }
            }
        }
        for (name, listed) in effective_files {
            if extra_local.contains_key(name)
                || local_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name))
                || grader_text_file(name)
            {
                continue;
            }
            let base_hash = base_files.as_ref().and_then(|base| base.get(name));
            // Two `-` placeholders are not an unchanged file:
            // neither side carries a verifiable digest, so the
            // file names itself unstaged below instead of
            // comparing equal and vanishing from the evidence.
            if listed != "-" && base_hash == Some(listed) {
                continue;
            }
            let change = if base_hash.is_some() {
                "changed"
            } else {
                "added"
            };
            // Stage verified text whatever its extension; a
            // binary or unverifiable read names the change
            // instead of pretending the file is unchanged.
            // Known archive/binary names are not read at all:
            // downloading a source tarball to prove it is not
            // text spends the forge read for nothing.
            let lower = name.to_ascii_lowercase();
            let binary_name = [
                ".tar", ".tgz", ".tbz2", ".txz", ".zip", ".gz", ".bz2", ".xz", ".zst", ".lzma",
                ".7z", ".rpm", ".deb", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff",
                ".woff2", ".ttf", ".otf", ".so", ".a", ".o", ".bin",
            ]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
                || lower.contains(".tar.");
            let staged = !binary_name
                && match read_branch(name) {
                    // A read that succeeds but hashes to other
                    // bytes than the stamped listing disagrees
                    // with the tree being graded: fail the
                    // grade, as the allowlist and target paths
                    // do, instead of naming it unstaged like a
                    // binary or oversized file.
                    Ok(text) if listed != "-" && hash(&text) != *listed => {
                        return Ok(Err(format!(
                            "branch file {name:?} moved between the tree read and the grader staging read"
                        )));
                    }
                    Ok(text)
                        if listed != "-"
                            && !text.contains('\0')
                            && total + text.len() <= MAX_BYTES =>
                    {
                        total += text.len();
                        extra_local.insert(name.clone(), text);
                        true
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    _ => false,
                };
            if staged {
                // The target side of a staged change is never
                // silently absent: absent beside a staged
                // branch file reads as a new file, so a
                // changed file whose target cannot stage as
                // verified text either fails closed (read
                // error, missing or hash-mismatched against
                // the base listing — an unverified base) or
                // names itself unstaged (binary or over the
                // staging bound — a legitimate content shape
                // the brief's Low rule judges). An added file
                // verifies the other way: a present target
                // beside no listing entry is unverified.
                match (base_hash, read_target(name)) {
                    (_, Err(e)) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    (_, Ok(_))
                        if target_snapshot
                            .is_some_and(|snapshot| snapshot.files.contains_key(name)) => {}
                    (None, Ok(None)) => {}
                    (None, Ok(Some(_))) => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    (Some(base_hash), Ok(Some(text))) if hash(&text) != *base_hash => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    (Some(_), Ok(Some(text))) if text.contains('\0') => {
                        unstaged_changes
                            .push(format!("{name} (changed; target side not staged: binary)"));
                    }
                    (Some(_), Ok(Some(text))) if total + text.len() > MAX_BYTES => {
                        unstaged_changes.push(format!(
                            "{name} (changed; target side not staged: over the staging bound)"
                        ));
                    }
                    (Some(_), Ok(Some(text))) => {
                        total += text.len();
                        extra_target.insert(name.clone(), text);
                    }
                    (Some(_), Ok(None)) => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing: the listing carries it but the read is absent"
                        )));
                    }
                    (_, Err(e)) => {
                        return Ok(Err(format!(
                            "daemon grader cannot read target file {name:?}: {e}"
                        )));
                    }
                }
            } else {
                unstaged_changes.push(format!("{name} ({change})"));
            }
        }
        unstaged_changes.sort();
        Ok(Ok(GraderStagedFiles {
            extra_local,
            extra_target,
            base_files,
            unstaged_changes,
        }))
    }

    /// The validate options for the daemon's changelog checks: the
    /// submitter identity the daemon files under, so the
    /// entry-author-matches-submitter rule judges the branch entry's
    /// author instead of skipping. The rule needs a resolved
    /// identity to judge; without one it skips and the check reads
    /// Note, never Pass. Releases stay unfetched: the
    /// upstream-releases skip is whitelisted by version match in
    /// `validate_changelog_snapshots`. The branch entry is the
    /// generated entry, judged on its own by the validator — no
    /// plan-entry match is asked for.
    #[cfg(test)]
    pub(crate) fn changelog_validate_options() -> ValidateOptions<'static> {
        Self::changelog_validate_options_allowing(false)
    }

    /// The changelog options with the downgrade rule allowed:
    /// only when the operator's recorded override authorizes
    /// exactly the downgrade these snapshots carry (see
    /// `downgrade_authorized`), so the changelog leg does not
    /// refuse a second time what the source leg let through
    /// on the recorded decision.
    pub(crate) fn changelog_validate_options_allowing(
        downgrade_allowed: bool,
    ) -> ValidateOptions<'static> {
        ValidateOptions {
            expected_author: Some(CHANGELOG_AUTHOR),
            downgrade_allowed,
            // The future-entry-date rule judges against the
            // system clock instead of skipping unjudged.
            now: Some(opensuse_source_validator::changelog::system_now()),
            ..Default::default()
        }
    }

    /// Whether a recorded override authorizes every proven
    /// downgrade between these snapshots against
    /// `target_project`: the shared policy judgement over
    /// the validator's EVR verdict, so the changelog leg
    /// and the source leg cannot diverge.
    pub(crate) fn downgrade_authorized(
        &self,
        package: &str,
        local: &PackageSnapshot,
        target: Option<&PackageSnapshot>,
        target_project: Option<&str>,
    ) -> bool {
        if self.downgrade_overrides.is_empty() {
            return false;
        }
        let local_pairs = crate::gates::snapshot_pairs(local);
        let target_pairs = target.map(crate::gates::snapshot_pairs);
        crate::downgrade_policy::judge_downgrade(
            &local_pairs,
            target_pairs.as_deref(),
            Some(package),
            target_project,
            self.downgrade_overrides,
        )
        .fully_authorized()
    }

    /// The CVEs the plan's submission claims to fix, as the
    /// strings the changelog validator's expected-refs check
    /// matches against (see `ExpectedRefs`): the plan carries
    /// them parsed (`CveId`), so `as_str` is already the
    /// uppercase `CVE-YYYY-NNNNN` form, and the leaf
    /// canonicalizes both sides of the match — a zero-padded
    /// citation names the same id either way. Empty for routine
    /// bumps: no expectations means the completeness half does
    /// not run. Bug references ride separately from the plan entry
    /// (see `changelog_expected_bug_refs`).
    pub(crate) fn changelog_expected_cve_ids(plan: &UpdatePlan) -> BTreeSet<String> {
        plan.cves
            .iter()
            .map(|cve| cve.as_str().to_string())
            .collect()
    }

    /// The bug references the plan's entry claims: the branch
    /// entry must retain each boo#/bsc# tag, so a rewrite that
    /// drops the tag refuses at the gate.
    pub(crate) fn changelog_expected_bug_refs(plan: &UpdatePlan) -> BTreeSet<String> {
        crate::submitter::bug_refs_in_changes_entry(&plan.changes_entry)
            .into_iter()
            .collect()
    }

    /// The changelog check for a completed plan: the real geectl
    /// validation over the branch snapshot against the filing
    /// target's snapshot, both read through the gateway (no
    /// worktree). A missing target package (a new package) reads
    /// as no target; any other failed read is an error, never
    /// Unknown — the caller maps an auth failure to AuthRejected,
    /// so a 401 aborts the run instead of escalating the package.
    /// The changelog check for a Gitea-arm plan: the real geectl
    /// validation over the fix branch's spec + changes against no
    /// target snapshot (the Gitea arm has no OBS target). A file
    /// the branch has no copy of (404) is skipped; any other failed
    /// read is an error, like the submit arm.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn gitea_changelog_outcome(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        owner: &str,
        repo: &str,
        branch: &str,
        base_owner: &str,
        base_branch: &str,
        listing: &BTreeMap<String, String>,
    ) -> Result<ChangelogOutcome, GeectlError> {
        let text_files = listing_text_files(listing);
        let local = match self.read_gitea_changelog_snapshot(
            gateway,
            owner,
            repo,
            branch,
            &plan.package,
            &text_files,
            true,
        )? {
            Some(snapshot) => snapshot,
            None => {
                return Ok((
                    CheckOutcome::Unknown {
                        reason: format!("no .changes file on the fix branch for {}", plan.package),
                    },
                    None,
                    None,
                    None,
                ));
            }
        };
        // The snapshot and the listing are two reads of the same
        // branch tip: verify the validated bytes against the
        // stamped hashes before judging them, so a branch that
        // moved between the reads cannot stamp one tree while
        // validating another's.
        if let Some(moved) = snapshot_mismatch(&local, &text_files, listing, gitea_blob_sha) {
            return Ok((
                CheckOutcome::Unknown {
                    reason: format!(
                        "fix branch moved between the tree read and the changelog read for {}: {moved} changed",
                        plan.package
                    ),
                },
                None,
                None,
                None,
            ));
        }
        // The validation target is the pool base the pull
        // request files against: without it every
        // target-dependent rule skips, the outcome reads Note,
        // and the run can never be GREEN — a completed Leap
        // 16.0 run would escalate no matter how clean the
        // branch is. A base with a spec but no .changes keeps
        // its spec bytes as the downgrade/copyright base (the
        // changelog comparison itself reads Note, never Pass);
        // a base with nothing read escalates instead of
        // filing. The target
        // is advisory for validation, like the submit arm's: its
        // movement cannot misbind the stamp, which binds the
        // fix branch tree alone.
        // The base snapshot carries the same names the branch
        // snapshot read, plus every spec/changes name standing
        // on the base itself, so a renamed base spec still
        // judges instead of reading Unknown forever.
        let mut target_names: Vec<String> = local.files.keys().cloned().collect();
        let mut seen_target_names: std::collections::HashSet<String> =
            target_names.iter().cloned().collect();
        // A missing base tree is no base snapshot; any other
        // failed tree read is an error, never a silently
        // narrower snapshot falling back to Unknown. The
        // listing read rides back to the caller: the
        // signing delta guard judges the same pinned base
        // snapshot instead of re-reading the tree.
        let base_listing = match gateway.gitea_branch_tree(base_owner, repo, base_branch) {
            Ok(tree) => {
                for name in tree.files.keys() {
                    if (crate::gates::is_spec_file(name) || crate::gates::is_changes_file(name))
                        && seen_target_names.insert(name.clone())
                    {
                        target_names.push(name.clone());
                    }
                }
                TargetListingRead::Present(tree.files)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) => return Err(e),
        };
        let target = self.read_gitea_changelog_snapshot(
            gateway,
            base_owner,
            repo,
            base_branch,
            &plan.package,
            &target_names,
            false,
        )?;
        // The claimed CVEs ride into the validator as expected
        // refs, so the rewritten branch entry must name each one:
        // a mention in older history never satisfies the check.
        let expected_cves = Self::changelog_expected_cve_ids(plan);
        let expected_bugs = Self::changelog_expected_bug_refs(plan);
        let expected = ExpectedRefs {
            cves: if expected_cves.is_empty() {
                None
            } else {
                Some(&expected_cves)
            },
            bugs: if expected_bugs.is_empty() {
                None
            } else {
                Some(&expected_bugs)
            },
        };
        let spec_name = format!("{}.spec", plan.package);
        let release_project = maintenance_release_project(plan);
        let outcome = validate_changelog_snapshots(
            &local,
            target.as_ref(),
            &Self::changelog_validate_options_allowing(self.downgrade_authorized(
                &plan.package,
                &local,
                target.as_ref(),
                release_project.as_deref(),
            )),
            Self::planned_spec_version(plan),
            &spec_name,
            &expected,
        );
        Ok((outcome, Some(local), target, Some(base_listing)))
    }

    /// Read one side's spec/changes snapshot from the Gitea
    /// arm. `require_stem_changes` is the branch side: no stem
    /// `.changes` (any case spelling the listing predicate
    /// reads) is no snapshot. The base side retains whatever
    /// bytes were read — a base spec without `.changes` is
    /// still the downgrade/copyright base — and reads None
    /// only when nothing was read at all.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_gitea_changelog_snapshot(
        &self,
        gateway: &dyn ObsGateway,
        owner: &str,
        repo: &str,
        branch: &str,
        package: &str,
        names: &[String],
        require_stem_changes: bool,
    ) -> Result<Option<PackageSnapshot>, GeectlError> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for name in snapshot_read_names(package, names) {
            match gateway.gitea_file(owner, repo, branch, &name) {
                Ok(text) => {
                    files.insert(name, text);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e);
                }
            }
        }
        if require_stem_changes {
            if !has_stem_changes(&files, package) {
                return Ok(None);
            }
        } else if files.is_empty() {
            return Ok(None);
        }
        Ok(Some(PackageSnapshot {
            files,
            ..Default::default()
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn changelog_outcome(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        branch_project: &str,
        branch_package: &str,
        file_stem: &str,
        target: Option<(&str, &str)>,
        listing: &BTreeMap<String, String>,
    ) -> Result<ChangelogOutcome, GeectlError> {
        let text_files = listing_text_files(listing);
        let local = match self.read_changelog_snapshot(
            gateway,
            branch_project,
            branch_package,
            file_stem,
            &text_files,
            true,
        )? {
            Some(snapshot) => snapshot,
            None => {
                return Ok((
                    CheckOutcome::Unknown {
                        reason: format!("no .changes file on the branch for {}", plan.package),
                    },
                    None,
                    None,
                    None,
                ));
            }
        };
        // The snapshot and the listing are two reads of the same
        // branch: verify the validated bytes against the stamped
        // hashes before judging them, so a branch that moved
        // between the reads cannot stamp one tree while validating
        // another's. The target snapshot is not stamp-bound, so
        // its movement cannot misbind the stamp.
        if let Some(moved) = snapshot_mismatch(&local, &text_files, listing, obs_content_md5) {
            return Ok((
                CheckOutcome::Unknown {
                    reason: format!(
                        "branch moved between the tree read and the changelog read for {}: {moved} changed",
                        plan.package
                    ),
                },
                None,
                None,
                None,
            ));
        }
        // The target snapshot carries the same names the branch
        // snapshot read, plus every spec/changes name standing
        // in the target package itself, so a renamed target
        // spec still judges instead of reading Unknown forever.
        let mut target_names: Vec<String> = local.files.keys().cloned().collect();
        let mut seen_target_names: std::collections::HashSet<String> =
            target_names.iter().cloned().collect();
        // A missing target package is a new package; any
        // other failed listing read is an error, never a
        // silently narrower snapshot falling back to Unknown.
        // The listing read rides back to the caller: the
        // signing delta guard judges the same pinned target
        // snapshot instead of re-reading the listing. No
        // target named is no listing read at all.
        let target_listing = match target {
            Some((project, package)) => match gateway.source_files(project, package) {
                Ok(listing) => {
                    for name in listing.keys() {
                        if (crate::gates::is_spec_file(name) || crate::gates::is_changes_file(name))
                            && seen_target_names.insert(name.clone())
                        {
                            target_names.push(name.clone());
                        }
                    }
                    Some(TargetListingRead::Present(listing))
                }
                Err(e) if e.kind() == ErrorKind::NotFound => Some(TargetListingRead::Missing),
                Err(e) => return Err(e),
            },
            None => None,
        };
        let target_snapshot = match target {
            None => None,
            Some((project, package)) => self.read_changelog_snapshot(
                gateway,
                project,
                package,
                package,
                &target_names,
                false,
            )?,
        };
        // The claimed CVEs ride into the validator as expected
        // refs, so the rewritten branch entry must name each one:
        // a mention in older history never satisfies the check.
        let expected_cves = Self::changelog_expected_cve_ids(plan);
        let expected_bugs = Self::changelog_expected_bug_refs(plan);
        let expected = ExpectedRefs {
            cves: if expected_cves.is_empty() {
                None
            } else {
                Some(&expected_cves)
            },
            bugs: if expected_bugs.is_empty() {
                None
            } else {
                Some(&expected_bugs)
            },
        };
        let spec_name = format!("{file_stem}.spec");
        Ok((
            validate_changelog_snapshots(
                &local,
                target_snapshot.as_ref(),
                &Self::changelog_validate_options_allowing(self.downgrade_authorized(
                    &plan.package,
                    &local,
                    target_snapshot.as_ref(),
                    target.map(|(project, _)| project),
                )),
                Self::planned_spec_version(plan),
                &spec_name,
                &expected,
            ),
            Some(local),
            target_snapshot,
            target_listing,
        ))
    }

    /// Read a package's spec + changes files into a snapshot for
    /// changelog validation: the stem pair plus every other name
    /// in `names` (every spec/changes in the branch listing for
    /// the local snapshot, the local snapshot's names for the
    /// target), so a multi-spec package is judged whole, never
    /// stem-only. A file the server has no copy of (404) is
    /// skipped — the listing hash verification then reads the
    /// branch as moved for a local file the listing carries; any
    /// other failed read is an error. With
    /// `require_stem_changes` (the branch side) None when the
    /// package carries no stem `.changes` file at all, in any
    /// case spelling the listing predicate reads. Without it
    /// (the target side) whatever bytes were read are retained
    /// — a target spec without `.changes` is still the
    /// downgrade/copyright base — and None means nothing was
    /// read at all (a new package, or a target with nothing
    /// to compare against). The stem files are named after
    /// `file_stem`, not `package`: after branching the package
    /// is renamed (the maintenance arm's dotted name) but the
    /// files keep the source package's names.
    pub(crate) fn read_changelog_snapshot(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        package: &str,
        file_stem: &str,
        names: &[String],
        require_stem_changes: bool,
    ) -> Result<Option<PackageSnapshot>, GeectlError> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for name in snapshot_read_names(file_stem, names) {
            match gateway.source_file(project, package, &name, None) {
                Ok(text) => {
                    files.insert(name, text);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e);
                }
            }
        }
        if require_stem_changes {
            if !has_stem_changes(&files, file_stem) {
                return Ok(None);
            }
        } else if files.is_empty() {
            return Ok(None);
        }
        Ok(Some(PackageSnapshot {
            files,
            ..Default::default()
        }))
    }

    /// Build the maintenance target for a maintenance plan: an
    /// SLE OBS incident payload for an SLE incident plan (from
    /// the proven instance and proven maintenance target the
    /// plan carries), or a Gitea pull request for a community
    /// Leap plan (pool repo + codestream branch from the
    /// gateway's pool resolution, fork owner from the gateway's
    /// Gitea login, fix branch under the conventional name). The
    /// title is the plan description's first line; the body is
    /// the full description. The Gitea reads run here, so a
    /// missing Gitea arm fails the target build (planned with a
    /// note in dry-run, escalated in live mode) instead of
    /// filing to the wrong forge. A failed Gitea read (pool or
    /// login) escalates instead — see step 4 in
    /// `run_maintenance`; only the missing arm takes the payload
    /// path.
    pub(crate) fn maintenance_target(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
    ) -> Result<MaintenanceTarget, GeectlError> {
        let sle_incident = judged_sle_incident(plan)
            .map_err(|reason| GeectlError::new(ErrorKind::InvalidInput, reason))?;
        if let Some(sle) = sle_incident {
            let payload = maintenance_incident_payload_from_plan(plan, sle)?;
            return Ok(MaintenanceTarget::Obs(payload));
        }
        let release = plan.target.to_string();
        let pool = gateway.maintenance_pool(&plan.package, &release)?;
        let login = gateway.gitea_login()?;
        let head = format!(
            "{login}:{}",
            gitea_fix_branch_name(&plan.package, &plan.target)
        );
        let title = plan.description.lines().next().unwrap_or("");
        let mut options = PrCreateOptions::new(&head, &pool.branch, title)?;
        options.body = Some(plan.description.clone());
        Ok(MaintenanceTarget::Gitea {
            owner: pool.owner,
            repo: pool.repo,
            options,
        })
    }

    /// Resolve the branch project (the per-submission branch
    /// subproject the branch lives in): the base is the acting
    /// login's own home (`home:{acting login}` from the entry's
    /// instance gateway view; a configured `home_project` is
    /// accepted only when it names that same home, and a
    /// mismatch — or a config home with no acting login proven
    /// — is an error, never a fallback), plus
    /// `:branches:<package>-<upstream version>` (see
    /// `branch_subproject_name`) — one subproject per submission,
    /// holding only that one package, so a sibling branched package
    /// or a shared home-project config can never leak into the
    /// build. None only when neither a config home nor an
    /// acting login is known. The view is the one the caller
    /// already resolved for the entry, so a missing
    /// client escalates before this runs and never falls through
    /// to the default's login here.
    ///
    /// When the candidate subproject already exists holding a
    /// package other than this entry's, the name collides with
    /// another submission's subproject: fall back to the same
    /// segment with the entry-identity suffix
    /// (`branch_subproject_fallback_suffix`). The fallback segment
    /// keeps the same 64-char cap as the plain segment. A
    /// subproject holding only this package — or nothing yet — is
    /// this submission's own (a re-dispatch resumes into it). A
    /// failed occupancy read is an error: sharing a subproject with
    /// a foreign package would silently reintroduce the poisoning
    /// this naming exists to prevent, so the plan escalates instead
    /// of guessing. The occupancy check keys on the branch package
    /// — the devel package name, resolved before this runs —
    /// because a renamed package lands in the subproject under its
    /// devel name, not the Factory name.
    pub fn resolve_branch_project(
        &self,
        gateway: &dyn ObsGateway,
        entry: &QueueEntry,
        branch_package: &str,
    ) -> Result<Option<String>, GeectlError> {
        let base = match own_home_project(&self.home_project, gateway.acting_login().as_deref()) {
            Ok(Some(base)) => base,
            Ok(None) => return Ok(None),
            Err(reason) => {
                return Err(GeectlError::new(ErrorKind::InvalidInput, reason));
            }
        };
        let segment = branch_subproject_name(&entry.package, &entry.upstream_version);
        let candidate = format!("{base}:branches:{segment}");
        match self.subproject_occupancy(gateway, &candidate, branch_package)? {
            SubprojectOccupancy::Ours => Ok(Some(candidate)),
            SubprojectOccupancy::Foreign => {
                // The fallback segment keeps the same 64-char cap as
                // the plain segment: cut the base so the suffix
                // still fits.
                let suffix = branch_subproject_fallback_suffix(entry);
                let mut fallback_segment = segment.clone();
                const FALLBACK_SUFFIX_LEN: usize = 9; // "-" + 8 hex
                if fallback_segment.len() + FALLBACK_SUFFIX_LEN > 64 {
                    fallback_segment = fallback_segment
                        .chars()
                        .take(64 - FALLBACK_SUFFIX_LEN)
                        .collect();
                    fallback_segment = fallback_segment
                        .trim_end_matches(['-', '.', '_', '+'])
                        .to_string();
                }
                let fallback = format!("{base}:branches:{fallback_segment}-{suffix}");
                match self.subproject_occupancy(gateway, &fallback, branch_package)? {
                    SubprojectOccupancy::Ours => Ok(Some(fallback)),
                    SubprojectOccupancy::Foreign => Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "branch subproject {candidate} and its fallback {fallback} both already hold another package: refusing to share a subproject"
                        ),
                    )),
                }
            }
        }
    }

    /// The occupancy of a candidate branch subproject: whether
    /// the worker may branch this entry's branch package into it.
    /// `branch_subproject_packages` answers None when the project
    /// does not exist (a 404 reads as unoccupied, never an error)
    /// — a fresh subproject — and Some(packages) when it does. A
    /// read error propagates: the caller escalates.
    pub(crate) fn subproject_occupancy(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        branch_package: &str,
    ) -> Result<SubprojectOccupancy, GeectlError> {
        self.subproject_occupancy_for(gateway, project, &[branch_package.to_string()])
    }

    /// The occupancy of a candidate subproject for a set of
    /// branch packages: absent, empty, or holding only a subset
    /// of the set (a resumed run; flavor packages of a member
    /// count as the member) is ours; holding any package
    /// outside the set is foreign.
    pub(crate) fn subproject_occupancy_for(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        branch_packages: &[String],
    ) -> Result<SubprojectOccupancy, GeectlError> {
        let packages = gateway.branch_subproject_packages(project)?;
        Ok(match packages {
            None => SubprojectOccupancy::Ours,
            Some(packages)
                if packages.iter().all(|p| {
                    branch_packages
                        .iter()
                        .any(|member| p == member || p.starts_with(&format!("{member}:")))
                }) =>
            {
                SubprojectOccupancy::Ours
            }
            Some(_) => SubprojectOccupancy::Foreign,
        })
    }

    /// Resolve the one branch subproject holding a whole batch:
    /// `home:<login>:branches:<release segment>`, reused when
    /// absent or holding only a subset of the batch, with the
    /// deterministic hash-suffixed fallback (suffix from the
    /// batch identity) when foreign, and a refusal when both
    /// names are foreign. Occupancy keys on branch package
    /// names (the devel names), so a renamed member reuses its
    /// place. The conditioned rpmcrab stanza and the
    /// repositories are ensured once for the subproject by the
    /// member runs (the brief's batch section): the first
    /// member ensures, siblings verify present.
    pub fn resolve_batch_branch_project(
        &self,
        gateway: &dyn ObsGateway,
        batch: &crate::batch::BatchRecord,
        branch_packages: &[String],
    ) -> Result<Option<String>, GeectlError> {
        let base = match own_home_project(&self.home_project, gateway.acting_login().as_deref()) {
            Ok(Some(base)) => base,
            Ok(None) => return Ok(None),
            Err(reason) => {
                return Err(GeectlError::new(ErrorKind::InvalidInput, reason));
            }
        };
        let segment = crate::batch::release_segment(&batch.devel_project, &batch.upstream_version);
        let candidate = format!("{base}:branches:{segment}");
        // The batch's own known names (members, retained
        // residue of split/landed/proof-cleared members,
        // renamed devel branch names, proven sources) are
        // ours whatever subset the caller named: a resumed
        // resolution past a branched split-out member reuses
        // the subproject instead of reading it foreign.
        let mut known_packages: Vec<String> = branch_packages.to_vec();
        for name in batch.known_branch_packages() {
            if !known_packages.contains(&name) {
                known_packages.push(name);
            }
        }
        let branch_packages = &known_packages;
        match self.subproject_occupancy_for(gateway, &candidate, branch_packages)? {
            SubprojectOccupancy::Ours => Ok(Some(candidate)),
            SubprojectOccupancy::Foreign => {
                let suffix = batch
                    .id
                    .strip_prefix("batch-")
                    .unwrap_or(&batch.id)
                    .chars()
                    .take(8)
                    .collect::<String>();
                let mut fallback_segment = segment.clone();
                const FALLBACK_SUFFIX_LEN: usize = 9;
                if fallback_segment.len() + FALLBACK_SUFFIX_LEN > 64 {
                    fallback_segment = fallback_segment
                        .chars()
                        .take(64 - FALLBACK_SUFFIX_LEN)
                        .collect();
                    fallback_segment = fallback_segment
                        .trim_end_matches(['-', '.', '_', '+'])
                        .to_string();
                }
                let fallback = format!("{base}:branches:{fallback_segment}-{suffix}");
                match self.subproject_occupancy_for(gateway, &fallback, branch_packages)? {
                    SubprojectOccupancy::Ours => Ok(Some(fallback)),
                    SubprojectOccupancy::Foreign => Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "batch branch subproject {candidate} and its fallback {fallback} both already hold a package outside the batch: refusing to share a subproject"
                        ),
                    )),
                }
            }
        }
    }

    /// The batch members' build-dependency graph, member ->
    /// members it build-requires, read from the devel
    /// project's solver graph. Fail-closed completeness: a
    /// split decision may only read a graph proven complete
    /// — every member resolved to its devel name in the
    /// batch's devel project (a renamed member maps by its
    /// devel name, never the Factory name), every
    /// repository/arch cell read, every member present in
    /// every cell, and every dependency name the graph
    /// knows. Anything absent, arch-excluded, renamed away
    /// or newly introduced reads as unknown (`None`):
    /// ordering falls back to sorted and a split holds all,
    /// never splits on an unproven graph. The members'
    /// resolved devel (branch) package names ride along
    /// either way — even an incomplete graph resolved some
    /// of them — so the caller records them in the batch
    /// residue occupancy reads, including for a batch formed
    /// before the residue was recorded at grouping.
    pub fn batch_dependency_graph(
        &self,
        gateway: &dyn ObsGateway,
        batch: &crate::batch::BatchRecord,
    ) -> (Option<BTreeMap<String, BTreeSet<String>>>, Vec<String>) {
        // Resolve each member's devel package name.
        let mut devel_names: BTreeMap<String, String> = BTreeMap::new();
        for member in &batch.members {
            let Some((project, package)) = gateway
                .devel_project(geectl::obs::FACTORY_PROJECT, member)
                .ok()
                .flatten()
            else {
                return (None, devel_names.into_values().collect());
            };
            if project != batch.devel_project {
                return (None, devel_names.into_values().collect());
            }
            devel_names.insert(member.clone(), package);
        }
        let names: Vec<String> = devel_names.values().cloned().collect();
        let Some(repositories) = gateway.list_repositories(&batch.devel_project).ok() else {
            return (None, names);
        };
        if repositories.is_empty() {
            return (None, names);
        }
        let mut deps: BTreeMap<String, BTreeSet<String>> = batch
            .members
            .iter()
            .map(|member| (member.clone(), BTreeSet::new()))
            .collect();
        let mut cells = 0usize;
        for repository in &repositories {
            if repository.arch.is_empty() {
                return (None, names);
            }
            for arch in &repository.arch {
                cells += 1;
                let Some(graph) = gateway
                    .build_dependencies(&batch.devel_project, &repository.name, arch, None)
                    .ok()
                else {
                    return (None, names);
                };
                // Map every name the graph knows (package,
                // source, subpackages) to the batch member it
                // belongs to, by devel name.
                let mut owner: BTreeMap<String, String> = BTreeMap::new();
                for entry in &graph {
                    let member = [Some(entry.name.as_str()), entry.source.as_deref()]
                        .into_iter()
                        .flatten()
                        .find_map(|name| {
                            devel_names
                                .iter()
                                .find(|(_, devel)| devel.as_str() == name)
                                .map(|(member, _)| member.clone())
                        });
                    if let Some(member) = member {
                        owner.insert(entry.name.clone(), member.clone());
                        for sub in &entry.subpackages {
                            owner.insert(sub.clone(), member.clone());
                        }
                    }
                }
                // Every member present in this cell.
                if batch
                    .members
                    .iter()
                    .any(|m| !owner.values().any(|o| o == m))
                {
                    return (None, names);
                }
                let known: BTreeSet<&str> = graph
                    .iter()
                    .flat_map(|entry| {
                        std::iter::once(entry.name.as_str())
                            .chain(entry.subpackages.iter().map(String::as_str))
                    })
                    .collect();
                for entry in &graph {
                    let Some(member) = owner.get(&entry.name) else {
                        continue;
                    };
                    for dep in &entry.dependencies {
                        if !known.contains(dep.as_str()) {
                            // A dependency the graph does not
                            // know (newly introduced, renamed
                            // away): the graph is incomplete.
                            return (None, names);
                        }
                        if let Some(dep_member) = owner.get(dep)
                            && dep_member != member
                        {
                            deps.entry(member.clone())
                                .or_default()
                                .insert(dep_member.clone());
                        }
                    }
                }
            }
        }
        if cells == 0 {
            return (None, names);
        }
        (Some(deps), names)
    }

    /// Build the batch plan: one member plan per entry, in the
    /// given (dependency) order, sharing the batch branch
    /// subproject and batch context.
    pub fn build_batch_plan(
        &self,
        batch: &crate::batch::BatchRecord,
        entries: &[QueueEntry],
        branch_project: Option<String>,
    ) -> Result<BatchPlan, WorkerError> {
        let ordered: Vec<String> = entries.iter().map(|e| e.package.clone()).collect();
        let context = branch_project
            .as_ref()
            .map(|branch| crate::batch::BatchPlanContext::from_batch(batch, branch, &ordered));
        let mut members = Vec::new();
        for entry in entries {
            let mut plan = self.build_plan(
                entry,
                Some(&batch.devel_project),
                Some(&entry.package),
                branch_project.clone(),
            )?;
            plan.batch = context.clone();
            members.push(plan);
        }
        Ok(BatchPlan {
            batch_id: batch.id.clone(),
            devel_project: batch.devel_project.clone(),
            branch_project,
            factory_version: batch.factory_version.clone(),
            upstream_version: batch.upstream_version.clone(),
            members,
        })
    }

    /// Build the update plan for `entry`. Enforces the changelog rules:
    /// a security entry must carry its CVE ids, and the generated
    /// `.changes` entry must name each of them (see
    /// `docs/leap-and-cve.md`). The devel project is `None` for a
    /// Leap plan: a maintenance filing has no devel project and no
    /// SR.
    pub fn build_plan(
        &self,
        entry: &QueueEntry,
        devel_project: Option<&str>,
        devel_package: Option<&str>,
        branch_project: Option<String>,
    ) -> Result<UpdatePlan, WorkerError> {
        if entry.embargoed {
            return Err(WorkerError(crate::queue::EMBARGO_HOLD_REASON.to_string()));
        }
        let cves: Vec<CveId> = entry
            .cves
            .iter()
            .map(|s| {
                CveId::parse(s).map_err(|e| {
                    WorkerError(format!(
                        "invalid CVE id {s:?} on entry {}: {e}",
                        entry.package
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if entry.kind == UpdateKind::Security && cves.is_empty() {
            return Err(WorkerError(format!(
                "security entry for {} names no CVE: a security fix must name its CVE \
                 (see docs/leap-and-cve.md)",
                entry.package
            )));
        }
        let changes_entry = changes_entry_for(
            &entry.package,
            &entry.factory_version,
            &entry.upstream_version,
            &cves,
            &entry.target,
        );
        // The generated entry must name every CVE it claims to fix
        // (defense in depth: the generator above names them, this
        // re-checks the text that would actually be filed).
        for cve in &cves {
            if !changelog_names_cve(&changes_entry, cve) {
                return Err(WorkerError(format!(
                    "generated .changes entry for {} does not name {cve}",
                    entry.package
                )));
            }
        }
        let description = description_for(
            &entry.package,
            &entry.factory_version,
            &entry.upstream_version,
            &entry.source,
            &cves,
            &entry.target,
        );
        let cve_regression_test = if cves.is_empty() {
            None
        } else {
            Some(format!(
                "add a %check regression test for {} that fails on the unpatched code and passes with the fix, or document why none is feasible",
                cves.iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        };
        Ok(UpdatePlan {
            package: entry.package.clone(),
            instance: entry.instance.clone(),
            factory_version: entry.factory_version.clone(),
            upstream_version: entry.upstream_version.clone(),
            source: entry.source.clone(),
            devel_project: devel_project.map(str::to_string),
            devel_package: devel_package.map(str::to_string),
            branch_project,
            kind: entry.kind,
            target: entry.target.clone(),
            changes_entry,
            description,
            cves,
            cve_regression_test,
            dispatch_run_id: entry
                .dispatch_intent
                .as_ref()
                .map(|intent| intent.run_id.clone()),
            // The one stamped-mode derivation: spawn union
            // matching intent, primary intent only without
            // a spawn (see `QueueEntry::stamped_mode`).
            mode: entry.stamped_mode(),
            batch: None,
            sle_incident: None,
        })
    }
}
