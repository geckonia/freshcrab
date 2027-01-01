use super::*;

/// Whether a candidate branch subproject may hold this entry's
/// package: `Ours` (absent, empty, or holding only this package)
/// or `Foreign` (holding another package).
pub(crate) enum SubprojectOccupancy {
    Ours,
    Foreign,
}

/// The per-submission branch-subproject name for a submission:
/// `<package>-<upstream version>`, sanitized to the OBS project
/// name shape (`valid_branch_project` allows letters, digits, `_`,
/// `:`, `.`, `-`, `+`). A version already carries `.` and `-`;
/// anything else (a `~`, `/`, space, ...) becomes `-`, so two
/// distinct raw pairs can sanitize to the same segment — the
/// collision fallback in `resolve_branch_project` covers that.
/// The segment is capped at 64 chars: the full branch project
/// (`home:{login}:branches:<segment>`) must stay far under the
/// 200-char branch-project cap, and a long package or version
/// must not push it over. The version tail is truncated first;
/// the package is truncated only when it alone exceeds the cap.
pub fn branch_subproject_name(package: &str, upstream_version: &str) -> String {
    const MAX_SEGMENT: usize = 64;
    fn sanitize(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for c in raw.chars() {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+') {
                out.push(c);
            } else {
                out.push('-');
            }
        }
        // No leading or trailing separator: a branch project must
        // start alphanumeric, and a trailing `-` reads as a cut.
        out.trim_matches(['-', '.', '_', '+']).to_string()
    }
    fn truncate(s: &str, n: usize) -> String {
        s.chars().take(n).collect()
    }
    let package = sanitize(package);
    let version = sanitize(upstream_version);
    let mut segment = if package.is_empty() {
        // A package name is never empty in practice (the queue
        // never holds one); fall back to the version alone rather
        // than producing an invalid empty segment.
        version.clone()
    } else if version.is_empty() {
        package.clone()
    } else {
        format!("{package}-{version}")
    };
    if segment.is_empty() {
        segment = "pkg".to_string();
    }
    if segment.len() > MAX_SEGMENT {
        if package.is_empty() {
            // The segment is the version alone: truncate it alone.
            // Rejoining it with the empty package would put the
            // separator back in front, undoing what sanitize did.
            segment = truncate(&version, MAX_SEGMENT);
        } else {
            // Truncate the version tail first, keeping the package
            // whole: the package is the identity, the version the
            // disambiguator.
            let keep_version = MAX_SEGMENT.saturating_sub(package.len() + 1);
            if keep_version > 0 {
                segment = format!("{}-{}", package, truncate(&version, keep_version));
            } else {
                segment = truncate(&package, MAX_SEGMENT);
            }
        }
        // Truncation can leave a trailing separator.
        segment = segment.trim_end_matches(['-', '.', '_', '+']).to_string();
    }
    segment
}

/// The collision fallback suffix for a branch subproject: the
/// first 8 hex chars of the sha256 over the entry's stable item
/// identity (package, instance, target, versions). A per-attempt
/// run id cannot serve here: collect re-resolves the plan, so a
/// suffix that changes per attempt would make the dispatch-time
/// and collect-time resolutions disagree and escalate on a
/// mismatch — the suffix must be a deterministic function of the
/// entry, and the entry identity is the item id the naming falls
/// back to.
pub(crate) fn branch_subproject_fallback_suffix(entry: &QueueEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.package.as_bytes());
    hasher.update([0]);
    hasher.update(entry.instance.as_bytes());
    hasher.update([0]);
    hasher.update(entry.target.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(entry.factory_version.as_bytes());
    hasher.update([0]);
    hasher.update(entry.upstream_version.as_bytes());
    let digest = hasher.finalize();
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The acting user's own home project (`home:<user>`), proven
/// against the acting login: the login is the identity, and a
/// configured `home_project` is accepted only when it names
/// that login's home. A config home naming another user, or a
/// config home with no acting login to prove it against, is
/// an identity mismatch and refuses — branching or judging
/// cleanup under an unproven home would file from, and on
/// acceptance delete, a source the acting identity never
/// proved its own. `Ok(None)` only when neither is known: the
/// plan then carries no branch project and the live filing
/// path fails closed before anything files.
pub(crate) fn own_home_project(
    config_home: &str,
    acting_login: Option<&str>,
) -> Result<Option<String>, String> {
    let config_home = config_home.trim();
    let acting_login = acting_login
        .map(str::trim)
        .filter(|login| !login.is_empty());
    match (config_home.is_empty(), acting_login) {
        (true, None) => Ok(None),
        (true, Some(login)) => Ok(Some(format!("home:{login}"))),
        (false, None) => Err(format!(
            "home_project {config_home:?} is configured but the OBS credential \
             proves no acting login to bind it to: configure GEECTL_OBS_USERNAME \
             with GEECTL_OBS_SSH_KEY (or the alias forms) so the acting identity \
             is known"
        )),
        (false, Some(login)) if config_home == format!("home:{login}") => {
            Ok(Some(config_home.to_string()))
        }
        (false, Some(login)) => Err(format!(
            "home_project {config_home:?} does not name the acting login {login:?} \
             (expected \"home:{login}\"): refusing to branch or file under \
             another user's home project"
        )),
    }
}

/// Whether `project` is a home branch project
/// (`home:<user>:branches:<target...>`), the one shape
/// whose cleanup on accept is the branch-death default.
/// Every segment of the shape must be present and
/// non-empty: a top-level or other home project
/// (`home:<user>`, `home:<user>:<project>`), an empty
/// user, and an empty target segment are not branches.
/// The cleanup builders and the releaser accept
/// cleanup gate judge this one shape, never a local
/// spelling of it.
pub(crate) fn is_home_branch_project(project: &str) -> bool {
    let mut segments = project.split(':');
    if !matches!(segments.next(), Some("home"))
        || !segments.next().is_some_and(|user| !user.is_empty())
        || !matches!(segments.next(), Some("branches"))
    {
        return false;
    }
    // The target is every remaining segment: at least one,
    // and none empty, wherever the empty segment sits.
    segments.next().is_some_and(|target| !target.is_empty())
        && segments.all(|segment| !segment.is_empty())
}

/// Why a cleanup-carrying payload must refuse `source_project`,
/// or `None` when cleanup may delete it on acceptance. Cleanup
/// is explicit at every builder — never the payload default
/// alone: cleanup sources are home branches
/// (`home:<user>:branches:<segment>`), so a devel project or a
/// shared top-level home project is a wrong source and refuses
/// (escalates) instead of filing with cleanup that deletes it,
/// or silently without cleanup, which would mask the wrong
/// source. Callers whose source is the per-submission branch
/// under the acting user's own home project (the direct submit
/// builders) pass `own_home`, and another user's home branch
/// refuses the same way; the maintenance builders pass `None`
/// because their branch is the server-derived instance target
/// and may be another maintainer's home branch. The direct
/// builders resolve the own home through [`own_home_project`]
/// first and refuse an unknown or foreign one before calling,
/// so a `None` own home here is only the maintenance case.
pub(crate) fn cleanup_source_refusal(
    source_project: &str,
    own_home: Option<&str>,
) -> Option<String> {
    if !is_home_branch_project(source_project) {
        return Some(format!(
            "refusing cleanup from {source_project}: cleanup deletes the source package on acceptance and applies only to a home branch (home:<user>:branches:<segment>); a foreign or shared source is a wrong source, not a no-cleanup filing"
        ));
    }
    if let Some(own_home) = own_home
        && !source_project.starts_with(&format!("{own_home}:branches:"))
    {
        return Some(format!(
            "refusing cleanup from {source_project}: cleanup deletes the source package on acceptance and the source is not a branch under the acting home project {own_home}; a foreign source is a wrong source, not a no-cleanup filing"
        ));
    }
    None
}

/// Build a geectl SR payload from an update plan (Factory only).
/// The plan must carry a devel project and the branch project must
/// be resolved (see `UpdatePlan::branch_project`); an unresolved
/// branch project is an error, not a placeholder — a payload with a
/// made-up source project would file to the wrong place. A Leap plan
/// has no devel project, so this is never called for one. The plan
/// already carries
/// geectl's `CveId` (validated by `build_plan`), and the payload enforces the
/// changelog-CVE rule and the never-Factory target rule itself.
pub(crate) fn payload_from_plan(
    plan: &UpdatePlan,
    own_home: Option<&str>,
) -> Result<SrPayload, GeectlError> {
    let source_project = plan.branch_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: the branch project is unresolved \
             (no acting OBS identity is proven: configure GEECTL_OBS_USERNAME with \
             GEECTL_OBS_SSH_KEY, or their alias forms; OBS authentication is SSH-only)",
        )
    })?;
    let devel_project = plan.devel_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: the plan has no devel project \
             (a Leap plan carries a maintenance filing, not an SR payload)",
        )
    })?;
    // Cleanup is opted into explicitly, never inherited from
    // the payload default alone: the source is the
    // per-submission branch under the acting home project, and
    // a foreign source refuses here instead of filing a
    // request whose acceptance deletes it. Without a proven
    // acting home the source identity is unproven and the
    // payload refuses outright, never shape-only.
    let Some(own_home) = own_home else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: no acting OBS identity is proven (configure \
             GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the alias forms), so the \
             branch source cannot be proven the acting user\'s own",
        ));
    };
    if let Some(refusal) = cleanup_source_refusal(&source_project, Some(own_home)) {
        return Err(GeectlError::new(ErrorKind::InvalidInput, refusal));
    }
    // The SR files the devel package under its own name: a renamed
    // devel package's branch and devel entry both carry the devel
    // name, not the Factory name.
    let devel_package = plan
        .devel_package
        .as_deref()
        .unwrap_or(plan.package.as_str());
    let payload = SrPayload::new(
        &source_project,
        devel_package,
        &devel_project,
        devel_package,
        &plan.description,
        &plan.changes_entry,
        &plan.cves,
    )?;
    payload.check_cleanup_scope()?;
    Ok(payload)
}

/// Build a geectl maintenance-incident payload from an SLE
/// incident plan. The source is the branch the proven
/// maintained instance names: its target project plus its
/// target package name from the listing
/// (`foo.SUSE_SLE-15-SP6_Update`), not the plain package —
/// that dotted name is the package that lands in the branch
/// project. The incident target is the plan's proven
/// maintenance target, taken as explicit input: no target is
/// hardcoded or guessed here, and production builds no such
/// plan while no proven source names one. The release
/// project is the proven SLE update project. Cleanup is
/// opted in: OBS deletes the branch package (and its project
/// when it was the last package) when the incident is
/// accepted, so accepted branches never pile up.
pub(crate) fn maintenance_incident_payload_from_plan(
    plan: &UpdatePlan,
    sle: &SleIncidentPlan,
) -> Result<MaintenanceIncidentPayload, GeectlError> {
    let source_project = plan.branch_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build a maintenance incident payload: the branch project is unresolved \
             (no acting OBS identity is proven: configure GEECTL_OBS_USERNAME with \
             GEECTL_OBS_SSH_KEY, or their alias forms; OBS authentication is SSH-only)",
        )
    })?;
    if source_project != sle.target_project {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot build a maintenance incident payload: the branch project {source_project} is not the maintained instance target {}",
                sle.target_project
            ),
        ));
    }
    // Cleanup is opted into explicitly below; a source that is
    // not a home branch refuses first, so acceptance never
    // deletes a devel or shared source. The maintenance branch
    // is the server-derived instance target and may be another
    // maintainer's home branch, so no own-home check applies
    // here, unlike the direct submit source.
    if let Some(refusal) = cleanup_source_refusal(&source_project, None) {
        return Err(GeectlError::new(ErrorKind::InvalidInput, refusal));
    }
    MaintenanceIncidentPayload::new(
        &source_project,
        &[sle.target_package.as_str()],
        &sle.proven_maintenance_target,
        &plan.description,
    )?
    .with_cleanup()?
    .with_release_project(&sle.update_project)
}

/// The fix-branch name a git-maintained Leap update files from:
/// `{package}-{release}` (e.g. `foo-leap-16.0`). A pure function
/// of the package and target, so the filing step and the live
/// executor's apply step agree on the branch name: the target
/// names it, the executor creates it before filing.
pub(crate) fn gitea_fix_branch_name(package: &str, target: &Target) -> String {
    format!("{package}-{target}")
}

/// The first field where a completion's pending filing differs
/// from the filing the daemon rebuilt from the plan, or `None`
/// when they agree field for field.
/// `retry_after` is compared too: a worker-set retry has no
/// business in a completion filing.
pub(crate) fn pending_filing_mismatch(
    expected: &PendingFiling,
    actual: &PendingFiling,
) -> Option<&'static str> {
    if expected.kind != actual.kind {
        return Some("kind");
    }
    if expected.source_project != actual.source_project {
        return Some("source_project");
    }
    if expected.source_packages != actual.source_packages {
        return Some("source_packages");
    }
    if expected.target_project != actual.target_project {
        return Some("target_project");
    }
    if expected.target_releaseproject != actual.target_releaseproject {
        return Some("target_releaseproject");
    }
    if expected.description != actual.description {
        return Some("description");
    }
    // The `.changes` entry is not compared: the plan carries the
    // generated template entry while the agent carries the real
    // entry it generated from upstream (`geectl changelog
    // generate`, TODO filled in) — the two are expected to
    // differ, and the validator already judged the branch
    // entry, so a body difference here proves nothing about
    // the filing. Every other field compares, the
    // checked-revision pins included: the completion's pin is
    // the identity the agent checked at the freeze, the
    // daemon's is captured at collect, and the gate tree key
    // drops `_link` and `_service:*` — a link retarget, a
    // service rerun, or a fork head move inside that window
    // leaves the tree equal while the captured pin names a
    // tree nobody checked. A completion carrying no pin binds
    // nothing and mismatches the same way.
    if expected.cves != actual.cves {
        return Some("cves");
    }
    if expected.gitea_owner != actual.gitea_owner {
        return Some("gitea_owner");
    }
    if expected.gitea_repo != actual.gitea_repo {
        return Some("gitea_repo");
    }
    if expected.gitea_head != actual.gitea_head {
        return Some("gitea_head");
    }
    if expected.gitea_base != actual.gitea_base {
        return Some("gitea_base");
    }
    if expected.gitea_title != actual.gitea_title {
        return Some("gitea_title");
    }
    if expected.retry_after != actual.retry_after {
        return Some("retry_after");
    }
    if expected.validator_refusal_rule != actual.validator_refusal_rule {
        return Some("validator_refusal_rule");
    }
    if expected.validator_refusal_count != actual.validator_refusal_count {
        return Some("validator_refusal_count");
    }
    if expected.tree != actual.tree {
        return Some("tree");
    }
    // Pin case proves nothing: every later leg compares
    // digests case-insensitively, so the collect compare does
    // too — an agent carrying an uppercase pin agrees with
    // the daemon capture instead of escalating on spelling.
    // The package keys still compare exactly.
    let pins_agree = expected.identity.source_revs.len() == actual.identity.source_revs.len()
        && expected.identity.source_revs.iter().all(|(package, pin)| {
            actual
                .identity
                .source_revs
                .get(package)
                .is_some_and(|actual_pin| pin.eq_ignore_ascii_case(actual_pin))
        });
    if !pins_agree {
        return Some("source_revs");
    }
    let head_agrees = match (
        &expected.identity.gitea_head_sha,
        &actual.identity.gitea_head_sha,
    ) {
        (Some(expected_sha), Some(actual_sha)) => expected_sha.eq_ignore_ascii_case(actual_sha),
        (None, None) => true,
        _ => false,
    };
    if !head_agrees {
        return Some("gitea_head_sha");
    }
    None
}

/// The checked revision a completed plan's gate stamped: the
/// expanded source md5 for the OBS arms, the fork head commit
/// for the Gitea arm. Captured from the same listing that
/// stamped the gate tree, carried on the pending filing, and
/// pinned by the submitter so the filing files the checked
/// tree or refuses — never whatever is current at POST time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CheckedPin {
    Obs(String),
    Gitea(String),
}

impl CheckedPin {
    /// The expanded srcmd5, when this is a submit pin. A filing
    /// builder for one arm never receives the other arm's pin
    /// and silently files unpinned: the caller escalates.
    pub(crate) fn obs(&self) -> Option<&str> {
        match self {
            CheckedPin::Obs(srcmd5) => Some(srcmd5),
            CheckedPin::Gitea(_) => None,
        }
    }

    /// The checked head commit, when this is a Gitea pin.
    pub(crate) fn gitea(&self) -> Option<&str> {
        match self {
            CheckedPin::Gitea(sha) => Some(sha),
            CheckedPin::Obs(_) => None,
        }
    }
}

/// Build the pending submit filing for a completed Factory plan:
/// the plain parts the submitter rebuilds the SR payload from,
/// bound to the gate stamp's tree.
pub(crate) fn filing_for_submit(
    plan: &UpdatePlan,
    branch_project: &str,
    devel_project: &str,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let source_package = plan
        .devel_package
        .clone()
        .unwrap_or_else(|| plan.package.clone());
    let source_revs = [(source_package.clone(), pin.to_string())]
        .into_iter()
        .collect();
    PendingFiling {
        kind: "submit".to_string(),
        source_project: branch_project.to_string(),
        source_packages: vec![source_package],
        target_project: devel_project.to_string(),
        target_releaseproject: None,
        description: plan.description.clone(),
        changes_entry: plan.changes_entry.clone(),
        cves: plan.cves.iter().map(|c| c.as_str().to_string()).collect(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs,
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Build the pending OBS maintenance filing for a completed
/// SLE incident plan: the plain parts the submitter rebuilds
/// the incident payload from, bound to the gate stamp's tree.
/// The target project is the plan's proven maintenance
/// target and the release project the proven SLE update
/// project; the submitter re-judges the full proof chain
/// before filing, never these persisted fields alone.
pub(crate) fn filing_for_maintenance_obs(
    plan: &UpdatePlan,
    sle: &SleIncidentPlan,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let source_revs = [(sle.target_package.clone(), pin.to_string())]
        .into_iter()
        .collect();
    PendingFiling {
        kind: "maintenance-obs".to_string(),
        source_project: plan
            .branch_project
            .clone()
            .unwrap_or_else(|| sle.target_project.clone()),
        source_packages: vec![sle.target_package.clone()],
        target_project: sle.proven_maintenance_target.clone(),
        target_releaseproject: Some(sle.update_project.clone()),
        description: plan.description.clone(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs,
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Build the pending Gitea maintenance filing for a completed Leap
/// plan: the pool target the submitter recreates the pull request
/// in, bound to the gate stamp's tree. The source project is
/// the plan's candidate build project, where the executor
/// landed the scmsync package: the submitter reads the
/// candidate build matrix from it.
pub(crate) fn filing_for_maintenance_gitea(
    plan: &UpdatePlan,
    owner: &str,
    repo: &str,
    options: &PrCreateOptions,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let gitea_head_sha = Some(pin.to_string());
    PendingFiling {
        kind: "maintenance-gitea".to_string(),
        source_project: plan.branch_project.clone().unwrap_or_default(),
        source_packages: vec![plan.package.clone()],
        target_project: owner.to_string(),
        target_releaseproject: None,
        description: plan.description.clone(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs: Default::default(),
            gitea_head_sha,
        },
        gitea_owner: Some(owner.to_string()),
        gitea_repo: Some(repo.to_string()),
        gitea_head: Some(options.head.clone()),
        gitea_base: Some(options.base.clone()),
        gitea_title: Some(options.title.clone()),
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Whether a plain file name is byte-judged by geectl's
/// `ByteContentValidator`: patches, zips, signatures, and
/// keyrings. The suffix set mirrors the validator's
/// byte-content set (its exported `is_byte_judged_file`
/// additionally names `baselibs.conf` and `_service`, which
/// ride the registry byte view beside this set); drift
/// fails closed — a byte-judged file
/// this set misses reports skipped in the validator and the
/// source leg reads Unknown, never Pass. Signed payloads
/// ride beside this set through the validator's own
/// `signed_payload_names` derivation, never a local copy.
pub(crate) fn byte_judged_name(name: &str) -> bool {
    [
        ".patch", ".diff", ".dif", ".zip", ".sig", ".sign", ".asc", ".minisig", ".keyring",
    ]
    .iter()
    .any(|suffix| crate::validate::has_suffix_ignore_case(name, suffix))
}

/// The arm a byte-evidence read runs on.
pub(crate) enum ByteEvidenceArm<'a> {
    Obs { project: &'a str, package: &'a str },
    Gitea { owner: &'a str, repo: &'a str },
}

/// Read every byte-judged listing entry's raw bytes for the
/// source leg, plus every signed payload a detached
/// signature in the listing signs (the validator's
/// `signed_payload_names` over the plain names), verified
/// against the listing hash (OBS md5, Gitea blob SHA) so
/// the judged bytes are the stamped tree's: signature
/// verification judges the signed bytes, and a payload the
/// view does not carry would report skipped and read the
/// leg Unknown. Keyed by plain name (service-generated
/// entries under their plain names, as the validator view
/// names them). Duplicate entries under one plain name
/// carrying differing bytes are no evidence either: which
/// copy the byte rules would judge is ambiguous, never the
/// first copy silently. Any failed, oversized, hashless, or
/// mismatched read returns `Ok(None)`: the byte rules
/// report skipped and the leg reads Unknown, never a
/// partial Pass. An authentication rejection is not missing
/// evidence: it propagates as `Err`, as the other gate
/// reads do, so a rejected credential aborts instead of
/// recording an unknown leg. The aggregate evidence is
/// bounded (100 MiB total — the retained-bytes budget
/// geectl's own remote validator views apply, so a signed
/// payload past it is unjudged here exactly as at filing —
/// 1024 entries); the OBS read cap is the remaining
/// aggregate budget, so no file is downloaded past what the
/// evidence could still hold.
/// The file-count bound one evidence read may spend
/// requests on: byte evidence and target keyrings alike
/// pre-count their wanted entries (generated duplicates
/// included) and refuse past it before any read, so many
/// empty or tiny files cannot spend unbounded sequential
/// requests under a byte budget they never approach.
pub(crate) const MAX_BYTE_EVIDENCE_FILES: usize = 1024;

pub(crate) fn read_byte_evidence(
    gateway: &dyn ObsGateway,
    listing: &BTreeMap<String, String>,
    arm: ByteEvidenceArm<'_>,
) -> Result<Option<BTreeMap<String, Vec<u8>>>, GeectlError> {
    const MAX_BYTE_FILE_BYTES: usize = 100 * 1024 * 1024;
    const MAX_BYTE_EVIDENCE_BYTES: usize = 100 * 1024 * 1024;
    // The signed payloads among the plain names, derived by
    // the validator itself so the payload read is the payload
    // verification judges.
    let payloads = opensuse_source_validator::validators::signed_payload_names(
        listing
            .keys()
            .filter(|name| {
                !matches!(
                    crate::validate::listing_metadata(name),
                    Some(
                        crate::validate::ListingMetadata::Link
                            | crate::validate::ListingMetadata::Aggregate
                    )
                )
            })
            .map(|name| crate::validate::generated_plain_name(name).unwrap_or(name.as_str())),
    );
    let wanted = |plain: &str| byte_judged_name(plain) || payloads.contains(plain);
    // Pre-count every wanted entry, duplicates included: the
    // read count is bounded before any read, not by the
    // distinct plain names held afterwards.
    let byte_entries = listing
        .keys()
        .filter(|name| {
            !matches!(
                crate::validate::listing_metadata(name),
                Some(
                    crate::validate::ListingMetadata::Link
                        | crate::validate::ListingMetadata::Aggregate
                )
            ) && wanted(crate::validate::generated_plain_name(name).unwrap_or(name.as_str()))
        })
        .count();
    if byte_entries > MAX_BYTE_EVIDENCE_FILES {
        return Ok(None);
    }
    let mut bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0usize;
    for (name, listed) in listing {
        if matches!(
            crate::validate::listing_metadata(name),
            Some(
                crate::validate::ListingMetadata::Link
                    | crate::validate::ListingMetadata::Aggregate
            )
        ) {
            continue;
        }
        let plain = crate::validate::generated_plain_name(name).unwrap_or(name.as_str());
        if !wanted(plain) {
            continue;
        }
        if listed == "-" {
            return Ok(None);
        }
        // The remaining aggregate budget bounds this read:
        // nothing left is no evidence without a read, and
        // neither arm's cap exceeds what could still be
        // held — the Gitea blob read is capped at the same
        // remaining budget at read time, never fetched
        // whole past it and discarded.
        let remaining = MAX_BYTE_EVIDENCE_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Ok(None);
        }
        let read = match &arm {
            ByteEvidenceArm::Obs { project, package } => gateway.source_file_bytes(
                project,
                package,
                name,
                MAX_BYTE_FILE_BYTES.min(remaining),
            ),
            ByteEvidenceArm::Gitea { owner, repo } => {
                gateway.gitea_blob_bytes(owner, repo, listed, MAX_BYTE_FILE_BYTES.min(remaining))
            }
        };
        let content = match read {
            Ok(content) => content,
            Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
            Err(_) => return Ok(None),
        };
        if content.len() > MAX_BYTE_FILE_BYTES {
            return Ok(None);
        }
        let hash = match &arm {
            ByteEvidenceArm::Obs { .. } => format!("{:x}", md5::compute(&content)),
            ByteEvidenceArm::Gitea { .. } => gitea_blob_sha_bytes(&content),
        };
        if hash != *listed {
            return Ok(None);
        }
        // Every read counts toward the aggregate, duplicates
        // of a held plain name included: they are read and
        // hash-verified before being discarded, so exempting
        // them would let duplicate entries read unbounded
        // bytes under a bounded total.
        let Some(new_total) = total.checked_add(content.len()) else {
            return Ok(None);
        };
        total = new_total;
        if total > MAX_BYTE_EVIDENCE_BYTES
            || (!bytes.contains_key(plain) && bytes.len() >= MAX_BYTE_EVIDENCE_FILES)
        {
            return Ok(None);
        }
        match bytes.entry(plain.to_string()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(content);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get() != &content {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(bytes))
}

/// A changelog comparison's outcome: the check outcome,
/// the local and target snapshots it judged, and the
/// target listing read it made (`None` when an early
/// return left the target unread, or no target was named)
/// for the signing guard to share.
pub(crate) type ChangelogOutcome = (
    CheckOutcome,
    Option<PackageSnapshot>,
    Option<PackageSnapshot>,
    Option<TargetListingRead>,
);

/// One pinned target listing read, shared by the
/// changelog comparison and the signing delta guard so
/// both judge the same target snapshot and the listing is
/// fetched once: present with its name-to-hash entries, or
/// proven missing (a first submission). An unreadable
/// listing is neither: the changelog path propagates that
/// error before a shared read exists, and a signing read
/// that fetches its own listing maps it to unknown (auth
/// rejection aside, which propagates).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TargetListingRead {
    Present(BTreeMap<String, String>),
    Missing,
}

/// The arm a target signing-state read runs on.
pub(crate) enum SigningArm<'a> {
    Obs {
        project: &'a str,
        package: &'a str,
    },
    Gitea {
        owner: &'a str,
        repo: &'a str,
        branch: &'a str,
    },
}

/// Read the filing target's signing state for the signing
/// delta guard: the target listing's keyring and signature
/// names (plain-resolved, link/aggregate metadata excluded,
/// as the candidate side reads its listing) and the keyring
/// bytes, verified against the listing hash so the compared
/// material is the listed material. A missing target is a
/// proven-empty state (a first submission: signing added
/// against it is accepted). A linked OBS target judges its
/// proven expanded listing, read bracket-validated through
/// the gateway and tied to the plain listing in hand: the
/// plain names alone are a partial state a dropped or
/// swapped signing hides behind, so an unproven expansion
/// (or a plain listing that moved under the read) is
/// unread. The Gitea arm's tree names every committed
/// file, `_link` included, so its state is complete as
/// listed. Any other failed, hashless, or mismatched read
/// is `Ok(None)`: the
/// delta comparison did not run and the source leg reads
/// Unknown, never a proven Pass over an unread previous
/// state. An authentication rejection propagates as `Err`,
/// as the other gate reads do. Keyring bytes are bounded by
/// the same 100 MiB retained budget as the byte evidence;
/// a keyring past it
/// is no evidence, never truncated material compared as
/// whole. Duplicate keyring entries under one plain name
/// carrying differing bytes are likewise no evidence. The
/// keyring entry count is pre-counted against
/// `MAX_BYTE_EVIDENCE_FILES` before any byte read: the
/// byte budget alone would let many empty keyrings spend
/// a sequential request each.
pub(crate) fn read_target_signing_state(
    gateway: &dyn ObsGateway,
    arm: SigningArm<'_>,
) -> Result<Option<SigningState>, GeectlError> {
    let read = match &arm {
        SigningArm::Obs { project, package } => match gateway.source_files(project, package) {
            Ok(listing) => TargetListingRead::Present(listing),
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        },
        SigningArm::Gitea {
            owner,
            repo,
            branch,
        } => match gateway.gitea_branch_tree(owner, repo, branch) {
            Ok(tree) => TargetListingRead::Present(tree.files),
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        },
    };
    signing_state_from_target_listing(gateway, arm, read)
}

/// The signing state over one already-read target listing
/// (see `read_target_signing_state` for the outcome
/// contract): a missing target is proven-empty, a present
/// listing's keyring bytes are read and hash-verified
/// against the pinned entries. The gate path passes the
/// listing its changelog comparison already read, so the
/// two comparisons judge one target snapshot and no
/// second listing request can land on a newer revision.
pub(crate) fn signing_state_from_target_listing(
    gateway: &dyn ObsGateway,
    arm: SigningArm<'_>,
    read: TargetListingRead,
) -> Result<Option<SigningState>, GeectlError> {
    const MAX_KEYRING_BYTES: usize = 100 * 1024 * 1024;
    let listing = match read {
        TargetListingRead::Present(listing) => listing,
        TargetListingRead::Missing => return Ok(Some(SigningState::empty())),
    };
    // A linked OBS target: judge the proven expanded
    // listing instead of the partial plain names. The
    // expanded read must name the same plain listing the
    // caller handed in, so the signing state is the shared
    // target snapshot's expansion, never a moved target's;
    // an unproven expansion, an expanded listing still
    // carrying a `_link`, or a failed read is no state
    // (Unknown), an auth rejection propagates.
    let listing = if let SigningArm::Obs { project, package } = &arm
        && listing.keys().any(|name| {
            crate::validate::listing_metadata(name) == Some(crate::validate::ListingMetadata::Link)
        }) {
        match gateway.source_tree(project, package) {
            Ok(tree) if tree.files == listing => match tree.expanded_files {
                Some(expanded)
                    if !expanded.keys().any(|name| {
                        crate::validate::listing_metadata(name)
                            == Some(crate::validate::ListingMetadata::Link)
                    }) =>
                {
                    expanded
                }
                _ => return Ok(None),
            },
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        }
    } else {
        listing
    };
    // Pre-count the wanted keyring entries, generated
    // duplicates included: past the file bound the state
    // is unknown before a single byte read, however tiny
    // the keyrings are.
    let keyring_entries = listing
        .keys()
        .filter(|name| {
            !matches!(
                crate::validate::listing_metadata(name),
                Some(
                    crate::validate::ListingMetadata::Link
                        | crate::validate::ListingMetadata::Aggregate
                )
            ) && crate::validate::has_suffix_ignore_case(
                crate::validate::generated_plain_name(name).unwrap_or(name.as_str()),
                ".keyring",
            )
        })
        .count();
    if keyring_entries > MAX_BYTE_EVIDENCE_FILES {
        return Ok(None);
    }
    let mut keyring_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0usize;
    for (name, listed) in &listing {
        if matches!(
            crate::validate::listing_metadata(name),
            Some(
                crate::validate::ListingMetadata::Link
                    | crate::validate::ListingMetadata::Aggregate
            )
        ) {
            continue;
        }
        let plain = crate::validate::generated_plain_name(name).unwrap_or(name.as_str());
        if !crate::validate::has_suffix_ignore_case(plain, ".keyring") {
            continue;
        }
        if listed == "-" {
            return Ok(None);
        }
        let remaining = MAX_KEYRING_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Ok(None);
        }
        let read = match &arm {
            SigningArm::Obs { project, package } => {
                gateway.source_file_bytes(project, package, name, remaining)
            }
            SigningArm::Gitea { owner, repo, .. } => {
                gateway.gitea_blob_bytes(owner, repo, listed, remaining)
            }
        };
        let content = match read {
            Ok(content) => content,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        };
        let hash = match &arm {
            SigningArm::Obs { .. } => format!("{:x}", md5::compute(&content)),
            SigningArm::Gitea { .. } => gitea_blob_sha_bytes(&content),
        };
        if hash != *listed {
            return Ok(None);
        }
        let Some(new_total) = total.checked_add(content.len()) else {
            return Ok(None);
        };
        total = new_total;
        if total > MAX_KEYRING_BYTES {
            return Ok(None);
        }
        match keyring_bytes.entry(plain.to_string()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(content);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get() != &content {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(SigningState::from_names(
        listing
            .keys()
            .filter(|name| {
                !matches!(
                    crate::validate::listing_metadata(name),
                    Some(
                        crate::validate::ListingMetadata::Link
                            | crate::validate::ListingMetadata::Aggregate
                    )
                )
            })
            .map(|name| crate::validate::generated_plain_name(name).unwrap_or(name.as_str())),
        |name| keyring_bytes.get(name).cloned(),
    )))
}

/// The git blob SHA of raw file bytes.
pub(crate) fn gitea_blob_sha_bytes(content: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(format!("blob {}\0", content.len()).as_bytes());
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The OBS source md5 of file content: the listing's per-file hash.
pub(crate) fn obs_content_md5(content: &str) -> String {
    format!("{:x}", md5::compute(content.as_bytes()))
}

/// The git blob SHA of file content: the Gitea listing's per-file hash.
pub(crate) fn gitea_blob_sha(content: &str) -> String {
    gitea_blob_sha_bytes(content.as_bytes())
}

/// Whether a listing file is text the daemon grader stages:
/// patches and the other plain-text package files whose
/// contents the audit judges. Binary/source archives are not
/// staged — the listing manifest carries their name and hash,
/// and a claim depending on unstaged contents is a grader
/// Low, never a silent pass.
pub(crate) fn grader_text_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or("");
    matches!(
        extension,
        "patch"
            | "diff"
            | "txt"
            | "md"
            | "sh"
            | "py"
            | "pl"
            | "service"
            | "timer"
            | "socket"
            | "yaml"
            | "yml"
            | "toml"
            | "json"
            | "xml"
            | "desktop"
            | "rules"
            | "conf"
            | "cfg"
            | "ini"
            | "sysusers"
            | "tmpfiles"
            | "preset"
            | "rpmlintrc"
            | "c"
            | "h"
            | "rs"
    ) || !lower.contains('.')
}

/// The plain spec/changes names in a branch listing: every
/// text file the daemon snapshot must carry for the gate view
/// to be complete, plus the `_service` definition and
/// `baselibs.conf` plain and generated, whose bytes the
/// source-policy judge reads. Other service-generated
/// entries stay out — a generated spec/changes has no
/// committed bytes to read, and the gate reads Unknown
/// over it rather than judging a namesake.
pub(crate) fn listing_text_files(listing: &BTreeMap<String, String>) -> Vec<String> {
    listing
        .keys()
        .filter(|name| {
            name.as_str() == "_service"
                || name.as_str() == "baselibs.conf"
                || crate::validate::generated_plain_name(name) == Some("baselibs.conf")
                || (!name.starts_with("_service:") && is_text_file(name))
        })
        .cloned()
        .collect()
}

/// Whether the read files carry the stem `.changes`, in any
/// case spelling of the suffix the listing predicate reads
/// (`foo.CHANGES` is the stem changelog the snapshot read).
pub(crate) fn has_stem_changes(files: &BTreeMap<String, String>, stem: &str) -> bool {
    files.keys().any(|name| {
        is_changes_file(name) && name[..name.len() - ".changes".len()].eq_ignore_ascii_case(stem)
    })
}

/// The names one snapshot read fetches: the stem spec/changes
/// pair plus `names`, deduplicated. The stem pair always reads
/// even when the listing does not carry it (the read then
/// proves absence, and the hash verification decides).
pub(crate) fn snapshot_read_names(stem: &str, names: &[String]) -> Vec<String> {
    let mut read: Vec<String> = vec![format!("{stem}.spec"), format!("{stem}.changes")];
    for name in names {
        if !read.contains(name) {
            read.push(name.clone());
        }
    }
    read
}

/// The first snapshot file whose bytes do not match the tree listing
/// under `hash`, or whose expected name the listing carries but the
/// snapshot lacks: either means the branch moved between the tree
/// read (which the stamp binds) and the changelog read (which the
/// validation judges). A listing entry of `-` carries no hash to
/// compare against, so for a validated file it cannot prove the
/// bytes match and reads as a mismatch; for any other snapshot file
/// it is skipped. None when every validated byte matches the
/// stamped hashes.
pub(crate) fn snapshot_mismatch(
    snapshot: &PackageSnapshot,
    expected: &[String],
    listing: &BTreeMap<String, String>,
    hash: fn(&str) -> String,
) -> Option<String> {
    for (name, content) in &snapshot.files {
        match listing.get(name) {
            None => return Some(name.clone()),
            Some(listed) if listed == "-" && expected.iter().any(|e| e == name) => {
                return Some(name.clone());
            }
            Some(listed) if listed != "-" && hash(content) != *listed => {
                return Some(name.clone());
            }
            _ => {}
        }
    }
    for name in expected {
        if listing.contains_key(name) && !snapshot.files.contains_key(name) {
            return Some(name.clone());
        }
    }
    None
}

/// Why the target snapshot cannot stage beside the base
/// listing, or `None` when every staged base byte verifies:
/// a snapshot file beside an absent base or beside no listing
/// entry is phantom, bytes that do not hash to the listing
/// entry (or an entry carrying no hash) are unverified, an
/// empty snapshot is no snapshot at all, and a branch file
/// the listing carries but the snapshot lacks is missing —
/// the snapshot read names every branch snapshot file, so
/// its absence beside a listing entry means the base moved
/// between the reads. No snapshot beside an absent base is
/// the new package; no snapshot beside a listing carrying
/// none of the branch snapshot's files is a base with
/// nothing to compare.
pub(crate) fn target_snapshot_mismatch(
    target: Option<&PackageSnapshot>,
    local: Option<&PackageSnapshot>,
    base: Option<&BTreeMap<String, String>>,
    hash: fn(&str) -> String,
) -> Option<String> {
    if let Some(snapshot) = target {
        if snapshot.files.is_empty() {
            return Some(
                "daemon grader cannot verify the target snapshot against the target listing: the snapshot is empty"
                    .to_string(),
            );
        }
        for (name, content) in &snapshot.files {
            match base.and_then(|base| base.get(name)) {
                Some(listed) if listed != "-" && hash(content) == *listed => {}
                Some(_) => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing"
                    ));
                }
                None if base.is_some() => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing: the listing carries no such file"
                    ));
                }
                None => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing: the target listing is absent"
                    ));
                }
            }
        }
    }
    if let (Some(base), Some(local)) = (base, local) {
        for name in local.files.keys() {
            if base.contains_key(name)
                && !target.is_some_and(|snapshot| snapshot.files.contains_key(name))
            {
                return Some(format!(
                    "daemon grader cannot verify target snapshot file {name:?} against the target listing: the listing carries it but the snapshot lacks it"
                ));
            }
        }
    }
    None
}

/// The sha of the audited plan: the review sub-record binds
/// an attested (deferred-grading) review by this sha — the
/// plan the worker claim reviewed — to the tree's prefix. A
/// daemon-proven review binds by the grader evidence digest
/// instead (see `Queue::stamp_gate_run_for`).
pub(crate) fn audit_sha_for_plan(plan: &UpdatePlan) -> String {
    let mut hasher = Sha256::new();
    for part in [
        plan.package.as_str(),
        plan.upstream_version.as_str(),
        plan.factory_version.as_str(),
        plan.description.as_str(),
        plan.changes_entry.as_str(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The gate verdict as a reason line: GREEN, or the failed /
/// unproven check names for a RED / unjudged run.
pub(crate) fn gate_verdict_reason(verdict: &GateVerdict) -> String {
    match verdict {
        GateVerdict::Green => "GREEN".to_string(),
        GateVerdict::Red { failed } => format!(
            "RED: {}",
            failed
                .iter()
                .map(|check| check.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        GateVerdict::Unjudged { unproven } => format!(
            "unjudged: {}",
            unproven
                .iter()
                .map(|check| check.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Build the one `.changes` entry for a submission. The entry is dated
/// now (UTC) and authored with the packager identity. A security entry
/// names each CVE it fixes; a routine Factory entry is a version bump
/// that also states the version move (the replaced version): geectl's
/// `entry-needs-detail` fails a bare `Update to <version>` line with no
/// substantive line, and the move is the detail the plan can state
/// faithfully - no upstream summary exists in plan data to state.
/// A Leap entry is a backport, not a version bump: it says so
/// (Release bump, no version change) and never claims a version bump.
pub(crate) fn changes_entry_for(
    package: &str,
    factory_version: &str,
    upstream_version: &str,
    cves: &[CveId],
    target: &Target,
) -> String {
    let date = format_changes_date(now_unix());
    let body = if cves.is_empty() {
        match target {
            Target::Factory => format!(
                "- Update to version {upstream_version}.\n- Update {package} from {factory_version} to {upstream_version}."
            ),
            Target::Leap { .. } => {
                "- Backport the upstream fix (Release bump, no version change).".to_string()
            }
        }
    } else {
        let list = cves
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        match target {
            Target::Factory => format!(
                "- Update to version {upstream_version} (fixes {list}).\n- Update {package} from {factory_version} to {upstream_version}."
            ),
            Target::Leap { .. } => {
                format!("- Backport the fix for {list} (Release bump, no version change).")
            }
        }
    };
    format!(
        "-------------------------------------------------------------------\n{date} - {CHANGELOG_AUTHOR}\n\n{body}\n"
    )
}

/// Build the SR description text: what the submission does, in a few
/// lines, current status only.
pub(crate) fn description_for(
    package: &str,
    factory_version: &str,
    upstream_version: &str,
    source: &str,
    cves: &[CveId],
    target: &Target,
) -> String {
    // The shipped version belongs to the entry's target, not always
    // to Factory — and a Leap update is a backport, not a version
    // bump, so its description must not claim one.
    let mut text = match target {
        Target::Factory => format!(
            "Update {package} to {upstream_version}\n\nUpstream {upstream_version} is available (confirmed by {source}); Factory ships {factory_version}. Bumps Version and the tarball, one .changes entry."
        ),
        Target::Leap { version } if upstream_version == factory_version => format!(
            "Backport the fix for {package} to Leap {version} (Release bump, no version change)\n\nLeap {version} ships {factory_version}; the fix backports to that version, with no newer upstream release required."
        ),
        Target::Leap { version } => format!(
            "Backport the fix for {package} to Leap {version} (Release bump, no version change)\n\nUpstream {upstream_version} is available (confirmed by {source}); Leap {version} ships {factory_version}."
        ),
    };
    if !cves.is_empty() {
        let list = cves
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!("\n\nSecurity fix for {list}."));
    }
    text
}

/// Format an epoch-seconds timestamp as an OBS `.changes` date:
/// "Fri Nov 20 07:00:00 UTC 2026" (UTC, English abbreviations, the day
/// not zero-padded). Pure function (no I/O) so tests can pin it.
pub(crate) fn format_changes_date(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let (year, month, day) = crate::observer::civil_from_days(days);
    let weekday =
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][((days + 4).rem_euclid(7)) as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!("{weekday} {month_name} {day} {hh:02}:{mm:02}:{ss:02} UTC {year}")
}

#[cfg(test)]
pub(crate) use tests::factory_gateway;

/// The installcheck cell mappings for one submission,
/// derived from the filing target and the candidate build
/// matrix under the shared repository scope
/// (`crate::scope`): one mapping per succeeded judged
/// candidate cell that lands in the filing target, naming
/// the branch repository it built in and the target
/// project/repository it lands in. Branch repository
/// names are not target names: a Factory filing's
/// `openSUSE_Tumbleweed`/`openSUSE_Factory` x86_64 cell
/// lands in `openSUSE:Factory`/`standard`, its
/// `openSUSE_Factory_ARM` aarch64 cell in
/// `openSUSE:Factory:ARM`/`standard` (an aarch64 cell
/// under the Tumbleweed/Factory spelling lands in the
/// ARM project the same way). A Leap/maintenance filing
/// maps only its specified repository
/// (`specified_repository` of the release project, the
/// repository whose definition is verified against the
/// release project's `standard`) into that release
/// project/`standard`, on every arch it succeeded on;
/// that landing shape is the scope module's stated
/// production shape, not separately live-proven here.
/// Cells on the other arm (a Leap parity cell beside a
/// Factory filing, a Factory cell beside a maintenance
/// filing) land nowhere in this filing and map nothing:
/// the build-parity judge owns them. A succeeded judged
/// cell on the filing arm with no landing mapping this
/// derivation knows (a suffixed Factory repository on
/// the wrong arch, say) is an error naming the cell:
/// judging a subset and passing would silently drop a
/// landed cell. No matrix, or no succeeded judged cell,
/// maps nothing; the leg reads that Unknown.
pub(crate) fn installcheck_mappings(
    target: &Target,
    maintenance_release: Option<&str>,
    specified_repo: Option<&str>,
    matrix: Option<&BuildMatrix>,
    build_package: &str,
) -> Result<Vec<crate::installcheck::RepoCellMapping>, String> {
    let Some(matrix) = matrix else {
        return Ok(Vec::new());
    };
    let scope = crate::scope::Scope::default();
    let mut mappings = std::collections::BTreeSet::new();
    for cell in &matrix.results.results {
        if cell.project != matrix.project {
            continue;
        }
        // Same settled-evidence test as the cell judges: a
        // dirty or unsettled-repository success is a previous
        // build's stale status, never a landing mapping.
        let succeeded = !cell.dirty
            && crate::scope::repository_is_settled_evidence(&cell.code)
            && cell.statuses.iter().any(|status| {
                status.code == "succeeded"
                    && crate::scope::flavor_suffix(&status.package, build_package).is_some()
            });
        if !succeeded {
            continue;
        }
        let repository = cell.repository.as_str();
        let arch = cell.arch.as_str();
        let mapping = |target_project: &str| crate::installcheck::RepoCellMapping {
            candidate_repository: repository.to_string(),
            arch: arch.to_string(),
            target_project: target_project.to_string(),
            target_repository: "standard".to_string(),
        };
        if let Some(specified) = specified_repo {
            // Maintenance: the specified repository only,
            // every arch, into the release project.
            if repository != specified {
                continue;
            }
            let release = maintenance_release
                .map(str::to_string)
                .unwrap_or_else(|| target.obs_project());
            mappings.insert(mapping(&release));
            continue;
        }
        if !scope.judged(&cell.project, repository, arch) {
            continue;
        }
        match target {
            Target::Factory => {
                let lower = repository.to_ascii_lowercase();
                let landing = match (lower.as_str(), arch) {
                    ("opensuse_tumbleweed" | "opensuse_factory", "x86_64") => {
                        Some("openSUSE:Factory")
                    }
                    (
                        "opensuse_tumbleweed" | "opensuse_factory" | "opensuse_factory_arm",
                        "aarch64",
                    ) => Some("openSUSE:Factory:ARM"),
                    // A `standard` cell on the Factory arm
                    // (Factory, Factory:Staging:*, Tumbleweed)
                    // lands by arch, like the named Factory
                    // repositories.
                    ("standard", "x86_64")
                        if repository_arm(&cell.project, repository)
                            == Some(RepositoryArm::Factory) =>
                    {
                        Some("openSUSE:Factory")
                    }
                    ("standard", "aarch64")
                        if repository_arm(&cell.project, repository)
                            == Some(RepositoryArm::Factory) =>
                    {
                        Some("openSUSE:Factory:ARM")
                    }
                    _ => None,
                };
                match landing {
                    Some(project) => {
                        mappings.insert(mapping(project));
                    }
                    None if repository_arm(&cell.project, repository)
                        == Some(RepositoryArm::Leap16) =>
                    {
                        // Leap parity cell beside a Factory
                        // filing: lands nowhere here.
                    }
                    None => {
                        return Err(format!(
                            "installcheck has no landing mapping for succeeded cell {repository}/{arch} in {}: the cell is unjudged, never dropped",
                            cell.project
                        ));
                    }
                }
            }
            Target::Leap { .. } => {
                // A Leap target with no maintenance route
                // named: the Leap arm cell lands in the
                // release project's `standard`; a Factory
                // parity cell lands nowhere here.
                match repository_arm(&cell.project, repository) {
                    Some(RepositoryArm::Leap16) => {
                        mappings.insert(mapping(&target.obs_project()));
                    }
                    Some(RepositoryArm::Factory) => {}
                    None => {
                        return Err(format!(
                            "installcheck has no landing mapping for succeeded cell {repository}/{arch} in {}: the cell is unjudged, never dropped",
                            cell.project
                        ));
                    }
                }
            }
        }
    }
    Ok(mappings.into_iter().collect())
}

/// The merged-repo installcheck leg for one submission:
/// the candidate-only leaf first — candidate binaries plus
/// the target snapshot identity, no target repodata — and
/// when the snapshot-index cache holds every judged cell's
/// identity the leg judges against the cached index with
/// no target re-read. On a cache miss the merged leaf reads
/// the target whole and the judge caches its index for the
/// next submission. A cached verdict unproven on
/// co-owned file identity alone falls through to the merged
/// read, whose identity read covers this candidate's
/// co-owners. The cells are requested and bound per
/// mapping (`mappings`: candidate repository/arch into
/// target project/repository, derived by
/// [`installcheck_mappings`]); no mapping, no judged cell,
/// an unbound snapshot, or a failed read reads Unknown
/// and the run stays UNJUDGED — never a defaulted Pass.
/// An auth failure propagates, like the build read.
pub(crate) fn installcheck_leg(
    gateway: &dyn ObsGateway,
    candidate_project: &str,
    build_package: &str,
    mappings: &[crate::installcheck::RepoCellMapping],
    package: &str,
) -> Result<CheckOutcome, GeectlError> {
    if mappings.is_empty() {
        return Ok(CheckOutcome::Unknown {
            reason: format!(
                "no installcheck repository mapping derived for {package}: no succeeded judged build cell names a landing repository"
            ),
        });
    }
    let bound = |cells: &[crate::installcheck::RepoCell]| {
        cells.is_empty() || crate::installcheck::snapshot_bound(cells, mappings, build_package)
    };
    let unbound = || CheckOutcome::Unknown {
        reason: format!(
            "merged-repo snapshot for {package} does not name the mapped landing repositories ({}) with a judged candidate cell for source {build_package}",
            mappings
                .iter()
                .map(|mapping| format!(
                    "{}/{} -> {}/{}",
                    mapping.candidate_repository,
                    mapping.arch,
                    mapping.target_project,
                    mapping.target_repository
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let candidate = match gateway.candidate_repo_cells(candidate_project, build_package, mappings) {
        Ok(cells) => cells,
        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
        Err(e) => {
            return Ok(CheckOutcome::Unknown {
                reason: format!("daemon candidate-repo read failed for {package}: {e}"),
            });
        }
    };
    if !bound(&candidate) {
        return Ok(unbound());
    }
    if candidate.is_empty() {
        return Ok(crate::installcheck::installcheck_outcome(Some(&candidate)));
    }
    if let Some(outcome) = crate::installcheck::installcheck_outcome_if_cached(&candidate) {
        // A cached index carries per-file identity only
        // for the co-owners of the submission whose
        // merged read built it, so a co-owned file this
        // candidate shares with a survivor reads Unknown
        // on the cache hit however identical the files
        // are. That one bucket falls through to the
        // merged read, whose bounded identity read covers
        // this candidate's co-owners; every other cached
        // verdict, a mixed Unknown included, stands
        // without re-reading the target.
        let co_owned_unproven = crate::installcheck::unknown_only_co_owned_identity(&outcome);
        if !co_owned_unproven {
            return Ok(outcome);
        }
        return match gateway.merged_repo_cells(candidate_project, build_package, mappings) {
            Ok(cells) if !bound(&cells) => Ok(unbound()),
            Ok(cells) => Ok(crate::installcheck::installcheck_outcome(Some(&cells))),
            Err(e) if e.kind() == ErrorKind::AuthFailed => Err(e),
            // The merged read failed: the cached verdict
            // is still the honest Unknown, and its reason
            // names the unproven co-ownership.
            Err(_) => Ok(outcome),
        };
    }
    match gateway.merged_repo_cells(candidate_project, build_package, mappings) {
        Ok(cells) if !bound(&cells) => Ok(unbound()),
        Ok(cells) => Ok(crate::installcheck::installcheck_outcome(Some(&cells))),
        Err(e) if e.kind() == ErrorKind::AuthFailed => Err(e),
        Err(e) => Ok(CheckOutcome::Unknown {
            reason: format!("daemon merged-repo read failed for {package}: {e}"),
        }),
    }
}
