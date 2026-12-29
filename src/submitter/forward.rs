use super::*;

/// What the exact-tree check proved about a pending filing: the
/// stamp and the branch tree agree and the verdict is a clean GO
/// (file it), a leg failed (drop it), the verdict is GO-with-nits
/// (wait for the fix loop), or the verdict is NO-GO (refuse and
/// escalate with the findings).
pub(crate) enum StampProof {
    /// The stamp exists, names the filing's tree, carries a GREEN
    /// build + PASS review, the branch tree still hashes to the
    /// filing's tree, and the recorded OCR verdict is a clean GO.
    Proved,
    /// A leg failed: the filing drops as Stale, with the reason.
    Unproved(String),
    /// The recorded verdict is GO with nits: the filing waits for
    /// the fix loop instead of filing.
    WaitNits(String),
    /// The recorded verdict is NO-GO: the filing is refused and
    /// escalates with the findings.
    NoGo(String),
    /// The recorded GO is attested only — no daemon grader
    /// stands behind it. Live filing refuses and escalates;
    /// dry-run plans (clean) or waits (nits), like the modes
    /// that produced it.
    AttestedGo { reason: String, nits: bool },
}

/// Why a filing's checked-revision pins prove nothing by
/// shape alone, or `None` when they are well-formed: no
/// duplicated or unfiled source package, every pin present
/// an expanded srcmd5 digest on the OBS arms or a commit
/// SHA on the Gitea arm, and no pin from the other arm. A
/// missing pin is not judged here: the caller drops the
/// filing for it beside the listing it would pin.
pub(crate) fn pin_shape_refusal(entry: &QueueEntry, filing: &PendingFiling) -> Option<String> {
    // The submit and Gitea payloads file one source package: a
    // filing naming more would silently drop the rest at payload
    // build, however well pinned they are.
    if matches!(filing.kind.as_str(), "submit" | "maintenance-gitea")
        && filing.source_packages.len() != 1
    {
        return Some(format!(
            "the {} filing for {} names {} source packages: dropping it to be rebuilt pinned",
            filing.kind,
            entry.package,
            filing.source_packages.len()
        ));
    }
    if filing.kind == "maintenance-gitea" {
        if !filing.identity.source_revs.is_empty() {
            return Some(format!(
                "the maintenance-gitea filing for {} carries OBS revision pins: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
        return match filing.identity.gitea_head_sha.as_deref() {
            Some(pin) if crate::obs_gateway::is_commit_sha(pin) => None,
            Some(pin) => Some(format!(
                "the filing for {} carries a malformed checked head pin {pin:?}: dropping it to be rebuilt pinned",
                entry.package
            )),
            None => None,
        };
    }
    if filing.identity.gitea_head_sha.is_some() {
        return Some(format!(
            "the filing for {} carries a Gitea head pin on an OBS filing: dropping it to be rebuilt pinned",
            entry.package
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for package in &filing.source_packages {
        if !seen.insert(package.as_str()) {
            return Some(format!(
                "the filing for {} names source package {package} twice: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
    }
    for (package, pin) in &filing.identity.source_revs {
        if !filing
            .source_packages
            .iter()
            .any(|source| source == package)
        {
            return Some(format!(
                "the filing for {} carries a checked revision pin for {package}, which it does not file: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
        if !crate::obs_gateway::is_srcmd5_digest(pin) {
            return Some(format!(
                "the filing for {} carries a malformed checked revision pin {pin:?} for {package}: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
    }
    None
}

/// The live tree files behind a filing's checked pin, judged
/// against the source as it stands now: `Ok(Ok(files))` when
/// every pin still names the live tree (the first source
/// package's files on the OBS arms, the fork branch's on the
/// Gitea arm), `Ok(Err(reason))` when a pin is missing or the
/// source moved past it, and `Err` when a live read fails.
/// Shared by the stamp check and the post-parity pin bracket,
/// so the pin leg cannot drift between the two reads that
/// bracket the parity evidence.
pub(crate) fn checked_pin_live_files(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<Result<BTreeMap<String, String>, String>, GeectlError> {
    // The Gitea arm's tree is the fork's fix branch, read
    // through the gateway like the worker read it when it
    // stamped the run; its source project names the candidate
    // build project, not the gated tree.
    match filing.kind.as_str() {
        "maintenance-gitea" => {
            let Some((login, branch)) = filing
                .gitea_head
                .as_deref()
                .and_then(|head| head.split_once(':'))
            else {
                return Ok(Err(unproved_reason()));
            };
            // The fork owner is the login in the head label; the
            // `gitea_owner` field names the pool repo's owner and
            // is not the fork.
            let Some(repo) = filing.gitea_repo.as_deref() else {
                return Ok(Err(unproved_reason()));
            };
            let Some(pin) = filing.identity.gitea_head_sha.as_deref() else {
                return Ok(Err(format!(
                    "the filing for {} carries no checked head pin: dropping it to be rebuilt pinned",
                    entry.package
                )));
            };
            let branch_tree = gateway.gitea_branch_tree(login, repo, branch)?;
            if !branch_tree.head_sha.eq_ignore_ascii_case(pin) {
                return Ok(Err(format!(
                    "the fork branch for {} moved past the checked head {pin} (now {}): dropping the filing to be rebuilt on the current tree",
                    entry.package, branch_tree.head_sha
                )));
            }
            Ok(Ok(branch_tree.files))
        }
        _ => {
            // Every source package's pin is judged, not only the
            // first: a multi-package incident files every named
            // package, so an unchecked second package is an
            // unchecked tree in the filing.
            let mut first_files: Option<BTreeMap<String, String>> = None;
            for source_package in &filing.source_packages {
                let Some(pin) = filing.identity.source_revs.get(source_package) else {
                    return Ok(Err(format!(
                        "the filing for {} carries no checked revision pin for {source_package}: dropping it to be rebuilt pinned",
                        entry.package
                    )));
                };
                let source_tree = gateway.source_tree(&filing.source_project, source_package)?;
                match &source_tree.srcmd5 {
                    Some(current) if current.eq_ignore_ascii_case(pin) => {}
                    Some(current) => {
                        return Ok(Err(format!(
                            "the source {}/{source_package} moved past the checked revision {pin} (now {current}): dropping the filing to be rebuilt on the current tree",
                            filing.source_project
                        )));
                    }
                    None => {
                        return Ok(Err(format!(
                            "the source {}/{source_package} listing carries no expanded srcmd5 to prove the checked revision {pin}: dropping the filing",
                            filing.source_project
                        )));
                    }
                }
                if first_files.is_none() {
                    first_files = Some(source_tree.files);
                }
            }
            Ok(match first_files {
                Some(files) => Ok(files),
                None => Err(unproved_reason()),
            })
        }
    }
}

/// The stale-stamp reason: the filing drops as Stale with the
/// long-standing wording.
pub(crate) fn unproved_reason() -> String {
    "the gate stamp no longer proves its tree".to_string()
}

/// The exact-tree check for a pending filing: the stored legs
/// (`QueueEntry::stored_stamp_proves_tree`) plus the branch tree
/// as it stands now still hashing to the filing's tree, the
/// checked-revision pins still naming that tree, and the
/// recorded OCR verdict is a clean GO for this tree.
///
/// A stale stamp returns `Unproved` (drop the filing); a failed
/// branch listing returns `Err` — the caller reads NotFound (a
/// deleted branch project or fork branch) as Stale and any other
/// failure as retryable. A GO with nits returns `WaitNits` (the
/// filing waits for the fix loop); a NO-GO returns `NoGo` (refuse
/// and escalate with the findings); no recorded verdict returns
/// `Unproved`.
pub(crate) fn stamp_proves_tree(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<StampProof, GeectlError> {
    // The pin shape first, so a malformed, cross-arm, extra, or
    // duplicated pin names its own refusal; then the stored
    // legs: a stamp that does not prove the filing's tree in
    // the store cannot prove it live either.
    if let Some(reason) = pin_shape_refusal(entry, filing) {
        return Ok(StampProof::Unproved(reason));
    }
    if !entry.stored_stamp_legs_prove_tree(filing) {
        // A provenance gap names the leg actually at fault; any
        // other stored-leg failure (missing sub-record, wrong
        // tree, invalid kind) is the generic stale reason — a
        // consistent stamp is never blamed for missing provenance
        // it carries.
        if let Some(reason) = entry
            .gate_stamp
            .as_ref()
            .filter(|stamp| stamp.tree == filing.tree)
            .and_then(|stamp| stamp.provenance_gap())
        {
            return Ok(StampProof::Unproved(reason.to_string()));
        }
        return Ok(unproved());
    }
    // The stamp identity leg: the expansion the gate evidence
    // was stamped against must be the filing's checked pin. A
    // legacy stamp carrying no identity, or an identity that
    // moved before the freeze, drops to be rebuilt stamped —
    // never files. A filing carrying no pin falls through to
    // the live pin leg, which names the missing pin.
    let filing_pinned = if filing.kind == "maintenance-gitea" {
        filing.identity.gitea_head_sha.is_some()
    } else {
        !filing.source_packages.is_empty()
            && filing
                .source_packages
                .iter()
                .all(|package| filing.identity.source_revs.contains_key(package))
    };
    if filing_pinned
        && !entry
            .gate_stamp
            .as_ref()
            .is_some_and(|stamp| stamp.identity.matches_filing(filing))
    {
        return Ok(StampProof::Unproved(format!(
            "the gate stamp identity for {} does not match the filing's checked pin: dropping it to be rebuilt stamped",
            entry.package
        )));
    }
    // The branch tree as it stands now: a branch change after the
    // worker recorded the filing drops it, so the worker rebuilds it
    // next cycle instead of filing a tree nobody gated. The
    // checked-revision pin is judged with it: the gate tree key
    // drops `_link` and `_service:*`, so a link retarget or a
    // service rerun leaves the key unchanged — the expanded
    // srcmd5 (OBS) or head commit (Gitea) the worker captured
    // from the stamped listing is what proves the checked tree
    // is still the tree that would file. A filing with no pin
    // (recorded before pins existed) is stale: the worker
    // rebuilds it pinned, it never files unpinned.
    if filing.source_packages.is_empty() {
        return Ok(unproved());
    }
    let mut files = match checked_pin_live_files(gateway, entry, filing)? {
        Ok(files) => files,
        Err(reason) => return Ok(StampProof::Unproved(reason)),
    };
    files.retain(|name, _| name != "_link" && !name.starts_with("_service:"));
    if QueueEntry::gate_tree_key(&files) != filing.tree {
        return Ok(unproved());
    }
    // The verdict leg: the filing files only on a
    // recorded verdict for this tree. A verdict on another tree
    // never binds this filing — the worker rebuilds it next cycle.
    // A daemon-proven verdict must re-bind to this stamp: the
    // evidence digest the stamp's adversarial check and review
    // sub-record carry, and the tree digest recomputed from
    // the stamp's tree, identity and listing. The
    // classification (`ocr_verdict_proof`) already splits the
    // unbound shapes: an unbound daemon GO rebuilds, an
    // attested GO escalates at live filing.
    Ok(match entry.ocr_verdict_proof(filing) {
        VerdictProof::UnboundDaemonGo { .. } => StampProof::Unproved(format!(
            "the daemon grader verdict for {} is not bound to this gate stamp's evidence: dropping it to be rebuilt graded",
            entry.package
        )),
        VerdictProof::CleanGo => StampProof::Proved,
        VerdictProof::AttestedGo { nits } => StampProof::AttestedGo {
            reason: format!(
                "the recorded OCR verdict for {} is attested only: live filing requires a daemon grader verdict over the exact checked tree",
                entry.package
            ),
            nits,
        },
        VerdictProof::GoWithNits => {
            // A waived GO-with-nits proves the tree: a
            // human approved the exact nits on this tree, so the
            // filing files instead of waiting for the fix loop.
            if entry.ocr_nits_waived(filing) {
                return Ok(StampProof::Proved);
            }
            let nits = entry
                .ocr_verdict
                .as_ref()
                .expect("a GO-with-nits proof implies a recorded verdict")
                .findings()
                .len();
            let reason = if nits == 1 {
                format!("OCR GO carries 1 nit for {}", entry.package)
            } else {
                format!("OCR GO carries {nits} nits for {}", entry.package)
            };
            StampProof::WaitNits(reason)
        }
        VerdictProof::NoGo => {
            let verdict = entry
                .ocr_verdict
                .as_ref()
                .expect("a NO-GO proof implies a recorded verdict");
            StampProof::NoGo(ocr_nogo_reason(entry, verdict))
        }
        VerdictProof::UnknownProvenance => StampProof::Unproved(format!(
            "the recorded OCR verdict for {} carries no provenance: unattributed evidence does not file",
            entry.package
        )),
        VerdictProof::NoVerdict => StampProof::Unproved(format!(
            "no OCR verdict recorded for the filing for {}",
            entry.package
        )),
        VerdictProof::WrongTree => {
            let verdict = entry
                .ocr_verdict
                .as_ref()
                .expect("a wrong-tree proof implies a recorded verdict");
            StampProof::Unproved(format!(
                "the recorded OCR verdict judged tree {} but the filing is tree {}",
                verdict.tree(),
                filing.tree
            ))
        }
    })
}

/// The stale-stamp proof: the filing drops as Stale with the
/// long-standing reason.
pub(crate) fn unproved() -> StampProof {
    StampProof::Unproved(unproved_reason())
}

/// The verdict's findings, graded, as one `file:line (grade)`
/// list: the shared rendering for the NO-GO refusal reason and
/// the WaitNits handoff evidence, so both name the same findings
/// in the same shape.
pub(crate) fn ocr_findings_list(verdict: &OcrVerdict) -> String {
    verdict
        .findings()
        .iter()
        .map(|finding| format!("{}:{} ({:?})", finding.file, finding.line, finding.grade))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The refusal reason for a NO-GO verdict: the findings, graded,
/// so the human (and the escalation record) sees what blocks
/// filing without re-reading the queue file.
pub(crate) fn ocr_nogo_reason(entry: &QueueEntry, verdict: &OcrVerdict) -> String {
    format!(
        "OCR NO-GO for {}: {}",
        entry.package,
        ocr_findings_list(verdict)
    )
}

/// Why a maintenance incident is never adopted as filed: the
/// payload pins every source package's revision, but geectl's
/// `RequestAction::MaintenanceIncident` exposes no source
/// revision to judge against the pins, so an otherwise-exact
/// incident may pin an older tree. Exact adoption is refused
/// until the type exposes the revision, and no search can
/// change that answer — the residue and filed-foreign arms
/// escalate on this wording directly instead of searching
/// and deferring on a login, search, or truncation error.
/// One wording for both arms, so neither claims no exact
/// incident stands or that one could be reconciled yet.
pub(crate) const MAINTENANCE_UNADOPTABLE: &str = "an exact maintenance incident may stand, but its pinned source revision cannot be judged: the incident type exposes no source revision to judge against the filing's pins, so no incident is recorded as filed";

/// Reconcile a residue filing intent exactly, before any
/// re-POST: adopt the open request that is exactly this filing
/// as filed, defer unresolved when the reconcile read fails,
/// and escalate (Duplicate) otherwise — including the Gitea
/// arm, which has no exact pull-request lookup in the gateway,
/// so its intent escalates for a human instead of re-POSTing
/// into the head-branch dedup blind, and the maintenance arm,
/// whose exact adoption is refused outright
/// ([`MAINTENANCE_UNADOPTABLE`]) with no search at all. An
/// unknown kind escalates the same way: nothing is adopted or
/// re-POSTed.
pub(crate) fn reconcile_residue_intent(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    intent: &str,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let exact = match filing.kind.as_str() {
        "submit" => {
            let package = filing
                .source_packages
                .first()
                .map(String::as_str)
                .unwrap_or(entry.package.as_str());
            exact_open_submit_request(gateway, filing, package)
        }
        "maintenance-obs" => {
            // No search: the answer is refused adoption
            // whatever stands, so a login, search, or
            // truncation error must not gate the escalation.
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Duplicate {
                reason: format!(
                    "unreconciled action intent: {intent} ({MAINTENANCE_UNADOPTABLE}; a human must check whether it landed)"
                ),
            };
        }
        _ => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Duplicate {
                reason: format!("unreconciled action intent: {intent}"),
            };
        }
    };
    match exact {
        Ok(ExactOpenSr::Adopted(id)) if intent_escalates_on_reconcile(intent) => {
            // The intent carries the foreign-duplicate
            // condition: adoption records the exact id and
            // escalates for the duplicate beside it instead of
            // filing clean.
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            FileOutcome::FiledForeign {
                reason: format!(
                    "filed for {} as {id} but a foreign duplicate stands next to it; unreconciled action intent: {intent}",
                    entry.package
                ),
                filed_id: Some(id),
            }
        }
        Ok(ExactOpenSr::Adopted(id)) => FileOutcome::Filed(id),
        Ok(ExactOpenSr::Ambiguous(ids)) => {
            // One of the exact requests is the possibly-landed
            // POST: record one exact id (cap count, filed
            // evidence) and escalate naming the intent and every
            // exact id, instead of consuming the intent with no
            // filed record.
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            let recorded = recorded_exact_id(&ids);
            FileOutcome::FiledForeign {
                reason: format!(
                    "multiple exact open requests for {} after unreconciled intent ({intent}): {}; recording {recorded} as filed and escalating instead of adopting one",
                    entry.package,
                    ids.join(", ")
                ),
                filed_id: Some(recorded),
            }
        }
        Ok(ExactOpenSr::None) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            FileOutcome::Duplicate {
                reason: format!(
                    "unreconciled action intent: {intent} (no exact open request stands; a landed-then-closed request cannot be ruled out)"
                ),
            }
        }
        Err(err) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: true,
                };
            }
            // A read-only reconciliation failure before any new
            // POST: restore the fresh lock attempt and report
            // reached_post false, so the validator-refusal
            // streak stands. The intent stays unresolved.
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            FileOutcome::Retryable {
                reason: format!(
                    "cannot reconcile the unreconciled filing intent for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: true,
            }
        }
    }
}

/// The proven acting login an exact-adoption lookup judges
/// the creator leg against, or the refusal every such lookup
/// defers on: with no proven acting identity the creator leg
/// cannot prove an open request is ours, so nothing is
/// adopted and the caller defers instead of adopting blind.
/// One helper for the direct and forward exact lookups (and
/// the stranded leg's identical refusal), so no sibling
/// abstains loginless.
pub(crate) fn require_acting_login(
    gateway: &dyn ObsGateway,
    what: &str,
) -> Result<String, GeectlError> {
    gateway
        .acting_login()
        .map(|login| login.trim().to_string())
        .filter(|login| !login.is_empty())
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot judge {what}: no acting OBS identity is proven \
                     (configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the \
                     alias forms)"
                ),
            )
        })
}

/// The exact id recorded when several exact open requests
/// stand and one filing landed among them: the smallest id,
/// deterministically — which of them this POST landed is
/// undecidable, but the cap count and filed evidence must not
/// be lost, and the escalation names every exact id for the
/// human declining the duplicates. `ids` is non-empty by
/// construction (`ExactOpenSr::Ambiguous` carries more than
/// one).
pub(crate) fn recorded_exact_id(ids: &[String]) -> String {
    ids.iter()
        .min_by(|a, b| {
            a.parse::<u64>()
                .unwrap_or(u64::MAX)
                .cmp(&b.parse::<u64>().unwrap_or(u64::MAX))
                .then_with(|| a.cmp(b))
        })
        .cloned()
        .unwrap_or_default()
}

/// A filed-foreign-duplicate outcome with the exact filed id
/// reconciled, or an unresolved retry when the exact lookup
/// cannot find or read it yet: the filing landed, so the
/// intent stays unresolved until the id records — escalating
/// without it would lose the cap count and filed evidence.
/// Multiple exact open requests record one exact id
/// ([`recorded_exact_id`]) and escalate naming them all.
#[allow(clippy::too_many_arguments)]
pub(crate) fn filed_foreign_outcome(
    queue: &mut Queue,
    entry: &QueueEntry,
    exact: Result<ExactOpenSr, GeectlError>,
    package: &str,
    what: &str,
    err: &GeectlError,
    unwaived_reason: Option<&str>,
    dry_run: &DryRun,
) -> FileOutcome {
    // An unwaived finding demoted by the downgrade waiver
    // rides this reconciliation: its reason and revoke
    // instruction append to every outcome below and record
    // on the retained intent when the exact id cannot yet
    // be recovered, so the later adoption escalates with it.
    let unwaived_suffix = match unwaived_reason {
        Some(reason) => format!("; {reason}"),
        None => String::new(),
    };
    match exact {
        Ok(ExactOpenSr::Adopted(id)) => FileOutcome::FiledForeign {
            reason: format!(
                "{what} filed for {package} as {id} but a foreign duplicate stands next to it: {err}{unwaived_suffix}"
            ),
            filed_id: Some(id),
        },
        Ok(ExactOpenSr::Ambiguous(ids)) => {
            let recorded = recorded_exact_id(&ids);
            FileOutcome::FiledForeign {
                // Honest recording: which exact request this
                // filing landed as is undecidable, so the reason
                // says recording, never filed-as — the filing
                // error in the same reason may name another id.
                reason: format!(
                    "{what} filed for {package} but a foreign duplicate stands next to it; multiple exact open requests ({}); recording {recorded} as filed (which exact request this filing landed is undecidable): {err}{unwaived_suffix}",
                    ids.join(", ")
                ),
                filed_id: Some(recorded),
            }
        }
        Ok(ExactOpenSr::None) => {
            // The duplicate condition rides the retained intent
            // until adoption records the id and escalates.
            queue.note_foreign_duplicate_intent_with_reason_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                unwaived_reason,
                dry_run,
            );
            FileOutcome::Retryable {
                reason: format!(
                    "{what} filed for {package} but a foreign duplicate stands next to it and no exact open request could be reconciled yet: {err}{unwaived_suffix}"
                ),
                validator_refusal_rule: None,
                reached_post: true,
                unresolved: true,
            }
        }
        Err(lookup_err) => {
            queue.note_foreign_duplicate_intent_with_reason_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                unwaived_reason,
                dry_run,
            );
            if is_auth_error(&lookup_err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: true,
                };
            }
            FileOutcome::Retryable {
                reason: format!(
                    "cannot reconcile the filed {what} for {package}: {lookup_err} (filing error: {err}){unwaived_suffix}"
                ),
                validator_refusal_rule: None,
                reached_post: true,
                unresolved: true,
            }
        }
    }
}

pub(crate) fn file_submit(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    own_home: Option<&str>,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let package = filing
        .source_packages
        .first()
        .map(String::as_str)
        .unwrap_or(entry.package.as_str());
    // The payload builds first: its cleanup-scope refusal judges
    // the source before any adoption below, so a filing naming a
    // foreign source escalates instead of adopting an open SR
    // filed from that source.
    let payload = match build_submit_payload(filing, own_home) {
        Ok(payload) => payload,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    // The pre-check: never file a submit when an open SR for the
    // package already exists — the create would fail as a
    // duplicate, and the open SR may be another maintainer's.
    // The check names the devel package recorded in the filing:
    // the SR targets the renamed package, so the Factory name
    // misses it. An open SR that is exactly this filing is
    // adopted as filed instead: it landed outside the submitter,
    // and duplicate-escalating it would drop the filing and lose
    // the sr_id. Live runs only: a dry-run plans, it does not
    // adopt a filing it never made.
    match gateway.has_open_sr(package) {
        Ok(true) => {
            if dry_run.live() {
                match exact_open_submit_request(gateway, filing, package) {
                    Ok(ExactOpenSr::Adopted(id)) => return FileOutcome::Filed(id),
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        return FileOutcome::Duplicate {
                            reason: format!(
                                "multiple exact open submit requests for {}: {}; escalating instead of adopting one",
                                entry.package,
                                ids.join(", ")
                            ),
                        };
                    }
                    Ok(ExactOpenSr::None) => {}
                    Err(err) => {
                        if is_auth_error(&err) {
                            return FileOutcome::AuthFailed {
                                forge: "OBS",
                                unresolved: false,
                            };
                        }
                        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
                        return FileOutcome::Retryable {
                            reason: format!(
                                "cannot check for an exact open SR for {}: {err}",
                                entry.package
                            ),
                            validator_refusal_rule: None,
                            reached_post: false,
                            unresolved: false,
                        };
                    }
                }
            }
            return FileOutcome::Duplicate {
                reason: format!("submit request already open for {}", entry.package),
            };
        }
        Ok(false) => {}
        Err(err) => {
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            // The check runs before the POST: nothing was
            // attempted, so give back the attempt the lock take
            // spent (see `file_pending_filing`).
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!("cannot check for an open SR for {}: {err}", entry.package),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| gateway.file_submit(&payload, dry_run)) {
        Ok(Some(filed)) => FileOutcome::Filed(filed.id),
        Ok(None) => FileOutcome::Planned,
        Err(err) => {
            // Landed with an unwaived finding demoted by the
            // downgrade waiver: record the id and escalate
            // for a human to revoke it, never a retry or a
            // refusal streak.
            if err.error().filed_unwaived_unknown_landing() {
                return FileOutcome::FiledForeign {
                    reason: format!(
                        "submit request for {} may have filed with an unwaived finding demoted by the downgrade waiver; check and revoke it: {}",
                        entry.package,
                        err.error().error
                    ),
                    filed_id: None,
                };
            }
            if let Some(filed_id) = err.error().filed_id() {
                return FileOutcome::FiledForeign {
                    reason: format!(
                        "submit request for {} filed as {filed_id} with an unwaived finding demoted by the downgrade waiver; revoke it: {}",
                        entry.package,
                        err.error().error
                    ),
                    filed_id: Some(filed_id.to_string()),
                };
            }
            if dry_run.live() && is_filed_foreign_duplicate(&err.error().error) {
                return filed_foreign_outcome(
                    queue,
                    entry,
                    exact_open_submit_request(gateway, filing, package),
                    &entry.package,
                    "submit request",
                    &err.error().error,
                    err.error().unwaived_foreign_duplicate_reason(),
                    dry_run,
                );
            }
            // The race: the exact SR landed between the pre-check
            // and the POST, and the create refused as a duplicate.
            // Adopt it like the pre-check does; a foreign
            // duplicate keeps the duplicate-escalate below. A
            // filed-foreign-duplicate is not this refusal (its
            // matcher is the kind check in `map_filing_error`),
            // so it never adopts over the foreign request
            // standing next to the filed one.
            if dry_run.live() && is_open_submit_duplicate(&err.error().error) {
                match exact_open_submit_request(gateway, filing, package) {
                    Ok(ExactOpenSr::Adopted(id)) => return FileOutcome::Filed(id),
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        return FileOutcome::Duplicate {
                            reason: format!(
                                "multiple exact open submit requests for {}: {}; escalating instead of adopting one",
                                entry.package,
                                ids.join(", ")
                            ),
                        };
                    }
                    Ok(ExactOpenSr::None) => {}
                    Err(lookup_err) => {
                        if is_auth_error(&lookup_err) {
                            return FileOutcome::AuthFailed {
                                forge: "OBS",
                                unresolved: false,
                            };
                        }
                        // The POST was attempted and refused; the
                        // filing stays and the pre-check adopts
                        // the exact SR next cycle.
                        return FileOutcome::Retryable {
                            reason: format!(
                                "cannot check for an exact open SR for {}: {lookup_err}",
                                entry.package
                            ),
                            validator_refusal_rule: None,
                            reached_post: true,
                            unresolved: false,
                        };
                    }
                }
            }
            map_filing_error(
                err,
                &entry.package,
                "OBS",
                "filing the submit",
                "submit request",
                is_open_submit_duplicate,
            )
        }
    }
}

/// What an exact-adoption lookup found.
#[derive(Debug)]
pub(crate) enum ExactOpenSr {
    /// One open request is exactly this filing: adopt it as
    /// filed under its id.
    Adopted(String),
    /// No open request is exactly this filing: the open request
    /// the pre-check saw is foreign, or there is none.
    None,
    /// More than one open request is exactly this filing: which
    /// one the entry tracks is undecidable, so none is adopted
    /// as the filing; a landed filing among them still records
    /// one exact id for the cap (see `recorded_exact_id`).
    Ambiguous(Vec<String>),
}

/// The open submit request that is exactly this filing, if one
/// stands: every leg `exact_submit_source_rev` judges equal, and
/// the pinned source revision still carrying the current source
/// tree. The filing pins the checked revision, so a request
/// pinned to any other tree is not this filing's content —
/// adopting it would mark the stamped update done while
/// cleanup on acceptance deletes the branch package
/// carrying it. An unpinned or non-carrying
/// revision is foreign; a failed carries read is an error, so
/// the caller defers (or stops on auth) instead of adopting
/// blind, exactly like a failed lookup read. Only an
/// otherwise-exact candidate pays the carries read: a foreign
/// request's revision is never judged. The lookup names the
/// filing's source: an exact request carries that source, so
/// the source-scoped search finds it, while a foreign request
/// from another branch never enters the candidate set. The
/// search also returns declined requests, so the state leg is
/// judged here, not by the search.
pub(crate) fn exact_open_submit_request(
    gateway: &dyn ObsGateway,
    filing: &PendingFiling,
    package: &str,
) -> Result<ExactOpenSr, GeectlError> {
    let acting_login = require_acting_login(gateway, "an exact open submit request")?;
    let ids = gateway.open_requests_for_package(&filing.source_project, package)?;
    if ids.len() > 50 {
        // Too many open requests to judge: undecidable, like the
        // forward evaluation's open-request cap. The caller
        // defers instead of adopting or escalating blind.
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "too many open requests for {}/{package} to judge an exact match",
                filing.source_project
            ),
        ));
    }
    let mut exact: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in &ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let request = gateway.show_request(id)?;
        let Some(source_rev) = exact_submit_source_rev(&request, filing, package, &acting_login)
        else {
            continue;
        };
        if gateway.source_revision_carries_current(
            &filing.source_project,
            package,
            Some(source_rev),
        )? {
            let exact_id = request.id.to_string();
            if !exact.contains(&exact_id) {
                exact.push(exact_id);
            }
        }
    }
    Ok(match exact.len() {
        0 => ExactOpenSr::None,
        1 => ExactOpenSr::Adopted(exact.remove(0)),
        _ => ExactOpenSr::Ambiguous(exact),
    })
}

/// The pinned source revision of `request` when it is exactly
/// the submit `filing` would file, else `None`: open, a single
/// submit action, and every identity leg equal. Every `Request`
/// and `RequestAction::Submit` field is judged or named here —
/// no field is discarded unseen:
///
/// * `creator` equals the acting login (the caller refuses
///   the lookup outright with no proven acting identity, so
///   this leg never abstains);
/// * `description` equals the filing's — the text carries the
///   version, changes and CVEs the filing claims;
/// * `title`, `priority` and `accept_at` are unset: the filing
///   sets none of them, so a request carrying one was shaped by
///   someone else and escalates instead of adopting;
/// * the state is new or review and not superseded; who moved
///   it, when, who approved and the state comment are
///   post-filing evolution, not identity;
/// * reviews and history are the server's and reviewers'
///   post-filing record, not identity; the id is the adopted
///   output, any value;
/// * the one submit action names the filing's source project
///   and package, target project and package, cleanup on accept
///   (the payload always carries cleanup; see
///   `build_submit_payload`), neither `updatelink` nor
///   `makeoriginolder` (accept effects the filing never sets),
///   no acceptinfo (an open request was not accepted), and a
///   pinned source revision — returned for the carries-current
///   judgement, since an unpinned request freezes nothing the
///   filing stamped.
pub(crate) fn exact_submit_source_rev<'a>(
    request: &'a Request,
    filing: &PendingFiling,
    package: &str,
    acting_login: &str,
) -> Option<&'a str> {
    let Request {
        id: _,
        creator,
        title,
        description,
        actions,
        action_diffs: _,
        priority,
        state,
        reviews: _,
        history: _,
        accept_at,
    } = request;
    if title.is_some()
        || priority.is_some()
        || accept_at.is_some()
        || description != &filing.description
    {
        return None;
    }
    if creator != acting_login {
        return None;
    }
    let geectl::obs::RequestStateInfo {
        name,
        who: _,
        when: _,
        created: _,
        superseded_by,
        approver: _,
        comment: _,
    } = state;
    if !matches!(name, RequestState::New | RequestState::Review) || superseded_by.is_some() {
        return None;
    }
    let [action] = actions.as_slice() else {
        return None;
    };
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        sourceupdate,
        updatelink,
        makeoriginolder,
        acceptinfo,
    } = action
    else {
        return None;
    };
    if source_project != &filing.source_project
        || source_package != package
        || target_project.as_deref() != Some(filing.target_project.as_str())
        || target_package.as_deref() != Some(package)
        || *sourceupdate != Some(SourceUpdate::Cleanup)
        || *updatelink
        || *makeoriginolder
        || acceptinfo.is_some()
    {
        return None;
    }
    // The pinned revision must be the filing's checked
    // revision: a request pinned elsewhere froze a tree the
    // gate did not stamp, however exact its other legs are.
    let pin = filing.identity.source_revs.get(package)?;
    source_rev
        .as_deref()
        .filter(|rev| rev.eq_ignore_ascii_case(pin))
}

/// The filing's checked revision pin for one OBS source
/// package: the expanded srcmd5 digest, or why it proves
/// nothing. A missing entry and a malformed digest are
/// different records to repair, so the refusal names which
/// one it is; filtering before matching would turn the
/// second into the first.
pub(crate) fn checked_source_pin<'a>(
    filing: &'a PendingFiling,
    package: &str,
    filing_kind: &str,
) -> Result<&'a str, String> {
    match filing.identity.source_revs.get(package) {
        None => Err(format!(
            "{filing_kind} filing for {package} carries no checked revision pin: refusing to file unpinned"
        )),
        Some(pin) if crate::obs_gateway::is_srcmd5_digest(pin) => Ok(pin),
        Some(pin) => Err(format!(
            "{filing_kind} filing for {package} carries a malformed checked revision pin {pin:?}: refusing to file unpinned"
        )),
    }
}

/// The filing's checked head pin on the Gitea arm: the fork
/// head commit SHA, or why it proves nothing — missing and
/// malformed named apart, like [`checked_source_pin`].
pub(crate) fn checked_head_pin<'a>(
    filing: &'a PendingFiling,
    package: &str,
) -> Result<&'a str, String> {
    match filing.identity.gitea_head_sha.as_deref() {
        None => Err(format!(
            "maintenance-gitea filing for {package} carries no checked head pin: refusing to file unpinned"
        )),
        Some(pin) if crate::obs_gateway::is_commit_sha(pin) => Ok(pin),
        Some(pin) => Err(format!(
            "maintenance-gitea filing for {package} carries a malformed checked head pin {pin:?}: refusing to file unpinned"
        )),
    }
}

pub(crate) fn build_submit_payload(
    filing: &PendingFiling,
    own_home: Option<&str>,
) -> Result<SrPayload, String> {
    let Some(package) = filing.source_packages.first() else {
        return Err(format!(
            "submit filing for {} names no source package",
            filing.source_project
        ));
    };
    let mut cves: Vec<CveId> = Vec::new();
    for cve in &filing.cves {
        match CveId::parse(cve) {
            Ok(id) => cves.push(id),
            Err(_) => {
                return Err(format!(
                    "submit filing for {package} names an unparsable CVE {cve:?}: refusing to file without it"
                ));
            }
        }
    }
    // Cleanup is opted into explicitly, never inherited from
    // the payload default alone: the direct submit source is
    // the per-submission branch under the acting home project,
    // and a foreign source refuses (escalates) here instead of
    // filing a request whose acceptance deletes it, or filing
    // silently without cleanup and masking the wrong source.
    // Without a proven acting home the source identity is
    // unproven and the payload refuses outright, never
    // shape-only.
    let Some(own_home) = own_home else {
        return Err(format!(
            "cannot build the submit payload for {package}: no acting OBS identity \
             is proven (configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the \
             alias forms), so the branch source cannot be proven the acting user\'s own"
        ));
    };
    if let Some(refusal) = cleanup_source_refusal(&filing.source_project, Some(own_home)) {
        return Err(format!(
            "cannot build the submit payload for {package}: {refusal}"
        ));
    }
    // The checked revision pins the filing: the POST files
    // exactly the tree the gate stamped, and geectl refuses
    // when the source moved past it instead of pinning whatever
    // is current at POST time. No pin, no payload.
    let pin = checked_source_pin(filing, package, "submit")?;
    let payload = SrPayload::new(
        &filing.source_project,
        package,
        &filing.target_project,
        package,
        &filing.description,
        &filing.changes_entry,
        &cves,
    )
    .and_then(|payload| payload.with_source_rev(pin))
    .map_err(|err| format!("cannot build the submit payload for {package}: {err}"))?;
    payload
        .check_cleanup_scope()
        .map_err(|err| format!("cannot build the submit payload for {package}: {err}"))?;
    Ok(payload)
}

/// Re-judge a persisted `maintenance-obs` filing against the
/// full SLE proof chain, or `None` when every live link
/// proves and the filing matches it. The persisted fields
/// alone prove nothing: the entry must be a maintained Leap
/// entry (a Leap 15.6 or Factory entry naming an incident
/// escalates), the package must still route SLE-base with a
/// proven SLE 12/15 shape, the server-recorded
/// `OBS:UpdateProject` must exactly equal the derived update
/// sibling, exactly one maintained instance must stand on
/// that proven update project for the package, and the
/// filing's source pair and release project must match that
/// instance and update project, and — when a proven
/// maintenance target stands — the filing's recorded
/// `target_project` must equal it: a persisted target
/// disagreeing with the proven one escalates instead of
/// being silently ignored in favour of the payload target.
/// A read failure is an error: the caller defers
/// fail-closed. No proven source names a maintenance target
/// today (`proven_maintenance_target` is `None`), so a
/// filing that passes here still escalates there; the
/// comparison binds the seam-filling change, which cannot
/// land a target the persisted filing does not name.
pub(crate) fn judge_sle_filing(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    proven_maintenance_target: Option<&str>,
) -> Result<Option<String>, GeectlError> {
    if !matches!(entry.target.maintenance_route(), MaintenanceRoute::Gitea) {
        return Ok(Some(format!(
            "maintenance-obs filing for {} does not match entry target {}: no Leap release routes to an OBS incident and an end-of-life or Factory entry files no SLE incident; determination required",
            entry.package, entry.target
        )));
    }
    let kind = gateway.sle_membership_kind(&entry.target.obs_project(), &entry.package)?;
    let routing = sle_routing(&kind);
    let SleRouting::SleWorkflow { sle_project, .. } = &routing else {
        return Ok(Some(
            match routing.refusal_reason(&entry.target, &entry.package) {
                Some(reason) => reason,
                None => format!(
                    "maintenance-obs filing for {} on {}: the package is not SLE-base, so no SLE incident route stands; determination required",
                    entry.package, entry.target
                ),
            },
        ));
    };
    let (update_project, instance) =
        match judge_sle_incident_proofs(gateway, &routing, &entry.target, &entry.package) {
            Ok(proven) => proven,
            Err(SleProofFailure::Refused(reason)) => return Ok(Some(reason)),
            Err(SleProofFailure::Read(err)) => return Err(err),
        };
    if filing.target_releaseproject.as_deref() != Some(update_project.as_str()) {
        return Ok(Some(format!(
            "maintenance-obs filing for {} names target release project {:?} but the proven SLE update project is {update_project}; the named project does not override the proof; determination required",
            entry.package, filing.target_releaseproject
        )));
    }
    if filing.source_project != instance.target_project
        || filing.source_packages != [instance.target_package.clone()]
    {
        return Ok(Some(format!(
            "maintenance-obs filing for {} names source {}/{} but the one maintained instance on {update_project} targets {}/{}; determination required",
            entry.package,
            filing.source_project,
            filing.source_packages.join(","),
            instance.target_project,
            instance.target_package
        )));
    }
    if let Some(proven_target) = proven_maintenance_target
        && filing.target_project != proven_target
    {
        return Ok(Some(format!(
            "maintenance-obs filing for {} names target project {} but the proven maintenance target is {proven_target}; the named project does not override the proof; determination required",
            entry.package, filing.target_project
        )));
    }
    let _ = sle_project;
    Ok(None)
}

pub(crate) fn file_maintenance_obs(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    // Re-judge the full proof chain at filing time: a
    // persisted filing never files on its recorded fields
    // alone, and a membership or proof that moved since the
    // worker built it escalates or defers here. The proven
    // maintenance target is read once and judged against
    // the filing's recorded target project in the same pass.
    let proven_target = proven_maintenance_target();
    match judge_sle_filing(gateway, entry, filing, proven_target) {
        Ok(None) => {}
        Ok(Some(reason)) => return FileOutcome::Fatal { reason },
        Err(err) => {
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot judge the SLE incident proof chain for {} on {}: {err}; refusing to file unjudged",
                    entry.package, entry.target
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The final link: the incident target must come from a
    // proven source, and none exists today. The filing's
    // recorded target project is not proof — a persisted
    // Leap-era target or any other name escalates the same
    // way instead of filing to a guessed project.
    let Some(proven_target) = proven_target else {
        let sle_project = filing
            .target_releaseproject
            .as_deref()
            .and_then(|update| update.strip_suffix(":Update"))
            .map(|release| format!("{release}:GA"))
            .unwrap_or_default();
        return FileOutcome::Fatal {
            reason: sle_maintenance_target_unproven(
                &entry.package,
                &sle_project,
                filing.target_releaseproject.as_deref().unwrap_or_default(),
            ),
        };
    };
    let payload = match build_maintenance_payload(entry, filing, proven_target) {
        Ok(payload) => payload,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| {
        gateway
            .file_maintenance_update(&MaintenanceTarget::Obs(payload), dry_run)
            .map_err(FilingError::from_error)
    }) {
        Ok(Some(submitted)) => FileOutcome::Filed(submitted_id(&submitted)),
        Ok(None) => FileOutcome::Planned,
        Err(err) => {
            if dry_run.live() && is_filed_foreign_duplicate(&err.error().error) {
                // No exact lookup: adoption is refused whatever
                // stands ([`MAINTENANCE_UNADOPTABLE`]), so the
                // escalation is immediate with no id recorded,
                // like the Gitea arm — a login, search, or
                // truncation error must not defer it.
                return FileOutcome::FiledForeign {
                    reason: format!(
                        "maintenance incident filed for {} but a foreign duplicate stands next to it; {MAINTENANCE_UNADOPTABLE}: {}",
                        entry.package,
                        err.error().error
                    ),
                    filed_id: None,
                };
            }
            map_filing_error(
                err,
                &entry.package,
                "OBS",
                "filing the maintenance incident",
                "maintenance incident",
                is_open_maintenance_incident_duplicate,
            )
        }
    }
}

/// The proven maintenance target an SLE incident files to,
/// from a proven source — or `None` while none exists. No
/// geectl or server proof source names the SLE incident
/// target today, and no target is hardcoded or guessed in
/// its place: production escalates on the unproven target
/// (https://github.com/geckonia/freshcrab/issues/1168)
/// instead of filing. This is the one seam a future proven
/// source fills; the payload builder already takes the
/// target as explicit input, `judge_sle_filing` already
/// compares the persisted `target_project` against it, and
/// the daily SR cap already spends a slot for a
/// `maintenance-obs` filing (`Queue::sr_bound_filing`), so
/// filling the seam turns filing on inside those gates,
/// never around them.
pub(crate) fn proven_maintenance_target() -> Option<&'static str> {
    None
}

/// Build the incident payload from a filing and a proven
/// maintenance target, taken as explicit input: no target is
/// hardcoded or guessed here, and production passes none
/// while no proven source names one (see
/// [`file_maintenance_obs`]).
pub(crate) fn build_maintenance_payload(
    entry: &QueueEntry,
    filing: &PendingFiling,
    proven_maintenance_target: &str,
) -> Result<MaintenanceIncidentPayload, String> {
    let packages: Vec<&str> = filing.source_packages.iter().map(String::as_str).collect();
    // Cleanup deletes the branch package (and its project when it
    // was the last package) on acceptance; it is opted into
    // explicitly and applies only to a home branch, so a filing
    // naming a devel or shared source refuses here instead of
    // deleting it. The maintenance branch is the server-derived
    // instance target and may be another maintainer's home
    // branch, so no own-home check applies here, unlike the
    // direct submit source.
    if let Some(refusal) = cleanup_source_refusal(&filing.source_project, None) {
        return Err(format!(
            "cannot build the maintenance incident payload for {}: {refusal}",
            filing.source_project
        ));
    }
    // The release project is the proven SLE update project
    // the filing names, shape-judged here and proof-judged by
    // `judge_sle_filing` before filing: a filing naming a Leap
    // project or no release project refuses instead of filing
    // the incident against the named release.
    let release_project = maintenance_release_project(entry, filing)?;
    // Every package pins its checked revision, all-or-none:
    // the incident files the trees the gate stamped or refuses.
    let pins: Vec<(&str, &str)> = packages
        .iter()
        .map(|package| {
            checked_source_pin(filing, package, "maintenance").map(|pin| (*package, pin))
        })
        .collect::<Result<_, _>>()?;
    MaintenanceIncidentPayload::new(
        &filing.source_project,
        &packages,
        proven_maintenance_target,
        &filing.description,
    )
    .and_then(|payload| payload.with_cleanup())
    .and_then(|payload| payload.with_release_project(&release_project))
    .and_then(|payload| payload.with_source_revs(&pins))
    .map_err(|err| {
        format!(
            "cannot build the maintenance incident payload for {}: {err}",
            filing.source_project
        )
    })
}

pub(crate) fn file_maintenance_gitea(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let Some(owner) = &filing.gitea_owner else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no repo owner",
                entry.package
            ),
        };
    };
    let Some(repo) = &filing.gitea_repo else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no repo",
                entry.package
            ),
        };
    };
    let Some(head) = &filing.gitea_head else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no head branch",
                entry.package
            ),
        };
    };
    let Some(base) = &filing.gitea_base else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no base branch",
                entry.package
            ),
        };
    };
    let Some(title) = &filing.gitea_title else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no title",
                entry.package
            ),
        };
    };
    // The pool route: the stamp the worker bound must still open
    // (or update) a PR on this base; a moved stamp drops the filing
    // instead of opening a PR the gate no longer proves. Live
    // only: the filing itself is external, so dry-run never
    // reaches this bind (a shadow pool stamp would not prove a
    // live filing) and the filing reports Planned, not Stale.
    if dry_run.live() {
        if !record_pool_stamp_from_gate(queue, entry, base, dry_run) {
            return FileOutcome::Stale(format!(
                "the pool stamp no longer proves the maintenance PR on {base}"
            ));
        }
        let Some(input) = pool_gate_input(queue, entry, base, false) else {
            return FileOutcome::Stale(format!("no pool gate input on {base}"));
        };
        match pool_route(&input) {
            PoolRoute::Open | PoolRoute::Update => {}
            PoolRoute::NotReady {
                build_green,
                review_pass,
            } => {
                return FileOutcome::Stale(format!(
                    "pool gate not met on {base} (build_green={build_green}, review_pass={review_pass}, provenance={})",
                    input.provenance.label()
                ));
            }
            PoolRoute::Refused { reasons } => {
                return FileOutcome::Stale(format!(
                    "pool gate refused on {base} ({})",
                    reasons
                        .iter()
                        .map(crate::gates::PoolRefusal::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    let options = match PrCreateOptions::new(head, base, title) {
        Ok(options) => options,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: format!(
                    "cannot build the pull-request options for {}: {err}",
                    entry.package
                ),
            };
        }
    };
    // The checked head pins the pull request: geectl refuses
    // when the fork branch moved past it instead of opening
    // the PR on an unchecked tree. No pin, no filing.
    let pin = match checked_head_pin(filing, &entry.package) {
        Ok(pin) => pin,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    let mut options = match options.with_expected_head_sha(pin) {
        Ok(options) => options,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: format!(
                    "cannot pin the pull request for {} to the checked head: {err}",
                    entry.package
                ),
            };
        }
    };
    options.body = Some(filing.description.clone());
    let target = MaintenanceTarget::Gitea {
        owner: owner.clone(),
        repo: repo.clone(),
        options,
    };
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| {
        gateway
            .file_maintenance_update(&target, dry_run)
            .map_err(FilingError::from_error)
    }) {
        Ok(Some(submitted)) => FileOutcome::Filed(submitted_id(&submitted)),
        Ok(None) => FileOutcome::Planned,
        Err(err) => map_filing_error(
            err,
            &entry.package,
            "Gitea",
            "creating the maintenance pull request",
            "maintenance pull request",
            is_open_gitea_pr_duplicate,
        ),
    }
}

/// The filed id for the queue: the bare request number for an OBS
/// filing, the `gitea:owner/repo#number` handle for a pull request.
pub(crate) fn submitted_id(submitted: &Submitted) -> String {
    match &submitted.reference {
        PullRequestRef::Obs(id) => id.to_string(),
        PullRequestRef::Gitea { .. } => submitted.reference.to_string(),
    }
}

/// A filing error from a POST that was attempted: the only way to
/// obtain one is `post_once`, which runs the POST. A pre-POST failure
/// (a payload build, the filing-intent record) cannot produce one, so
/// `map_filing_error` can never read a pre-POST error as one that
/// reached the POST.
pub(crate) mod post_error {
    /// An error returned by a filing POST that was attempted.
    pub struct PostError<E>(E);

    impl<E> PostError<E> {
        /// The underlying error.
        pub fn error(&self) -> &E {
            &self.0
        }
    }

    /// Run one filing POST and wrap its error: the only way to obtain
    /// a `PostError`.
    pub fn post_once<T, E, F>(call: F) -> Result<T, PostError<E>>
    where
        F: FnOnce() -> Result<T, E>,
    {
        call().map_err(PostError)
    }
}

/// Map a filing error to the outcome: the one filing-error rule
/// the three filing arms read. It takes a `PostError`, which only
/// `post_once` can produce by running the POST, so the retryable it
/// returns always reached the POST. An auth error stops the whole run;
/// a filed-foreign-duplicate (the filing landed next to a foreign
/// open duplicate) and a filed-unchecked-head (the pull
/// request stands open on an unchecked tree) are FiledForeign,
/// never a retry — the arms
/// intercept it to record the exact filed id, so reaching the
/// map records none (the Gitea arm); a filed-unchecked-head
/// (the pull request stands open on an unchecked tree) is
/// FiledForeign, never a retry, recording no id; a duplicate (per
/// the arm's own matcher) is a duplicate; anything else is
/// retryable, carrying the validator refusal rule the filing error
/// named, if any. The per-arm duplicate matchers stay per-arm: the
/// submit 409, the incident AlreadyExists, and the Gitea 409 key on
/// different signals.
pub(crate) fn map_filing_error(
    err: post_error::PostError<FilingError>,
    package: &str,
    forge: &'static str,
    what: &str,
    duplicate_what: &str,
    duplicate_matcher: fn(&GeectlError) -> bool,
) -> FileOutcome {
    let err = err.error();
    if is_auth_error(&err.error) {
        return FileOutcome::AuthFailed {
            forge,
            unresolved: false,
        };
    }
    if is_filed_foreign_duplicate(&err.error) {
        // The arms intercept this before the map to reconcile
        // the exact filed id; reaching the map means no exact
        // lookup exists for the arm (Gitea), so no id records.
        let unwaived_suffix = match err.unwaived_foreign_duplicate_reason() {
            Some(reason) => format!("; {reason}"),
            None => String::new(),
        };
        return FileOutcome::FiledForeign {
            reason: format!(
                "{duplicate_what} filed for {package} but a foreign duplicate stands next to it: {}{unwaived_suffix}",
                err.error
            ),
            filed_id: None,
        };
    }
    if err.error.kind() == ErrorKind::FiledUncheckedHead {
        // The pinned filing created a pull request on a head
        // other than the checked commit and closing it failed:
        // it stands open on an unchecked tree, so this never
        // retries and never reads as filed — a human closes
        // it. The reason carries the geectl error, which names
        // the filed pull request; no id records, like the
        // Gitea filed-foreign arm.
        return FileOutcome::FiledForeign {
            reason: format!(
                "{duplicate_what} filed for {package} on an unchecked tree and stands open: {}",
                err.error
            ),
            filed_id: None,
        };
    }
    if duplicate_matcher(&err.error) {
        return FileOutcome::Duplicate {
            reason: format!("{duplicate_what} already open for {package}: {}", err.error),
        };
    }
    FileOutcome::Retryable {
        reason: format!("{what} for {package} failed: {}", err.error),
        validator_refusal_rule: err.validator_refusal_rule().map(str::to_string),
        reached_post: true,
        unresolved: post_failure_ambiguous(err),
    }
}

/// Whether a filing POST failure is ambiguous: the
/// request may have landed server-side before the failure
/// surfaced. A validator refusal proves nothing landed
/// whatever kind carries it; every other kind reads the
/// shared classification
/// (`crate::obs_gateway::ambiguous_filing_error_kind`), so
/// intent retention and the gateway's forced-unwaived
/// mapping cannot diverge on a new geectl kind.
pub(crate) fn post_failure_ambiguous(err: &FilingError) -> bool {
    if err.validator_refusal_rule().is_some() {
        return false;
    }
    crate::obs_gateway::ambiguous_filing_error_kind(err.error.kind())
}

/// The outcome of a failed branch-tree re-read, shared by the
/// stamp check and the post-parity pin bracket so both
/// revision checks handle the same failure the same way: an
/// auth failure names the forge the filing's tree was read
/// from (the Gitea arm's re-read ran against Gitea, so its
/// auth outcome names the Gitea token, not OBS); a missing
/// tree is stale, not retryable — the branch is gone
/// (deleted branch project or fork branch) and the worker
/// rebuilds it next cycle instead of deferring it hourly
/// forever; anything else defers pre-POST with the attempt
/// the lock take spent restored. Every arm releases the
/// filing lock first.
pub(crate) fn tree_reread_failure(
    queue: &mut Queue,
    entry: &QueueEntry,
    filing: &PendingFiling,
    err: GeectlError,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let _ = queue.unlock_entry_for_target(&entry.target, &entry.package, &entry.instance, dry_run);
    if is_auth_error(&err) {
        let forge = if filing.kind.as_str() == "maintenance-gitea" {
            "Gitea"
        } else {
            "OBS"
        };
        return FileOutcome::AuthFailed {
            forge,
            unresolved: false,
        };
    }
    if err.kind() == ErrorKind::NotFound {
        return FileOutcome::Stale(format!("the branch tree is gone: {err}"));
    }
    restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
    FileOutcome::Retryable {
        reason: format!(
            "cannot re-read the branch tree for {}: {err}",
            entry.package
        ),
        validator_refusal_rule: None,
        reached_post: false,
        unresolved: false,
    }
}

/// Give back the attempt the lock take spent, when the filing
/// failed before anything was attempted: the one pre-failure
/// restore the filing arms read. The record (and the open-SR
/// check) runs before the POST, so a failure there attempted
/// nothing.
pub(crate) fn restore_attempt_on_pre_failure(
    queue: &mut Queue,
    entry: &QueueEntry,
    lock_fresh: bool,
    dry_run: &DryRun,
) {
    if lock_fresh {
        let _ = queue.unspend_attempt_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            dry_run,
        );
    }
}

/// An authentication failure stops the whole run: every further
/// filing would fail the same way, and the token needs a human.
pub(crate) fn is_auth_error(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AuthFailed
}

/// geectl's filed-foreign-duplicate: the filing landed, but a
/// foreign open duplicate stands next to it for the same hop.
/// The kind alone is the signal — the filing already happened,
/// so this never retries and never reads as a failure.
pub(crate) fn is_filed_foreign_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::FiledForeignDuplicate
}

/// A 409 from the submit create is the open-SR dedup refusal: the
/// server already holds a submit for this package. The kind alone
/// is not enough — a 409 whose message says nothing about an
/// existing request is a retryable failure, not a duplicate.
/// The wording anchor reads the error's context, not its Display:
/// Display always carries the kind message ("the resource already
/// exists"), so matching on it would call every AlreadyExists a
/// duplicate.
pub(crate) fn is_open_submit_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists && err.context.contains("already exists")
}

/// The filing-time foreign-open refusal from geectl's
/// `SrFiling::file_forward` guard: a foreign forward opened
/// between the evaluation and the POST. It arrives as
/// AlreadyExists with the guard's wording ("already exists for
/// the same hop"). The wording anchor reads the error's context,
/// not its Display: Display always carries the kind message, so the
/// anchor is what separates it from a submit duplicate, which shares
/// the kind. Any other kind, or an AlreadyExists without the guard
/// wording, is not this refusal.
pub(crate) fn is_foreign_open_forward(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists
        && err.context.contains("already exists for the same hop")
}

/// The maintenance-incident dedup refusal arrives as
/// AlreadyExists with the incident guard's wording ("an open
/// maintenance_incident request already targets ...; not filing
/// a duplicate"). The kind alone is not enough: the OBS arm
/// passes every error from the whole `file_maintenance_update`
/// call here, so a generic 409 with no evidence of an open
/// incident would otherwise read as an existing incident and
/// escalate instead of retrying. The wording anchor reads the
/// error's context, where the guard wording lives.
pub(crate) fn is_open_maintenance_incident_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists
        && err
            .context
            .contains("an open maintenance_incident request already targets")
}

/// A 409 from the Gitea pull-request create is the open-PR dedup
/// refusal: a pull request already exists for the head branch.
/// The wording anchor reads the error's context, not its Display:
/// Display always carries the kind message ("the resource already
/// exists"), so matching on it would call every AlreadyExists a
/// Gitea duplicate.
pub(crate) fn is_open_gitea_pr_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists && err.context.contains("already exists")
}

// --- Forward evaluation ---

/// The review-record fields the forward evaluation needs, copied
/// out before the evaluation mutates the queue.
pub(crate) struct ForwardCandidate {
    pub(crate) instance: String,
    pub(crate) reference: String,
    pub(crate) package: String,
    pub(crate) factory_package: String,
    pub(crate) mapping: MappingCheck,
    pub(crate) devel_project: String,
    pub(crate) binding_head: Option<String>,
    pub(crate) fingerprint: String,
    pub(crate) hold: bool,
    pub(crate) approver: Option<String>,
    pub(crate) review_id: Option<String>,
    pub(crate) snapshot: Option<String>,
    pub(crate) head: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingCheck {
    Unconfirmed,
    Confirmed,
    WrongDevel,
}

pub(crate) enum ForwardMapping {
    WrongDevel,
    Resolved,
    Ambiguous,
    Unresolved,
}

impl ForwardCandidate {
    // Scope may veto a destination, never choose one or hide ambiguity.
    pub(crate) fn resolve_destination(
        &mut self,
        queue: &Queue,
        reviews: &ReviewIndex,
        gateway: &dyn ObsGateway,
    ) -> Result<ForwardMapping, GeectlError> {
        let names = gateway.factory_packages_for_devel(&self.devel_project, &self.package)?;
        if names.len() > 1 {
            return Ok(ForwardMapping::Ambiguous);
        }
        let alias = names.first().filter(|name| **name != self.package);
        let primary = match gateway.devel_project(FACTORY_PROJECT, &self.package) {
            Err(err) if err.kind() == ErrorKind::NotFound && alias.is_some() => None,
            result => result?,
        };
        if let Some(name) = alias {
            if primary.is_some() && self.matches_devel(&self.package, primary.as_ref()) {
                return Ok(ForwardMapping::Ambiguous);
            }
            let mapping = gateway.devel_project(FACTORY_PROJECT, name)?;
            if !self.matches_devel(name, mapping.as_ref()) {
                return Ok(ForwardMapping::Unresolved);
            }
            self.factory_package.clone_from(name);
            self.mapping = MappingCheck::Confirmed;
        } else {
            let previously_renamed = reviews
                .get(queue, &self.instance, &self.reference)
                .is_some_and(|r| {
                    r.testing_factory_package
                        .iter()
                        .chain(&r.forward_factory_package)
                        .any(|name| name != &self.package)
                });
            if !self.matches_devel(&self.package, primary.as_ref()) {
                if !names.is_empty() || previously_renamed {
                    return Ok(ForwardMapping::Unresolved);
                }
                self.mapping = MappingCheck::WrongDevel;
                return Ok(ForwardMapping::WrongDevel);
            }
            if primary.is_none() && (!names.is_empty() || previously_renamed) {
                return Ok(ForwardMapping::Unresolved);
            }
            if primary.is_some() {
                self.mapping = MappingCheck::Confirmed;
            }
        }
        Ok(ForwardMapping::Resolved)
    }

    pub(crate) fn matches_devel(&self, factory: &str, mapping: Option<&(String, String)>) -> bool {
        match mapping {
            Some((project, package)) => project == &self.devel_project && package == &self.package,
            None => self.mapping == MappingCheck::Unconfirmed && factory == self.package,
        }
    }
}

/// The outcome of evaluating one forward candidate.
pub(crate) enum ForwardOutcome {
    /// The forward was filed, with the filed SR id.
    Filed(String),
    /// Dry-run: the forward was planned, nothing was filed.
    Planned,
    /// Evaluated, nothing to file or ask this cycle (waited, held,
    /// or nothing).
    Done,
    /// The verdict asks a human: the record was escalated, with the
    /// escalation reason.
    Asked(String),
    /// The filing could not be built or the server already holds
    /// the request: the record was escalated, with the reason.
    /// Counts as skipped for the filed tally — nothing was filed.
    Escalated(String),
    /// Skipped, with the reason: the read or filing failed and the
    /// candidate waits out its retry.
    Skipped(String),
    /// The daily SR cap is reached: no retry is set — the next
    /// cycle retries once the cap resets. A separate variant from
    /// `Skipped`, so cap exhaustion reads apart from hour
    /// deferrals in the counts instead of hiding inside them.
    CapStopped(String),
    /// Authentication failed: stop the forward evaluations.
    AuthFailed,
}

/// True when the record's waits let its forward be evaluated now:
/// no wait, or a parseable wait already past. A self-filed record
/// cools down for a day before its forward is evaluated again, and a
/// deferred record waits out its retry — and an unreadable wait holds
/// the forward back (see `still_waiting`). The unreadable case warns
/// loudly, naming the record, the field, and the value — and the
/// remedy where the record names a package to clear; a record with
/// no package binding has no clear-backoff invocation, and the
/// warning says so. The forward stays stuck until an operator clears
/// the corrupt wait.
pub(crate) fn forward_waits_ready(record: &ReviewRecord, now: u64) -> bool {
    let mut ready = true;
    for (field, value) in [
        ("cooldown_until", record.cooldown_until.as_deref()),
        (
            "submitter_retry_after",
            record.submitter_retry_after.as_deref(),
        ),
    ] {
        if crate::queue::unreadable_wait(value) {
            crate::review_queue::warn_unreadable_wait(record, field, value);
            ready = false;
        }
    }
    ready
        && !crate::queue::still_waiting(record.cooldown_until.as_deref(), now)
        && !crate::queue::still_waiting(record.submitter_retry_after.as_deref(), now)
}

/// The forward candidates for one instance: the own-change
/// review records on the instance whose forward the submitter
/// evaluates this cycle — open, triaged or actioned, out of
/// cooldown and out of retry. Shared by the forward evaluation
/// and the direct filings' stranded re-check: both judge the same
/// candidates from the same live state.
/// The instances with forward candidates this cycle, in
/// first-seen review order: the forward evaluation judges every
/// instance's candidates, each through its own gateway, instead
/// of only the filing instance's.
pub(crate) fn forward_candidate_instances(
    queue: &Queue,
    now: u64,
    config_embargoed: &std::collections::BTreeSet<&str>,
) -> Vec<String> {
    let mut instances = Vec::new();
    for record in queue.reviews() {
        if !instances.contains(&record.instance)
            && !forward_candidates(queue, &record.instance, now, config_embargoed).is_empty()
        {
            instances.push(record.instance.clone());
        }
    }
    instances
}

// Scope previews include deferred forwards even while their retry clocks run.
pub(crate) fn forward_source(record: &ReviewRecord) -> Option<(&str, &str)> {
    if !matches!(record.status.as_str(), "open" | "triaged" | "actioned") {
        return None;
    }
    forward_source_any_status(record)
}

/// The forward source regardless of record status: an escalated
/// record can clear its escalation on refresh and a terminal
/// one can reopen, so scope preview must surface both before
/// they become forward-eligible again.
pub(crate) fn forward_source_any_status(record: &ReviewRecord) -> Option<(&str, &str)> {
    if record.backend != "obs" || record.verdict_role != "own-change" {
        return None;
    }
    split_repository(ForgeKind::Obs, &record.binding.as_ref()?.target_repository)
}

pub(crate) fn forward_candidates(
    queue: &Queue,
    instance: &str,
    now: u64,
    config_embargoed: &std::collections::BTreeSet<&str>,
) -> Vec<ForwardCandidate> {
    queue
        .reviews()
        .iter()
        .filter(|record| record.instance == instance)
        // A package with an embargoed entry — or an embargoed
        // config marking with no held entry landed yet —
        // never forwards to Factory: the forward is a public
        // filing and could carry the embargoed fix or its
        // changelog text.
        .filter(|record| {
            forward_source(record).is_none_or(|(_, package)| {
                !config_embargoed.contains(package)
                    && !queue
                        .entries()
                        .iter()
                        .any(|entry| entry.embargoed && entry.package == package)
            })
        })
        .filter_map(|record| {
            let (devel_project, devel_package) = forward_source(record)?;
            if !forward_waits_ready(record, now) {
                return None;
            }
            let binding = record.binding.as_ref()?;
            Some(ForwardCandidate {
                instance: record.instance.clone(),
                reference: record.reference.clone(),
                package: devel_package.to_string(),
                factory_package: devel_package.to_string(),
                mapping: MappingCheck::Unconfirmed,
                devel_project: devel_project.to_string(),
                binding_head: binding.source_commit.clone(),
                fingerprint: record.forward_fingerprint(),
                hold: record.hold,
                approver: record.approval_approver.clone(),
                review_id: record.approval_review_id.clone(),
                snapshot: record.approval_snapshot.clone(),
                head: record.approval_head.clone(),
            })
        })
        .collect()
}

/// The live forward decision for one candidate, from fresh OBS
/// reads, plus the record's original request for filing: `Ok(Some)`
/// when the state decides, `Ok(None)` when it is genuinely
/// undecidable, `Err` when a read failed. Shared by the forward
/// evaluation and the direct filings' stranded re-check: both judge
/// the same live state, and neither stamps a verdict over an
/// undecidable state or a failed read — the caller defers the
/// candidate and the recorded verdict stands.
pub(crate) fn decide_forward_live(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<(ForwardDecision, String, Request, String)>, GeectlError> {
    let Some(read) = build_forward_input(gateway, candidate, acting_login, downgrade_overrides)?
    else {
        return Ok(None);
    };
    let proof = ForwardProof {
        approver: candidate.approver.clone(),
        review_id: candidate.review_id.clone(),
        snapshot: candidate.snapshot.clone(),
        head: candidate.head.clone(),
    };
    let decision = evaluate_forward(
        &read.input,
        &proof,
        &candidate.fingerprint,
        &candidate.binding_head.clone().unwrap_or_default(),
        acting_login,
    );
    let reason = forward_reason(&read.input);
    Ok(Some((
        decision,
        reason,
        read.original,
        read.factory_package,
    )))
}

/// The pre-filing build judgement for one pending direct
/// filing: it may file, it defers hourly, or it escalates.
/// Deferral is for evidence that can settle or change — a
/// build in flight, a regression or undetermined cell a
/// determination may resolve, a transient read. Escalation
/// is for a deterministic gap no retry heals: a maintenance
/// candidate whose specified-repository definition drifted
/// or was never there, a filing naming no candidate project
/// or no release baseline, an unknown filing kind.
pub(crate) enum CandidateParity {
    Pass,
    Defer(String),
    Escalate(String),
}

/// The release project a maintenance filing's specified
/// repository and baseline derive from, or the escalation
/// reason when none is proven. On the Gitea arm the entry
/// target decides it — the Leap project itself — never the
/// filing: a named `target_releaseproject` that differs from
/// the entry-derived project escalates instead of driving
/// the definition re-verification and the 1:1 baseline from
/// a self-consistent wrong baseline. On the SLE incident arm
/// the filing must name a proven-shape SLE 12/15 update
/// project (the full recorded-proof chain is re-judged by
/// [`judge_sle_filing`] before filing); a Leap project, an
/// unproven shape, or no name escalates. A kind that does
/// not match the entry target's route and an unknown kind
/// escalate the same way, instead of judging cells against a
/// guessed baseline.
pub(crate) fn maintenance_release_project(
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<String, String> {
    let expected = match entry.target.maintenance_route() {
        MaintenanceRoute::Gitea => entry.target.obs_project(),
        MaintenanceRoute::NotMaintained => {
            return Err(format!(
                "candidate build parity escalates filing for {}: {} filing entry target {} names no maintenance baseline project; determination required",
                entry.package, filing.kind, entry.target
            ));
        }
    };
    match filing.kind.as_str() {
        "maintenance-obs" => match filing
            .target_releaseproject
            .as_deref()
            .filter(|project| is_sle_update_project(project))
        {
            Some(named) => Ok(named.to_string()),
            None => Err(format!(
                "candidate build parity escalates filing for {}: maintenance-obs filing names target release project {:?}, not a proven-shape SLE 12/15 update project; determination required",
                entry.package, filing.target_releaseproject
            )),
        },
        "maintenance-gitea" => match filing
            .target_releaseproject
            .as_deref()
            .filter(|project| !project.is_empty())
        {
            Some(named) if named != expected => Err(format!(
                "candidate build parity escalates filing for {}: filing names target release project {named} but entry target {} derives {expected}; the named project does not override the entry baseline; determination required",
                entry.package, entry.target
            )),
            _ => Ok(expected),
        },
        other => Err(format!(
            "candidate build parity escalates filing for {}: unknown pending filing kind {other:?}; determination required",
            entry.package
        )),
    }
}

/// The pre-filing build judgement for a pending direct
/// filing: [`CandidateParity::Pass`] when it may file,
/// `Defer` when it must wait, `Escalate` on a deterministic
/// gap, `Err` when a matrix or definition cannot be read
/// (auth stops the run; a candidate read failure defers
/// through the caller). The filing kind decides the
/// validation context at the shared layer
/// ([`ValidationContext::for_filing_kind`]):
///
/// * `submit` (devel): parity per cell over the judged
///   subset, multibuild flavors included. The candidate is
///   the filing's source project package, the baseline the
///   target project package of the same name. NoAnswer and an
///   unread baseline never file: a candidate with no in-scope
///   cells, or a baseline matrix that cannot be read (auth
///   aside), defers undetermined — the exact-tree gate stamp
///   proves the tree, never that the candidate builds where
///   the previous version did. No repository definition is re-verified
///   here: a devel branch project carries no specified
///   repository contract — its judged repositories are
///   copied shapes with legitimate path variants, and the
///   devel model is the parity subset over the gate stamp,
///   not an exact-definition 1:1 comparison.
/// * Every maintenance kind, `maintenance-obs`,
///   `maintenance-gitea` and unknown kinds included: 100% 1:1
///   old/new across every arch, cell
///   and multibuild flavor of the specified repository, exact
///   same settled build status, zero regression — no subset
///   sampling, and equality of unsettled cells is no
///   evidence. Every source package judges; no source package
///   at all escalates. The release project names the
///   specified repository (the project name with `:` folded
///   to `_`, [`specified_repository`]) and the baseline
///   project; the candidate is the branch package carrying
///   the repository suffix in the specified repository, the
///   baseline the release project's plain package building
///   in that project's `standard` repository — the two
///   exact shapes are one maintenance cell at the shared
///   scope layer, and an alias spelling on either side earns
///   no credit: its definition was never verified.
///   Before any cell judges, the candidate project's
///   specified-repository definition is re-verified at
///   filing time against the release project's `standard`
///   ([`verify_specified_repository`], every definition
///   field): the worker verified it when the run finished,
///   but a definition drifted since — path repointed, arch
///   set changed, a download or release target added — with
///   already-settled equal cells is wrong-baseline evidence,
///   and a legacy pending filing whose candidate never got
///   the repository (or carries only `standard`) has no
///   specified-repository evidence at all. Both escalate
///   naming the gap instead of filing or deferring
///   undetermined hourly forever. Auth reading the
///   definition stops the run; a transient read defers. A
///   filing naming no candidate source project, and a
///   maintenance filing naming no release baseline, escalate
///   the same way. The exact-tree gate stamp alone never
///   files a maintenance update.
pub(crate) fn candidate_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<CandidateParity, GeectlError> {
    match ValidationContext::for_filing_kind(&filing.kind) {
        ValidationContext::Devel => {
            if filing.source_packages.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: devel parity undetermined: no source package names candidate build evidence; determination required",
                    entry.package
                )));
            }
            for package in &filing.source_packages {
                if let Some(reason) = candidate_package_parity(gateway, entry, filing, package)? {
                    return Ok(CandidateParity::Defer(reason));
                }
            }
            Ok(CandidateParity::Pass)
        }
        ValidationContext::Maintenance => {
            if filing.source_packages.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: maintenance 1:1 undetermined: no source package names candidate build evidence; determination required",
                    entry.package
                )));
            }
            let release_project = match maintenance_release_project(entry, filing) {
                Ok(project) => project,
                Err(reason) => return Ok(CandidateParity::Escalate(reason)),
            };
            if filing.source_project.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: maintenance 1:1 undetermined: missing candidate build evidence: the filing names no candidate source project, so no specified repository {} can be verified; determination required",
                    entry.package,
                    specified_repository(&release_project)
                )));
            }
            // Re-verify the definition at filing time, before
            // the cells: settled equal cells under a drifted
            // or missing definition are not 1:1 evidence.
            match verify_specified_repository(gateway, &filing.source_project, &release_project) {
                Ok(()) => {}
                Err(err) if is_auth_error(&err) => return Err(err),
                Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::NotFound) => {
                    return Ok(CandidateParity::Escalate(format!(
                        "candidate build parity escalates filing for {}: specified-repository definition verification failed at filing time: {err}",
                        entry.package
                    )));
                }
                Err(err) => {
                    return Ok(CandidateParity::Defer(format!(
                        "candidate build parity defers filing for {}: specified-repository definition could not be read ({err}); determination required",
                        entry.package
                    )));
                }
            }
            for package in &filing.source_packages {
                if let Some(reason) =
                    maintenance_package_parity(gateway, entry, filing, package, &release_project)?
                {
                    return Ok(CandidateParity::Defer(reason));
                }
            }
            Ok(CandidateParity::Pass)
        }
    }
}

/// One source package's devel parity judgement; see
/// [`candidate_parity`] for the two validation contexts.
pub(crate) fn candidate_package_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    package: &str,
) -> Result<Option<String>, GeectlError> {
    let candidate = BuildMatrix::new(
        filing.source_project.clone(),
        gateway.build_results(&filing.source_project, package)?,
    );
    // The baseline reads like the maintenance leg: auth stops
    // the run, any other read failure is undetermined, never a
    // pass on the candidate alone.
    let baseline = match gateway.build_results(&filing.target_project, package) {
        Ok(results) => BuildMatrix::new(filing.target_project.clone(), results),
        Err(err) if is_auth_error(&err) => return Err(err),
        Err(err) => {
            return Ok(Some(format!(
                "candidate build parity defers filing for {}: devel parity undetermined for {package}: baseline build evidence could not be read ({err}); determination required",
                entry.package
            )));
        }
    };
    let (verdict, reason) = judge_build_parity(
        &candidate,
        Some(&baseline),
        package,
        entry.wait.as_ref(),
        now_unix(),
    );
    Ok(match verdict {
        BuildWaitVerdict::Green => None,
        // NoAnswer never files: no judged candidate cell is no
        // build evidence, whatever the gate stamp proved.
        _ => Some(format!(
            "candidate build parity defers filing for {}: {reason}",
            entry.package
        )),
    })
}

/// One source package's maintenance 1:1 judgement; see
/// [`candidate_parity`] for the baseline derivation, the
/// filing-time definition re-verification that runs before
/// this, and the missing-evidence escalations.
pub(crate) fn maintenance_package_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    package: &str,
    release_project: &str,
) -> Result<Option<String>, GeectlError> {
    let repository = specified_repository(release_project);
    let baseline_package = package
        .strip_suffix(&format!(".{repository}"))
        .or_else(|| {
            entry
                .target
                .leap_version()
                .and_then(|version| package.strip_suffix(&format!(".{version}")))
        })
        .unwrap_or(package)
        .to_string();
    // The baseline reads first: auth stops the run, any other
    // read failure is undetermined, never a pass.
    let baseline = match gateway.build_results(release_project, &baseline_package) {
        Ok(results) => BuildMatrix::new(release_project.to_string(), results),
        Err(err) if is_auth_error(&err) => return Err(err),
        Err(err) => {
            return Ok(Some(format!(
                "candidate build parity defers filing for {}: maintenance 1:1 undetermined for {package}: baseline build evidence could not be read ({err}); determination required",
                entry.package
            )));
        }
    };
    let candidate = BuildMatrix::new(
        filing.source_project.clone(),
        gateway.build_results(&filing.source_project, package)?,
    );
    let (verdict, reason) = judge_maintenance(
        &candidate,
        Some(&baseline),
        package,
        &baseline_package,
        Some(&repository),
    );
    Ok(match verdict {
        BuildWaitVerdict::Green => None,
        _ => Some(format!(
            "candidate build parity defers filing for {}: {reason}",
            entry.package
        )),
    })
}

/// The stranded/landed re-check for a pending direct filing:
/// `Ok(Some(reason))` when the filing must not be filed this
/// cycle, `Ok(None)` when both legs pass, `Err` when a leg cannot
/// be read. The landed leg reads the devel version live: devel
/// already at the entry's upstream version means the update
/// already landed. The stranded leg re-evaluates the forward
/// candidates for the entry's package live: a DUE forward strands
/// the direct filing for the forward to file instead. Candidates
/// match by the entry's package or its devel package, like the
/// gate's target match — a renamed devel package strands under
/// its own name. `gateway` is the entry's resolved view (the
/// caller resolves it before the lock take), so both legs read
/// through that view and the stranded leg's login is the view's
/// own: a view with no proven login cannot judge the leg, so
/// the filing defers instead of filing under an unproven
/// identity or judging under another instance's. Without an
/// instance on the entry or a filing instance to fall back to,
/// no forward is evaluated, so the stranded leg abstains and
/// only the landed leg judges.
pub(crate) fn stranded_or_landed(
    queue: &Queue,
    gateway: &dyn ObsGateway,
    downgrade_overrides: &[DowngradeOverride],
    entry: &QueueEntry,
    filing_instance: Option<&str>,
    config_embargoed: &std::collections::BTreeSet<&str>,
) -> Result<Option<String>, GeectlError> {
    // Landed: devel already at or past the entry's upstream
    // version (EVR >=, the shared landed predicate). A 404 is
    // a fact (the package is not in devel yet), never an
    // error — like the gate's landed leg.
    match gateway.devel_version(&entry.package) {
        Ok(version) => {
            if let Some(version) = version.as_deref()
                && landed_at_or_past(version, &entry.upstream_version)
            {
                return Ok(Some(format!(
                    "devel is already at {version} for {} (candidate {})",
                    entry.package, entry.upstream_version
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // The stranded leg judges the entry's own instance's
    // candidates: an unlabeled entry falls back to the filing
    // instance, and with neither the leg abstains.
    let instance = if entry.instance.is_empty() {
        filing_instance
    } else {
        Some(entry.instance.as_str())
    };
    let Some(instance) = instance else {
        return Ok(None);
    };
    let acting_login = require_acting_login(gateway, "the stranded-forward leg")?;
    let now = now_unix();
    let candidates = forward_candidates(queue, instance, now, config_embargoed);
    if candidates.is_empty() {
        return Ok(None);
    }
    // The stranded leg reads the entry's devel project on
    // openSUSE:Factory: a view for another instance has no
    // Factory target, so its devel lookup would error and the
    // direct filing would defer forever. Only the landed leg
    // above judges there; the stranded leg abstains.
    if !forward_target_supported(gateway, &entry.instance) {
        return Ok(None);
    }
    // An explicit devel mapping supersedes a same-named candidate.
    let devel = gateway.devel_project(FACTORY_PROJECT, &entry.package)?;
    let reviews = ReviewIndex::prepare(queue);
    for mut candidate in candidates {
        if !candidate.matches_devel(&entry.package, devel.as_ref()) {
            continue;
        }
        if !matches!(
            candidate.resolve_destination(queue, &reviews, gateway)?,
            ForwardMapping::Resolved
        ) || candidate.factory_package != entry.package
        {
            continue;
        }
        // Undecidable this cycle: the forward evaluation defers
        // it and re-evaluates next cycle; the direct filing is not
        // held on a state nobody can judge.
        if let Some((decision, _, _, _)) =
            decide_forward_live(gateway, &candidate, &acting_login, downgrade_overrides)?
            && decision.verdict == ForwardVerdict::Due
        {
            return Ok(Some(format!("a forward for {} is due", entry.package)));
        }
    }
    Ok(None)
}

/// Whether this instance can be forwarded at all: a forward
/// files to openSUSE:Factory, which exists only on the
/// openSUSE instance. The resolved URL decides, never the
/// alias — two instances can share an alias on different
/// URLs. An unresolvable instance keeps the existing
/// escalate path instead of being silently dropped, so a
/// resolve failure answers supported here.
pub(crate) fn forward_target_supported(gateway: &dyn ObsGateway, instance: &str) -> bool {
    match gateway.resolve_instance(instance) {
        Ok(resolved) => {
            geectl::auth::same_api_url(&resolved.url, geectl::obs::OBS_API_BASE).unwrap_or(false)
        }
        Err(_) => true,
    }
}

/// Whether the testing hold releases this forward on the
/// package's graduation: the forward half of the direct
/// leg's graduation exemption — a graduated package files live
/// in a testing run — with the same declined-tree carve-out: a
/// decline recorded for this forward holds it even for a
/// graduated package. The entry is found through the record's
/// forward package; a package with no queue entry has no
/// graduation to consult, so the hold applies.
pub(crate) fn forward_released_by_graduation(
    queue: &Queue,
    entries: &EntryIndex,
    record: &ReviewRecord,
    filing_instance: Option<&str>,
) -> bool {
    if record.testing_mapping_hold {
        return false;
    }
    let Some(package) = record.forward_package() else {
        return false;
    };
    // The graduation belongs to the record's own instance: a
    // bare-package lookup would release a tagged forward on
    // another instance's graduation. An untagged record belongs
    // to the filing instance, so it falls back to the unlabeled
    // entry only when the record's instance IS the filing
    // instance — the same entry the filing instance's own work
    // carries. A record labeled anything else never falls back:
    // another instance's graduation must not release it. With
    // no filing instance known, `default` is the fallback, as
    // before: the literal was the filing instance then.
    // Forwards file to Factory, so the graduation consulted is
    // the Factory entry's; a Leap entry for the same package
    // never releases a forward.
    let entry = entries
        .get(
            queue,
            &crate::target::Target::Factory,
            package,
            &record.instance,
        )
        .or_else(|| {
            if record.instance == filing_instance.unwrap_or("default") {
                entries.get(queue, &crate::target::Target::Factory, package, "")
            } else {
                None
            }
        });
    let Some(entry) = entry else {
        return false;
    };
    graduation_releases(entry.testing_graduated, record.testing_review_declined())
}

pub(crate) fn all_forward_candidates(
    queue: &Queue,
    config_embargoed: &std::collections::BTreeSet<&str>,
) -> Vec<ForwardCandidate> {
    let now = now_unix();
    forward_candidate_instances(queue, now, config_embargoed)
        .into_iter()
        .flat_map(|instance| forward_candidates(queue, &instance, now, config_embargoed))
        .collect()
}

/// The membership facts `hold_unresolved_forward` reads,
/// prepared once per run, so the per-candidate check is O(1)
/// and never scans the membership or the configured list.
/// Each fact is about a bare name — non-empty, no slash —
/// because the bound package a forward resolves through is a
/// bare package name: an empty or slash-containing name is
/// never eligible, the same shape `repository_in_scope`
/// refuses for a bound package.
pub(crate) struct ForwardMembershipFacts {
    /// Some member name is bare and unexcluded.
    pub(crate) has_bare_unexcluded_member: bool,
    /// Some configured package is both a member and bare and
    /// unexcluded, so the package list names it.
    pub(crate) has_bare_unexcluded_member_package: bool,
    /// Some configured package is bare and unexcluded, so the
    /// package list names it.
    pub(crate) has_bare_unexcluded_configured_package: bool,
}

impl ForwardMembershipFacts {
    pub(crate) fn prepare(
        config: &Config,
        scope: &crate::config::PreparedWatchScope,
        membership: Option<&std::collections::BTreeSet<String>>,
    ) -> Self {
        let bare_unexcluded =
            |name: &str| !name.is_empty() && !name.contains('/') && !scope.excludes_name(name);
        Self {
            has_bare_unexcluded_member: membership
                .is_some_and(|names| names.iter().any(|name| bare_unexcluded(name))),
            has_bare_unexcluded_member_package: membership.is_some_and(|names| {
                config
                    .packages
                    .iter()
                    .any(|name| names.contains(name) && bare_unexcluded(name))
            }),
            has_bare_unexcluded_configured_package: config
                .packages
                .iter()
                .any(|name| bare_unexcluded(name)),
        }
    }
}

/// Whether any name an unresolved forward could resolve to
/// is eligible. Judged independently of whether a testing
/// hold is written beside it, so a Live -> Testing flip
/// landing during mapping still records the eligibility
/// decision the exit sweep reads.
pub(crate) fn unresolved_forward_eligible_any(
    scope: &crate::config::PreparedWatchScope,
    facts: &ForwardMembershipFacts,
    target: &str,
    membership: Option<&std::collections::BTreeSet<String>>,
) -> bool {
    // A name is eligible when the prepared scope admits the
    // target with it as the bound package
    // (`repository_in_scope(target, Some(name))`): the target
    // names an unexcluded package, the name is bare and
    // unexcluded, and the package list is empty, names the
    // target, or names the name. Decided from the prepared
    // facts: a bare configured package is named by the list
    // itself, so with no membership a bare unexcluded
    // configured package is eligible whatever the list names
    // besides; with a membership, a list that is empty or
    // names the target admits any bare unexcluded member,
    // and any other list admits only a member it names.
    scope.repository_target_admissible(target)
        && match membership {
            None => {
                scope.packages_empty()
                    || scope.packages_contain(target)
                    || facts.has_bare_unexcluded_configured_package
            }
            Some(_) if scope.packages_empty() || scope.packages_contain(target) => {
                facts.has_bare_unexcluded_member
            }
            Some(_) => facts.has_bare_unexcluded_member_package,
        }
}

pub(crate) fn hold_unresolved_forward(
    record: &mut ReviewRecord,
    scope: &crate::config::PreparedWatchScope,
    facts: &ForwardMembershipFacts,
    target: &str,
    membership: Option<&std::collections::BTreeSet<String>>,
) {
    if unresolved_forward_eligible_any(scope, facts, target, membership) {
        record.testing_mapping_hold = true;
    }
}

/// The one testing-hold partition for forward candidates,
/// shared by an initial testing run and a Live -> Testing
/// flip between candidates: bind every candidate's resolved
/// destination, decide the graduation release from the
/// pre-hold state, record the hold (or its refusal) on the
/// rest, and commit destination and hold in one save.
/// Returns the graduation-released candidates, which keep
/// evaluating under testing; a graduated forward never takes
/// the sticky flag or a held report graduation releases.
///
/// The destination binding is part of the partition, never a
/// caller pre-step: an alias forward held without it keeps
/// no or a stale `testing_factory_package`, and the approval
/// for the resolved destination neither answers nor releases
/// it. A refused hold is not counted held:
/// `record_testing_held` refuses a record with no forward
/// fingerprint — the hold would be unreleasable, no decision
/// could approve it — so the candidate is escalated, naming
/// the missing fingerprint, and the refusal is recorded on
/// the record so the forward stays withheld instead of
/// filing unreviewed on the next live run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn partition_testing_forwards(
    queue: &mut Queue,
    reviews: &mut ReviewIndex,
    entries: &EntryIndex,
    candidates: Vec<ForwardCandidate>,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    report: &mut SubmitterReport,
) -> Result<Vec<ForwardCandidate>, GeectlError> {
    for candidate in &candidates {
        if let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference) {
            record.bind_testing_destination(&candidate.factory_package);
        }
    }
    // Graduation releases the hold, like the direct leg: a
    // graduated package files live in a testing run, unless
    // this forward was declined for its own tree.
    let released: Vec<bool> = candidates
        .iter()
        .map(|candidate| {
            reviews
                .get(queue, &candidate.instance, &candidate.reference)
                .is_some_and(|record| {
                    forward_released_by_graduation(queue, entries, record, filing_instance)
                })
        })
        .collect();
    let mut kept = Vec::new();
    let mut outcomes = Vec::new();
    {
        let mut review_queue = ReviewQueue::new(queue);
        for (candidate, released) in candidates.into_iter().zip(released) {
            if released {
                kept.push(candidate);
                continue;
            }
            if review_queue.record_testing_held(&candidate.instance, &candidate.reference, dry_run)
            {
                outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance,
                    outcome: "held".to_string(),
                    reason: "testing mode: forward held for human review".to_string(),
                    sr_id: None,
                    forward: true,
                });
            } else {
                review_queue.record_testing_hold_refused(
                    &candidate.instance,
                    &candidate.reference,
                    dry_run,
                );
                outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance,
                    outcome: "escalated".to_string(),
                    reason: "testing mode: forward has no forward fingerprint, so the testing hold cannot be recorded; escalated for human review".to_string(),
                    sr_id: None,
                    forward: true,
                });
            }
        }
        // Destination and hold commit together: a save failure
        // leaves neither durable without the other.
        save_reviews(&mut review_queue, dry_run)?;
    }
    for outcome in outcomes {
        if outcome.outcome == "held" {
            report.forwards_held += 1;
        } else {
            report.escalated += 1;
        }
        report.outcomes.push(outcome);
    }
    Ok(kept)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_forward_evaluations(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: Option<&std::collections::BTreeSet<String>>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
    report: &mut SubmitterReport,
    decisions: &mut ExitDecisions,
) -> Result<(), GeectlError> {
    // Effective Testing from the resolved token, shared by
    // the WrongDevel preview exclusion and every hold path
    // below: under dry-run the gate is DryRun and testing
    // has no effect, so the preview survives toggling it.
    // A flip to Testing sets both, binding every hold path.
    let mut testing = may_act.effective_testing();
    let mut effective_testing = testing;
    // Boundary recheck before the forward leg: a flip or an
    // auth latch landing during the direct leg binds here.
    // The flip binds first, like the direct leg: a drain
    // flip persists its hold even beside an auth latch.
    let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
    let gate_now = effective_gate(may_act, broker_state);
    if broker_state.is_some() {
        match boundary_flip(snapshot, gate_now) {
            BoundaryFlip::DrainHold => {
                let (direct, forwards) =
                    drain_hold_and_save(queue, dry_run, filing_instance, report)?;
                eprintln!(
                    "submitter: mode flipped {}: {direct} direct + {forwards} forward(s) drain-held",
                    gate_now.as_str()
                );
                return Ok(());
            }
            BoundaryFlip::TestingHold => {
                testing = true;
                effective_testing = true;
            }
            BoundaryFlip::None => {}
        }
    }
    if broker_state.is_some_and(|state| state.auth_latched()) {
        eprintln!(
            "submitter: broker auth latch tripped: forward evaluations stopped, forwards stand"
        );
        return Ok(());
    }
    // No top-level login guard: each candidate judges through
    // its own gateway view, and a view with no login abstains
    // per candidate in `evaluate_forward_for_record` — one
    // loginless instance must not withhold every other
    // instance's forwards.
    // Collect the candidates first: evaluation mutates the queue,
    // so the iteration cannot borrow it — and the testing hold
    // below counts them without evaluating any. Candidates span
    // every instance with work this cycle; each is judged
    // through its own gateway in the loop below, and the filing
    // instance is only the fallback for a candidate with no
    // instance label.
    let candidates = all_forward_candidates(queue, &config.embargoed_packages());
    // Indexes and scope prepared once: the candidate loops
    // ask per candidate, never re-scanning records, entries,
    // or the configured lists per candidate.
    let mut reviews = ReviewIndex::prepare(queue);
    let entries = EntryIndex::prepare(queue);
    let scope = config.prepare_scope(ForgeKind::Obs);
    let facts = ForwardMembershipFacts::prepare(config, &scope, membership);
    // A deferred forward can outlive its watch scope. Leave its verdict untouched.
    let mut scoped = Vec::new();
    let mut mapping_auth_failed = false;
    for mut candidate in candidates {
        let target = format!("{}/{}", candidate.devel_project, candidate.package);
        let eligible = |name: &str| {
            membership.is_none_or(|names| names.contains(name))
                && scope.repository_in_scope(&target, Some(name))
        };
        // A missing client or failed lookup cannot rule out an in-scope alias.
        let hold_unresolved = |record: &mut ReviewRecord| {
            if effective_testing {
                hold_unresolved_forward(record, &scope, &facts, &target, membership);
            }
        };
        if crate::error::auth_rejection_noted() {
            if let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference)
            {
                hold_unresolved(record);
                // Judged ineligible, whether or not a hold was
                // written: a flip landing during mapping is
                // not bound in this loop, so testing can still
                // be false here, and the exit sweep must not
                // partition a stale bound destination into a
                // hold beside the skipped outcome.
                if dry_run.live()
                    && !record.testing_mapping_hold
                    && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                {
                    decisions
                        .forward_ineligible
                        .insert((candidate.instance.clone(), candidate.reference.clone()));
                }
            }
            continue;
        }
        let instance = if candidate.instance.is_empty() {
            filing_instance.unwrap_or("")
        } else {
            &candidate.instance
        };
        // The initial basename is not a resolved destination. Never let a
        // missing client or unsupported instance rebind a testing decision.
        let resolution = match gateway.for_instance(instance) {
            Ok(view) if forward_target_supported(gateway, instance) => {
                candidate.resolve_destination(queue, &reviews, view)
            }
            Err(err) if is_auth_error(&err) => Err(err),
            unavailable => {
                let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                else {
                    continue;
                };
                // Only a bound hold supersedes the last evaluated destination.
                let held = if record.forward_withheld() {
                    record.forward_package()
                } else {
                    None
                };
                let destination = held
                    .or(record.forward_factory_package.as_deref())
                    .or(record.testing_factory_package.as_deref())
                    .unwrap_or(&candidate.package);
                // Cached scope controls escalation, not what a fresh mapping could admit.
                let in_scope = eligible(destination);
                hold_unresolved(record);
                if !in_scope {
                    // The cached destination is out of scope
                    // and no eligible name could resolve,
                    // whether or not a hold was written beside
                    // it: a flip landing during mapping leaves
                    // testing false here, and the exit sweep
                    // must not hold the excluded forward.
                    if dry_run.live()
                        && !record.testing_mapping_hold
                        && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                    {
                        decisions
                            .forward_ineligible
                            .insert((candidate.instance.clone(), candidate.reference.clone()));
                    }
                    continue;
                }
                let (outcome, reason) = match unavailable {
                    Ok(_) => {
                        report.escalated += 1;
                        (
                            "escalated",
                            "forward targets openSUSE:Factory, which this instance does not serve"
                                .to_string(),
                        )
                    }
                    // Keep a held review retryable when its client returns.
                    Err(err) if record.forward_withheld() => {
                        report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
                        ("skipped", err.to_string())
                    }
                    Err(err) => {
                        let reason = err.to_string();
                        report.forwards_evaluated += 1;
                        escalate_forward(queue, &candidate, reason.clone(), dry_run)?;
                        report.escalated += 1;
                        ("escalated", reason)
                    }
                };
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().into(),
                    instance: candidate.instance,
                    outcome: outcome.into(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
                continue;
            }
        };
        let mut resolved_outside_scope = false;
        let reason = match resolution {
            // An unrestricted pass can diagnose a stale source, never file it.
            // Only effective Testing excludes the diagnosis for
            // the hold path: under dry-run testing has no
            // effect, so the preview survives toggling it.
            Ok(ForwardMapping::WrongDevel)
                if !effective_testing
                    && membership.is_none()
                    && config.packages.is_empty()
                    && config.exclusions.is_empty()
                    && eligible(&candidate.package)
                    && reviews
                        .get(queue, &candidate.instance, &candidate.reference)
                        .is_some_and(|r| {
                            !r.forward_withheld()
                                || (r.has_forward_fingerprint()
                                    && (r.testing_mapping_hold
                                        || r.forward_package() == Some(&candidate.factory_package)))
                        }) =>
            {
                scoped.push(candidate);
                continue;
            }
            // A renamed forward resolves to the Factory name
            // the embargo marking carries: recheck the
            // resolved name, candidate construction only saw
            // the devel alias.
            Ok(ForwardMapping::Resolved)
                if config
                    .embargoed_packages()
                    .contains(candidate.factory_package.as_str())
                    || queue.entries().iter().any(|entry| {
                        entry.embargoed && entry.package == candidate.factory_package
                    }) =>
            {
                crate::queue::EMBARGO_HOLD_REASON.to_string()
            }
            Ok(ForwardMapping::Resolved) if eligible(&candidate.factory_package) => {
                scoped.push(candidate);
                continue;
            }
            Ok(ForwardMapping::Resolved) => {
                resolved_outside_scope = true;
                "outside updater scope".to_string()
            }
            unresolved => {
                if let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                {
                    hold_unresolved(record);
                    // Unresolved and judged ineligible,
                    // whether or not a hold was written: a
                    // flip landing during this lookup leaves
                    // testing false here, and a stale bound
                    // destination is not an exit-sweep hold
                    // beside the skipped outcome.
                    if dry_run.live()
                        && !record.testing_mapping_hold
                        && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                    {
                        decisions
                            .forward_ineligible
                            .insert((candidate.instance.clone(), candidate.reference.clone()));
                    }
                }
                if let Err(err) = &unresolved
                    && is_auth_error(err)
                {
                    crate::error::note_geectl_auth_rejection(err);
                    if !effective_testing {
                        return Err(auth_error("OBS"));
                    }
                    // Stop lookups now, but commit testing holds before returning.
                    mapping_auth_failed = true;
                    continue;
                }
                match unresolved {
                    Err(err) => {
                        let reason = format!(
                            "Factory package mapping lookup failed ({:?}); will retry",
                            err.kind()
                        );
                        log_deferring_forward(&candidate.package, &reason);
                        reason
                    }
                    Ok(ForwardMapping::Ambiguous) => {
                        "ambiguous Factory package mapping".to_string()
                    }
                    Ok(_) => "unresolved Factory package mapping".to_string(),
                }
            }
        };
        if resolved_outside_scope {
            decisions
                .forward_ineligible
                .insert((candidate.instance.clone(), candidate.reference.clone()));
        }
        report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
        report.outcomes.push(SubmitterEntryOutcome {
            package: candidate.package.clone(),
            forge: ForgeKind::Obs.as_str().into(),
            instance: candidate.instance.clone(),
            outcome: "skipped".into(),
            reason,
            sr_id: None,
            forward: true,
        });
    }
    let mut candidates = scoped;
    if dry_run.live() && !testing {
        // A withheld forward or a saved refusal remaps to the
        // resolved destination even on a live run, so the
        // decision that answers it names the current Factory
        // package. Testing binds inside the partition below,
        // committing destination and hold together.
        let mut changed = false;
        for candidate in &candidates {
            let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference)
            else {
                continue;
            };
            if record.forward_withheld() || record.has_saved_refusal(&candidate.factory_package) {
                changed |= record.bind_testing_destination(&candidate.factory_package);
            }
        }
        if changed {
            queue
                .save(dry_run)
                .map_err(|e| store_error(&format!("cannot save the forward destination: {e}")))?;
        }
    }
    // Testing mode holds the forwards too: a testing run files
    // nothing, and a forward is a filing. The hold is recorded
    // on the record — sticky across runs, so a later live run
    // skips the held forward until a human approves the exact
    // forward or it is filed. Dry-run plans, never holds: in
    // dry-run nothing files, so the hold has nothing to
    // withhold.
    if effective_testing {
        candidates = partition_testing_forwards(
            queue,
            &mut reviews,
            &entries,
            candidates,
            filing_instance,
            dry_run,
            report,
        )?;
        if mapping_auth_failed {
            return Err(auth_error("OBS"));
        }
        eprintln!(
            "submitter: {} forward evaluation(s) held in testing mode",
            report.forwards_held
        );
        // Only the graduation-released candidates are evaluated
        // in this testing run: neither a held nor a refused
        // forward may be evaluated here, or the testing run
        // would file what the hold was meant to withhold.
        if candidates.is_empty() {
            return Ok(());
        }
    }
    let mut candidates = candidates.into_iter().peekable();
    while let Some(candidate) = candidates.next() {
        // Per-candidate boundary recheck, like the direct
        // leg: the flip binds first — a drain/dry flip
        // drain-holds, persists and stops even beside an
        // auth latch or a noted rejection — then the latch
        // stops presenting the credential, and a testing
        // flip records the testing hold on the remaining
        // candidates graduation does not release, exactly
        // like an initial testing run.
        let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
        let gate_now = effective_gate(may_act, broker_state);
        let flip = if broker_state.is_some() {
            boundary_flip(snapshot, gate_now)
        } else {
            BoundaryFlip::None
        };
        if flip == BoundaryFlip::DrainHold {
            drain_hold_and_save(queue, dry_run, filing_instance, report)?;
            eprintln!(
                "submitter: mode flipped {} mid-loop: forward evaluations held",
                gate_now.as_str()
            );
            break;
        }
        // A rejection noted before or during this leg stops it:
        // evaluating the next candidate would present the same
        // rejected credential again. The note stays for the
        // pipeline/daemon to trip the breaker on.
        if crate::error::auth_rejection_noted() {
            break;
        }
        if broker_state.is_some_and(|state| state.auth_latched()) {
            eprintln!(
                "submitter: broker auth latch tripped mid-loop: forward evaluations stopped, forwards stand"
            );
            break;
        }
        if flip == BoundaryFlip::TestingHold {
            // The flip binds like an initial testing run, through
            // the same partition: destination binding, graduation
            // release and the recorded hold are one decision.
            let remaining: Vec<_> = std::iter::once(candidate).chain(candidates).collect();
            let kept = partition_testing_forwards(
                queue,
                &mut reviews,
                &entries,
                remaining,
                filing_instance,
                dry_run,
                report,
            )?;
            testing = true;
            candidates = kept.into_iter().peekable();
            eprintln!(
                "submitter: mode flipped {} mid-loop: forward evaluations held",
                gate_now.as_str()
            );
            continue;
        }
        // A testing-held forward — or one whose hold was refused
        // for a missing fingerprint — stays held on a later
        // live run until a human approves the exact forward:
        // the hold is sticky, and a live run must not file it
        // unreviewed. An approved hold releases for this run;
        // filing clears the mark (see `record_self_filed`).
        // Graduation releases the hold too, like the
        // direct leg: a graduated package files live, unless this
        // forward was declined for its own tree.
        let held = reviews
            .get(queue, &candidate.instance, &candidate.reference)
            .is_some_and(|record| {
                record.has_saved_refusal(&candidate.factory_package)
                    || testing_hold_withholds(
                        record.forward_withheld(),
                        record.forward_package() == Some(&candidate.factory_package)
                            && record.testing_review_approved(),
                        record.forward_package() == Some(&candidate.factory_package)
                            && forward_released_by_graduation(
                                queue,
                                &entries,
                                record,
                                filing_instance,
                            ),
                    )
            });
        if held {
            report.forwards_held += 1;
            report.outcomes.push(SubmitterEntryOutcome {
                package: candidate.package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: candidate.instance.clone(),
                outcome: "held".to_string(),
                reason: "testing mode: forward held for human review".to_string(),
                sr_id: None,
                forward: true,
            });
            continue;
        }
        report.forwards_evaluated += 1;
        // Each candidate files through its own instance's
        // gateway: an unlabeled candidate falls back to the
        // filing instance, and an instance with no client
        // escalates the candidate instead of filing through
        // another instance's credentials.
        let instance = if candidate.instance.is_empty() {
            filing_instance.unwrap_or("")
        } else {
            candidate.instance.as_str()
        };
        let outcome = match gateway.for_instance(instance) {
            Ok(gateway) => {
                evaluate_forward_for_record(queue, gateway, config, &candidate, dry_run)?
            }
            Err(err) => escalate_forward(queue, &candidate, err.to_string(), dry_run)?,
        };
        match outcome {
            ForwardOutcome::Filed(id) => {
                report.forwards_filed += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "filed".to_string(),
                    reason: id.clone(),
                    sr_id: Some(id),
                    forward: true,
                });
            }
            ForwardOutcome::Planned => {
                report.forwards_planned += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "planned".to_string(),
                    reason: "dry-run: plan logged, nothing filed".to_string(),
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Done => {}
            ForwardOutcome::Asked(reason) => {
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Escalated(reason) => {
                // An escalation is not a skip: the outcome row reads
                // "escalated", so counting it in `forwards_skipped`
                // would leave the folded `skipped` total with no
                // matching row.
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Skipped(reason) => {
                report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::CapStopped(reason) => {
                report.forwards_cap_stopped += 1;
                *report
                    .cap_stopped_by_forge
                    .entry(forge_dispatch_key(
                        ForgeKind::Obs.as_str(),
                        &candidate.instance,
                    ))
                    .or_default() += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "cap-stopped".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::AuthFailed => {
                // Auth stops the whole run with an error: every
                // further evaluation would fail the same way, and
                // the token needs a human.
                return Err(auth_error("OBS"));
            }
        }
    }
    Ok(())
}
