use super::*;

pub(crate) fn evaluate_forward_for_record(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    candidate: &ForwardCandidate,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // Embargo backstop on both names: a renamed forward
    // devel alias misses the candidate-construction hold,
    // the resolved Factory name is the marked one. Held
    // until disclosure, nothing evaluated or filed.
    if config
        .embargoed_packages()
        .contains(candidate.factory_package.as_str())
        || config
            .embargoed_packages()
            .contains(candidate.package.as_str())
        || queue.entries().iter().any(|entry| {
            entry.embargoed
                && (entry.package == candidate.factory_package
                    || entry.package == candidate.package)
        })
    {
        return Ok(ForwardOutcome::Done);
    }
    // Shared-devel alias expansion: the candidate may name
    // the unmarked alias of the embargoed package's devel
    // tree. Expand the devel identity to every Factory
    // alias and hold on intersection; unreadable fails
    // closed.
    {
        let mut embargoed: Vec<&str> = config.embargoed_packages().into_iter().collect();
        embargoed.extend(
            queue
                .entries()
                .iter()
                .filter(|entry| entry.embargoed)
                .map(|entry| entry.package.as_str()),
        );
        if !embargoed.is_empty() {
            match gateway.factory_packages_for_devel(&candidate.devel_project, &candidate.package) {
                Ok(aliases) => {
                    if aliases
                        .iter()
                        .any(|alias| embargoed.contains(&alias.as_str()))
                    {
                        return Ok(ForwardOutcome::Done);
                    }
                }
                Err(_) => return Ok(ForwardOutcome::Done),
            }
        }
    }
    // The acting login for the self-check is the candidate's own
    // gateway view only: the check proves the forward landed on
    // the instance it was filed on, as that instance's user. A
    // view whose selected credentials provide no username
    // abstains — the candidate defers an hour — instead of
    // judging under another instance's login.
    let Some(acting_login) = gateway
        .acting_login()
        .filter(|login| !login.trim().is_empty())
    else {
        let reason = format!(
            "the forward state for {} could not be judged this cycle: the instance carries no acting login (OBS authentication is SSH-only: configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the alias forms)",
            candidate.package
        );
        set_submitter_retry(queue, candidate, &reason, dry_run)?;
        return Ok(ForwardOutcome::Skipped(reason));
    };
    // The live decision: the same fresh evaluation the direct
    // filings' stranded re-check judges, so both halves read the
    // same state in the same run.
    let (decision, forward_reason, original, factory_package) = match decide_forward_live(
        gateway,
        candidate,
        &acting_login,
        &config.downgrade_overrides,
    ) {
        Ok(Some((decision, forward_reason, original, factory_package))) => {
            (decision, forward_reason, original, factory_package)
        }
        Ok(None) => {
            // Undecidable is not a verdict: leave the recorded
            // verdict untouched and defer the candidate for an hour,
            // like a failed read — stamping UNKNOWN over a standing
            // DUE would clear the pipeline gate's stranded-forward
            // signal for a state nobody judged.
            let reason = format!(
                "the forward state for {} could not be judged this cycle",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        Err(err) => {
            // A failed read is not a verdict: leave the recorded
            // verdict untouched and defer the candidate for an hour,
            // so a transient failure cannot wipe a DUE verdict and
            // clear the pipeline gate's stranded-forward signal. An
            // authentication failure stops the whole run instead.
            if is_auth_error(&err) {
                return Ok(ForwardOutcome::AuthFailed);
            }
            let reason = format!(
                "cannot read the forward state for {}: {err}",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
    };
    {
        let mut reviews = ReviewQueue::new(queue);
        reviews.record_forward_verdict(
            &candidate.instance,
            &candidate.reference,
            &candidate.factory_package,
            &decision,
        );
        save_reviews(&mut reviews, dry_run)?;
    }
    // Reconcile a retained forward intent exactly before the
    // verdict's disposition consumes it, live runs only. The
    // verdicts that consume the intent without a re-POST
    // (MINE-OPEN, FORWARDED, MINE-DECLINED, IN-FACTORY), the
    // Ask verdicts that consume it in the escalation, and a
    // DUE filing that clears and re-records it for the re-POST
    // all reconcile first: the exact forward in the states the
    // verdict can mask (verdict precedence hides an unfixed
    // decline under IN-FACTORY, a fixed decline under
    // MAINTAINERS or DUE, an open or declined exact under
    // FORWARDED) records its id and the daily-cap count, like
    // the
    // submit/maintenance residue arms. No exact forward: the
    // verdict's own disposition stands — the detection clears
    // the intent with no id claimed, IN-FACTORY clears it
    // without claiming the filing, Ask names it in the
    // escalation, DUE clears and re-records it in
    // `file_forward`. Verdicts that leave the intent standing
    // (HOLD, UNKNOWN, NOT-LANDED, …) defer the reconcile to
    // the cycle whose disposition consumes it. A failed exact
    // read defers unresolved: the intent never clears unread.
    let mut reconciled_note: Option<String> = None;
    let intent = if dry_run.live() {
        ReviewQueue::new(queue).action_intent(&candidate.instance, &candidate.reference)
    } else {
        None
    };
    let consumes_intent = matches!(
        decision.verdict,
        ForwardVerdict::MineOpen
            | ForwardVerdict::Forwarded
            | ForwardVerdict::MineDeclined
            | ForwardVerdict::InFactory
    ) || matches!(decision.filing, ForwardFiling::Ask | ForwardFiling::File);
    if let Some(intent) = intent.filter(|intent| consumes_intent && is_forward_intent(Some(intent)))
    {
        // The payload description the ambiguous POST filed,
        // re-derived from the original exactly as
        // `build_forward_payload` derives it — building the
        // payload itself would re-read the tree and `.changes`
        // and could refuse a reconcile that only reads.
        let description = ForwardLine::for_request(original.id, &original.creator)
            .with_body(&original.description);
        // The states the exact forward can stand in under
        // this verdict: FORWARDED masks open and declined
        // exact forwards beside the accepted one, MINE-OPEN
        // masks a declined one, and every other consuming
        // verdict masks only a decline (an own open forward
        // would read MINE-OPEN, an accepted one FORWARDED).
        let states: &[RequestState] = match decision.verdict {
            ForwardVerdict::Forwarded => &[
                RequestState::New,
                RequestState::Review,
                RequestState::Accepted,
                RequestState::Declined,
            ],
            ForwardVerdict::MineOpen => &[
                RequestState::New,
                RequestState::Review,
                RequestState::Declined,
            ],
            _ => &[RequestState::Declined],
        };
        let pin = match forward_expected_pin(gateway, candidate) {
            Ok(pin) => pin,
            Err(ForwardPinError::Unprovable(reason)) => {
                // Deterministic: retrying re-derives the same
                // unprovable pin forever, so escalate like
                // `build_forward_payload`'s Fatal arm instead
                // of deferring with the intent standing. The
                // pin is re-derived from the current binding:
                // a binding changed since the POST re-derives
                // a different pin than the POST filed, which
                // the human checking the escalation must know.
                return escalate_forward(
                    queue,
                    candidate,
                    format!(
                        "{reason}; the expected pin is re-derived from the current review binding, so if the binding changed since the POST the re-derived pin may not be the pin the POST filed — a human must check whether the forward landed"
                    ),
                    dry_run,
                );
            }
            Err(ForwardPinError::Read(err)) => {
                if is_auth_error(&err) {
                    return Ok(ForwardOutcome::AuthFailed);
                }
                let reason = format!(
                    "cannot reconcile the unreconciled forward intent for {}: {err}",
                    candidate.package
                );
                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                return Ok(ForwardOutcome::Skipped(reason));
            }
        };
        let exact = exact_forward(
            gateway,
            candidate,
            &factory_package,
            description.as_str(),
            states,
            &pin,
        );
        match exact {
            Ok(ExactOpenSr::Adopted(id)) => {
                let marked = intent_escalates_on_reconcile(&intent);
                // DUE re-files the changed tree: the landed
                // exact filing records its filed decision
                // (the cap count `file_forward`'s cap check
                // then reads) without the self-filed mark
                // or cooldown — the re-POST records its own,
                // and a cooldown here would strand its
                // retry behind the old filing's day.
                let mark = if decision.filing == ForwardFiling::File && !marked {
                    ForwardFiledMark::DecisionOnly
                } else {
                    ForwardFiledMark::Reconciled
                };
                if marked {
                    // The intent carries the foreign-duplicate
                    // condition (and any unwaived reason recorded
                    // on it): the exact id, cap count and the
                    // duplicate escalation stage into one save,
                    // so a crash cannot leave an ordinary filed
                    // record with the escalation lost.
                    let reason = format!(
                        "forward for {} filed as {id} but a foreign duplicate stands next to it; unreconciled action intent: {intent}",
                        candidate.package
                    );
                    let reason =
                        stage_forward_filed(queue, candidate, &id, mark, Some(reason), dry_run)?
                            .expect("escalation reason staged");
                    return Ok(ForwardOutcome::Escalated(reason));
                }
                stage_forward_filed(queue, candidate, &id, mark, None, dry_run)?;
                reconciled_note = Some(format!(
                    "unreconciled action intent reconciled as exact forward {id}: {intent}"
                ));
            }
            Ok(ExactOpenSr::Ambiguous(ids)) => {
                // One of the exact forwards is the
                // possibly-landed POST: record one exact id
                // (cap count, filed evidence) and escalate
                // naming the intent and every exact id, instead
                // of consuming the intent with no filed record
                // — the submit-residue rule.
                let recorded = recorded_exact_id(&ids);
                let mark = if decision.filing == ForwardFiling::File {
                    ForwardFiledMark::DecisionOnly
                } else {
                    ForwardFiledMark::Reconciled
                };
                let reason = format!(
                    "forward {} for {}: multiple exact forwards ({}); recording {recorded} as filed (which exact forward this filing landed is undecidable); unreconciled action intent: {intent}",
                    decision.verdict.as_str(),
                    candidate.package,
                    ids.join(", ")
                );
                // Id, decision and escalation in one save, as
                // the marked-adopted arm above.
                let reason =
                    stage_forward_filed(queue, candidate, &recorded, mark, Some(reason), dry_run)?
                        .expect("escalation reason staged");
                return Ok(ForwardOutcome::Escalated(reason));
            }
            Ok(ExactOpenSr::None) => {
                if intent_escalates_on_reconcile(&intent) {
                    // Known foreign duplicate, exact id still
                    // unreconciled: never clear the marker on a
                    // detection, InFactory, Ask or DUE re-file.
                    let reason = format!(
                        "forward for {} filed but a foreign duplicate stands next to it and no exact forward could be reconciled; unreconciled action intent: {intent}",
                        candidate.package
                    );
                    let mut reviews = ReviewQueue::new(queue);
                    reviews.escalate(
                        &candidate.instance,
                        &candidate.reference,
                        &reason,
                        None,
                        &candidate.fingerprint,
                    );
                    save_reviews(&mut reviews, dry_run)?;
                    return Ok(ForwardOutcome::Escalated(reason));
                }
                let mut reviews = ReviewQueue::new(queue);
                if matches!(
                    decision.verdict,
                    ForwardVerdict::MineOpen
                        | ForwardVerdict::Forwarded
                        | ForwardVerdict::MineDeclined
                ) {
                    // The verdict's forward is not this filing:
                    // the detection records the cooldown and
                    // the intent clears, no id claimed.
                    reviews.record_self_filed_detected(
                        &candidate.instance,
                        &candidate.reference,
                        now_unix(),
                        dry_run,
                    );
                    reviews.clear_forward_intent(
                        &candidate.instance,
                        &candidate.reference,
                        dry_run,
                    );
                } else if decision.verdict == ForwardVerdict::InFactory {
                    // In Factory: nothing left to forward,
                    // whoever landed it. The intent clears
                    // without claiming the filing as ours.
                    reviews.clear_forward_intent(
                        &candidate.instance,
                        &candidate.reference,
                        dry_run,
                    );
                }
                save_reviews(&mut reviews, dry_run)?;
            }
            Err(err) => {
                if is_auth_error(&err) {
                    return Ok(ForwardOutcome::AuthFailed);
                }
                let reason = format!(
                    "cannot reconcile the unreconciled forward intent for {}: {err}",
                    candidate.package
                );
                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                return Ok(ForwardOutcome::Skipped(reason));
            }
        }
    }
    let outcome = match decision.filing {
        ForwardFiling::File => file_forward(
            queue,
            gateway,
            config,
            candidate,
            &original,
            &factory_package,
            dry_run,
        )?,
        ForwardFiling::Ask => {
            let (reason, question) = match decision.verdict {
                ForwardVerdict::ForeignDeclined => (
                    format!(
                        "forward FOREIGN-DECLINED for {}: an older foreign-declined forward exists; ask, never supersede",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::Declined => (
                    format!(
                        "forward DECLINED for {}: a forward was declined and carries the current revision",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::Maintainers => (
                    format!(
                        "forward MAINTAINERS for {}: a maintainer decision is needed",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::NewInFactory => (
                    format!(
                        "forward NEW-IN-FACTORY for {}: the package is new to Factory and its first revision was not an accepted request of yours",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::Ownership => (
                    format!(
                        "forward OWNERSHIP for {}: {}",
                        candidate.package, forward_reason
                    ),
                    format!(
                        "Forward {} to Factory unowned, or fix its bugowner/maintainer first?",
                        candidate.package
                    ),
                ),
                // evaluate_forward only asks for these five verdicts:
                // anything else reaching Ask is a mapping bug — ask
                // loudly instead of swallowing it.
                other => (
                    format!(
                        "forward {} for {}: an unexpected verdict asks; a human must decide",
                        other.as_str(),
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
            };
            // The escalation consumes a retained forward intent:
            // name it in the reason so the human sees the
            // possibly-landed POST — or, when the exact
            // reconcile already recorded it, name the exact
            // forward it reconciled as.
            let reason = match reconciled_note {
                Some(note) => format!("{reason}; {note}"),
                None => match ReviewQueue::new(queue)
                    .action_intent(&candidate.instance, &candidate.reference)
                {
                    Some(intent) => {
                        format!("{reason}; unreconciled action intent: {intent}")
                    }
                    None => reason,
                },
            };
            let mut reviews = ReviewQueue::new(queue);
            reviews.escalate(
                &candidate.instance,
                &candidate.reference,
                &reason,
                Some(&question),
                &candidate.fingerprint,
            );
            save_reviews(&mut reviews, dry_run)?;
            ForwardOutcome::Asked(reason)
        }
        ForwardFiling::Hold | ForwardFiling::WaitForProof | ForwardFiling::Nothing => {
            ForwardOutcome::Done
        }
    };
    Ok(outcome)
}

/// The forward input, built fresh from live OBS reads, plus the
/// record's original request (its description files the forward)
/// and the Factory package the input was judged under: filing
/// must submit under that name, never re-derive it — the judged
/// alias is what the open/declined/accepted legs matched.
pub(crate) struct ForwardRead {
    pub(crate) input: ForwardInput,
    pub(crate) original: Request,
    pub(crate) factory_package: String,
}

/// The forward input, built fresh from live OBS reads:
/// `Ok(Some)` when the reads succeeded, `Ok(None)` when the state
/// is genuinely undecidable (a malformed reference, an unparsable
/// scmsync URL, over-limit open requests, a truncated declined
/// page, an original forwarding the package under two different
/// Factory names, or a Factory alias the mapping cannot confirm),
/// and `Err` when a read failed — the caller defers the
/// candidate on `Ok(None)` like on `Err` instead of stamping
/// UNKNOWN over its recorded verdict.
pub(crate) fn build_forward_input(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<ForwardRead>, GeectlError> {
    let Some(id_str) = ForgeKind::Obs.strip_handle_prefix(&candidate.reference) else {
        return Ok(None);
    };
    let Ok(id) = id_str.parse::<u64>() else {
        return Ok(None);
    };
    let original = gateway.show_request(&id.to_string())?;
    // Landed is exactly Accepted: a terminal Superseded, Revoked,
    // or Deleted request never landed, so it reads not-landed like
    // a New or Review one — never as landed.
    let landed = original.state.name == RequestState::Accepted;
    let devel_declined = original.state.name == RequestState::Declined;
    let submitted_not_landed = !landed && !devel_declined;
    // Request evidence must agree with the destination admitted by scope.
    let factory_package = candidate.factory_package.clone();
    let targets = forward_target_packages(&original, &candidate.devel_project, &candidate.package);
    if targets.iter().any(|target| target != &factory_package) {
        return Ok(None);
    }
    let inputs = forward_input_for_project(
        gateway,
        &candidate.devel_project,
        &candidate.package,
        &factory_package,
        acting_login,
        downgrade_overrides,
        submitted_not_landed,
        devel_declined,
        candidate.hold,
    )?;
    Ok(inputs
        .filter(|inputs| match inputs.gate.devel {
            DevelRelation::FactoryDevel => candidate.mapping != MappingCheck::WrongDevel,
            DevelRelation::NoContradiction => {
                candidate.mapping == MappingCheck::Unconfirmed
                    && (!targets.is_empty() || !inputs.forward.in_factory)
            }
            DevelRelation::NotFactoryDevel => {
                candidate.mapping == MappingCheck::WrongDevel
                    && inputs.forward.gate == crate::forward::AutoforwardVerdict::WrongDevel
            }
            // No recorded devel from a project that is no known
            // Factory devel project: the WrongDevel verdict is
            // the judgement, admitted on the unconfirmed
            // mapping the no-recorded-devel state carries.
            DevelRelation::UnknownDevelProject => {
                candidate.mapping == MappingCheck::Unconfirmed
                    && inputs.forward.gate == crate::forward::AutoforwardVerdict::WrongDevel
            }
        })
        .map(|inputs| ForwardRead {
            input: inputs.forward,
            original,
            factory_package,
        }))
}

/// The Factory packages a forward submits as: the effective
/// target package of every submit action that forwards this
/// devel package to Factory — the named target, or the source
/// name when the action names none — deduplicated, in action
/// order. Empty when no action forwards this package.
pub(crate) fn forward_target_packages(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for action in &request.actions {
        let RequestAction::Submit {
            target_project: Some(target),
            source_project,
            source_package,
            target_package,
            ..
        } = action
        else {
            continue;
        };
        if target != FACTORY_PROJECT
            || source_package != devel_package
            || !is_branch_of(source_project, devel_project)
        {
            continue;
        }
        let target = target_package
            .clone()
            .unwrap_or_else(|| source_package.clone());
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

/// The forward inputs for one package, built fresh from live
/// OBS reads, without a request record: the same reads the
/// submitter builds its candidate input from, minus the original
/// request. `package` is the Factory name and `devel_package`
/// the mapped devel name: the devel-side reads use the mapped
/// name, the Factory-side reads the Factory name. No request is
/// submitted, none declined, and no review record holds the
/// forward — the three request-scoped legs read false, so a
/// package with no request in flight never reads NOT-LANDED or
/// DEVEL-DECLINED, and a FIXABLE hold on a review record is not
/// reflected here (the submitter's verdict is HOLD there; see
/// `forward-check` in docs/runbook.md). `Ok(None)` when the state
/// is genuinely undecidable, `Err` when a read failed — the
/// caller fails closed on both instead of stamping UNKNOWN over a
/// verdict it never judged.
pub fn forward_input_for_package(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    package: &str,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<ForwardInputs>, GeectlError> {
    forward_input_for_project(
        gateway,
        devel_project,
        devel_package,
        package,
        acting_login,
        downgrade_overrides,
        false,
        false,
        false,
    )
}

/// The shared core of [`build_forward_input`] and
/// [`forward_input_for_package`]: the package-level reads plus
/// the role-dependent second half, with the request-scoped legs
/// as parameters so both callers judge the same state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn forward_input_for_project(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    package: &str,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
    submitted_not_landed: bool,
    devel_declined: bool,
    fixable_hold: bool,
) -> Result<Option<ForwardInputs>, GeectlError> {
    // The devel package as it stands: gone, linked, and the Factory
    // state all come from fresh listings, never from the record.
    let (devel_exists, devel_files) = match gateway.source_files(devel_project, devel_package) {
        Ok(files) => (true, files),
        Err(err) if err.kind() == ErrorKind::NotFound => (false, BTreeMap::new()),
        Err(err) => return Err(err),
    };
    let link_exception = devel_files.contains_key("_link");
    let (in_factory, factory_files) = match gateway.source_files(FACTORY_PROJECT, package) {
        Ok(files) => (true, files),
        Err(err) if err.kind() == ErrorKind::NotFound => (false, BTreeMap::new()),
        Err(err) => return Err(err),
    };
    // Factory holds older files when any devel spec names a
    // newer EVR than its Factory counterpart: the forward
    // updates Factory. Every spec judges, not only the stem
    // — a second spec newer than Factory forwards even when
    // the stem ties, several specs with none naming the
    // package judge by their file-name counterparts, and a
    // second spec downgrading refuses the forward the stem
    // would have filed. The comparison is the shared
    // all-spec downgrade judgement (full EVR, never the version alone:
    // an epoch drop under a newer version is a downgrade,
    // and forwarding it would regress Factory), so the
    // forward, gate, and grading cannot diverge. A gone
    // devel package skips the comparison entirely — there
    // is no devel EVR to compare, and the GONE verdict
    // below decides on the package's absence instead of the
    // comparison swallowing it as UNKNOWN. An unjudgeable
    // spec on either side defers: partial evidence never
    // forwards over a spec that could hide a downgrade,
    // and the recorded verdict stands instead of stamping
    // UNKNOWN over it. A proven downgrade dominates an
    // unknown beside it: the refusal is already decided.
    // An authorized downgrade forwards as the recorded
    // decision landing, logged with who and why.
    let (factory_files_older, factory_downgrade_reason) = if in_factory && devel_exists {
        let read_specs = |project: &str,
                          package: &str,
                          files: &BTreeMap<String, String>|
         -> Result<Vec<(String, String)>, GeectlError> {
            let mut pairs = Vec::new();
            for name in files.keys().filter(|name| crate::gates::is_spec_file(name)) {
                pairs.push((
                    name.clone(),
                    gateway.source_file(project, package, name, None)?,
                ));
            }
            Ok(pairs)
        };
        let mut devel_specs = read_specs(devel_project, devel_package, &devel_files)?;
        let factory_specs = read_specs(FACTORY_PROJECT, package, &factory_files)?;
        // A renamed package's sole spec on each side is the
        // counterpart by the devel mapping itself, whatever
        // the file names and Name: tags say: judge the pair
        // under the Factory file name so the guard compares
        // them instead of reading disjoint identities.
        if devel_specs.len() == 1 && factory_specs.len() == 1 {
            devel_specs[0].0 = factory_specs[0].0.clone();
        }
        if devel_specs.is_empty() {
            return Err(unreadable_spec_evr(devel_project, devel_package));
        }
        if factory_specs.is_empty() {
            return Err(unreadable_spec_evr(FACTORY_PROJECT, package));
        }
        let judgement = crate::downgrade_policy::judge_downgrade(
            &devel_specs,
            Some(&factory_specs),
            Some(package),
            Some(FACTORY_PROJECT),
            downgrade_overrides,
        );
        if !judgement.downgrades.is_empty() {
            // The refusal reason travels in the returned
            // input, not only to stderr: the IN-FACTORY
            // verdict's reason must name the downgrade, not
            // claim Factory's files are current.
            let reason = judgement.downgrades.join("; ");
            eprintln!("forward: {package} not forwarded: {reason}");
            (false, Some(reason))
        } else if !judgement.unknowns.is_empty() || judgement.skipped.is_some() {
            // Unjudgeable, or no comparison ran at all over
            // disjoint spec sets: partial evidence never
            // forwards.
            return Err(unreadable_spec_evr(devel_project, devel_package));
        } else {
            for allowed in &judgement.allowed {
                eprintln!("forward: {allowed}");
            }
            (
                !judgement.newer.is_empty() || !judgement.allowed.is_empty(),
                None,
            )
        }
    } else {
        (false, None)
    };
    // The devel relation: the lookup says which project and
    // package are Factory's devel pair for the package. The full
    // pair is compared here: a submitter candidate may predate a
    // rename (Factory/foo moving from P/bar to P/baz), so a
    // project match alone does not make this candidate Factory's
    // devel package — the mapped package must match too, or the
    // candidate reads NotFactoryDevel and the gate refuses with
    // WrongDevel instead of filing the wrong source. The live
    // filing path never re-reads the mapping, so the check must
    // live here; `forward_check::check_forward` additionally
    // re-reads the mapping after its inputs to catch a change
    // mid-check.
    let devel = match gateway.devel_project(FACTORY_PROJECT, package) {
        Ok(Some((project, mapped_package)))
            if project == devel_project && mapped_package == devel_package =>
        {
            DevelRelation::FactoryDevel
        }
        Ok(Some(_)) => DevelRelation::NotFactoryDevel,
        // No recorded devel: only a known Factory devel
        // project (devel-whitelist or devel-packages mapping
        // value, geectl's strict membership read) proceeds;
        // a plausible devel-shaped name is not membership and
        // upstream check_source declines the filing. A failed
        // membership read defers fail-closed.
        Ok(None) => {
            if gateway.factory_devel_membership_allows(devel_project)? {
                DevelRelation::NoContradiction
            } else {
                DevelRelation::UnknownDevelProject
            }
        }
        Err(err) => return Err(err),
    };
    // The new-package ownership judgement, on the raw owners
    // before group expansion names members instead of the
    // group: a forward that would introduce the package to
    // Factory files only when the devel pair's effective
    // bugowner and maintainer roles each carry a live holder
    // (the shared ownership judge — the same rule the worker
    // gate leg applies where a plan resolves). This path
    // knows the devel pair from the review binding, so a
    // package absent from Factory — no Factory meta, no
    // worker plan — is judged here, where its introduction
    // is filed. A package Factory already holds introduces
    // nothing and is not judged; a gone devel package reads
    // GONE before ownership.
    let raw_owners = gateway.owners(devel_project, devel_package)?;
    // The owners, group-expanded: a group reviewer counts for every
    // member, never for the group id itself (the group-id==login
    // collision grants nothing). The raw owners stay for the
    // ownership judgement below, which names groups as groups.
    let owners = expand_owners(gateway, raw_owners.clone())?;
    // The OBS project maintainers: the project-level maintainer
    // persons of the devel project and its ancestors. The owner
    // search walks the ancestry, so an ancestor project's
    // maintainers maintain this project too: the
    // ancestor-inclusive definition is canonical, matching
    // geectl's `ObsClient::project_maintainers` and discovery's
    // `ProjectMetaRead::project_maintainers`.
    let mut project_maintainers: Vec<String> = owners
        .iter()
        .filter(|owner| owner.package.is_none())
        .flat_map(|owner| owner.persons.iter())
        .filter(|role| role.role == "maintainer")
        .map(|role| role.name.clone())
        .collect();
    // The git leg: the scmsync URL names the repo; a package entry
    // in its _maintainership.json is package maintainership of this
    // package, alongside the OBS package-scoped owners. A missing
    // file abstains; a failed read fails the gate.
    let mut git_package_maintainers = Vec::new();
    if let Some(url) = gateway.package_scmsync(devel_project, devel_package)? {
        // The endpoint binds before any coordinate is read: a
        // malformed endpoint abstains here, so no
        // maintainership read can occur for it. A bare path
        // names no endpoint and is read as-is, like the hygiene
        // leg. The git leg reuses this gateway's Gitea instance:
        // a scmsync URL on another endpoint must not read that
        // instance's maintainership for this repo — and must not
        // 404 into an abstain that silently drops the leg. A
        // mismatch abstains the leg, like an unparsable URL: the
        // forward is deferred, never decided on another
        // instance's maintainership. A named URL with no provable
        // client identity abstains the same way.
        match crate::obs_gateway::scmsync_endpoint(&url) {
            crate::obs_gateway::ScmsyncEndpoint::Malformed => {
                eprintln!(
                    "warning: scmsync URL has a malformed endpoint for {}/{}; git leg abstains",
                    devel_project, devel_package
                );
                return Ok(None);
            }
            crate::obs_gateway::ScmsyncEndpoint::Named(url_endpoint) => {
                // The binding is proven, never assumed: a named
                // URL with no provable client identity abstains
                // the same way a proven mismatch does.
                match crate::obs_gateway::bind_scmsync_endpoint(
                    &url_endpoint,
                    gateway.gitea_endpoint(),
                ) {
                    crate::obs_gateway::ScmsyncBinding::Bound => {}
                    crate::obs_gateway::ScmsyncBinding::Mismatch(gateway_endpoint) => {
                        eprintln!(
                            "warning: scmsync URL endpoint {url_endpoint} does not match Gitea endpoint {gateway_endpoint} for {}/{}; git leg abstains",
                            devel_project, devel_package
                        );
                        return Ok(None);
                    }
                    crate::obs_gateway::ScmsyncBinding::Unproven => {
                        eprintln!(
                            "warning: no provable Gitea endpoint to match scmsync URL endpoint {url_endpoint} for {}/{}; git leg abstains",
                            devel_project, devel_package
                        );
                        return Ok(None);
                    }
                }
            }
            crate::obs_gateway::ScmsyncEndpoint::BarePath => {}
        }
        let Some((owner, repo)) = crate::obs_gateway::scmsync_owner_repo(&url) else {
            return Ok(None);
        };
        match gateway.maintainership(&owner, &repo) {
            Ok(maintainership) => {
                project_maintainers.extend(expand_maintainers(
                    gateway,
                    &maintainership.project_maintainers(),
                )?);
                git_package_maintainers = match maintainership.package_maintainers(devel_package) {
                    Ok(names) => expand_maintainers(gateway, &names)?,
                    Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
                    Err(err) => return Err(err),
                };
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        // The workflow reviewers decide the reviewer role before
        // the OBS role: a scmsync workflow review is the binding one.
        let workflow_reviewers = gateway.workflow_reviewers(&owner, &repo)?;
        let reviewer_role = if !workflow_reviewers.is_empty() {
            ReviewerRole::ScmsyncWorkflow
        } else {
            gateway.reviewer_role(devel_project, devel_package)?
        };
        let ownership = forward_ownership(
            gateway,
            &raw_owners,
            devel_package,
            acting_login,
            devel_exists,
            in_factory,
            &git_package_maintainers,
        )?;
        return build_forward_input_with_role(
            gateway,
            devel_project,
            devel_package,
            package,
            acting_login,
            submitted_not_landed,
            devel_declined,
            fixable_hold,
            devel_exists,
            in_factory,
            factory_files_older,
            factory_downgrade_reason,
            devel,
            link_exception,
            owners,
            project_maintainers,
            git_package_maintainers,
            reviewer_role,
            ownership,
        );
    }
    let ownership = forward_ownership(
        gateway,
        &raw_owners,
        devel_package,
        acting_login,
        devel_exists,
        in_factory,
        &git_package_maintainers,
    )?;
    let reviewer_role = gateway.reviewer_role(devel_project, devel_package)?;
    build_forward_input_with_role(
        gateway,
        devel_project,
        devel_package,
        package,
        acting_login,
        submitted_not_landed,
        devel_declined,
        fixable_hold,
        devel_exists,
        in_factory,
        factory_files_older,
        factory_downgrade_reason,
        devel,
        link_exception,
        owners,
        project_maintainers,
        git_package_maintainers,
        reviewer_role,
        ownership,
    )
}

/// The forward ownership judgement: the shared judge over
/// the raw OBS owners plus the git file's package
/// maintainers as package-scoped maintainer holders (an
/// unread `@group` name is the group holder it names).
/// Judged only for a package Factory does not hold yet and
/// the devel package exists; anything else introduces
/// nothing here and passes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn forward_ownership(
    gateway: &dyn ObsGateway,
    raw_owners: &[Owner],
    devel_package: &str,
    acting_login: &str,
    devel_exists: bool,
    in_factory: bool,
    git_package_maintainers: &[String],
) -> Result<ForwardOwnership, GeectlError> {
    if !devel_exists || in_factory {
        return Ok(ForwardOwnership::Pass);
    }
    let mut owners = raw_owners.to_vec();
    if !git_package_maintainers.is_empty() {
        let mut persons = Vec::new();
        let mut groups = Vec::new();
        for name in git_package_maintainers {
            match name.strip_prefix('@') {
                Some(group) => groups.push(NamedRole {
                    name: group.to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }),
                None => persons.push(NamedRole {
                    name: name.clone(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }),
            }
        }
        owners.push(Owner {
            root_project: String::new(),
            project: String::new(),
            package: Some(devel_package.to_string()),
            persons,
            groups,
        });
    }
    Ok(
        match ownership_outcome_for_owners(
            gateway,
            &owners,
            devel_package,
            Some(acting_login).filter(|login| !login.trim().is_empty()),
        )? {
            CheckOutcome::Pass => ForwardOwnership::Pass,
            CheckOutcome::Fail { reason } => ForwardOwnership::Refused(reason),
            CheckOutcome::Unknown { reason } => ForwardOwnership::Unread(reason),
            // The judge only passes, fails, or reads unknown;
            // anything else is unproven, never a pass.
            other => ForwardOwnership::Unread(format!("ownership judge read {other:?}")),
        },
    )
}

/// Align the forward gate's "has a maintainer" with the
/// ownership leg's liveness rule: a package-scoped maintainer
/// holder counts only when live (a `confirmed` person, or a
/// group with an active member; git-file names are persons).
/// Proven-dead holders are stripped before the gate input is
/// built, so a package whose only maintainer is gone reads as
/// having none and the project-maintainer leg can open —
/// instead of a dead name blocking autoforward here and only
/// refusing at the ownership leg. An unread holder still
/// counts (fail-closed: the maintainer-decision path, never
/// an opened leg on an unread name), and the acting login
/// needs no read: authentication already proves that holder
/// live. Reads stop at the first live-or-unread holder: past
/// it, dead holders beside it change neither gate leg.
pub(crate) fn strip_proven_dead_package_maintainers(
    gateway: &dyn ObsGateway,
    devel_package: &str,
    acting_login: &str,
    owners: &mut [Owner],
    git_package_maintainers: &mut Vec<String>,
) -> Result<(), GeectlError> {
    let mut persons: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    for owner in owners.iter() {
        if owner.package.as_deref() != Some(devel_package) {
            continue;
        }
        for role in &owner.persons {
            if role.role == "maintainer" && !role.name.trim().is_empty() {
                persons.push(role.name.clone());
            }
        }
        for role in &owner.groups {
            if role.role == "maintainer" && !role.name.trim().is_empty() {
                groups.push(role.name.clone());
            }
        }
    }
    for name in git_package_maintainers.iter() {
        if name.trim().is_empty() {
            continue;
        }
        // An unread git `@group` kept its name through
        // expansion: classify it as the group holder it is.
        match name.strip_prefix('@') {
            Some(group) => groups.push(group.to_string()),
            None => persons.push(name.clone()),
        }
    }
    if persons.iter().any(|name| name == acting_login) {
        return Ok(());
    }
    let mut person_cache: std::collections::BTreeMap<String, PersonLookup> =
        std::collections::BTreeMap::new();
    let mut group_cache: std::collections::BTreeMap<String, GroupLookup> =
        std::collections::BTreeMap::new();
    for name in &persons {
        match person_liveness(gateway, &mut person_cache, name)? {
            PersonLookup::Active | PersonLookup::Unread { .. } => return Ok(()),
            PersonLookup::Inactive { .. } | PersonLookup::Missing => {}
        }
    }
    for name in &groups {
        match group_liveness(gateway, &mut person_cache, &mut group_cache, name)? {
            GroupLookup::Members(_) => return Ok(()),
            GroupLookup::Unread { .. } => return Ok(()),
            GroupLookup::Empty | GroupLookup::NoActiveMembers | GroupLookup::Missing => {}
        }
    }
    // Every named package maintainer is proven dead (or none
    // is named): strip them so the gate reads no maintainer.
    for owner in owners.iter_mut() {
        if owner.package.as_deref() != Some(devel_package) {
            continue;
        }
        owner.persons.retain(|role| role.role != "maintainer");
        owner.groups.retain(|role| role.role != "maintainer");
    }
    git_package_maintainers.clear();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_forward_input_with_role(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    acting_login: &str,
    submitted_not_landed: bool,
    devel_declined: bool,
    fixable_hold: bool,
    devel_exists: bool,
    in_factory: bool,
    factory_files_older: bool,
    factory_downgrade_reason: Option<String>,
    devel: DevelRelation,
    link_exception: bool,
    mut owners: Vec<Owner>,
    project_maintainers: Vec<String>,
    mut git_package_maintainers: Vec<String>,
    reviewer_role: ReviewerRole,
    ownership: ForwardOwnership,
) -> Result<Option<ForwardInputs>, GeectlError> {
    strip_proven_dead_package_maintainers(
        gateway,
        devel_package,
        acting_login,
        &mut owners,
        &mut git_package_maintainers,
    )?;
    let project_maintainers: std::collections::BTreeSet<String> =
        project_maintainers.into_iter().collect();
    let git_package_maintainers: std::collections::BTreeSet<String> =
        git_package_maintainers.into_iter().collect();
    let gate_input = gate_input_from_authority(
        devel_project,
        devel_package,
        true,
        devel,
        link_exception,
        acting_login,
        &owners,
        &project_maintainers,
        &git_package_maintainers,
        reviewer_role,
    );
    let gate = autoforward_gate(&gate_input);
    // The open forwards: the record's own open forward, and any
    // foreign one (which blocks with a maintainer decision).
    let open_ids = gateway.open_requests_for_package(devel_project, devel_package)?;
    if open_ids.len() > 50 {
        // Too many open requests to judge: undecidable — the
        // caller defers the candidate instead of stamping UNKNOWN.
        return Ok(None);
    }
    let mut open_own = false;
    let mut open_foreign = false;
    for open_id in &open_ids {
        let request = gateway.show_request(open_id)?;
        if !is_forward_to_factory(&request, devel_project, devel_package, factory_package) {
            continue;
        }
        if request.creator == acting_login {
            open_own = true;
        } else {
            open_foreign = true;
        }
    }
    // The declined forwards, in the server's order: a declined own
    // forward is MINE-DECLINED, unless the newest one's revision
    // no longer carries the current tree — the package changed
    // since the decline, so the decision folds the fixed decline
    // into DUE. A declined foreign one asks either way: DECLINED
    // when the newest one's revision carries the current tree,
    // FOREIGN-DECLINED when it is older. Own and foreign facts
    // travel separately: collapsing them into one state dropped
    // the foreign decline when the own decline read fixed. A
    // truncated page leaves the state undecidable: the caller
    // defers the candidate instead of stamping UNKNOWN.
    let (declined, declined_truncated) = search_requests(
        gateway,
        devel_project,
        devel_package,
        &[RequestState::Declined],
    )?;
    if declined_truncated {
        return Ok(None);
    }
    let mut declined_own = false;
    let mut declined_foreign = false;
    for request in &declined {
        if !is_forward_to_factory(request, devel_project, devel_package, factory_package) {
            continue;
        }
        if request.creator == acting_login {
            declined_own = true;
        } else {
            declined_foreign = true;
        }
    }
    // The newest own decline's pinned revision: the search
    // returns the server's order, which carries no newest-first
    // promise, so the newest is picked by request number, not by
    // position — an older own decline listed first must not
    // shadow a newer one.
    let declined_own_source_rev = newest_declined_source_rev(
        &declined,
        devel_project,
        devel_package,
        factory_package,
        acting_login,
        true,
    );
    let declined_foreign_source_rev = newest_declined_source_rev(
        &declined,
        devel_project,
        devel_package,
        factory_package,
        acting_login,
        false,
    );
    // The accepted forwards: one accepted forward to Factory means
    // the package was already forwarded. A truncated page leaves
    // `factory_ever_held` unknown (the decision fails closed to
    // UNKNOWN for a package new to Factory); a found forward still
    // counts.
    let (accepted, accepted_truncated) = search_requests(
        gateway,
        devel_project,
        devel_package,
        &[RequestState::Accepted],
    )?;
    let accepted_forward = accepted.iter().any(|request| {
        is_forward_to_factory(request, devel_project, devel_package, factory_package)
    });
    // The ever-held evidence is package-level, not name-level: an
    // accepted forward to Factory under another name, confirmed by
    // the mapping, proves Factory held this package — the judged
    // name is unheld, but the package is not new to Factory, so a
    // first revision of yours no longer reads DUE under it.
    let held_under_other_name = factory_held_under_other_name(
        gateway,
        devel_project,
        devel_package,
        &accepted,
        factory_package,
    )?;
    let factory_ever_held = if held_under_other_name {
        Some(true)
    } else if accepted_truncated {
        None
    } else {
        Some(accepted_forward)
    };
    let declined_fixed = if declined_own && !accepted_forward && !open_own {
        declined_own_fixed(
            gateway,
            devel_project,
            devel_package,
            declined_own_source_rev.as_deref(),
            devel_exists,
        )?
    } else {
        false
    };
    // The foreign decline's current-ness, judged like the own
    // decline's fixed-ness: the newest foreign decline's pinned
    // revision carrying the current tree is DECLINED, an older
    // or unpinned one is FOREIGN-DECLINED. A failed carries read
    // is an error, never older: guessing older would still ask,
    // but with the wrong verdict and reason.
    let declined_foreign_current =
        if declined_foreign && !accepted_forward && !open_own && devel_exists {
            match declined_foreign_source_rev.as_deref() {
                Some(rev) => gateway.source_revision_carries_current(
                    devel_project,
                    devel_package,
                    Some(rev),
                )?,
                None => false,
            }
        } else {
            false
        };
    let forward = if accepted_forward {
        ForwardState::Forwarded
    } else if open_own {
        ForwardState::OpenOwn
    } else if declined_own {
        ForwardState::DeclinedOwn {
            fixed: declined_fixed,
        }
    } else {
        ForwardState::None
    };
    let input = ForwardInput {
        package_exists: devel_exists,
        in_factory,
        factory_files_older,
        factory_downgrade_reason,
        // The first devel revision's source history, for
        // new-to-Factory forwards: a failed log or show read is
        // an error, never UNKNOWN and never a guess. A gone devel
        // package skips the lookup entirely — there is no log to
        // read, and a NotFound must not preempt the GONE verdict
        // the absence decides.
        first_revision_by_own_accepted: first_revision_by_own_accepted(
            gateway,
            devel_project,
            devel_package,
            devel_exists,
            in_factory,
            acting_login,
        )?,
        factory_ever_held,
        forward,
        declined_foreign: declined_foreign && !declined_foreign_current,
        declined_foreign_current,
        devel_declined,
        submitted_not_landed,
        maintainer_decision_needed: open_foreign,
        gate,
        ownership,
        fixable_hold,
    };
    Ok(Some(ForwardInputs {
        gate: gate_input,
        forward: input,
    }))
}

/// The source revision a forward's Submit action pins, if any:
/// the revision the decline judged. The package, the project,
/// and the Factory target match together on the same action: a
/// multi-action request can carry another package's forward, and
/// its revision is not this package's decline. The Factory
/// package is the action's target package, the source name when
/// the action names none: a decline for the other alias sharing
/// this devel source must not supply this package's revision. A
/// forward with no pinned revision carries none, and the decline
/// never reads fixed.
pub(crate) fn forward_submit_source_rev(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
) -> Option<String> {
    request.actions.iter().find_map(|action| match action {
        RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project: Some(target),
            target_package,
            ..
        } if target == FACTORY_PROJECT
            && source_package == devel_package
            && is_branch_of(source_project, devel_project)
            && target_package.as_deref().unwrap_or(source_package) == factory_package =>
        {
            source_rev.clone()
        }
        _ => None,
    })
}

/// The newest declined forward's pinned source revision, if
/// any, on one side of the history (`own` selects the acting
/// login's declines, otherwise everyone else's): the search
/// returns the server's order, which carries no newest-first
/// promise, so the newest is picked by request number — request
/// numbers grow with creation, so the highest number is the
/// newest decline. An older decline listed first must not
/// shadow a newer one. The newest is picked among the requests
/// that forward this Factory package: a newer decline for
/// another package — or for the other alias sharing this devel
/// source — never supplies this package's pin.
pub(crate) fn newest_declined_source_rev(
    declined: &[Request],
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    acting_login: &str,
    own: bool,
) -> Option<String> {
    declined
        .iter()
        .filter(|request| {
            is_forward_to_factory(request, devel_project, devel_package, factory_package)
                && (request.creator == acting_login) == own
        })
        .max_by_key(|request| request.id)
        .and_then(|request| {
            forward_submit_source_rev(request, devel_project, devel_package, factory_package)
        })
}

/// Whether the newest declined own forward's revision still
/// carries the current tree: a revision that no longer carries
/// means the package changed since the decline, so the decline
/// is fixed. A missing revision or an absent devel package reads
/// unfixed: the gateway reports an absent package as not carried
/// (Ok(false)), which is not a change, so the existence the
/// caller already established decides it. A revision that still
/// carries reads unfixed too. A failed carries read is an error,
/// never unfixed: the caller fails closed on it instead of
/// stamping MINE-DECLINED over a decline whose fixed-ness was
/// never read.
pub(crate) fn declined_own_fixed(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    declined_own_source_rev: Option<&str>,
    devel_exists: bool,
) -> Result<bool, GeectlError> {
    if !devel_exists {
        return Ok(false);
    }
    match declined_own_source_rev {
        Some(rev) => {
            Ok(!gateway.source_revision_carries_current(devel_project, package, Some(rev))?)
        }
        None => Ok(false),
    }
}

/// Whether the first devel revision of a package came from an
/// accepted request of yours: the devel package log's oldest
/// entry names the request that filed it, and the request's
/// state and creator settle it. Only for packages Factory does
/// not hold yet that still exist in devel. The Factory log cannot
/// answer this: a package Factory does not hold has no Factory
/// history to read; a gone devel package has no log to read, and
/// the GONE verdict decides on its absence instead. A failed log
/// or show read is an error, never a guess — the caller fails
/// closed on it instead of stamping UNKNOWN over a verdict it
/// never judged. None when the check does not apply (Factory
/// holds the package, or the devel package is gone) or the devel
/// log is empty; no request id, or a request that is not accepted
/// or not yours, is Some(false).
pub(crate) fn first_revision_by_own_accepted(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    devel_exists: bool,
    in_factory: bool,
    acting_login: &str,
) -> Result<Option<bool>, GeectlError> {
    if in_factory || !devel_exists {
        return Ok(None);
    }
    let log = gateway.package_log(devel_project, package)?;
    let Some(first) = log.last() else {
        return Ok(None);
    };
    let Some(request_id) = first.request_id.as_deref() else {
        return Ok(Some(false));
    };
    let request = gateway.show_request(request_id)?;
    Ok(Some(
        request.state.name == RequestState::Accepted && request.creator == acting_login,
    ))
}

/// Whether Factory holds this devel source under another Factory
/// name, from two evidence sources. The accepted-forward leg: an
/// accepted forward to that name, confirmed by the mapping
/// answering back this devel pair. The accepted leg matches
/// forwards by the judged Factory name, so a rename — Factory/foo
/// from this source, judged under the unheld name bar — would
/// otherwise read `factory_ever_held` as `Some(false)` while the
/// first revision reads `Some(true)`, and the decision would file
/// a duplicate under bar. The mapping confirmation is the reverse
/// lookup the alias resolver cannot do on its own: a target whose
/// mapping is silent, gone, or remapped is stale rename history,
/// never held evidence — so a legitimate rename re-filing under a
/// new name still reads never-held. A confirmed target is
/// affirmative held evidence even on a truncated page: truncation
/// threatens only the negative claim, never a found forward.
/// The current-reverse-mapping leg: the Factory packages whose
/// devel is this pair right now. A rename from a previous devel
/// name leaves its forward under that name, invisible to the
/// source-package search — Factory/foo forwarded from Q/foo, its
/// devel link since changed to this pair — so the accepted leg
/// never sees it; the live mapping still names the pair, so the
/// source is held under foo and never reads never-held. Either
/// leg confirming is affirmative held evidence.
pub(crate) fn factory_held_under_other_name(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    accepted: &[Request],
    factory_package: &str,
) -> Result<bool, GeectlError> {
    // The current reverse mapping first: it needs no forward
    // history at all, so a rename whose forward came from a
    // previous devel name is still caught through the live mapping.
    for name in gateway.factory_packages_for_devel(devel_project, devel_package)? {
        if name != factory_package {
            return Ok(true);
        }
    }
    let mut targets: Vec<String> = Vec::new();
    for request in accepted {
        for target in forward_target_packages(request, devel_project, devel_package) {
            if target != factory_package && !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    for target in targets {
        if gateway.devel_project(FACTORY_PROJECT, &target)?
            == Some((devel_project.to_string(), devel_package.to_string()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The forward state of one request: a submit action targeting
/// Factory, from the devel project or a branch of it, for this
/// package. Other actions (deletes, role grants) are not
/// forwards, a same-named package forwarded from another devel
/// project is not this package's forward, and a multi-action
/// request's forward for another package is not this package's
/// forward either — the package, the project, and the Factory
/// target match together on the same action. The Factory package
/// is the action's target package: two Factory packages sharing
/// one devel source (aliases) are distinct forwards, so a
/// request forwarding the source to the other alias is not this
/// package's forward. An action naming no target package
/// forwards under the source name, so the omitted target reads
/// as the source package.
pub(crate) fn is_forward_to_factory(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
) -> bool {
    request.actions.iter().any(|action| {
        matches!(action, RequestAction::Submit { target_project: Some(target), source_project, source_package, target_package, .. } if target == FACTORY_PROJECT && source_package == devel_package && is_branch_of(source_project, devel_project) && target_package.as_deref().unwrap_or(source_package) == factory_package)
    })
}

/// One page of requests for a package in the given states, with its
/// truncation flag. The search scopes by source package and the
/// results filter by source project, like the hygiene
/// ever-integrated check: a same-named package forwarded from
/// another devel project must not poison this package's Forwarded
/// and Declined verdicts. A failed search is an error: the caller
/// decides whether it reads UNKNOWN or defers the candidate.
pub(crate) fn search_requests(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    states: &[RequestState],
) -> Result<(Vec<Request>, bool), GeectlError> {
    let mut search = RequestSearch::new();
    search = search.source_packages(vec![package.to_string()]);
    search = search.states(states.to_vec());
    search = search.limit(100);
    let found = gateway.search_requests(&search)?;
    let truncated = found.len() >= 100;
    let found = found
        .into_iter()
        .filter(|request| {
            // The server filters by the requested states; narrow
            // client-side too, so a gateway returning unfiltered
            // rows cannot let a declined forward also read as
            // accepted (or the reverse).
            if !states.contains(&request.state.name) {
                return false;
            }
            request.actions.iter().any(|action| match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    ..
                } => source_package == package && is_branch_of(source_project, devel_project),
                _ => false,
            })
        })
        .collect();
    Ok((found, truncated))
}

/// The owners with their groups expanded into persons: a group
/// maintainer counts for every member, with the group's role, and
/// the group id itself never appears as a person. A missing
/// group is proven-dead and expands to nobody — the liveness
/// rule the ownership leg judges by. An unread group stays
/// unexpanded in the groups list: it still counts as a named
/// holder (fail-closed), grants no identity, and the forward
/// strip classifies it unread. An auth failure propagates.
pub(crate) fn expand_owners(
    gateway: &dyn ObsGateway,
    owners: Vec<Owner>,
) -> Result<Vec<Owner>, GeectlError> {
    let mut expanded = Vec::new();
    for mut owner in owners {
        // A proven-missing group is dropped, not kept: keeping
        // it would make the liveness strip query it again and
        // a transient second failure would classify a proven
        // absence as an unread holder. Only a genuinely
        // unread group stays, as a named holder.
        let mut kept_groups = Vec::new();
        for group in owner.groups.clone() {
            let members = match gateway.group_members(&group.name) {
                Ok(members) => members,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) if err.kind() == ErrorKind::AuthFailed => return Err(err),
                Err(_) => {
                    kept_groups.push(group);
                    continue;
                }
            };
            for member in members {
                owner.persons.push(NamedRole {
                    name: member,
                    role: group.role.clone(),
                    email: None,
                    realname: None,
                });
            }
            kept_groups.push(group);
        }
        owner.groups = kept_groups;
        expanded.push(owner);
    }
    Ok(expanded)
}

/// A maintainership name list with its `@group` entries expanded
/// into members. A missing group is proven-dead and expands to
/// nobody; an unread group keeps its `@group` name, which
/// grants no identity and which the forward liveness strip
/// classifies as an unread group holder. An auth failure
/// propagates.
pub(crate) fn expand_maintainers(
    gateway: &dyn ObsGateway,
    names: &[String],
) -> Result<Vec<String>, GeectlError> {
    let mut expanded = Vec::new();
    for name in names {
        if let Some(group) = name.strip_prefix('@') {
            match gateway.group_members(group) {
                Ok(members) => expanded.extend(members),
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) if err.kind() == ErrorKind::AuthFailed => return Err(err),
                Err(_) => expanded.push(name.clone()),
            }
        } else {
            expanded.push(name.clone());
        }
    }
    Ok(expanded)
}

/// The error for a package whose spec carries no judgeable
/// EVR: the spec file is missing, or its epoch/version is
/// missing or malformed, or an epoch+version tie leaves the
/// release unjudgeable, so the forward input cannot be built.
/// The caller defers the candidate (the recorded verdict
/// stands) instead of stamping UNKNOWN over it.
pub(crate) fn unreadable_spec_evr(project: &str, package: &str) -> GeectlError {
    store_error(&format!(
        "cannot read the spec EVR for {package} in {project}: the spec carries no judgeable Epoch:/Version:/Release:"
    ))
}

/// Escalate a forward candidate: record the escalation on the
/// review record and save it. The one forward-escalation rule
/// the three `file_forward` escalate sites read — a fatal build
/// error, an open-submit duplicate, and a foreign-open forward
/// all escalate the same way.
pub(crate) fn escalate_forward(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    reason: String,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // The escalation consumes a standing forward intent, so the
    // reason names it: the human sees the possibly-landed POST
    // the intent recorded, on every escalate site.
    let reason =
        match ReviewQueue::new(queue).action_intent(&candidate.instance, &candidate.reference) {
            Some(intent) => format!("{reason}; unreconciled action intent: {intent}"),
            None => reason,
        };
    let mut reviews = ReviewQueue::new(queue);
    reviews.escalate(
        &candidate.instance,
        &candidate.reference,
        &reason,
        None,
        &candidate.fingerprint,
    );
    save_reviews(&mut reviews, dry_run)?;
    Ok(ForwardOutcome::Escalated(reason))
}

/// How a landed forward records on the review record:
/// the filed path (verdict spent), an exact reconcile
/// (verdict observed, intent cleared with the id), or the
/// filed decision alone (the DUE re-file records no mark
/// or cooldown for the filing it is about to supersede).
#[derive(Clone, Copy)]
pub(crate) enum ForwardFiledMark {
    Filed,
    Reconciled,
    DecisionOnly,
}

/// Stage a landed forward's filed id, its filed decision
/// and — when the landing escalates (an unwaived finding, a
/// foreign duplicate, an ambiguous exact reconcile) — the
/// escalation reason, then persist all of it in ONE save.
/// `record_self_filed` clears the pending intent, so saving
/// it before the escalation is staged would leave, on a
/// crash or a failed second save, an apparently ordinary
/// successful filing with the revoke/duplicate instruction
/// lost. Staging first means the first durable save either
/// carries the id and the escalation together or neither,
/// and the intent still stands for reconciliation. Returns
/// the escalation reason as recorded (a standing intent it
/// consumes is named in it, like `escalate_forward`).
pub(crate) fn stage_forward_filed(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    id: &str,
    mark: ForwardFiledMark,
    escalate_reason: Option<String>,
    dry_run: &DryRun,
) -> Result<Option<String>, GeectlError> {
    let reason = escalate_reason.map(|reason| {
        if reason.contains("unreconciled action intent:") {
            reason
        } else {
            match ReviewQueue::new(queue).action_intent(&candidate.instance, &candidate.reference) {
                Some(intent) => format!("{reason}; unreconciled action intent: {intent}"),
                None => reason,
            }
        }
    });
    {
        let mut reviews = ReviewQueue::new(queue);
        match mark {
            ForwardFiledMark::Filed => {
                reviews.record_self_filed(
                    &candidate.instance,
                    &candidate.reference,
                    id,
                    now_unix(),
                    dry_run,
                );
            }
            ForwardFiledMark::Reconciled => {
                reviews.record_self_filed_reconciled(
                    &candidate.instance,
                    &candidate.reference,
                    id,
                    now_unix(),
                    dry_run,
                );
            }
            ForwardFiledMark::DecisionOnly => {}
        }
        if let Some(reason) = &reason {
            reviews.escalate(
                &candidate.instance,
                &candidate.reference,
                reason,
                None,
                &candidate.fingerprint,
            );
        }
        // Write back without saving: the decision below and
        // this record land in the one save that follows.
        reviews.write_back();
    }
    // A fresh filing always records its decision: two
    // forwards filed in one run are two cap/audit entries
    // even when they land under one id. Only a reconcile
    // re-reading an exact filing dedups against the ledger,
    // so it cannot re-date that filing into a later cap day.
    let recorded = !matches!(mark, ForwardFiledMark::Filed)
        && queue.decisions().iter().any(|decision| {
            decision.decision == "filed"
                && decision.landed_id.as_deref() == Some(id)
                && instance_key(&decision.instance) == instance_key(&candidate.instance)
        });
    if !recorded {
        queue.record_decision(
            DecisionRecord {
                package: candidate.package.clone(),
                decision: "filed".to_string(),
                landed_id: Some(id.to_string()),
                at: now_iso(),
                instance: candidate.instance.clone(),
            },
            dry_run,
        );
    }
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after forwarding {}: {err}",
            candidate.package
        ))
    })?;
    Ok(reason)
}

/// The forward that is exactly this filing in one of `states`,
/// if one stands: a single submit action matching the generated
/// forward payload — source the devel project itself (never a
/// branch of it) and package, target Factory under the judged
/// Factory name, no cleanup or other accept option the payload
/// never sets — created by the acting login (no proven login
/// refuses the lookup), carrying the filing's description,
/// no title/priority/
/// accept-at metadata, not superseded. The general
/// `is_forward_to_factory` verdict detection stays loose (a
/// hand-filed branch forward still reads as a forward); exact
/// adoption does not. The filed-foreign arm judges the open
/// states; the ambiguous reconcile judges the states its
/// verdict can mask. More than one exact match is ambiguous:
/// which one this POST landed is undecidable, but one filing
/// landed, so the caller records one exact id for the cap and
/// escalates naming them all.
/// Whether `request` is exactly the forward filing the payload
/// generates: every `Request` and `RequestAction::Submit` field
/// judged or named — creator (the acting login; the caller
/// refuses the lookup outright with no proven acting
/// identity, so this leg never abstains), description, no
/// title/priority/accept-at, state in `states` and not
/// superseded (who/when/approver/comment and reviews/history
/// are post-filing evolution, the id is the adopted output),
/// and the one submit action: source the devel project and
/// package exactly, target Factory and the judged Factory
/// package, sourceupdate unset or update (the payload files
/// without cleanup), neither updatelink nor makeoriginolder,
/// no acceptinfo, and the pinned source revision equal to
/// `expected_source_rev`: the payload pins the reviewed tree's
/// expanded identity, so an otherwise-exact forward pinning an
/// older tree — or no revision — is a lookalike, never this
/// filing adopted as done (the direct-submit sibling judges
/// its pin the same way).
#[allow(clippy::too_many_arguments)]
pub(crate) fn exact_forward_request(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    description: &str,
    acting_login: &str,
    states: &[RequestState],
    expected_source_rev: &str,
) -> bool {
    let Request {
        id: _,
        creator,
        title,
        description: request_description,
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
        || request_description != description
        || !states.contains(&state.name)
        || state.superseded_by.is_some()
    {
        return false;
    }
    if creator != acting_login {
        return false;
    }
    let [action] = actions.as_slice() else {
        return false;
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
        return false;
    };
    source_rev
        .as_deref()
        .is_some_and(|rev| rev.eq_ignore_ascii_case(expected_source_rev))
        && source_project == devel_project
        && source_package == devel_package
        && target_project.as_deref() == Some(FACTORY_PROJECT)
        && target_package.as_deref() == Some(factory_package)
        && matches!(sourceupdate, None | Some(SourceUpdate::Update))
        && !*updatelink
        && !*makeoriginolder
        && acceptinfo.is_none()
}

/// Why the expected forward pin could not be re-derived.
pub(crate) enum ForwardPinError {
    /// Deterministic: no binding revision, a git SHA, an
    /// unparsable or floating binding, or the pinned revision
    /// gone. Retrying re-derives the same answer forever, so
    /// the reconcile escalates like `build_forward_payload`'s
    /// Fatal arm instead of deferring.
    Unprovable(String),
    /// A read failed, or the pinned listing carries no
    /// expanded digest yet (an unsettled service can settle,
    /// as in `build_forward_payload`'s Retryable arm): the
    /// reconcile defers with the intent standing, and an auth
    /// failure stops the run.
    Read(GeectlError),
}

/// The source revision pin the ambiguous forward POST filed,
/// re-derived from the candidate's current binding for the
/// reconcile: a digest binding is the pin itself (the payload
/// pins the expanded identity the digest names); a numeric
/// binding pins the expanded identity of the tree at that
/// revision, read back from the pinned listing — only while
/// that listing's expansion does not float, since a floating
/// expansion's identity at POST time cannot be re-derived.
/// The re-derivation reads the current binding, so a binding
/// changed since the POST re-derives a different pin than
/// the POST filed: no exact match then proves only that no
/// forward pins the new binding's tree. Deterministic
/// failures are [`ForwardPinError::Unprovable`] and escalate;
/// read failures and a listing with no digest yet defer
/// with the intent standing instead of adopting a lookalike
/// blind or consuming the intent unread.
pub(crate) fn forward_expected_pin(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
) -> Result<String, ForwardPinError> {
    let unprovable = |detail: String| {
        ForwardPinError::Unprovable(format!(
            "cannot judge an exact forward for {}: {detail}",
            candidate.package
        ))
    };
    let head = candidate
        .binding_head
        .as_deref()
        .filter(|head| !head.is_empty())
        .ok_or_else(|| unprovable("the review binding names no source revision".to_string()))?;
    match RevisionSpec::parse(head) {
        Ok(RevisionSpec::Md5(_)) => Ok(head.to_string()),
        Ok(rev @ RevisionSpec::Rev(_)) => {
            let pinned = match gateway.source_tree_at_rev(
                &candidate.devel_project,
                &candidate.package,
                &rev,
            ) {
                Ok(pinned) => pinned,
                // The pinned revision is gone: deterministic,
                // like `build_forward_payload`'s Fatal arm.
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(unprovable(format!(
                        "the devel tree at the binding revision {head} is gone"
                    )));
                }
                Err(err) => return Err(ForwardPinError::Read(err)),
            };
            if pinned.expansion_floats {
                return Err(unprovable(format!(
                    "the binding revision {head} expands through a link or service, so the pin the POST filed cannot be re-derived"
                )));
            }
            match pinned.srcmd5 {
                Some(srcmd5) if crate::obs_gateway::is_srcmd5_digest(&srcmd5) => Ok(srcmd5),
                // No digest yet can settle: defer, as in
                // `build_forward_payload`'s Retryable arm.
                _ => Err(ForwardPinError::Read(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cannot judge an exact forward for {}: the devel tree at the binding revision {head} carries no expanded srcmd5",
                        candidate.package
                    ),
                ))),
            }
        }
        Ok(RevisionSpec::Sha(_)) => Err(unprovable(format!(
            "the binding revision {head:?} is a git SHA, not an OBS revision"
        ))),
        Err(_) => Err(unprovable(format!(
            "the binding revision {head:?} does not parse"
        ))),
    }
}

pub(crate) fn exact_forward(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    factory_package: &str,
    description: &str,
    states: &[RequestState],
    expected_source_rev: &str,
) -> Result<ExactOpenSr, GeectlError> {
    let acting_login = require_acting_login(gateway, "an exact forward")?;
    // The search narrows on exact legs only (source package,
    // Factory target, creator) so a long forward history
    // cannot truncate the exact forward out of the page; the
    // client filter below re-judges every leg.
    let search = RequestSearch::new()
        .source_packages(vec![candidate.package.clone()])
        .target_projects(vec![FACTORY_PROJECT.to_string()])
        .creators(vec![acting_login.clone()])
        .states(states.to_vec())
        .limit(100);
    let found = gateway.search_requests(&search)?;
    if found.len() >= 100 {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "too many requests for {}/{} to judge an exact forward",
                candidate.devel_project, candidate.package
            ),
        ));
    }
    let mut exact: Vec<String> = Vec::new();
    for request in &found {
        if !exact_forward_request(
            request,
            &candidate.devel_project,
            &candidate.package,
            factory_package,
            description,
            &acting_login,
            states,
            expected_source_rev,
        ) {
            continue;
        }
        let exact_id = request.id.to_string();
        if !exact.contains(&exact_id) {
            exact.push(exact_id);
        }
    }
    Ok(match exact.len() {
        0 => ExactOpenSr::None,
        1 => ExactOpenSr::Adopted(exact.remove(0)),
        _ => ExactOpenSr::Ambiguous(exact),
    })
}

pub(crate) fn file_forward(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    candidate: &ForwardCandidate,
    original: &Request,
    factory_package: &str,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // The daily SR cap bounds the run: forwards stop when the cap
    // is reached. The gate counts the dispatcher's reservations
    // too, so a forward never takes a slot a direct filing holds.
    if queue.no_sr_slot_left(config.daily_sr_cap) {
        return Ok(ForwardOutcome::CapStopped(
            crate::queue::DAILY_SR_CAP_REASON.to_string(),
        ));
    }
    // The payload files under the Factory name the live decision
    // judged — a renamed devel package submits under the Factory
    // name, never under the devel name the verdict never checked.
    let payload = match build_forward_payload(gateway, candidate, original, factory_package) {
        Ok(payload) => payload,
        Err(ForwardBuildError::Retryable(reason)) => {
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        Err(ForwardBuildError::Fatal(reason)) => {
            return escalate_forward(queue, candidate, reason, dry_run);
        }
        Err(ForwardBuildError::AuthFailed) => return Err(auth_error("OBS")),
    };
    // Record the durable filing intent immediately before the
    // POST, persisted: an ambiguous POST failure (or a crash)
    // retains it unresolved, and the next cycle's live
    // re-evaluation reconciles before any re-POST. A retained
    // intent from a previous ambiguous POST clears first: the
    // evaluation already reconciled it exactly (a fixed exact
    // decline records its cap count there), and the DUE verdict
    // proved no own open/accepted/declined-current forward
    // stands. No POST
    // without a durable intent. Dry-run plans, records nothing.
    if dry_run.live() {
        let mut reviews = ReviewQueue::new(queue);
        reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
        let recorded = reviews.record_forward_intent(
            &candidate.instance,
            &candidate.reference,
            &format!("{FORWARD_INTENT_PREFIX} for {}", candidate.package),
            dry_run,
        );
        if !recorded {
            let reason = format!(
                "cannot record the forward filing intent for {}; not filing without a durable intent",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        save_reviews_durable(&mut reviews, dry_run)?;
    }
    // Forwards file through the forward entry point: its
    // supersede is scoped to the payload's hop, and a foreign
    // open forward for the same hop is refused live, naming the
    // open request — the plain submit entry point runs neither
    // guard, so a forward never files through it.
    match gateway.file_forward(&payload, dry_run) {
        Ok(Some(filed)) => {
            // A filed forward counts toward the daily SR cap like a
            // direct filing: the count reads the durable mark
            // `record_self_filed` writes on the review record,
            // so a flooded decision ledger cannot drain it out of
            // the count. The `filed` decision stays as the
            // audit trail of what landed where. Both stage into
            // one save: a lost save loses the filed decision,
            // the `srs_filed_today` count, and the cooldown, so
            // the same forward would refile next cycle.
            stage_forward_filed(
                queue,
                candidate,
                &filed.id,
                ForwardFiledMark::Filed,
                None,
                dry_run,
            )?;
            eprintln!(
                "submitter: forwarded {} to Factory as {}",
                candidate.package, filed.id
            );
            Ok(ForwardOutcome::Filed(filed.id.clone()))
        }
        Ok(None) => Ok(ForwardOutcome::Planned),
        Err(err) => {
            let geectl_err = &err.error;
            if is_auth_error(geectl_err) {
                // A definite POST auth rejection proves nothing
                // landed: clear and save the forward intent
                // before stopping. An auth failure during the
                // post-filing lookup below retains it marked.
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
                return Err(auth_error("OBS"));
            }
            if err.filed_unwaived_unknown_landing() {
                return escalate_forward(
                    queue,
                    candidate,
                    format!(
                        "forward for {} may have filed with an unwaived finding demoted by the downgrade waiver; check and revoke it: {geectl_err}",
                        candidate.package
                    ),
                    dry_run,
                );
            }
            if let Some(filed_id) = err.filed_id() {
                // Landed with an unwaived finding demoted by
                // the downgrade waiver: record the id (cap,
                // self-filed) and escalate for a human to
                // revoke it, never a retry.
                let filed_id = filed_id.to_string();
                // The filed id and the revoke escalation stage
                // together before the first durable save: a
                // crash between them must not leave an
                // apparently ordinary successful filing.
                let reason = stage_forward_filed(
                    queue,
                    candidate,
                    &filed_id,
                    ForwardFiledMark::Filed,
                    Some(format!(
                        "forward for {} filed as {filed_id} with an unwaived finding demoted by the downgrade waiver; revoke it: {geectl_err}",
                        candidate.package
                    )),
                    dry_run,
                )?
                .expect("escalation reason staged");
                return Ok(ForwardOutcome::Escalated(reason));
            }
            if is_filed_foreign_duplicate(geectl_err) {
                // An unwaived finding demoted by the waiver
                // rides this reconciliation: its reason and
                // revoke instruction append to every escalation
                // below and record on the retained intent when
                // the exact id cannot yet be recovered.
                let unwaived_reason = err.unwaived_foreign_duplicate_reason();
                let unwaived_suffix = match unwaived_reason {
                    Some(reason) => format!("; {reason}"),
                    None => String::new(),
                };
                // The forward filed, but a foreign open duplicate
                // stands next to it: reconcile the exact filed id
                // and record it (cap count, self-filed mark)
                // before escalating for a human to decline one of
                // the two. Multiple exact open forwards record
                // one exact id and escalate naming them all: one
                // filing landed, and retrying into the live
                // evaluation would reconcile the exact id but
                // never escalate the foreign duplicate beside
                // it. When the exact
                // lookup cannot find or read it yet, retain the
                // intent unresolved and retry: the next live
                // evaluation reconciles.
                // The payload pins the reviewed tree: the exact
                // lookup judges that pin, so an older-tree
                // lookalike beside the foreign duplicate is
                // never recorded as this filing. A payload with
                // no pin cannot be judged exactly and defers
                // like a failed lookup.
                let exact = match payload.source_rev() {
                    Some(pin) => exact_forward(
                        gateway,
                        candidate,
                        factory_package,
                        payload.description(),
                        &[RequestState::New, RequestState::Review],
                        pin,
                    ),
                    None => Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "cannot judge an exact forward for {}: the payload pins no source revision",
                            candidate.package
                        ),
                    )),
                };
                match exact {
                    Ok(exact) => {
                        let (id, reason) = match exact {
                            ExactOpenSr::Adopted(id) => {
                                let reason = format!(
                                    "forward for {} filed as {id} but a foreign duplicate stands next to it: {geectl_err}{unwaived_suffix}",
                                    candidate.package
                                );
                                (id, reason)
                            }
                            ExactOpenSr::Ambiguous(ids) => {
                                let recorded = recorded_exact_id(&ids);
                                // Honest recording, like the
                                // direct arms: which exact
                                // forward this filing landed as
                                // is undecidable.
                                let reason = format!(
                                    "forward for {} filed but a foreign duplicate stands next to it; multiple exact open forwards ({}); recording {recorded} as filed (which exact forward this filing landed is undecidable): {geectl_err}{unwaived_suffix}",
                                    candidate.package,
                                    ids.join(", ")
                                );
                                (recorded, reason)
                            }
                            ExactOpenSr::None => {
                                let reason = format!(
                                    "forward for {} filed but a foreign duplicate stands next to it and no exact open forward could be reconciled yet: {geectl_err}{unwaived_suffix}",
                                    candidate.package
                                );
                                // The duplicate condition rides the
                                // retained intent until adoption
                                // records the id and escalates.
                                ReviewQueue::new(queue).note_forward_foreign_duplicate_with_reason(
                                    &candidate.instance,
                                    &candidate.reference,
                                    unwaived_reason,
                                    dry_run,
                                );
                                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                                return Ok(ForwardOutcome::Skipped(reason));
                            }
                        };
                        let reason = stage_forward_filed(
                            queue,
                            candidate,
                            &id,
                            ForwardFiledMark::Filed,
                            Some(reason),
                            dry_run,
                        )?
                        .expect("escalation reason staged");
                        return Ok(ForwardOutcome::Escalated(reason));
                    }
                    Err(lookup_err) => {
                        let mut reviews = ReviewQueue::new(queue);
                        reviews.note_forward_foreign_duplicate_with_reason(
                            &candidate.instance,
                            &candidate.reference,
                            unwaived_reason,
                            dry_run,
                        );
                        if is_auth_error(&lookup_err) {
                            save_reviews(&mut reviews, dry_run)?;
                            return Err(auth_error("OBS"));
                        }
                        drop(reviews);
                        let reason = format!(
                            "cannot reconcile the filed forward for {}: {lookup_err} (filing error: {geectl_err}){unwaived_suffix}",
                            candidate.package
                        );
                        set_submitter_retry(queue, candidate, &reason, dry_run)?;
                        return Ok(ForwardOutcome::Skipped(reason));
                    }
                }
            }
            if is_foreign_open_forward(geectl_err) || is_open_submit_duplicate(geectl_err) {
                // Proven POST refusals: nothing landed, so the
                // forward intent clears before the escalation
                // instead of standing as unresolved evidence.
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
            }
            if is_foreign_open_forward(geectl_err) {
                // The filing-time guard refused: a foreign forward
                // opened between the evaluation and the POST. The
                // evaluation would have asked a maintainer; the
                // race refuses the same way — escalate with the
                // named open request, never retry hourly. Checked
                // before the submit duplicate: both arrive as
                // AlreadyExists, and only the guard wording tells
                // them apart.
                return escalate_forward(
                    queue,
                    candidate,
                    format!("forward for {} refused: {geectl_err}", candidate.package),
                    dry_run,
                );
            }
            if is_open_submit_duplicate(geectl_err) {
                return escalate_forward(
                    queue,
                    candidate,
                    format!(
                        "submit request already open for {}: {geectl_err}",
                        candidate.package
                    ),
                    dry_run,
                );
            }
            let reason = format!(
                "filing the forward for {} failed: {geectl_err}",
                candidate.package
            );
            // A proven refusal clears the intent; an ambiguous
            // POST failure retains it unresolved for the next
            // cycle's live reconciliation.
            if !post_failure_ambiguous(&err) {
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
            }
            // A deterministic validator refusal escalates after the
            // third consecutive refusal — the same rule as the
            // submit arm, keyed on the rule the filing error
            // carries. Any other filing failure resets the streak:
            // the refusal shape changed.
            let mut reviews = ReviewQueue::new(queue);
            let escalate_reason = match err.validator_refusal_rule() {
                Some(rule) => {
                    let (prev_rule, prev_count) =
                        reviews.validator_refusal(&candidate.instance, &candidate.reference);
                    let count = if prev_rule.as_deref() == Some(rule) {
                        prev_count.saturating_add(1)
                    } else {
                        1
                    };
                    if count >= VALIDATOR_REFUSAL_ESCALATE_AFTER {
                        Some(format!(
                            "validator refusal for {}: rule {rule} refused the filing {count} cycles in a row; escalating for a human",
                            candidate.package
                        ))
                    } else {
                        reviews.set_validator_refusal(
                            &candidate.instance,
                            &candidate.reference,
                            Some(rule),
                            count,
                        );
                        None
                    }
                }
                None => {
                    reviews.set_validator_refusal(
                        &candidate.instance,
                        &candidate.reference,
                        None,
                        0,
                    );
                    None
                }
            };
            if let Some(reason) = escalate_reason {
                reviews.escalate(
                    &candidate.instance,
                    &candidate.reference,
                    &reason,
                    None,
                    &candidate.fingerprint,
                );
                save_reviews(&mut reviews, dry_run)?;
                return Ok(ForwardOutcome::Escalated(reason));
            }
            // One save for the streak and the retry: the view
            // carries both, so a failure between two saves cannot
            // persist the streak without its backoff.
            log_deferring_forward(&candidate.package, &reason);
            let until = (now_unix() + RETRY_DELAY_SECS).to_string();
            reviews.set_submitter_retry_after(&candidate.instance, &candidate.reference, &until);
            save_reviews(&mut reviews, dry_run)?;
            Ok(ForwardOutcome::Skipped(reason))
        }
    }
}

/// Why a forward payload could not be built.
pub(crate) enum ForwardBuildError {
    /// Transient (a read failed): retry after an hour.
    Retryable(String),
    /// Permanent (the binding names no usable revision, the payload
    /// does not validate): escalate for a human — retrying reads
    /// the same immutable revision and fails the same way.
    Fatal(String),
    /// Authentication failed: stop the run.
    AuthFailed,
}

pub(crate) fn build_forward_payload(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    original: &Request,
    factory_package: &str,
) -> Result<SrPayload, ForwardBuildError> {
    // The changes entry comes from the devel `.changes` file at the
    // binding revision, and the tree check below refuses when the
    // current devel tree moved since that revision: the forward
    // files the reviewed revision, not whatever the branch holds now.
    let Some(head) = candidate
        .binding_head
        .as_deref()
        .filter(|head| !head.is_empty())
    else {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the review binding names no source revision",
            candidate.package
        )));
    };
    let rev = match RevisionSpec::parse(head) {
        Ok(RevisionSpec::Sha(_)) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the binding revision {head:?} is a git SHA, not an OBS revision",
                candidate.package
            )));
        }
        Ok(rev) => rev,
        Err(_) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the binding revision {head:?} does not parse",
                candidate.package
            )));
        }
    };
    // The forward files the reviewed revision: re-list the devel
    // tree now and refuse when it moved since the review — filing
    // current devel content under a stale approval would file
    // unreviewed content with stale .changes/CVE metadata. A
    // failed listing defers (retryable); a moved tree escalates
    // (the binding is stale for this revision, and a human or a
    // new review decides).
    let current = match gateway.source_tree(&candidate.devel_project, &candidate.package) {
        Ok(files) => files,
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot re-list the devel tree in {}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    let pinned = match gateway.source_tree_at_rev(
        &candidate.devel_project,
        &candidate.package,
        &rev,
    ) {
        Ok(files) => files,
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            if err.kind() == ErrorKind::NotFound {
                // The pinned revision is gone: retrying reads the
                // same immutable revision and fails the same way
                // forever, so the forward escalates like the
                // missing `.changes` arm below.
                return Err(ForwardBuildError::Fatal(format!(
                    "cannot build the forward for {}: the devel tree at the reviewed revision {head} is gone",
                    candidate.package
                )));
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot list the devel tree in {} at the reviewed revision {head}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    // The plain listings cannot see a link target move (the
    // `_link` entry stands still) or a service rerun the tree
    // key drops: the expanded identities must also agree, and
    // both must be provable, or the approval does not cover
    // the tree that would file.
    let expanded_pin = match (&current.srcmd5, &pinned.srcmd5) {
        (Some(current), Some(pinned))
            if current.eq_ignore_ascii_case(pinned)
                && crate::obs_gateway::is_srcmd5_digest(pinned) =>
        {
            pinned.clone()
        }
        (Some(_), Some(_)) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the devel tree moved since the reviewed revision {head} — the approval no longer covers the current tree",
                candidate.package
            )));
        }
        // No expanded identity to judge (a broken link, an
        // unsettled service, a listing with no digest) is not a
        // moved tree: the state can settle, so the forward
        // defers instead of escalating on it.
        _ => {
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: the devel tree in {} carries no expanded srcmd5 to prove the reviewed revision {head}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    // The binding itself must prove the reviewed expansion,
    // not only the two listings agreeing today: a linked or
    // serviced package's expansion is recomputed whenever it
    // is read, so the current and pinned expanded identities
    // agree even when the link target moved since the
    // review. A digest binding proves the tree only when it
    // names the expanded identity being filed — the
    // unexpanded digest and a stale expanded digest both
    // name another tree. A numeric binding freezes the
    // plain revision alone, so it proves the tree only when
    // neither listing is linked or serviced. Anything else
    // escalates: the binding is immutable, so retrying
    // proves nothing new.
    let binding_proves = match &rev {
        RevisionSpec::Md5(_) => head.eq_ignore_ascii_case(&expanded_pin),
        RevisionSpec::Rev(_) => !current.expansion_floats && !pinned.expansion_floats,
        RevisionSpec::Sha(_) => false,
    };
    if !binding_proves {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the binding revision {head} does not prove the expanded devel tree {expanded_pin} — a linked or serviced devel package's expansion floats with its target, so only a binding naming the expanded digest proves the reviewed tree",
            candidate.package
        )));
    }
    if !trees_equal(&current.files, &pinned.files) {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the devel tree moved since the reviewed revision {head} — the approval no longer covers the current tree",
            candidate.package
        )));
    }
    // The devel `.changes` read goes through geectl's retry
    // layer like the two listings above it; a failure past
    // that layer defers the forward on the `Retryable`
    // backoff instead of re-issuing inline here. It reads at
    // the pinned expanded revision, not the unexpanded binding
    // revision: the entry and CVEs the forward claims come
    // from exactly the tree the POST pins.
    let expanded_rev = RevisionSpec::parse(&expanded_pin).map_err(|err| {
        ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the expanded identity {expanded_pin:?} does not parse: {err}",
            candidate.package
        ))
    })?;
    let changes = match gateway.source_file(
        &candidate.devel_project,
        &candidate.package,
        &format!("{}.changes", candidate.package),
        Some(expanded_rev),
    ) {
        Ok(changes) => changes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the devel package has no .changes file",
                candidate.package
            )));
        }
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot read the devel .changes file in {} at the pinned expanded revision {expanded_pin}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    let Some(entry) = latest_changes_entry(&changes) else {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the devel .changes file has no entry",
            candidate.package
        )));
    };
    let cves = cves_in_changes_entry(&entry);
    let description =
        ForwardLine::for_request(original.id, &original.creator).with_body(&original.description);
    // The target is the judged Factory name: the source stays the
    // devel package, the target the name the forward-check legs
    // matched — filing bar to Factory/bar after judging
    // Factory/foo would submit a package nobody checked.
    SrPayload::new_forward(
        &candidate.devel_project,
        &candidate.package,
        FACTORY_PROJECT,
        factory_package,
        &description,
        &entry,
        &cves,
    )
    // The reviewed tree's expanded identity pins the forward:
    // the POST files exactly that tree even when the devel
    // tree moves between the tree check above and the POST.
    // Pinning the binding revision alone would file whatever
    // a link target move expanded it to by POST time.
    .and_then(|payload| payload.without_cleanup().with_source_rev(&expanded_pin))
    .map_err(|err| {
        ForwardBuildError::Fatal(format!(
            "cannot build the forward payload for {}: {err}",
            candidate.package
        ))
    })
}

/// Defer a forward's filing by an hour: record the retry on the
/// review record so the next cycle skips it until then.
/// Log a forward deferral: the one deferral line the forward paths
/// share, so the text cannot drift between the two sites. A shared
/// const cannot carry it: `eprintln!` needs a literal format string.
pub(crate) fn log_deferring_forward(package: &str, reason: &str) {
    eprintln!("submitter: deferring the forward for {package}: {reason}");
}

pub(crate) fn set_submitter_retry(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    reason: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    log_deferring_forward(&candidate.package, reason);
    let until = (now_unix() + RETRY_DELAY_SECS).to_string();
    let mut reviews = ReviewQueue::new(queue);
    reviews.set_submitter_retry_after(&candidate.instance, &candidate.reference, &until);
    save_reviews(&mut reviews, dry_run)
}

/// True when two devel listings name the same plain tree:
/// every entry equal, `_link` and `_service:*` included. The
/// expanded identities are judged beside this in
/// `build_forward_payload`: a link target move leaves the
/// `_link` entry itself unchanged.
pub(crate) fn trees_equal(
    current: &BTreeMap<String, String>,
    pinned: &BTreeMap<String, String>,
) -> bool {
    current == pinned
}

/// The latest entry of a `.changes` file: the first block, from its
/// separator line to the separator line of the next entry (or the
/// end of the file). None when the file carries no entry.
pub fn latest_changes_entry(changes: &str) -> Option<String> {
    let mut entry = String::new();
    let mut started = false;
    for line in changes.lines() {
        if line.starts_with("---") {
            if started {
                break;
            }
            started = true;
        }
        if started {
            entry.push_str(line);
            entry.push('\n');
        }
    }
    if started {
        Some(entry.trim_end().to_string())
    } else {
        None
    }
}

/// The CVE ids named in a `.changes` entry, in order, deduplicated.
pub fn cves_in_changes_entry(entry: &str) -> Vec<CveId> {
    let mut cves = Vec::new();
    for token in entry.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        // The prefix folds case: a lowercase `cve-` id names the
        // same CVE the canonical parser normalizes (see
        // `CveId::parse`), so forwards keep their CVE metadata.
        let Some(rest) = token
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("cve-"))
            .map(|_| &token[4..])
        else {
            continue;
        };
        let Some((year, number)) = rest.split_once('-') else {
            continue;
        };
        if year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
            && number.len() >= 4
            && number.bytes().all(|b| b.is_ascii_digit())
            && let Ok(cve) = CveId::parse(token)
            && !cves.contains(&cve)
        {
            cves.push(cve);
        }
    }
    cves
}

/// The bug references (`boo#`/`bsc#`) named in a `.changes`
/// entry, canonical lowercase, deduplicated.
pub fn bug_refs_in_changes_entry(entry: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for token in entry.split(|c: char| !c.is_ascii_alphanumeric() && c != '#') {
        let Some((prefix, number)) = token.split_once('#') else {
            continue;
        };
        if (prefix.eq_ignore_ascii_case("boo") || prefix.eq_ignore_ascii_case("bsc"))
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            let canonical = format!("{}#{}", prefix.to_ascii_lowercase(), number);
            if !refs.contains(&canonical) {
                refs.push(canonical);
            }
        }
    }
    refs
}
