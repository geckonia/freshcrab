use super::*;

impl Queue {
    /// The shared record tail of the decide paths: the state
    /// gate, the decision assignment, and the `updated_at` stamp.
    /// Returns false when the mode does not match the store
    /// namespace in either direction (nothing recorded); dry on
    /// the shadow records the preview decision. The arms supply only their status
    /// transition and return value. The assignment is a closure — which decision
    /// field gets the value, plus the graduation flag where
    /// applicable — so the handoff arms, the graduation path, and
    /// the forward path all record through this one tail instead
    /// of restating its three steps.
    pub(crate) fn record_decision_tail<T: DecisionTarget>(
        shadow: bool,
        target: &mut T,
        action: &str,
        subject: &str,
        decision: HandoffDecision,
        dry_run: &DryRun,
        assign: impl FnOnce(&mut T, HandoffDecision),
    ) -> bool {
        let gate_action = format!("{action} for {subject}: {}", decision.decision);
        match dry_run.gate_state(shadow, &gate_action, &gate_action) {
            crate::dry_run::StateGate::Allowed => {}
            crate::dry_run::StateGate::DryOnLive => return false,
            crate::dry_run::StateGate::LiveOnShadow => {
                eprintln!("refusing live state mutation on dry-run shadow: {gate_action}");
                return false;
            }
        }
        assign(target, decision);
        target.stamp_updated_at();
        true
    }

    /// The entry a decision may be recorded on: the lookup plus
    /// the Hotfix guard, one refusal spelling for both decide
    /// functions. `record_handoff_decision` calls it only
    /// after its no-entry forward fallback: a decision for a
    /// package with no entry may answer a held forward, so the
    /// prelude errors only when nothing answers. Candidates
    /// are the package's entries on the named instance (every
    /// entry when the instance is omitted). One candidate
    /// selects it; several refuse as ambiguous, never guessed
    /// — unless the decision fingerprint answers exactly one
    /// candidate (its handoff unknown or its testing review),
    /// which names that entry across targets and instances.
    /// Graduation passes no fingerprint: its fingerprint is
    /// per package, so several candidates stay ambiguous.
    /// The missing diagnostic keeps the selectors distinct:
    /// omitted, explicit empty, and named.
    pub(crate) fn decidable_entry(
        &mut self,
        package: &str,
        instance: Option<&str>,
        kind: &str,
        fingerprint: Option<&str>,
    ) -> Result<usize, QueueError> {
        let candidates: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.package == package && instance.is_none_or(|instance| e.instance == instance)
            })
            .map(|(at, _)| at)
            .collect();
        let at = match candidates.as_slice() {
            [] => {
                return Err(QueueError(match instance {
                    Some(instance) => {
                        format!("no queue entry for package {package:?} (instance {instance:?})")
                    }
                    None => format!("no queue entry for package {package:?}"),
                }));
            }
            [one] => *one,
            several => {
                let answering: Vec<usize> = fingerprint
                    .map(|fingerprint| {
                        several
                            .iter()
                            .copied()
                            .filter(|at| {
                                let entry = &self.entries[*at];
                                entry.handoff.as_ref().is_some_and(|h| {
                                    truncate_handoff_text(&h.fingerprint) == fingerprint
                                }) || entry.testing_review_fingerprint().as_deref()
                                    == Some(fingerprint)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                match answering.as_slice() {
                    [one] => *one,
                    _ => {
                        let named = several
                            .iter()
                            .map(|at| {
                                let entry = &self.entries[*at];
                                format!("{} instance {:?}", entry.target, entry.instance)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        return Err(QueueError(format!(
                            "cannot record {kind} decision for {package}: the package exists for several targets/instances ({named}) and the decision fingerprint answers none of them alone; name the instance"
                        )));
                    }
                }
            }
        };
        if self.entries[at].kind == UpdateKind::Hotfix {
            return Err(Self::refuse_hotfix_decision(package, kind));
        }
        Ok(at)
    }

    /// The Hotfix refusal for a decision: no worker applies a
    /// decision to a Hotfix entry, so recording one would silently
    /// discard it. One constructor, so both decide functions
    /// refuse a Hotfix entry in the same shape; `kind` names the
    /// decision ("handoff" / "graduation") in the message.
    pub(crate) fn refuse_hotfix_decision(package: &str, kind: &str) -> QueueError {
        QueueError(format!(
            "cannot record {kind} decision for {package}: Hotfix entries take no handoff decision; the fix work re-routes on new content"
        ))
    }

    /// The fingerprint-mismatch refusal for a decision: the
    /// decision names one unknown, the stored record names
    /// another. One constructor, so the three decide arms refuse a
    /// mismatch in the same shape; `kind` names the decision
    /// ("handoff" / "graduation"), `expected_kind` names the
    /// stored unknown ("the testing review" / "the escalated
    /// unknown" / "the graduation fingerprint").
    pub(crate) fn fingerprint_mismatch_error(
        kind: &str,
        got: &str,
        expected: &str,
        expected_kind: &str,
        package: &str,
    ) -> QueueError {
        QueueError(format!(
            "{kind} decision fingerprint {got:?} does not match {expected_kind} {expected:?} for {package}"
        ))
    }

    /// Record a human decision answering the entry's handoff
    /// unknown and unpark the entry: `escalated` → `pending`, so
    /// the next dispatch re-drives it with the brief, the handoff
    /// record, and the decision, resuming from the unknown step
    /// instead of restarting. An escalated entry without a decision
    /// stays parked until a newer upstream version arrives; a
    /// recorded decision unparks it immediately. The decision's
    /// fingerprint must match the stored handoff's when one is
    /// stored, so a decision never answers the wrong unknown; an
    /// entry escalated without a handoff accepts any fingerprint.
    /// The escalation reason and time are cleared — the entry is no
    /// longer escalated — while the handoff record and the decision
    /// stay attached for the resumed worker. The decision is cleared
    /// only when the entry is refreshed with a new update (see
    /// `add`). Hotfix entries take no decision: no worker applies
    /// the answer, so recording one would silently discard it — the
    /// fix work re-routes when new content arrives.
    ///
    /// A testing review answers a different unknown: a pending
    /// testing-held entry's held filing, fingerprinted as
    /// `testing-review:<filing tree>`.
    /// The decision records on the already-pending entry — no
    /// unpark, no status change, the filing stays — and the
    /// submitter files an approved filing next cycle while a
    /// decline returns the entry to the worker with the decision
    /// text as feedback. Returns true when the entry was unparked
    /// from escalated, false when a testing-review decision was
    /// recorded on an already-pending entry.
    ///
    /// Errors when there is no entry and no held forward
    /// answers the fingerprint, when the entry is a Hotfix entry,
    /// when a testing-held entry's fingerprint does not match its
    /// testing review, when a non-testing entry is not escalated
    /// and no held forward answers it, or when the fingerprint
    /// does not match the stored handoff. Those checks run before
    /// the dry-run gate, so a dry-run decision errors the same
    /// way; a valid decision in dry-run records the would-do and
    /// mutates the shadow preview.
    pub fn record_handoff_decision(
        &mut self,
        package: &str,
        decision: HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        Ok(
            self.record_handoff_decision_outcome_for(package, None, decision, dry_run)?
                == HandoffDecisionOutcome::Unparked,
        )
    }

    /// `record_handoff_decision` bound to one entry instance:
    /// the decision lands on the (package, instance) entry the
    /// caller named, never the first package match. `None`
    /// keeps the package-only lookup.
    pub fn record_handoff_decision_for(
        &mut self,
        package: &str,
        instance: Option<&str>,
        decision: HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        Ok(
            self.record_handoff_decision_outcome_for(package, instance, decision, dry_run)?
                == HandoffDecisionOutcome::Unparked,
        )
    }

    /// `record_handoff_decision_for` naming the target it
    /// recorded on, for the outcome the caller reports.
    pub fn record_handoff_decision_outcome_for(
        &mut self,
        package: &str,
        instance: Option<&str>,
        decision: HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<HandoffDecisionOutcome, QueueError> {
        // The entry existence, Hotfix kind, and fingerprint checks
        // run before the dry-run gate, so a dry-run decision for a
        // missing, Hotfix, or mismatched entry errors like the live
        // path instead of reporting a would-do.
        // No entry: the decision may answer a held forward on a
        // review record — a forward has no queue entry to
        // decide on — so the forward lookup runs before the entry
        // prelude errors.
        if !self
            .entries
            .iter()
            .any(|e| e.package == package && instance.is_none_or(|instance| e.instance == instance))
            && let Some(changed) =
                self.try_record_forward_testing_decision(package, instance, &decision, dry_run)?
        {
            return Ok(changed);
        }
        // An omitted selector with several entries is ambiguous
        // on the entry side, but a held forward answering the
        // fingerprint is not: its key binds instance and
        // reference. Record the forward instead of the
        // ambiguity error when no entry answers the same
        // fingerprint.
        if instance.is_none()
            && self.entries.iter().filter(|e| e.package == package).count() > 1
            && !self.entries.iter().any(|e| {
                e.package == package
                    && (e.handoff.as_ref().is_some_and(|h| {
                        truncate_handoff_text(&h.fingerprint) == decision.fingerprint
                    }) || e.testing_review_fingerprint().as_deref()
                        == Some(decision.fingerprint.as_str()))
            })
            && let Some(changed) =
                self.try_record_forward_testing_decision(package, instance, &decision, dry_run)?
        {
            return Ok(changed);
        }
        let at = self.decidable_entry(package, instance, "handoff", Some(&decision.fingerprint))?;
        // Testing-review path: a pending testing-held entry answers
        // a `testing-review` decision for its held filing's tree.
        // The fingerprint must match exactly — a decision for
        // another tree never lands here; it errors instead of
        // recording against the wrong review.
        if self.entries[at].status == "pending"
            && self.entries[at].testing
            && self.entries[at].pending_filing.is_some()
        {
            let expected = self.entries[at]
                .testing_review_fingerprint()
                .expect("pending filing present");
            if decision.fingerprint != expected {
                // The decision may answer a held forward on a
                // review record instead: try the forward fallback
                // before erroring, like the no-decidable-state
                // tail below.
                if let Some(changed) =
                    self.try_record_forward_testing_decision(package, instance, &decision, dry_run)?
                {
                    return Ok(changed);
                }
                return Err(Self::fingerprint_mismatch_error(
                    "handoff",
                    &decision.fingerprint,
                    &expected,
                    "the testing review",
                    package,
                ));
            }
            // The graduation streak:
            // a decline breaks the consecutive run, so the streak
            // resets to zero; an approve counts only on a clean GO
            // for the held filing's tree (a GO with nits does
            // not count, it waits for the fix loop) — an approve
            // without a clean GO leaves the streak unchanged.
            // The streak inputs are read before the tail records the
            // decision: the replay guard compares against the previous
            // decision, so it must see the pre-record state. The
            // streak itself updates only after the tail allows the
            // record — a refused decision (dry-run gate) moves
            // nothing.
            let is_approve = decision.decision.eq_ignore_ascii_case("approve");
            let clean_go = self.entries[at]
                .pending_filing
                .as_ref()
                .is_some_and(|filing| {
                    self.entries[at].ocr_verdict_proof(filing) == VerdictProof::CleanGo
                });
            // A replayed approve — the same approve already recorded
            // for this filing's fingerprint — counts nothing: one
            // clean-GO run is one streak step, however many times
            // the operator re-runs the same decide. Without this,
            // replaying an approve N times would graduate a package
            // after a single run.
            let already_approved = self.entries[at].has_recorded_approve_for(&decision.fingerprint);
            let from = Self::board_phase(&self.entries[at]);
            let instance = self.entries[at].instance.clone();
            let decided_by = decision.decided_by.clone();
            let decision_text = decision.decision.clone();
            if !Self::record_decision_tail(
                self.shadow,
                &mut self.entries[at],
                "record handoff decision",
                package,
                decision,
                dry_run,
                |entry, decision| entry.handoff_decision = Some(decision),
            ) {
                return Ok(HandoffDecisionOutcome::Recorded);
            }
            let entry = &mut self.entries[at];
            if !is_approve {
                entry.reset_graduation_streak();
            } else if clean_go && !already_approved {
                entry.bump_graduation_streak();
            }
            let to = Self::board_phase(&self.entries[at]);
            let mut journal =
                QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
            journal.next = Some(decision_text);
            self.push_event(at, journal);
            return Ok(if is_approve {
                HandoffDecisionOutcome::TestingReviewApproved
            } else {
                HandoffDecisionOutcome::Recorded
            });
        }
        if self.entries[at].status == "escalated" {
            if let Some(stored) = self.entries[at]
                .handoff
                .as_ref()
                .map(|handoff| handoff.fingerprint.clone())
            {
                // The decision fingerprint is capped at
                // `HANDOFF_TEXT_CAP` at construction, while the stored
                // fingerprint is step + unknown with each side capped
                // — up to twice the cap. Compare the capped stored
                // fingerprint, so a decision still answers an unknown
                // past 2000 chars.
                if truncate_handoff_text(&stored) != decision.fingerprint {
                    // The decision may answer a held forward on a
                    // review record instead: try the forward
                    // fallback before erroring, like the
                    // no-decidable-state tail below.
                    if let Some(changed) = self.try_record_forward_testing_decision(
                        package, instance, &decision, dry_run,
                    )? {
                        return Ok(changed);
                    }
                    return Err(Self::fingerprint_mismatch_error(
                        "handoff",
                        &decision.fingerprint,
                        &stored,
                        "the escalated unknown",
                        package,
                    ));
                }
            }
            let from = Self::board_phase(&self.entries[at]);
            let instance = self.entries[at].instance.clone();
            let decided_by = decision.decided_by.clone();
            let decision_text = decision.decision.clone();
            if !Self::record_decision_tail(
                self.shadow,
                &mut self.entries[at],
                "record handoff decision",
                package,
                decision,
                dry_run,
                |entry, decision| entry.handoff_decision = Some(decision),
            ) {
                return Ok(HandoffDecisionOutcome::Unparked);
            }
            let entry = &mut self.entries[at];
            entry.status = "pending".to_string();
            entry.escalation_reason = None;
            entry.escalated_at = None;
            entry.lock = None;
            // A decision unparks the entry: the one-per-decision
            // markers clear, so a later re-escalation notifies
            // again.
            entry.escalation_notified = None;
            entry.escalation_pending = None;
            // The human decision overrides the decline too: the
            // decline record clears with the escalation, or the
            // next poll refresh gate re-escalates the entry and
            // undoes the decision before any work happens.
            entry.declined_filing = None;
            let to = Self::board_phase(&self.entries[at]);
            let mut journal =
                QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
            journal.next = Some(decision_text);
            self.push_event(at, journal);
            return Ok(HandoffDecisionOutcome::Unparked);
        }
        // OCR-review path: a pending entry parked with an
        // ocr-review handoff answers a decision for that
        // handoff's fingerprint — the waiver for a
        // GO-with-nits verdict. The fingerprint must match the
        // stored handoff exactly, and the step must be the
        // ocr-review step: a decision for another unknown never
        // lands here. The entry must be pending, like the
        // testing-review arm above: `mark_filed` retains the
        // handoff, so without the guard a replayed decision on a
        // done entry would mutate its decision slot, and one on
        // an in-progress entry would record mid-run. No unpark,
        // no status change — the entry is already pending; the
        // next cycle re-drives it with the decision, and the
        // submitter files on a waived proof.
        if let Some(handoff) = &self.entries[at].handoff
            && self.entries[at].status == "pending"
            && handoff.step == OCR_REVIEW_STEP
            && truncate_handoff_text(&handoff.fingerprint) == decision.fingerprint
        {
            let from = Self::board_phase(&self.entries[at]);
            let instance = self.entries[at].instance.clone();
            let decided_by = decision.decided_by.clone();
            let decision_text = decision.decision.clone();
            let recorded = Self::record_decision_tail(
                self.shadow,
                &mut self.entries[at],
                "record handoff decision",
                package,
                decision,
                dry_run,
                |entry, decision| entry.handoff_decision = Some(decision),
            );
            if recorded {
                let to = Self::board_phase(&self.entries[at]);
                let mut journal =
                    QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
                journal.next = Some(decision_text);
                self.push_event(at, journal);
            }
            return Ok(HandoffDecisionOutcome::Recorded);
        }
        // The entry is in no decidable state: the decision may
        // answer a held forward on a review record.
        if let Some(changed) =
            self.try_record_forward_testing_decision(package, instance, &decision, dry_run)?
        {
            return Ok(changed);
        }
        Err(QueueError(format!(
            "cannot record handoff decision for {package}: entry is {}, not escalated",
            self.entries[at].status
        )))
    }

    /// Record a human decision answering a testing-held forward
    /// Scan the review records for a held forward whose
    /// testing-review fingerprint is the decision's and whose
    /// forward package is the CLI package, and record the
    /// decision on it. The package scope matters: the fingerprint
    /// hashes (ruleset, snapshot, binding) where the binding
    /// carries no instance, so without it identical content on
    /// two instances collides and a mistyped package records on
    /// an unrelated forward. Returns `Some(false)` when a decision
    /// was recorded — no unpark, no status change, the forward
    /// stays held until the submitter files it or the record
    /// changes — and `None` when no held forward answers the
    /// fingerprint, so the caller errors as if there were nothing
    /// to decide on. The lookup runs before the dry-run gate, so a
    /// dry-run decision for a missing forward errors like the live
    /// path. The tail is the shared `record_decision_tail`
    /// (allow-check, assignment, stamp), parameterized by the
    /// record's testing-review slot — one tail for both record
    /// types, not one mirror per type.
    pub(crate) fn try_record_forward_testing_decision(
        &mut self,
        package: &str,
        instance: Option<&str>,
        decision: &HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<Option<HandoffDecisionOutcome>, QueueError> {
        // A named instance binds the fallback too: only that
        // instance's record answers. An omitted instance is
        // not a guess either: the testing-forward key binds
        // the instance and the reference, so held forwards on
        // different instances never answer the same
        // fingerprint — the fingerprint itself names the
        // instance it answers.
        let Some(i) = self.reviews.iter().position(|record| {
            record.matches_instance_selector(instance)
                && record.answers_forward_decision(package, &decision.fingerprint)
        }) else {
            return Ok(None);
        };
        let reference = self.reviews[i].reference.clone();
        let approved = decision.decision.trim().eq_ignore_ascii_case("approve");
        if !Self::record_decision_tail(
            self.shadow,
            &mut self.reviews[i],
            "record handoff decision",
            &reference,
            decision.clone(),
            dry_run,
            |record, decision| record.testing_review_decision = Some(decision),
        ) {
            return Ok(Some(HandoffDecisionOutcome::Recorded));
        }
        Ok(Some(if approved {
            HandoffDecisionOutcome::ForwardApproved
        } else {
            HandoffDecisionOutcome::Recorded
        }))
    }

    /// Record a human's graduation decision for a package:
    /// the fingerprint
    /// `testing-graduation:<package>` names the graduation
    /// question, and the decision answers it. An `approve`
    /// graduates the package — but only when it is eligible (its
    /// consecutive clean-GO streak meets the threshold): an approve
    /// for an ineligible package errors instead of recording. Any
    /// other decision records as feedback: the package stays in
    /// testing and the streak is untouched. The answer records in
    /// the graduation slot, never the filing-review slot — a
    /// graduation answer once overwrote a recorded review approve
    /// and let one clean-GO run count twice toward the streak. A
    /// decision for an already-graduated package errors instead of
    /// recording, so the recorded answer is never overwritten.
    /// Graduation is per package, never per maintainer and never
    /// global. Returns true when the package graduated, false when
    /// a non-approve decision was recorded. The entry-existence,
    /// Hotfix, fingerprint, already-graduated, and eligibility
    /// checks run before the state gate, so a dry-run decision
    /// errors the same way; a valid decision in dry-run records
    /// the would-do and mutates the shadow preview.
    pub fn record_graduation_decision(
        &mut self,
        package: &str,
        decision: HandoffDecision,
        threshold: Option<u32>,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        self.record_graduation_decision_for(package, None, decision, threshold, dry_run)
    }

    /// `record_graduation_decision` bound to one entry
    /// instance, like `record_handoff_decision_for`.
    pub fn record_graduation_decision_for(
        &mut self,
        package: &str,
        instance: Option<&str>,
        decision: HandoffDecision,
        threshold: Option<u32>,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        let at = self.decidable_entry(package, instance, "graduation", None)?;
        let expected = self.entries[at].testing_graduation_fingerprint();
        if decision.fingerprint != expected {
            return Err(Self::fingerprint_mismatch_error(
                "graduation",
                &decision.fingerprint,
                &expected,
                "the graduation fingerprint",
                package,
            ));
        }
        let is_approve = decision.decision.eq_ignore_ascii_case("approve");
        if self.entries[at].testing_graduated {
            return Err(QueueError(format!("{package} is already graduated")));
        }
        if is_approve && !self.entries[at].testing_graduation_eligible(threshold) {
            let required = threshold.unwrap_or(1).max(1);
            return Err(QueueError(format!(
                "cannot graduate {package}: not eligible (graduation streak {} of {required} clean GO(s))",
                self.entries[at].testing_graduation_streak
            )));
        }
        if !Self::record_decision_tail(
            self.shadow,
            &mut self.entries[at],
            "record graduation decision",
            package,
            decision,
            dry_run,
            |entry, decision| {
                entry.graduation_decision = Some(decision);
                if is_approve {
                    entry.testing_graduated = true;
                }
            },
        ) {
            return Ok(false);
        }
        Ok(is_approve)
    }

    /// Crash recovery: reset entries stranded in `in_progress` back to
    /// `pending`, so the next dispatch retries them instead of losing
    /// them (`pending()` only matches `pending`). The dispatcher calls
    /// this at the start of every run. Each reset goes
    /// through the state gate, so dry-run resets the shadow preview. Returns how many entries were reset.
    /// Entries with a live spawn record are never reset here: a
    /// parked live-executor run keeps its lock and its spawn until
    /// the collect step finishes it — resetting one would drop
    /// the lock and orphan the spawn, and the next dispatch would
    /// re-spawn the same entry. The same holds for a live lock
    /// with no spawn behind it (an external worker's claim): the
    /// reset only reclaims entries whose lock is absent or has
    /// made no progress for the worker limit. The full reclaim
    /// (kill the container, clear the record) is the reclaim
    /// integration's job, not this reset's.
    pub fn reset_stale_in_progress(&mut self, dry_run: &DryRun) -> Result<usize, QueueError> {
        // A live holder's lock keeps its entry working: the reset
        // moves entries out of working through `set_status_for`,
        // which clears the lock — an external worker's live claim
        // (no spawn record behind it) must not be reset away by a
        // dispatch cycle starting mid-claim. Only a lock with no
        // progress for the worker limit is stranded; a crashed
        // dispatcher's lock is stale by then, so crash recovery
        // still resets it.
        let now = now_unix();
        let stranded: Vec<(Target, String, String)> = self
            .entries
            .iter()
            .filter(|e| e.status == "in_progress")
            .filter(|e| e.spawn_record.is_none())
            // An unresolved action or dispatch intent is not
            // stranded work to reset: resetting drops the lock
            // and requeues beside a write that may have landed
            // or a worker that may still run. Reclaim and the
            // dispatch guard resolve the intent first.
            .filter(|e| e.action_intent.is_none() && !e.has_dispatch_intent())
            .filter(|e| {
                e.lock
                    .as_ref()
                    .is_none_or(|lock| lock.action_intent.is_none() && lock.is_stale(now))
            })
            .map(|e| (e.target.clone(), e.package.clone(), e.instance.clone()))
            .collect();
        let count = stranded.len();
        for (target, package, instance) in stranded {
            let run = self.requeue_run(&target, &package, &instance);
            self.set_status_for_target(&target, &package, &instance, "pending", dry_run)?;
            if self.namespace_matches(dry_run) {
                self.note_stale_requeue((target, package, instance), run);
            }
        }
        Ok(count)
    }

    pub(crate) fn requeue_run(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
    ) -> Option<String> {
        let entry = self.find_for_target(target, package, instance)?;
        let lock = entry.lock.as_ref()?;
        let id = lock
            .external_run
            .as_ref()
            .or_else(|| entry.spawn_record.as_ref().map(|spawn| &spawn.run_id))
            .or_else(|| lock.unnamed_run.as_ref().map(|run| &run.id))?;
        // A legacy spawn can acquire its first history row during cancellation.
        self.outcomes
            .runs
            .iter()
            .rev()
            .find(|r| r.instance == instance && r.id == *id)
            .is_none_or(|r| {
                r.package == package
                    && matches!(
                        r.state,
                        crate::outcomes::Run::Pending | crate::outcomes::Run::Unknown
                    )
            })
            .then(|| id.clone())
    }

    pub(crate) fn note_stale_requeue(
        &mut self,
        key: (Target, String, String),
        run: Option<String>,
    ) {
        self.entry_locks_taken.remove(&key);
        self.merge_baselines
            .insert(key, EntryMergeBaseline::StaleRequeue(run));
    }

    /// Take the assignment lock on the entry for `package`: the
    /// daemon assigns the item to one executor. The same executor
    /// re-locking its own lock refreshes progress (a re-acquire after
    /// a restart); a different executor gets an error naming the
    /// holder. Locking bumps the entry's attempt count: a reclaimed
    /// entry keeps its attempts, so the schedule prioritises
    /// already-attempted items. Only `pending` and `in_progress`
    /// entries can be locked (an allowlist, not a refusal list):
    /// reclaim only looks at those two statuses, so a lock on any
    /// other status would pin until the prune — including a status
    /// no code writes any more. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn lock_entry(
        &mut self,
        package: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.lock_entry_for(package, "", executor, now, dry_run)
    }

    /// Take the assignment lock on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so the dispatcher locks
    /// the entry it dispatches, never another instance's entry
    /// for the same package.
    /// `lock_entry_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn lock_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.lock_entry_for_target(&target, package, instance, executor, now, dry_run)
    }

    pub fn lock_entry_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("lock {package} for {executor}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.status != "pending" && entry.status != "in_progress" {
            return Err(QueueError(format!(
                "cannot lock {package}: entry is {}",
                entry.status
            )));
        }
        match &mut entry.lock {
            Some(lock) if lock.locked_by == executor => {
                lock.heartbeat(now);
            }
            Some(lock) => {
                return Err(QueueError(format!(
                    "{package} is already locked by {}",
                    lock.locked_by
                )));
            }
            None => {
                entry.lock = Some(ItemLock {
                    tracks_external_run: true,
                    ..ItemLock::new(executor, now)
                });
                entry.attempts += 1;
                // This process owns the lock from here on: a later
                // merge keeps it over a disk lock (see
                // `merge_lock_fields`).
                let key = (target.clone(), package.to_string(), instance.to_string());
                self.entry_locks_taken.insert(key);
            }
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// The board phase an entry projects to: the phase
    /// `status --json` and the web UI show for the entry, derived
    /// from the freshcrab state — the journal carries the board
    /// phase as recorded, this is the current projection. A done
    /// entry without an SR is skipped work (devel already new, an
    /// open SR already targets it): it is off the board, not
    /// queued — projecting it as queued claims finished work
    /// still awaits doing. An empty phase is the same "no board
    /// phase" a review record carries.
    pub fn board_phase(entry: &QueueEntry) -> &'static str {
        match entry.status.as_str() {
            "escalated" => "waiting-user",
            "blocked" => "blocked",
            "in_progress" => match entry.lock.as_ref().and_then(|lock| lock.step.as_deref()) {
                Some("gating") => "gating",
                Some("reviewing") => "reviewing",
                Some("fixing") => "fixing",
                _ => "updating",
            },
            "pending" => {
                if entry.pending_filing.is_some() {
                    "ready-to-file"
                } else {
                    "queued"
                }
            }
            _ => {
                if entry.sr_id.is_some() {
                    "filed"
                } else {
                    ""
                }
            }
        }
    }

    /// Whether the entry is STALE in the board's sense:
    /// computed from lock progress, not elapsed time alone. An
    /// entry is stale when its lock reports no progress for the
    /// worker limit or its content is silent (the build wait is
    /// exempt, like the content-silence escalation), or when it
    /// sits in a working phase with no agent (in_progress with no
    /// lock). A `waiting-user` (escalated) or filed entry is never
    /// stale here: it waits on a human or the forge, not on a
    /// worker.
    pub fn board_stale(entry: &QueueEntry, now: u64) -> bool {
        if entry.status != "in_progress" {
            return false;
        }
        match &entry.lock {
            None => true,
            Some(lock) => lock.is_stale(now) || lock.content_silent_updater(now),
        }
    }

    /// Append a journal event to the entry at `at`, capping the
    /// journal at `QUEUE_EVENT_JOURNAL_CAP` (oldest first out)
    /// and stamping the entry updated.
    pub(crate) fn push_event(&mut self, at: usize, event: QueueEvent) {
        let entry = &mut self.entries[at];
        entry.events.push(event);
        if entry.events.len() > QUEUE_EVENT_JOURNAL_CAP {
            let overflow = entry.events.len() - QUEUE_EVENT_JOURNAL_CAP;
            entry.events.drain(..overflow);
        }
        entry.updated_at = now_iso();
    }

    /// Validate one `freshcrab event` text field against the
    /// board's rules: no control characters, at most
    /// `EVENT_TEXT_CAP` characters. A bad field is an input
    /// error (the CLI maps it to exit 2, like the board).
    pub(crate) fn validate_event_text(text: &str, field: &str) -> Result<(), QueueError> {
        if text.chars().any(|c| c.is_control()) {
            return Err(QueueError(format!(
                "invalid {field}: control characters are not allowed"
            )));
        }
        if text.chars().count() > EVENT_TEXT_CAP {
            return Err(QueueError(format!(
                "invalid {field}: over {EVENT_TEXT_CAP} characters"
            )));
        }
        Ok(())
    }

    /// Validate one `freshcrab event` text field that must carry
    /// a value: the worker recording the event, the
    /// question it asks, the choices it offers. Blank (empty or
    /// whitespace-only) is refused like a control character or an
    /// over-long field — a blank worker names nobody, a blank
    /// question asks nothing, and a blank choice is no choice.
    /// The backend re-validates (it is not CLI-only).
    pub(crate) fn validate_event_text_nonblank(text: &str, field: &str) -> Result<(), QueueError> {
        if text.trim().is_empty() {
            return Err(QueueError(format!("invalid {field}: must not be blank")));
        }
        Self::validate_event_text(text, field)
    }

    /// Record one board event for an entry, from an external
    /// orchestrator: the `freshcrab event` backend. The
    /// board's validation rules apply: the phase must be a
    /// writable board phase (`BOARD_WRITABLE_PHASES` — the
    /// submitter/forward phases are refused as input errors);
    /// text fields carry no control characters and at most
    /// `EVENT_TEXT_CAP` characters; the worker, the question and
    /// the choices must be nonblank; at most
    /// `EVENT_OPTIONS_CAP` options; an event for an
    /// unknown item in any phase other than `queued` is refused;
    /// a `queued` event for an already-open item is refused
    /// (transition it instead); `--ask` is only valid with
    /// `--to waiting-user` and escalates through
    /// `escalate_with_handoff_for`, so the notification carries
    /// the ask and its options. Working phases set the lock step
    /// directly — the board-phase vocabulary is closed, so the
    /// step is set, not reported through `report_content` (which
    /// only advances its own fixed step set). The `filed` /
    /// `landed` / `forwarded` phases are refused: the submitter
    /// and forward paths record those, never an external event.
    /// Returns the board's print line,
    /// `<item> <old>→<new>: <event>`.
    /// `record_external_event_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_external_event(
        &mut self,
        package: &str,
        instance: &str,
        event: &ExternalEvent,
        dry_run: &DryRun,
    ) -> Result<String, QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_external_event_target(&target, package, instance, event, dry_run)
    }

    pub fn record_external_event_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        event: &ExternalEvent,
        dry_run: &DryRun,
    ) -> Result<String, QueueError> {
        // Validation first, before the dry-run gate: a bad event
        // errors like the live path instead of reporting a
        // would-do (the board exits 2 on bad input; the CLI maps
        // the error kind).
        if !BOARD_PHASES.contains(&event.to.as_str()) {
            return Err(QueueError(format!(
                "unknown board phase: {:?}; the writable phases are {}",
                event.to,
                BOARD_WRITABLE_PHASES.join(", ")
            )));
        }
        if !BOARD_WRITABLE_PHASES.contains(&event.to.as_str()) {
            return Err(QueueError(format!(
                "cannot record {} for {package}: the {} phase is recorded by the submitter / forward path, not by an external event",
                event.to, event.to
            )));
        }
        if !valid_obs_name(package) {
            return Err(QueueError(format!("invalid package name: {package:?}")));
        }
        Self::validate_event_text_nonblank(&event.agent, "agent")?;
        Self::validate_event_text(&event.event, "event")?;
        if let Some(blocker) = &event.blocker {
            Self::validate_event_text(blocker, "blocker")?;
        }
        if let Some(ask) = &event.ask {
            Self::validate_event_text_nonblank(ask, "ask")?;
        }
        if event.options.len() > EVENT_OPTIONS_CAP {
            return Err(QueueError(format!(
                "--options takes at most {EVENT_OPTIONS_CAP} options"
            )));
        }
        for option in &event.options {
            Self::validate_event_text_nonblank(option, "option")?;
        }
        if let Some(version) = &event.factory_version {
            Self::validate_event_text(version, "factory-version")?;
        }
        if let Some(version) = &event.upstream_version {
            Self::validate_event_text(version, "upstream-version")?;
        }
        if event.ask.is_some() && event.to != "waiting-user" {
            return Err(QueueError(
                "--ask is only valid with --to waiting-user".to_string(),
            ));
        }
        if !event.options.is_empty() && event.ask.is_none() {
            return Err(QueueError("--options needs --ask".to_string()));
        }
        if (event.factory_version.is_some() || event.upstream_version.is_some())
            && event.to != "queued"
        {
            return Err(QueueError(
                "--factory-version / --upstream-version are only valid with --to queued"
                    .to_string(),
            ));
        }
        // An omitted instance resolves like the heartbeat's:
        // the sole entry for the package pins it, several refuse
        // as ambiguous, none leaves the creation path below.
        let resolved_instance = self.resolve_instance(package, instance, "record event for")?;
        let instance = resolved_instance.as_deref().unwrap_or(instance);
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(target, package, instance));
        let from = match at {
            Some(at) => Self::board_phase(&self.entries[at]).to_string(),
            None => "new".to_string(),
        };
        let item = if instance.is_empty() {
            package.to_string()
        } else {
            format!("{package} (instance {instance})")
        };
        let line = format!("{item} {from}→{}: {}", event.to, event.event);
        let agent = if event.agent.is_empty() {
            "external".to_string()
        } else {
            event.agent.clone()
        };
        // State checks before the dry-run gate, so a dry-run
        // event for a missing, already-open, or wrong-state item
        // errors like the live path instead of reporting a
        // would-do (the decide prelude rule).
        match at {
            None if event.to != "queued" => {
                return Err(QueueError(format!(
                    "cannot record event for {package}: no queue entry for the package; only a queued event creates one"
                )));
            }
            None if event.factory_version.is_none() || event.upstream_version.is_none() => {
                return Err(QueueError(format!(
                    "cannot create {package}: a queued event for an unknown item needs --factory-version and --upstream-version"
                )));
            }
            Some(at) if self.entries[at].cancelled() => {
                return Err(QueueError(format!(
                    "cannot record {} for {package}: cancelled update requires explicit retry",
                    event.to
                )));
            }
            Some(at) if event.to == "queued" => {
                // Skipped work projects no phase: the refusal
                // reads the entry status instead of an empty
                // phase.
                let phase = Self::board_phase(&self.entries[at]);
                let phase = if phase.is_empty() {
                    self.entries[at].status.as_str()
                } else {
                    phase
                };
                return Err(QueueError(format!(
                    "cannot queue {package}: the item is already open (phase {phase})"
                )));
            }
            Some(at)
                if event.to == "blocked"
                    && (self.entries[at].status == "done"
                        || self.entries[at].status == "escalated") =>
            {
                return Err(QueueError(format!(
                    "cannot record blocked for {package}: entry is {}",
                    self.entries[at].status
                )));
            }
            Some(at) if event.to == "waiting-user" && self.entries[at].status == "done" => {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: entry is done"
                )));
            }
            Some(at)
                if event.to == "ready-to-file" && self.entries[at].pending_filing.is_none() =>
            {
                return Err(QueueError(format!(
                    "cannot record ready-to-file for {package}: no filing is pending"
                )));
            }
            Some(at)
                if BOARD_WORKING_PHASES.contains(&event.to.as_str())
                    && self.entries[at].status != "pending"
                    && self.entries[at].status != "in_progress" =>
            {
                return Err(QueueError(format!(
                    "cannot record {} for {package}: entry is {}",
                    event.to, self.entries[at].status
                )));
            }
            Some(_) if event.to == "waiting-user" && event.ask.is_none() => {
                return Err(QueueError(
                    "--ask is required with --to waiting-user".to_string(),
                ));
            }
            _ => {}
        }
        // A "blocked" event discards a pending filing, a
        // "blocked"/"ready-to-file" event releases the assignment
        // lock, and a "waiting-user" event escalates, which clears
        // the lock, a pending filing and the action intent: all
        // three run through paths that clear without the
        // working-transition checks. Apply those checks here — a
        // pending filing refuses "blocked" and "waiting-user" (the
        // filing is prior work), a lockless unreconciled intent
        // refuses "waiting-user", and a live lock held by another
        // agent refuses any of the three events; only the holder
        // may release its own entry. A stale lock is reconciled
        // in the arm below, like the working transition.
        if let Some(at) = at {
            let entry = &self.entries[at];
            if event.to == "blocked" && entry.pending_filing.is_some() {
                return Err(QueueError(format!(
                    "cannot record blocked for {package}: a filing is pending; file it or clear it via collect/reclaim first"
                )));
            }
            if event.to == "waiting-user" && entry.pending_filing.is_some() {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: a filing is pending; file it or clear it via collect/reclaim first"
                )));
            }
            if event.to == "waiting-user" && entry.action_intent.is_some() && entry.lock.is_none() {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: unreconciled action intent ({}); reclaim will escalate it",
                    entry.action_intent.as_deref().unwrap_or_default()
                )));
            }
            if matches!(
                event.to.as_str(),
                "blocked" | "ready-to-file" | "waiting-user"
            ) && let Some(lock) = &entry.lock
                && lock.locked_by != agent
                && !lock.reclaimable(now_unix())
            {
                return Err(QueueError(format!(
                    "cannot record {} for {package}: entry is locked by a live holder ({})",
                    event.to, lock.locked_by
                )));
            }
        }
        // The arms below run their eligibility through the shared
        // transition and reconcile paths, whose checks run before
        // their own dry-run gates — but this gate returns before
        // the arms run, so a dry-run event would skip them. Run
        // the arm's checks here too, so a dry-run event reports
        // the same refusals as the live path; the gate below
        // still guards every write.
        match at {
            Some(_)
                if matches!(
                    event.to.as_str(),
                    "blocked" | "ready-to-file" | "waiting-user"
                ) =>
            {
                self.stale_takeover_eligible(
                    target,
                    package,
                    instance,
                    &agent,
                    None,
                    now_unix(),
                    dry_run,
                )?;
            }
            Some(_) if BOARD_WORKING_PHASES.contains(&event.to.as_str()) => {
                self.working_transition_eligible(
                    target,
                    package,
                    instance,
                    &agent,
                    None,
                    now_unix(),
                    dry_run,
                )?;
            }
            None => {
                // A queued event for an unknown item creates it:
                // the live path refuses when the work item is
                // already in flight or parked escalated on the
                // same update (see `add`), so the dry run refuses
                // the same way instead of reporting a would-do.
                if self.in_flight_for_target(target, package, instance) {
                    return Err(QueueError(format!(
                        "cannot create {package}: the same work item is already in flight"
                    )));
                }
                // The scan covers every entry for the work item,
                // not just the first: `matches_work_item` wildcards
                // on an empty instance, so a non-escalated entry in
                // front must not shadow an escalated one behind it.
                // Otherwise the dry run
                // reports a would-create while the live path
                // refuses through `add`.
                let upstream = event.upstream_version.as_deref().unwrap_or_default();
                if self.entries.iter().any(|e| {
                    e.matches_work_item_target(target, package, instance)
                        && e.status == "escalated"
                        && compare_evr(&e.upstream_version, upstream) == Ordering::Equal
                }) {
                    // No Hotfix exception, unlike `add`: event
                    // creation is always Routine, so a Hotfix
                    // refresh can never arrive here.
                    return Err(QueueError(format!(
                        "cannot create {package}: the same work item is already in flight"
                    )));
                }
            }
            _ => {}
        }
        if !self.state_allowed(
            dry_run,
            &format!("record event for {package}: {}", event.event),
        ) {
            return Ok(line);
        }
        match at {
            None => {
                let (Some(factory_version), Some(upstream_version)) =
                    (&event.factory_version, &event.upstream_version)
                else {
                    return Err(QueueError(format!(
                        "cannot create {package}: a queued event for an unknown item needs --factory-version and --upstream-version"
                    )));
                };
                // Create through the normal insertion checks,
                // not a direct push: the work-item dedup refreshes
                // an existing entry in place instead of duplicating
                // it, and an in-flight work item refuses the
                // creation instead of queueing beside it.
                let mut entry = QueueEntry::new(
                    package,
                    factory_version,
                    upstream_version,
                    "event",
                    &Target::Factory,
                    UpdateKind::Routine,
                );
                entry.instance = instance.to_string();
                let created = self
                    .add(entry, DedupChecks::none(), dry_run)
                    .map_err(|e| QueueError(format!("{e}")))?;
                let Some(created) = created else {
                    return Err(QueueError(format!(
                        "cannot create {package}: the same work item is already in flight"
                    )));
                };
                let at = self
                    .entries
                    .iter()
                    .position(|e| {
                        e.matches_identity_target(&created.target, package, &created.instance)
                    })
                    .ok_or_else(|| Self::no_entry_error(package, &created.instance))?;
                let journal = QueueEvent::now(
                    package,
                    &created.instance,
                    &from,
                    &event.to,
                    &event.event,
                    &agent,
                );
                self.push_event(at, journal);
            }
            Some(at) => {
                if event.to == "waiting-user" {
                    // The ask opens a decision: escalate through
                    // the shared path, so the notification
                    // carries the ask and its options and the
                    // journal records the escalation (the
                    // escalate hook appends it, so this arm
                    // appends nothing itself). The escalation
                    // clears the lock, a pending filing and the
                    // action intent, so a stale lock is
                    // reconciled first: a finished handover or
                    // an unreconciled intent refuses the event
                    // instead of being discarded, like the
                    // working transition.
                    self.reconcile_stale_lock_for_target(
                        target,
                        package,
                        instance,
                        &agent,
                        now_unix(),
                        dry_run,
                    )?;
                    let ask = event.ask.clone().ok_or_else(|| {
                        QueueError("--ask is required with --to waiting-user".to_string())
                    })?;
                    let step = self.entries[at]
                        .lock
                        .as_ref()
                        .and_then(|lock| lock.step.clone())
                        .unwrap_or_else(|| "event".to_string());
                    let reason = event.blocker.clone().unwrap_or_else(|| ask.clone());
                    let handoff = HandoffRecord::new(
                        HandoffKind::Human,
                        &step,
                        HandoffProgress::default(),
                        Vec::new(),
                        &ask,
                        "",
                        self.entries[at].attempts,
                        &agent,
                        None,
                    )
                    .with_options(event.options.clone());
                    self.escalate_with_handoff_for_target(
                        target,
                        package,
                        instance,
                        &reason,
                        Some(handoff),
                        dry_run,
                    )?;
                    return Ok(line);
                }
                if event.to == "ready-to-file" {
                    self.reconcile_stale_lock_for_target(
                        target,
                        package,
                        instance,
                        &agent,
                        now_unix(),
                        dry_run,
                    )?;
                    self.set_status_for_target(target, package, instance, "pending", dry_run)?;
                } else if BOARD_WORKING_PHASES.contains(&event.to.as_str()) {
                    // The shared transition: a pending filing
                    // refuses the event, and a stale lock is
                    // reconciled before the lock is taken; the
                    // working phase rides the lock step.
                    self.transition_to_working_for_target(
                        target,
                        package,
                        instance,
                        &agent,
                        Some(event.to.as_str()),
                        now_unix(),
                        dry_run,
                    )?;
                } else {
                    // "blocked": the remaining board phase.
                    self.reconcile_stale_lock_for_target(
                        target,
                        package,
                        instance,
                        &agent,
                        now_unix(),
                        dry_run,
                    )?;
                    self.set_status_for_target(target, package, instance, "blocked", dry_run)?;
                }
                let mut journal =
                    QueueEvent::now(package, instance, &from, &event.to, &event.event, &agent);
                journal.blocker = event.blocker.clone();
                journal.ask = event.ask.clone();
                journal.options = event.options.clone();
                self.push_event(at, journal);
            }
        }
        Ok(line)
    }

    pub(crate) fn claim_start(
        entry: &QueueEntry,
        worker: &str,
        id: &str,
        now: u64,
    ) -> Option<ClaimStart> {
        let Some(lock) = &entry.lock else {
            return Some(ClaimStart::At(now));
        };
        if let Some(active) = &lock.external_run {
            return (active != id).then_some(ClaimStart::Restart);
        }
        if entry.status != "in_progress" || entry.spawn_record.is_some() {
            return Some(ClaimStart::At(now));
        }

        let locked_at = match &lock.unnamed_run {
            Some(run) => run.at,
            None => lock.locked_at.parse::<u64>().ok()?,
        };
        let assignment_start = if lock.locked_by != worker {
            ClaimStart::At(now)
        } else {
            ClaimStart::Continued(
                (crate::outcomes::Outcomes::oldest_start(now)..=now)
                    .contains(&locked_at)
                    .then_some(locked_at),
            )
        };
        if lock.tracks_external_run {
            return Some(assignment_start);
        }

        match Self::legacy_assignment(entry, lock, now)? {
            LegacyAssignment::Named { id: active, .. } if active != id => Some(ClaimStart::Restart),
            LegacyAssignment::Named { started, .. } if lock.locked_by != worker => {
                started.map(ClaimStart::At)
            }
            LegacyAssignment::Named { started, .. } => Some(ClaimStart::Continued(started)),
            LegacyAssignment::Working => Some(assignment_start),
            LegacyAssignment::UnnamedClaim => {
                (lock.locked_by != worker).then_some(ClaimStart::At(now))
            }
        }
    }

    pub(crate) fn legacy_assignment<'a>(
        entry: &'a QueueEntry,
        lock: &ItemLock,
        now: u64,
    ) -> Option<LegacyAssignment<'a>> {
        // Pre-upgrade locks lack the run ID. A bounded journal may retain only
        // renewals, so require evidence of the original claim for this lock.
        let locked_at = lock.locked_at.parse::<u64>().ok()?;
        let mut working_start = false;
        let mut original = None;
        for event in &entry.events {
            if event.event != "claimed" {
                working_start |= event.time == lock.locked_at
                    && event.agent == lock.locked_by
                    && event.package == entry.package
                    && event.instance == entry.instance
                    && BOARD_WORKING_PHASES.contains(&event.to.as_str());
                continue;
            }
            let at = event.time.parse::<u64>().ok()?;
            if at < locked_at {
                continue;
            }
            if at > now
                || event.package != entry.package
                || event.instance != entry.instance
                || event.agent != lock.locked_by
            {
                return None;
            }
            let run = event.next.as_deref().filter(|s| !s.trim().is_empty());
            match original {
                // A later claim names the work already acquired by this holder.
                _ if working_start && run.is_none() => continue,
                None if working_start && BOARD_WORKING_PHASES.contains(&event.from.as_str()) => {
                    original = Some((run, locked_at));
                }
                None if at == locked_at || event.from == "queued" => original = Some((run, at)),
                Some((first, start)) if first == run && at >= start => {}
                _ => return None,
            }
        }
        match original {
            Some((Some(id), at)) => Some(LegacyAssignment::Named {
                id,
                started: (at >= crate::outcomes::Outcomes::oldest_start(now)).then_some(at),
            }),
            _ if working_start => Some(LegacyAssignment::Working),
            Some((None, _)) => Some(LegacyAssignment::UnnamedClaim),
            None => None,
        }
    }

    /// Take the assignment lock on an entry for an external
    /// worker: the `freshcrab claim` backend, the missing
    /// wire for the STALL half of the skill's heartbeat check.
    /// The entry must exist and be pending or in_progress; a lock
    /// held by a live holder is refused; a stale lock is taken
    /// over (the reclaim semantics, not a silent steal — a
    /// reclaimed lock's holder is dead by `reclaimable`); a lock
    /// held by the same worker heartbeats. A fresh take bumps
    /// `attempts`, like the dispatcher's take. The journal
    /// records the claim; after it, `heartbeat` works for the
    /// external worker, so lock progress feeds stale reclaim and
    /// content-silence escalation.
    /// `claim_entry_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn claim_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        worker: &str,
        run: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.claim_entry_for_target(&target, package, instance, worker, run, dry_run)
    }

    pub fn claim_entry_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        worker: &str,
        run: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        Self::validate_event_text_nonblank(worker, "worker")?;
        if let Some(run) = run {
            Self::validate_event_text(run, "run")?;
        }
        // An omitted instance resolves like the heartbeat's:
        // the sole entry for the package pins it, several refuse
        // as ambiguous, none errors on the lookup below.
        let resolved = self.resolve_instance(package, instance, "claim")?;
        let instance = resolved.as_deref().unwrap_or(instance);
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if self.entries[at].status != "pending" && self.entries[at].status != "in_progress" {
            return Err(QueueError(format!(
                "cannot claim {package}: entry is {}",
                self.entries[at].status
            )));
        }
        let now = now_unix();
        // The journal's `from` is the phase before the claim:
        // board_phase returns a static phase, so capturing it
        // here holds no borrow over the mutation below.
        let from = Self::board_phase(&self.entries[at]);
        let current = &self.entries[at];
        let run_id = run.filter(|id| !id.trim().is_empty());
        let start = run_id.and_then(|id| Self::claim_start(current, worker, id, now));
        if let Some(id) = run_id {
            use crate::outcomes::Run;
            if self
                .outcomes
                .runs
                .iter()
                .rev()
                .find(|r| r.instance == instance && r.id == id)
                .is_some_and(|r| {
                    r.package != package || !matches!(r.state, Run::Pending | Run::Unknown)
                })
            {
                return Err(QueueError(format!(
                    "cannot claim {package}: run {id} already finished or belongs to another package"
                )));
            }
        }
        // Only a takeover by another worker reconciles the
        // attached spawn. An unnamed claim beside a
        // container-bearing spawn refuses the same way: unnamed
        // cannot prove it is that spawn's own worker (the
        // shared transition guard below refuses it too; this
        // names the attached spawn at the claim surface).
        if let Some(spawn) = &current.spawn_record
            && run_id != Some(spawn.run_id.as_str())
            && (run_id.is_some() || current.spawn_container_bearing())
            && current
                .lock
                .as_ref()
                .is_none_or(|lock| lock.locked_by == worker)
        {
            return Err(QueueError(match run_id {
                Some(id) => format!(
                    "cannot claim {package}: run {id} differs from attached spawn {}",
                    spawn.run_id
                ),
                None => format!(
                    "cannot claim {package}: attached spawn (run {}) may still be running; name its run to continue it, or run reclaim or dispatch first so its container is stopped",
                    spawn.run_id
                ),
            }));
        }
        // The shared transition: a pending filing refuses the
        // claim, and a stale lock is reconciled (never silently
        // dropped) before the lock is taken. The transition's
        // eligibility runs in dry-run too, so the gate below
        // guards only the journal, never the refusals.
        self.start_work_for(target, package, instance, worker, run_id, now, dry_run)?;
        if !self.state_allowed(dry_run, &format!("claim {package} for {worker}")) {
            return Ok(());
        }
        let entry = &mut self.entries[at];
        let started_at = match start {
            Some(ClaimStart::Restart) => {
                let lock = entry.lock.as_mut().expect("claim took lock");
                lock.named_in_place = false;
                lock.progress_at = now.to_string();
                lock.step = None;
                lock.progress = HandoffProgress::default();
                Some(now)
            }
            Some(ClaimStart::Continued(at)) => {
                entry.lock.as_mut().expect("claim took lock").named_in_place = true;
                at
            }
            Some(ClaimStart::At(at)) => Some(at),
            None => None,
        };
        // `to` is the board phase after the claim (the lock step,
        // or updating), never the store status.
        let to = Self::board_phase(entry);
        let mut journal = QueueEvent::now(package, instance, from, to, "claimed", worker);
        journal.time = now.to_string();
        if let Some(id) = run_id {
            if !matches!(start, Some(ClaimStart::Continued(_)))
                && entry.lock.as_ref().and_then(|l| l.external_run.as_deref()) != Some(id)
            {
                self.outcomes
                    .finish_claim(entry, crate::outcomes::Run::Cancelled);
            }
            let lock = entry.lock.as_mut().expect("claim took lock");
            lock.unnamed_run = None;
            lock.external_run = Some(id.to_owned());
            if let Some(spawn) = &entry.spawn_record {
                self.outcomes
                    .run(package, instance, spawn, crate::outcomes::Run::Pending);
            } else if let Some(started) = started_at {
                self.outcomes.record_run(
                    package,
                    instance,
                    id,
                    started,
                    crate::outcomes::Run::Pending,
                );
            } else {
                self.outcomes
                    .finish_claim(entry, crate::outcomes::Run::Pending);
            }
        }
        journal.next = run.map(str::to_string);
        self.push_event(at, journal);
        Ok(())
    }

    /// Report content on the locked entry for `package`: record the
    /// step reached and the artifact refs produced, refreshing both
    /// the progress timestamp and the content timestamp, so a
    /// long-running worker is never reclaimed while it reports and
    /// a re-spawned worker re-verifies the refs instead of redoing
    /// them. A report that carries no new content refreshes the
    /// progress timestamp only. Errors when the entry has no lock
    /// (nothing to report content on) or no such entry.
    pub fn heartbeat_entry(
        &mut self,
        package: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.heartbeat_entry_for(package, "", step, progress, now, dry_run)
    }

    /// Report content on the locked entry for the (package,
    /// instance) pair: the entry identity is (package, instance),
    /// so two entries for the same package on different instances
    /// are different work items (see `QueueEntry::matches_identity`)
    /// and a package-only lookup would report to the first match —
    /// a guess. Callers that know the instance report here.
    /// `heartbeat_entry_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn heartbeat_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.heartbeat_entry_for_target(&target, package, instance, step, progress, now, dry_run)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn heartbeat_entry_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("heartbeat {package}")) {
            return Ok(());
        }
        // A batch member run heartbeats the batch lock: member
        // locks stay untouched while batched, so the progress
        // content lands on the batch's lock instead.
        let batch_id = self
            .entries
            .iter()
            .find(|e| e.matches_identity(package, instance))
            .and_then(|e| e.batch_id.clone());
        if let Some(batch_id) = batch_id
            && self
                .entries
                .iter()
                .find(|e| e.matches_identity(package, instance))
                .is_some_and(|e| e.lock.is_none())
            && let Some(batch) = self.batch_mut(&batch_id)
            && let Some(lock) = &mut batch.lock
        {
            lock.report_content(step, progress, now);
            batch.updated_at = now_iso();
            self.report_progress();
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        match &mut entry.lock {
            Some(lock) => lock.report_content(step, progress, now),
            None => {
                return Err(QueueError(format!(
                    "cannot heartbeat {package}: entry is not locked"
                )));
            }
        }
        entry.updated_at = now_iso();
        self.report_progress();
        Ok(())
    }

    /// Release the assignment lock on the entry for `package`.
    /// Idempotent: an unlocked entry stays unlocked. Errors when
    /// there is no such entry.
    pub fn unlock_entry(&mut self, package: &str, dry_run: &DryRun) -> Result<(), QueueError> {
        self.unlock_entry_for(package, "", dry_run)
    }

    /// Release the assignment lock on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`). A pending action intent
    /// survives the unlock: it is the durable guard against
    /// re-committing a possibly-landed write, cleared only by a
    /// reconciled action or an escalation.
    /// `unlock_entry_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn unlock_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.unlock_entry_for_target(&target, package, instance, dry_run)
    }

    pub fn unlock_entry_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("unlock {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.cancelling() {
            return Err(QueueError("cancellation pending".into()));
        }
        self.outcomes
            .finish_claim(entry, crate::outcomes::Run::Unknown);
        entry.lock = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Undo the attempt counted by a fresh lock take when the
    /// caller reached no filing: a re-check failure after the
    /// submitter took the lock spends an attempt though nothing
    /// was attempted, and the schedule would prioritise the entry
    /// as if it had been. Saturating, and only for a take this
    /// call made (a heartbeat re-acquire takes no attempt, so
    /// callers only restore one they know they took). In dry-run,
    /// records the would-do and mutates the shadow preview.
    /// `unspend_attempt_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn unspend_attempt_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.unspend_attempt_for_target(&target, package, instance, dry_run)
    }

    pub fn unspend_attempt_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("unspend attempt for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.attempts = entry.attempts.saturating_sub(1);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record the mutating action the lock holder is about to take
    /// (e.g. `file SR 1401757 for foo`): the durable action intent
    /// reclaim checks before auto-retrying (see `reclaim_stale`).
    /// The intent lives on the entry, not the lock, and first wins:
    /// an entry that already carries an intent keeps it — a second
    /// intent means a previous run may already have acted, so
    /// overwriting it would lose the only record of a
    /// possibly-landed write. Callers check the intent first and
    /// escalate instead of re-acting (the review side's rule, see
    /// `ReviewQueue::record_action_intent`). Errors when the entry
    /// has no lock (only the holder records an intent) or no such
    /// entry, or when an intent is already recorded.
    pub fn record_action_intent(
        &mut self,
        package: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_action_intent_for(package, "", intent, dry_run)
    }

    /// Record the mutating action on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so an intent lands on the
    /// entry that will take the action, never another instance's
    /// entry for the same package — a package-only lookup would
    /// attach to the first match, a guess.
    /// `record_action_intent_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_action_intent_for(
        &mut self,
        package: &str,
        instance: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_action_intent_for_target(&target, package, instance, intent, dry_run)
    }

    pub fn record_action_intent_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!("record action intent for {package}: {intent}"),
        ) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.lock.is_none() {
            return Err(QueueError(format!(
                "cannot record action intent for {package}: entry is not locked"
            )));
        }
        if let Some(existing) = &entry.action_intent {
            return Err(QueueError(format!(
                "cannot record action intent for {package}: already recorded: {existing}"
            )));
        }
        if entry.cancelling() {
            return Err(QueueError("cancellation pending".into()));
        }
        entry.action_intent = Some(intent.to_string());
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Clear the action intent on the entry for the (package,
    /// instance) pair, in memory only: the caller recorded an
    /// intent for an action that never happened (a failed persist,
    /// a refused filing) and must not let a later save persist it
    /// — a stale intent would park the entry for escalation
    /// instead of letting the next run retry it. Silent when
    /// there is no such entry: clearing is a repair step, never a
    /// store operation. No lock needed: the intent lives on the
    /// entry, not the lock.
    /// `clear_action_intent_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn clear_action_intent_for(&mut self, package: &str, instance: &str, dry_run: &DryRun) {
        if self.ambiguous_identity(package, instance) {
            return;
        }
        let target = self.unambiguous_target(package, instance);
        self.clear_action_intent_for_target(&target, package, instance, dry_run)
    }

    pub fn clear_action_intent_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("clear action intent for {package}")) {
            return;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            entry.action_intent = None;
        }
    }

    /// Record the foreign-duplicate condition on the standing
    /// intent for the (package, instance) pair: the filing
    /// landed beside a foreign duplicate and its exact id is
    /// not yet reconciled, so adoption must escalate instead
    /// of filing clean. In memory only, like
    /// `clear_action_intent_for` — the caller's outcome save
    /// persists it with the retained intent.
    /// `note_foreign_duplicate_intent_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn note_foreign_duplicate_intent_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) {
        if self.ambiguous_identity(package, instance) {
            return;
        }
        let target = self.unambiguous_target(package, instance);
        self.note_foreign_duplicate_intent_for_target(&target, package, instance, dry_run)
    }

    pub fn note_foreign_duplicate_intent_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) {
        self.note_foreign_duplicate_intent_with_reason_for_target(
            target, package, instance, None, dry_run,
        );
    }

    /// [`Self::note_foreign_duplicate_intent_for`] carrying
    /// an escalation reason on the retained intent (see
    /// `mark_intent_foreign_duplicate_with_reason`).
    /// `note_foreign_duplicate_intent_with_reason_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn note_foreign_duplicate_intent_with_reason_for(
        &mut self,
        package: &str,
        instance: &str,
        reason: Option<&str>,
        dry_run: &DryRun,
    ) {
        if self.ambiguous_identity(package, instance) {
            return;
        }
        let target = self.unambiguous_target(package, instance);
        self.note_foreign_duplicate_intent_with_reason_for_target(
            &target, package, instance, reason, dry_run,
        )
    }

    pub fn note_foreign_duplicate_intent_with_reason_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        reason: Option<&str>,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(
            dry_run,
            &format!("note foreign duplicate intent for {package}"),
        ) {
            return;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            && let Some(intent) = &entry.action_intent
        {
            entry.action_intent = Some(mark_intent_foreign_duplicate_with_reason(intent, reason));
        }
    }

    /// Record the dispatch intent on the entry for the
    /// (package, instance) pair, before the worker runs: the
    /// pre-assigned run id the spawn will carry (see
    /// `DispatchIntent`). The caller persists the queue before
    /// spawning — the intent is the durable record a crash
    /// after the spawn leaves for reclaim. Errors when the
    /// entry has no lock (only the holder dispatches), when a
    /// dispatch intent already stands (crash residue: a worker
    /// may already run uncollected under it, so a second
    /// dispatch must never overwrite it), or when a spawn
    /// record already stands (the entry is parked, not
    /// dispatchable).
    /// `record_dispatch_intent_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_dispatch_intent_for(
        &mut self,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_dispatch_intent_for_target(&target, package, instance, run_id, now, dry_run)
    }

    pub fn record_dispatch_intent_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_dispatch_intent_with_backend_for_target(
            target,
            package,
            instance,
            run_id,
            now,
            Some(crate::config::AgentBackend::Opencode),
            dry_run,
        )
    }

    /// `record_dispatch_intent_for` naming the backend the
    /// dispatch selected: the intent's resolution stops a
    /// container only for a run that may have one (see
    /// `DispatchIntent::backend`). The dispatcher records
    /// through here; the plain form keeps the
    /// container-bearing reading for callers that name no
    /// backend.
    /// `record_dispatch_intent_with_backend_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_dispatch_intent_with_backend_for(
        &mut self,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        backend: Option<crate::config::AgentBackend>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_dispatch_intent_with_backend_for_target(
            &target, package, instance, run_id, now, backend, dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_dispatch_intent_with_backend_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        backend: Option<crate::config::AgentBackend>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_dispatch_intent_with_backend_and_mode_for_target(
            target, package, instance, run_id, now, backend, None, dry_run,
        )
    }

    /// `record_dispatch_intent_with_backend_for` stamping the
    /// dispatch mode on the intent: the broker scope and every
    /// same-run union read it, so the mode survives compaction
    /// and duplicate merges.
    #[allow(clippy::too_many_arguments)]
    /// `record_dispatch_intent_with_backend_and_mode_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_dispatch_intent_with_backend_and_mode_for(
        &mut self,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        backend: Option<crate::config::AgentBackend>,
        mode: Option<crate::live_gate::LiveGate>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_dispatch_intent_with_backend_and_mode_for_target(
            &target, package, instance, run_id, now, backend, mode, dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_dispatch_intent_with_backend_and_mode_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        backend: Option<crate::config::AgentBackend>,
        mode: Option<crate::live_gate::LiveGate>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!("record dispatch intent for {package} (run {run_id})"),
        ) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.cancelling() || entry.cancelled() {
            return Err(QueueError("cancellation pending".into()));
        }
        if !crate::handover::valid_run_id(run_id) {
            return Err(QueueError(format!(
                "cannot record dispatch intent for {package}: run id {run_id:?} is not a valid path/container component"
            )));
        }
        // A batched member carries no member lock: the batch
        // lock is the lock that stands for its member run.
        let batch_locked = entry.batch_id.as_deref().is_some_and(|batch_id| {
            self.batches
                .iter()
                .any(|b| b.id == batch_id && b.lock.is_some())
        });
        if entry.lock.is_none() && !batch_locked {
            return Err(QueueError(format!(
                "cannot record dispatch intent for {package}: entry is not locked"
            )));
        }
        if let Some(existing) = entry.first_dispatch_intent_run_id() {
            return Err(QueueError(format!(
                "cannot record dispatch intent for {package}: dispatch intent already recorded (run {existing}); a worker may already be running uncollected"
            )));
        }
        if let Some(spawn) = &entry.spawn_record {
            return Err(QueueError(format!(
                "cannot record dispatch intent for {package}: spawn already recorded (run {})",
                spawn.run_id
            )));
        }
        entry.dispatch_intent = Some(
            DispatchIntent::new(run_id, &now.to_string())
                .with_backend(backend)
                .with_mode(mode),
        );
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Clear the orphan record for exactly `run_id`, in memory
    /// only: that run's resolution is confirmed, distinct runs
    /// stand. Silent when there is no such entry. Record-only:
    /// the dispatcher clears through here after its stop
    /// authority already abandoned the run's broker and log
    /// receiver, a duplicate clear beside a standing spawn
    /// must keep both, and a pre-spawn persist failure never
    /// registered either. The reclaim clear, which confirms
    /// resolution itself, goes through
    /// `clear_resolved_dispatch_intent_run_for`.
    pub(crate) fn clear_dispatch_intent_run_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
    ) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            entry.remove_dispatch_intent_run(run_id);
        }
    }

    /// Clear a distinct/intent-only orphan whose reclaim
    /// resolution is confirmed — the kill pass killed or
    /// confirmed gone every container target and the handover
    /// revoke resolved — and abandon the run's worker broker
    /// and log receiver with its record: no spawn funnel ever
    /// takes an intent-only run, so without this the cleared
    /// run keeps authorizing OBS operations until its broker
    /// deadline. A run still standing in any record after the
    /// clear (the spawn record, or another intent naming it)
    /// keeps both, like the duplicate-of-spawn clear. An
    /// unconfirmed reclaim never reaches here: a failed kill
    /// defers the entry and an unresolved revoke keeps the
    /// record, so both stand beside it.
    pub(crate) fn clear_resolved_dispatch_intent_run_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        dry_run: &DryRun,
    ) {
        // Quiesce first when this clear would drop the run's
        // last record: an in-flight broker mutation reports
        // unconfirmed and the intent stands for the retry,
        // instead of clearing beside the landing mutation.
        let spawn_stands = self
            .find_for_target(target, package, instance)
            .is_some_and(|entry| {
                entry
                    .spawn_record
                    .as_ref()
                    .is_some_and(|spawn| spawn.run_id == run_id)
            });
        if !spawn_stands
            && dry_run.live()
            && !self.shadow
            && crate::worker_broker::in_flight(run_id)
            && !crate::worker_broker::abandon(run_id)
        {
            // Resolution is confirmed, so egress cuts even
            // though the intent stands for the quiesce retry.
            crate::worker_egress::abandon(run_id);
            eprintln!(
                "broker operation for run {run_id} still in flight; keeping its dispatch intent"
            );
            return;
        }
        let captured = self
            .find_for_target(target, package, instance)
            .and_then(|entry| {
                entry
                    .dispatch_intents()
                    .into_iter()
                    .find(|intent| intent.run_id == run_id)
            });
        self.clear_dispatch_intent_run_for(target, package, instance, run_id);
        let stands = self
            .find_for_target(target, package, instance)
            .is_some_and(|entry| {
                entry
                    .spawn_record
                    .as_ref()
                    .is_some_and(|spawn| spawn.run_id == run_id)
                    || entry.has_dispatch_intent_run(run_id)
            });
        // The broker/log abandon is a live external action: a
        // shadow clear updates only the preview record.
        if !stands && dry_run.live() && !self.shadow {
            let broker_quiesced = crate::worker_broker::abandon(run_id);
            // Egress cuts either way, like the pre-quiesce
            // return above; only the log receiver waits for
            // the quiesce.
            crate::worker_egress::abandon(run_id);
            if !broker_quiesced {
                // Unconfirmed: restore the intent record and
                // keep the log receiver, so the retry
                // resolves the same run instead of clearing
                // beside a mutation still landing.
                eprintln!(
                    "broker operation for run {run_id} still in flight; keeping its dispatch intent"
                );
                if let Some(intent) = captured {
                    self.add_dispatch_intent_for(target, package, instance, intent);
                }
                return;
            }
            crate::worker_log::abandon(run_id);
        }
    }

    /// Record an unresolved orphan run on the entry, in memory
    /// only (the caller saves): a wrong-run spawn whose stop
    /// failed, named by its actual identity beside any intent
    /// already standing.
    pub(crate) fn add_dispatch_intent_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        intent: DispatchIntent,
    ) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            entry.add_dispatch_intent(intent);
        }
    }

    /// Restore a dispatch intent the outcome recording cleared
    /// in memory before its save failed, or whose resolution
    /// was unconfirmed: the durable intent is the orphan
    /// record, and a later save must not persist the clear
    /// without the outcome that justified it. In memory only,
    /// silent when there is no such entry. A distinct standing intent
    /// is never overwritten — the restored run rides beside it.
    pub(crate) fn restore_dispatch_intent_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        intent: DispatchIntent,
    ) {
        self.add_dispatch_intent_for(target, package, instance, intent);
    }

    /// Reclaim locks that are old and stale (see
    /// `ItemLock::reclaimable`): an item with no mutating intent
    /// goes back to `pending` for the next dispatch; an item whose
    /// lock carries an action intent is escalated for manual
    /// handling instead — it is never auto-retried, because the
    /// action may already have happened on the server and only
    /// reconciliation can tell. Only `in_progress` and `pending`
    /// entries are considered: a lock may be taken while the entry
    /// is still `pending` (the worker transitions it to
    /// `in_progress` after locking), so a worker that dies
    /// between the lock and the transition strands a reclaimable
    /// lock on a `pending` entry. Reclaim is scoped by (package,
    /// instance): each reclaimable lock acts on its own entry via
    /// `escalate_for` / `set_status_for`, so a stale lock on one
    /// instance never touches another instance's entry for the
    /// same package. Each reclaim goes through the
    /// state gate. Returns what happened; in dry-run the reclaim
    /// lands in the shadow preview and the report counts it
    /// (handover revocation stays live-only, below).
    /// A live, unclaimed request is preserved, never reclaimed: a
    /// spawn whose handover file is still `requested` and whose
    /// watcher touched its liveness marker within the claim window
    /// is a full watcher queuing internally, not a dead one — the
    /// watcher is about to claim the request, so revoking it would
    /// destroy work the live watcher owns (see
    /// `handover_is_live_unclaimed_request`). Only the live,
    /// unclaimed request is preserved; a claimed, completed, or
    /// failed handover, or a stale or absent marker, reclaims as
    /// before.
    /// The reclaimable entries: `in_progress` or `pending` with a
    /// lock reclaimable at `now`. The one reclaimable-entry filter:
    /// `reclaim_stale` and `reclaimable_spawns` both read it, so the
    /// kill pass can never kill containers the reclaim does not
    /// reclaim, or miss ones it does. A lock may be taken while the
    /// entry is still `pending` (the worker transitions it to
    /// `in_progress` after locking), so a worker that dies between
    /// the lock and the transition strands a reclaimable lock on a
    /// `pending` entry. (`escalate_content_silence` shares only the
    /// status half, with a different lock predicate, so it is not
    /// part of this filter.)
    pub fn reclaimable_entries(&self, now: u64) -> impl Iterator<Item = &QueueEntry> {
        self.entries.iter().filter(move |e| {
            (e.status == "in_progress" || e.status == "pending")
                && !e.cancelling()
                && !e.needs_cancel_collection()
                && !e.settlement_deferred()
                && e.lock.as_ref().is_some_and(|lock| lock.reclaimable(now))
        })
    }

    /// Revoke every handover path `run_id` may hold its
    /// request at (recorded and derived — see
    /// `orphan_handover_paths_for`) and fold the outcomes
    /// into one reclaim disposition for that exact run:
    /// `resolved` only when every path confirmed
    /// (revoked past its own attestation window, removed,
    /// gone, or terminal), `park` when a transient failure
    /// or a running attestation window leaves the entry for
    /// the next cycle, and a triage reason when a permanent
    /// failure, an unusable sidecar, an expired unattested
    /// sidecar, or an underivable path needs human eyes.
    /// A permanently unreadable path keeps the run
    /// unresolved; an unusable/expired sidecar resolves it
    /// with the triage reason standing. `spawn_phase` keeps
    /// a finished (completed/failed) file parked for
    /// collect instead of resolving the spawn record.
    /// The attestation anchor is the run's own
    /// (`park_revoked_for_attestation` keyed by run), so a
    /// distinct run never resolves on another run's window.
    /// `preview` computes the same disposition read-only for
    /// the shadow reclaim (nothing live is revoked or
    /// removed; the plan records a would-revoke only where
    /// live reclaim revokes), so the preview parks,
    /// escalates, or requeues exactly where live would.
    // One argument per reclaim input; the two call sites pass
    // the same context, and a bundle would obscure them.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reclaim_revoke_run(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        reason: &str,
        now: u64,
        dry_run: &DryRun,
        spawn_phase: bool,
        preview: bool,
    ) -> Result<(bool, bool, Option<String>), QueueError> {
        let paths = self.orphan_handover_paths_for_target(target, package, instance, run_id, None);
        if paths.is_empty() {
            let kind = if spawn_phase {
                "spawn"
            } else {
                "dispatch intent"
            };
            let record = if spawn_phase {
                "spawn record"
            } else {
                "orphan record"
            };
            return Ok((
                false,
                false,
                Some(format!(
                    "{kind} (run {run_id}) handover path cannot be derived (data dir unresolvable or run id invalid); keeping the {record} for triage"
                )),
            ));
        }
        let mut resolved = true;
        let mut park = false;
        let mut triage_reason: Option<String> = None;
        for path in &paths {
            let outcome = if preview {
                crate::handover::preview_revoke_outcome(std::path::Path::new(path), run_id)
            } else {
                crate::handover::revoke_handover_file(std::path::Path::new(path), run_id, reason)
            };
            if preview
                && matches!(
                    outcome,
                    Ok(crate::handover::RevokeOutcome::Revoked
                        | crate::handover::RevokeOutcome::RevokedWithCompletion
                        | crate::handover::RevokeOutcome::RevokedWithUnusableCompletion)
                )
            {
                dry_run.allow(&format!("revoke handover file {path}"));
            }
            match outcome {
                Ok(
                    crate::handover::RevokeOutcome::Completed
                    | crate::handover::RevokeOutcome::Failed,
                ) if spawn_phase => {
                    eprintln!(
                        "reclaim: handover file {path} already finished, left parked for collect"
                    );
                    resolved = false;
                    park = true;
                }
                Ok(
                    crate::handover::RevokeOutcome::Completed
                    | crate::handover::RevokeOutcome::Failed
                    | crate::handover::RevokeOutcome::Removed
                    | crate::handover::RevokeOutcome::Gone,
                ) => {}
                Ok(crate::handover::RevokeOutcome::RevokedWithUnusableCompletion) => {
                    triage_reason.get_or_insert_with(|| {
                        if preview {
                            format!(
                                "handover file {path} would revoke with an unusable completion sidecar (not a regular file); escalating for triage"
                            )
                        } else {
                            format!(
                                "handover file {path} revoked with an unusable completion sidecar (not a regular file); escalating for triage"
                            )
                        }
                    });
                }
                Ok(crate::handover::RevokeOutcome::RevokedWithCompletion) => {
                    match crate::handover::unattested_completion_age_secs(
                        std::path::Path::new(path),
                        run_id,
                        now,
                    ) {
                        Some(age) => {
                            let elapsed = self.revoked_sidecar_wait_elapsed_secs(
                                target, package, instance, run_id, age, now, dry_run,
                            )?;
                            if elapsed > crate::handover::ATTESTATION_WINDOW_SECS {
                                triage_reason.get_or_insert_with(|| {
                                    if preview {
                                        format!(
                                            "handover file {path} would revoke with an unattested completion sidecar {age}s old; the attestation wait has run {elapsed}s and the watcher never attested the pair, escalating for triage"
                                        )
                                    } else {
                                        format!(
                                            "handover file {path} revoked with an unattested completion sidecar {age}s old; the attestation wait has run {elapsed}s and the watcher never attested the pair, escalating for triage"
                                        )
                                    }
                                });
                            } else {
                                resolved = false;
                                park = true;
                            }
                        }
                        None => {
                            if self.park_revoked_for_attestation(
                                target, package, instance, run_id, now, dry_run,
                            )? {
                                resolved = false;
                                park = true;
                            }
                        }
                    }
                }
                Ok(crate::handover::RevokeOutcome::Revoked) => {
                    if self.park_revoked_for_attestation(
                        target, package, instance, run_id, now, dry_run,
                    )? {
                        resolved = false;
                        park = true;
                    }
                }
                Err(e) if e.is_permanent() => {
                    resolved = false;
                    let record = if spawn_phase {
                        "spawn record"
                    } else {
                        "orphan record"
                    };
                    triage_reason.get_or_insert_with(|| {
                        format!(
                            "handover file {path} permanently unreadable: {}; keeping the {record} (run {run_id}) for triage",
                            e.message()
                        )
                    });
                }
                Err(e) => {
                    if preview {
                        eprintln!(
                            "reclaim: cannot inspect handover file {path}: {}",
                            e.message()
                        );
                    } else {
                        eprintln!(
                            "reclaim: cannot revoke handover file {path}: {}",
                            e.message()
                        );
                    }
                    resolved = false;
                    park = true;
                }
            }
        }
        Ok((resolved, park, triage_reason))
    }

    pub fn reclaim_stale(
        &mut self,
        now: u64,
        dry_run: &DryRun,
        claim_window: &dyn Fn(AgentBackend) -> u64,
    ) -> Result<ReclaimReport, QueueError> {
        // (target, package, instance, action intent, spawn
        // backend, dispatch-intent orphans, spawn run)
        type Reclaimable = (
            Target,
            String,
            String,
            Option<String>,
            Option<AgentBackend>,
            Vec<DispatchIntent>,
            Option<String>,
        );
        let reclaimable: Vec<Reclaimable> = self
            .reclaimable_entries(now)
            .filter(|e| !e.muse_spawn_finished())
            .map(|e| {
                (
                    e.target.clone(),
                    e.package.clone(),
                    e.instance.clone(),
                    e.action_intent.clone(),
                    e.spawn_record.as_ref().map(|spawn| spawn.backend),
                    e.dispatch_intents(),
                    e.spawn_record.as_ref().map(|spawn| spawn.run_id.clone()),
                )
            })
            .collect();
        let mut report = ReclaimReport::default();
        // Batch locks reclaim by the same rules: a crashed
        // submitter/dispatcher leaves the batch locked
        // in_progress, and without this the batch (and solo
        // work behind its exclusive unit) strands forever.
        report.requeued += self.reclaim_stale_batch_locks(now, dry_run);
        for (target, package, instance, intent, backend, dispatch_intents, spawn_run) in reclaimable
        {
            // Live-unclaimed preservation, run-validated: the
            // backend is read from the handover file only when
            // the file names the intent run it was derived for.
            let backend = backend.or_else(|| {
                let intent = dispatch_intents.first()?;
                // The same namespace path set the predicate
                // below reads: an intent-only shadow run
                // derives its fallback in `handover.dry-run`,
                // never the live derived file.
                let (paths, _) =
                    self.namespace_handover_paths_for(&target, &package, &instance, &intent.run_id);
                paths.iter().find_map(|path| {
                    crate::handover::HandoverFile::read_from(std::path::Path::new(path))
                        .ok()
                        .filter(|file| file.run_id == intent.run_id)
                        .map(|file| file.backend)
                })
            });
            if let Some(backend) = backend
                && self.handover_is_live_unclaimed_request(
                    &target,
                    &package,
                    &instance,
                    backend,
                    now,
                    claim_window(backend),
                )
            {
                if self.namespace_matches(dry_run) {
                    eprintln!(
                        "reclaim: {package}: handover still requested with a fresh watcher liveness signal; preserving the live request"
                    );
                }
                continue;
            }
            let dispatch_runs: Vec<&str> = dispatch_intents
                .iter()
                .map(|intent| intent.run_id.as_str())
                .collect();
            let reason = match (&intent, dispatch_runs.is_empty()) {
                (Some(intent), _) => {
                    format!("reclaimed with unreconciled action intent: {intent}")
                }
                (None, false) => format!(
                    "reclaimed with unreconciled dispatch intent (run {}): the worker may have spawned uncollected, escalating instead of re-dispatching beside the orphan",
                    dispatch_runs.join(", ")
                ),
                (None, true) => "reclaimed stale lock".to_string(),
            };
            // Resolve every run's handover revoke before clearing
            // any record: distinct runs are distinct orphans, and
            // a record clears only when its exact run resolved
            // (revoked/removed/gone/terminal). A permanently
            // unreadable file, an unresolvable data dir, or an
            // invalid run id keeps that run's record standing on
            // the escalated entry for triage — claiming it
            // stopped would orphan a possibly-live worker. A
            // transient failure or an attestation park leaves
            // the entry untouched for the next cycle. The kill
            // pass (`kill_reclaimable_spawns`) already killed or
            // deferred every run's container before this.
            let mut resolved_intents: Vec<String> = Vec::new();
            let mut spawn_resolved = spawn_run.is_none();
            let mut triage_reason: Option<String> = None;
            let mut park = false;
            if dry_run.live() && !self.shadow {
                // Distinct intent runs first (every intent when
                // no spawn stands; the spawn's own run is the
                // primary phase below). Each run revokes every
                // path it may hold its request at, recorded
                // and derived, and clears only on its own
                // confirmed resolution.
                for orphan in dispatch_intents
                    .iter()
                    .filter(|orphan| Some(orphan.run_id.as_str()) != spawn_run.as_deref())
                {
                    let (resolved, run_park, run_triage) = self.reclaim_revoke_run(
                        &target,
                        &package,
                        &instance,
                        &orphan.run_id,
                        &reason,
                        now,
                        dry_run,
                        false,
                        false,
                    )?;
                    if resolved {
                        resolved_intents.push(orphan.run_id.clone());
                    }
                    park |= run_park;
                    if triage_reason.is_none() {
                        triage_reason = run_triage;
                    }
                }
                // Primary spawn phase.
                if let Some(run_id) = &spawn_run {
                    let (resolved, run_park, run_triage) = self.reclaim_revoke_run(
                        &target, &package, &instance, run_id, &reason, now, dry_run, true, false,
                    )?;
                    spawn_resolved = resolved;
                    park |= run_park;
                    if triage_reason.is_none() {
                        triage_reason = run_triage;
                    }
                }
            }
            // Shadow preview: the live revoke above is skipped,
            // but its decision is not — every run's outcome is
            // computed read-only from the retained handovers,
            // so a seeded stale entry parks, escalates, or
            // requeues exactly where live reclaim would,
            // instead of requeuing a run collect owns. Nothing
            // live is revoked or removed.
            if dry_run.enabled() && self.shadow {
                for orphan in dispatch_intents
                    .iter()
                    .filter(|orphan| Some(orphan.run_id.as_str()) != spawn_run.as_deref())
                {
                    let (resolved, run_park, run_triage) = self.reclaim_revoke_run(
                        &target,
                        &package,
                        &instance,
                        &orphan.run_id,
                        &reason,
                        now,
                        dry_run,
                        false,
                        true,
                    )?;
                    if resolved {
                        resolved_intents.push(orphan.run_id.clone());
                    }
                    park |= run_park;
                    if triage_reason.is_none() {
                        triage_reason = run_triage;
                    }
                }
                if let Some(run_id) = &spawn_run {
                    let (resolved, run_park, run_triage) = self.reclaim_revoke_run(
                        &target, &package, &instance, run_id, &reason, now, dry_run, true, true,
                    )?;
                    spawn_resolved = resolved;
                    park |= run_park;
                    if triage_reason.is_none() {
                        triage_reason = run_triage;
                    }
                }
            }
            if park {
                // Confirmed-resolved distinct orphans clear even
                // when the primary parks, abandoning their
                // broker and log receiver with the record (live
                // only; a shadow clear stops nothing live);
                // unresolved records stand.
                for run_id in &resolved_intents {
                    self.clear_resolved_dispatch_intent_run_for(
                        &target, &package, &instance, run_id, dry_run,
                    );
                }
                continue;
            }
            let run = self.requeue_run(&target, &package, &instance);
            if self.namespace_matches(dry_run) {
                self.cancel_run_except(&target, &package, &instance, None);
            }
            if intent.is_some() || !dispatch_intents.is_empty() || triage_reason.is_some() {
                let escalate_reason = triage_reason.unwrap_or_else(|| reason.clone());
                eprintln!("reclaim: {escalate_reason}");
                self.escalate_for_target(&target, &package, &instance, &escalate_reason, dry_run)?;
                if self.namespace_matches(dry_run) {
                    for run_id in &resolved_intents {
                        self.clear_resolved_dispatch_intent_run_for(
                            &target, &package, &instance, run_id, dry_run,
                        );
                    }
                    // The spawn clears only when its own revoke
                    // resolved; an unresolved spawn (and a
                    // matching intent) stands for triage. The
                    // cleared-path report is the live revoke's:
                    // a shadow clear reports none.
                    if spawn_resolved {
                        match self.clear_spawn_deferrable(&target, &package, &instance, dry_run)? {
                            SpawnClear::Cleared(Some(cleared)) if dry_run.live() => {
                                report
                                    .cleared_handover_paths
                                    .push((cleared, escalate_reason));
                            }
                            SpawnClear::Cleared(_) => {}
                            // The spawn stands for triage; the
                            // sweep routes the remaining
                            // entries instead of aborting.
                            SpawnClear::BrokerBusy(run_id) => {
                                eprintln!(
                                    "reclaim: broker operation for run {run_id} still in flight; spawn stands for {package}"
                                );
                            }
                        }
                    }
                    report.parked += 1;
                }
            } else {
                self.set_status_for_target(&target, &package, &instance, "pending", dry_run)?;
                if dry_run.live()
                    && !self.shadow
                    && self.lock_file.is_some()
                    && let Some(entry) = self
                        .find_for_target(&target, &package, &instance)
                        .filter(|e| e.spawn_record.is_some() || e.has_dispatch_intent())
                {
                    let parked = crate::worker_log::parked(std::slice::from_ref(entry));
                    self.merged_away_runs.extend(parked);
                }
                let broker_busy = match self
                    .take_spawn_for_route(&target, &package, &instance, dry_run)?
                {
                    SpawnTake::Taken(spawn, _) => {
                        if let Some(path) = spawn.handover_path
                            && dry_run.live()
                        {
                            report.cleared_handover_paths.push((path, reason));
                        }
                        false
                    }
                    SpawnTake::Absent => false,
                    // The spawn stands beside the pending
                    // entry for collect/next reclaim; the
                    // sweep continues with the rest.
                    SpawnTake::BrokerBusy(run_id) => {
                        eprintln!(
                            "reclaim: broker operation for run {run_id} still in flight; spawn stands for {package}"
                        );
                        true
                    }
                };
                if !broker_busy && self.namespace_matches(dry_run) {
                    self.note_stale_requeue((target, package, instance), run);
                    report.requeued += 1;
                }
            }
        }
        self.sweep_pending_target_cleanups(dry_run);
        Ok(report)
    }

    /// Whether a reclaimable entry's handover is a live, unclaimed
    /// request the reclaim must preserve: the spawn's handover file
    /// is still `requested` and the watcher for the spawn's backend
    /// touched its liveness marker within the claim window. A live
    /// watcher queues internally when full, so an unclaimed handover
    /// is a full watcher, not a dead one — revoking it would destroy
    /// a request the watcher is about to claim. Anything else
    /// reclaims as before: a claimed, completed, or failed handover
    /// is not an unclaimed request (the revoke still writes
    /// `revoked` into a claimed file so the worker closes, and a
    /// finished file stays parked for collect), and a stale or
    /// absent marker means the watcher is dead or never adopted the
    /// signal, so the age rule applies. A handover the reclaim
    /// cannot read, or a data dir it cannot resolve, is not
    /// evidence of a live watcher — the age rule applies, loudly
    /// as before, instead of preserving on a guess.
    /// Collect shares this predicate: collect runs before reclaim
    /// in the live cycle, so a live request must park in collect
    /// too, or the crash would destroy what reclaim preserves.
    pub(crate) fn handover_is_live_unclaimed_request(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        backend: AgentBackend,
        now: u64,
        claim_window_secs: u64,
    ) -> bool {
        // The file must name this entry's run and backend: a
        // file naming another run (replaced, stale, planted)
        // plus fresh watcher liveness must not preserve the
        // entry indefinitely. Every separately recorded path
        // is read, plus the fallback derived in this store's
        // own handover namespace — the directory the liveness
        // signal below is read from — so a shadow store never
        // pairs a live derived file with shadow liveness: a
        // live request at the matching intent's recorded path
        // preserves like one at the spawn's, and a shadow run
        // with only a derived path preserves on the shadow
        // file. The derived fallback keeps the run-id
        // validation; an invalid id derives nothing.
        let Some(expected_run) = self.spawn_run_id_for_target(target, package, instance) else {
            return false;
        };
        let (paths, dir) =
            self.namespace_handover_paths_for(target, package, instance, &expected_run);
        let live_request = paths.iter().any(|path| {
            crate::handover::HandoverFile::read_from(std::path::Path::new(path)).is_ok_and(
                |handover| {
                    handover.state == crate::handover::HANDOVER_STATE_REQUESTED
                        && handover.run_id == expected_run
                        && handover.backend == backend
                },
            )
        });
        if !live_request {
            return false;
        }
        let dir = match dir {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!(
                    "handover: {package}: cannot resolve queue data dir ({e}); falling back to the handover-age rule"
                );
                return false;
            }
        };
        crate::handover::watcher_liveness_fresh(&dir, backend, now, claim_window_secs)
    }

    /// Snapshot the reclaimable entries carrying a live-executor
    /// spawn record: the reclaim kill pass
    /// in `reclaim_for_cycle` kills their containers before the
    /// reclaim clears the records. The shared `reclaimable_entries`
    /// filter plus a spawn record. Pure: no mutation, so the caller
    /// can inspect and kill first and reclaim after.
    pub fn reclaimable_spawns(&self, now: u64) -> Vec<(Target, String, String, SpawnRecord)> {
        let mut spawns = Vec::new();
        for entry in self.reclaimable_entries(now) {
            // The matching pair reads as its union: a recorded
            // container identity only the intent carries is
            // inspected/killed beside the spawn's own, never
            // left beside the escalated entry uninspected.
            if let Some(spawn) = entry.union_spawn_record() {
                spawns.push((
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                    spawn,
                ));
            }
            // Every distinct dispatch-intent orphan may have a
            // live container under its derived name (or its
            // recorded id/name) when its backend is opencode:
            // synthesize the record the kill pass reads, with
            // the orphan's own backend, so the pass inspects
            // only a run that may have a container — a
            // handover or no-spawn orphan has none, and a
            // deployment without podman must not defer its
            // reclaim on an inspect that cannot run. A
            // no-spawn orphan synthesizes as `muse`, the
            // non-container reading; a recorded container
            // identity still makes it bearing either way.
            for orphan in entry.distinct_orphan_intents() {
                let container = crate::handover::derived_container_name(&orphan.run_id)
                    .unwrap_or_else(|| format!("freshcrab-worker-{}", orphan.run_id));
                let mut spawn = SpawnRecord::new(&orphan.run_id, &container, &container, "");
                spawn.backend = orphan.backend.resolution_backend();
                // The recorded identity stands exactly: a
                // name-only or renamed orphan container is
                // inspected/killed by its recorded name beside
                // the derived name, never replaced by it.
                spawn.container_id = orphan.container_id.clone();
                spawn.container_name = orphan.container_name.clone();
                spawn.handover_path = orphan.handover_path.clone();
                spawn.extra_container_targets = orphan.extra_container_targets.clone();
                spawn.extra_handover_paths = orphan.extra_handover_paths.clone();
                spawns.push((
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                    spawn,
                ));
            }
        }
        spawns
    }

    /// Escalate locks whose content has not advanced for the
    /// reclaim window while heartbeats continue: a worker alive
    /// and not advancing — a hung build, a step that never
    /// reports, an executor heartbeating on a timer — escalates
    /// for human judgment with the frozen step and refs in the
    /// reason, and never auto-reclaims (auto-reclaim would break
    /// the long-build rule). A lock waiting on the build step is
    /// never content-silent (see `ItemLock::content_silent_updater`), so
    /// a healthy build longer than the window never escalates.
    /// Runs alongside `reclaim_stale` in the pipeline reclaim
    /// pass (`reclaim_for_cycle` in `pipeline.rs`), before the
    /// `in_progress` reset: the reset drops locks, so escalating
    /// after it would see nothing. Only `in_progress`
    /// and `pending` entries carry locks; a stale lock is not
    /// content-silent (reclaim owns it). Returns the escalated
    /// count; dry-run escalates in the shadow preview.
    pub fn escalate_content_silence(
        &mut self,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<usize, QueueError> {
        let silent: Vec<(Target, String, String, String)> = self
            .entries
            .iter()
            .filter(|e| e.status == "in_progress" || e.status == "pending")
            // A finished Muse run is not content-silent (Low 2):
            // its worker is done — the watcher attested the
            // completion for this run — so frozen content is the
            // verdict pending, not a hung worker — collect owns
            // it, and escalating would park it out of collect's
            // reach until human triage. An unattested sidecar
            // is not a finish, so such a run still escalates.
            .filter(|e| {
                !e.cancelling()
                    && !e.needs_cancel_collection()
                    && !e.settlement_deferred()
                    && !e.muse_spawn_finished()
            })
            .filter_map(|e| {
                e.lock
                    .as_ref()
                    .filter(|lock| lock.content_silent_updater(now))
                    .map(|lock| {
                        (
                            e.target.clone(),
                            e.package.clone(),
                            e.instance.clone(),
                            lock.content_silence_reason(e.action_intent.as_deref()),
                        )
                    })
            })
            .collect();
        let mut escalated = 0;
        for (target, package, instance, reason) in silent {
            self.escalate_for_target(&target, &package, &instance, &reason, dry_run)?;
            if self.namespace_matches(dry_run) {
                escalated += 1;
            }
        }
        Ok(escalated)
    }

    /// Apply one per-source state update (see
    /// `crate::discovery::SourceStateUpdate`): record what the
    /// source last reported for the package. Errors when there is
    /// no entry for the package. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn set_source_state(
        &mut self,
        package: &str,
        source: &str,
        state: SourceState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_source_state_for(package, "", source, state, dry_run)
    }

    /// Record a per-source state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so a sweep records states
    /// on the Routine entry it covers, never a Hotfix entry for
    /// the same package.
    /// `set_source_state_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn set_source_state_for(
        &mut self,
        package: &str,
        instance: &str,
        source: &str,
        state: SourceState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.set_source_state_for_target(&target, package, instance, source, state, dry_run)
    }

    pub fn set_source_state_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        source: &str,
        state: SourceState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!("record source {source} state {state:?} for {package}"),
        ) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.source_states.insert(source.to_string(), state);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record a reviewer-discovery run, replacing the
    /// previous record wholesale. In dry-run the record persists
    /// in the shadow preview only.
    pub fn record_reviewer_discovery(&mut self, record: ReviewerDiscoveryRecord, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, "record reviewer discovery") {
            return;
        }
        self.reviewer_discovery = Some(record);
    }

    /// The latest reviewer-discovery run, if one has recorded.
    pub fn reviewer_discovery(&self) -> Option<&ReviewerDiscoveryRecord> {
        self.reviewer_discovery.as_ref()
    }

    /// The durable unknown-items list, if any have recorded.
    pub fn unknown_items(&self) -> &[UnknownItemRecord] {
        &self.unknown_items
    }

    /// The durable unknown-items list, mutable for the
    /// notification sweep's markers.
    pub(crate) fn unknown_items_mut(&mut self) -> &mut [UnknownItemRecord] {
        &mut self.unknown_items
    }

    /// Merge one discovery run's unknowns for one instance into
    /// the durable list, prune what the run reclassified, and
    /// retire what a complete poll proves closed. Only stably
    /// unclassifiable unknowns merge (`UnknownItem::is_stable`):
    /// a new stable key is added with `first_seen`/`last_seen`
    /// at `now`, a known stable key refreshes `last_seen`, reason
    /// and target. A transient unknown is never listed and never
    /// refreshes a listed entry: a transient re-read proves
    /// nothing about the item — its stable reason, if it had
    /// one, stands until a fresh read reclassifies it — and an
    /// item that stays unreadable for a transient reason must
    /// keep failing the gate until it is reclassified, never go
    /// exempt by listing.
    /// A listed key the run reclassified on its fresh read
    /// (`seen`, the kept rows' handles — a detail read, or the
    /// list read alone on the GitHub/GitLab legs) but did not
    /// find unknown again for any reason leaves the list — it
    /// was reclassified (bucketed, or dropped as out-of-scope).
    /// A listed key unknown again this run, stably or
    /// transiently, stays: only a reclassification prunes.
    /// Retirement: a listed key the poll no longer lists leaves
    /// only when the poll was complete (`poll_complete` — every
    /// leg of the instance Known, none truncated or failed). The
    /// polls list open items only, so a complete poll's absence
    /// proves the item closed; a partial poll omits items it
    /// never saw, so its absences retire nothing — a listed key
    /// absent from a partial poll stays. An instance the run did
    /// not scan at all is never merged, so its keys stay too.
    /// Retirement is scoped the same way: a complete poll
    /// retires only keys carrying this instance's alias —
    /// another instance's listed key stays, even when this
    /// poll is complete, because only that instance's own
    /// poll can prove its items closed.
    /// In dry-run the list records in the shadow preview only.
    /// Returns (added, removed), counting pruned and retired
    /// keys together as removed.
    pub fn merge_unknown_items(
        &mut self,
        alias: &str,
        fresh: &[UnknownItem],
        seen: &BTreeSet<String>,
        poll_complete: bool,
        now: &str,
        dry_run: &DryRun,
    ) -> (usize, usize) {
        if !self.state_allowed(dry_run, "record unknown items") {
            return (0, 0);
        }
        // Every fresh unknown counts against pruning — a listed
        // key unknown again this run was not reclassified — but
        // only stable ones merge into the list.
        let fresh_keys: BTreeSet<String> = fresh
            .iter()
            .map(|item| UnknownItemRecord::key_for(alias, &item.handle))
            .collect();
        let mut added = 0usize;
        for item in fresh.iter().filter(|item| item.is_stable()) {
            let key = UnknownItemRecord::key_for(alias, &item.handle);
            // The refresh matches on owner and key together.
            // The key alone identifies one (alias, handle)
            // pair (`key_for` escapes `:` in the alias), so
            // two instances' items never share a key — but a
            // record written before the alias was stored
            // carries no owner, and its key was built before
            // the escaping, so it may spell another
            // instance's pair. The owner check stays: only a
            // record owned by this instance, or one with no
            // owner yet, refreshes here — and the refresh pins
            // an ownerless record to this instance.
            match self.unknown_items.iter_mut().find(|stored| {
                stored.key == key && (stored.alias == alias || stored.alias.is_empty())
            }) {
                Some(stored) => {
                    if stored.alias.is_empty() {
                        stored.alias = alias.to_string();
                    }
                    stored.last_seen = now.to_string();
                    if stored.reason != item.reason {
                        // A changed reason is a new telling: a
                        // pending marker for the old reason must
                        // not suppress or promote wrongly it.
                        stored.pending_reason = None;
                    }
                    stored.reason = item.reason.clone();
                    stored.target = item.target.clone();
                }
                None => {
                    self.unknown_items.push(UnknownItemRecord {
                        key,
                        alias: alias.to_string(),
                        target: item.target.clone(),
                        reason: item.reason.clone(),
                        first_seen: now.to_string(),
                        last_seen: now.to_string(),
                        notified_reason: None,
                        pending_reason: None,
                    });
                    added += 1;
                }
            }
        }
        let seen_keys: BTreeSet<String> = seen
            .iter()
            .map(|handle| UnknownItemRecord::key_for(alias, handle))
            .collect();
        let before = self.unknown_items.len();
        self.unknown_items.retain(|stored| {
            // Another instance's record: this poll is not its
            // poll — it may never have run, or may have failed —
            // so its keys stay whatever this poll proves.
            // Ownership is the stored alias, compared exactly:
            // the `{alias}:{handle}` key string collides when
            // aliases contain `:` — `a:b:obs:1` passes a
            // `starts_with("a:")` check, so a complete empty
            // poll for `a` would retire `a:b`'s records. The
            // fresh/seen key checks below only run for records
            // this ownership check already accepted, so they
            // are alias-scoped too. A record with no stored
            // alias (written before the alias was stored)
            // belongs to no poll here: it stays, and gains its
            // owner when a refresh spells its legacy key (see
            // `key_for`).
            if stored.alias.is_empty() || stored.alias != alias {
                return true;
            }
            // Unknown again this run: still open, still listed.
            if fresh_keys.contains(&stored.key) {
                return true;
            }
            // Reclassified on a fresh read: bucketed, or dropped
            // as out-of-scope.
            if seen_keys.contains(&stored.key) {
                return false;
            }
            // Absent from the poll: only a complete poll proves
            // closure. A partial poll retires nothing.
            !poll_complete
        });
        (added, before - self.unknown_items.len())
    }

    /// Record a submission baseline, replacing the
    /// previous baseline wholesale. In dry-run the baseline
    /// persists in the shadow preview only.
    pub fn set_submission_baseline(&mut self, baseline: SubmissionBaseline, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, "record submission baseline") {
            return;
        }
        self.submission_baseline = Some(baseline);
    }

    /// The latest submission baseline, if one has been established.
    pub fn submission_baseline(&self) -> Option<&SubmissionBaseline> {
        self.submission_baseline.as_ref()
    }

    /// Record a dispatcher decision: one ledger entry
    /// per dispatched package, with the landed SR id when the
    /// decision filed one. The ledger is capped at
    /// `DECISION_LEDGER_CAP` entries — the oldest drop first. In
    /// dry-run the record persists in the shadow preview.
    pub fn record_decision(&mut self, record: DecisionRecord, dry_run: &DryRun) {
        if !self.state_allowed(
            dry_run,
            &format!("record decision {} for {}", record.decision, record.package),
        ) {
            return;
        }
        self.decisions.push(record);
        if self.decisions.len() > DECISION_LEDGER_CAP {
            let excess = self.decisions.len() - DECISION_LEDGER_CAP;
            self.decisions.drain(..excess);
        }
    }

    /// The decision ledger, oldest first.
    pub fn decisions(&self) -> &[DecisionRecord] {
        &self.decisions
    }

    /// The last state `source` reported for `package`, or None when
    /// the package has no entry or the source never reported.
    pub fn source_state(&self, package: &str, source: &str) -> Option<SourceState> {
        self.find(package)
            .and_then(|e| e.source_states.get(source).copied())
    }

    /// Record a bounded-wait state for `package`, on
    /// the entry with no instance (see `set_wait_state_for`).
    /// Errors when there is no entry for the package. In dry-run,
    /// records the would-do and mutates the shadow preview.
    pub fn set_wait_state(
        &mut self,
        package: &str,
        state: WaitState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_wait_state_for(package, "", state, dry_run)
    }

    /// Record a bounded-wait state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`): a wait recorded for one
    /// instance never lands on another instance's entry for the
    /// same package. Errors when there is no entry for the pair.
    /// In dry-run, records the would-do and mutates the shadow preview.
    /// Re-recording the same verdict keeps the original
    /// `recorded_at`: the window start is the first recheck that
    /// saw this verdict, so the STUCK window in `judge_build` can
    /// elapse across rechecks instead of restarting on every one.
    /// A changed verdict starts a new window from its own
    /// `recorded_at`.
    /// `set_wait_state_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn set_wait_state_for(
        &mut self,
        package: &str,
        instance: &str,
        state: WaitState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.set_wait_state_for_target(&target, package, instance, state, dry_run)
    }

    pub fn set_wait_state_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        state: WaitState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!("record wait state {:?} for {package}", state.verdict),
        ) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        let mut state = state;
        if let Some(existing) = &entry.wait
            && existing.verdict == state.verdict
        {
            state.recorded_at = existing.recorded_at;
        }
        entry.wait = Some(state);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Clear the bounded-wait state for `package`: the
    /// build recovered, so the entry waits no longer. Errors when
    /// there is no entry for the package. In dry-run, records the
    /// would-do and mutates the shadow preview.
    pub fn clear_wait_state(&mut self, package: &str, dry_run: &DryRun) -> Result<(), QueueError> {
        self.clear_wait_state_for(package, "", dry_run)
    }

    /// Clear the wait state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`).
    /// `clear_wait_state_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn clear_wait_state_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.clear_wait_state_for_target(&target, package, instance, dry_run)
    }

    pub fn clear_wait_state_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("clear wait state for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.wait = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record a pool-stamp verdict (see `PoolStamp`): the daemon
    /// core's proof for one pool tree. Recording again for the same
    /// key replaces the verdicts. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn record_pool_stamp(
        &mut self,
        key: &str,
        build_green: bool,
        review_pass: bool,
        provenance: EvidenceProvenance,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!(
                "record pool stamp {key}: build_green={build_green} review_pass={review_pass}"
            ),
        ) {
            return Ok(());
        }
        let now = now_iso();
        match self.pool_stamps.iter_mut().find(|s| s.key == key) {
            Some(stamp) => {
                stamp.build_green = build_green;
                stamp.review_pass = review_pass;
                stamp.provenance = provenance;
                stamp.recorded_at = now;
            }
            None => self.pool_stamps.push(PoolStamp {
                key: key.to_string(),
                build_green,
                review_pass,
                provenance,
                recorded_at: now,
            }),
        }
        Ok(())
    }

    /// The pool-stamp record for `key`, or None when the core never
    /// recorded one. A missing stamp is unproven, never green.
    pub fn pool_stamp(&self, key: &str) -> Option<&PoolStamp> {
        self.pool_stamps.iter().find(|s| s.key == key)
    }
}
