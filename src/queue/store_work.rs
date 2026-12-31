use super::*;

impl Queue {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_stale_assignment(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        worker: &str,
        continuing: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self
            .stale_takeover_eligible(target, package, instance, worker, continuing, now, dry_run)?
        {
            return Ok(());
        }
        if !self.state_allowed(dry_run, &format!("reconcile stale lock for {package}")) {
            return Ok(());
        }
        if dry_run.enabled() {
            // Shadow preview: the live handover is never revoked.
            // Preview every path's revoke outcome read-only; a
            // finished run refuses like live, a sidecar or
            // unusable completion refuses for reclaim, a removed
            // or gone file proceeds at once, and a plain
            // revocable one parks for attestation in the shadow,
            // clearing only past the elapsed shadow window. The
            // continuing run's own handover is never previewed:
            // it is the claimant's live request, and only the
            // stale lock drops below.
            let continuing_own = continuing.is_some_and(|run| {
                self.spawn_run_id_for_target(target, package, instance)
                    .as_deref()
                    == Some(run)
            });
            if !continuing_own {
                let run_id = self
                    .spawn_run_id_for_target(target, package, instance)
                    .unwrap_or_default();
                let paths =
                    self.orphan_handover_paths_for_target(target, package, instance, &run_id, None);
                let mut revoked = false;
                for path in &paths {
                    let outcome = crate::handover::preview_revoke_outcome(
                        std::path::Path::new(path),
                        &run_id,
                    );
                    match outcome {
                        Ok(crate::handover::RevokeOutcome::Revoked) => {
                            dry_run.allow(&format!("revoke handover file {path}"));
                            revoked = true;
                        }
                        Ok(
                            outcome @ (crate::handover::RevokeOutcome::RevokedWithCompletion
                            | crate::handover::RevokeOutcome::RevokedWithUnusableCompletion),
                        ) => {
                            // The eligibility preview refuses
                            // these before the gate; a sidecar
                            // landing between the two probes
                            // refuses here, recording the
                            // would-revoke live performs before
                            // refusing.
                            dry_run.allow(&format!("revoke handover file {path}"));
                            Self::handover_takeover_refusal(package, path, Ok(Some(outcome)))?;
                        }
                        other => {
                            Self::handover_takeover_refusal(package, path, other.map(Some))?
                        }
                    }
                }
                if revoked
                    && self.park_revoked_for_attestation(
                        target, package, instance, &run_id, now, dry_run,
                    )?
                {
                    return Err(QueueError(format!(
                        "cannot take over {package}: its handover would be revoked and awaits watcher attestation for the attestation window; run reclaim first"
                    )));
                }
            }
            self.cancel_run_except(target, package, instance, continuing);
            if !continuing_own {
                self.clear_spawn_for_target(target, package, instance, dry_run)?;
            }
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity_target(target, package, instance))
                .ok_or_else(|| Self::no_entry_error(package, instance))?;
            entry.lock = None;
            entry.updated_at = now_iso();
            return Ok(());
        }
        // The continuing run claims its own spawn/intent: drop
        // only the stale lock, never revoke its handover or
        // clear its record.
        if continuing.is_some_and(|run| {
            self.spawn_run_id_for_target(target, package, instance)
                .as_deref()
                == Some(run)
        }) {
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity_target(target, package, instance))
                .ok_or_else(|| Self::no_entry_error(package, instance))?;
            entry.lock = None;
            entry.updated_at = now_iso();
            return Ok(());
        }
        let run_id = self
            .spawn_run_id_for_target(target, package, instance)
            .unwrap_or_default();
        let paths = self.orphan_handover_paths_for_target(target, package, instance, &run_id, None);
        if !paths.is_empty() {
            // CLI claims bypass the cycle lock. Serialize removal through the guarded save.
            if self.lock_file.is_none() && self.takeover_guard.is_none() {
                let guard = crate::atomic::guard_lock(Path::new(&self.path)).map_err(QueueError)?;
                if self.loaded_hash != Some(crate::atomic::hash_bytes(self.read_text()?.as_bytes()))
                {
                    return Err(QueueError(format!(
                        "cannot take over {package}: queue changed"
                    )));
                }
                self.takeover_guard = Some(guard);
            }
            // Revoke every path the run may hold its request
            // at (recorded and derived), like reclaim and the
            // dispatcher authority: a live file at either
            // location must not survive the spawn clearing.
            // Every path is attempted; the first refusal
            // stands after the loop.
            let reason = "reclaimed for takeover by a new claim";
            let mut refusal: Option<QueueError> = None;
            let mut revoked = false;
            for path in &paths {
                let outcome = crate::handover::revoke_handover_file(
                    std::path::Path::new(path),
                    &run_id,
                    reason,
                );
                match outcome {
                    Ok(crate::handover::RevokeOutcome::Revoked) => revoked = true,
                    other => {
                        if let Err(e) =
                            Self::handover_takeover_refusal(package, path, other.map(Some))
                            && refusal.is_none()
                        {
                            refusal = Some(e);
                        }
                    }
                }
            }
            if let Some(e) = refusal {
                return Err(e);
            }
            if revoked
                && self.park_revoked_for_attestation(
                    target, package, instance, &run_id, now, dry_run,
                )?
            {
                // A revoked handover with no sidecar at the
                // probe is the same race reclaim guards: a
                // completion landing just after the probe
                // must still reach collect, so the takeover
                // waits out the attestation window like the
                // reclaim does instead of clearing the spawn
                // in the same cycle as the revoke. Past the
                // window the run never finished and the
                // takeover proceeds.
                return Err(QueueError(format!(
                    "cannot take over {package}: its handover was revoked and awaits watcher attestation for the attestation window; run reclaim first"
                )));
            }
        }
        // The spawn record clears with the lock, like the reclaim
        // arms: a lingering record would refuse the next spawn
        // when the entry is re-queued.
        self.cancel_run_except(target, package, instance, continuing);
        self.clear_spawn_for_target(target, package, instance, dry_run)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.lock = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Read-only eligibility for the shared working transition:
    /// the entry must exist and be pending or in progress, no
    /// filing may be pending, no batch stamp may hold it, a
    /// stale lock must be takeable (see
    /// `stale_takeover_eligible`), and a lock held by another
    /// live holder refuses — the same refusals the live
    /// transition enforces, checked before the dry-run gate so
    /// a dry-run claim or event reports them, sidecar and
    /// attestation-window refusals included.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn working_transition_eligible(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        executor: &str,
        run: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.status != "pending" && entry.status != "in_progress" {
            return Err(QueueError(format!(
                "cannot start work on {package}: entry is {}",
                entry.status
            )));
        }
        if entry.pending_filing.is_some() {
            return Err(QueueError(format!(
                "cannot start work on {package}: a filing is pending; file it or clear it via collect/reclaim first"
            )));
        }
        // A batch member is held from solo dispatch until the
        // batch dispatches as one unit (see
        // `pending_prioritized`): a solo claim or working event
        // would break the coordinated release the same way, so
        // it refuses here, in dry-run too.
        if let Some(batch_id) = &entry.batch_id {
            return Err(QueueError(format!(
                "cannot start work on {package}: entry is held in batch {batch_id}; it dispatches with its batch, not solo"
            )));
        }
        // Crash-residue orphan runs other than the claimant's
        // own run, lock or no lock: starting work here spawns
        // beside a possible orphan. The dispatch guard stops
        // it first; a claim naming the intent run is that
        // worker continuing and proceeds.
        if let Some(run_id) = entry.first_orphan_run_id_except(run) {
            return Err(QueueError(format!(
                "cannot start work on {package}: unreconciled dispatch intent (run {run_id}); the dispatch guard resolves it on the next dispatch"
            )));
        }
        // A container-bearing spawn other than the claimant's
        // own run, lock or no lock — symmetric with the intent
        // guard above and the stale-takeover refusal: an
        // unnamed claim/transition/event (or a claim naming a
        // matching intent beside its spawn) cannot prove it is
        // that spawn's worker, and starting work would spawn a
        // second worker beside the possibly-live container.
        // The spawn run's own claim proceeds; a distinct
        // handover spawn resolves by the takeover revoke.
        if let Some(spawn) = &entry.spawn_record
            && run != Some(spawn.run_id.as_str())
            && entry.spawn_container_bearing()
        {
            return Err(QueueError(format!(
                "cannot start work on {package}: unreconciled spawn (run {}) may still be running; run reclaim or dispatch first so its container is stopped before starting work beside it",
                spawn.run_id
            )));
        }
        self.stale_takeover_eligible(target, package, instance, executor, run, now, dry_run)?;
        if let Some(lock) = &entry.lock
            && lock.locked_by != executor
            && !lock.reclaimable(now)
        {
            return Err(QueueError(format!(
                "{package} is already locked by {}",
                lock.locked_by
            )));
        }
        Ok(())
    }

    /// Move an entry to working (locked + `in_progress`) through
    /// the one shared transition, read by the claim and working
    /// event paths: a pending filing refuses the transition — the
    /// filing is prior work, and starting work would hide it from
    /// the pending-only submitter — a batch stamp
    /// refuses it too, the member dispatches with its batch,
    /// not solo — and a stale lock is
    /// reconciled before the lock is taken, never silently
    /// dropped. The dispatcher keeps its own lock-only path: it
    /// locks without flipping status, so a filing on a locked
    /// entry still reaches the submitter's lock take. The
    /// eligibility runs in dry-run too (see
    /// `working_transition_eligible`); the gate below guards
    /// only the lock take and the status flip.
    /// `transition_to_working_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn transition_to_working_for(
        &mut self,
        package: &str,
        instance: &str,
        executor: &str,
        step: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.transition_to_working_for_target(
            &target, package, instance, executor, step, now, dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transition_to_working_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        executor: &str,
        step: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if let Some(entry) =
            self.start_work_for(target, package, instance, executor, None, now, dry_run)?
            && let Some(step) = step
        {
            entry.lock.as_mut().expect("lock taken above").step = Some(step.to_string());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_work_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        executor: &str,
        run: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<Option<&mut QueueEntry>, QueueError> {
        self.working_transition_eligible(target, package, instance, executor, run, now, dry_run)?;
        if !self.state_allowed(dry_run, &format!("start work on {package} for {executor}")) {
            return Ok(None);
        }
        self.reconcile_stale_assignment(target, package, instance, executor, run, now, dry_run)?;
        self.lock_entry_for_target(target, package, instance, executor, now, dry_run)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        let lock = entry.lock.as_mut().expect("lock taken above");
        if run.is_none()
            && entry.spawn_record.is_none()
            && lock.tracks_external_run
            && lock.external_run.is_none()
            && lock.unnamed_run.is_none()
        {
            let at = if entry.status == "in_progress" {
                lock.locked_at.parse().unwrap_or(now)
            } else {
                now
            };
            let id = self
                .outcomes
                .generated_id(&format!("unnamed:{package}"), instance, at);
            lock.unnamed_run = Some(UnnamedRun { id, at });
        }
        entry.status = "in_progress".to_string();
        entry.updated_at = now_iso();
        Ok(Some(entry))
    }

    /// Set the status of the entry for `package`. In dry-run the
    /// change lands in the shadow preview. Matches the entry with no
    /// instance (see `set_status_for`).
    pub fn set_status(
        &mut self,
        package: &str,
        status: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_status_for(package, "", status, dry_run)
    }

    /// Set the status of the entry for the (package, instance)
    /// pair. Matches strictly (see `QueueEntry::matches_identity`),
    /// so the dispatcher acting on the entry it holds never marks
    /// another instance's entry done. In dry-run the change lands
    /// in the shadow preview.
    /// `set_status_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn set_status_for(
        &mut self,
        package: &str,
        instance: &str,
        status: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.set_status_for_target(&target, package, instance, status, dry_run)
    }

    pub fn set_status_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        status: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        // The state gate comes first: a dry call on the live
        // store is a would-do, not an error (the gate records the
        // plan and returns Ok, so an invalid status never
        // validates). Live and dry-on-shadow validate below.
        if !self.state_allowed(dry_run, &format!("set {package} status to {status}")) {
            return Ok(());
        }
        if !STATUSES.contains(&status) {
            return Err(QueueError(format!("unknown queue status: {status:?}")));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.cancelling() && status != entry.status {
            return Err(QueueError("cancellation pending".into()));
        }
        if entry.cancelled() && status != "cancelled" {
            return Err(QueueError(
                "cancelled update requires explicit retry".into(),
            ));
        }
        entry.status = status.to_string();
        // A terminal transition drops the pending filing: an
        // escalated, done, or blocked entry must never file past
        // human triage (or past its own completion) on a filing
        // recorded before the transition. The submitter's
        // collection filters to pending entries too — this is the
        // first half.
        if matches!(status, "done" | "blocked" | "escalated") {
            entry.pending_filing = None;
            entry.testing = false;
        }
        // Leaving `in_progress` releases the assignment: a done,
        // blocked, escalated, or re-pending entry holds no lock, so a
        // stale lock can never pin an entry that is not running.
        if status != "in_progress" {
            let result = match status {
                "blocked" | "escalated" => crate::outcomes::Run::Failed,
                "pending" if entry.pending_filing.is_some() => crate::outcomes::Run::Ready,
                _ => crate::outcomes::Run::Unknown,
            };
            self.outcomes.finish_claim(entry, result);
            entry.lock = None;
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Add an update, unless a deduplication check says to skip it.
    ///
    /// `dedup` carries the checkers: `devel_version` maps a package to
    /// the devel project's version (or None); `devel_package` maps a
    /// package to the devel project's name for it (or None) — the
    /// open-SR check queries that name when present, since the submit
    /// request targets the devel project under the devel name;
    /// `has_open_sr` reports whether an open submit request targets the
    /// package. Any may be None (that check is skipped). Returns the
    /// entry, or None when the package was skipped.
    ///
    /// When a devel check errors because no credential may be
    /// presented to the devel index (`MissingCredentials`, or
    /// `CredentialsNotForwarded` when the configured token belongs
    /// to another Gitea host), the package is skipped
    /// (fail-closed) rather than queued on an unchecked dedup; a
    /// host mismatch is not an ordinary lookup miss. When the
    /// open-SR check itself errors with anything but an auth
    /// failure, the package is likewise skipped. An auth failure
    /// ([`ErrorKind::AuthFailed`]) is returned as an error instead:
    /// with rotated or expired credentials every candidate would
    /// otherwise be skipped one by one and the run would exit 0 with
    /// an empty batch. When an entry for the same work item already
    /// exists (done, blocked, or escalated), it is refreshed in place
    /// instead of pushing a duplicate — one entry per work item,
    /// always (see `QueueEntry::matches_work_item`).
    ///
    /// In dry-run, the dedup rules are still evaluated and the
    /// decision is printed (would-enqueue / would-skip + reason);
    /// a passing candidate is added to the shadow preview. A dry
    /// call on the live store adds nothing and returns None, as
    /// does a dedup skip.
    pub fn add(
        &mut self,
        entry: QueueEntry,
        dedup: DedupChecks<'_>,
        dry_run: &DryRun,
    ) -> Result<Option<QueueEntry>, GeectlError> {
        // A same-version security entry whose CVE set moved
        // (a listed CVE added while the upstream version stands
        // still, or one the changelog now names dropping out)
        // refreshes the queued entry's CVE set in place, and
        // nothing else: the in-flight skip and the escalated
        // park below would otherwise keep the stale set until a
        // newer upstream version arrives, and the full refresh
        // further down would reset status, attempts, lock,
        // pending filing, and batch membership for what is the
        // same update. Queue position and in-flight state stand.
        // A declined same-version filing that has not escalated
        // yet is excluded: the decline gate below owns that
        // transition (escalate, notify, journal) and a CVE-only
        // refresh must not swallow it; once escalated, the set
        // refreshes here like any parked entry. Terminal entries
        // keep their paths: done refreshes as new work below,
        // cancelled parks. An empty incoming public set never
        // refreshes: the watcher produces no entry when every
        // listed CVE is named in the changelog, so an empty set
        // here is not a judged CVE state.
        //
        // An embargo transition refreshes the same way, at any
        // upstream version: marking a queued public entry
        // embargoed pulls it back from every public surface
        // (CVE set cleared, pending filing dropped, an
        // in-progress run escalated held), and removing the
        // marking after disclosure refreshes the held entry
        // public and dispatchable. The decline exclusion does
        // not bind a transition: holding for embargo must not
        // wait on decline triage. Dry-run text for a transition
        // is redacted: it names no CVE set.
        if entry.kind == UpdateKind::Security
            && (entry.embargoed || !entry.cves.is_empty())
            && let Some(at) = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                        && e.kind == UpdateKind::Security
                        && (e.cves != entry.cves || e.embargoed != entry.embargoed)
                        && (e.embargoed != entry.embargoed
                            || compare_evr(&e.upstream_version, &entry.upstream_version)
                                == Ordering::Equal)
                        && matches!(
                            e.status.as_str(),
                            "pending" | "in_progress" | "blocked" | "escalated"
                        )
                        && !(e.embargoed == entry.embargoed
                            && e.status != "escalated"
                            && e.declined_filing.as_ref().is_some_and(|declined| {
                                compare_evr(&declined.upstream_version, &entry.upstream_version)
                                    == Ordering::Equal
                            }))
                })
                .min_by_key(|(_, e)| {
                    !e.matches_identity_target(&entry.target, &entry.package, &entry.instance)
                })
                .map(|(at, _)| at)
        {
            let transition = self.entries[at].embargoed != entry.embargoed;
            let note = if transition || entry.embargoed {
                "refresh embargoed security state (redacted)".to_string()
            } else {
                format!(
                    "refresh {} CVE set to {}",
                    entry.package,
                    entry.cves.join(", ")
                )
            };
            if !self.state_allowed(dry_run, &note) {
                return Ok(None);
            }
            let existing = &mut self.entries[at];
            let was_embargoed = existing.embargoed;
            existing.embargoed = entry.embargoed;
            existing.cves = if entry.embargoed {
                Vec::new()
            } else {
                entry.cves.clone()
            };
            existing.factory_version = entry.factory_version.clone();
            if transition {
                existing.upstream_version = entry.upstream_version.clone();
                existing.source = entry.source.clone();
            }
            if entry.embargoed {
                existing.pending_filing = None;
                if existing.status == "in_progress" {
                    existing.status = "escalated".to_string();
                    existing.escalation_reason = Some(EMBARGO_HOLD_REASON.to_string());
                    existing.escalated_at = Some(now_iso());
                }
            } else if was_embargoed
                && existing.status == "escalated"
                && existing.escalation_reason.as_deref() == Some(EMBARGO_HOLD_REASON)
            {
                existing.status = "pending".to_string();
                existing.escalation_reason = None;
                existing.escalated_at = None;
            }
            existing.updated_at = now_iso();
            return Ok(Some(existing.clone()));
        }
        // An embargoed admission that no transition above
        // claimed still lands a held entry: the early returns
        // below (in-flight, cancellation park, escalated park,
        // decline gate, dedup) would otherwise swallow it, no
        // embargoed entry would exist, and every sibling hold
        // keying on one would leave an already-queued Factory
        // sibling dispatchable while the marking stands. A
        // standing held entry for the same work item is the
        // admission already landed: return it, never duplicate
        // it per sweep. Disclosure refreshes the held entry
        // public through the transition above.
        if entry.embargoed {
            if let Some(existing) = self.entries.iter().find(|e| {
                e.embargoed
                    && e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
            }) {
                return Ok(Some(existing.clone()));
            }
            if !self.state_allowed(
                dry_run,
                "enqueue embargoed security update held until disclosure (redacted)",
            ) {
                return Ok(None);
            }
            self.entries.push(entry.clone());
            return Ok(Some(entry.clone()));
        }
        if self.in_flight_for_target(&entry.target, &entry.package, &entry.instance) {
            dry_run.note(&format!(
                "would-skip {}: task already in flight",
                entry.package
            ));
            return Ok(None);
        }
        // A cancelled entry parks only its own target's work at
        // the same version: cancelling the Factory update must
        // not park the Leap security entry for that version (and
        // the reverse). A cancelling entry is live work still
        // stopping, so it parks any target.
        let cancellation_park = self.entries.iter().any(|e| {
            e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                && (e.cancelling()
                    || (e.cancelled() && !is_newer(&entry.upstream_version, &e.upstream_version)))
        });
        // An escalated entry is parked: the same update (same upstream
        // version) skips the dedup API calls and the re-escalation on
        // every run. A newer
        // upstream version is a new update and refreshes the entry
        // below (clearing the old escalation). A Hotfix entry
        // refreshes an escalated Hotfix entry the same way: the
        // dead fix work is replaced by the new grade's, since no
        // handoff decision unparks the old one.
        // The scan covers every entry for the work item, not just
        // the first: `matches_work_item` wildcards on an empty
        // instance, so a non-escalated entry in front must not
        // shadow an escalated one behind it — otherwise a
        // wildcard refresh refreshes the front entry and re-files the same version the sibling
        // was escalated for.
        // Same update by rpmvercmp, not by spelling: "1.01" vs
        // "1.1" stays parked instead of re-escalating.
        // `compare_evr` (not raw `rpmvercmp`) because it is the
        // comparator `is_newer` uses below: raw `rpmvercmp`
        // folds the epoch into the version segments, so it can
        // call epoch-bearing versions Equal where `compare_evr`
        // reads them newer.
        // Except a Hotfix entry refreshing an escalated
        // Hotfix entry: the dead fix work is replaced by
        // the new grade's — no handoff decision unparks
        // the old one, so the same-version skip would park
        // the package forever.
        let parked = self.entries.iter().find(|e| {
            e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                && e.status == "escalated"
                && compare_evr(&e.upstream_version, &entry.upstream_version) == Ordering::Equal
                && !(e.kind == UpdateKind::Hotfix && entry.kind == UpdateKind::Hotfix)
        });
        // A declined sibling recorded after the escalation still
        // needs the gate below: returning here would leave it done
        // with a decline record and no escalation, notification,
        // or journal event. The park holds
        // for the version — the gate escalates the sibling and
        // returns — but the check must not shadow it. The filter
        // mirrors the gate's: same version, not the Hotfix
        // carve-out, not already escalated.
        let declined = |e: &QueueEntry| {
            e.parks_decline(
                &entry.package,
                &entry.instance,
                &entry.upstream_version,
                entry.kind,
                &entry.target,
            )
        };
        let declined_pending = (cancellation_park || parked.is_some())
            && self
                .entries
                .iter()
                .any(|e| e.status != "escalated" && declined(e));
        if cancellation_park && !declined_pending {
            dry_run.note(&format!(
                "would-skip {}: update cancelled or cancellation pending",
                entry.package
            ));
            return Ok(None);
        }
        if let Some(existing) = parked
            && !declined_pending
        {
            let reason = existing
                .escalation_reason
                .clone()
                .unwrap_or_else(|| "escalated".to_string());
            dry_run.note(&format!(
                "would-skip {}: still escalated ({reason})",
                entry.package
            ));
            return Ok(None);
        }
        // A noted auth rejection stops the dedup sequence: each
        // checker presents the same credential, so a rejection
        // noted by one check must not let the next check for
        // this entry present it again. The error is the auth
        // failure the open-SR check itself would propagate.
        let auth_guard =
            || crate::error::auth_rejection_noted().then(crate::error::auth_guard_error);
        if let Some(error) = auth_guard() {
            return Err(error);
        }
        if let Some(check) = dedup.devel_version {
            match check(&entry.package) {
                Ok(Some(current)) if landed_at_or_past(&current, &entry.upstream_version) => {
                    dry_run.note(&format!(
                        "would-skip {}: devel already has {current}",
                        entry.package
                    ));
                    return Ok(None);
                }
                Ok(_) => {}
                Err(e) if devel_credentials_unavailable(&e) => {
                    // Fail closed: without the devel-index
                    // credentials the devel version is unchecked,
                    // and queueing anyway manufactures a false
                    // update for a package devel already carries.
                    eprintln!(
                        "warning: devel version check failed for {}: {e}; skipping (fail-closed)",
                        entry.package
                    );
                    dry_run.note(&format!(
                        "would-skip {}: devel version unchecked (credentials unavailable)",
                        entry.package
                    ));
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(error) = auth_guard() {
            return Err(error);
        }
        if let Some(check) = dedup.has_open_sr {
            // The check names the devel package: the submit request
            // targets the devel project under the devel name, so the
            // Factory name misses an open SR for a renamed target.
            // Without a devel lookup the Factory name is queried, as
            // before.
            let sr_package = match dedup.devel_package {
                Some(lookup) => match lookup(&entry.package) {
                    Ok(name) => name.unwrap_or_else(|| entry.package.clone()),
                    Err(e) if devel_credentials_unavailable(&e) => {
                        eprintln!(
                            "warning: devel package lookup failed for {}: {e}; skipping (fail-closed)",
                            entry.package
                        );
                        dry_run.note(&format!(
                            "would-skip {}: devel package unchecked (credentials unavailable)",
                            entry.package
                        ));
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                },
                None => entry.package.clone(),
            };
            if let Some(error) = auth_guard() {
                return Err(error);
            }
            match check(&sr_package) {
                Ok(true) => {
                    dry_run.note(&format!(
                        "would-skip {}: open submit request already targets it",
                        entry.package
                    ));
                    return Ok(None);
                }
                Ok(false) => {}
                Err(e) => {
                    // An auth failure (rotated or expired OBS
                    // credentials) strikes every candidate, so propagate it
                    // and let the caller fail the run loudly.
                    if e.kind() == ErrorKind::AuthFailed {
                        return Err(e);
                    }
                    // Fail closed: the dedup check could not run (the
                    // OBS search API 401s without credentials).
                    // Queueing anyway would file a duplicate submit
                    // request, so skip the package and say so loudly
                    // instead of treating the failed check as
                    // "no open SR".
                    eprintln!(
                        "warning: open-SR check failed for {}: {e}; skipping (fail-closed)",
                        entry.package
                    );
                    return Ok(None);
                }
            }
        }
        let kind_suffix = match entry.kind {
            UpdateKind::Security => " (security)",
            UpdateKind::Hotfix => " (hotfix)",
            UpdateKind::Routine => "",
        };
        // A declined filing parks the same version: the
        // entry's last filing was declined, so refreshing it to
        // pending would re-file the same update blind. Escalate
        // instead — the human owns the decline now — and skip the
        // refresh. A newer upstream version is a new update and
        // refreshes normally below, clearing the decline record
        // with the escalation. (An already-escalated entry can
        // still reach here when its current version moved past
        // the declined one — the park above compares the current
        // version, this gate the declined filing's — and the loop
        // below skips it without mutation.)
        // The escalation is inline, not via `escalate_for`: a
        // done entry cannot escalate through it by design, and
        // this is the designed transition for a declined done
        // entry. It notifies and journals like `escalate_for`
        // (same event, dedup marker, and journal entry) — a
        // decline observed while the entry is still done must
        // not escalate silently. The gate scans every
        // entry for the work item, not just the first:
        // `matches_work_item` wildcards on an empty instance,
        // so a non-declined entry in front must not shadow a
        // declined one behind it.
        // Except a Hotfix entry refreshing a declined Hotfix
        // entry: mirror the escalated park carve-out above. No
        // handoff decision unparks a Hotfix entry, so the gate
        // would park the fix work forever; the refresh below
        // replaces the dead fix work, and the filing clears the
        // record.
        // Every declined match escalates, not just the first:
        // with two done siblings carrying
        // same-version declines, escalating only the first leaves
        // the second done with a decline record and no
        // notification or journal event — and the next refresh
        // parks on the first sibling before the gate runs, so the
        // second is never escalated. The positions are collected
        // up front: escalating mutates entries in place, so the
        // indices stay valid across the loop.
        let declined_positions: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| declined(e))
            .map(|(at, _)| at)
            .collect();
        for at in &declined_positions {
            let at = *at;
            // Already parked: this entry's same-version decline
            // already escalated it, so a repeated refresh skips it
            // without mutation — no reset escalated_at, no second
            // journal event, no re-notification. The gate
            // recognises its own earlier escalation itself: the park check above compares the
            // entry's current version, while this gate compares
            // the declined filing's, so the two can disagree
            // when the entry's version moved after the filing.
            if self.entries[at].status == "escalated" {
                continue;
            }
            if let Some(declined) = self.entries[at].declined_filing.clone() {
                {
                    let reason = declined.escalation_reason();
                    if !self
                        .state_allowed(dry_run, &format!("escalate {}: {reason}", entry.package))
                    {
                        // Dry-run: the entry is unchanged, but the
                        // notification the escalation would have
                        // sent is still previewed, like
                        // `escalate_with_handoff_for`. Preview every
                        // match: the live path escalates them all.
                        let event = NotifyEvent::blocked_package(&self.entries[at], &reason);
                        self.notifier.notify(&event);
                        continue;
                    }
                    let from = Self::board_phase(&self.entries[at]);
                    let existing = &mut self.entries[at];
                    existing.status = "escalated".to_string();
                    existing.pending_filing = None;
                    existing.testing = false;
                    existing.escalation_reason = Some(reason.clone());
                    existing.escalated_at = Some(now_iso());
                    // A fresh escalation is a fresh question:
                    // mint a new opaque decision revision so a
                    // form viewed before it refuses as stale.
                    if let Some(handoff) = &mut existing.handoff {
                        handoff.decision_revision = new_decision_revision();
                    }
                    existing.lock = None;
                    // The action intent stands: escalation
                    // never erases unresolved filing evidence,
                    // or a newer refresh would overwrite this
                    // escalation with the intent already gone.
                    // Dispatch intent-only residue stands too,
                    // like `escalate_with_handoff_for`: this
                    // gate stopped no orphan, and clearing the
                    // only record would let the next refresh
                    // dispatch beside it.
                    existing.clear_dispatch_intent_duplicate_of_spawn();
                    existing.updated_at = now_iso();
                    // Notify and journal, mirroring
                    // `escalate_with_handoff_for`: one notification
                    // per decision (dedup marker), and the journal
                    // records the escalation either way.
                    let event = NotifyEvent::blocked_package(existing, &reason);
                    let marker = event.escalation_marker();
                    let already_notified = existing.escalation_notified.as_ref() == marker.as_ref();
                    let worker = existing
                        .handoff
                        .as_ref()
                        .map(|handoff| handoff.worker.clone())
                        .unwrap_or_default();
                    let ask = existing
                        .handoff
                        .as_ref()
                        .map(|handoff| handoff.unknown.clone());
                    let options = existing
                        .handoff
                        .as_ref()
                        .map(|handoff| handoff.options.clone())
                        .unwrap_or_default();
                    if !already_notified && self.notifier.notify(&event) {
                        existing.escalation_pending = marker;
                    }
                    // The journal names the sibling actually
                    // escalated: the incoming refresh entry's
                    // instance is the wildcard that matched it,
                    // not the sibling's own instance.
                    let mut journal = QueueEvent::now(
                        &existing.package,
                        &existing.instance,
                        from,
                        "waiting-user",
                        "escalated",
                        &worker,
                    );
                    journal.blocker = Some(reason);
                    journal.ask = ask;
                    journal.options = options;
                    self.push_event(at, journal);
                }
            }
        }
        if !declined_positions.is_empty() {
            return Ok(None);
        }
        // One entry per work item: when an entry already exists (done,
        // blocked, or escalated — not in flight, or `in_flight_for`
        // above would have skipped), refresh it in place instead of
        // pushing a duplicate. A duplicate pending entry would also
        // make `set_status` act on the wrong (first) entry.
        if let Some(at) = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
            })
            .min_by_key(|(_, e)| {
                !e.matches_identity_target(&entry.target, &entry.package, &entry.instance)
            })
            .map(|(at, _)| at)
        {
            let update_note = if entry.embargoed || self.entries[at].embargoed {
                "update embargoed security state (redacted)".to_string()
            } else {
                format!(
                    "update {} {} -> {} (source: {}){kind_suffix}",
                    entry.package, entry.factory_version, entry.upstream_version, entry.source
                )
            };
            if !self.state_allowed(dry_run, &update_note) {
                return Ok(None);
            }
            // An unreconciled action intent parks the refresh:
            // the old filing may have landed server-side, and
            // refreshing would erase the only record of it and
            // let the new version file over it. Escalate with
            // the intent named; the refresh retries once a
            // human reconciles.
            if let Some(intent) = self.entries[at].action_intent.clone() {
                let package = self.entries[at].package.clone();
                let instance = self.entries[at].instance.clone();
                let reason = format!(
                    "superseded by a newer upstream version, but an unreconciled action intent stands ({intent}); reconcile it before the refresh can proceed"
                );
                self.park_refresh_for_triage(&entry.target, &package, &instance, &reason, dry_run);
                return Ok(None);
            }
            // A retained spawn belongs to the old version: the
            // entry was parked (escalated, done, blocked) with
            // its spawn kept for triage, and collect only runs
            // pending/in-progress entries, so refreshing to
            // pending with the spawn still recorded would
            // collect the old run against the new version.
            // Retire it through the spawn-clearing funnel
            // before the refresh, revoking its handover first
            // like reclaim does; a claimed handover parks the
            // refresh for the attestation window instead, so a
            // completion landing just after the revoke probe
            // is never collected against either version. A
            // spawn with no handover file to revoke (opencode,
            // or a pathless pre-handover record) may still be
            // running, and an unusable or permanently
            // unreadable handover is an anomaly for triage:
            // both park the refresh and escalate with the
            // spawn kept, never clear it and move on — the
            // queue owns no container kill, so clearing would
            // orphan a live agent with no record.
            if let Some(run_id) = self.entries[at]
                .first_distinct_orphan_run_id()
                .map(str::to_string)
            {
                // A dispatch intent naming a run other than the
                // spawn record's is crash residue: a worker may
                // be running uncollected under that run id.
                // Refreshing would erase the only record of it
                // and dispatch a second worker beside the
                // orphan — park for triage like a retained spawn
                // with no handover to revoke. (A matching intent
                // retires with its spawn below.)
                let package = self.entries[at].package.clone();
                let instance = self.entries[at].instance.clone();
                let reason = format!(
                    "superseded by a newer upstream version, but a dispatch intent (run {run_id}) stands unresolved and its worker may still be running; unpark it so the dispatch guard can stop the orphan before the refresh can retire it"
                );
                self.park_refresh_for_triage(&entry.target, &package, &instance, &reason, dry_run);
                return Ok(None);
            }
            if let Some(spawn) = self.entries[at].union_spawn_record() {
                let package = self.entries[at].package.clone();
                let instance = self.entries[at].instance.clone();
                if spawn.container_bearing() {
                    // Container-bearing keys the retire, not
                    // handover presence: a spawn carrying both
                    // a handover path and container identity
                    // (its own, or its matching intent's)
                    // retires by revoke alone would drop the
                    // record with its container never stopped.
                    // Park like claim/takeover/transition refuse
                    // it — the queue owns no container kill, so
                    // reclaim or the dispatch guard stops it
                    // before the refresh can retire it.
                    let container = spawn
                        .container()
                        .map(|container| format!(", container {container}"))
                        .unwrap_or_default();
                    let reason = format!(
                        "superseded by a newer upstream version, but the old {} spawn (run {}{container}) is container-bearing and may still be running; cancel or unpark it for reclaim before the refresh can retire it",
                        spawn.backend.as_str(),
                        spawn.run_id,
                    );
                    self.park_refresh_for_triage(
                        &entry.target,
                        &package,
                        &instance,
                        &reason,
                        dry_run,
                    );
                    return Ok(None);
                }
                match &spawn.handover_path {
                    None => {
                        let container = spawn
                            .container()
                            .map(|container| format!(", container {container}"))
                            .unwrap_or_default();
                        let reason = format!(
                            "superseded by a newer upstream version, but the old {} spawn (run {}{container}) has no handover file to revoke and may still be running; cancel or unpark it for reclaim before the refresh can retire it",
                            spawn.backend.as_str(),
                            spawn.run_id,
                        );
                        self.park_refresh_for_triage(
                            &entry.target,
                            &package,
                            &instance,
                            &reason,
                            dry_run,
                        );
                        return Ok(None);
                    }
                    Some(path) if dry_run.enabled() => {
                        // Shadow preview: compute every path's
                        // revoke outcome read-only, never revoke
                        // the retained live handover. Revoked
                        // parks for the shadow attestation
                        // window, unusable or permanently
                        // unreadable escalates for triage, and
                        // removed/gone/terminal clears the spawn
                        // in the shadow and refreshes, mirroring
                        // the live arm's worst disposition.
                        let paths = self.orphan_handover_paths_for_target(
                            &entry.target,
                            &package,
                            &instance,
                            &spawn.run_id,
                            Some(path),
                        );
                        let mut triage: Option<String> = None;
                        let mut transient: Option<String> = None;
                        let mut revoked = false;
                        for path in &paths {
                            match crate::handover::preview_revoke_outcome(
                                std::path::Path::new(path),
                                &spawn.run_id,
                            ) {
                                Ok(
                                    crate::handover::RevokeOutcome::Revoked
                                    | crate::handover::RevokeOutcome::RevokedWithCompletion,
                                ) => {
                                    dry_run.allow(&format!("revoke handover file {path}"));
                                    revoked = true;
                                }
                                Ok(
                                    crate::handover::RevokeOutcome::Gone
                                    | crate::handover::RevokeOutcome::Completed
                                    | crate::handover::RevokeOutcome::Failed
                                    | crate::handover::RevokeOutcome::Removed,
                                ) => {}
                                Ok(
                                    crate::handover::RevokeOutcome::RevokedWithUnusableCompletion,
                                ) => {
                                    dry_run.allow(&format!("revoke handover file {path}"));
                                    triage.get_or_insert_with(|| {
                                        format!(
                                            "handover file {path} would revoke with an unusable completion sidecar; escalating for triage, the newer-version refresh is parked until triage clears it"
                                        )
                                    });
                                }
                                Err(e) if e.is_permanent() => {
                                    triage.get_or_insert_with(|| {
                                        format!(
                                            "handover file {path} permanently unreadable: {}; escalating for triage, the newer-version refresh is parked until triage clears it",
                                            e.message()
                                        )
                                    });
                                }
                                Err(e) => {
                                    transient.get_or_insert_with(|| {
                                        format!(
                                            "refresh: cannot inspect handover file {path}: {}; parking the refresh",
                                            e.message()
                                        )
                                    });
                                }
                            }
                        }
                        if let Some(reason) = triage {
                            self.park_refresh_for_triage(
                                &entry.target,
                                &package,
                                &instance,
                                &reason,
                                dry_run,
                            );
                            return Ok(None);
                        }
                        if let Some(message) = transient {
                            eprintln!("{message}");
                            return Ok(None);
                        }
                        if revoked {
                            match self.park_revoked_for_attestation(
                                &entry.target,
                                &package,
                                &instance,
                                &spawn.run_id,
                                now_unix(),
                                dry_run,
                            ) {
                                Ok(true) => return Ok(None),
                                Ok(false) => {}
                                Err(e) => {
                                    eprintln!(
                                        "refresh: {}: attestation park failed ({e}); parking the refresh",
                                        entry.package
                                    );
                                    return Ok(None);
                                }
                            }
                        }
                    }
                    Some(path) => {
                        // Revoke every path the run may hold its
                        // request at (recorded and derived),
                        // like reclaim: a live file at either
                        // location must not survive the retire.
                        // Every path is attempted; the worst
                        // disposition stands — triage (permanent
                        // or unusable) over a transient park
                        // over the attestation window.
                        let reason = "superseded by a newer upstream version";
                        let paths = self.orphan_handover_paths_for_target(
                            &entry.target,
                            &package,
                            &instance,
                            &spawn.run_id,
                            Some(path),
                        );
                        let mut triage: Option<String> = None;
                        let mut transient: Option<String> = None;
                        let mut revoked = false;
                        for path in &paths {
                            match crate::handover::revoke_handover_file(
                                std::path::Path::new(path),
                                &spawn.run_id,
                                reason,
                            ) {
                                Ok(
                                    crate::handover::RevokeOutcome::Revoked
                                    | crate::handover::RevokeOutcome::RevokedWithCompletion,
                                ) => revoked = true,
                                Ok(
                                    crate::handover::RevokeOutcome::RevokedWithUnusableCompletion,
                                ) => {
                                    // No completion can ever attest
                                    // from the anomaly at the
                                    // completion path: escalate with
                                    // the spawn and evidence kept,
                                    // like reclaim. The triage park
                                    // clears the attestation anchor,
                                    // so triage time never consumes
                                    // the window.
                                    triage.get_or_insert_with(|| {
                                        format!(
                                            "handover file {path} revoked with an unusable completion sidecar (not a regular file); escalating for triage, the newer-version refresh is parked until triage clears it"
                                        )
                                    });
                                }
                                Ok(
                                    crate::handover::RevokeOutcome::Removed
                                    | crate::handover::RevokeOutcome::Gone
                                    | crate::handover::RevokeOutcome::Completed
                                    | crate::handover::RevokeOutcome::Failed,
                                ) => {
                                    // Removed/gone: no worker was
                                    // ever claimed. Completed/failed:
                                    // the watcher attested the stop.
                                    // Either way no live agent
                                    // survives the clear below.
                                }
                                Err(e) if e.is_permanent() => {
                                    // Permanently unreadable: the
                                    // file will fail the same way
                                    // every cycle, so escalate with
                                    // the spawn and file kept for
                                    // triage, like reclaim.
                                    triage.get_or_insert_with(|| {
                                        format!(
                                            "handover file {path} permanently unreadable: {}; escalating for triage, the newer-version refresh is parked until triage clears it",
                                            e.message()
                                        )
                                    });
                                }
                                Err(e) => {
                                    transient.get_or_insert_with(|| {
                                        format!(
                                            "refresh: cannot revoke handover file {path}: {}; parking the refresh",
                                            e.message()
                                        )
                                    });
                                }
                            }
                        }
                        if let Some(reason) = triage {
                            self.park_refresh_for_triage(
                                &entry.target,
                                &package,
                                &instance,
                                &reason,
                                dry_run,
                            );
                            return Ok(None);
                        }
                        if let Some(message) = transient {
                            eprintln!("{message}");
                            return Ok(None);
                        }
                        if revoked {
                            // This branch is live-only: the
                            // dry-run allow above returns before
                            // the spawn retirement, so the park
                            // diagnostic goes to stderr like the
                            // other park branches.
                            match self.park_revoked_for_attestation(
                                &entry.target,
                                &package,
                                &instance,
                                &spawn.run_id,
                                now_unix(),
                                dry_run,
                            ) {
                                Ok(true) => {
                                    eprintln!(
                                        "refresh: {}: old spawn revoked, awaiting watcher attestation before the newer version refreshes; parking the refresh",
                                        entry.package
                                    );
                                    return Ok(None);
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    eprintln!(
                                        "refresh: {}: old spawn revoked, but the attestation park failed ({e}); parking the refresh",
                                        entry.package
                                    );
                                    return Ok(None);
                                }
                            }
                        }
                    }
                }
                self.cancel_run_except(&entry.target, &package, &instance, None);
                if let Err(e) =
                    self.clear_spawn_for_target(&entry.target, &package, &instance, dry_run)
                {
                    // Fail closed: the old spawn is still
                    // recorded, so the refresh parks and the
                    // next poll retries the retirement instead
                    // of flipping the entry pending with the
                    // spawn retained.
                    eprintln!(
                        "refresh: cannot retire the old spawn for {}: {}; parking the refresh",
                        entry.package, e.0
                    );
                    return Ok(None);
                }
            }
            if self.entries[at].instance != entry.instance {
                self.bump_entries_shape();
            }
            let existing = &mut self.entries[at];
            // Same-tree routine filings reuse their proof. A restricted review
            // must not outlive the classification that protects its findings.
            if existing.ocr_evidence_sensitive() || entry.ocr_evidence_sensitive() {
                existing.ocr_verdict = None;
            }
            existing.cancellation = None;
            existing.factory_version = entry.factory_version;
            existing.upstream_version = entry.upstream_version;
            existing.source = entry.source;
            existing.fix_work_origin = entry.fix_work_origin;
            let old_target = existing.target.clone();
            existing.target = entry.target;
            existing.kind = entry.kind;
            // The refresh carries the incoming identity: a Hotfix
            // refresh stamps the entry with its instance, and a
            // Routine refresh clears the stamp the entry had.
            existing.instance = entry.instance.clone();
            // A refresh is a new update: the old assignment, attempt
            // count, and per-source states belong to the old version.
            existing.lock = None;
            // A refresh is a new update: it leaves any batch the
            // old version belonged to, and regroup re-forms the
            // rest without it.
            existing.batch_id = None;
            existing.attempts = 0;
            existing.source_states = BTreeMap::new();
            // The old wait belongs to the old version too: a new
            // update inherits no next-check time, or it would skip
            // its own update cycle on the old schedule (and corrupt
            // the QUEUED-STUCK window with the old recorded_at).
            existing.wait = None;
            existing.obs_build = None;
            existing.obs_submission = None;
            // A refresh is a new update, not the old one: the old filed
            // SR id must not survive (it would count toward the daily
            // cap and feed a stale changelog), and the CVEs are the new
            // entry's. The old escalation was for the old version too.
            existing.sr_id = None;
            existing.filed_at = None;
            existing.pending_filing = None;
            existing.blocked_ocr = None;
            // The action intent stands across the refresh:
            // unresolved filing evidence is durable until
            // reconciled, whatever version refreshes over it.
            // The parks above refused every distinct orphan
            // run and every container-bearing spawn pair, and
            // a matching handover-only intent retired with its
            // spawn through the union revoke set: no unresolved
            // run reaches this clear.
            existing.clear_all_dispatch_intents();
            // The incoming entry's testing mark stands: a Leap
            // entry is admitted marked (discovery marks it, so
            // it holds whatever run files it) and a rediscovery
            // refresh must not clear the mark; a Factory entry
            // is admitted unmarked, so its refresh clears as
            // before.
            existing.testing = entry.testing;
            if old_target != existing.target {
                // Graduation is proof earned filing one target;
                // it never releases the other target's testing
                // hold. A cross-target refresh starts the
                // streak over.
                existing.testing_graduated = false;
                existing.testing_graduation_streak = 0;
                existing.graduation_decision = None;
            }
            existing.cves = entry.cves.clone();
            existing.embargoed = entry.embargoed;
            existing.escalation_reason = None;
            existing.escalated_at = None;
            // The one-per-decision markers belong to the old
            // escalation too, like the unpark clear: a stale
            // marker would suppress the notification of a
            // re-escalation of the new version with the same
            // reason and options. The revocation timestamp is
            // the old spawn's attestation window; the funnel
            // above already took it with the spawn, and a
            // spawnless residue must not start the next run's
            // window from the old revoke.
            existing.escalation_notified = None;
            existing.escalation_pending = None;
            existing.revoked_at = None;
            // A refresh is a new update: the decline was for the
            // old version's filing, so it clears with the
            // escalation — a newer version files normally.
            existing.declined_filing = None;
            // A refresh is a new update: the handoff record and the
            // decision answering it belong to the old version's
            // unknown, not the new one.
            existing.handoff = None;
            existing.handoff_decision = None;
            existing.ocr_waiver_decision = None;
            // Unless the incoming entry carries one: the hotfix
            // fix-work router enqueues with the handoff record
            // that names the fix, and a refresh must not drop it —
            // without it the dispatcher arm has no record to
            // route and the fix work would never dispatch.
            if let Some(handoff) = &entry.handoff {
                existing.handoff = Some(handoff.clone());
            }
            existing.status = "pending".to_string();
            existing.updated_at = now_iso();
            return Ok(Some(existing.clone()));
        }
        let enqueue_note = if entry.embargoed {
            "enqueue embargoed security update held until disclosure (redacted)".to_string()
        } else {
            format!(
                "enqueue {} {} -> {} (source: {}){kind_suffix}",
                entry.package, entry.factory_version, entry.upstream_version, entry.source
            )
        };
        if !self.state_allowed(dry_run, &enqueue_note) {
            return Ok(None);
        }
        self.entries.push(entry.clone());
        Ok(Some(entry))
    }

    /// Entries awaiting dispatch, in queue order — security (CVE-driven)
    /// entries first, then hotfixes, then routine version bumps (see
    /// `docs/leap-and-cve.md`). Within a rank, already-attempted
    /// entries come first (they have partial work/state from the
    /// earlier attempt); within that, insertion order is kept (the
    /// sort is stable). This is the full pending set, not the
    /// dispatch view: it includes entries whose wait is not yet due,
    /// which `pending_prioritized()` excludes.
    pub fn pending(&self) -> Vec<&QueueEntry> {
        let mut pending: Vec<&QueueEntry> = self
            .entries
            .iter()
            .filter(|e| e.status == "pending")
            .collect();
        pending.sort_by_key(|e| (e.kind.rank(), e.attempts == 0));
        pending
    }

    /// Pending entries in dispatch order, with the config's priority
    /// overrides applied: an override for a package wins over its
    /// kind rank (see `Config::effective_priority`). Otherwise the
    /// order is `pending()`'s: kind rank, already-attempted first,
    /// insertion order. `now` is the epoch second the dispatch batch
    /// started, a snapshot for the batch: an entry whose wait state's
    /// next-check time is in the future is not due and is skipped
    /// (bounded waits), and one that becomes due
    /// mid-batch waits for the next run — the judge, stamps, and
    /// locks read fresh clocks, the batch view does not.
    pub fn pending_prioritized(
        &self,
        config: &crate::config::Config,
        now: u64,
    ) -> Vec<&QueueEntry> {
        let obs_scope = config.prepare_scope(ForgeKind::Obs);
        // The by-package entry index prepared once: the
        // retried-cancellation check asks per pending entry,
        // never re-scanning every entry per retried entry.
        let entry_index = EntryIndex::prepare(self);
        // Packages with an embargoed entry: held whole, every
        // target. A Factory routine entry for the same package
        // could carry the embargoed fix to a public surface.
        // The config marking holds too, entry or no entry:
        // an admission path that dropped the held entry must
        // not leave the sibling dispatchable.
        let mut embargoed_packages: std::collections::HashSet<&str> = self
            .entries
            .iter()
            .filter(|e| e.embargoed)
            .map(|e| e.package.as_str())
            .collect();
        embargoed_packages.extend(config.embargoed_packages());
        let mut pending: Vec<&QueueEntry> = self
            .entries
            .iter()
            // A batched member is not independently
            // dispatchable: the batch dispatches as one unit.
            .filter(|e| e.batch_id.is_none())
            // An embargoed entry is held until disclosure: it
            // never dispatches, so no agent brief, branch, or
            // filing can carry embargoed detail to a public
            // surface. It stays pending and visible to the
            // operator; a post-disclosure sweep refreshes it
            // public and dispatchable. Sibling entries for the
            // package hold with it.
            .filter(|e| !embargoed_packages.contains(e.package.as_str()))
            .filter(|e| e.status == "pending" && !e.cancelling() && !e.needs_cancel_collection())
            .filter(|e| {
                e.cancellation
                    .as_ref()
                    .is_none_or(|c| c.phase != CancelPhase::Retried)
                    || (self.retry_watched_prepared(&obs_scope, config, &e.package)
                        && !self.retry_filing_blocked_indexed(e, &entry_index))
            })
            .filter(|e| {
                e.wait
                    .as_ref()
                    .map(|wait| wait.next_check_at <= now)
                    .unwrap_or(true)
            })
            .collect();
        // Overrides prepared once; the key is cached per
        // entry, never re-read per comparison.
        let overrides = config.prepare_priority_overrides();
        pending.sort_by_cached_key(|e| {
            (
                overrides
                    .effective(&e.package, e.kind.default_priority())
                    .rank(),
                e.attempts == 0,
            )
        });
        pending
    }

    /// The batched coordinated-release records beside the
    /// entries (see `crate::batch`).
    pub fn batches(&self) -> &[BatchRecord] {
        &self.batches
    }

    /// Re-run the batch grouping pass over the pending entries
    /// (see `docs/batched-updates.md` section 1): regroupable
    /// batches (pending, unlocked) dissolve and re-form from
    /// current eligibility, so a member refreshed, escalated or
    /// otherwise ineligible leaves, a batch below `min_size`
    /// dissolves back to solo entries, and a release discovered
    /// across several sweeps still groups. A dispatched batch
    /// (locked or past pending) is never regrouped under its
    /// run and its members stay held. `min_size` below 2
    /// disables grouping and dissolves every regroupable batch.
    /// Nothing about grouping changes a member's own state
    /// beyond its `batch_id`. The caller saves when the report
    /// says the store changed.
    ///
    /// Devel resolution is a tri-state (see
    /// [`DevelResolution`]): a standing member whose resolution
    /// is unknown freezes its batch whole — the batch neither
    /// shrinks (beyond members already known to have departed)
    /// nor dissolves, and nobody is released to solo dispatch on
    /// a lookup that did not answer. New grouping still proceeds
    /// for fully-resolved sets. While an auth rejection stands
    /// the pass is skipped entirely, with no mutation: checked
    /// before resolving and again after, so a rejection noted by
    /// a lookup mid-pass also aborts before anything moves.
    /// Each eligible package resolves at most once per pass.
    pub fn regroup_batches(
        &mut self,
        min_size: u32,
        dry_run: &DryRun,
        config_embargoed: &std::collections::BTreeSet<&str>,
        devel_of: impl Fn(&QueueEntry) -> DevelResolution,
    ) -> BatchRegroupReport {
        // Entry-held and config-marked packages alike never
        // group: a marked member departs its batch here, so
        // mates are not starved behind the dispatcher hold.
        let mut embargoed_packages: std::collections::HashSet<String> = self
            .entries
            .iter()
            .filter(|e| e.embargoed)
            .map(|e| e.package.clone())
            .collect();
        embargoed_packages.extend(config_embargoed.iter().map(|p| p.to_string()));
        let unchanged = |queue: &Self| BatchRegroupReport {
            members: queue.batches.iter().map(|b| b.members.len()).sum(),
            ..BatchRegroupReport::default()
        };
        if !self.state_allowed(dry_run, "group batched coordinated-release updates")
            || crate::error::auth_rejection_noted()
        {
            return unchanged(self);
        }
        // Resolve before mutating anything: one read per eligible
        // package, cached for the grouping below, so an auth
        // rejection noted by a lookup aborts with the store
        // exactly as it stood.
        let mut resolutions: std::collections::HashMap<String, DevelResolution> =
            std::collections::HashMap::new();
        if min_size >= 2 {
            for entry in self.entries.iter().filter(|e| {
                crate::batch::eligible_inner(e, true)
                    && !embargoed_packages.contains(e.package.as_str())
            }) {
                // A rejection noted by an earlier lookup stops
                // the pass presenting credentials for the rest.
                if crate::error::auth_rejection_noted() {
                    break;
                }
                resolutions
                    .entry(entry.package.clone())
                    .or_insert_with(|| devel_of(entry));
            }
            if crate::error::auth_rejection_noted() {
                return unchanged(self);
            }
        }
        let old_batches = self.batches.clone();
        let initial_batch_ids: Vec<Option<String>> =
            self.entries.iter().map(|e| e.batch_id.clone()).collect();
        // Self-heal the record/stamp pair first (the load and
        // merge repairs normally keep it consistent): a dangling
        // stamp clears instead of holding its entry forever,
        // whatever path produced it.
        let batches = std::mem::take(&mut self.batches);
        let repaired = crate::batch::repair_batches(&mut self.entries, batches);
        // A dispatched batch is never regrouped; the repair has
        // already pruned members whose stamp departed (a refresh
        // cleared it), so the record names only held members.
        let preserved: Vec<BatchRecord> = repaired
            .iter()
            .filter(|b| !b.regroupable())
            .cloned()
            .collect();
        // A regroupable batch with an unknown standing member
        // freezes: members still eligible under the batch's
        // release key stay held under the standing record, even
        // below the minimum or beside a member now resolving
        // elsewhere. A member known to have departed (ineligible,
        // refreshed to another version pair, stamp gone) prunes.
        let mut frozen: Vec<BatchRecord> = Vec::new();
        // Entry rows a frozen record retains: only these rows
        // keep the frozen stamp. A departed member's stamp
        // clears, so the load repair (which rebuilds
        // membership from stamps) cannot add it back.
        let mut frozen_retained: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        if min_size >= 2 {
            for batch in repaired.iter().filter(|b| b.regroupable()) {
                let standing: Vec<(usize, &QueueEntry)> = self
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        e.batch_id.as_deref() == Some(batch.id.as_str())
                            && batch.members.contains(&e.package)
                            && crate::batch::eligible_inner(e, true)
                            && !embargoed_packages.contains(e.package.as_str())
                            && e.factory_version == batch.factory_version
                            && e.upstream_version == batch.upstream_version
                    })
                    .collect();
                let unknown_member = standing.iter().any(|(_, e)| {
                    resolutions
                        .get(&e.package)
                        .is_some_and(DevelResolution::is_unknown)
                });
                // A batch already below the minimum whose
                // missing member may be an unknown same-pair
                // candidate freezes too: dissolving it would
                // release held members on a lookup that did not
                // answer, when a resolved candidate would have
                // restored the minimum.
                let unknown_joiner = standing.len() < min_size as usize
                    && self.entries.iter().any(|e| {
                        e.batch_id.is_none()
                            && crate::batch::eligible_inner(e, true)
                            && !embargoed_packages.contains(e.package.as_str())
                            && e.factory_version == batch.factory_version
                            && e.upstream_version == batch.upstream_version
                            && resolutions
                                .get(&e.package)
                                .is_some_and(DevelResolution::is_unknown)
                    });
                let unknown = unknown_member || unknown_joiner;
                if unknown && !standing.is_empty() {
                    let mut kept = batch.clone();
                    // Departed members may stand branched in
                    // the shared subproject: their names stay
                    // in the residue occupancy reads.
                    let departed: Vec<String> = batch.members.clone();
                    kept.note_branch_residue(departed.iter().map(String::as_str));
                    let mut members: Vec<String> =
                        standing.iter().map(|(_, e)| e.package.clone()).collect();
                    members.sort();
                    members.dedup();
                    kept.members = members;
                    frozen_retained.extend(standing.iter().map(|(index, _)| *index));
                    frozen.push(kept);
                }
            }
        }
        // A preserved (dispatched) batch keeps every stamped
        // row; a frozen batch keeps only its retained rows.
        let preserved_ids: std::collections::HashSet<&str> =
            preserved.iter().map(|b| b.id.as_str()).collect();
        let frozen_ids: std::collections::HashSet<&str> =
            frozen.iter().map(|b| b.id.as_str()).collect();
        let stamp_held = |index: usize, entry: &QueueEntry| {
            entry.batch_id.as_deref().is_some_and(|id| {
                preserved_ids.contains(id)
                    || (frozen_ids.contains(id) && frozen_retained.contains(&index))
            })
        };
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if entry.batch_id.is_some() && !stamp_held(index, entry) {
                entry.batch_id = None;
            }
        }
        let desired = if min_size < 2 {
            Vec::new()
        } else {
            crate::batch::group_batches(
                &self.entries,
                min_size as usize,
                config_embargoed,
                |entry| {
                    resolutions
                        .get(&entry.package)
                        .cloned()
                        .unwrap_or(DevelResolution::Unknown)
                },
                &now_iso(),
            )
        };
        // The same set re-derives the same id: keep the standing
        // record (its created_at and operation state) instead of
        // a fresh one, so a steady batch is a no-op regroup.
        let desired: Vec<BatchRecord> = desired
            .into_iter()
            .map(|mut batch| {
                if let Some(old) = old_batches
                    .iter()
                    .find(|old| old.regroupable() && old.id == batch.id)
                {
                    return old.clone();
                }
                // A re-formed set (a member joined or left)
                // is a new record for the same release: the
                // branch residue an overlapping regroupable
                // batch recorded — a departed or renamed
                // member already branched in the shared
                // subproject — carries over, or occupancy
                // would read it foreign at filing.
                let residue: Vec<String> = old_batches
                    .iter()
                    .filter(|old| {
                        old.regroupable()
                            && old.devel_project == batch.devel_project
                            && old.factory_version == batch.factory_version
                            && old.upstream_version == batch.upstream_version
                            && old.members.iter().any(|m| batch.members.contains(m))
                    })
                    .flat_map(|old| old.known_branch_packages())
                    .collect();
                batch.note_branch_residue(residue.iter().map(String::as_str));
                batch
            })
            .collect();
        let old_ids: std::collections::HashSet<&str> = old_batches
            .iter()
            .filter(|b| b.regroupable())
            .map(|b| b.id.as_str())
            .collect();
        let desired_ids: std::collections::HashSet<&str> =
            desired.iter().map(|b| b.id.as_str()).collect();
        let formed = desired_ids.difference(&old_ids).count();
        let preserved_dropped = old_batches
            .iter()
            .filter(|b| !b.regroupable())
            .filter(|b| !preserved.iter().any(|kept| kept.id == b.id))
            .count();
        let dissolved = old_ids
            .difference(&desired_ids)
            .filter(|id| !frozen_ids.contains(**id))
            .count()
            + preserved_dropped;
        let member_batch: std::collections::HashMap<&str, &str> = desired
            .iter()
            .flat_map(|b| b.members.iter().map(move |m| (m.as_str(), b.id.as_str())))
            .collect();
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if stamp_held(index, entry) {
                continue;
            }
            // Stamp only an entry that itself grouped: a
            // same-package sibling that stayed out (an instance
            // row, an ineligible row) never takes the stamp by
            // package name alone.
            let want = if crate::batch::eligible(entry)
                && !embargoed_packages.contains(entry.package.as_str())
            {
                member_batch.get(entry.package.as_str()).copied()
            } else {
                None
            };
            if entry.batch_id.as_deref() != want {
                entry.batch_id = want.map(str::to_string);
            }
        }
        let frozen_count = frozen.len();
        let members = preserved.iter().map(|b| b.members.len()).sum::<usize>()
            + frozen.iter().map(|b| b.members.len()).sum::<usize>()
            + desired.iter().map(|b| b.members.len()).sum::<usize>();
        let mut batches = preserved;
        batches.extend(frozen);
        batches.extend(desired);
        // Changed is final state against initial: clearing and
        // re-marking the same batch within one pass is a no-op.
        let changed = batches != old_batches
            || self
                .entries
                .iter()
                .map(|e| &e.batch_id)
                .ne(initial_batch_ids.iter());
        self.batches = batches;
        BatchRegroupReport {
            formed,
            dissolved,
            frozen: frozen_count,
            members,
            changed,
        }
    }

    /// One batch record by id.
    pub fn batch(&self, batch_id: &str) -> Option<&BatchRecord> {
        self.batches.iter().find(|b| b.id == batch_id)
    }

    pub(crate) fn batch_mut(&mut self, batch_id: &str) -> Option<&mut BatchRecord> {
        self.batches.iter_mut().find(|b| b.id == batch_id)
    }

    /// The member entries a batch holds, in member order.
    pub fn batch_member_entries<'a>(&'a self, batch: &BatchRecord) -> Vec<&'a QueueEntry> {
        batch
            .members
            .iter()
            .filter_map(|member| {
                self.entries.iter().find(|e| {
                    &e.package == member && e.batch_id.as_deref() == Some(batch.id.as_str())
                })
            })
            .collect()
    }

    /// Take the batch lock for one exclusive dispatch unit.
    /// Lock takes never bump the batch attempts (the failure
    /// budget): member spawns, budget holds and submitter
    /// locks cycle the lock without any failure, and counting
    /// them exhausted the retry budget before a failure
    /// routed. Member attempts and locks are untouched while
    /// batched. A same-executor re-take heartbeats; a foreign
    /// lock refuses (reclaim decides staleness before this is
    /// called on a stale lock).
    pub fn lock_batch(
        &mut self,
        batch_id: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("lock batch {batch_id}")) {
            return Ok(());
        }
        let batch = self
            .batch_mut(batch_id)
            .ok_or_else(|| QueueError(format!("no batch {batch_id}")))?;
        if batch.status != "pending" && batch.status != "in_progress" {
            return Err(QueueError(format!(
                "cannot lock batch {batch_id}: batch is {}",
                batch.status
            )));
        }
        match &mut batch.lock {
            Some(lock) if lock.locked_by == executor => lock.heartbeat(now),
            Some(lock) => {
                return Err(QueueError(format!(
                    "batch {batch_id} is already locked by {}",
                    lock.locked_by
                )));
            }
            None => {
                batch.lock = Some(ItemLock {
                    tracks_external_run: true,
                    ..ItemLock::new(executor, now)
                });
            }
        }
        batch.status = "in_progress".to_string();
        batch.updated_at = now_iso();
        Ok(())
    }

    /// Release the batch lock; the batch returns to pending
    /// unless it already reached a terminal or escalated
    /// state. Idempotent.
    pub fn unlock_batch(&mut self, batch_id: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("unlock batch {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.lock = None;
            if batch.status == "in_progress" {
                batch.status = "pending".to_string();
            }
            batch.updated_at = now_iso();
        }
    }

    /// Count one routed batch failure against the retry
    /// budget: the only attempts bump. Returns the new count.
    pub fn record_batch_failure(&mut self, batch_id: &str, dry_run: &DryRun) -> u32 {
        if !self.state_allowed(dry_run, &format!("record batch failure {batch_id}")) {
            return self.batch(batch_id).map_or(0, |b| b.attempts);
        }
        match self.batch_mut(batch_id) {
            Some(batch) => {
                batch.attempts = batch.attempts.saturating_add(1);
                batch.updated_at = now_iso();
                batch.attempts
            }
            None => 0,
        }
    }

    /// Mark members whose scaled observer estimate committed,
    /// so later cycles reserve only the uncharged remainder.
    pub fn mark_batch_budget_charged(
        &mut self,
        batch_id: &str,
        members: &[String],
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("mark batch budget charged {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            for member in members {
                if !batch.budget_charged.contains(member) {
                    batch.budget_charged.push(member.clone());
                }
            }
            batch.updated_at = now_iso();
        }
    }

    /// Reclaim one stale batch lock (the submitter-crash
    /// path): a reclaimable lock with no member spawn or
    /// dispatch intent in flight drops and the batch returns
    /// to pending — a standing pending filing and action
    /// intent survive, so the submitter reconciles the
    /// possibly-landed POST exactly instead of the batch
    /// stranding locked in_progress. Returns true when the
    /// lock dropped.
    pub fn reclaim_stale_batch_lock(&mut self, batch_id: &str, now: u64, dry_run: &DryRun) -> bool {
        let Some(batch) = self.batch(batch_id).cloned() else {
            return false;
        };
        if batch.status != "in_progress"
            || batch.spawn_record.is_some()
            || !batch
                .lock
                .as_ref()
                .is_some_and(|lock| lock.reclaimable(now))
        {
            return false;
        }
        let member_busy = self.entries.iter().any(|e| {
            e.batch_id.as_deref() == Some(batch_id)
                && (e.spawn_record.is_some() || e.has_dispatch_intent())
        });
        if member_busy {
            return false;
        }
        if !self.state_allowed(dry_run, &format!("reclaim stale batch lock {batch_id}")) {
            return false;
        }
        self.unlock_batch(batch_id, dry_run);
        true
    }

    /// Reclaim every stale batch lock; returns how many
    /// dropped. Mirrors the entry reclaim rules.
    pub fn reclaim_stale_batch_locks(&mut self, now: u64, dry_run: &DryRun) -> usize {
        let ids: Vec<String> = self.batches.iter().map(|b| b.id.clone()).collect();
        ids.iter()
            .filter(|id| self.reclaim_stale_batch_lock(id, now, dry_run))
            .count()
    }

    /// Store the resolved shared branch subproject on the
    /// batch: the member runs and the collect path read it
    /// from the record, never re-resolve solo.
    pub fn set_batch_branch_project(
        &mut self,
        batch_id: &str,
        branch_project: &str,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("set batch branch project {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.branch_project = Some(branch_project.to_string());
            batch.updated_at = now_iso();
        }
    }

    /// Record branch/source package names in the batch
    /// residue (the devel names a dispatch resolved, a
    /// proven source): occupancy reads them as the batch's
    /// own even after the member splits, lands or loses its
    /// proof.
    pub fn note_batch_branch_residue(
        &mut self,
        batch_id: &str,
        names: &[String],
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("note batch branch residue {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.note_branch_residue(names.iter().map(String::as_str));
            batch.updated_at = now_iso();
        }
    }

    /// Record one member's handover outcome on the batch: the
    /// batch handover surface (member, state, step, detail)
    /// beside the batch handoff record.
    pub fn record_batch_member_outcome(
        &mut self,
        batch_id: &str,
        outcome: crate::batch::BatchMemberOutcome,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("record batch member outcome {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch
                .member_outcomes
                .retain(|o| o.package != outcome.package);
            batch.member_outcomes.push(outcome);
            batch.updated_at = now_iso();
        }
    }

    /// Accumulate one proven member's filing on the batch. The
    /// member carries no pending filing of its own; the batch
    /// filing is built once every required member is proven.
    /// A re-proof at a moved tree invalidates the standing
    /// batch filing, stamp and combined verdict.
    pub fn record_batch_member_filing(
        &mut self,
        batch_id: &str,
        package: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record batch member filing {package}")) {
            return Ok(());
        }
        let batch = self
            .batch(batch_id)
            .cloned()
            .ok_or_else(|| QueueError(format!("no batch {batch_id}")))?;
        if !batch.members.iter().any(|m| m == package) {
            return Err(QueueError(format!(
                "{package} is not a member of batch {batch_id}"
            )));
        }
        if filing.kind != "submit"
            || filing.target_project != batch.devel_project
            || filing.source_packages.len() != 1
            || batch
                .branch_project
                .as_deref()
                .is_some_and(|branch| filing.source_project != branch)
        {
            return Err(QueueError(format!(
                "batch member filing for {package} does not target {} from the batch branch subproject",
                batch.devel_project
            )));
        }
        let batch = self.batch_mut(batch_id).expect("batch checked above");
        // The proven source name (the devel name when
        // renamed) is batch residue from here on, retained
        // if the proof later clears or the member splits.
        let mut residue = vec![package.to_string()];
        residue.extend(filing.source_packages.iter().cloned());
        batch.note_branch_residue(residue.iter().map(String::as_str));
        let moved = batch
            .member_filings
            .iter()
            .find(|f| f.package == package)
            .is_some_and(|f| f.filing.tree != filing.tree);
        batch.member_filings.retain(|f| f.package != package);
        batch.member_filings.push(crate::batch::BatchMemberFiling {
            package: package.to_string(),
            filing,
        });
        if moved {
            batch.pending_filing = None;
            batch.batch_stamp = None;
            batch.ocr_verdict = None;
            batch.testing_approved_stamp = None;
            batch.nits_waived_stamp = None;
        }
        batch.updated_at = now_iso();
        Ok(())
    }

    /// Drop one member's proof (an OCR NO-GO scoped to that
    /// member): its filing and the batch filing/stamp/verdict
    /// clear; sibling proofs stand. The member's branch
    /// names stay in the residue (it may stand branched,
    /// renamed, in the shared subproject), and a standing
    /// partial approval clears with the proof: it approved
    /// filing a proven subset that no longer stands, so the
    /// batch re-drives whole until a human decides again.
    pub fn clear_batch_member_proof(&mut self, batch_id: &str, package: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("clear batch member proof {package}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            let mut residue = vec![package.to_string()];
            for filing in batch.member_filings.iter().filter(|f| f.package == package) {
                residue.extend(filing.filing.source_packages.iter().cloned());
            }
            batch.note_branch_residue(residue.iter().map(String::as_str));
            batch.member_filings.retain(|f| f.package != package);
            batch.pending_filing = None;
            batch.batch_stamp = None;
            batch.ocr_verdict = None;
            batch.testing_approved_stamp = None;
            batch.nits_waived_stamp = None;
            batch.partial_approved = false;
            batch.updated_at = now_iso();
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.package == package && e.batch_id.as_deref() == Some(batch_id))
        {
            entry.gate_stamp = None;
            entry.ocr_verdict = None;
            entry.updated_at = now_iso();
        }
    }

    /// The members a batch filing covers: every member, or —
    /// only under a human partial-filing decision — the proven
    /// subset. `None` when not every required member is proven
    /// or the covered set cannot form a multi-action filing.
    pub fn batch_filing_members(&self, batch: &BatchRecord) -> Option<Vec<String>> {
        let proven: Vec<String> = batch
            .members
            .iter()
            .filter(|m| batch.member_proven(m))
            .cloned()
            .collect();
        if proven.len() == batch.members.len() && proven.len() >= 2 {
            return Some(proven);
        }
        if batch.partial_approved && proven.len() >= 2 {
            return Some(proven);
        }
        None
    }

    /// Build the one pending filing on the batch from the
    /// proven member filings: source packages are every filed
    /// member's branch package, the tree is the batch stamp
    /// over the member trees, the identity pins merge the
    /// member pins, and the combined OCR verdict binds that
    /// stamp. Every filed member must carry a GO verdict on
    /// its filing tree: a GO-with-nits member files its nits
    /// into the combined verdict and the batch holds at the
    /// submitter for the fix loop or a stamp-bound waiver
    /// (mirroring solo), never an error loop here; a NO-GO
    /// member refuses. A testing-stamped member makes the
    /// whole batch testing-held whatever the current mode.
    /// Returns the filing members in filing order.
    pub fn record_batch_pending_filing(
        &mut self,
        batch_id: &str,
        testing: bool,
        dry_run: &DryRun,
    ) -> Result<Vec<String>, QueueError> {
        if !self.state_allowed(dry_run, &format!("record batch pending filing {batch_id}")) {
            return Ok(Vec::new());
        }
        let batch = self
            .batch(batch_id)
            .cloned()
            .ok_or_else(|| QueueError(format!("no batch {batch_id}")))?;
        let filed = self.batch_filing_members(&batch).ok_or_else(|| {
            QueueError(format!(
                "batch {batch_id} is not fully proven; no batch filing"
            ))
        })?;
        let branch_project = batch
            .branch_project
            .clone()
            .ok_or_else(|| QueueError(format!("batch {batch_id} has no branch subproject")))?;
        let mut source_packages = Vec::new();
        let mut member_trees: Vec<(String, String)> = Vec::new();
        let mut identity = StampIdentity::default();
        let mut graders: Vec<String> = Vec::new();
        let mut nits: Vec<crate::worker::OcrFinding> = Vec::new();
        let mut member_testing = false;
        for member in &filed {
            let member_filing = batch
                .member_filings
                .iter()
                .find(|f| &f.package == member)
                .expect("proven member carries a filing");
            let entry = self
                .entries
                .iter()
                .find(|e| &e.package == member && e.batch_id.as_deref() == Some(batch_id))
                .ok_or_else(|| QueueError(format!("batch member {member} has no entry")))?;
            let verdict = entry.ocr_verdict.as_ref().ok_or_else(|| {
                QueueError(format!("batch member {member} carries no OCR verdict"))
            })?;
            if verdict.kind() != OcrVerdictKind::Go || verdict.tree() != member_filing.filing.tree {
                return Err(QueueError(format!(
                    "batch member {member} verdict is not a GO on its filing tree"
                )));
            }
            nits.extend(verdict.findings().iter().cloned());
            member_testing = member_testing || entry.testing;
            if entry
                .gate_stamp
                .as_ref()
                .is_none_or(|stamp| stamp.tree != member_filing.filing.tree)
            {
                return Err(QueueError(format!(
                    "batch member {member} gate stamp does not prove its filing tree"
                )));
            }
            let source_package = member_filing.filing.source_packages[0].clone();
            for (package, rev) in &member_filing.filing.identity.source_revs {
                if identity
                    .source_revs
                    .insert(package.clone(), rev.clone())
                    .is_some()
                {
                    return Err(QueueError(format!(
                        "batch member filings pin {package} twice"
                    )));
                }
            }
            if !identity.source_revs.contains_key(&source_package) {
                return Err(QueueError(format!(
                    "batch member {member} filing carries no pin for {source_package}"
                )));
            }
            graders.push(format!("{member}:{}", verdict.grader()));
            source_packages.push(source_package);
            member_trees.push((member.clone(), member_filing.filing.tree.clone()));
        }
        let stamp = crate::batch::batch_stamp(&member_trees);
        let grader = format!("batch:{}", graders.join(","));
        let combined = if nits.is_empty() {
            OcrVerdict::go(stamp.clone(), grader, None, now_iso())
        } else {
            OcrVerdict::go_with_nits(stamp.clone(), grader, None, now_iso(), nits)
        }
        .map_err(QueueError)?;
        let filing = PendingFiling {
            kind: "submit".to_string(),
            source_project: branch_project,
            source_packages,
            target_project: batch.devel_project.clone(),
            target_releaseproject: None,
            description: crate::batch::batch_description(&batch, &filed),
            changes_entry: format!(
                "Coordinated release {} {} -> {}: {} packages update together.",
                batch.devel_project,
                batch.factory_version,
                batch.upstream_version,
                filed.len()
            ),
            cves: Vec::new(),
            tree: stamp.clone(),
            identity,
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        };
        let batch = self.batch_mut(batch_id).expect("batch checked above");
        let mut residue: Vec<String> = filed.clone();
        residue.extend(filing.source_packages.iter().cloned());
        batch.note_branch_residue(residue.iter().map(String::as_str));
        batch.batch_stamp = Some(stamp);
        batch.ocr_verdict = Some(combined);
        batch.pending_filing = Some(filing);
        batch.testing = testing || member_testing;
        batch.status = "pending".to_string();
        batch.lock = None;
        batch.handoff = None;
        batch.escalation_reason = None;
        batch.escalated_at = None;
        batch.blocking_member = None;
        batch.updated_at = now_iso();
        Ok(filed)
    }

    /// Escalate the whole batch (hold-all): the reason names
    /// the release, the member count and the blocking member;
    /// members stay stamped and held, their own state
    /// untouched.
    pub fn escalate_batch(
        &mut self,
        batch_id: &str,
        cause: &str,
        blocking: Option<&str>,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("escalate batch {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            if batch.escalated_at.is_none() {
                batch.escalated_at = Some(now_iso());
            }
            batch.escalation_reason = Some(batch.escalation_line(cause, blocking));
            batch.blocking_member = blocking.map(str::to_string);
            if handoff.is_some() {
                batch.handoff = handoff;
            }
            batch.status = "escalated".to_string();
            batch.lock = None;
            batch.updated_at = now_iso();
        }
    }

    /// Split one member out of the batch (the safe-split leg):
    /// its stamp clears and it returns to solo handling; the
    /// rest keep the batch identity and their proofs. A batch
    /// left below two members dissolves: the last member's
    /// stamp clears too and the record drops. Returns true
    /// when the batch dissolved.
    pub fn split_batch_member(&mut self, batch_id: &str, package: &str, dry_run: &DryRun) -> bool {
        if !self.state_allowed(dry_run, &format!("split batch member {package}")) {
            return false;
        }
        let Some(batch) = self.batch_mut(batch_id) else {
            return false;
        };
        // The split-out (or landed) member may stand
        // branched in the shared subproject under its
        // Factory or renamed devel name: both stay in the
        // residue, or its branch package reads foreign at
        // the rest of the batch's filing and refuses it.
        let mut residue = vec![package.to_string()];
        for filing in batch.member_filings.iter().filter(|f| f.package == package) {
            residue.extend(filing.filing.source_packages.iter().cloned());
        }
        batch.note_branch_residue(residue.iter().map(String::as_str));
        batch.members.retain(|m| m != package);
        batch.member_filings.retain(|f| f.package != package);
        batch.member_outcomes.retain(|o| o.package != package);
        batch.pending_filing = None;
        batch.batch_stamp = None;
        batch.ocr_verdict = None;
        batch.testing_approved_stamp = None;
        batch.nits_waived_stamp = None;
        batch.partial_approved = false;
        if batch.blocking_member.as_deref() == Some(package) {
            batch.blocking_member = None;
        }
        batch.updated_at = now_iso();
        let dissolved = batch.members.len() < 2;
        let remaining: Vec<String> = batch.members.clone();
        if dissolved {
            self.batches.retain(|b| b.id != batch_id);
        }
        for entry in self.entries.iter_mut() {
            if entry.batch_id.as_deref() == Some(batch_id)
                && (entry.package == package || dissolved)
            {
                entry.batch_id = None;
                entry.updated_at = now_iso();
            }
        }
        let _ = remaining;
        dissolved
    }

    /// Record a human batch decision. `hold` keeps the
    /// escalation; `retry` clears it and re-drives the
    /// unproven members (proven proofs stand); `file-partial`
    /// approves filing the proven subset — human decide only,
    /// never automatic; `approve-testing` approves the
    /// standing batch stamp in testing mode; `waive-nits`
    /// waives the GO-with-nits findings on the standing
    /// stamp. Unknown decisions refuse.
    ///
    /// `hold` and `retry` supersede a standing partial
    /// approval: hold stops the release, retry re-drives it
    /// whole (the fix round), and neither may leave the
    /// dispatcher filing the proven subset past the member
    /// the human just sent back. `waive-nits` and
    /// `approve-testing` are stamp-bound approvals of the
    /// standing filing — subset or whole, whichever stamp
    /// stands — so they leave the partial scope approval
    /// they were decided beside; a tree move re-stamps and
    /// both approvals go inert by their binding. Every
    /// recorded decision bumps `decision_seq`, the disk-merge
    /// adoption key for a repeat decision by one decider.
    pub fn record_batch_decision(
        &mut self,
        batch_id: &str,
        decision: &str,
        decided_by: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record batch decision {batch_id}")) {
            return Ok(());
        }
        // A retry of a nits-held batch is the fix round: the
        // nits members' proofs clear so only they re-run.
        let nits_members: Vec<String> = if decision == "retry" || decision == "fix" {
            self.batch(batch_id)
                .map(|batch| {
                    batch
                        .members
                        .iter()
                        .filter(|member| {
                            self.entries.iter().any(|e| {
                                &e.package == *member
                                    && e.batch_id.as_deref() == Some(batch_id)
                                    && e.ocr_verdict
                                        .as_ref()
                                        .is_some_and(|v| !v.findings().is_empty())
                            })
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if !nits_members.is_empty()
            && self
                .batch(batch_id)
                .is_some_and(|b| b.status == "escalated")
        {
            for member in &nits_members {
                self.clear_batch_member_proof(batch_id, member, dry_run);
            }
        }
        let batch = self
            .batch_mut(batch_id)
            .ok_or_else(|| QueueError(format!("no batch {batch_id}")))?;
        match decision {
            "hold" => {
                if batch.status != "escalated" {
                    return Err(QueueError(format!(
                        "batch {batch_id} is not escalated; nothing to hold"
                    )));
                }
                batch.partial_approved = false;
            }
            "retry" | "fix" => {
                if batch.status != "escalated" {
                    return Err(QueueError(format!(
                        "batch {batch_id} is not escalated; nothing to retry"
                    )));
                }
                batch.status = "pending".to_string();
                batch.escalation_reason = None;
                batch.escalated_at = None;
                batch.blocking_member = None;
                batch.handoff = None;
                // The fix round re-drives the whole batch:
                // a partial approval from before the
                // re-escalation must not file the proven
                // subset past the cleared member.
                batch.partial_approved = false;
                // A human retry resets the failure budget:
                // the spent budget is what escalated it.
                batch.attempts = 0;
            }
            "file-partial" => {
                if batch.status != "escalated" {
                    return Err(QueueError(format!(
                        "batch {batch_id} is not escalated; partial filing is a decision on a held batch"
                    )));
                }
                if batch.member_filings.len() < 2 {
                    return Err(QueueError(format!(
                        "batch {batch_id} has fewer than two proven members; a partial filing needs a multi-action subset"
                    )));
                }
                batch.partial_approved = true;
                batch.status = "pending".to_string();
                batch.escalation_reason = None;
                batch.escalated_at = None;
                batch.blocking_member = None;
                batch.handoff = None;
            }
            "waive-nits" => {
                if batch.status != "escalated" {
                    return Err(QueueError(format!(
                        "batch {batch_id} is not escalated; no nits hold to waive"
                    )));
                }
                let stamp = batch.batch_stamp.clone().ok_or_else(|| {
                    QueueError(format!(
                        "batch {batch_id} carries no batch stamp to waive nits on"
                    ))
                })?;
                if batch
                    .ocr_verdict
                    .as_ref()
                    .is_none_or(|v| v.findings().is_empty())
                {
                    return Err(QueueError(format!(
                        "batch {batch_id} carries no GO-with-nits findings to waive"
                    )));
                }
                batch.nits_waived_stamp = Some(stamp);
                batch.status = "pending".to_string();
                batch.escalation_reason = None;
                batch.escalated_at = None;
                batch.blocking_member = None;
                batch.handoff = None;
            }
            "approve-testing" => {
                let stamp = batch.batch_stamp.clone().ok_or_else(|| {
                    QueueError(format!(
                        "batch {batch_id} carries no batch stamp to approve"
                    ))
                })?;
                batch.testing_approved_stamp = Some(stamp);
            }
            other => {
                return Err(QueueError(format!(
                    "unknown batch decision {other}: hold, retry, file-partial, approve-testing or waive-nits"
                )));
            }
        }
        batch.decision = Some(decision.to_string());
        batch.decided_by = Some(decided_by.to_string());
        batch.decision_seq = batch.decision_seq.saturating_add(1);
        batch.updated_at = now_iso();
        Ok(())
    }

    /// Store the batch handoff record (the transient-retry
    /// context) without escalating the batch.
    pub fn set_batch_handoff(
        &mut self,
        batch_id: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("set batch handoff {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.handoff = handoff;
            batch.updated_at = now_iso();
        }
    }

    /// Mirror the running member spawn on the batch record:
    /// the member entry carries the spawn collect reads, the
    /// batch carries the same record so the batch state names
    /// its live member run.
    pub fn set_batch_spawn(
        &mut self,
        batch_id: &str,
        spawn: Option<SpawnRecord>,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("set batch spawn {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.spawn_record = spawn;
            batch.updated_at = now_iso();
        }
    }

    /// Mark or clear the batch testing hold.
    pub fn set_batch_testing(&mut self, batch_id: &str, testing: bool, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("set batch testing {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.testing = testing;
            batch.updated_at = now_iso();
        }
    }

    /// Replace the batch pending filing (the submitter's
    /// retry backoff and validator-refusal streak ride it,
    /// like a solo filing).
    pub fn record_batch_filing_retry(
        &mut self,
        batch_id: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(dry_run, &format!("record batch filing retry {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.pending_filing = Some(filing);
            batch.updated_at = now_iso();
        }
    }

    /// Drop the batch pending filing, stamp and combined
    /// verdict (a member proof cleared or the filing proved
    /// stale): member filings stand, dispatch rebuilds.
    pub fn clear_batch_pending_filing(&mut self, batch_id: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("clear batch pending filing {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            if let Some(filing) = &batch.pending_filing {
                let sources = filing.source_packages.clone();
                batch.note_branch_residue(sources.iter().map(String::as_str));
            }
            batch.pending_filing = None;
            batch.batch_stamp = None;
            batch.ocr_verdict = None;
            batch.testing_approved_stamp = None;
            batch.nits_waived_stamp = None;
            batch.updated_at = now_iso();
        }
    }

    /// Reserve the batch's one daily-SR-cap slot, keyed by the
    /// batch identity so it can never collide with a member
    /// reservation. False when the cap is spent.
    pub fn reserve_sr_slot_batch(&mut self, cap: Option<u32>, batch_id: &str) -> bool {
        let Some(cap) = cap else {
            return true;
        };
        if self.no_sr_slot_left(Some(cap)) {
            return false;
        }
        let target = self
            .batch(batch_id)
            .map(|batch| batch.target.clone())
            .unwrap_or_default();
        *self
            .reserved_sr_slots
            .entry((target, format!("batch:{batch_id}"), String::new()))
            .or_default() += 1;
        true
    }

    /// Free the batch's reserved SR slot (the submitter
    /// returns it before deciding, like a solo filing).
    pub fn release_sr_slot_batch(&mut self, batch_id: &str) {
        let target = self
            .batch(batch_id)
            .map(|batch| batch.target.clone())
            .unwrap_or_default();
        self.release_sr_slot_for(&target, &format!("batch:{batch_id}"), "");
    }

    /// Record the batch action intent before the filing POST:
    /// one intent on the batch, none on the members. First
    /// wins, like the entry intent.
    pub fn set_batch_action_intent(&mut self, batch_id: &str, intent: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("set batch action intent {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id)
            && batch.action_intent.is_none()
        {
            batch.action_intent = Some(intent.to_string());
            batch.updated_at = now_iso();
        }
    }

    /// Clear the batch action intent after a proven refusal or
    /// a reconciled filing.
    pub fn clear_batch_action_intent(&mut self, batch_id: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("clear batch action intent {batch_id}")) {
            return;
        }
        if let Some(batch) = self.batch_mut(batch_id) {
            batch.action_intent = None;
            batch.updated_at = now_iso();
        }
    }

    /// Mirror a filed batch SR onto the batch and every filed
    /// member in one in-memory mutation (the caller saves
    /// once, immediately): the same SR id and filed_at on
    /// every member, filed evidence and the submission
    /// baseline through the solo `mark_filed_for` leg. The
    /// daily cap deduplicates the shared SR id, so the batch
    /// spends exactly one slot.
    pub fn mark_batch_filed(
        &mut self,
        batch_id: &str,
        sr_id: &str,
        obs_instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record filed batch SR {sr_id}")) {
            return Ok(());
        }
        let batch = self
            .batch(batch_id)
            .cloned()
            .ok_or_else(|| QueueError(format!("no batch {batch_id}")))?;
        let filed: Vec<(String, String)> = batch
            .member_filings
            .iter()
            .filter(|f| {
                batch.pending_filing.as_ref().is_some_and(|filing| {
                    filing
                        .source_packages
                        .contains(&f.filing.source_packages[0])
                })
            })
            .map(|f| (f.package.clone(), f.filing.source_packages[0].clone()))
            .collect();
        let filed_packages: Vec<String> =
            filed.iter().map(|(package, _)| package.clone()).collect();
        let unfiled: Vec<String> = batch
            .members
            .iter()
            .filter(|m| !filed_packages.contains(m))
            .cloned()
            .collect();
        let filed_at = now_iso();
        for (package, source_package) in &filed {
            self.mark_filed_for_target(
                &batch.target,
                package,
                "",
                sr_id,
                obs_instance,
                source_package,
                dry_run,
            )?;
            if let Some(entry) = self
                .entries
                .iter_mut()
                .find(|e| &e.package == package && e.batch_id.as_deref() == Some(batch_id))
            {
                entry.filed_at = Some(filed_at.clone());
            }
        }
        // Unfiled members (a partial filing's blocker and
        // any other held member) leave the done batch:
        // stamped into it they would be held from solo
        // dispatch forever. They escalate solo with the
        // batch context; the batch record keeps only the
        // filed members.
        for package in &unfiled {
            if let Some(entry) = self
                .entries
                .iter_mut()
                .find(|e| &e.package == package && e.batch_id.as_deref() == Some(batch_id))
            {
                entry.batch_id = None;
                entry.updated_at = now_iso();
            }
            let reason = format!(
                "split out of coordinated release {} filed as SR {sr_id} without it; needs solo handling",
                batch.release_key()
            );
            let handoff = if batch.blocking_member.as_deref() == Some(package.as_str()) {
                batch.handoff.clone()
            } else {
                None
            };
            self.escalate_with_handoff_for_target(
                &batch.target,
                package,
                "",
                &reason,
                handoff,
                dry_run,
            )?;
        }
        let batch = self.batch_mut(batch_id).expect("batch checked above");
        // Filed sources and the unfiled members' names stay
        // in the residue: the done record still names every
        // package the batch branched into the subproject.
        let mut residue: Vec<String> = unfiled.clone();
        residue.extend(filed.iter().map(|(package, _)| package.clone()));
        residue.extend(filed.iter().map(|(_, source)| source.clone()));
        batch.note_branch_residue(residue.iter().map(String::as_str));
        batch.members = filed_packages;
        batch
            .member_filings
            .retain(|f| batch.members.contains(&f.package));
        batch.sr_id = Some(sr_id.to_string());
        batch.filed_at = Some(filed_at);
        batch.status = "done".to_string();
        batch.pending_filing = None;
        batch.action_intent = None;
        batch.lock = None;
        batch.handoff = None;
        batch.escalation_reason = None;
        batch.escalated_at = None;
        batch.blocking_member = None;
        batch.testing = false;
        batch.updated_at = now_iso();
        Ok(())
    }

    /// The prioritized pending list, rotated to start after the
    /// scan cursor: a persistent gated/waiting/lock-skipped prefix
    /// would otherwise occupy the scan bound every run and starve
    /// the tail forever, so the scan resumes where the last one
    /// stopped and wraps around. A cursor naming a package no
    /// longer in the list starts from the beginning. Urgent
    /// entries (an effective priority above Routine) never
    /// rotate: the rotation only re-orders the Routine tail, so
    /// a Hotfix entry the cursor already passed stays ahead of
    /// Routine work instead of wrapping behind it. The urgent
    /// prefix per scan is capped at `urgent_cap`: urgent entries
    /// past the cap go behind the rotated Routine tail, so a
    /// persistent urgent skip prefix cannot occupy the whole scan
    /// bound and starve Routine work. A zero `urgent_cap` counts
    /// as 1: otherwise every urgent entry would trail Routine,
    /// inverting urgency. Entries past the cap trail the whole
    /// Routine tail, so with a long Routine list they sit outside
    /// the dispatcher's scan bound (twice the batch size) until
    /// the head drains out of pending and promotes them; with a
    /// short Routine list they fill the leftover bound slots
    /// instead of being dropped.
    /// `pending_prioritized()` itself is unrotated.
    pub fn pending_prioritized_rotated(
        &self,
        config: &crate::config::Config,
        now: u64,
        urgent_cap: usize,
    ) -> Vec<&QueueEntry> {
        self.pending_in_scope(config, now, urgent_cap, None)
    }

    #[cfg(test)]
    pub(crate) fn entry_scope(&self, entry: &QueueEntry) -> EntryScope<'_> {
        self.entry_scope_indexed(entry, None)
    }

    /// `entry_scope` reading the record through a prepared
    /// review index when the caller scans entries in a loop.
    pub(crate) fn entry_scope_indexed(
        &self,
        entry: &QueueEntry,
        reviews: Option<&ReviewIndex>,
    ) -> EntryScope<'_> {
        if entry.kind == UpdateKind::Hotfix {
            let record = match reviews {
                Some(reviews) => reviews.get(self, &entry.instance, &entry.source),
                None => self.find_review(&entry.instance, &entry.source),
            };
            // Legacy fixes remain review work even if their review disappeared.
            if entry.fix_work_origin.is_some()
                || record.is_some()
                || ForgeKind::Obs.strip_handle_prefix(&entry.source).is_some()
                || ForgeKind::Gitea
                    .strip_handle_prefix(&entry.source)
                    .is_some()
                || ForgeKind::GitHub
                    .strip_handle_prefix(&entry.source)
                    .is_some()
                || ForgeKind::GitLab
                    .strip_handle_prefix(&entry.source)
                    .is_some()
            {
                return record
                    .and_then(|r| {
                        r.routed_fix_target(entry)
                            .map(|target| EntryScope::Repository(target, r))
                    })
                    .unwrap_or(EntryScope::StaleFix);
            }
        }
        EntryScope::Package
    }

    #[cfg(test)]
    pub(crate) fn watches_entry(
        &self,
        config: &crate::config::Config,
        entry: &QueueEntry,
        membership: Option<&BTreeSet<String>>,
    ) -> bool {
        self.watches_entry_with_gateway(config, entry, membership, None)
    }

    #[cfg(test)]
    pub(crate) fn watches_entry_with_gateway(
        &self,
        config: &crate::config::Config,
        entry: &QueueEntry,
        membership: Option<&BTreeSet<String>>,
        gateway: Option<&dyn crate::obs_gateway::ObsGateway>,
    ) -> bool {
        PreparedEntryScope::new(config).watches(self, entry, membership, gateway)
    }

    pub(crate) fn legacy_fix_review_mut(
        &mut self,
        instance: &str,
        source: &str,
    ) -> Option<&mut ReviewRecord> {
        if !instance.is_empty() {
            return self.find_review_mut(instance, source);
        }
        // Unlabelled work predates instance stamps. Never release a colliding grade.
        let identity = identity_reference(source);
        let mut matches = self
            .reviews
            .iter()
            .enumerate()
            .filter(|(_, r)| identity_reference(&r.reference) == identity);
        let (position, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        self.bump_reviews_shape();
        self.reviews.get_mut(position)
    }

    pub(crate) fn escalate_stale_fixes(&mut self, dry_run: &DryRun) -> Result<usize, QueueError> {
        let reviews = ReviewIndex::prepare(self);
        let stale: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.status == "pending"
                    && entry.lock.is_none()
                    && entry.spawn_record.is_none()
                    && matches!(
                        self.entry_scope_indexed(entry, Some(&reviews)),
                        EntryScope::StaleFix
                    )
            })
            .map(|entry| {
                (
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                    entry
                        .fix_work_origin
                        .is_none()
                        .then(|| entry.source.clone()),
                    entry.action_intent.clone(),
                )
            })
            .collect();
        for (target, package, instance, legacy, intent) in &stale {
            let reason =
                "Hotfix review provenance missing or stale; recheck the review before retrying";
            if let Some(intent) = intent {
                // Escalation retains the intent and names it. Keep the routed grade:
                // the action may have landed.
                self.escalate_for_target(
                    target,
                    package,
                    instance,
                    &format!("{reason}; unreconciled action intent: {intent}"),
                    dry_run,
                )?;
                continue;
            }
            self.escalate_for_target(target, package, instance, reason, dry_run)?;
            if self.namespace_matches(dry_run)
                && let Some(record) = legacy
                    .as_ref()
                    .and_then(|source| self.legacy_fix_review_mut(instance, source))
                && record.routed_grade_target(package).is_some()
            {
                record.fix_work_routed_key = None;
            }
        }
        Ok(stale.len())
    }
}
