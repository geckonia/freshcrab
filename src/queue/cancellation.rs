use super::*;

#[cfg(test)]
thread_local! {
    pub(super) static RACE_RUN_SAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_RUN_SAVE: std::cell::Cell<Option<CancelPhase>> = const { std::cell::Cell::new(None) };
}

// Active -> Requested -> Uncertain (keep collecting) | Completed (normal
// routing) | Cancelled (parked until explicit Retry) -> Retried (pending).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelPhase {
    Requested,
    Uncertain,
    NeedsReview,
    Escalated,
    Completed,
    Failed,
    Cancelled,
    Retried,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancellation {
    pub run_id: String,
    pub generation: u64,
    pub phase: CancelPhase,
    pub requested_at: u64,
    pub reconciled_at: Option<u64>,
    pub updated_at: u64,
    #[serde(default)]
    pub(crate) kill: KillProgress,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum KillProgress {
    #[default]
    Unsent,
    Attempting,
    Accepted,
    ForceAttempting,
    ForceAccepted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunAction {
    Cancel,
    Retry(u32),
}

impl QueueEntry {
    fn answered_handoff(&self) -> bool {
        self.handoff.as_ref().is_some_and(|handoff| {
            handoff.step != OCR_REVIEW_STEP
                && self.handoff_decision.as_ref().is_some_and(|answer| {
                    answer.fingerprint == truncate_handoff_text(&handoff.fingerprint)
                        && !answer.decision.trim().is_empty()
                })
        })
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.status == "cancelled"
            || self
                .cancellation
                .as_ref()
                .is_some_and(|c| c.phase == CancelPhase::Cancelled)
    }

    // Reconciliation can finish before routing: a cap stop retains the original spawn.
    pub(crate) fn needs_cancel_collection(&self) -> bool {
        let (Some(c), Some(spawn)) = (&self.cancellation, &self.spawn_record) else {
            return false;
        };
        matches!(self.status.as_str(), "pending" | "in_progress")
            && c.run_id == spawn.run_id
            && c.generation == self.run_generation
            && (self.cancelling()
                || (c.reconciled_at.is_some()
                    && matches!(
                        c.phase,
                        CancelPhase::Completed | CancelPhase::Failed | CancelPhase::Escalated
                    )))
    }

    pub(crate) fn cancelling(&self) -> bool {
        self.cancellation.as_ref().is_some_and(|c| {
            matches!(
                c.phase,
                CancelPhase::Requested | CancelPhase::Uncertain | CancelPhase::NeedsReview
            )
        })
    }

    pub(crate) fn run_request(&self, action: RunAction) -> Option<RunRequest> {
        if self.sr_id.is_some()
            || self.filed_at.is_some()
            || self.action_intent.is_some()
            || self.pending_filing.is_some()
            || self.testing
            || self.escalation_reason.is_some()
        {
            return None;
        }
        let run_id = match action {
            RunAction::Cancel if self.status == "in_progress" && self.lock.is_some() => {
                let spawn = self.spawn_record.as_ref()?;
                if self.cancellation.as_ref().is_some_and(|c| {
                    !self.cancelling()
                        || c.run_id != spawn.run_id
                        || c.generation != self.run_generation
                }) {
                    return None;
                }
                // Cancellation stops exactly one identity: the
                // handover file, or the recorded container id.
                // The shared resolution of the union pair must
                // be that one identity whole — a mixed pair
                // (handover spawn with container identity in
                // its matching intent, opencode spawn with a
                // handover path, an extra recorded target, or
                // a differing name/id the union could not prove
                // is the standing container) would clear the
                // record with the other identity possibly
                // live, so it refuses and reclaim/the guard
                // resolve the union.
                let union = self.union_spawn_record()?;
                let cancellable = match union.identity_resolution() {
                    IdentityResolution::Handover(path) => {
                        spawn.backend.is_handover() && union.handover_path.as_deref() == Some(path)
                    }
                    IdentityResolution::Container(_) => {
                        spawn.backend == AgentBackend::Opencode
                            && union
                                .container_id
                                .as_deref()
                                .is_some_and(|id| !id.is_empty())
                    }
                    IdentityResolution::Mixed | IdentityResolution::None => false,
                };
                if !cancellable {
                    return None;
                }
                &spawn.run_id
            }
            RunAction::Retry(max_respawns)
                if self.status == "cancelled"
                    && self.declined_filing.as_ref().is_none_or(|d| {
                        compare_evr(&d.upstream_version, &self.upstream_version) != Ordering::Equal
                    })
                    && self.lock.is_none()
                    && self.spawn_record.is_none()
                    && self
                        .handoff
                        .as_ref()
                        .is_none_or(|h| h.can_respawn(max_respawns) || self.answered_handoff())
                    && self
                        .wait
                        .as_ref()
                        .is_none_or(|wait| wait.next_check_at <= now_unix()) =>
            {
                let c = self.cancellation.as_ref()?;
                if c.phase != CancelPhase::Cancelled
                    || c.reconciled_at.is_none()
                    || c.generation != self.run_generation
                {
                    return None;
                }
                &c.run_id
            }
            _ => return None,
        };
        if run_id.trim().is_empty() {
            return None;
        }
        Some(RunRequest {
            instance: self.instance.clone(),
            package: self.package.clone(),
            expected_run_id: run_id.clone(),
            expected_generation: self.run_generation,
        })
    }
}

impl Queue {
    pub(crate) fn confirm_run_sync(&mut self) -> Result<(), QueueError> {
        if self.run_sync_pending {
            if !crate::atomic::sync_parent(Path::new(&self.path)) {
                return Err(QueueError("run checkpoint directory sync failed".into()));
            }
            self.run_sync_pending = false;
        }
        Ok(())
    }

    fn save_run_checkpoint(
        &mut self,
        dry: &DryRun,
        rollback: impl FnOnce(&mut Self),
    ) -> Result<bool, QueueError> {
        use crate::atomic::GuardedWrite;
        match self.save_guarded(dry) {
            Ok(GuardedWrite::Durable) => {
                self.run_sync_pending = false;
                Ok(true)
            }
            Ok(GuardedWrite::Renamed) => {
                // The new bytes are visible; rolling them back would diverge from disk.
                self.run_sync_pending = true;
                Err(QueueError(
                    "run checkpoint renamed but directory sync failed".into(),
                ))
            }
            other => {
                rollback(self);
                other.map(|_| false)
            }
        }
    }

    /// Test hook: the next run-action save loses its CAS to a
    /// writer landing mid-attempt (see `RACE_RUN_SAVE`).
    #[cfg(test)]
    pub(crate) fn race_next_run_save() {
        RACE_RUN_SAVE.set(true);
    }

    #[cfg(test)]
    pub(crate) fn with_failed_run_save<T>(
        path: &Path,
        expected: CancelPhase,
        action: impl FnOnce() -> T,
    ) -> T {
        FAIL_RUN_SAVE.set(Some(expected));
        let result = action();
        assert!(
            FAIL_RUN_SAVE.take().is_none(),
            "mutation never reached the guarded save"
        );
        fs::remove_dir(path).unwrap();
        fs::rename(path.with_extension("backup"), path).unwrap();
        result
    }

    pub(crate) fn retry_watched(&self, config: &crate::config::Config, package: &str) -> bool {
        self.retry_watched_prepared(
            &config.prepare_scope(crate::sources::ForgeKind::Obs),
            config,
            package,
        )
    }

    /// `retry_watched` on a prepared OBS scope: the dispatch
    /// scan asks per entry, never re-scanning the configured
    /// lists.
    pub(crate) fn retry_watched_prepared(
        &self,
        scope: &crate::config::PreparedWatchScope,
        config: &crate::config::Config,
        package: &str,
    ) -> bool {
        scope.watched(package)
            && (config.watch_all_packages
                || !config.packages.is_empty()
                || self.retry_scope.contains(package))
    }

    pub(super) fn retry_filing_blocked(&self, entry: &QueueEntry) -> bool {
        self.retry_filing_blocked_by(entry, |pred| {
            self.entries
                .iter()
                .any(|other| other.package == entry.package && pred(other))
        })
    }

    /// `retry_filing_blocked` on a prepared by-package entry
    /// index: the dispatch scan asks per retried-cancellation
    /// entry, never re-scanning every entry per entry.
    pub(super) fn retry_filing_blocked_indexed(
        &self,
        entry: &QueueEntry,
        entries: &EntryIndex,
    ) -> bool {
        self.retry_filing_blocked_by(entry, |pred| {
            entries.any_for_package(self, &entry.package, pred)
        })
    }

    fn retry_filing_blocked_by(
        &self,
        entry: &QueueEntry,
        any_for_package: impl FnOnce(&dyn Fn(&QueueEntry) -> bool) -> bool,
    ) -> bool {
        entry.filed_filing.as_ref().is_some_and(|f| {
            self.submission_baseline()
                .is_some_and(|b| b.filing_unresolved(&f.instance, &f.sr_id))
        }) || any_for_package(&|other: &QueueEntry| {
            other.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                && other.declined_filing.as_ref().is_some_and(|d| {
                    compare_evr(&d.upstream_version, &entry.upstream_version) == Ordering::Equal
                })
        })
    }

    pub(crate) fn retry_eligible(&self, action: RunAction, body: &RunRequest) -> bool {
        !self.in_flight_for(&body.package, &body.instance)
            && self
                .find_for(&body.package, &body.instance)
                .is_some_and(|entry| {
                    !self.retry_filing_blocked(entry)
                        && entry.run_request(action).as_ref() == Some(body)
                })
    }

    #[cfg(test)]
    pub(crate) fn request_run_action(
        &mut self,
        action: RunAction,
        body: &RunRequest,
        dry: &DryRun,
    ) -> Result<bool, QueueError> {
        Ok(self.request_run_action_rows(action, body, dry)?.is_some())
    }

    /// `request_run_action` returning the rows before and
    /// after the act, captured after the disk merge inside
    /// the CAS: the diff is the act's own change only, never
    /// fields a concurrent writer landed between the caller's
    /// load and the CAS, so the snapshot overlay built from
    /// it cannot overwrite cycle progress with writer fields.
    pub(crate) fn request_run_action_rows(
        &mut self,
        action: RunAction,
        body: &RunRequest,
        dry: &DryRun,
    ) -> Result<Option<(DiskRows, DiskRows)>, QueueError> {
        // Cancellation is a live external action on the live
        // store only: dry previews nothing here, and a live
        // call on the shadow store moves no preview phase.
        if !dry.live() || self.shadow {
            return Ok(None);
        }
        // A rejected click can still adopt a CLI replacement. Advance the
        // merge baseline from the same bytes as the CAS, never dirty memory.
        let mut disk = Self::open_read(&self.path)?;
        if disk.loaded_hash.is_none() {
            return Ok(None);
        }
        let rollback = self.decision_rollback();
        let checks = self.update_checks.clone();
        let cleanups = self.pending_target_cleanups.len();
        let parked = self.merged_away_runs.clone();
        let dirty = self.comparisons_dirty;
        let mut published = false;
        let result = self.apply_run_action(&mut disk, action, body, dry, &mut published);
        // A visible rename is authoritative even when its directory sync failed.
        if !published {
            rollback(self);
            self.update_checks = checks;
            self.pending_target_cleanups.truncate(cleanups);
            self.merged_away_runs = parked;
            self.comparisons_dirty = dirty;
        }
        result
    }

    fn apply_run_action(
        &mut self,
        disk: &mut Self,
        action: RunAction,
        body: &RunRequest,
        dry: &DryRun,
        published: &mut bool,
    ) -> Result<Option<(DiskRows, DiskRows)>, QueueError> {
        self.merge_loaded_state(disk, true, true)?;
        // The overlay base: rows as the merge left them, so
        // the before/after diff is the act alone.
        let before = DiskRows::of(self);
        if matches!(action, RunAction::Retry(_))
            && (!disk.retry_eligible(action, body) || !self.retry_eligible(action, body))
        {
            return Ok(None);
        }
        let mut matches = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.matches_identity(&body.package, &body.instance));
        let Some((at, matched)) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Ok(None);
        }
        let target = matched.target.clone();
        let Some(persisted) =
            disk.loaded_entries
                .get(&(target, body.package.clone(), body.instance.clone()))
        else {
            return Ok(None);
        };
        if persisted.run_request(action).as_ref() != Some(body) {
            return Ok(None);
        }
        let entry = &mut self.entries[at];
        if entry.spawn_record != persisted.spawn_record
            || entry.run_request(action).as_ref() != Some(body)
        {
            return Ok(None);
        }
        let now = now_unix();
        match action {
            RunAction::Cancel if entry.cancelling() && persisted.cancelling() => {
                let path = Path::new(&self.path);
                let _guard = crate::atomic::guard_lock(path).map_err(QueueError)?;
                let Some((bytes, mtime)) =
                    crate::atomic::read_guarded_bytes(path, None).map_err(QueueError)?
                else {
                    return Ok(None);
                };
                if Some(mtime) != disk.loaded_mtime
                    || Some(crate::atomic::hash_bytes(&bytes)) != disk.loaded_hash
                {
                    return Ok(None);
                }
                if !crate::atomic::sync_parent(path) {
                    return Err(QueueError("run checkpoint directory sync failed".into()));
                }
                self.run_sync_pending = false;
                self.loaded_mtime = disk.loaded_mtime;
                self.loaded_hash = disk.loaded_hash;
                self.loaded_entries = std::mem::take(&mut disk.loaded_entries);
                self.loaded_reviews = std::mem::take(&mut disk.loaded_reviews);
                self.loaded_pending_cleanups = std::mem::take(&mut disk.loaded_pending_cleanups);
                self.loaded_update_checks = std::mem::take(&mut disk.loaded_update_checks);
                *published = true;
                return Ok(Some((before, DiskRows::of(self))));
            }
            RunAction::Cancel if entry.cancelling() => {}
            RunAction::Cancel => {
                entry.cancellation = Some(Cancellation {
                    run_id: body.expected_run_id.clone(),
                    generation: entry.run_generation,
                    phase: CancelPhase::Requested,
                    requested_at: now,
                    reconciled_at: None,
                    updated_at: now,
                    kill: KillProgress::Unsent,
                });
                entry.updated_at = now.to_string();
            }
            RunAction::Retry(_) => {
                let c = entry.cancellation.as_mut().expect("checked terminal run");
                c.phase = CancelPhase::Retried;
                c.updated_at = now;
                entry.status = "pending".into();
                entry.updated_at = now.to_string();
                entry.gate_stamp = None;
                entry.ocr_verdict = None;
                entry.blocked_ocr = None;
                if !entry.answered_handoff() {
                    entry.handoff_decision = None;
                }
                entry.ocr_waiver_decision = None;
            }
        }
        #[cfg(test)]
        if let Some(expected) = FAIL_RUN_SAVE.take() {
            assert_eq!(entry.cancellation.as_ref().unwrap().phase, expected);
            let path = Path::new(&self.path);
            fs::rename(path, path.with_extension("backup")).unwrap();
            fs::create_dir(path).unwrap();
        }
        // A concurrent CLI save invalidates the whole precondition, not just the lock.
        #[cfg(test)]
        if RACE_RUN_SAVE.take() {
            let mut bytes = fs::read(&self.path).unwrap();
            bytes.push(b'\n');
            fs::write(&self.path, bytes).unwrap();
        }
        self.loaded_mtime = disk.loaded_mtime;
        self.loaded_hash = disk.loaded_hash;
        std::mem::swap(&mut self.loaded_entries, &mut disk.loaded_entries);
        *published = true;
        let after = DiskRows::of(self);
        match self.save_run_checkpoint(dry, |queue| {
            *published = false;
            std::mem::swap(&mut queue.loaded_entries, &mut disk.loaded_entries);
        })? {
            true => Ok(Some((before, after))),
            false => Ok(None),
        }
    }

    pub(crate) fn save_kill_progress(
        &mut self,
        item: &QueueEntry,
        progress: KillProgress,
        dry: &DryRun,
    ) -> Result<(), QueueError> {
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(&item.target, &item.package, &item.instance))
            .ok_or_else(|| Self::no_entry_error(&item.package, &item.instance))?;
        let entry = &mut self.entries[at];
        if !dry.live()
            || self.shadow
            || !entry.cancelling()
            || entry.spawn_record != item.spawn_record
            || entry.run_generation != item.run_generation
        {
            return Err(QueueError("stale cancellation".into()));
        }
        let c = entry.cancellation.as_mut().expect("pending cancellation");
        let previous = c.clone();
        c.kill = progress;
        c.updated_at = now_unix();
        let updated_at = std::mem::replace(&mut entry.updated_at, c.updated_at.to_string());
        if self.save_run_checkpoint(dry, |queue| {
            queue.entries[at].cancellation = Some(previous);
            queue.entries[at].updated_at = updated_at;
        })? {
            return Ok(());
        }
        Err(QueueError("queue changed during cancellation".into()))
    }

    pub(crate) fn reconcile_cancel(
        &mut self,
        item: &QueueEntry,
        phase: CancelPhase,
        now: u64,
        dry: &DryRun,
    ) -> Result<bool, QueueError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(&item.target, &item.package, &item.instance))
            .ok_or_else(|| Self::no_entry_error(&item.package, &item.instance))?;
        if !dry.live()
            || self.shadow
            || !entry.cancelling()
            || entry.spawn_record != item.spawn_record
        {
            return Err(QueueError("stale cancellation".into()));
        }
        if entry
            .cancellation
            .as_ref()
            .expect("pending cancellation")
            .phase
            == phase
        {
            return Ok(false);
        }
        // Quiesce before committing the terminal phase: a
        // broker mutation still executing past the bound
        // keeps the cancellation retryable (phase, spawn
        // and status standing) instead of committing
        // Cancelled and then erroring on the spawn clear,
        // which aborted the whole collect loop. The
        // pre-quiesce mirrors the resolved-intent clear:
        // only a busy broker abandons here, an idle one
        // stops at the clear funnel below.
        if phase == CancelPhase::Cancelled
            && let Some(spawn) = &item.spawn_record
            && crate::worker_broker::in_flight(&spawn.run_id)
            && !crate::worker_broker::abandon(&spawn.run_id)
        {
            // The exit is confirmed; egress cuts even though
            // the cancellation stays retryable for the
            // quiesce.
            crate::worker_egress::abandon(&spawn.run_id);
            eprintln!(
                "cancel: {}: broker operation for run {} still in flight; cancellation stays retryable",
                item.package, spawn.run_id
            );
            return Ok(false);
        }
        let previous = entry.cancellation.clone();
        let previous_updated_at = entry.updated_at.clone();
        let c = entry.cancellation.as_mut().expect("pending cancellation");
        c.phase = phase;
        c.updated_at = now;
        entry.updated_at = now.to_string();
        if !matches!(phase, CancelPhase::Uncertain | CancelPhase::NeedsReview) {
            c.reconciled_at = Some(now);
        }
        if phase == CancelPhase::Cancelled {
            crate::obs_build::finish(self, item, now, dry);
            match self.clear_spawn_deferrable(&item.target, &item.package, &item.instance, dry)? {
                SpawnClear::Cleared(_) => {}
                // An operation that started after the
                // pre-quiesce is still executing: roll the
                // terminal phase back so the cancellation
                // stays retryable and the collect loop
                // routes the remaining entries.
                SpawnClear::BrokerBusy(run_id) => {
                    eprintln!(
                        "cancel: {}: broker operation for run {run_id} still in flight; cancellation stays retryable",
                        item.package
                    );
                    if let Some(entry) = self.entries.iter_mut().find(|e| {
                        e.matches_identity_target(&item.target, &item.package, &item.instance)
                    }) {
                        entry.cancellation = previous;
                        entry.updated_at = previous_updated_at;
                    }
                    return Ok(false);
                }
            }
            self.finish_run(item, crate::outcomes::Run::Cancelled, dry);
            self.set_status_for_target(
                &item.target,
                &item.package,
                &item.instance,
                "cancelled",
                dry,
            )?;
        }
        Ok(true)
    }
}
