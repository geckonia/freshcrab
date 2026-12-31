use super::*;

impl Queue {
    /// Stamp the gate run on the entry for `package`/`instance`:
    /// the RPM sub-record is set by the gate run itself when its
    /// proven source-binaries scan passes (see record_gate_run);
    /// in dry-run records the would-do and mutates the shadow
    /// preview. Returns Stamped, Dropped (run RED), or
    /// LeftUntouched (unjudged, or no entry).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stamp_gate_run_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        files: BTreeMap<String, String>,
        run: &GateRun,
        review_sha256: &str,
        dry_run: &DryRun,
    ) -> GateRecord {
        if !self.state_allowed(dry_run, &format!("record gate run for {package}")) {
            return GateRecord::LeftUntouched;
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
        else {
            return GateRecord::LeftUntouched;
        };
        let record = record_gate_run(entry, files, run);
        if record == GateRecord::Stamped {
            let Some(stamp) = entry.gate_stamp.as_ref() else {
                return GateRecord::LeftUntouched;
            };
            let tree = stamp.tree.clone();
            // The build sub-record stamps proven only when the
            // run's build-summary leg is a daemon-proven Pass (the
            // daemon read OBS build state itself); a run whose
            // build leg rests on attestation stamps attested. The
            // review sub-record stamps proven only when the
            // adversarial leg is the daemon grader's bound Pass,
            // and its sha is that evidence digest; any other
            // review stamps attested on the caller's sha and
            // proves no live filing.
            let build_provenance = run
                .results
                .iter()
                .find(|result| result.check == crate::gates::GateCheck::BuildSummary)
                .filter(|result| result.outcome == crate::gates::CheckOutcome::Pass)
                .map_or(EvidenceProvenance::Attested, |result| result.provenance);
            entry.record_gate_build_stamped("obs", build_provenance);
            let adversarial = run.results.iter().find(|result| {
                result.check == crate::gates::GateCheck::AdversarialAudit
                    && result.outcome == crate::gates::CheckOutcome::Pass
            });
            let (review_sha, review_provenance) = match adversarial {
                Some(result)
                    if result.provenance == EvidenceProvenance::Proven
                        && result.evidence_digest.is_some() =>
                {
                    (
                        result.evidence_digest.clone().expect("checked"),
                        EvidenceProvenance::Proven,
                    )
                }
                _ => (review_sha256.to_string(), EvidenceProvenance::Attested),
            };
            entry.record_gate_review_stamped(&tree[..12], &review_sha, review_provenance);
        }
        record
    }

    /// The last cleanup run time (unix seconds), or None when no
    /// sweep has run since the store was created. The timer trigger
    /// reads it; a restart reads it back instead of re-running a
    /// sweep on the first cycle.
    pub fn cleanup_last_run(&self) -> Option<u64> {
        self.cleanup_last_run_unix
    }

    /// Record the last cleanup run time (unix seconds). The store
    /// persists it on the next save (the shadow store in dry-run).
    pub fn set_cleanup_last_run(&mut self, now: Option<u64>, dry_run: &DryRun) {
        // The standing value (a rollback restoring the timer
        // it already holds) mutates nothing: no plan line.
        if self.cleanup_last_run_unix == now {
            return;
        }
        if !self.state_allowed(dry_run, "record cleanup last run") {
            return;
        }
        self.cleanup_last_run_unix = now;
    }

    /// When a failed cleanup sweep may retry (unix seconds),
    /// or None when no failure is backing off. The
    /// timer/threshold triggers read it; a restart reads it
    /// back instead of re-running a failing sweep at once.
    pub fn cleanup_retry_after(&self) -> Option<u64> {
        self.cleanup_backoff.retry_after()
    }

    /// The cleanup failure backoff as one validated value:
    /// snapshot and rollback carry this, never the deadline
    /// and the count separately.
    pub fn cleanup_backoff(&self) -> CleanupBackoff {
        self.cleanup_backoff
    }

    /// Consecutive failed cleanup sweeps: the backoff growth
    /// input, reset by a successful sweep.
    pub fn cleanup_failure_count(&self) -> u32 {
        self.cleanup_backoff.failure_count()
    }

    /// Record the cleanup failure backoff state: one
    /// validated value, so a cleared deadline cannot keep a
    /// count and a deadline cannot carry a zero count. The
    /// store persists it on the next save (the shadow store
    /// in dry-run).
    pub fn set_cleanup_backoff(&mut self, backoff: CleanupBackoff, dry_run: &DryRun) {
        // The standing value (a rollback restoring the backoff
        // it already holds) mutates nothing: no plan line.
        if self.cleanup_backoff == backoff {
            return;
        }
        if !self.state_allowed(dry_run, "record cleanup backoff") {
            return;
        }
        self.cleanup_backoff = backoff;
    }

    /// When each hygiene entry first qualified and the reason it
    /// was notified with, keyed `pkg:<project>/<package>` or
    /// `repo:<project>/<repository>`. The enforcement grace period
    /// runs from the first-seen time; the notified reason is the
    /// evidence the grace was granted for — when the evidence
    /// changes, the entry re-qualifies with a fresh notice and
    /// grace period instead of enforcing on the old telling.
    pub fn hygiene_first_seen(&self) -> &BTreeMap<String, HygieneFirstSeen> {
        &self.cleanup_hygiene_first_seen
    }

    /// Record when a hygiene entry first qualified (unix seconds)
    /// and the reason it was notified with. The store persists it
    /// on the next save. Returns the record this replaced, if the
    /// entry was already first-seen (a re-qualification on changed
    /// evidence): the caller keeps it so a failed save can restore
    /// it instead of dropping the entry's history.
    pub fn set_hygiene_first_seen(
        &mut self,
        key: String,
        now: u64,
        reason: String,
        held_never_enforce: bool,
        dry_run: &DryRun,
    ) -> Option<HygieneFirstSeen> {
        // The standing record re-set verbatim mutates nothing:
        // report it as replaced (rollback bookkeeping keeps
        // it) and add no plan line. A new or changed record
        // still records once, per key.
        if let Some(standing) = self.cleanup_hygiene_first_seen.get(&key)
            && standing.first_seen == now
            && standing.notified_reason == reason
            && standing.held_never_enforce == held_never_enforce
        {
            return Some(standing.clone());
        }
        if !self.state_allowed(dry_run, &format!("record hygiene first-seen for {key}")) {
            // Gated: report the standing record as replaced so
            // rollback bookkeeping keeps it, mutate nothing.
            return self.cleanup_hygiene_first_seen.get(&key).cloned();
        }
        self.cleanup_hygiene_first_seen.insert(
            key,
            HygieneFirstSeen {
                first_seen: now,
                notified_reason: reason,
                held_never_enforce,
            },
        )
    }

    /// Qualified-but-unrecorded counts from the last
    /// completed sweep (see `HygieneUnrecorded`): entries
    /// still qualifying whose notification was not recorded,
    /// standing outside the first-seen findings.
    pub fn hygiene_unrecorded(&self) -> HygieneUnrecorded {
        self.cleanup_hygiene_unrecorded
    }

    /// Record the qualified-but-unrecorded counts a
    /// completed sweep judged, replacing the previous
    /// sweep's whole. The store persists it on the next
    /// save (the shadow store in dry-run).
    pub fn set_hygiene_unrecorded(&mut self, unrecorded: HygieneUnrecorded, dry_run: &DryRun) {
        if self.cleanup_hygiene_unrecorded == unrecorded {
            return;
        }
        if !self.state_allowed(dry_run, "record hygiene unrecorded counts") {
            return;
        }
        self.cleanup_hygiene_unrecorded = unrecorded;
    }

    /// Forget a hygiene entry's first-qualified time: it stopped
    /// qualifying, or it was enforced and is gone.
    pub fn remove_hygiene_first_seen(&mut self, key: &str, dry_run: &DryRun) {
        // An absent key mutates nothing: no plan line for the
        // no-op remove; a present key records once.
        if !self.cleanup_hygiene_first_seen.contains_key(key) {
            return;
        }
        if !self.state_allowed(dry_run, &format!("clear hygiene first-seen for {key}")) {
            return;
        }
        self.cleanup_hygiene_first_seen.remove(key);
    }

    /// Whether this entry's filing spends the daily SR cap,
    /// judged by the filing kind when one stands recorded on
    /// the entry ([`Queue::sr_bound_filing`]): an OBS filing
    /// (`submit`, or an SLE `maintenance-obs` incident arising
    /// from a Leap entry) spends a slot; a Leap
    /// `maintenance-gitea` pull request does not (the cap
    /// counts OBS requests only). With no filing recorded the
    /// kind is not yet known — a Leap entry may still file
    /// either arm, decided by SLE membership in the worker —
    /// so the entry alone reads target-derived: Factory
    /// spends, Leap does not, and the kind-aware predicate
    /// re-judges at handoff, collect, and submitter time,
    /// where the filing itself is in hand. An end-of-life
    /// Leap entry with no filing files nothing and spends
    /// nothing.
    pub fn sr_bound(entry: &QueueEntry) -> bool {
        match entry.pending_filing.as_ref() {
            Some(filing) => Self::sr_bound_filing(entry, filing),
            None => !entry.target.is_leap(),
        }
    }

    /// Whether `filing` spends the daily SR cap: the
    /// filing-kind-aware predicate every cap gate with the
    /// filing in hand reads, so an SLE OBS incident from a
    /// Leap entry spends a slot exactly like a Factory
    /// submit, and a Gitea pull request never does. An
    /// unknown kind never files (the submitter escalates it
    /// as malformed), so it keeps the target-derived reading
    /// instead of spending a slot for a filing that cannot
    /// land.
    pub fn sr_bound_filing(entry: &QueueEntry, filing: &PendingFiling) -> bool {
        match filing.kind.as_str() {
            "submit" | "maintenance-obs" => true,
            "maintenance-gitea" => false,
            _ => !entry.target.is_leap(),
        }
    }

    /// True when no daily-SR-cap slot is left: the filed-plus-
    /// reserved count has reached the cap. `None` (unlimited) never
    /// binds. The one exhausted rule, read by the cap gates, by
    /// `reserve_sr_slot`, and (through the snapshot) by the budget
    /// display, so it changes once. It reads the same counters
    /// `sr_slots_remaining` subtracts, so the two agree by
    /// construction; the remaining count stays the count reader.
    pub fn no_sr_slot_left(&self, cap: Option<u32>) -> bool {
        cap_reached(
            cap.map(|cap| cap as usize),
            self.srs_filed_today() + self.reserved_sr_slots(),
        )
    }

    /// Reserved daily-SR-cap slots, for the snapshot: the display
    /// reads the same exhausted rule as the gates, so the snapshot
    /// carries the count the gates see.
    pub(crate) fn reserved_sr_slots(&self) -> usize {
        self.reserved_sr_slots.values().map(|n| *n as usize).sum()
    }

    /// Reserve one daily-SR-cap slot for this entry's filing: a
    /// non-SR-bound entry takes nothing and always succeeds; an
    /// SR-bound entry reserves when a slot is free. Returns false
    /// when the cap is already spent. An unlimited cap (`None`)
    /// reserves nothing and always succeeds.
    pub fn reserve_sr_slot(&mut self, cap: Option<u32>, entry: &QueueEntry) -> bool {
        self.reserve_sr_slot_when_bound(cap, entry, Self::sr_bound(entry))
    }

    /// Reserve one daily-SR-cap slot for `filing`, judged
    /// filing-kind aware ([`Queue::sr_bound_filing`]): the
    /// handoff reserve, where the filing the worker built is
    /// in hand but not yet recorded on the entry — an SLE
    /// `maintenance-obs` incident from a Leap entry reserves
    /// here, a `maintenance-gitea` pull request does not.
    pub fn reserve_sr_slot_for_filing(
        &mut self,
        cap: Option<u32>,
        entry: &QueueEntry,
        filing: &PendingFiling,
    ) -> bool {
        self.reserve_sr_slot_when_bound(cap, entry, Self::sr_bound_filing(entry, filing))
    }

    pub(crate) fn reserve_sr_slot_when_bound(
        &mut self,
        cap: Option<u32>,
        entry: &QueueEntry,
        bound: bool,
    ) -> bool {
        if !bound {
            return true;
        }
        let Some(cap) = cap else {
            return true;
        };
        if self.no_sr_slot_left(Some(cap)) {
            return false;
        }
        *self
            .reserved_sr_slots
            .entry((
                entry.target.clone(),
                entry.package.clone(),
                entry.instance.clone(),
            ))
            .or_default() += 1;
        true
    }

    /// Free this entry's reserved slot: the submitter returns
    /// the reservation before it decides a filing, so a filing
    /// that already holds a slot never counts against itself — and
    /// a stale or duplicate filing never spends the dispatcher's
    /// cap. Reservations are per entry, so a release for a
    /// filing the dispatcher never reserved (a stale pending
    /// from an earlier run, a second release at an exit hold)
    /// frees nothing and can never free another entry's slot.
    pub fn release_sr_slot(&mut self, entry: &QueueEntry) {
        self.release_sr_slot_for(&entry.target, &entry.package, &entry.instance);
    }

    /// Release one entry's reservation by identity, for hold
    /// sites that name the entry without holding it.
    pub(crate) fn release_sr_slot_for(&mut self, target: &Target, package: &str, instance: &str) {
        let key = (target.clone(), package.to_string(), instance.to_string());
        if let Some(count) = self.reserved_sr_slots.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.reserved_sr_slots.remove(&key);
            }
        }
    }

    /// Drop every daily-SR-cap reservation: a dispatch run starts
    /// with none reserved. The daemon reuses one Queue across
    /// cycles, so a reservation that survived its run (a dispatch
    /// error, a deferred filing) must not shrink the next run's
    /// cap until restart — a run's reservations never outlive the
    /// run.
    pub fn reset_sr_reservations(&mut self) {
        self.reserved_sr_slots.clear();
    }

    /// SR slots still free this run: the cap minus what was filed
    /// today and what the dispatcher has reserved for handoffs.
    /// `None` is an unlimited cap: no slots are counted.
    pub fn sr_slots_remaining(&self, cap: Option<u32>) -> Option<u32> {
        cap.map(|cap| {
            cap.saturating_sub((self.srs_filed_today() + self.reserved_sr_slots()) as u32)
        })
    }

    /// The daily SR cap remaining after this run: the one
    /// remaining-cap read — the cap minus what was filed today and
    /// what the dispatcher has reserved for handoffs. The
    /// dispatcher and the pipeline fold both read it, so the
    /// displayed remaining cap can never drift from the gate.
    /// `None` is an unlimited cap: the remaining count is `None` too.
    pub fn cap_remaining(&self, cap: Option<u32>) -> Option<u32> {
        self.sr_slots_remaining(cap)
    }

    /// Count distinct OBS submit requests filed on the given UTC day
    /// (the day number from [`day_of_epoch`]). Direct filings count
    /// through the entry's `sr_id` and its `filed_at`; forward
    /// filings count through the durable mark on the review record
    /// (`self_filed_id` and `self_filed_at`) — a forward has
    /// no queue entry to mark, so the record carries the filed id
    /// and time instead of only the bounded decision ledger. A
    /// direct filing leaves both an entry mark and a decision, so
    /// the ids are deduplicated. An entry with an `sr_id` but no
    /// `filed_at` — a filing recorded before `filed_at` existed —
    /// counts through the `filed` decision, never through
    /// `updated_at`: any store write bumps `updated_at`, so reading
    /// the filing date from it re-dates the filing. The decision
    /// leg is bounded by the ledger cap (`DECISION_LEDGER_CAP`,
    /// oldest-first drain): a filing counts through it only while
    /// its `filed` decision is still in the ledger, which needs
    /// fewer than 1,000 decisions recorded after it, on the
    /// queried day or any later day. The record leg has no such
    /// bound: the mark lives on the record until a refresh drops
    /// it with the old version. A `gitea:` pull-request handle is
    /// not an SR and never counts.
    pub fn srs_filed_on_day(&self, day: u64) -> usize {
        self.count_filed_srs(|ts| filed_on_day(ts, day))
    }

    /// Count SRs filed today (current UTC day). The dispatcher uses this
    /// for the daily SR cap. A future-dated filing counts as
    /// today's, like an unparsable timestamp: a corrupt or
    /// clock-skewed `filed_at` must not escape the cap.
    pub fn srs_filed_today(&self) -> usize {
        let today = today_day();
        self.count_filed_srs(|ts| ts.parse::<u64>().map_or(true, |t| day_of_epoch(t) >= today))
    }

    /// The one filed-SR counter behind `srs_filed_on_day`
    /// and `srs_filed_today`: the three legs (entry mark,
    /// review-record mark, decision ledger) and their
    /// (instance, id) dedup live here, so the historical
    /// exact-day count and the cap count can never drift
    /// apart in what they count, only in which timestamps
    /// they admit.
    pub(crate) fn count_filed_srs(&self, counts: impl Fn(&str) -> bool) -> usize {
        // Request ids are per-instance: the same numeric id
        // filed on two instances is two filings against the
        // cap, so every leg keys on (instance_key, id).
        let mut ids: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for entry in &self.entries {
            if let Some(id) = &entry.sr_id
                && let Some(filed_at) = &entry.filed_at
                && is_obs_sr_id(id)
                && counts(filed_at)
            {
                ids.insert((instance_key(&entry.instance).to_string(), id.clone()));
            }
        }
        for record in &self.reviews {
            if let (Some(id), Some(at)) = (&record.self_filed_id, &record.self_filed_at)
                && is_obs_sr_id(id)
                && counts(at)
            {
                ids.insert((instance_key(&record.instance).to_string(), id.clone()));
            }
        }
        for decision in &self.decisions {
            if decision.decision == "filed"
                && let Some(id) = &decision.landed_id
                && is_obs_sr_id(id)
                && counts(&decision.at)
            {
                // A legacy row names no instance: it is the
                // audit copy of an entry/record filing, so it
                // counts only when no entry/record leg already
                // carries the id under the predicate.
                if decision.instance.is_empty() && ids.iter().any(|(_, filed_id)| filed_id == id) {
                    continue;
                }
                ids.insert((instance_key(&decision.instance).to_string(), id.clone()));
            }
        }
        ids.len()
    }
}
