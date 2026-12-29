use super::*;

impl Queue {
    pub(crate) fn pending_in_scope(
        &self,
        config: &crate::config::Config,
        now: u64,
        urgent_cap: usize,
        membership: Option<&BTreeSet<String>>,
    ) -> Vec<&QueueEntry> {
        let scope = PreparedEntryScope::new(config).with_queue(self);
        self.pending_matching(config, now, urgent_cap, |entry| {
            scope.watches(self, entry, membership, None)
        })
    }

    pub(crate) fn pending_matching(
        &self,
        config: &crate::config::Config,
        now: u64,
        urgent_cap: usize,
        eligible: impl Fn(&QueueEntry) -> bool,
    ) -> Vec<&QueueEntry> {
        self.pending_matching_bounded(
            config,
            now,
            PendingScanBounds {
                urgent_cap,
                max_evaluated: usize::MAX,
                max_eligible: usize::MAX,
            },
            |_| None,
            |entry| {
                if eligible(entry) {
                    PendingScan::Eligible
                } else {
                    PendingScan::Ineligible
                }
            },
        )
        .batch
        .into_iter()
        .map(|scanned| scanned.entry)
        .collect()
    }

    /// `pending_matching` with a bound on eligibility
    /// evaluations: the dispatcher's eligibility check can do
    /// live OBS reads, so evaluating every pending entry each
    /// cycle is unbounded work. Evaluation runs in scan order
    /// (urgent head, rotated Routine tail, urgent tail) and
    /// stops at `max_evaluated` evaluations or `max_eligible`
    /// eligible entries. Returns the eligible entries in scan
    /// order and the end of the contiguous evaluated Routine
    /// prefix, so the caller can advance the scan cursor
    /// past an ineligible prefix instead of re-evaluating it
    /// every cycle. A `PendingScan::Skipped` decision is not
    /// an evaluation: it spends no bound, so entries the
    /// caller rejects on classification alone never shut an
    /// eligible entry behind them out of the scan.
    ///
    /// A `beside` entry belongs to one of the caller's
    /// reserved candidate classes (the dispatch guard
    /// residue, split so a class that never progresses —
    /// cancelling residue the guard only skips — cannot
    /// consume the actionable class's evaluation): beside
    /// entries keep evaluating past every bound — evaluated,
    /// urgent cap, and eligible — until one of each class is
    /// eligible, and those ride beside the bounds instead
    /// of spending them. A scope-rejected prefix therefore
    /// cannot spend the evaluated bound and starve a
    /// reserved candidate behind it, in any scan phase, and
    /// a scope-rejected or classification-skipped beside
    /// entry does not spend its class reservation for the
    /// next entry of that class. Non-beside entries past a
    /// bound are not evaluated at all: the scan walks them
    /// in memory only to reach the beside candidates.
    ///
    /// The returned prefix end advances only over the
    /// contiguous evaluated Routine prefix: a Routine entry
    /// the scan left unevaluated — classification-skipped,
    /// or walked past with a bound spent ahead of it —
    /// closes the prefix, and every eligible Routine entry
    /// behind that gap carries `behind_routine_gap`, beside
    /// candidate included, so the caller's per-entry cursor
    /// advance cannot jump the gap either. The empty-batch
    /// caller saves the prefix end, so a cursor on a
    /// rejected guard past the bound would keep the gap at
    /// the tail of every rotation; on the prefix end,
    /// repeated scans walk the gap instead.
    pub(crate) fn pending_matching_bounded(
        &self,
        config: &crate::config::Config,
        now: u64,
        bounds: PendingScanBounds,
        beside: impl Fn(&QueueEntry) -> Option<usize>,
        eligible: impl Fn(&QueueEntry) -> PendingScan,
    ) -> PendingScanResult<'_> {
        let PendingScanBounds {
            urgent_cap,
            max_evaluated,
            max_eligible,
        } = bounds;
        // A zero cap would invert urgency: every urgent entry
        // would trail Routine (see the split below). The
        // dispatcher passes a zero batch when live parked workers
        // fill the concurrency bound; clamp here so that zero
        // cannot invert the scan order.
        let urgent_cap = urgent_cap.max(1);
        let overrides = config.prepare_priority_overrides();
        let is_urgent = |e: &QueueEntry| !is_routine_phase(&overrides, e);
        let (urgent, routine): (Vec<&QueueEntry>, Vec<&QueueEntry>) = self
            .pending_prioritized(config, now)
            .into_iter()
            .partition(|e| is_urgent(e));
        let rotated = match &self.scan_cursor {
            Some(cursor) => match routine.iter().position(|e| &e.package == cursor) {
                Some(pos) => {
                    let mut rotated = routine[pos + 1..].to_vec();
                    rotated.extend_from_slice(&routine[..=pos]);
                    rotated
                }
                None => routine,
            },
            None => routine,
        };
        let mut evaluated = 0usize;
        // A Routine entry left unevaluated — skipped on
        // classification or walked past a spent bound —
        // closes the contiguous evaluated prefix the cursor
        // may advance over (see the doc above).
        let mut routine_gap = false;
        // Eligible entries inside the bounds; the beside
        // candidate is not one of them and spends no bound.
        let mut eligible_total = 0usize;
        let mut last_routine: Option<String> = None;
        let mut urgent_head: Vec<PendingScanEntry> = Vec::new();
        let mut urgent_tail: Vec<&QueueEntry> = Vec::new();
        let mut routine_eligible: Vec<PendingScanEntry> = Vec::new();
        let mut tail_eligible: Vec<PendingScanEntry> = Vec::new();
        // The eligible beside entries (one per class) and
        // their scan phases (0 urgent head, 1 Routine, 2
        // urgent tail), kept out of the phase buckets so
        // they spend no cap.
        let mut beside_eligible: Vec<(usize, PendingScanEntry)> = Vec::new();
        let mut beside_done: std::collections::HashSet<usize> = Default::default();
        // One scan step: evaluate inside the bounds when
        // `normal`, else evaluate a beside entry beside the
        // bounds until one is eligible. Returns false only
        // for an urgent entry the head did not consume, which
        // trails the Routine tail.
        macro_rules! scan {
            ($phase:literal, $entry:expr, $normal:expr, $bucket:ident) => {{
                let entry = $entry;
                if $normal {
                    match eligible(entry) {
                        PendingScan::Eligible => {
                            evaluated += 1;
                            eligible_total += 1;
                            if let Some(class) = beside(entry) {
                                beside_done.insert(class);
                            }
                            if $phase == 1 && !routine_gap {
                                last_routine = Some(entry.package.clone());
                            }
                            $bucket.push(PendingScanEntry {
                                entry,
                                behind_routine_gap: $phase == 1 && routine_gap,
                            });
                        }
                        PendingScan::Ineligible => {
                            evaluated += 1;
                            if $phase == 1 && !routine_gap {
                                last_routine = Some(entry.package.clone());
                            }
                        }
                        PendingScan::Skipped => {
                            if $phase == 1 {
                                routine_gap = true;
                            }
                        }
                    }
                    true
                } else if beside(entry).is_some_and(|class| !beside_done.contains(&class)) {
                    match eligible(entry) {
                        PendingScan::Eligible => {
                            if let Some(class) = beside(entry) {
                                beside_done.insert(class);
                            }
                            if $phase == 1 && !routine_gap {
                                last_routine = Some(entry.package.clone());
                            }
                            beside_eligible.push((
                                $phase,
                                PendingScanEntry {
                                    entry,
                                    behind_routine_gap: $phase == 1 && routine_gap,
                                },
                            ));
                        }
                        PendingScan::Ineligible => {
                            if $phase == 1 && !routine_gap {
                                last_routine = Some(entry.package.clone());
                            }
                        }
                        PendingScan::Skipped => {
                            if $phase == 1 {
                                routine_gap = true;
                            }
                        }
                    }
                    true
                } else {
                    if $phase == 1 {
                        routine_gap = true;
                    }
                    false
                }
            }};
        }
        // Urgent head first: evaluate inside the urgent cap;
        // the rest trails the Routine tail, except a beside
        // entry, which evaluates here beside the cap.
        for entry in urgent {
            let normal = evaluated < max_evaluated
                && urgent_head.len() < urgent_cap
                && eligible_total < max_eligible;
            if !scan!(0, entry, normal, urgent_head) {
                urgent_tail.push(entry);
            }
        }
        // Rotated Routine tail next.
        for entry in rotated {
            let normal = evaluated < max_evaluated && eligible_total < max_eligible;
            scan!(1, entry, normal, routine_eligible);
        }
        // Remaining urgent entries trail the Routine tail.
        for entry in urgent_tail {
            let normal = evaluated < max_evaluated && eligible_total < max_eligible;
            scan!(2, entry, normal, tail_eligible);
        }
        let mut result = urgent_head;
        for phase in 0..=2 {
            if phase == 1 {
                result.extend(std::mem::take(&mut routine_eligible));
            }
            if phase == 2 {
                result.extend(std::mem::take(&mut tail_eligible));
            }
            result.extend(
                beside_eligible
                    .iter()
                    .filter(|(beside_phase, _)| *beside_phase == phase)
                    .map(|(_, scanned)| *scanned),
            );
        }
        PendingScanResult {
            batch: result,
            last_routine,
        }
    }

    /// The dispatch scan cursor: the package the last scan stopped
    /// at, or None before the first scan.
    pub fn scan_cursor(&self) -> Option<&str> {
        self.scan_cursor.as_deref()
    }

    /// Record where a scan stopped: the next scan resumes after
    /// this package. Persisted by the next queue save.
    pub fn set_scan_cursor(&mut self, package: Option<String>, dry_run: &DryRun) {
        // Namespace gate only, no would-do recording: the
        // dispatcher sets the cursor per routine entry plus
        // rollbacks, so a dry preview would emit one identical
        // plan line per entry and evict real plan lines at the
        // retention cap. Internal bookkeeping, like
        // `promote_delivered_notifications`; a mismatch simply
        // records nothing.
        if !self.namespace_matches(dry_run) {
            return;
        }
        self.scan_cursor = package;
    }

    /// The declared LLM-backend outage, if one is in force: LLM
    /// dispatch is paused until a probe run completes without
    /// routing a handoff.
    pub fn llm_backend_outage(&self) -> Option<&LlmBackendOutage> {
        self.llm_backend_outage.as_ref()
    }

    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear, across runs (see
    /// `note_llm_outage_package`).
    pub fn llm_outage_packages(&self) -> &std::collections::HashSet<String> {
        &self.llm_outage_packages
    }

    /// The last pipeline pass's per-forge dispatch counts, or None
    /// before the first pass has recorded.
    pub fn last_cycle_dispatch(&self) -> Option<&LastCycleDispatch> {
        self.last_cycle_dispatch.as_ref()
    }

    /// Record one pipeline pass's per-forge dispatch counts with
    /// the time it ran, as epoch seconds. The
    /// method takes the instant and formats it — one spelling, so
    /// callers never choose between `now_iso()` and `now_unix()`.
    /// Returns true when the record changed, so the cycle-end save
    /// persists a new record even when nothing else in the cycle
    /// mutated the store. The change is in the counts, never the
    /// timestamp alone: a pass with the same counts as the stored
    /// one reports unchanged, so identical passes do not rewrite
    /// the store every cycle — the stored time is the last pass
    /// that changed the counts.
    pub fn record_last_cycle_dispatch(
        &mut self,
        at: u64,
        by_forge: std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
        dry_run: &DryRun,
    ) -> bool {
        // Identical-pass dedup first, before the gate records
        // its would-do: an unchanged pass mutates nothing in
        // either namespace, so a dry cycle repeating it adds
        // no plan line. A changed pass still records once.
        if self
            .last_cycle_dispatch
            .as_ref()
            .map(|record| &record.by_forge)
            == Some(&by_forge)
        {
            return false;
        }
        if !self.state_allowed(dry_run, "record last-cycle dispatch") {
            return false;
        }
        // The cap-stopped total is the per-forge sum, so the
        // record and the map can never disagree.
        let cap_stopped = by_forge.values().map(|counts| counts.cap_stopped).sum();
        self.last_cycle_dispatch = Some(LastCycleDispatch {
            at: at.to_string(),
            by_forge,
            cap_stopped,
        });
        true
    }

    /// Note one package with an LLM-kind handoff for the outage
    /// detector: the set accumulates across runs, so a batch
    /// smaller than the threshold still trips the guard once
    /// enough distinct packages have been seen. A package already
    /// in the set changes nothing — one item failing repeatedly is
    /// the per-fingerprint cap's job, never the detector's. The
    /// set clears when an outage is declared or cleared (see
    /// `declare_llm_outage`, `clear_llm_outage`), so a new
    /// detection starts from fresh evidence. A note while an
    /// outage is declared is dropped: the detector already tripped,
    /// and noting more packages only grows the set until the
    /// outage clears. In-memory only; the next queue save persists it.
    pub fn note_llm_outage_package(&mut self, package: &str, dry_run: &DryRun) {
        // No-op notes first, before the gate records its
        // would-do: a package already in the set, or a note
        // while an outage is declared, mutates nothing, so
        // repeating it adds no plan line. A newly noted
        // package still records once, per distinct package.
        if self.llm_backend_outage.is_some() || self.llm_outage_packages.contains(package) {
            return;
        }
        if !self.state_allowed(dry_run, &format!("note LLM outage package {package}")) {
            return;
        }
        self.llm_outage_packages.insert(package.to_string());
    }

    /// Declare the LLM backend down: LLM dispatch pauses, and the
    /// single outage notification names this declaration (the
    /// caller notifies once, keyed on `declared_at`). Re-declaring
    /// while one is in force replaces it. Declaring clears the
    /// accumulated package set, so the next detection starts
    /// from fresh evidence. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn declare_llm_outage(&mut self, declared_at: String, packages: usize, dry_run: &DryRun) {
        if !self.state_allowed(
            dry_run,
            &format!("declare LLM backend outage ({packages} distinct packages)"),
        ) {
            return;
        }
        self.llm_backend_outage = Some(LlmBackendOutage {
            declared_at,
            packages,
        });
        self.llm_outage_packages.clear();
    }

    /// Clear a declared LLM-backend outage: the backend is back,
    /// and the next dispatch resumes full LLM dispatch, re-driving
    /// the parked items with their handoff records. Clearing also
    /// clears the accumulated package set, so the next
    /// detection starts from fresh evidence. In dry-run, records
    /// the would-do and mutates the shadow preview.
    pub fn clear_llm_outage(&mut self, dry_run: &DryRun) {
        // A clear with nothing declared and nothing noted
        // mutates nothing: no plan line for the no-op.
        if self.llm_backend_outage.is_none() && self.llm_outage_packages.is_empty() {
            return;
        }
        if !self.state_allowed(dry_run, "clear LLM backend outage") {
            return;
        }
        self.llm_backend_outage = None;
        self.llm_outage_packages.clear();
    }

    /// The handover directory for this store's namespace: the
    /// one derivation every liveness reader/writer shares, so
    /// the shadow predicate cannot drift between call sites.
    pub fn handover_dir(&self) -> Result<std::path::PathBuf, std::io::Error> {
        Ok(crate::dry_run::shadow_dir_path(
            &self.data_dir()?,
            "handover",
            self.shadow,
        ))
    }

    /// The handover directory for `dry_run` over this store, or
    /// `None` on a gate/namespace mismatch (dry gate over the
    /// live store after a reload flip): neither fork's liveness
    /// signal is this run's, so readers fall to the age rule
    /// instead of reading the other namespace's watcher.
    pub fn handover_dir_for(
        &self,
        dry_run: &DryRun,
    ) -> Option<Result<std::path::PathBuf, std::io::Error>> {
        self.namespace_matches(dry_run).then(|| self.handover_dir())
    }

    /// The daemon's data dir: the parent of the queue file — the
    /// handover dir lives under it. A bare queue filename has no
    /// parent (`Path::parent` yields empty), so the empty parent
    /// maps to the absolute current directory instead of rendering
    /// empty in the brief. A `current_dir()` failure is an error
    /// instead of falling back to the empty path: with no working
    /// directory there is no handover dir to hand out, and the
    /// caller refuses the dispatch instead of the daemon
    /// unwinding out of it (see `executor_for_dispatch`). An
    /// empty queue path is an error, not the working directory:
    /// the empty parent of an empty path would otherwise map to
    /// the current directory.
    pub fn data_dir(&self) -> Result<std::path::PathBuf, std::io::Error> {
        if self.path.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot resolve queue data dir: the queue path is empty",
            ));
        }
        let parent = Path::new(&self.path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        if parent.as_os_str().is_empty() {
            std::env::current_dir()
        } else {
            Ok(parent.to_path_buf())
        }
    }

    /// The path this queue was opened from: the handover
    /// executor writes it into the handover file so an external
    /// watcher can run the heartbeat CLI against the same
    /// queue. The executor absolutizes it at write time — the
    /// watcher's cwd is not the daemon's, so a relative path
    /// would be unresolvable there. The data dir is its parent
    /// (`data_dir`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// A failed UI decision must not be retried with a dirty daemon cycle.
    /// Save can merge both collections and advance the disk stamps before
    /// the write fails; reloading instead would discard unsaved cycle work.
    pub(crate) fn decision_rollback(&self) -> impl FnOnce(&mut Self) + use<> {
        let entries = self.entries.clone();
        let reviews = self.reviews.clone();
        let outcomes = self.outcomes.clone();
        let update_checks = self.update_checks.clone();
        let loaded_update_checks = self.loaded_update_checks.clone();
        let baselines = self.merge_baselines.clone();
        let ownership = self.entry_locks_taken.clone();
        let stamps = (self.loaded_mtime, self.loaded_hash);
        move |queue| {
            queue.entries = entries;
            queue.reviews = reviews;
            queue.bump_entries_shape();
            queue.bump_reviews_shape();
            queue.outcomes = outcomes;
            queue.update_checks = update_checks;
            queue.loaded_update_checks = loaded_update_checks;
            queue.merge_baselines = baselines;
            queue.entry_locks_taken = ownership;
            (queue.loaded_mtime, queue.loaded_hash) = stamps;
        }
    }

    /// All entries, in queue order.
    pub fn entries(&self) -> &[QueueEntry] {
        &self.entries
    }

    /// The review records in the store, in file order.
    pub fn reviews(&self) -> &[ReviewRecord] {
        &self.reviews
    }

    /// The entries shape generation (see the field): prepared
    /// entry indexes compare it against the generation they
    /// prepared from.
    pub(crate) fn entries_shape(&self) -> u64 {
        self.entries_shape
    }

    /// The reviews shape generation (see the field).
    pub(crate) fn reviews_shape(&self) -> u64 {
        self.reviews_shape
    }

    pub(crate) fn bump_entries_shape(&mut self) {
        self.entries_shape = self.entries_shape.wrapping_add(1);
    }

    pub(crate) fn bump_reviews_shape(&mut self) {
        self.reviews_shape = self.reviews_shape.wrapping_add(1);
    }

    /// The review record for (`instance`, `reference`), if the store
    /// holds one. The one (instance, reference) record lookup for
    /// callers holding the store: the forward evaluation
    /// scans read it instead of spelling the match per scan, so the
    /// record identity gains a third key in one place. The review
    /// queue side reads the same key through its index (see
    /// `ReviewQueue::find`).
    pub fn find_review(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        let identity = identity_reference(reference);
        self.reviews
            .iter()
            .find(|record| record.matches_review_identity(instance, &identity))
    }

    /// The review record for (`instance`, `reference`), mutably, if
    /// the store holds one. The mutable sibling of `find_review`
    /// The fix-work routing marks the record it found,
    /// so the (instance, reference) match lives once for both read
    /// and mark callers.
    pub(crate) fn find_review_mut(
        &mut self,
        instance: &str,
        reference: &str,
    ) -> Option<&mut ReviewRecord> {
        let identity = identity_reference(reference);
        let position = self
            .reviews
            .iter()
            .position(|record| record.matches_review_identity(instance, &identity))?;
        self.bump_reviews_shape();
        self.reviews.get_mut(position)
    }

    /// The packages the cleanup sweep is currently watching under
    /// its hygiene grace (the dashboard's cleanup-queue filter).
    /// The first-seen keys are
    /// `pkg:<project>/<package>` (see `cleanup::stale_package_key`),
    /// so the package is the part after the last `/`; keys without
    /// one name no package and are skipped.
    pub(crate) fn hygiene_watched_packages(&self) -> std::collections::HashSet<String> {
        self.cleanup_hygiene_first_seen
            .keys()
            .filter_map(|key| key.strip_prefix("pkg:"))
            .filter_map(|rest| {
                rest.rsplit_once('/')
                    .map(|(_, package)| package.to_string())
            })
            .collect()
    }

    pub(crate) fn learn_fix_pins(&mut self, pins: &std::collections::HashMap<String, String>) {
        if pins.is_empty() {
            return;
        }
        for entry in &mut self.entries {
            if let Some(pinned) = entry
                .fix_work_origin
                .as_ref()
                .and_then(|origin| pins.get(origin))
            {
                entry.fix_work_origin = Some(pinned.clone());
            }
        }
    }

    /// The review records, mutably. The review queue
    /// (`crate::review_queue::ReviewQueue`) edits the records
    /// through this view; the store file stays the one file.
    /// The handout bumps the reviews shape generation: the
    /// caller may move or rekey records, and prepared indexes
    /// rebuild on their next refresh instead of trusting
    /// positions from before the handout.
    pub(crate) fn reviews_mut(&mut self) -> &mut Vec<ReviewRecord> {
        self.bump_reviews_shape();
        &mut self.reviews
    }

    /// Test-only handout of the review records for suites
    /// outside the crate: production edits go through the
    /// review queue view, never this raw view.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reviews_mut_for_test(&mut self) -> &mut Vec<ReviewRecord> {
        self.reviews_mut()
    }

    /// Record that an SR was filed for `package`: set the SR id and
    /// mark the entry done. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn mark_filed(
        &mut self,
        package: &str,
        sr_id: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.mark_filed_for(package, "", sr_id, "", package, dry_run)
    }

    /// Mark the entry for the (package, instance) pair filed with
    /// the submit-request id: the entry goes `done`, its lock and
    /// pending filing clear. Matches strictly (see
    /// `QueueEntry::matches_identity`), so the submitter marks the
    /// entry whose filing landed, never another instance's entry
    /// for the same package. Records the filing evidence
    /// (`FiledFiling`) from the filing itself, with the OBS
    /// instance alias the submitter passes as `obs_instance` and
    /// the package name as filed (`filed_package`: the SR source
    /// package — the devel name when renamed, else the entry's
    /// package) — the delta watch matches a later decline against
    /// that evidence, never against the entry's current state.
    /// The filing's handle is also recorded in the submission
    /// baseline's incoming map: the delta watch takes the
    /// baseline before the submitter files in the cycle, so
    /// without this a fast decline — declined before the next
    /// poll — never appears open and is never observed. Only a
    /// numeric OBS id on a named instance records a handle; a
    /// Gitea PR id or an unresolvable alias records none.
    /// `mark_filed_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn mark_filed_for(
        &mut self,
        package: &str,
        instance: &str,
        sr_id: &str,
        obs_instance: &str,
        filed_package: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.mark_filed_for_target(
            &target,
            package,
            instance,
            sr_id,
            obs_instance,
            filed_package,
            dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mark_filed_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        sr_id: &str,
        obs_instance: &str,
        filed_package: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record filed SR {sr_id} for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.sr_id = Some(sr_id.to_string());
        entry.filed_at = Some(now_iso());
        // The filing evidence: the (instance, request
        // id, work item, filed version) the delta watch matches
        // a later decline against. It survives the refresh that
        // clears `sr_id`, so a decline observed after a refresh
        // still matches what was filed.
        entry.filed_filing = Some(FiledFiling {
            instance: obs_instance.to_string(),
            sr_id: sr_id.to_string(),
            package: filed_package.to_string(),
            upstream_version: entry.upstream_version.clone(),
        });
        entry.status = "done".to_string();
        entry.lock = None;
        // The action reconciled: the SR landed, so the intent
        // clears with the lock — a later run never escalates over
        // a landed filing.
        entry.action_intent = None;
        // A landed filing does not prove an intent-only orphan
        // stopped: keep its only record, like
        // `escalate_with_handoff_for`, so a later refresh parks
        // instead of dispatching beside it.
        entry.clear_dispatch_intent_duplicate_of_spawn();
        entry.pending_filing = None;
        entry.testing = false;
        // The SR landed, so the old decline no longer applies:
        // without the clear the next poll parks the freshly-filed
        // entry citing the old decline.
        entry.declined_filing = None;
        entry.updated_at = now_iso();
        // Track the filing in the submission baseline:
        // The delta watch takes the baseline before
        // the submitter files in the cycle, so a filing lands
        // after the baseline was taken — and if the SR is
        // declined before the next poll it never appears in any
        // open listing, so the baseline never adopts it, no
        // final-state read is ever scheduled, the decline is
        // never recorded, and the same version files again.
        // Recording the handle here (incoming leg: a direct
        // filing targets a devel project, never Factory) makes
        // the next poll resolve it: still open, the discovery
        // upserts the record and the states match ("open");
        // declined, the delta watch reads the final state and
        // records the decline once; a failed read retains the
        // handle and defers the filing like any other failed
        // final-state read. Only a numeric OBS id on a named
        // instance: a Gitea PR id carries no OBS handle (and the
        // prs leg reads no final state), and an unresolvable
        // alias ("") names no instance the delta watch observes.
        // No baseline yet means the delta watch has not
        // established one — it runs before the submitter, so
        // this fires only outside a normal cycle. Establish a
        // minimal baseline holding just this handle instead of
        // leaving the filing untracked: the next poll diffs
        // against it, so a fast decline is observed through
        // the final-state read instead of re-filing once blind.
        // The first real poll logs
        // NEW for the open requests it already holds — the
        // price of a baseline the watch did not establish.
        if !obs_instance.is_empty() && sr_id.parse::<u64>().is_ok() {
            match self.submission_baseline.as_mut() {
                Some(baseline) => {
                    baseline.incoming.insert(
                        SubmissionBaseline::obs_handle(obs_instance, sr_id),
                        "open".to_string(),
                    );
                }
                None => {
                    let mut incoming = std::collections::BTreeMap::new();
                    incoming.insert(
                        SubmissionBaseline::obs_handle(obs_instance, sr_id),
                        "open".to_string(),
                    );
                    self.set_submission_baseline(
                        SubmissionBaseline {
                            incoming,
                            updated_at: now_iso(),
                            ..Default::default()
                        },
                        dry_run,
                    );
                }
            }
        }
        Ok(())
    }

    /// Record a filing that landed next to a foreign duplicate
    /// (geectl's filed-foreign-duplicate): the filed id, filed
    /// evidence and baseline handle record exactly like
    /// `mark_filed_for`, but the entry escalates instead of
    /// going done — a human declines one of the two requests.
    /// The escalation runs first so its notification and journal
    /// event land; the filed record then restores the escalated
    /// status `mark_filed_for` set to done.
    #[allow(clippy::too_many_arguments)]
    /// `mark_filed_escalated_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn mark_filed_escalated_for(
        &mut self,
        package: &str,
        instance: &str,
        sr_id: &str,
        obs_instance: &str,
        filed_package: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.mark_filed_escalated_for_target(
            &target,
            package,
            instance,
            sr_id,
            obs_instance,
            filed_package,
            reason,
            dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mark_filed_escalated_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        sr_id: &str,
        obs_instance: &str,
        filed_package: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_for_target(target, package, instance, reason, dry_run)?;
        self.mark_filed_for(
            package,
            instance,
            sr_id,
            obs_instance,
            filed_package,
            dry_run,
        )?;
        if self.namespace_matches(dry_run) {
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity_target(target, package, instance))
                .ok_or_else(|| Self::no_entry_error(package, instance))?;
            entry.status = "escalated".to_string();
            entry.updated_at = now_iso();
        }
        Ok(())
    }

    /// Record a declined devel filing on the entry: the
    /// request that was declined, who declined it, and what they
    /// said. `package` is the SR source package — the name the
    /// filing went out under (the devel name when renamed, else
    /// the entry's package). The delta watch calls this when it
    /// observes the decline of an own filing; a foreign decline
    /// (no matching entry) records nothing. Returns true when the
    /// decline was recorded (or was already recorded for the same
    /// request), false when no done, pending, or blocked entry
    /// matches the filing — including a second observation after
    /// the entry escalated, whose decline stays recorded. In
    /// dry-run the decline records in the shadow preview. The
    /// entry is matched on the filing evidence
    /// `mark_filed_for` retained — (OBS instance, request id,
    /// filed package, filed version) — never guessed from the
    /// entry's current state: the refresh clears the SR id before
    /// the delta watch runs in the same cycle, and a newer version
    /// may already have refreshed the entry. There is no fallback
    /// match: entries filed before the evidence existed carry no
    /// evidence, so their declines are not matched — the
    /// dispatcher re-files once, the new filing carries evidence,
    /// and a renewed decline matches. That one redundant re-file
    /// is the upgrade-window cost of never guessing (and of never
    /// letting equal numeric ids on another instance cross-match).
    /// The recorded version is the filed one, so a late decline of
    /// v1 never parks a v2 entry. A pending entry escalates at
    /// once, but only when its current version is the filed
    /// one — the dispatcher runs after the delta watch in the
    /// cycle, so a merely-recorded decline would still re-file
    /// this cycle, while a newer version files normally. The
    /// escalation names the entry's own (package, instance)
    /// identity, never the SR source package — the filed name may
    /// be the renamed devel name, which names no entry. A done
    /// or blocked entry is recorded only (a done entry cannot
    /// escalate through `escalate_for`, and the immediate
    /// escalation here is for pending entries); the refresh gate
    /// in `Queue::add` escalates it on the next refresh attempt
    /// for the same version.
    /// Whether any entry carries filed evidence for this (instance,
    /// request id, filed package) on an entry that is in progress —
    /// the decline of a tracked filing whose entry cannot record it
    /// right now, so the delta watch retains its handle instead of
    /// resolving it away. Mirrors `record_declined_filing`'s
    /// evidence match plus the one status that settles into a
    /// recordable state: an escalated entry has settled terminally
    /// (its decline is moot — the human owns the entry, and an
    /// unpark deliberately overrides the decline), so retaining its
    /// handle would re-read a decline that can never record, one
    /// wasted OBS read per poll forever.
    pub fn has_filed_filing_in_progress(&self, instance: &str, sr_id: &str, package: &str) -> bool {
        self.entries.iter().any(|e| {
            (e.status == "in_progress" || e.needs_cancel_collection())
                && e.filed_filing.as_ref().is_some_and(|f| {
                    f.sr_id == sr_id && f.instance == instance && f.package == package
                })
        })
    }

    /// Record a declined filing matched on filed evidence
    /// alone: the (instance, request id, filed package)
    /// evidence names one filing, so no target is needed to
    /// disambiguate — a sibling entry for another target
    /// carries different evidence and never matches.
    pub fn record_declined_filing(
        &mut self,
        package: &str,
        instance: &str,
        sr_id: &str,
        decliner: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        self.record_declined_filing_inner(
            None, package, instance, sr_id, decliner, comment, dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_declined_filing_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        sr_id: &str,
        decliner: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        self.record_declined_filing_inner(
            Some(target),
            package,
            instance,
            sr_id,
            decliner,
            comment,
            dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_declined_filing_inner(
        &mut self,
        target: Option<&Target>,
        package: &str,
        instance: &str,
        sr_id: &str,
        decliner: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        // The filed evidence only: (instance, request id, filed
        // package) as filed — the refresh cleared the SR id, and
        // the package may since have been renamed, so neither
        // the entry's current SR id nor its current package
        // names the filing. No fallback match: guessing the
        // entry from the package alone is what parked v2 on a v1
        // decline, and an SR-id match would let equal
        // numeric ids on another instance cross-match.
        let at = self.entries.iter().position(|e| {
            target.is_none_or(|target| e.target == *target)
                && matches!(
                    e.status.as_str(),
                    "done" | "pending" | "blocked" | "cancelled"
                )
                && !e.needs_cancel_collection()
                && e.filed_filing.as_ref().is_some_and(|f| {
                    f.sr_id == sr_id && f.instance == instance && f.package == package
                })
        });
        let Some(at) = at else {
            return Ok(false);
        };
        // Idempotent: the same request's decline is recorded
        // once; a second observation (another cycle's delta
        // watch) is a no-op, never a second escalation.
        if self.entries[at]
            .declined_filing
            .as_ref()
            .is_some_and(|d| d.sr_id == sr_id)
        {
            return Ok(true);
        }
        // The filed version, not the entry's current one: the
        // entry may already have refreshed to a newer version.
        let filed_version = self.entries[at]
            .filed_filing
            .as_ref()
            .map(|f| f.upstream_version.clone())
            .unwrap_or_else(|| self.entries[at].upstream_version.clone());
        let declined = DeclinedFiling {
            sr_id: sr_id.to_string(),
            decliner: decliner.to_string(),
            comment: comment.to_string(),
            upstream_version: filed_version.clone(),
        };
        let reason = declined.escalation_reason();
        if !self.state_allowed(
            dry_run,
            &format!("record declined filing obs:{sr_id} for {package}: {reason}"),
        ) {
            return Ok(true);
        }
        // A pending entry escalates at once (see the doc
        // comment), but only for the filed version:
        // `escalate_for` carries the notification and the
        // journal with it. A done entry is recorded only, and a
        // newer version is never parked by an old decline.
        if self.entries[at].status == "pending"
            && compare_evr(&filed_version, &self.entries[at].upstream_version) == Ordering::Equal
        {
            // The entry's own identity: the SR source package may
            // be the renamed devel name, which names no entry.
            let entry_package = self.entries[at].package.clone();
            let entry_instance = self.entries[at].instance.clone();
            let entry_target = self.entries[at].target.clone();
            self.escalate_for_target(
                &entry_target,
                &entry_package,
                &entry_instance,
                &reason,
                dry_run,
            )?;
        }
        let entry = &mut self.entries[at];
        entry.declined_filing = Some(declined);
        entry.updated_at = now_iso();
        Ok(true)
    }

    /// Record the filing the worker handed to the submitter queue
    /// for `package`: the payload parts the submitter
    /// files, with the gate-stamp tree they were built from. The
    /// entry is set pending — the submitter files it, and only the
    /// submitter files it. The lock is cleared on success, like
    /// `mark_filed`: the worker's unit is done, and the submitter
    /// takes the entry from the queue, never from a lock. In
    /// dry-run, records the would-do and mutates the shadow preview.
    pub fn record_pending_filing(
        &mut self,
        package: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_pending_filing_for(package, "", filing, dry_run)
    }

    /// Record the filing for the (package, instance) pair.
    /// Matches strictly (see `QueueEntry::matches_identity`), so a
    /// filing (or its retry backoff) lands on the entry that built
    /// it, never another instance's entry for the same package.
    /// `record_pending_filing_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_pending_filing_for(
        &mut self,
        package: &str,
        instance: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_pending_filing_for_target(&target, package, instance, filing, dry_run)
    }

    pub fn record_pending_filing_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record pending filing for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        // An active backoff survives a fresh handoff: the worker
        // rebuilt the filing while the submitter's retry was still
        // waiting, so recording the fresh filing must not clear the
        // wait. A backoff the incoming filing already carries wins
        // (the submitter recording its own retry).
        let mut filing = filing;
        // Whether the incoming filing is a fresh worker filing: it
        // carries no backoff. The submitter's own retry carries the
        // new backoff — and its streak decision (carried or cleared)
        // must stand, so the streak survives only a fresh filing.
        // Capture before the backoff block below, which may fill in
        // a live backoff for a fresh filing.
        let fresh_filing = filing.retry_after.is_none();
        if filing.retry_after.is_none()
            && let Some(existing) = &entry.pending_filing
            && let Some(until) = &existing.retry_after
            && still_waiting(Some(until), now_unix())
        {
            // A corrupt backoff is preserved like a live
            // one (fail-closed) — but say so loudly: the
            // entry waits forever on this value until an
            // operator clears it.
            if unreadable_wait(Some(until)) {
                crate::review_queue::warn_unreadable_wait_for(
                    package,
                    "retry backoff",
                    Some(until.as_str()),
                    Some(package),
                );
            }
            filing.retry_after = Some(until.clone());
        }
        // A live validator-refusal streak survives a fresh handoff
        // the same way: the worker rebuilt the filing, so the
        // incoming one carries no streak — but the refusal was
        // about this tree, and the streak counts consecutive
        // refusals of the same content. A moved tree resets it:
        // new content, new refusal. A streak the incoming filing
        // already carries wins (the submitter recording its own
        // retry). The gate is the incoming backoff, not the rule
        // alone: a submitter-recorded retry carries the new
        // backoff, so a reset (rule cleared, fresh backoff) must
        // stick instead of being undone by preservation.
        if filing.validator_refusal_rule.is_none()
            && fresh_filing
            && let Some(existing) = &entry.pending_filing
            && existing.tree == filing.tree
            && let Some(rule) = &existing.validator_refusal_rule
        {
            filing.validator_refusal_rule = Some(rule.clone());
            filing.validator_refusal_count = existing.validator_refusal_count;
        }
        if entry.cancelling() || entry.cancelled() {
            return Err(QueueError("run cancelled or stopping".into()));
        }
        entry.pending_filing = Some(filing);
        // The filing is ready for the submitter, which files only
        // pending entries: set the status, don't just leave it.
        // Dispatch records filings for entries that are already
        // pending, so this is a no-op there; collect records them
        // for entries parked in_progress, which would otherwise
        // strand a cycle with a reserved cap slot.
        entry.status = "pending".to_string();
        self.outcomes
            .finish_claim(entry, crate::outcomes::Run::Ready);
        entry.lock = None;
        entry.updated_at = now_iso();
        if fresh_filing {
            entry.comparison_id = None;
            entry.comparison = None;
            if let Some(record) = self.staged_comparison.take_if(|r| r.matches(entry)) {
                crate::filing_diff::publish(&mut self.entries, record);
            }
        }
        Ok(())
    }

    pub(crate) fn record_inline(
        &mut self,
        entry: &QueueEntry,
        at: u64,
        state: crate::outcomes::Run,
        dry_run: &DryRun,
    ) {
        if !self.namespace_matches(dry_run) {
            return;
        }
        let Some(lock) = self
            .entries
            .iter_mut()
            .find(|e| {
                e.matches_identity_target(&entry.target, &entry.package, &entry.instance)
                    && e.spawn_record.is_none()
            })
            .and_then(|e| e.lock.as_mut())
        else {
            return;
        };
        if lock.external_run.is_some()
            || lock.unnamed_run.is_some()
            || Some(lock.assignment()) != entry.lock.as_ref().map(ItemLock::assignment)
        {
            return;
        }
        let id = self.outcomes.generated_id("inline", &entry.instance, at);
        if state == crate::outcomes::Run::Pending {
            lock.external_run = Some(id.clone());
        }
        self.outcomes
            .record_run(&entry.package, &entry.instance, &id, at, state);
    }

    pub(crate) fn finish_run(
        &mut self,
        entry: &QueueEntry,
        state: crate::outcomes::Run,
        dry_run: &DryRun,
    ) {
        if self.namespace_matches(dry_run) {
            self.outcomes.finish_claim(entry, state);
            if let Some(spawn) = &entry.spawn_record {
                self.outcomes
                    .run(&entry.package, &entry.instance, spawn, state);
            }
        }
    }

    pub(crate) fn cancel_run_except(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        continuing: Option<&str>,
    ) {
        if let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            // A stale worker can hand the same attempt to its successor.
            let active = entry.lock.as_ref().and_then(|lock| {
                lock.external_run.as_deref().or_else(|| {
                    if !lock.tracks_external_run
                        && let Some(LegacyAssignment::Named { id, .. }) =
                            Self::legacy_assignment(entry, lock, now_unix())
                    {
                        return Some(id);
                    }
                    None
                })
            });
            if continuing.is_none() || active != continuing {
                self.outcomes
                    .finish_claim(entry, crate::outcomes::Run::Cancelled);
            }
            if let Some(spawn) = entry
                .spawn_record
                .as_ref()
                .filter(|s| Some(s.run_id.as_str()) != continuing)
            {
                self.outcomes
                    .run(package, instance, spawn, crate::outcomes::Run::Cancelled);
            }
        }
    }

    /// Record the live-executor spawn for the (package, instance)
    /// pair: the spawn record the executor
    /// wrote the handover file (or spawned the container) for.
    /// In dry-run, records the would-do and mutates the shadow preview, like
    /// every other queue mutator. A spawn record already on the
    /// entry fails closed: a live spawn exists, and only the
    /// reclaim integration may clear
    /// it — overwriting it here would lose the running agent's
    /// refs.
    /// `record_spawn_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_spawn_for_target(&target, package, instance, spawn, dry_run)
    }

    pub fn record_spawn_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record spawn for {package}")) {
            return Ok(());
        }
        if !crate::handover::valid_run_id(&spawn.run_id) {
            return Err(QueueError(format!(
                "cannot record spawn for {package}: run id {:?} is not a valid path/container component",
                spawn.run_id
            )));
        }
        let at = self.vacant_spawn(target, package, instance)?;
        let entry = &mut self.entries[at];
        if entry.cancelling() || entry.cancelled() {
            return Err(QueueError(
                "worker cancellation pending or awaiting retry".into(),
            ));
        }
        entry.run_generation = entry
            .run_generation
            .checked_add(1)
            .ok_or_else(|| QueueError("run generation exhausted".into()))?;
        entry.cancellation = None;
        entry.blocked_ocr = None;
        if entry
            .obs_submission
            .as_ref()
            .is_some_and(|s| !s.valid_for(Some(&spawn)))
        {
            entry.obs_submission = None;
        }
        if entry
            .obs_build
            .as_ref()
            .is_some_and(|b| !b.matches_spawn(&spawn))
        {
            entry.obs_build = None;
        }
        self.outcomes
            .run(package, instance, &spawn, crate::outcomes::Run::Pending);
        entry.spawn_record = Some(spawn);
        entry.clear_dispatch_intent_duplicate_of_spawn();
        entry.revoked_at = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    pub(crate) fn started_rollback(&self) -> impl FnOnce(&mut Self, &QueueEntry) + use<> {
        let first =
            (self.decisions.len() == DECISION_LEDGER_CAP).then(|| self.decisions[0].clone());
        move |queue, before| {
            queue.decisions.pop();
            if let Some(first) = first {
                queue.decisions.insert(0, first);
            }
            if let Some(row) = queue.entries.iter_mut().find(|row| {
                row.matches_identity_target(&before.target, &before.package, &before.instance)
            }) {
                row.status = "pending".into();
                row.run_generation = before.run_generation;
                row.cancellation.clone_from(&before.cancellation);
                row.obs_build.clone_from(&before.obs_build);
                row.obs_submission.clone_from(&before.obs_submission);
                row.blocked_ocr.clone_from(&before.blocked_ocr);
                row.revoked_at.clone_from(&before.revoked_at);
            }
        }
    }

    pub(crate) fn vacant_spawn(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
    ) -> Result<usize, QueueError> {
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if let Some(existing) = &self.entries[at].spawn_record {
            // The instance rides the error like `no_entry_error`:
            // a bare package is ambiguous when two instances of
            // one package are queued.
            return Err(QueueError(format!(
                "cannot record spawn for {package:?} (instance {instance:?}): a live spawn already exists (run {})",
                existing.run_id
            )));
        }
        Ok(at)
    }

    /// Restore a spawn record taken by `take_spawn_for_route` after
    /// a routing failure that mutated nothing (see
    /// `route_and_clear_spawn` in pipeline.rs): the spawn comes
    /// back together with the revocation timestamp the clear
    /// took, so the attestation window keeps running from the
    /// original revoke instead of restarting. `record_spawn_for`
    /// alone cannot do this: a fresh spawn supersedes any earlier
    /// revoke and clears `revoked_at`, so restoring through it
    /// would lose the deadline. In dry-run, records the would-do
    /// and mutates the shadow preview, like every other queue mutator.
    /// `restore_spawn_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn restore_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        revoked_at: Option<String>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.restore_spawn_for_target(&target, package, instance, spawn, revoked_at, dry_run)
    }

    pub fn restore_spawn_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        revoked_at: Option<String>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.restore_spawn_for_at(
            target,
            package,
            instance,
            spawn,
            revoked_at,
            now_iso(),
            dry_run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore_spawn_for_at(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        revoked_at: Option<String>,
        updated_at: String,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("restore spawn for {package}")) {
            return Ok(());
        }
        let at = self.vacant_spawn(target, package, instance)?;
        if spawn.backend == AgentBackend::Muse {
            self.pending_target_cleanups
                .retain(|c| c.run_id != spawn.run_id);
        }
        self.outcomes
            .run(package, instance, &spawn, crate::outcomes::Run::Pending);
        let entry = &mut self.entries[at];
        entry.spawn_record = Some(spawn);
        entry.clear_dispatch_intent_duplicate_of_spawn();
        entry.revoked_at = revoked_at;
        entry.updated_at = updated_at;
        Ok(())
    }

    /// Record that the spawn's worker provably finished: an
    /// outcome was collected, so any park routing leaves behind
    /// (cap-stopped, settlement deferred) is awaiting filing,
    /// not a live worker. Persisted so the dispatcher frees
    /// the concurrency slot across cycles; the spawn record
    /// itself stays as filing evidence.
    pub(crate) fn mark_spawn_finished(
        &mut self,
        original: &QueueEntry,
        dry: &DryRun,
    ) -> Result<(), QueueError> {
        if self.namespace_matches(dry)
            && let Some(spawn) = self
                .entries
                .iter_mut()
                .find(|e| {
                    e.matches_identity_target(
                        &original.target,
                        &original.package,
                        &original.instance,
                    ) && e.spawn_record == original.spawn_record
                })
                .and_then(|e| e.spawn_record.as_mut())
            && !spawn.finished
        {
            spawn.finished = true;
            self.save(dry)?;
        }
        Ok(())
    }

    pub(crate) fn defer_settlement(
        &mut self,
        original: &QueueEntry,
        dry: &DryRun,
    ) -> Result<(), QueueError> {
        // A heartbeat alone would turn a stale lock into a content-silent one.
        if self.namespace_matches(dry)
            && let Some(spawn) = self
                .entries
                .iter_mut()
                .find(|e| {
                    e.matches_identity_target(
                        &original.target,
                        &original.package,
                        &original.instance,
                    ) && e.spawn_record == original.spawn_record
                })
                .and_then(|e| e.spawn_record.as_mut())
            && (!spawn.finished || (!spawn.backend.is_handover() && !spawn.settlement_deferred))
        {
            // The collected outcome proves the worker finished;
            // the deferred park is awaiting settlement, not a
            // live worker holding a concurrency slot.
            spawn.finished = true;
            if !spawn.backend.is_handover() {
                spawn.settlement_deferred = true;
            }
            self.save(dry)?;
        }
        Ok(())
    }

    pub(crate) fn obs_entry_mut(&mut self, original: &QueueEntry) -> Option<&mut QueueEntry> {
        let position = self.entries.iter().position(|e| {
            e.matches_identity_target(&original.target, &original.package, &original.instance)
                && e.upstream_version == original.upstream_version
                && e.spawn_record.is_some()
                && e.spawn_record == original.spawn_record
                && e.obs_submission == original.obs_submission
                && e.obs_build == original.obs_build
        })?;
        self.bump_entries_shape();
        self.entries.get_mut(position)
    }

    pub(crate) fn publish_obs_build(
        &mut self,
        original: &QueueEntry,
        sample: crate::obs_build::Observation,
        dry_run: &DryRun,
    ) {
        if !self.namespace_matches(dry_run) {
            return;
        }
        if let Some(entry) = self.obs_entry_mut(original) {
            entry.obs_build = Some(sample);
        }
    }

    /// Persist a crash disposition collect proved for the
    /// standing spawn run, so a deferred routing (broker
    /// quiescence) cannot lose it when the container later
    /// reads Gone beside a completion file. Returns whether
    /// the record changed.
    pub(crate) fn record_spawn_crash_reason(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, "record spawn crash reason") {
            return false;
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.matches_identity_target(target, package, instance))
        else {
            return false;
        };
        let Some(spawn) = entry
            .spawn_record
            .as_mut()
            .filter(|spawn| spawn.run_id == run_id)
        else {
            return false;
        };
        if spawn.crash_reason.as_deref() == Some(reason) {
            return false;
        }
        spawn.crash_reason = Some(reason.to_string());
        entry.updated_at = now_iso();
        true
    }

    /// Clear the live-executor spawn record for the (package,
    /// instance) pair (reclaim integration): reclaiming a stale lock
    /// re-queues the entry, and
    /// a lingering spawn record would refuse the next spawn
    /// (`record_spawn_for` fails closed on a live spawn). Returns
    /// the cleared spawn's handover path, if it had one, so the
    /// caller can remove the orphaned handover file. In dry-run,
    /// records the would-do and mutates the shadow preview, like every other
    /// queue mutator.
    /// The run worktree's build cache goes only for a confirmed-
    /// terminal run (see `run_worktree_cleanup_safe`): a still-
    /// running worker keeps its cache, and the cleanup defers
    /// to the reclaim sweep (see `sweep_pending_target_cleanups`)
    /// instead of racing the live build.
    /// `clear_spawn_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn clear_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<Option<String>, QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.clear_spawn_for_target(&target, package, instance, dry_run)
    }

    pub fn clear_spawn_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<Option<String>, QueueError> {
        match self.clear_spawn_deferrable(target, package, instance, dry_run)? {
            SpawnClear::Cleared(path) => Ok(path),
            // Single-entry callers keep the error: the spawn
            // stands and the caller must not proceed as if
            // it cleared. Loop callers (collect, reclaim)
            // take the distinct deferral instead.
            SpawnClear::BrokerBusy(run_id) => Err(QueueError(format!(
                "broker operation for run {run_id} still in flight; keeping the spawn record"
            ))),
        }
    }

    /// `clear_spawn_for` with the broker-busy outcome as a
    /// distinct deferral for loop callers.
    pub(crate) fn clear_spawn_deferrable(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<SpawnClear, QueueError> {
        let spawn = match self.take_spawn_for(target, package, instance, dry_run)? {
            SpawnTake::Taken(spawn, _) => *spawn,
            SpawnTake::Absent => return Ok(SpawnClear::Cleared(None)),
            SpawnTake::BrokerBusy(run_id) => return Ok(SpawnClear::BrokerBusy(run_id)),
        };
        if dry_run.live()
            && !self.shadow
            && self.lock_file.is_some()
            && let Some(entry) = self.find_for_target(target, package, instance)
        {
            crate::worker_log::finish(entry, &spawn.run_id);
        }
        self.cleanup_spawn_target(&spawn, dry_run);
        Ok(SpawnClear::Cleared(spawn.handover_path))
    }

    pub(crate) fn take_spawn_for_route(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<SpawnTake, QueueError> {
        let taken = self.take_spawn_for(target, package, instance, dry_run)?;
        // The routing or reclaim save must include a retry if we crash before cleanup.
        if let SpawnTake::Taken(spawn, _) = &taken
            && spawn.backend == AgentBackend::Muse
        {
            for path in spawn.handover_paths() {
                self.stage_target_cleanup(&spawn.run_id, &path);
            }
        }
        Ok(taken)
    }

    pub(crate) fn take_spawn_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<SpawnTake, QueueError> {
        if !self.state_allowed(dry_run, &format!("clear spawn for {package}")) {
            return Ok(SpawnTake::Absent);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.cancelling() {
            return Err(QueueError("cancellation pending".into()));
        }
        // Quiesce before taking the record: a broker mutation
        // still executing must land (or report unconfirmed)
        // before the spawn record clears, never beside the
        // clear. Unconfirmed is a distinct deferral, not an
        // error: the record stands for the next cycle's
        // retry and the caller skips this entry instead of
        // aborting the whole collect/reclaim loop. The
        // mutable entry stays valid across the free broker
        // calls, so the take reuses it.
        if dry_run.live()
            && !self.shadow
            && let Some(spawn) = &entry.spawn_record
            && crate::worker_broker::in_flight(&spawn.run_id)
            && !crate::worker_broker::abandon(&spawn.run_id)
        {
            // The record stands for the retry, but egress
            // cuts now, like the post-take deferral below:
            // cutting egress never waits on the quiesce.
            crate::worker_egress::abandon(&spawn.run_id);
            return Ok(SpawnTake::BrokerBusy(spawn.run_id.clone()));
        }
        let Some(mut spawn) = entry.spawn_record.take() else {
            return Ok(SpawnTake::Absent);
        };
        // The one spawn-clearing funnel: collect routing,
        // reclaim requeue and cancellation escalation all take
        // the spawn here, so the run's worker broker stops
        // here too — a cleared run authorizes no further OBS
        // operation, whichever path cleared it. The broker is
        // a live external action: a shadow take updates only
        // the preview spawn and stops nothing, or previewing a
        // reclaim would kill the live run's broker and socket.
        if dry_run.live() && !self.shadow {
            let broker_quiesced = crate::worker_broker::abandon(&spawn.run_id);
            crate::worker_egress::abandon(&spawn.run_id);
            if !broker_quiesced {
                // Unconfirmed: an operation that started after
                // the pre-take quiesce check is still executing.
                // Restore the record and defer the take, so no
                // caller routes or clears beside the mutation;
                // the next cycle retries the take. The egress
                // proxy already stopped: cutting egress never
                // waits on the broker quiesce.
                let run_id = spawn.run_id.clone();
                entry.spawn_record = Some(spawn);
                return Ok(SpawnTake::BrokerBusy(run_id));
            }
        }
        // The taken spawn carries the matching intent's
        // identity unioned in before the intent record drops:
        // a caller restoring or inspecting the taken record
        // sees the pair's full identity set.
        let matching = entry
            .dispatch_intents()
            .into_iter()
            .find(|intent| intent.run_id == spawn.run_id);
        let mut intent_anchor = None;
        if let Some(intent) = &matching {
            spawn.union_intent_identity(intent);
            intent_anchor = intent.revoked_at.clone();
        }
        entry.remove_dispatch_intent_run(&spawn.run_id);
        // The spawn is gone, so the attestation window is moot:
        // a later spawn starts its own window from its own
        // revoke, never from this run's. The taken anchor is
        // the earliest of the entry and intent anchors, so a
        // restore keeps the original window.
        let revoked_at = match (entry.revoked_at.take(), intent_anchor) {
            (Some(entry_anchor), Some(intent_anchor)) => {
                match (entry_anchor.parse::<u64>(), intent_anchor.parse::<u64>()) {
                    (Ok(entry_at), Ok(intent_at)) if intent_at < entry_at => Some(intent_anchor),
                    _ => Some(entry_anchor),
                }
            }
            (entry_anchor, intent_anchor) => entry_anchor.or(intent_anchor),
        };
        entry.updated_at = now_iso();
        self.outcomes
            .run(package, instance, &spawn, crate::outcomes::Run::Unknown);
        Ok(SpawnTake::Taken(Box::new(spawn), revoked_at))
    }

    pub(crate) fn cleanup_spawn_target(&mut self, spawn: &SpawnRecord, dry_run: &DryRun) {
        // The pending-list mutation is state and the deletion
        // external: a namespace mismatch in either direction
        // does neither, so live memory never gains a preview
        // cleanup and the preview never loses one to live.
        if !self.namespace_matches(dry_run) {
            if dry_run.live() {
                eprintln!(
                    "refusing live target cleanup on dry-run shadow {}",
                    self.path
                );
            } else {
                dry_run.allow("clean run worktree target");
            }
            return;
        }
        // A cleared Muse spawn's worktree is dead: the run id
        // is never reused (see `new_run_id`), so no later run
        // re-enters it — drop its build cache here, at the one
        // spawn-clearing funnel, instead of leaving a
        // multi-gigabyte `target/` per finished run. Only the
        // Muse backend clones into a data-dir worktree (see
        // `render_muse_brief`); the external backend works
        // container-locally and owns no daemon-side worktree,
        // and an opencode spawn has none either. Best-effort:
        // a cleanup failure never fails the clear — the spawn
        // record is already taken, the failure is logged by the
        // helper, and the cleanup is recorded for the reclaim
        // sweep instead of being lost (see
        // `sweep_pending_target_cleanups`).
        // The build cache goes only once the run is confirmed
        // terminal: the handover file reads `completed`,
        // `collected`, or `failed` for the matching run (the
        // watcher attesting the worker stopped), or the file is
        // gone (never claimed, or removed as unclaimed — no
        // worker can exist). A completion sidecar proves nothing
        // on its own, and a file naming another run proves
        // nothing about this one. A file still `revoked`,
        // `requested`, or claimed proves only that the daemon
        // published the revoke; the watcher may not have observed
        // it yet and the worker may still be mid-build, so
        // deleting `target/` under it would race the live Cargo
        // build. An unconfirmed run defers: the cleanup is
        // recorded on the queue and the reclaim sweep deletes it
        // once the watcher reports the terminal stop (see
        // `sweep_pending_target_cleanups`).
        // A spawn with no handover path cannot be confirmed
        // terminal: there is no file to re-check, so the cache
        // stays and nothing is recorded for the sweep — the
        // sweep could never confirm a run with no file. Only a
        // pre-handover record loads with None; `new_muse`
        // always records a path.
        if spawn.backend == AgentBackend::Muse {
            if self
                .pending_collection
                .as_ref()
                .is_some_and(|p| p.spawn.run_id == spawn.run_id)
            {
                return;
            }
            self.pending_target_cleanups
                .retain(|c| c.run_id != spawn.run_id);
            // Every recorded handover path (the union set the
            // taken spawn carries) must confirm terminal: a
            // live file at a second recorded path is the same
            // mid-build race as at the primary.
            let paths = spawn.handover_paths();
            let terminal = !paths.is_empty()
                && paths.iter().all(|path| {
                    crate::handover::run_worktree_cleanup_safe(
                        std::path::Path::new(path),
                        &spawn.run_id,
                    )
                });
            if terminal {
                match crate::handover::handover_data_dir(self) {
                    Ok(dir) => {
                        if !crate::handover::remove_run_worktree_target(
                            &dir,
                            &spawn.run_id,
                            dry_run,
                        ) {
                            // A transient deletion failure keeps
                            // the retry: the sweep re-checks the
                            // (still terminal) handover next cycle
                            // and deletes the cache then, instead
                            // of leaking it forever.
                            for path in &paths {
                                self.record_pending_target_cleanup(
                                    &spawn.run_id,
                                    path,
                                    "target deletion failed",
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "failed to clean run worktree target for {}: {e}",
                            spawn.run_id
                        );
                        // A data-dir resolution failure is transient:
                        // keep the retry instead of dropping the
                        // cleanup — the sweep re-resolves the dir
                        // next cycle and deletes the cache then.
                        // Without the entry the cache would leak:
                        // the spawn is already taken, so nothing
                        // else re-checks it.
                        for path in &paths {
                            self.record_pending_target_cleanup(
                                &spawn.run_id,
                                path,
                                "data-dir resolution failed",
                            );
                        }
                    }
                }
            } else if !paths.is_empty() {
                for path in paths.iter().filter(|path| {
                    !crate::handover::run_worktree_cleanup_safe(
                        std::path::Path::new(path),
                        &spawn.run_id,
                    )
                }) {
                    self.record_pending_target_cleanup(
                        &spawn.run_id,
                        path,
                        "handover not yet terminal",
                    );
                }
            } else {
                eprintln!(
                    "keeping run worktree target for run {}: no handover file to confirm terminality",
                    spawn.run_id
                );
            }
        }
    }

    /// The deferred run-worktree cleanups waiting for the reclaim
    /// sweep: one entry per Muse run whose cache deletion could
    /// not finish when the spawn was cleared. Test-only:
    /// production code reads the field directly in the sweep.
    // Exclude the winning spawn from the write, but retain its cleanup in memory
    // until the write succeeds and refresh_loaded_snapshots commits that choice.
    pub(crate) fn committed_target_cleanups(&self) -> Vec<PendingTargetCleanup> {
        if self.pending_target_cleanups.is_empty() {
            return Vec::new();
        }
        let live: std::collections::HashSet<_> = self
            .entries
            .iter()
            .filter_map(|e| e.spawn_record.as_ref().map(|s| s.run_id.as_str()))
            .collect();
        self.pending_target_cleanups
            .iter()
            .filter(|c| !live.contains(c.run_id.as_str()))
            .cloned()
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn pending_target_cleanups(&self) -> &[PendingTargetCleanup] {
        &self.pending_target_cleanups
    }

    /// Record a deferred run-worktree cleanup: the run's cache
    /// deletion could not finish now, so the sweep retries it
    /// next cycle (see `sweep_pending_target_cleanups`). One
    /// entry per (run, handover path) — a run recorded at
    /// several paths defers on each, and the sweep deletes
    /// only when every path confirms terminal. The reason
    /// names why it deferred, so the log line states the
    /// actual cause on every path.
    pub(crate) fn record_pending_target_cleanup(
        &mut self,
        run_id: &str,
        handover_path: &str,
        reason: &str,
    ) {
        if self.stage_target_cleanup(run_id, handover_path) {
            eprintln!("deferring run worktree target cleanup for run {run_id}: {reason}");
        }
    }

    pub(crate) fn stage_target_cleanup(&mut self, run_id: &str, handover_path: &str) -> bool {
        if self
            .pending_target_cleanups
            .iter()
            .any(|pending| pending.run_id == run_id && pending.handover_path == handover_path)
        {
            return false;
        }
        self.pending_target_cleanups.push(PendingTargetCleanup {
            run_id: run_id.to_string(),
            handover_path: handover_path.to_string(),
        });
        true
    }

    /// Sweep the deferred run-worktree cleanups (see
    /// `clear_spawn_for`): a run whose cache deletion could not
    /// finish when the spawn was cleared is re-checked here, once
    /// per reclaim cycle. A run the watcher has since stopped
    /// (`failed`, `completed`, `collected`, or its file gone)
    /// has its `target/` deleted and leaves the list;
    /// a run still unconfirmed stays pending — the cache leaks
    /// rather than racing a live build, and a permanently
    /// unreadable file never cleans up (it stays for human
    /// triage). A deletion that fails transiently stays pending
    /// too: the retry is kept, not discarded, so the next cycle
    /// deletes the cache once the failure heals. Deletions are
    /// external actions through the `allow` gate, unlike state
    /// mutators: in dry-run nothing is deleted and nothing
    /// leaves the list, shadow included.
    pub(crate) fn sweep_pending_target_cleanups(&mut self, dry_run: &DryRun) {
        if self.pending_target_cleanups.is_empty() || self.pending_collection.is_some() {
            return;
        }
        // Deletion is external (the `allow` gate), but the
        // namespace must also match: a live call on the shadow
        // store deletes nothing and drains no preview list.
        if dry_run.live() && self.shadow {
            eprintln!(
                "refusing live target-cleanup sweep on dry-run shadow {}",
                self.path
            );
            return;
        }
        if !dry_run.allow("sweep deferred run worktree target cleanups") {
            return;
        }
        let dir = match crate::handover::handover_data_dir(self) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("failed to sweep deferred run worktree target cleanups: {e}");
                return;
            }
        };
        let pending = std::mem::take(&mut self.pending_target_cleanups);
        let mut kept = Vec::new();
        let mut cleaned = 0;
        // A guarded claim may still win an unsaved reclaim.
        let provisional: std::collections::HashSet<_> = self
            .merge_baselines
            .values()
            .filter_map(|baseline| match baseline {
                EntryMergeBaseline::StaleRequeue(run) => run.as_deref(),
                EntryMergeBaseline::Adopted { prior, .. } => {
                    prior.spawn_record.as_ref().map(|s| s.run_id.as_str())
                }
            })
            .collect();
        // A run deferred on several recorded paths deletes
        // only when every one confirms terminal: one path
        // attesting the stop does not prove the worker at a
        // second recorded path stopped.
        let mut run_paths_safe: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        for cleanup in &pending {
            let safe = crate::handover::run_worktree_cleanup_safe(
                std::path::Path::new(&cleanup.handover_path),
                &cleanup.run_id,
            );
            *run_paths_safe.entry(cleanup.run_id.clone()).or_insert(true) &= safe;
        }
        let mut deleted_runs: std::collections::HashSet<String> = std::collections::HashSet::new();
        for cleanup in pending {
            if provisional.contains(cleanup.run_id.as_str())
                || self
                    .pending_collection
                    .as_ref()
                    .is_some_and(|p| p.spawn.run_id == cleanup.run_id)
                || self
                    .pending_marks
                    .iter()
                    .any(|mark| mark.run_id == cleanup.run_id && mark.path == cleanup.handover_path)
            {
                kept.push(cleanup);
                continue;
            }
            if run_paths_safe
                .get(cleanup.run_id.as_str())
                .copied()
                .unwrap_or(false)
            {
                if deleted_runs.contains(cleanup.run_id.as_str()) {
                    // Already deleted under this run's first
                    // path entry; the rest clear with it.
                    continue;
                }
                if crate::handover::remove_run_worktree_target(&dir, &cleanup.run_id, dry_run) {
                    deleted_runs.insert(cleanup.run_id.clone());
                    cleaned += 1;
                } else {
                    // A transient deletion failure keeps the
                    // retry: the entry stays pending for the
                    // next cycle instead of discarding a cleanup
                    // that never happened.
                    kept.push(cleanup);
                }
            } else {
                kept.push(cleanup);
            }
        }
        self.pending_target_cleanups = kept;
        if cleaned > 0 {
            eprintln!("swept {cleaned} deferred run worktree target cleanups");
        }
    }

    /// Every handover path that may hold `run_id`'s request:
    /// the recorded paths (spawn record, orphan record, and
    /// `extra_recorded` — a refused spawn the entry never
    /// recorded) plus the fallback derived in this store's
    /// own handover namespace (`handover` live,
    /// `handover.dry-run` shadow), deduplicated. The one
    /// path set every revoke authority (dispatcher, reclaim
    /// and its shadow preview, takeover, refresh retire)
    /// resolves, so a file at either location never survives
    /// a record clearing and a shadow preview never reads
    /// the live fallback as Gone beside an uninspected
    /// shadow file. Empty only when no recorded path stands
    /// and the derived path cannot be derived — the caller
    /// treats that as unresolved and keeps the record, never
    /// as "no handover to revoke"; a recorded path standing
    /// alone resolves on it even when the derived path is
    /// underivable. A distinct run's recorded path is never
    /// returned for this run.
    /// `orphan_handover_paths_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn orphan_handover_paths_for(
        &self,
        package: &str,
        instance: &str,
        run_id: &str,
        extra_recorded: Option<&str>,
    ) -> Vec<String> {
        if self.ambiguous_identity(package, instance) {
            return Vec::new();
        }
        let target = self.unambiguous_target(package, instance);
        self.orphan_handover_paths_for_target(&target, package, instance, run_id, extra_recorded)
    }

    pub fn orphan_handover_paths_for_target(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        extra_recorded: Option<&str>,
    ) -> Vec<String> {
        let mut paths =
            self.recorded_handover_paths_for(target, package, instance, run_id, extra_recorded);
        if let Ok(dir) = self.handover_dir()
            && let Some(path) = crate::handover::derived_handover_path_in(&dir, run_id)
        {
            let path = path.to_string_lossy().into_owned();
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
    }

    /// The separately recorded handover paths for `run_id`
    /// (spawn record, matching dispatch intent, and
    /// `extra_recorded`), deduplicated, with no derived
    /// fallback: the recorded set `orphan_handover_paths_for`
    /// pairs with the namespace-derived fallback. A distinct
    /// run's recorded path is never returned for this run.
    pub(crate) fn recorded_handover_paths_for(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        extra_recorded: Option<&str>,
    ) -> Vec<String> {
        let mut paths: Vec<String> = Vec::new();
        let mut push = |path: &str| {
            if !paths.iter().any(|p| p == path) {
                paths.push(path.to_string());
            }
        };
        if let Some(entry) = self.find_for_target(target, package, instance) {
            // The union recorded set for this run: spawn and
            // matching intent, primary and extra paths alike.
            if let Some(spawn) = &entry.spawn_record
                && spawn.run_id == run_id
            {
                for path in spawn.handover_paths() {
                    push(&path);
                }
            }
            if let Some(intent) = entry
                .dispatch_intents()
                .into_iter()
                .find(|intent| intent.run_id == run_id)
            {
                for path in intent.handover_paths() {
                    push(&path);
                }
            }
        }
        if let Some(path) = extra_recorded {
            push(path);
        }
        paths
    }

    /// The `orphan_handover_paths_for` set with the resolved
    /// namespace handover directory itself, for the liveness
    /// read that pairs with the derived fallback: the
    /// live-unclaimed predicate and the reclaim backend peek
    /// share it, so neither pairs a file from one namespace
    /// with the other namespace's watcher liveness.
    pub(crate) fn namespace_handover_paths_for(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
    ) -> (Vec<String>, Result<std::path::PathBuf, std::io::Error>) {
        (
            self.orphan_handover_paths_for_target(target, package, instance, run_id, None),
            self.handover_dir(),
        )
    }

    /// The run id of the entry's live-executor spawn, if one is
    /// recorded: the expected run every revoke read checks its
    /// handover file against. With no spawn, the primary
    /// dispatch intent's run. `None` when neither stands.
    /// `spawn_run_id_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn spawn_run_id_for(&self, package: &str, instance: &str) -> Option<String> {
        if self.ambiguous_identity(package, instance) {
            return None;
        }
        let target = self.unambiguous_target(package, instance);
        self.spawn_run_id_for_target(&target, package, instance)
    }

    pub fn spawn_run_id_for_target(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
    ) -> Option<String> {
        let entry = self.find_for_target(target, package, instance)?;
        entry
            .spawn_record
            .as_ref()
            .map(|spawn| spawn.run_id.clone())
            .or_else(|| {
                entry
                    .dispatch_intent
                    .as_ref()
                    .map(|intent| intent.run_id.clone())
            })
    }

    /// When `run_id`'s handover was first revoked (epoch
    /// seconds), if its attestation window is running: the
    /// run's own anchor — an orphan intent's `revoked_at`,
    /// else the entry anchor for the spawn run. A distinct
    /// intent never inherits another run's anchor, expired
    /// or not: its window starts at its own first revoke. An
    /// unparsable value reads as no window, so the next
    /// reclaim starts a fresh one instead of clearing a run
    /// on a corrupt clock.
    pub(crate) fn revoked_at_for(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
    ) -> Option<u64> {
        let entry = self.find_for_target(target, package, instance)?;
        if let Some(intent) = entry
            .dispatch_intents()
            .into_iter()
            .find(|intent| intent.run_id == run_id)
            && intent.revoked_at.is_some()
        {
            return intent
                .revoked_at
                .as_deref()
                .and_then(|at| at.parse::<u64>().ok());
        }
        let spawn_run = entry.spawn_record.as_ref().map(|s| s.run_id.as_str());
        if spawn_run == Some(run_id)
            || (spawn_run.is_none() && !entry.has_dispatch_intent_run(run_id))
        {
            return entry
                .revoked_at
                .as_deref()
                .and_then(|at| at.parse::<u64>().ok());
        }
        None
    }

    /// Record the revoke time that starts `run_id`'s
    /// attestation window: on the run's orphan intent when
    /// one stands, and on the entry anchor when the run is
    /// the spawn run (the collect/reclaim spawn readers key
    /// on it). In dry-run, records the would-do and mutates
    /// the shadow preview, like every other queue mutator.
    /// The cycle-end save persists it, so the window
    /// survives daemon restarts.
    pub(crate) fn set_revoked_at_for(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record revoke time for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        let mut anchored = false;
        if let Some(intent) = &mut entry.dispatch_intent
            && intent.run_id == run_id
        {
            intent.revoked_at = Some(now.to_string());
            anchored = true;
        }
        for intent in entry
            .dispatch_orphans
            .iter_mut()
            .filter(|intent| intent.run_id == run_id)
        {
            intent.revoked_at = Some(now.to_string());
            anchored = true;
        }
        if !anchored
            || entry
                .spawn_record
                .as_ref()
                .is_some_and(|spawn| spawn.run_id == run_id)
        {
            entry.revoked_at = Some(now.to_string());
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// How long the attestation wait for a revoked run with an
    /// unattested completion sidecar has been running, in seconds:
    /// the longer of the sidecar's own age and the time since the
    /// first revocation. The wait is capped by the persisted
    /// first revocation time — a sidecar whose mtime is refreshed
    /// (or dated in the future) cannot extend the window past the
    /// deadline — and by the sidecar's own age, so a sidecar
    /// already older than the window at revoke time escalates at
    /// once. Anchors `revoked_at` on the first park when nothing
    /// anchored it yet, like `park_revoked_for_attestation`, so
    /// the cap survives daemon restarts. In dry-run the anchor
    /// records in the shadow preview only.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revoked_sidecar_wait_elapsed_secs(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        sidecar_age_secs: u64,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<u64, QueueError> {
        let since_revoke = match self.revoked_at_for(target, package, instance, run_id) {
            Some(revoked_at) => now.saturating_sub(revoked_at),
            None => {
                self.set_revoked_at_for(target, package, instance, run_id, now, dry_run)?;
                0
            }
        };
        Ok(sidecar_age_secs.max(since_revoke))
    }

    /// Park a newer-version refresh whose retained spawn
    /// cannot be retired safely: escalate the entry with the
    /// reason and keep the spawn for triage, so the anomaly
    /// reaches a human instead of being cleared silently. A
    /// repeat park on the same escalation is a no-op — the
    /// question is already asked, and re-escalating would
    /// journal it every poll. A terminal entry (done,
    /// cancelled) cannot escalate through `escalate_for` by
    /// design, so it escalates inline, like the
    /// declined-filing gate in `add`: a log-only park would
    /// wedge every refresh with no escalation, notification,
    /// or journal event for triage to act on. The park clears
    /// any attestation anchor (`revoked_at`): the clock is
    /// set by the first clean revoke after triage clears the
    /// anomaly, so triage time never consumes the window and
    /// a completion landing after the fix still gets the full
    /// window to attest.
    pub(crate) fn park_refresh_for_triage(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        reason: &str,
        dry_run: &DryRun,
    ) {
        // The anchor clears on the matching namespace, shadow
        // included: a seeded preview entry parked for triage
        // must not keep the live revoke time, or the next
        // attestation wait counts from before triage instead
        // of the first clean revoke. A mismatched gate clears
        // nothing in either direction.
        if self.namespace_matches(dry_run)
            && let Some(entry) = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity_target(target, package, instance))
        {
            entry.revoked_at = None;
            if let Some(intent) = &mut entry.dispatch_intent {
                intent.revoked_at = None;
            }
            for intent in &mut entry.dispatch_orphans {
                intent.revoked_at = None;
            }
        }
        let already = self
            .find_for_target(target, package, instance)
            .is_some_and(|entry| {
                entry.status == "escalated" && entry.escalation_reason.as_deref() == Some(reason)
            });
        if already {
            eprintln!("refresh: {package}: {reason}; parking the refresh");
            return;
        }
        let Some(at) = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(target, package, instance))
        else {
            eprintln!("refresh: {package}: {reason}; no entry to escalate, parking the refresh");
            return;
        };
        let terminal = self.entries[at].status == "done"
            || self.entries[at].cancelled()
            || self.entries[at].cancelling();
        if !terminal {
            if let Err(e) = self.escalate_for_target(target, package, instance, reason, dry_run) {
                eprintln!(
                    "refresh: {package}: {reason}; cannot escalate ({e}), parking the refresh"
                );
            }
            return;
        }
        if !self.state_allowed(dry_run, &format!("escalate {package}: {reason}")) {
            let event = NotifyEvent::blocked_package(&self.entries[at], reason);
            self.notifier.notify(&event);
            return;
        }
        let from = Self::board_phase(&self.entries[at]);
        let entry = &mut self.entries[at];
        entry.status = "escalated".to_string();
        entry.pending_filing = None;
        entry.testing = false;
        entry.escalation_reason = Some(reason.to_string());
        entry.escalated_at = Some(now_iso());
        if let Some(handoff) = &mut entry.handoff {
            handoff.decision_revision = new_decision_revision();
        }
        entry.lock = None;
        // The action intent stands through the park: the next
        // poll's identical newer candidate misses the
        // equal-version park, and the retained intent parks it
        // again. Dispatch intent-only residue stands too, like
        // `escalate_with_handoff_for`: the park exists because
        // the orphan could not be retired, so its only record
        // must survive for reclaim/dispatch to stop it.
        entry.clear_dispatch_intent_duplicate_of_spawn();
        entry.updated_at = now_iso();
        let event = NotifyEvent::blocked_package(entry, reason);
        let marker = event.escalation_marker();
        let already_notified = entry.escalation_notified.as_ref() == marker.as_ref();
        let worker = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.worker.clone())
            .unwrap_or_default();
        let ask = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.unknown.clone());
        let options = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.options.clone())
            .unwrap_or_default();
        if !already_notified && self.notifier.notify(&event) {
            entry.escalation_pending = marker;
        }
        let mut journal = QueueEvent::now(
            &entry.package,
            &entry.instance,
            from,
            "waiting-user",
            "escalated",
            &worker,
        );
        journal.blocker = Some(reason.to_string());
        journal.ask = ask;
        journal.options = options;
        self.push_event(at, journal);
    }

    /// The bounded attestation window for a revoked run without a
    /// completion sidecar: park the entry (keep the spawn, so a
    /// completion landing just after the revoke probe still
    /// reaches collect) while the window runs from the revoke,
    /// clear it after. Returns true when the caller should park
    /// and false when it should fall through to the normal stale
    /// disposition. Sets `revoked_at` on the first park so the
    /// window survives daemon restarts; a later park keeps the
    /// original timestamp, so the window never extends.
    pub(crate) fn park_revoked_for_attestation(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        run_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        match self.revoked_at_for(target, package, instance, run_id) {
            Some(revoked_at)
                if now.saturating_sub(revoked_at) > crate::handover::ATTESTATION_WINDOW_SECS =>
            {
                Ok(false)
            }
            Some(_) => Ok(true),
            None => {
                self.set_revoked_at_for(target, package, instance, run_id, now, dry_run)?;
                Ok(true)
            }
        }
    }

    // Stage alongside the spawn: the routing save persists both or neither.
    pub(crate) fn remember_blocked_ocr(
        &mut self,
        entry: &QueueEntry,
        verdict: &OcrVerdict,
        completion_tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!("record blocked OCR summary for {}", entry.package),
        ) {
            return Ok(());
        }
        verdict.validate().map_err(QueueError)?;
        let stored = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(&entry.target, &entry.package, &entry.instance))
            .ok_or_else(|| Self::no_entry_error(&entry.package, &entry.instance))?;
        if verdict.kind() != OcrVerdictKind::NoGo
            || verdict.tree() != completion_tree
            || !crate::worker::valid_gate_stamp_tree(completion_tree)
        {
            return Err(QueueError(
                "blocked OCR verdict does not match a valid completion tree".into(),
            ));
        }
        stored.ocr_verdict = None;
        stored.blocked_ocr = Some(OcrSummary::blocked(
            &verdict
                .clone()
                .with_provenance(EvidenceProvenance::Attested),
        ));
        stored.updated_at = now_iso();
        Ok(())
    }

    // Restoring an existing run is not a new spawn: undo its staged summary too.
    pub(crate) fn rollback_collect_spawn(
        &mut self,
        original: &QueueEntry,
        spawn: SpawnRecord,
        revoked_at: Option<String>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        let staged = self
            .find_for_target(&original.target, &original.package, &original.instance)
            .is_some_and(|e| e.blocked_ocr.is_some());
        self.restore_spawn_for_at(
            &original.target,
            &original.package,
            &original.instance,
            spawn,
            revoked_at,
            original.updated_at.clone(),
            dry_run,
        )?;
        if !staged || !self.namespace_matches(dry_run) {
            return Ok(());
        }
        let stored = self
            .entries
            .iter_mut()
            .find(|e| {
                e.matches_identity_target(&original.target, &original.package, &original.instance)
            })
            .ok_or_else(|| Self::no_entry_error(&original.package, &original.instance))?;
        stored.blocked_ocr.clone_from(&original.blocked_ocr);
        stored.ocr_verdict.clone_from(&original.ocr_verdict);
        stored.updated_at.clone_from(&original.updated_at);
        Ok(())
    }

    /// Record the OCR verdict for the (package, instance) pair,
    /// bound to the tree key the caller passes.
    /// Matches strictly (see `QueueEntry::matches_identity`), so a
    /// verdict lands on the entry that built the filing, never
    /// another instance's entry for the same package. The verdict
    /// is re-validated here — a hand-built or deserialized
    /// contradictory verdict is refused — and refused when its
    /// tree is not the passed `tree`: the caller passes the
    /// filing's tree, so a verdict on another tree never binds to
    /// this filing. In dry-run, records the
    /// would-do and mutates the shadow preview, like every other
    /// queue mutator.
    /// `record_ocr_verdict_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_ocr_verdict(
        &mut self,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_ocr_verdict_target(&target, package, instance, verdict, tree, dry_run)
    }

    pub fn record_ocr_verdict_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        // The daemon stamps provenance at record time, capped at
        // attested: a verdict file claiming `proven` (or carrying
        // daemon evidence) records as the grader-reported claim
        // it is, evidence stripped. Only the daemon grader path
        // records proven, through `record_daemon_ocr_verdict`.
        let verdict = verdict.with_provenance(EvidenceProvenance::Attested);
        self.record_ocr_verdict_inner(target, package, instance, verdict, tree, dry_run)
    }

    /// Record a verdict the daemon itself graded: proven
    /// provenance with evidence bound to the entry's gate
    /// stamp, or the record refuses. The worker cannot reach
    /// this path — its verdicts record through
    /// `record_ocr_verdict`, which strips evidence and caps
    /// provenance — and shape alone does not reach it either:
    /// a GO whose evidence binds no stamp on the entry (a
    /// deferred dry/report stamp, a forged record) refuses
    /// here, so a stored proven GO is one the daemon grader
    /// produced over the exact stamped tree. A daemon NO-GO
    /// carries no stamp to bind (the red run drops it), so its
    /// shape is the record; it blocks, it never files.
    /// `record_daemon_ocr_verdict_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_daemon_ocr_verdict(
        &mut self,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_daemon_ocr_verdict_target(&target, package, instance, verdict, tree, dry_run)
    }

    pub fn record_daemon_ocr_verdict_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !verdict.is_daemon_proven() {
            return Err(QueueError(format!(
                "daemon OCR verdict for {package} carries no bound grader evidence"
            )));
        }
        if verdict.kind() == OcrVerdictKind::Go && self.namespace_matches(dry_run) {
            let bound = self
                .entries
                .iter()
                .find(|e| e.matches_identity_target(target, package, instance))
                .is_some_and(|entry| {
                    entry
                        .gate_stamp
                        .as_ref()
                        .is_some_and(|stamp| stamp.verdict_evidence_bound(&verdict))
                });
            if !bound {
                return Err(QueueError(format!(
                    "daemon OCR verdict for {package} is not bound to the gate stamp's evidence"
                )));
            }
        }
        self.record_ocr_verdict_inner(target, package, instance, verdict, tree, dry_run)
    }

    pub(crate) fn record_ocr_verdict_inner(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("record OCR verdict for {package}")) {
            return Ok(());
        }
        verdict.validate().map_err(QueueError)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if verdict.tree() != tree {
            return Err(QueueError(format!(
                "OCR verdict tree {} does not match tree {tree} for {package}",
                verdict.tree()
            )));
        }
        // A NO-GO verdict resets the graduation streak: the
        // consecutive clean-GO run is broken. A GO verdict leaves the
        // streak alone — the
        // bump happens on the human's approve, never on the
        // verdict itself.
        let is_no_go = verdict.kind() == OcrVerdictKind::NoGo;
        entry.blocked_ocr = None;
        entry.ocr_verdict = Some(verdict);
        if is_no_go {
            entry.reset_graduation_streak();
            // A NO-GO also breaks the run the recorded approve
            // counted: clear a stale approve for this filing's
            // tree, so a re-approve after a fresh clean GO counts
            // instead of reading as a replay of the pre-NO-GO
            // approve. A decline is feedback for the worker and
            // stays — it never interacts with the replay guard.
            let fingerprint = entry.testing_review_fingerprint();
            let stale_approve = fingerprint
                .as_deref()
                .is_some_and(|fingerprint| entry.has_recorded_approve_for(fingerprint));
            if stale_approve {
                entry.handoff_decision = None;
            }
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Drain hold: every already-recorded pending filing and
    /// forward record is marked testing-held and graduation is
    /// revoked, so flipping kill/report-only off cannot file
    /// them unreviewed. Returns (direct, forwards) newly held.
    /// A forward revokes graduation only on its own instance's
    /// entry, with the legacy fallback
    /// `forward_released_by_graduation` reads: an unlabeled entry
    /// answers a record on the filing instance (`default` when
    /// the filing instance is unknown), never another
    /// instance's record.
    pub fn drain_hold_pending(
        &mut self,
        dry_run: &DryRun,
        filing_instance: Option<&str>,
    ) -> (usize, usize) {
        // A state mutation like every other: dry holds the
        // shadow preview, a namespace mismatch holds nothing.
        if !self.state_allowed(dry_run, "drain-hold pending filings") {
            return (0, 0);
        }
        // A held filing spends none of the daily cap: its
        // reserved slot releases with the hold, like every
        // other hold path. Per-entry reservations make the
        // release idempotent for already-held filings.
        let held_filings: Vec<(Target, String, String)> = self
            .entries
            .iter()
            .filter(|entry| entry.pending_filing.is_some())
            .map(|entry| {
                (
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                )
            })
            .collect();
        for (target, package, instance) in held_filings {
            self.release_sr_slot_for(&target, &package, &instance);
        }
        let mut direct = 0;
        for entry in &mut self.entries {
            // Pending filings and in-flight spawns alike: a
            // spawn collected after flip-back must still hold.
            // A retained spawn on an escalated, done or blocked
            // entry is triage evidence collect never collects,
            // so the spawn arm covers only the parked states
            // collect reads: pending or in_progress.
            let parked_spawn = entry.spawn_record.is_some()
                && (entry.status == "pending" || entry.status == "in_progress");
            if (entry.pending_filing.is_some() || parked_spawn)
                && (!entry.testing || entry.testing_graduated)
            {
                entry.testing = true;
                entry.testing_graduated = false;
                entry.updated_at = now_iso();
                direct += 1;
            }
        }
        // A batched coordinated release with a pending filing
        // or a parked member spawn drain-holds whole: the
        // batch testing mark holds it after flip-back, and
        // its one reserved cap slot releases.
        let held_batches: Vec<String> = self
            .batches
            .iter()
            .filter(|b| b.pending_filing.is_some() || b.spawn_record.is_some())
            .map(|b| b.id.clone())
            .collect();
        for batch_id in held_batches {
            self.release_sr_slot_batch(&batch_id);
            if let Some(batch) = self.batch_mut(&batch_id)
                && !batch.testing
            {
                batch.testing = true;
                batch.updated_at = now_iso();
                direct += 1;
            }
        }
        let mut forwards = 0;
        let mut forward_targets: Vec<(String, String)> = Vec::new();
        for record in self.reviews_mut() {
            // Only records carrying a forward fingerprint can
            // be due a forward; marking the whole store would
            // withhold forwards arising after the brake.
            if record.has_forward_fingerprint() {
                if let Some(package) = record.forward_package() {
                    forward_targets.push((package.to_string(), record.instance.clone()));
                }
                if !record.testing_held {
                    record.testing_held = true;
                    record.updated_at = now_iso();
                    forwards += 1;
                }
            }
        }
        // Graduation must not release a drain-held forward.
        for entry in &mut self.entries {
            let revoked = entry.testing_graduated
                && forward_targets.iter().any(|(package, instance)| {
                    package == &entry.package
                        && (instance == &entry.instance
                            || (entry.instance.is_empty()
                                && instance == filing_instance.unwrap_or("default")))
                });
            if revoked {
                entry.testing_graduated = false;
                entry.updated_at = now_iso();
                // Count revocations: callers save on count>0,
                // and an unsaved revocation is discarded by
                // the next reload, restoring the graduation.
                forwards += 1;
            }
        }
        (direct, forwards)
    }

    /// Mark one entry drain-held: testing mark set, graduation
    /// revoked (the brake overrides the exemption).
    /// `mark_drain_held_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn mark_drain_held_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.mark_drain_held_for_target(&target, package, instance, dry_run)
    }

    pub fn mark_drain_held_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.mark_testing_for_target(target, package, instance, dry_run)?;
        if self.namespace_matches(dry_run)
            && let Some(entry) = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity_target(target, package, instance))
        {
            entry.testing_graduated = false;
        }
        Ok(())
    }

    /// Mark the entry as a testing entry: its pending filing was
    /// recorded (or held) in a testing run and stays held for human
    /// review until a decision files it. Idempotent. In dry-run,
    /// records the would-do and mutates the shadow preview, like every other
    /// queue mutator.
    /// `mark_testing_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn mark_testing_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.mark_testing_for_target(&target, package, instance, dry_run)
    }

    pub fn mark_testing_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(dry_run, &format!("mark {package} as a testing entry")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.testing = true;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Drop the pending filing for `package` without filing it (the
    /// submitter refuses a filing whose gate stamp moved, or the
    /// worker hands a fresh one over). The entry stays pending. In
    /// dry-run, records the would-do and mutates the shadow preview, like every
    /// other queue mutator.
    pub fn clear_pending_filing(&mut self, package: &str, dry_run: &DryRun) -> bool {
        self.clear_pending_filing_for(package, "", dry_run)
    }

    /// Drop the pending filing for the (package, instance) pair
    /// without filing it. Matches strictly (see
    /// `QueueEntry::matches_identity`), so clearing one
    /// instance's stale filing never drops another's.
    /// `clear_pending_filing_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn clear_pending_filing_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> bool {
        if self.ambiguous_identity(package, instance) {
            return false;
        }
        let target = self.unambiguous_target(package, instance);
        self.clear_pending_filing_for_target(&target, package, instance, dry_run)
    }

    pub fn clear_pending_filing_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("clear pending filing for {package}")) {
            return false;
        }
        match self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            Some(entry) => {
                let had = entry.pending_filing.is_some();
                entry.pending_filing = None;
                entry.testing = false;
                entry.updated_at = now_iso();
                had
            }
            None => false,
        }
    }

    /// Retire an entry whose update already landed in devel
    /// (the dispatch gate's landed-STOP: devel is at or past
    /// the entry's upstream version, whoever filed it). The
    /// candidate is useless — keeping it pending re-gates it
    /// every cycle forever — so it leaves the pending set as
    /// `done`, with its pending filing, handoff and wait
    /// dropped. The entry record stays as evidence; a newer
    /// upstream version refreshes it in place through `add`.
    /// Returns true when an entry was retired. Dry-run retires
    /// in the shadow preview.
    ///
    /// Refuses (returns false, entry untouched) while the
    /// entry carries an unreconciled action intent — a write
    /// may have landed that nobody has reconciled, and
    /// retiring would erase the only record of it — or a live
    /// lock another executor still holds: retiring under it
    /// would steal the entry mid-work. The caller escalates
    /// the intent and re-gates the lock next cycle.
    /// `retire_landed_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn retire_landed_for(&mut self, package: &str, instance: &str, dry_run: &DryRun) -> bool {
        if self.ambiguous_identity(package, instance) {
            return false;
        }
        let target = self.unambiguous_target(package, instance);
        self.retire_landed_for_target(&target, package, instance, dry_run)
    }

    pub fn retire_landed_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("retire landed entry for {package}")) {
            return false;
        }
        let Some(at) = self.entries.iter().position(|e| {
            e.matches_identity_target(target, package, instance)
                && e.status == "pending"
                && !e.cancelling()
                && !e.cancelled()
                && e.action_intent.is_none()
                && !e
                    .lock
                    .as_ref()
                    .is_some_and(|lock| !lock.reclaimable(now_unix()))
                // A standing spawn or dispatch intent is crash
                // residue: retiring would erase the only record
                // of a possibly-running orphan worker without
                // stopping it. The dispatch guard resolves it
                // instead.
                && e.spawn_record.is_none()
                && !e.has_dispatch_intent()
        }) else {
            return false;
        };
        // Finish the outcome rows before clearing the lock and
        // spawn they key on, mirroring every other terminal path.
        let snapshot = self.entries[at].clone();
        self.finish_run(&snapshot, crate::outcomes::Run::Unknown, dry_run);
        // The spawn clears through the one funnel, so a retained
        // Muse spawn's worktree cache and worker log finish with
        // the entry instead of leaking. Cancelling entries were
        // excluded above, so the funnel cannot refuse here.
        let _ = self.clear_spawn_for_target(target, package, instance, dry_run);
        let entry = &mut self.entries[at];
        entry.status = "done".to_string();
        entry.pending_filing = None;
        entry.handoff = None;
        entry.spawn_record = None;
        entry.clear_all_dispatch_intents();
        entry.wait = None;
        entry.lock = None;
        entry.testing = false;
        entry.updated_at = now_iso();
        true
    }

    /// Clear the unreadable waits for `package`: the queue entry's
    /// retry backoff, and the cooldown and submitter retry of every
    /// review record for the package. Only unreadable values are
    /// cleared — a live (parseable) wait is never shortened, and a
    /// missing value is left alone. The waits still hold until
    /// cleared (see `still_waiting`): this is the operator-initiated
    /// healing path for a corrupt backoff, never a silent auto-clear.
    /// In dry-run, records the would-do and mutates the shadow preview, like every
    /// other queue mutator, and reports what would be cleared.
    pub fn clear_unreadable_waits(&mut self, package: &str, dry_run: &DryRun) -> ClearWaitsOutcome {
        let mut outcome = ClearWaitsOutcome {
            known: false,
            cleared: Vec::new(),
        };
        // Every entry for the package, across targets: the
        // operator heals the package's corrupt waits, and a
        // sibling target's backoff is the same corruption.
        for entry in self.entries.iter().filter(|e| e.package == package) {
            outcome.known = true;
            if let Some(filing) = &entry.pending_filing
                && unreadable_wait(filing.retry_after.as_deref())
            {
                outcome.cleared.push(ClearedWait {
                    location: "queue entry".to_string(),
                    field: "retry_after",
                });
            }
        }
        for record in &self.reviews {
            let Some(target) = record.binding.as_ref().and_then(|binding| {
                let package = package_of_target(
                    forge_of_backend(&record.backend),
                    &binding.target_repository,
                );
                if package.is_empty() {
                    None
                } else {
                    Some(package)
                }
            }) else {
                continue;
            };
            if target != package {
                continue;
            }
            outcome.known = true;
            if unreadable_wait(record.cooldown_until.as_deref()) {
                outcome.cleared.push(ClearedWait {
                    location: record.location(),
                    field: "cooldown_until",
                });
            }
            if unreadable_wait(record.submitter_retry_after.as_deref()) {
                outcome.cleared.push(ClearedWait {
                    location: record.location(),
                    field: "submitter_retry_after",
                });
            }
        }
        if outcome.cleared.is_empty() {
            return outcome;
        }
        if !self.state_allowed(
            dry_run,
            &format!(
                "clear {} unreadable wait(s) for {package}",
                outcome.cleared.len()
            ),
        ) {
            return outcome;
        }
        for entry in self.entries.iter_mut().filter(|e| e.package == package) {
            if let Some(filing) = &mut entry.pending_filing
                && unreadable_wait(filing.retry_after.as_deref())
            {
                filing.retry_after = None;
                entry.updated_at = now_iso();
            }
        }
        for record in self.reviews.iter_mut() {
            let Some(target) = record.binding.as_ref().and_then(|binding| {
                let package = package_of_target(
                    forge_of_backend(&record.backend),
                    &binding.target_repository,
                );
                if package.is_empty() {
                    None
                } else {
                    Some(package)
                }
            }) else {
                continue;
            };
            if target != package {
                continue;
            }
            let mut touched = false;
            if unreadable_wait(record.cooldown_until.as_deref()) {
                record.cooldown_until = None;
                touched = true;
            }
            if unreadable_wait(record.submitter_retry_after.as_deref()) {
                record.submitter_retry_after = None;
                touched = true;
            }
            if touched {
                record.updated_at = now_iso();
            }
        }
        outcome
    }

    /// Escalate the entry for `package` to a human, persisting the
    /// reason and the time (epoch seconds). Unlike `set_status`, the
    /// reason is stored on the entry, not only in the run's stdout, so
    /// triage reads the reason from the entry — and the entry stays parked
    /// (see `add`) until a newer upstream version arrives or a human
    /// decision unparks it (see `record_handoff_decision`). In dry-run,
    /// records the would-do and mutates the shadow preview on the entry — but the
    /// notification the escalation would have sent is still recorded,
    /// so the flush notes the would-notify, like the review stages do.
    /// An unknown package notifies nothing and stays `Ok` in dry-run;
    /// the live path errors for it.
    pub fn escalate(
        &mut self,
        package: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_for(package, "", reason, dry_run)
    }

    /// Escalate the entry for the (package, instance) pair.
    /// Matches strictly (see `QueueEntry::matches_identity`), so
    /// the dispatcher escalates the entry it holds, never another
    /// instance's entry for the same package.
    /// `escalate_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn escalate_for(
        &mut self,
        package: &str,
        instance: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.escalate_for_target(&target, package, instance, reason, dry_run)
    }

    pub fn escalate_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_with_handoff_for_target(target, package, instance, reason, None, dry_run)
    }

    /// Escalate with the handoff record the worker left: the reason
    /// keeps the one-line summary; the record carries the full
    /// context (step, progress refs, tried actions, unknown +
    /// evidence pointer, fingerprint). A record passed as `Some`
    /// replaces the stored one; `None` keeps the stored record, so
    /// an escalation without its own context never drops the
    /// context an earlier stop left.
    pub fn escalate_with_handoff(
        &mut self,
        package: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_with_handoff_for(package, "", reason, handoff, dry_run)
    }

    /// Escalate with the handoff record the worker left, for the
    /// (package, instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`).
    /// `escalate_with_handoff_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn escalate_with_handoff_for(
        &mut self,
        package: &str,
        instance: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.escalate_with_handoff_for_target(&target, package, instance, reason, handoff, dry_run)
    }

    pub fn escalate_with_handoff_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity_target(target, package, instance));
        // A done entry never escalates: the work is finished, and
        // a waiting-user event on it would resurrect it as an
        // open ask. The guard sits before the dry-run branch, so
        // a dry run errors like the live path.
        if let Some(at) = at
            && self.entries[at].status == "done"
        {
            return Err(QueueError(format!(
                "cannot escalate {package}: entry is done"
            )));
        }
        if !self.state_allowed(dry_run, &format!("escalate {package}: {reason}")) {
            // Dry-run: the entry is unchanged, but the notification
            // the escalation would have sent is still previewed —
            // record it so the flush notes the would-notify, like
            // the review stages do. An unknown package notifies
            // nothing and stays Ok, as before (the live path below
            // still errors for it).
            if let Some(at) = at {
                let event = NotifyEvent::blocked_package(&self.entries[at], reason);
                self.notifier.notify(&event);
            }
            return Ok(());
        }
        let at = at.ok_or_else(|| Self::no_entry_error(package, instance))?;
        let from = Self::board_phase(&self.entries[at]);
        let entry = &mut self.entries[at];
        if entry.cancelling() {
            return Err(QueueError("cancellation pending".into()));
        }
        if entry.cancelled() {
            return Err(QueueError(
                "cancelled update requires explicit retry".into(),
            ));
        }
        self.outcomes
            .finish_claim(entry, crate::outcomes::Run::Failed);
        if let Some(spawn) = &entry.spawn_record {
            self.outcomes.run(
                &entry.package,
                &entry.instance,
                spawn,
                crate::outcomes::Run::Failed,
            );
        }
        let fresh_question = entry.status != "escalated"
            || entry.escalation_reason.as_deref() != Some(reason)
            || handoff.is_some()
            // A legacy record with no revision re-escalating
            // the same question still mints one: empty means
            // no decision actions until re-escalated, and
            // this is that re-escalation.
            || entry
                .handoff
                .as_ref()
                .is_some_and(|handoff| handoff.decision_revision.is_empty());
        entry.status = "escalated".to_string();
        // An escalated entry keeps no pending filing: the human
        // owns the triage now, and the submitter must not file it
        // after the backoff clears (see `set_status`).
        entry.pending_filing = None;
        entry.testing = false;
        entry.escalation_reason = Some(reason.to_string());
        entry.escalated_at = Some(now_iso());
        if let Some(handoff) = handoff {
            // A new handoff answers a new unknown: the decision
            // answering the previous unknown does not carry over.
            // An escalation without its own record keeps the stored
            // record and the decision answering it.
            entry.handoff = Some(handoff);
            entry.handoff_decision = None;
        }
        // A fresh question — a new escalation, a changed
        // reason, or a replacement handoff — mints a new
        // opaque decision revision so a form viewed before it
        // refuses as stale. Re-escalating the same question
        // keeps the revision (and the viewed form valid).
        if fresh_question && let Some(handoff) = &mut entry.handoff {
            handoff.decision_revision = new_decision_revision();
        }
        entry.lock = None;
        // The action intent stands: escalation hands the entry
        // to a human, it does not reconcile a possibly-landed
        // write. Clearing it here let the next refresh
        // overwrite the escalation with the only record of the
        // filing gone; retained, the refresh parks on it and an
        // unparked entry reconciles exactly before any re-POST.
        // Only a reconciled filing (`mark_filed_for`) or a
        // proven refusal clears it. A dispatch intent with no
        // spawn record is the only record of a possible orphan
        // worker, and this escalation stopped nothing —
        // clearing it would let a later unpark or refresh
        // dispatch beside the orphan. It stands until reclaim
        // or the dispatch guard stops/revokes the orphan and
        // clears it. Only an intent naming the spawn record's
        // own run is its duplicate and clears; a distinct run
        // stands beside the spawn.
        entry.clear_dispatch_intent_duplicate_of_spawn();
        entry.updated_at = now_iso();
        let event = NotifyEvent::blocked_package(entry, reason);
        // One notification per decision, durably: the pending
        // marker names the (reason, fingerprint, options)
        // recorded but not yet confirmed delivered. A
        // re-escalation of the same decision notifies nothing
        // once the marker is delivered — the human already has
        // the question — while a new unknown (a new
        // fingerprint) or changed options notify again. The
        // in-memory dedup covers one run; the
        // pending marker covers daemon restarts. The journal
        // records the escalation either way. The marker is set
        // only when notify() records the event: a disabled
        // notifier (no webhook) records nothing, so no marker
        // persists for an event nobody was told about, and a
        // later re-escalation notifies again once a channel
        // exists. Delivery moves the marker onto
        // `escalation_notified` (see
        // `promote_delivered_notifications`): a failed send
        // leaves it pending, so the next run re-sends it
        // instead of suppressing the retry.
        let marker = event.escalation_marker();
        let already_notified = entry.escalation_notified.as_ref() == marker.as_ref();
        let worker = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.worker.clone())
            .unwrap_or_default();
        let ask = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.unknown.clone());
        let options = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.options.clone())
            .unwrap_or_default();
        if !already_notified && self.notifier.notify(&event) {
            entry.escalation_pending = marker;
        }
        let mut journal = QueueEvent::now(
            package,
            instance,
            from,
            "waiting-user",
            "escalated",
            &worker,
        );
        journal.blocker = Some(reason.to_string());
        journal.ask = ask;
        journal.options = options;
        self.push_event(at, journal);
        Ok(())
    }

    /// Park a stuck worker's handoff: the lock is released, the
    /// entry returns to `pending` with the record attached, and the
    /// next dispatch re-spawns the worker with the record as
    /// context. The assignment count is not bumped here: locking
    /// the entry at the next dispatch bumps it, so one stuck cycle
    /// counts as one assignment. Errors when there is no entry for
    /// the package. In dry-run, records the would-do and mutates
    /// the shadow preview.
    pub fn record_stuck_handoff(
        &mut self,
        package: &str,
        handoff: HandoffRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_stuck_handoff_for(package, "", handoff, dry_run)
    }

    /// Park a stuck worker's handoff on the entry for the
    /// (package, instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so a stuck handoff parks
    /// on the entry that produced it, never another instance's
    /// entry for the same package.
    /// `record_stuck_handoff_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn record_stuck_handoff_for(
        &mut self,
        package: &str,
        instance: &str,
        handoff: HandoffRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.record_stuck_handoff_for_target(&target, package, instance, handoff, dry_run)
    }

    pub fn record_stuck_handoff_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        handoff: HandoffRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.state_allowed(
            dry_run,
            &format!(
                "park stuck handoff for {package} at step {} (attempt {})",
                handoff.step, handoff.attempt
            ),
        ) {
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
        if entry.cancelled() {
            return Err(QueueError(
                "cancelled update requires explicit retry".into(),
            ));
        }
        entry.status = "pending".to_string();
        self.outcomes
            .finish_claim(entry, crate::outcomes::Run::Failed);
        entry.lock = None;
        // A parked entry keeps no pending filing: the re-spawn
        // hands a fresh one when the worker completes, and the
        // submitter must not file the stale one after the backoff
        // clears (see `escalate_with_handoff`).
        entry.pending_filing = None;
        entry.testing = false;
        // A new handoff answers a new unknown: the decision
        // answering the previous unknown does not carry over.
        entry.handoff = Some(handoff);
        entry.handoff_decision = None;
        entry.updated_at = now_iso();
        Ok(())
    }
}
