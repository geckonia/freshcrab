use super::*;

/// The queue store read cap: far past any queue the daemon
/// itself writes, so a swapped-in or corrupted huge file
/// refuses instead of allocating without bound.
const MAX_QUEUE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// A save must never write a store the bounded load would
/// refuse: past the cap the save fails and the standing
/// file stays loadable, instead of landing bytes no later
/// load can read.
fn check_store_within_cap(bytes: u64) -> Result<(), QueueError> {
    if bytes > MAX_QUEUE_FILE_BYTES {
        return Err(QueueError(format!(
            "queue store serializes to {bytes} bytes, past the {MAX_QUEUE_FILE_BYTES}-byte load cap; refusing to write an unloadable store"
        )));
    }
    Ok(())
}

/// The review records prepared for per-candidate questions:
/// each record's reference identity folds once here, so a
/// loop asking once per candidate reads one lookup instead
/// of re-scanning and re-folding every record per candidate.
/// The first record for an identity wins, the same reading
/// `Queue::find_review` gives. Prepared at a loop boundary
/// and refreshed as the loop appends: the queue's reviews
/// shape generation tells append-only growth from records
/// that moved or were rekeyed under the index — a refresh
/// that finds the generation moved rebuilds, and a read
/// that finds it moved without a refresh falls back to the
/// scan, so a shifted record reads correctly either way.
/// A record handed out through `get_mut` is the one
/// exception: the index remembers its position and key, and
/// trusts its positions again only while that key stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewIndex {
    pub(crate) by_identity: std::collections::HashMap<(String, String), usize>,
    /// Records indexed so far: records appended after
    /// preparation index on `refresh`, so a loop that grows
    /// the queue never re-scans for its own appends.
    pub(crate) prepared_len: usize,
    /// The reviews shape generation the positions were
    /// prepared from.
    pub(crate) shape: u64,
    /// The record last handed out mutably: its position, its
    /// (instance, reference) at handout, and the shape
    /// generation the handout bumped the queue to. The
    /// caller may have rekeyed it, so the next read or
    /// refresh validates the key before trusting positions.
    pub(crate) handed_out: Option<(usize, String, String, u64)>,
}

impl ReviewIndex {
    pub(crate) fn prepare(queue: &Queue) -> Self {
        let mut index = Self {
            by_identity: std::collections::HashMap::new(),
            prepared_len: 0,
            shape: queue.reviews_shape(),
            handed_out: None,
        };
        index.refresh(queue);
        index
    }

    /// True when the prepared positions still name the
    /// queue's records: the shape generation stands, or it
    /// moved only by this index's own mutable handout and
    /// the handed-out record still carries its key.
    pub(crate) fn positions_current(&self, queue: &Queue) -> bool {
        if queue.reviews_shape() == self.shape {
            return true;
        }
        let Some((position, instance, reference, shape)) = &self.handed_out else {
            return false;
        };
        queue.reviews_shape() == *shape
            && queue.reviews().get(*position).is_some_and(|record| {
                record.instance == *instance && record.reference == *reference
            })
    }

    /// Index records appended since preparation (or since the
    /// last refresh). Records that moved or were rekeyed
    /// under the index — the shape generation moved, other
    /// than by this index's own validated handout — rebuild
    /// it instead of trusting stale positions.
    pub(crate) fn refresh(&mut self, queue: &Queue) {
        if self.positions_current(queue) {
            self.shape = queue.reviews_shape();
            self.handed_out = None;
        }
        let records = queue.reviews();
        if self.shape != queue.reviews_shape() || records.len() < self.prepared_len {
            self.by_identity.clear();
            self.prepared_len = 0;
            self.shape = queue.reviews_shape();
            self.handed_out = None;
        }
        for (offset, record) in records.iter().skip(self.prepared_len).enumerate() {
            self.by_identity
                .entry((
                    record.instance.clone(),
                    identity_reference(&record.reference),
                ))
                .or_insert(self.prepared_len + offset);
        }
        self.prepared_len = records.len();
    }

    pub(crate) fn get<'q>(
        &self,
        queue: &'q Queue,
        instance: &str,
        reference: &str,
    ) -> Option<&'q ReviewRecord> {
        if self.positions_current(queue) {
            let identity = identity_reference(reference);
            if let Some(&position) = self
                .by_identity
                .get(&(instance.to_string(), identity.clone()))
                && let Some(record) = queue.reviews().get(position)
                && record.matches_review_identity(instance, &identity)
            {
                return Some(record);
            }
        }
        queue.find_review(instance, reference)
    }

    pub(crate) fn get_mut<'q>(
        &mut self,
        queue: &'q mut Queue,
        instance: &str,
        reference: &str,
    ) -> Option<&'q mut ReviewRecord> {
        self.refresh(queue);
        let identity = identity_reference(reference);
        let position = match self
            .by_identity
            .get(&(instance.to_string(), identity.clone()))
        {
            Some(&position)
                if queue
                    .reviews()
                    .get(position)
                    .is_some_and(|record| record.matches_review_identity(instance, &identity)) =>
            {
                position
            }
            _ => queue
                .reviews()
                .iter()
                .position(|record| record.matches_review_identity(instance, &identity))?,
        };
        let record = &queue.reviews()[position];
        let handed_out = (
            position,
            record.instance.clone(),
            record.reference.clone(),
            queue.reviews_shape().wrapping_add(1),
        );
        queue.bump_reviews_shape();
        self.handed_out = Some(handed_out);
        queue.reviews.get_mut(position)
    }
}

/// The queue entries prepared for per-candidate questions:
/// keyed by the strict (target, package, instance) identity
/// `Queue::find_for_target` reads (first entry wins) and by package
/// for the work-item questions that scan every entry for a
/// package. Prepared at a loop boundary and refreshed as
/// the loop appends: the queue's entries shape generation
/// tells append-only growth from entries that moved or were
/// rekeyed under the index — a refresh that finds the
/// generation moved rebuilds, and a read that finds it
/// moved without a refresh falls back to the scan, so a
/// shifted entry reads correctly either way. Status and
/// filing state read live on the indexed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryIndex {
    pub(crate) by_identity: std::collections::HashMap<(Target, String, String), usize>,
    pub(crate) by_package: std::collections::HashMap<String, Vec<usize>>,
    pub(crate) prepared_len: usize,
    /// The entries shape generation the positions were
    /// prepared from.
    pub(crate) shape: u64,
}

impl EntryIndex {
    pub(crate) fn prepare(queue: &Queue) -> Self {
        let mut index = Self {
            by_identity: std::collections::HashMap::new(),
            by_package: std::collections::HashMap::new(),
            prepared_len: 0,
            shape: queue.entries_shape(),
        };
        index.refresh(queue);
        index
    }

    /// Index entries appended since preparation (or since the
    /// last refresh), in entry order. Entries that moved or
    /// were rekeyed under the index — the shape generation
    /// moved — rebuild it instead of trusting stale
    /// positions.
    pub(crate) fn refresh(&mut self, queue: &Queue) {
        let entries = queue.entries();
        if self.shape != queue.entries_shape() || entries.len() < self.prepared_len {
            self.by_identity.clear();
            self.by_package.clear();
            self.prepared_len = 0;
            self.shape = queue.entries_shape();
        }
        for (offset, entry) in entries.iter().skip(self.prepared_len).enumerate() {
            let position = self.prepared_len + offset;
            self.by_identity
                .entry((
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                ))
                .or_insert(position);
            self.by_package
                .entry(entry.package.clone())
                .or_default()
                .push(position);
        }
        self.prepared_len = entries.len();
    }

    /// True when any entry for `package` satisfies `pred`,
    /// read on the live entries in entry order through the
    /// by-package positions. A queue whose shape generation
    /// moved since preparation, or whose size changed
    /// without a refresh — growth the index has not folded
    /// in — falls back to the full scan, so the answer is
    /// the scan's answer either way.
    pub(crate) fn any_for_package(
        &self,
        queue: &Queue,
        package: &str,
        mut pred: impl FnMut(&QueueEntry) -> bool,
    ) -> bool {
        let entries = queue.entries();
        if self.shape != queue.entries_shape() || entries.len() != self.prepared_len {
            return entries
                .iter()
                .any(|entry| entry.package == package && pred(entry));
        }
        if let Some(positions) = self.by_package.get(package) {
            for &position in positions {
                match entries.get(position) {
                    Some(entry) if entry.package == package => {
                        if pred(entry) {
                            return true;
                        }
                    }
                    _ => {
                        return entries
                            .iter()
                            .any(|entry| entry.package == package && pred(entry));
                    }
                }
            }
        }
        false
    }

    pub(crate) fn get<'q>(
        &self,
        queue: &'q Queue,
        target: &Target,
        package: &str,
        instance: &str,
    ) -> Option<&'q QueueEntry> {
        if self.shape == queue.entries_shape()
            && let Some(&position) =
                self.by_identity
                    .get(&(target.clone(), package.to_string(), instance.to_string()))
            && let Some(entry) = queue.entries().get(position)
            && entry.matches_identity_target(target, package, instance)
        {
            return Some(entry);
        }
        queue.find_for_target(target, package, instance)
    }
}

/// One pending entry's dispatch-scan decision. `Skipped` is a
/// rejection on in-memory classification alone, before any
/// scope read: it spends no evaluation bound, so a
/// classification-rejected prefix cannot shut an eligible
/// entry behind it out of the scan, but it is unevaluated,
/// so it closes the contiguous Routine prefix the scan
/// cursor may advance over (see
/// `Queue::pending_matching_bounded`).
/// `Ineligible` paid the scope evaluation and counts toward
/// the bound like `Eligible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingScan {
    Eligible,
    Ineligible,
    Skipped,
}

/// Bounds for one pending scan: urgent entries evaluated in
/// the head, total eligibility evaluations, and eligible
/// entries taken. The beside candidate rides outside all
/// three (see `Queue::pending_matching_bounded`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingScanBounds {
    pub urgent_cap: usize,
    pub max_evaluated: usize,
    pub max_eligible: usize,
}

/// One eligible entry from a pending scan.
/// `behind_routine_gap` marks a Routine-phase entry the
/// scan reached only past an unevaluated Routine entry (a
/// classification skip or a bound-walked entry): evaluating
/// it must not advance the scan cursor over that gap,
/// however the batch orders it. Urgent-phase entries never
/// advance the Routine cursor and never carry the mark.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingScanEntry<'q> {
    pub entry: &'q QueueEntry,
    pub behind_routine_gap: bool,
}

/// One pending scan: the eligible entries in scan order and
/// the end of the contiguous evaluated Routine prefix
/// (`None` when no Routine entry evaluated before the
/// first gap, or none evaluated at all). The prefix end is
/// the furthest the scan cursor may advance on this scan;
/// a `None` prefix end leaves the standing cursor where it
/// is, before the gap.
pub(crate) struct PendingScanResult<'q> {
    pub batch: Vec<PendingScanEntry<'q>>,
    pub last_routine: Option<String>,
}

/// Whether an entry scans in the Routine phase: its effective
/// priority (config override over kind class) is Routine. The
/// one phase classification the queue scan and the dispatcher
/// share: the scan rotates only the Routine list, so the scan
/// cursor is Routine-phase state and only a Routine-phase
/// entry may advance it or close its evaluated prefix.
pub(crate) fn is_routine_phase(overrides: &PreparedPriorityOverrides, entry: &QueueEntry) -> bool {
    overrides.effective(&entry.package, entry.kind.default_priority()) == Priority::Routine
}

impl Queue {
    pub(crate) fn report_progress(&self) {
        self.report_stage(&StageProgress::default());
    }

    /// Publish one stage boundary: the queue snapshot plus the
    /// poll and coverage the boundary produced, in the one
    /// hook call, so the published state never mixes this
    /// stage's entries with the previous cycle's poll or
    /// coverage. Coverage is retained on the store for the
    /// pipeline-failure report (see `stage_coverage`).
    pub(crate) fn report_stage_progress(&mut self, progress: StageProgress) {
        if let Some(coverage) = &progress.coverage {
            self.stage_coverage = Some(coverage.clone());
        }
        self.report_stage(&progress);
    }

    pub(crate) fn report_stage(&self, progress: &StageProgress) {
        if let Some(report) = &self.on_progress {
            report(self, progress);
        }
    }

    /// The coverage stage-published by the current pipeline
    /// run, if its discovery boundary was reached.
    pub(crate) fn stage_coverage(&self) -> Option<&crate::api_dto::CoverageHealthDto> {
        self.stage_coverage.as_ref()
    }

    /// Forget the previous run's stage coverage: a pipeline
    /// run that fails before its discovery boundary reports a
    /// failed sweep, never the previous sweep as current.
    pub(crate) fn clear_stage_coverage(&mut self) {
        self.stage_coverage = None;
    }

    /// Open the queue at `path`. A missing file is an empty queue.
    ///
    /// The exclusive lock is held until the returned `Queue` is
    /// dropped, and flock is per file descriptor: opening the same
    /// path twice in one process fails on the second open, so drop
    /// the first `Queue` before reopening (the tests pin this). The
    /// lock attempt retries briefly on WouldBlock (see
    /// `LOCK_RETRY_ATTEMPTS`): a reopen racing a just-dropped holder
    /// succeeds instead of failing the open, while a lock held by a
    /// live writer still errors out after the bounded wait.
    pub fn open(path: &str) -> Result<Self, QueueError> {
        Self::open_with_retry_hook(path, &mut || {}, &mut std::thread::sleep)
    }

    /// Open the queue at `path`, calling `on_would_block` on every
    /// `WouldBlock` with retries remaining while taking the writer
    /// lock, and sleeping between attempts through `sleep`: the
    /// terminal `WouldBlock` that exhausts the retry budget errors
    /// out without invoking the hook. Production callers pass a
    /// no-op and the real sleeper through `open`; tests inject a hook
    /// that drives the contention deterministically instead of
    /// depending on a scheduling window, and a no-wait sleeper so
    /// exhausting the retry budget does not sleep through it in
    /// real time.
    pub(crate) fn open_with_retry_hook(
        path: &str,
        on_would_block: &mut dyn FnMut(),
        sleep: &mut dyn FnMut(std::time::Duration),
    ) -> Result<Self, QueueError> {
        let lock_file = Self::acquire_writer_lock(path, on_would_block, sleep)?;
        Self::open_locked(path, lock_file)
    }

    /// Take the writer lock for `path` without reading the store:
    /// the dry writer open locks the shadow before reseeding it,
    /// so a second dry writer fails here instead of clobbering a
    /// running daemon's preview and then failing.
    pub(crate) fn acquire_writer_lock(
        path: &str,
        on_would_block: &mut dyn FnMut(),
        sleep: &mut dyn FnMut(std::time::Duration),
    ) -> Result<std::fs::File, QueueError> {
        // Take the exclusive lock before reading: the open → add →
        // save sequence is a read-modify-write, and the lock is what
        // makes it atomic against a second writer. The lock is taken
        // non-blocking with a short bounded retry on WouldBlock (see
        // LOCK_RETRY_ATTEMPTS): a second writer errors out after the
        // bounded wait instead of hanging behind the first.
        // The lock file holds the flock only: created `0600`,
        // opened without truncation.
        crate::atomic::writer_lock(
            Path::new(path),
            ".lock",
            LOCK_RETRY_ATTEMPTS,
            LOCK_RETRY_DELAY,
            false,
            on_would_block,
            sleep,
        )
        .map_err(|e| match e {
            crate::atomic::WriterLockError::Open { lock_path, source } => QueueError(format!(
                "cannot open queue lock file {}: {source}",
                lock_path.display()
            )),
            crate::atomic::WriterLockError::Lock { source, .. } => QueueError(format!(
                "cannot lock queue file {path} (another writer holds it?): {source}"
            )),
        })
    }

    /// Construct and load the store at `path` under a writer lock
    /// already held.
    pub(crate) fn open_locked(path: &str, lock_file: std::fs::File) -> Result<Self, QueueError> {
        let mut queue = Self::empty(path, Some(lock_file));
        // Only verified absence opens an empty store: a
        // dangling symlink or an unverifiable path must not
        // open empty over state a later save would overwrite.
        let exists = match crate::atomic::verified_state_file_presence(Path::new(path)) {
            Ok(crate::atomic::FilePresence::Regular) => true,
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => false,
            Err(refusal) => return Err(queue_file_refusal(path, refusal)),
        };
        if exists {
            queue.load()?;
            // A previous process may have exited after rename but before directory sync.
            queue.run_sync_pending = queue.entries.iter().any(|e| {
                e.cancelling()
                    || e.cancellation
                        .as_ref()
                        .is_some_and(|c| c.phase == CancelPhase::Retried)
            });
        }
        Ok(queue)
    }

    /// Open the queue at `path` read-only: no lock is taken and no
    /// lock file is created, so a read never blocks or fails behind
    /// a running daemon holding the writer lock. A missing file is
    /// an empty queue, like `open`. The returned queue must never be
    /// saved with `save`: it holds no lock, so a plain save would race
    /// a writer's read-modify-write. The guarded save
    /// (`save_if_unmodified`) is the exception: it checks the load-time
    /// mtime and refuses when the file moved, so a read-only load can
    /// still land a heartbeat without taking the lock. Status uses
    /// `StatusQueue` instead, since it never writes.
    pub fn open_read(path: &str) -> Result<Self, QueueError> {
        let (mut queue, _missing) = Self::read_store(path)?;
        queue.refresh_loaded_snapshots();
        Ok(queue)
    }

    /// Open the store for the resolved mode. Dry-run takes the
    /// shadow writer lock first, then reseeds the shadow (queue
    /// plus comparisons sidecars) from current live state under
    /// it: a second dry writer fails on the lock before touching
    /// the running daemon's preview, exactly like a second live
    /// writer. Live opens the live store as before. A live path
    /// ending in `.dry-run` is refused in both modes.
    pub fn open_for_mode(path: &str, dry_run: &DryRun) -> Result<Self, QueueError> {
        crate::dry_run::validate_live_path_str(path, "queue").map_err(QueueError)?;
        if dry_run.enabled() {
            let shadow = crate::dry_run::shadow_path_str(path);
            let lock_file =
                Self::acquire_writer_lock(&shadow, &mut || {}, &mut std::thread::sleep)?;
            Self::seed_shadow_unit(path, true)?;
            return Self::open_locked(&shadow, lock_file);
        }
        Self::open(path)
    }

    /// Read-open for the resolved mode: dry-run seeds the shadow
    /// only when missing (a CLI action must not clobber a running
    /// dry daemon's preview) and opens it for guarded saves.
    pub fn open_read_for_mode(path: &str, dry_run: &DryRun) -> Result<Self, QueueError> {
        crate::dry_run::validate_live_path_str(path, "queue").map_err(QueueError)?;
        if dry_run.enabled() {
            Self::seed_shadow_unit(path, false)?;
            return Self::open_read(&crate::dry_run::shadow_path_str(path));
        }
        Self::open_read(path)
    }

    /// Seed the shadow queue and its comparisons sidecars as one
    /// unit under the shadow queue's guard lock, so a shadow save
    /// cannot interleave between the queue and sidecar seeds and
    /// lose the filing-diff record. The live files are only read.
    pub(crate) fn seed_shadow_unit(live: &str, reseed: bool) -> Result<(), QueueError> {
        let shadow = crate::dry_run::shadow_path_str(live);
        let _guard = crate::atomic::guard_lock(Path::new(&shadow)).map_err(QueueError)?;
        crate::dry_run::seed_shadow_file(Path::new(live), Path::new(&shadow), reseed)
            .map_err(QueueError)?;
        for suffix in [".comparisons", ".comparisons.pending"] {
            crate::dry_run::seed_shadow_file(
                Path::new(&format!("{live}{suffix}")),
                Path::new(&format!("{shadow}{suffix}")),
                reseed,
            )
            .map_err(QueueError)?;
        }
        Ok(())
    }

    /// Whether this store is the dry-run shadow fork.
    pub fn is_shadow(&self) -> bool {
        self.shadow
    }

    /// The state-mutation gate for this store: the mode must
    /// match the namespace. Live proceeds on the live store,
    /// dry-run proceeds only on the shadow fork (recording the
    /// would-do). A dry call against the live store keeps the
    /// old no-mutation preview instead of moving live memory
    /// that a later live save could adopt; a live call against
    /// the shadow fork is refused the same way, instead of
    /// moving preview memory a later dry save would persist
    /// as if it had been planned.
    pub(crate) fn state_allowed(&self, dry_run: &DryRun, action: &str) -> bool {
        match dry_run.gate_state(self.shadow, action, action) {
            crate::dry_run::StateGate::Allowed => true,
            crate::dry_run::StateGate::DryOnLive => false,
            crate::dry_run::StateGate::LiveOnShadow => {
                eprintln!(
                    "refusing live state mutation on dry-run shadow {}: {action}",
                    self.path
                );
                false
            }
        }
    }

    /// Whether `dry_run`'s mode matches this store's namespace:
    /// the one predicate state mutations and their accounting
    /// share, so a mismatch counts nothing as done.
    pub(crate) fn namespace_matches(&self, dry_run: &DryRun) -> bool {
        dry_run.matches_shadow(self.shadow)
    }

    pub(crate) fn read_store(path: &str) -> Result<(Self, bool), QueueError> {
        Self::read_store_as(path, path)
    }

    /// Read the store bytes at `source` as the store at `path`:
    /// the status preview fallback, where a missing shadow reads
    /// the live seed in memory under the shadow name. Comparisons
    /// restore from the source sidecars. Nothing is written.
    /// The bool reports the source file missing at the single
    /// stat that decided the read: for the shadow fallback the
    /// source is the live seed, so a missing shadow over a
    /// present live store is not missing, and missing both is.
    pub(crate) fn read_store_as(path: &str, source: &str) -> Result<(Self, bool), QueueError> {
        let mut queue = Self::empty(path, None);
        // One stat decides missing-vs-present for the whole
        // read: a second stat elsewhere could disagree with
        // what was actually loaded. Only verified absence is
        // missing: a dangling symlink or a non-regular file
        // (a FIFO would block the read) fails closed instead
        // of reading as an empty store.
        let exists = match crate::atomic::verified_state_file_presence(Path::new(source)) {
            Ok(crate::atomic::FilePresence::Regular) => true,
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => false,
            Err(refusal) => return Err(queue_file_refusal(source, refusal)),
        };
        if exists {
            let text =
                crate::atomic::read_state_text_bounded(Path::new(source), MAX_QUEUE_FILE_BYTES)
                    .map_err(|e| QueueError(format!("cannot read queue file {source}: {e}")))?;
            queue.load_from_text_with_comparisons(&text, source)?;
        }
        Ok((queue, !exists))
    }

    /// A queue at `path` with nothing loaded yet and the given lock
    /// file: `Some` for a writer (`open`), `None` for a read-only
    /// open (`open_read`).
    pub(crate) fn empty(path: &str, lock_file: Option<std::fs::File>) -> Self {
        Queue {
            on_progress: None,
            stage_coverage: None,
            shadow: crate::dry_run::is_shadow_path(Path::new(path)),
            path: path.to_string(),
            staged_comparison: None,
            comparisons_dirty: false,
            loaded_mtime: None,
            loaded_hash: None,
            run_sync_pending: false,
            loaded_entries: std::collections::HashMap::new(),
            merged_away_runs: Default::default(),
            loaded_reviews: std::collections::HashMap::new(),
            loaded_batches: std::collections::HashMap::new(),
            loaded_pending_cleanups: std::collections::HashSet::new(),
            loaded_update_checks: Vec::new(),
            entry_locks_taken: std::collections::HashSet::new(),
            merge_baselines: std::collections::HashMap::new(),
            record_locks_taken: std::collections::HashSet::new(),
            entries: Vec::new(),
            reviews: Vec::new(),
            batches: Vec::new(),
            entries_shape: 0,
            reviews_shape: 0,
            pool_stamps: Vec::new(),
            cleanup_last_run_unix: None,
            cleanup_backoff: CleanupBackoff::cleared(),
            reviewer_discovery: None,
            unknown_items: Vec::new(),
            submission_baseline: None,
            decisions: Vec::new(),
            scan_cursor: None,
            incoming_poll: IncomingPollState::default(),
            pending_collection: None,
            pending_dispatch: None,
            retire_charge: None,
            pending_marks: Vec::new(),
            pending_receipts: Vec::new(),
            cleanup_hygiene_first_seen: BTreeMap::new(),
            cleanup_hygiene_unrecorded: HygieneUnrecorded::default(),
            llm_backend_outage: None,
            llm_outage_packages: std::collections::HashSet::new(),
            last_cycle_dispatch: None,
            pending_target_cleanups: Vec::new(),
            update_checks: Vec::new(),
            check_instance: None,
            check_wake: None,
            outcomes: Default::default(),
            reserved_sr_slots: Default::default(),
            retry_scope: Default::default(),
            lock_file,
            takeover_guard: None,
            notifier: Notifier::disabled(),
            trust: crate::config::TrustSettings::default(),
            broker_state: None,
        }
    }

    /// Mark the record lock as taken by this process (see
    /// `record_locks_taken`): the record-lock take site lives on
    /// `ReviewQueue`, which reaches the store, not the sets.
    pub(crate) fn mark_record_lock_taken(&mut self, instance: &str, reference: &str) {
        self.record_locks_taken
            .insert((instance.to_string(), reference.to_string()));
    }

    /// The notification sink attached to this store.
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// Attach the notification sink: the webhooks this store's
    /// escalations notify. Replaces any sink attached before.
    /// The file may carry notifications a failed send left
    /// outstanding: record them again, so the next flush sends
    /// them without a new escalation or sweep trigger.
    pub fn set_notifier(&mut self, notifier: Notifier) {
        self.notifier = notifier;
        if let Some(state) = &self.broker_state {
            self.notifier.set_broker_state(state.clone());
        }
        self.requeue_pending_notifications();
    }

    /// The trust this store acts under right now: the
    /// run snapshot held to the daemon's published trust
    /// restriction, so a mid-cycle flip toward
    /// human/audit binds incoming, decide, review and
    /// graduation reads through the store instead of
    /// only the next cycle's snapshot.
    pub fn trust(&self) -> crate::config::TrustSettings {
        match &self.broker_state {
            Some(state) => state.effective_trust(self.trust),
            None => self.trust,
        }
    }

    pub fn set_trust(&mut self, trust: crate::config::TrustSettings) {
        self.trust = trust;
    }

    /// Attach the daemon-shared broker state (and hand
    /// it to the notifier): from here `trust()` and the
    /// notify surface judge by the published restriction
    /// beside the snapshot.
    pub fn set_broker_state(&mut self, state: std::sync::Arc<crate::worker_broker::BrokerState>) {
        self.notifier.set_broker_state(state.clone());
        self.broker_state = Some(state);
    }

    pub fn trust_review(&self) -> crate::config::TrustMode {
        self.trust().review
    }

    pub fn set_trust_review(&mut self, mode: crate::config::TrustMode) {
        self.trust.review = mode;
    }

    pub fn trust_decide(&self) -> crate::config::TrustMode {
        self.trust().decide
    }

    /// Load the queue state file: the store object (`entries` plus
    /// `reviews`), or a legacy bare array of updater entries.
    pub fn load(&mut self) -> Result<(), QueueError> {
        // Broker/log retirement is a live external action: a
        // shadow load never captures the seeded live spawns
        // for retirement, or a preview reload would stop the
        // live run's broker.
        let parked = (self.lock_file.is_some() && !self.shadow)
            .then(|| crate::worker_log::parked(&self.entries));
        self.load_from_text(&self.read_text()?)?;
        if let Some(parked) = parked {
            self.merged_away_runs.extend(parked);
        }
        // Only a writer needs a baseline; status and the transient disk copy never save.
        self.refresh_loaded_snapshots();
        Ok(())
    }

    pub(crate) fn read_text(&self) -> Result<String, QueueError> {
        // A non-regular or dangling store (a FIFO would block
        // the read) fails closed instead of hanging the writer
        // open or reading as missing.
        match crate::atomic::verified_state_file_presence(Path::new(&self.path)) {
            Ok(crate::atomic::FilePresence::Regular) => {}
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => {
                return Err(QueueError(format!(
                    "cannot read queue file {}: {}",
                    self.path,
                    std::io::Error::from(std::io::ErrorKind::NotFound)
                )));
            }
            Err(refusal) => return Err(queue_file_refusal(&self.path, refusal)),
        }
        crate::atomic::read_state_text_bounded(Path::new(&self.path), MAX_QUEUE_FILE_BYTES)
            .map_err(|e| QueueError(format!("cannot read queue file {}: {e}", self.path)))
    }

    /// Parse queue state already read from the file: the parse half
    /// of `load`, so the heartbeat merge can read once and parse the
    /// same bytes instead of a pre-check read plus a `load` re-read —
    /// the file can move between the two reads, and the second read
    /// can then name different bytes than the pre-check approved.
    /// The stamps are recorded only once the parse succeeded, so they
    /// name the bytes just adopted.
    pub(crate) fn load_from_text(&mut self, text: &str) -> Result<(), QueueError> {
        let comparisons_from = self.path.clone();
        self.load_from_text_with_comparisons(text, &comparisons_from)
    }

    pub(crate) fn load_from_text_with_comparisons(
        &mut self,
        text: &str,
        comparisons_from: &str,
    ) -> Result<(), QueueError> {
        if let Some(refusal) = store_refusal(text, &self.path) {
            return Err(refusal);
        }
        // A legacy file is a bare array of updater entries; anything
        // else is the store object. The shape is picked from the
        // first non-space byte so a corrupt file reports the parse
        // error for the shape it actually is, never the other one's.
        let store: QueueStoreFile = if text.trim_start().starts_with('[') {
            let entries: Vec<QueueEntry> = serde_json::from_str(text)
                .map_err(|e| QueueError(format!("invalid queue file {}: {e}", self.path)))?;
            QueueStoreFile {
                schema_version: None,
                entries,
                reviews: Vec::new(),
                batches: Vec::new(),
                pool_stamps: Vec::new(),
                cleanup_last_run_unix: None,
                cleanup_retry_after_unix: None,
                cleanup_failure_count: 0,
                reviewer_discovery: None,
                unknown_items: Vec::new(),
                submission_baseline: None,
                decisions: Vec::new(),
                scan_cursor: None,
                incoming_poll: IncomingPollState::default(),
                pending_collection: None,
                pending_dispatch: None,
                retire_charge: None,
                pending_marks: Vec::new(),
                pending_receipts: Vec::new(),
                cleanup_hygiene_first_seen: BTreeMap::new(),
                cleanup_hygiene_unrecorded: HygieneUnrecorded::default(),
                llm_backend_outage: None,
                llm_outage_packages: std::collections::HashSet::new(),
                last_cycle_dispatch: None,
                pending_target_cleanups: Vec::new(),
                update_checks: Vec::new(),
                outcomes: Default::default(),
            }
        } else {
            serde_json::from_str(text)
                .map_err(|e| QueueError(format!("invalid queue file {}: {e}", self.path)))?
        };
        // Record the file's mtime and content hash as loaded, only
        // now that the parse succeeded: the guarded save compares
        // the live file against these stamps, so they must name the
        // bytes just adopted. Recording them before the parse left
        // stamps naming bytes a failed parse rejected, breaking the
        // invariant the comment above the guarded save states. A
        // metadata failure leaves the mtime unset, and the guarded
        // save then treats the file as changed.
        self.loaded_mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
        // Compact duplicates: a file can hold several entries for one
        // package. Keep the most recently updated entry per work
        // item (latest `updated_at`, later position wins ties) and
        // drop the rest, so the file converges to one entry per work
        // item on the next save.
        self.entries = compact(store.entries);
        self.staged_comparison = None;
        self.comparisons_dirty |=
            crate::filing_diff::restore(comparisons_from, text, &mut self.entries);
        if self.comparisons_dirty {
            // A reload between retries must not lose the only copy of a pending patch.
            for old in self.loaded_entries.values() {
                let Some(record) = &old.comparison else {
                    continue;
                };
                if self.entries.iter().any(|e| {
                    e.comparison.is_none()
                        && e.comparison_id == old.comparison_id
                        && record.matches(e)
                }) {
                    crate::filing_diff::publish(&mut self.entries, (**record).clone());
                }
            }
        }
        // Migrate lock-carried action intents (older files): the
        // intent moved onto the entry, but an old file's lock may
        // still carry one — a crashed mid-filing entry's guard.
        // Merge it onto the entry naming every distinct write
        // (an entry intent beside a distinct lock intent is two
        // writes, never first-wins); the lock field is never
        // written again, so the next save drops it from the file.
        for entry in self.entries.iter_mut() {
            if entry
                .obs_submission
                .as_ref()
                .is_some_and(|s| !s.valid_for(entry.spawn_record.as_ref()))
            {
                entry.obs_submission = None;
            }
            if let (Some(b), Some(spawn)) = (&mut entry.obs_build, &entry.spawn_record) {
                if !b.matches_spawn(spawn) {
                    entry.obs_build = None;
                } else if !crate::obs_build::Observation::public_link_allowed(Some(spawn)) {
                    b.url = None;
                }
            }
            let lock_intent = entry
                .lock
                .as_mut()
                .and_then(|lock| lock.action_intent.take());
            if lock_intent.is_some() {
                entry.action_intent =
                    merge_action_intent_components([entry.action_intent.take(), lock_intent]);
            }
        }
        // The same for review records: one record per (instance, ref).
        self.reviews = repair_review_records(compact_review_records(store.reviews));
        // Batch records repair against the entry stamps: a
        // dangling stamp clears and an inconsistent record drops
        // (see `crate::batch::repair_batches`), so a corrupt
        // store cannot hold entries from dispatch forever.
        self.batches = crate::batch::repair_batches(&mut self.entries, store.batches);
        self.pool_stamps = store.pool_stamps;
        self.cleanup_last_run_unix = store.cleanup_last_run_unix;
        self.cleanup_backoff = CleanupBackoff::from_persisted(
            store.cleanup_retry_after_unix,
            store.cleanup_failure_count,
        );
        self.reviewer_discovery = store.reviewer_discovery;
        self.unknown_items = store.unknown_items;
        self.submission_baseline = store.submission_baseline;
        self.decisions = store.decisions;
        self.scan_cursor = store.scan_cursor;
        self.incoming_poll = store.incoming_poll;
        self.pending_collection = store.pending_collection;
        self.pending_dispatch = store.pending_dispatch;
        self.retire_charge = store.retire_charge;
        self.pending_marks = store.pending_marks;
        self.pending_receipts = store.pending_receipts;
        self.cleanup_hygiene_first_seen = store.cleanup_hygiene_first_seen;
        self.cleanup_hygiene_unrecorded = store.cleanup_hygiene_unrecorded;
        self.llm_backend_outage = store.llm_backend_outage;
        self.llm_outage_packages = store.llm_outage_packages;
        self.last_cycle_dispatch = store.last_cycle_dispatch;
        self.pending_target_cleanups = store.pending_target_cleanups;
        self.update_checks = store.update_checks;
        self.outcomes = store.outcomes;
        self.outcomes.normalize_loaded();
        // A (re)load means nothing in memory was taken by this
        // process: every lock in the store came from the file, so
        // a CLI takeover of one is adopted like any other disk
        // change — the taken marks from before the load are stale.
        self.entry_locks_taken.clear();
        self.record_locks_taken.clear();
        // A reload (a restart, or the daemon's cycle-start
        // reload) re-records the outstanding notifications
        // into the notifier, so the next flush sends them. A
        // disabled notifier records nothing.
        self.requeue_pending_notifications();
        self.bump_entries_shape();
        self.bump_reviews_shape();
        Ok(())
    }

    /// Refresh the load-time snapshots to the in-memory state: the
    /// store now matches the file just written. Called at the end of
    /// a mutable load and after a successful `save` or a `Written`
    /// guarded save, never after a failed or refused write.
    pub(crate) fn refresh_loaded_snapshots(&mut self) {
        self.pending_target_cleanups = self.committed_target_cleanups();
        if !self.shadow && !self.merged_away_runs.is_empty() {
            // Unconfirmed abandons return to the retry set:
            // the next save or reload reconciles them again.
            self.merged_away_runs = crate::worker_log::reconcile(
                std::mem::take(&mut self.merged_away_runs),
                &self.entries,
            );
        }
        self.merge_baselines.clear();
        self.loaded_entries = self
            .entries
            .iter()
            .map(|e| {
                (
                    (e.target.clone(), e.package.clone(), e.instance.clone()),
                    e.clone(),
                )
            })
            .collect();
        self.loaded_reviews = self
            .reviews
            .iter()
            .map(|r| ((r.instance.clone(), r.reference.clone()), r.clone()))
            .collect();
        self.loaded_batches = self
            .batches
            .iter()
            .map(|b| (b.id.clone(), b.clone()))
            .collect();
        self.loaded_pending_cleanups = self
            .pending_target_cleanups
            .iter()
            .map(|c| c.run_id.clone())
            .collect();
        self.loaded_update_checks = self.update_checks.clone();
        // A lock this process took stays taken only while the entry
        // or record still holds a lock: releasing it (or dropping
        // the entry) releases the claim, so a later disk lock for
        // the same work item is adopted like any other CLI change.
        let live_entry_locks: std::collections::HashSet<(Target, String, String)> = self
            .entries
            .iter()
            .filter(|e| e.lock.is_some())
            .map(|e| (e.target.clone(), e.package.clone(), e.instance.clone()))
            .collect();
        self.entry_locks_taken
            .retain(|key| live_entry_locks.contains(key));
        let live_record_locks: std::collections::HashSet<(String, String)> = self
            .reviews
            .iter()
            .filter(|r| r.lock.is_some())
            .map(|r| (r.instance.clone(), r.reference.clone()))
            .collect();
        self.record_locks_taken
            .retain(|key| live_record_locks.contains(key));
    }

    /// Merge what a lock-bypassing writer (heartbeat CLI) landed on
    /// disk since load, so the next save does not discard it. Entries
    /// and review records: disk-only items adopt wholesale; shared
    /// items merge field by field against the load-time snapshot
    /// (untouched fields adopt disk, touched keep memory). Pending
    /// target cleanups do not merge field by field: a shared run
    /// keeps the in-memory copy, and a disk run adopts by run id
    /// only when absent from both memory and the load-time snapshot,
    /// so a cleanup swept since load never resurrects. Journals
    /// union; held locks merge heartbeat fields. Queue-level fields
    /// stay in-memory except update checks, reconciled by ID against
    /// the load-time snapshot (a completed outcome beats a pending
    /// copy, the later completion wins between completed copies,
    /// removals honoured both ways). `updated_at` keeps the newer
    /// stamp. Missing file merges nothing; unreadable file fails the
    /// merge; unparsable bytes carry no CLI mutation, so the save
    /// proceeds and heals loudly. Returns true when anything adopted.
    /// Concurrent writes to the same work cannot both win: the
    /// daemon's in-memory copy wins, and the journal union preserves
    /// both actors' history.
    pub fn merge_disk_changes(&mut self) -> Result<bool, QueueError> {
        self.merge_disk_state().map(|(merged, _)| merged)
    }

    // Only entries and reviews mirror the daemon merge; preview must not advance its save baseline.
    pub(crate) fn merged_scope_view(&self, disk: &StatusQueue) -> Result<StatusQueue, QueueError> {
        self.merged_scope_view_seeded(None, disk)
    }

    /// The scope view for a mutation during a cycle: the disk
    /// queue alone predates the cycle, so entries and records the
    /// daemon created or moved in memory are missing from it and
    /// a scope confirmation computed from disk alone would not
    /// bind their impact. Seed the view from the published
    /// snapshot (the daemon's stage-boundary state) with the
    /// disk rows as the merge oracle. A shared row keeps the
    /// snapshot's fields — without the cycle-start baseline a
    /// field the snapshot moved cannot be told from a field a
    /// coordinated writer moved on disk, and the snapshot is
    /// the newer state; the writer's disk change binds through
    /// the persisted impact leg the confirmation also covers.
    /// Disk-only rows are adopted whole.
    pub(crate) fn merged_scope_view_from_snapshot(
        &self,
        snapshot_entries: &[QueueEntry],
        snapshot_reviews: &[ReviewRecord],
        disk: &StatusQueue,
    ) -> Result<StatusQueue, QueueError> {
        self.merged_scope_view_seeded(Some((snapshot_entries, snapshot_reviews)), disk)
    }

    pub(crate) fn merged_scope_view_seeded(
        &self,
        snapshot: Option<(&[QueueEntry], &[ReviewRecord])>,
        disk: &StatusQueue,
    ) -> Result<StatusQueue, QueueError> {
        let mut view = Self::empty(&self.path, None);
        match snapshot {
            Some((entries, reviews)) => {
                view.entries = entries.to_vec();
                view.reviews = reviews.to_vec();
                view.loaded_entries = disk
                    .entries
                    .iter()
                    .map(|e| {
                        (
                            (e.target.clone(), e.package.clone(), e.instance.clone()),
                            e.clone(),
                        )
                    })
                    .collect();
                view.loaded_reviews = disk
                    .reviews
                    .iter()
                    .map(|r| ((r.instance.clone(), r.reference.clone()), r.clone()))
                    .collect();
                view.loaded_update_checks = disk.update_checks.clone();
                view.update_checks = disk.update_checks.clone();
            }
            None => {
                view.entries.clone_from(&self.entries);
                view.reviews.clone_from(&self.reviews);
                view.loaded_entries.clone_from(&self.loaded_entries);
                view.loaded_reviews.clone_from(&self.loaded_reviews);
                view.merge_baselines.clone_from(&self.merge_baselines);
                view.entry_locks_taken.clone_from(&self.entry_locks_taken);
                view.record_locks_taken.clone_from(&self.record_locks_taken);
                view.loaded_update_checks
                    .clone_from(&self.loaded_update_checks);
                view.update_checks.clone_from(&self.update_checks);
            }
        }
        // The seeded view loads the disk rows as its merge
        // oracle, not as a load baseline: a disk-only row
        // there is an adoption, never a memory deletion. The
        // unseeded view carries the real baseline.
        view.merge_loaded_state(disk, false, snapshot.is_none())?;
        Ok(StatusQueue {
            queue: view,
            missing: disk.missing,
        })
    }

    pub(crate) fn merge_disk_state(&mut self) -> Result<(bool, Option<String>), QueueError> {
        // Only verified absence merges as missing: a store
        // replaced by a dangling symlink or a non-regular file
        // fails the save closed instead of blocking the merge
        // read (a FIFO) or healing over it.
        match crate::atomic::verified_state_file_presence(Path::new(&self.path)) {
            Ok(crate::atomic::FilePresence::Regular) => {}
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => return Ok((false, None)),
            Err(refusal) => return Err(queue_file_refusal(&self.path, refusal)),
        }
        // One read: this text is the parse input, so the merge
        // can never approve one version of the file and parse
        // another that landed in between.
        let text = match crate::atomic::read_state_text_bounded(
            Path::new(&self.path),
            MAX_QUEUE_FILE_BYTES,
        ) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Removed or swapped after the presence check:
                // only a recheck that verifies absence merges
                // as missing; a dangling replacement refuses.
                return match crate::atomic::verified_state_file_presence(Path::new(&self.path)) {
                    Ok(crate::atomic::FilePresence::VerifiedAbsent) => Ok((false, None)),
                    Ok(crate::atomic::FilePresence::Regular) => Err(QueueError(format!(
                        "cannot read queue file {} for the disk merge: {e}",
                        self.path
                    ))),
                    Err(refusal) => Err(queue_file_refusal(&self.path, refusal)),
                };
            }
            Err(e) => {
                return Err(QueueError(format!(
                    "cannot read queue file {} for the disk merge: {e}",
                    self.path
                )));
            }
        };
        // A store this build refuses (future schema, unknown
        // top-level field) is not unparsable bytes to heal over:
        // saving the in-memory queue over it would destroy state
        // a newer build wrote. Refuse the save instead.
        if let Some(refusal) = store_refusal(&text, &self.path) {
            return Err(refusal);
        }
        let mut disk = Self::empty(&self.path, None);
        if let Err(e) = disk.load_from_text(&text) {
            eprintln!(
                "cannot parse queue file {} for the disk merge ({e}): no CLI mutation is recorded in unparsable bytes, saving the in-memory queue over it",
                self.path
            );
            return Ok((false, None));
        }
        let merged = self.merge_loaded_state(&disk, true, true)?;
        if merged {
            self.loaded_mtime = disk.loaded_mtime;
            self.loaded_hash = disk.loaded_hash;
        }
        Ok((merged, Some(text)))
    }

    /// Three-way merge of one keyed collection against the
    /// load-time snapshot — the collection form of the scalar
    /// `adopt` rule in the batch-decision merge. Per key:
    ///
    /// - disk unchanged since the snapshot (`disk == snapshot`)
    ///   and memory deleted the item: it stays deleted. The
    ///   disk copy predates the deletion; re-adding it
    ///   resurrects state memory deliberately cleared (a batch
    ///   member proof cleared in memory beside a CLI decision
    ///   landing on disk).
    /// - disk added or changed since the snapshot: the disk
    ///   item adopts, including over a memory deletion or a
    ///   memory change — when both sides moved, disk wins,
    ///   like the scalar adopt.
    /// - disk deleted an item the snapshot carried: the
    ///   deletion adopts (disk moved), even over a memory
    ///   change.
    /// - memory-only additions and memory changes beside an
    ///   unchanged disk item stand.
    ///
    /// No snapshot (the owning record formed in memory since
    /// the load) leaves no baseline to judge the disk side
    /// against: disk items adopt, memory-only items stand.
    /// Memory order is preserved; adopted disk additions
    /// append in disk order.
    ///
    /// Deliberate exceptions stay hand-rolled beside this
    /// helper: pending target cleanups (a swept cleanup stays
    /// swept even when the disk copy moved — its identity is
    /// the run), update checks (a memory-moved check survives
    /// a disk prune at the admission cap, completions win),
    /// and outcome rows (append-only evidence, no snapshot).
    pub(crate) fn merge_keyed_collection<T, K>(
        memory: &[T],
        disk: &[T],
        snapshot: Option<&[T]>,
        key: impl Fn(&T) -> K,
    ) -> Vec<T>
    where
        T: PartialEq + Clone,
        K: PartialEq,
    {
        let snap_items: &[T] = snapshot.unwrap_or(&[]);
        let mut merged: Vec<T> = Vec::new();
        for item in memory {
            let item_key = key(item);
            let disk_item = disk.iter().find(|d| key(d) == item_key);
            let snap_item = snap_items.iter().find(|snap| key(snap) == item_key);
            match disk_item {
                // Disk moved since the snapshot (or no baseline
                // to prove it did not): disk wins.
                Some(disk_item) if snap_item.is_none_or(|snap| snap != disk_item) => {
                    merged.push(disk_item.clone());
                }
                // Disk unchanged: the memory copy stands.
                Some(_) => merged.push(item.clone()),
                // Disk deleted a snapshot item: deletion adopts.
                None if snap_item.is_some() => {}
                // Memory-only addition stands.
                None => merged.push(item.clone()),
            }
        }
        for disk_item in disk {
            let item_key = key(disk_item);
            if memory.iter().any(|item| key(item) == item_key) {
                continue;
            }
            let snap_item = snap_items.iter().find(|snap| key(snap) == item_key);
            // Absent from memory and unchanged on disk since
            // the snapshot: memory deleted it; it stays
            // deleted. A disk addition or change adopts.
            if snap_item.is_none_or(|snap| snap != disk_item) {
                merged.push(disk_item.clone());
            }
        }
        merged
    }

    /// `trace_suppression` is false only for the scope view:
    /// a preview suppresses the same fields but must not
    /// append journal/audit traces or log a suppression no
    /// save will persist.
    pub(crate) fn merge_loaded_state(
        &mut self,
        disk: &Self,
        trace_suppression: bool,
        loaded_is_baseline: bool,
    ) -> Result<bool, QueueError> {
        self.comparisons_dirty |= disk.comparisons_dirty;
        let mut merged =
            self.loaded_hash != disk.loaded_hash && self.outcomes.merge_disk(&disk.outcomes);
        // One clock reading for the whole merge: staleness is
        // judged at the same instant for every check, entry
        // and record.
        let now = now_unix();
        // Update checks merge by id against the load-time
        // snapshot, like entries and cleanups: a guarded writer
        // appends a request while the cycle records an outcome
        // in memory, and neither side may erase the other. A
        // completed outcome wins over a pending copy of the same
        // check; the later completion wins between two completed
        // copies (a tie keeps the in-memory copy). Removals are
        // honoured both ways: a check the disk writer pruned at
        // the admission cap (in the snapshot, unchanged in
        // memory, gone from disk) stays pruned instead of
        // resurrecting past the cap on this save, and a check
        // this daemon removed since the load (in the snapshot,
        // gone from memory, unchanged on disk) stays removed.
        // A pruned check the daemon moved in memory survives
        // the retain, so the merged list is pruned toward the
        // cap below: the fresh completion and the writer's new
        // check both stand, the next expendable check goes.
        // Nothing expendable leaves the union past the cap
        // until cooldown; see `prune_to_cap`.
        let loaded_checks = self.loaded_update_checks.clone();
        let before_len = self.update_checks.len();
        self.update_checks.retain(|check| {
            disk.update_checks.iter().any(|c| c.id == check.id)
                || loaded_checks
                    .iter()
                    .find(|c| c.id == check.id)
                    .is_none_or(|loaded| loaded != check)
        });
        merged |= self.update_checks.len() != before_len;
        for check in &disk.update_checks {
            match self.update_checks.iter_mut().find(|c| c.id == check.id) {
                Some(existing) => {
                    let adopt = match (
                        existing.outcome == crate::queue::checks::Outcome::Pending,
                        check.outcome == crate::queue::checks::Outcome::Pending,
                    ) {
                        (true, false) => true,
                        (false, false) => check.completed_at > existing.completed_at,
                        _ => false,
                    };
                    if adopt && *existing != *check {
                        *existing = check.clone();
                        merged = true;
                    }
                }
                None => {
                    // Gone from memory but unchanged on disk since
                    // the load: this daemon removed it; the stale
                    // disk copy must not resurrect it. A disk copy
                    // that moved since the load (a completion the
                    // daemon has not seen) is adopted.
                    let removed_here = loaded_checks
                        .iter()
                        .find(|c| c.id == check.id)
                        .is_some_and(|loaded| loaded == check);
                    if !removed_here {
                        self.update_checks.push(check.clone());
                        merged = true;
                    }
                }
            }
        }
        self.update_checks.sort_by_key(|c| c.id);
        merged |= crate::queue::checks::prune_to_cap(&mut self.update_checks, now);
        // Keep instance wildcards and first-match order within each package.
        fn by_package(entries: &[QueueEntry]) -> std::collections::HashMap<&str, Vec<&QueueEntry>> {
            let mut index = std::collections::HashMap::with_capacity(entries.len());
            for entry in entries {
                index
                    .entry(entry.package.as_str())
                    .or_insert_with(Vec::new)
                    .push(entry);
            }
            index
        }
        fn matching_row<'a>(
            candidates: &[&'a QueueEntry],
            entry: &QueueEntry,
        ) -> Option<&'a QueueEntry> {
            candidates
                .iter()
                .copied()
                .find(|e| e.matches_identity_target(&entry.target, &entry.package, &entry.instance))
                .or_else(|| {
                    candidates.iter().copied().find(|e| {
                        e.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                    })
                })
        }
        // Disk-only entries and records are adopted wholesale: the
        // daemon never saw them, so nothing in memory conflicts.
        let mut memory = by_package(&self.entries);
        let mut additions = Vec::new();
        let mut suppressed_creations: Vec<(Target, String, String)> = Vec::new();
        for disk_entry in &disk.entries {
            // Work-item identity, not strict identity: an
            // empty instance is a wildcard (see
            // `matches_work_item`), so a daemon refresh that
            // stamps the instance ("" -> "default") must
            // not make the disk's pre-refresh entry look
            // disk-only — adopting it would duplicate the
            // work item, and the next load's compact would
            // drop the refreshed entry on an updated_at tie.
            let candidates = memory.entry(&disk_entry.package).or_default();
            // A disk creation beside an in-flight sibling the
            // cycle created in memory does not adopt (it would
            // duplicate the work item) and does not vanish
            // silently: the sibling journal traces it below. A
            // disk row whose identity the load snapshot carries
            // is a shared row or a restamp, never a creation.
            if let Some(sibling) = matching_row(candidates, disk_entry)
                && !self.loaded_entries.contains_key(&(
                    disk_entry.target.clone(),
                    disk_entry.package.clone(),
                    disk_entry.instance.clone(),
                ))
                && !sibling.matches_identity_target(
                    &disk_entry.target,
                    &disk_entry.package,
                    &disk_entry.instance,
                )
                && (sibling.status == "pending" || sibling.status == "in_progress")
            {
                suppressed_creations.push((
                    sibling.target.clone(),
                    sibling.package.clone(),
                    sibling.instance.clone(),
                ));
            }
            // A disk entry identical to the load snapshot but
            // absent from memory was deleted here since the
            // load: the stale disk copy must not resurrect it
            // (the additions leg of `merge_keyed_collection`).
            // A disk copy that moved since the snapshot is a
            // CLI write and adopts.
            let deleted_here = loaded_is_baseline
                && self
                    .loaded_entries
                    .get(&(
                        disk_entry.target.clone(),
                        disk_entry.package.clone(),
                        disk_entry.instance.clone(),
                    ))
                    .is_some_and(|snap| snap == disk_entry);
            if matching_row(candidates, disk_entry).is_none() && !deleted_here {
                candidates.push(disk_entry);
                additions.push(disk_entry.clone());
                self.merge_baselines.insert(
                    (
                        disk_entry.target.clone(),
                        disk_entry.package.clone(),
                        disk_entry.instance.clone(),
                    ),
                    EntryMergeBaseline::Adopted {
                        prior: Box::new(disk_entry.clone()),
                        reclaimed_spawn: false,
                    },
                );
                merged = true;
            }
        }
        drop(memory);
        self.entries.extend(additions);
        if trace_suppression {
            for (target, package, instance) in suppressed_creations {
                // Dedup against the load-time oracle, not any
                // historical trace: a second distinct suppressed
                // creation in a later cycle traces again, while
                // a repeated merge in this cycle (trace already
                // added past the oracle) does not.
                let oracle_traces = self
                    .loaded_entries
                    .get(&(target.clone(), package.clone(), instance.clone()))
                    .map_or(0, |loaded| {
                        loaded
                            .events
                            .iter()
                            .filter(|event| event.event == SUPPRESSED_SIBLING_TRACE)
                            .count()
                    });
                if let Some(sibling) = self
                    .entries
                    .iter_mut()
                    .find(|e| e.matches_identity_target(&target, &package, &instance))
                    && sibling
                        .events
                        .iter()
                        .filter(|event| event.event == SUPPRESSED_SIBLING_TRACE)
                        .count()
                        <= oracle_traces
                {
                    eprintln!(
                        "freshcrab: {SUPPRESSED_SIBLING_TRACE} ({package} instance {instance:?})"
                    );
                    let phase = Self::board_phase(sibling);
                    let journal = QueueEvent::now(
                        &package,
                        &instance,
                        phase,
                        phase,
                        SUPPRESSED_SIBLING_TRACE,
                        "freshcrab",
                    );
                    sibling.events.push(journal);
                    merged = true;
                }
            }
        }
        let mut known: std::collections::BTreeSet<(String, String)> = self
            .reviews
            .iter()
            .map(|r| (r.instance.clone(), identity_reference(&r.reference)))
            .collect();
        for disk_record in &disk.reviews {
            let key = (
                disk_record.instance.clone(),
                identity_reference(&disk_record.reference),
            );
            // Same additions leg as entries: a disk record
            // identical to the snapshot but absent from memory
            // was deleted here and stays deleted; a moved disk
            // copy adopts.
            let deleted_here = loaded_is_baseline
                && self
                    .loaded_reviews
                    .get(&(disk_record.instance.clone(), disk_record.reference.clone()))
                    .is_some_and(|snap| snap == disk_record);
            if known.insert(key) && !deleted_here {
                self.reviews.push(disk_record.clone());
                merged = true;
            }
        }
        // Pending target cleanups are the one queue-level list a
        // lock-bypassing writer mutates: a CLI takeover defers a
        // cleanup into it (see `clear_spawn_for`), so a daemon
        // save that wrote its own list would drop the CLI's
        // addition. Adopt a disk cleanup by run id only when it
        // is in neither memory nor the load-time snapshot — one
        // entry per run, so a shared run keeps the in-memory
        // path (the daemon's copy wins on conflict, like a
        // shared entry). A run in the snapshot but not in memory
        // was swept by this daemon since the load: the disk copy
        // carrying it is stale (it predates the sweep), so it
        // must not come back — adopting it would re-queue a
        // cleanup the sweep already finished, and the next
        // cycle's save would keep resurrecting it.
        for disk_cleanup in &disk.pending_target_cleanups {
            if !self
                .pending_target_cleanups
                .iter()
                .any(|c| c.run_id == disk_cleanup.run_id)
                && !self.loaded_pending_cleanups.contains(&disk_cleanup.run_id)
            {
                self.pending_target_cleanups.push(disk_cleanup.clone());
                merged = true;
            }
        }
        // Shared entries and records merge field by field against
        // the load-time snapshot (see `merge_entry_fields` /
        // `merge_record_fields`).
        let mut entries_changed = false;
        let mut records_changed = false;
        let on_disk = by_package(&disk.entries);
        // In-flight siblings in memory, aligned with
        // `self.entries`: a disk retry beside one suppresses
        // at the merge, the backstop for a sibling created
        // after the handler's snapshot published.
        let in_flight_siblings: Vec<bool> = self
            .entries
            .iter()
            .enumerate()
            .map(|(at, entry)| {
                self.entries.iter().enumerate().any(|(other_at, other)| {
                    other_at != at
                        && other.matches_work_item_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                        )
                        && (other.status == "pending" || other.status == "in_progress")
                })
            })
            .collect();
        for (entry_at, entry) in self.entries.iter_mut().enumerate() {
            let Some(disk_entry) = on_disk
                .get(entry.package.as_str())
                .and_then(|candidates| matching_row(candidates, entry))
            else {
                continue;
            };
            // Even equal rows may need journal trimming or lock reconciliation.
            if entry.lock.is_none()
                && entry.events.len() <= QUEUE_EVENT_JOURNAL_CAP
                && entry == disk_entry
            {
                continue;
            }
            // The disk copy carries the load-time identity: the daemon
            // may have re-stamped the in-memory instance since the
            // load (a Hotfix refresh stamps "" -> "default", see
            // `Queue::add`), so the memory key misses the snapshot
            // and the CLI mutation is lost. The disk entry is the
            // one being merged, so its key is the oracle's key.
            let snapshot = self.loaded_entries.get(&(
                disk_entry.target.clone(),
                disk_entry.package.clone(),
                disk_entry.instance.clone(),
            ));
            let key = (
                entry.target.clone(),
                entry.package.clone(),
                entry.instance.clone(),
            );
            let daemon_took = self.entry_locks_taken.contains(&key);
            // Capture every run this entry records before the
            // merge — spawn and dispatch-intent/orphan runs
            // alike: a disk clear of an intent-only orphan
            // merges in beside an unchanged (or absent) spawn,
            // and the confirming save must retire its broker
            // and log receiver like a merged-away spawn. A run
            // cleared locally before the merge is not recorded
            // here and its own funnel already retired it; a run
            // still standing after the merge keeps both (see
            // `worker_log::reconcile`). A shadow merge retires
            // nothing live.
            let parked_before = (self.lock_file.is_some()
                && !self.shadow
                && (entry.spawn_record.is_some() || entry.has_dispatch_intent()))
            .then(|| crate::worker_log::parked(std::slice::from_ref(entry)));
            let disk_assignment = disk_entry.lock.as_ref().map(ItemLock::assignment);
            let competing =
                daemon_took && entry.lock.as_ref().map(ItemLock::assignment) != disk_assignment;
            if Self::merge_entry_fields(
                entry,
                snapshot,
                disk_entry,
                daemon_took,
                self.merge_baselines.get(&key),
                now,
                in_flight_siblings[entry_at],
                trace_suppression,
            )? {
                merged = true;
                entries_changed = true;
                if let Some(parked) = parked_before {
                    self.merged_away_runs.extend(parked);
                }
                // A takeover ends local ownership even if the write later fails.
                let yielded =
                    competing && entry.lock.as_ref().map(ItemLock::assignment) == disk_assignment;
                if yielded {
                    self.entry_locks_taken.remove(&key);
                }
                if (!daemon_took || yielded)
                    && entry.instance == disk_entry.instance
                    && entry.lock.as_ref().map(ItemLock::assignment) == disk_assignment
                    && entry.status == disk_entry.status
                {
                    let provisional = match self.merge_baselines.get(&key) {
                        Some(EntryMergeBaseline::StaleRequeue(run)) => run.as_deref(),
                        _ => None,
                    };
                    // First naming can win after a local reclaim staged the generated ID.
                    if let Some(run) = snapshot
                        .and_then(|e| e.lock.as_ref())
                        .and_then(|l| l.unnamed_run.as_ref())
                        && provisional == Some(run.id.as_str())
                        && !disk
                            .outcomes
                            .runs
                            .iter()
                            .any(|r| r.instance == entry.instance && r.id == run.id)
                    {
                        self.outcomes.runs.retain(|r| {
                            r.instance != entry.instance
                                || r.package != entry.package
                                || r.id != run.id
                                || !matches!(
                                    r.state,
                                    crate::outcomes::Run::Cancelled | crate::outcomes::Run::Unknown
                                )
                        });
                    }
                    self.outcomes
                        .resume_adopted_claim(entry, provisional, &disk.outcomes);
                    // A provisional adoption can lose its lock before a retry. The CLI
                    // clears the lock, but only reclaim owns the staged spawn removal.
                    let reclaimed_spawn = entry.spawn_record.is_some()
                        && entry.spawn_record == disk_entry.spawn_record
                        && match self.merge_baselines.get(&key) {
                            Some(EntryMergeBaseline::StaleRequeue(_)) => {
                                snapshot.is_some_and(|old| old.spawn_record == entry.spawn_record)
                            }
                            Some(EntryMergeBaseline::Adopted {
                                prior,
                                reclaimed_spawn,
                            }) => *reclaimed_spawn && prior.spawn_record == entry.spawn_record,
                            None => false,
                        };
                    if entry.lock.is_none() && reclaimed_spawn {
                        // The reclaim that staged this removal
                        // took the spawn through the funnel in
                        // its own process; when that was not
                        // this process, the merged row dropping
                        // the spawn is the removal this process
                        // sees. Capture it like every other
                        // merged-away spawn: the confirming
                        // save or reload retires its log
                        // receiver and stops its broker, while a
                        // preview or rolled-back merge stops
                        // nothing.
                        if self.lock_file.is_some() && !self.shadow {
                            self.merged_away_runs
                                .extend(crate::worker_log::parked(std::slice::from_ref(entry)));
                        }
                        entry.spawn_record = None;
                        entry.revoked_at = None;
                    }
                    // The merged row also contains unsaved local edits.
                    self.merge_baselines.insert(
                        key,
                        EntryMergeBaseline::Adopted {
                            prior: Box::new(disk_entry.clone()),
                            reclaimed_spawn,
                        },
                    );
                }
            }
            // A worker can start another run without taking a new lock.
            // Only the run on the merged lock can still report a result.
            let owner = entry.lock.as_ref().and_then(|l| l.external_run.as_deref());
            if entry.instance == disk_entry.instance
                && disk_entry
                    .lock
                    .as_ref()
                    .and_then(|l| l.external_run.as_deref())
                    .is_some_and(|id| Some(id) != owner)
            {
                self.outcomes
                    .finish_claim(disk_entry, crate::outcomes::Run::Unknown);
            }
        }
        let disk_by_key: std::collections::BTreeMap<(String, String), &ReviewRecord> = disk
            .reviews
            .iter()
            .map(|r| ((r.instance.clone(), identity_reference(&r.reference)), r))
            .collect();
        for record in self.reviews.iter_mut() {
            let key = (
                record.instance.clone(),
                identity_reference(&record.reference),
            );
            let Some(disk_record) = disk_by_key.get(&key).copied() else {
                continue;
            };
            let snapshot = self
                .loaded_reviews
                .get(&(record.instance.clone(), record.reference.clone()));
            let daemon_took = self
                .record_locks_taken
                .contains(&(record.instance.clone(), record.reference.clone()));
            if Self::merge_record_fields(
                record,
                snapshot,
                disk_record,
                daemon_took,
                now,
                trace_suppression,
            )? {
                merged = true;
                records_changed = true;
            }
        }
        // The merge adopts entry fields (a `batch_id` stamp
        // among them) without adopting batch records, which stay
        // in-memory queue-level state: repair the pair so an
        // adopted stamp naming no record clears here instead of
        // holding its entry from dispatch, and a record's member
        // list follows the merged stamps.
        {
            let batches_before = self.batches.clone();
            let stamps_before: Vec<Option<String>> =
                self.entries.iter().map(|e| e.batch_id.clone()).collect();
            let mut batches = std::mem::take(&mut self.batches);
            // A disk-only batch record adopts like a disk-only
            // review record; the in-memory copy of a shared id
            // wins, and the repair below drops any adopted
            // record the merged stamps do not support (a batch
            // this daemon dissolved leaves no stamps, so its
            // stale disk record cannot resurrect it).
            for disk_batch in &disk.batches {
                // Same additions leg as entries: a disk batch
                // identical to the snapshot but absent from
                // memory was dissolved here and stays dissolved
                // (the repair below is the second line, dropping
                // an adopted record no stamp supports); a moved
                // disk copy — a decision recorded against it —
                // adopts and the repair judges it.
                let deleted_here = loaded_is_baseline
                    && self
                        .loaded_batches
                        .get(&disk_batch.id)
                        .is_some_and(|snap| snap == disk_batch);
                if !batches.iter().any(|b| b.id == disk_batch.id) && !deleted_here {
                    batches.push(disk_batch.clone());
                }
            }
            // Human batch decisions are CLI/API writes the
            // daemon never makes: adopt the disk decision
            // state (hold / retry / file-partial /
            // approve-testing / waive-nits) over the in-memory
            // copy, like entry decision fields, or the daemon
            // save overwrites the decision. Detection keys on
            // `decision_seq`, not the decision/decider pair: a
            // repeat decision by the same decider after a
            // re-escalation (retry, waive-nits,
            // approve-testing) carries the same pair, and the
            // pair alone read it as already adopted and lost
            // it. Adoption is three-way against the load
            // snapshot — every field the disk decision changed
            // adopts, fields only memory moved keep memory —
            // and it covers the decision's full state effects:
            // a nits-retry proof clear drops the member
            // filing, the batch filing, stamp and verdict on
            // disk, and adopting only the decision fields left
            // the daemon re-escalating on the stale proof.
            // The status-family effects ride only while the
            // batch is not terminal on either side, so a filed
            // batch never resurrects.
            for batch in batches.iter_mut() {
                let Some(disk_batch) = disk.batches.iter().find(|b| b.id == batch.id) else {
                    continue;
                };
                let snapshot = self.loaded_batches.get(&batch.id);
                // Only a disk decision recorded since the
                // snapshot is a CLI write; an unchanged disk
                // copy is stale beside an in-memory decision
                // this process recorded. Without a snapshot
                // (the batch formed in memory) the sequence
                // and pair against memory decide.
                let disk_decision_new = match snapshot {
                    Some(snap) => {
                        disk_batch.decision_seq != snap.decision_seq
                            || disk_batch.decision != snap.decision
                            || disk_batch.decided_by != snap.decided_by
                    }
                    None => {
                        disk_batch.decision_seq > batch.decision_seq
                            || (disk_batch.decision_seq == batch.decision_seq
                                && (disk_batch.decision != batch.decision
                                    || disk_batch.decided_by != batch.decided_by))
                    }
                };
                if !disk_decision_new || disk_batch.decision_seq < batch.decision_seq {
                    continue;
                }
                // Adopt one field the disk side changed since
                // the snapshot (every field, with no snapshot).
                fn adopt<T: PartialEq + Clone>(target: &mut T, disk: &T, snapshot: Option<&T>) {
                    if snapshot.is_none_or(|snap| snap != disk) {
                        *target = disk.clone();
                    }
                }
                adopt(
                    &mut batch.decision,
                    &disk_batch.decision,
                    snapshot.map(|snap| &snap.decision),
                );
                adopt(
                    &mut batch.decided_by,
                    &disk_batch.decided_by,
                    snapshot.map(|snap| &snap.decided_by),
                );
                adopt(
                    &mut batch.decision_seq,
                    &disk_batch.decision_seq,
                    snapshot.map(|snap| &snap.decision_seq),
                );
                adopt(
                    &mut batch.partial_approved,
                    &disk_batch.partial_approved,
                    snapshot.map(|snap| &snap.partial_approved),
                );
                adopt(
                    &mut batch.testing_approved_stamp,
                    &disk_batch.testing_approved_stamp,
                    snapshot.map(|snap| &snap.testing_approved_stamp),
                );
                adopt(
                    &mut batch.nits_waived_stamp,
                    &disk_batch.nits_waived_stamp,
                    snapshot.map(|snap| &snap.nits_waived_stamp),
                );
                adopt(
                    &mut batch.pending_filing,
                    &disk_batch.pending_filing,
                    snapshot.map(|snap| &snap.pending_filing),
                );
                adopt(
                    &mut batch.batch_stamp,
                    &disk_batch.batch_stamp,
                    snapshot.map(|snap| &snap.batch_stamp),
                );
                adopt(
                    &mut batch.ocr_verdict,
                    &disk_batch.ocr_verdict,
                    snapshot.map(|snap| &snap.ocr_verdict),
                );
                // Every keyed batch collection merges
                // three-way against the snapshot (see
                // `merge_keyed_collection`): a proof, member,
                // outcome, budget charge or residue name memory
                // deleted beside an unchanged disk copy stays
                // deleted; a disk addition or change adopts;
                // memory-only state stands. `members` is
                // re-derived from the merged entry stamps by
                // the repair below, so its merge only keeps the
                // record coherent until then; residue only ever
                // grows in the writers, so its merge is the
                // union unless a side deleted a name.
                batch.member_filings = Self::merge_keyed_collection(
                    &batch.member_filings,
                    &disk_batch.member_filings,
                    snapshot.map(|snap| snap.member_filings.as_slice()),
                    |filing| filing.package.clone(),
                );
                batch.members = Self::merge_keyed_collection(
                    &batch.members,
                    &disk_batch.members,
                    snapshot.map(|snap| snap.members.as_slice()),
                    |member| member.clone(),
                );
                batch.member_outcomes = Self::merge_keyed_collection(
                    &batch.member_outcomes,
                    &disk_batch.member_outcomes,
                    snapshot.map(|snap| snap.member_outcomes.as_slice()),
                    |outcome| outcome.package.clone(),
                );
                batch.budget_charged = Self::merge_keyed_collection(
                    &batch.budget_charged,
                    &disk_batch.budget_charged,
                    snapshot.map(|snap| snap.budget_charged.as_slice()),
                    |member| member.clone(),
                );
                batch.branch_residue = Self::merge_keyed_collection(
                    &batch.branch_residue,
                    &disk_batch.branch_residue,
                    snapshot.map(|snap| snap.branch_residue.as_slice()),
                    |name| name.clone(),
                );
                if batch.status != "done" && disk_batch.status != "done" {
                    let was_in_progress = batch.status == "in_progress";
                    adopt(
                        &mut batch.status,
                        &disk_batch.status,
                        snapshot.map(|snap| &snap.status),
                    );
                    adopt(
                        &mut batch.escalation_reason,
                        &disk_batch.escalation_reason,
                        snapshot.map(|snap| &snap.escalation_reason),
                    );
                    adopt(
                        &mut batch.escalated_at,
                        &disk_batch.escalated_at,
                        snapshot.map(|snap| &snap.escalated_at),
                    );
                    adopt(
                        &mut batch.blocking_member,
                        &disk_batch.blocking_member,
                        snapshot.map(|snap| &snap.blocking_member),
                    );
                    adopt(
                        &mut batch.handoff,
                        &disk_batch.handoff,
                        snapshot.map(|snap| &snap.handoff),
                    );
                    adopt(
                        &mut batch.attempts,
                        &disk_batch.attempts,
                        snapshot.map(|snap| &snap.attempts),
                    );
                    // A decision returning the batch to
                    // pending drops a stale lock, never a live
                    // in-progress run's.
                    if batch.status == "pending" && !was_in_progress {
                        batch.lock = None;
                    }
                }
            }
            self.batches = crate::batch::repair_batches(&mut self.entries, batches);
            if self.batches != batches_before
                || self
                    .entries
                    .iter()
                    .map(|e| &e.batch_id)
                    .ne(stamps_before.iter())
            {
                merged = true;
                entries_changed = true;
            }
        }
        if entries_changed {
            self.bump_entries_shape();
        }
        if records_changed {
            self.bump_reviews_shape();
        }

        Ok(merged)
    }

    /// Merge the disk lock into the in-memory lock with the load-time
    /// snapshot as the oracle (the shared lock rule for entries and
    /// records), in this order: a disk lock of the same identity
    /// merges only its newer heartbeat fields; a stale (reclaimable)
    /// in-memory lock yields to a disk takeover or clear, so a CLI
    /// takeover of a stuck dispatch survives the daemon's next save
    /// (see `daemon_save_adopts_a_cli_takeover_of_a_stale_lock`); the
    /// daemon's lock wins when the daemon took it since the load
    /// (`daemon_took`) or touched it since the snapshot (memory
    /// differs from snapshot) — a disk lock of a different identity
    /// never displaces a live one (see
    /// `daemon_save_does_not_merge_a_different_lock`). The taken
    /// flag is the discriminator the snapshot cannot give: our own
    /// saves refresh the snapshot, so a lock the daemon took reads
    /// memory-equals-snapshot exactly like a lock it merely loaded.
    /// When the daemon neither took nor touched the lock (memory
    /// equals snapshot), a changed or removed disk lock is a CLI
    /// mutation — a takeover or a clear — and is adopted whole, so
    /// a daemon save never writes a stale lock back over a CLI
    /// claim or resurrects a lock the CLI cleared. Returns the
    /// merged lock and whether anything was adopted.
    pub(crate) fn merge_lock_fields(
        memory: &Option<ItemLock>,
        snapshot: &Option<ItemLock>,
        disk: &Option<ItemLock>,
        daemon_took: bool,
        now: u64,
    ) -> (Option<ItemLock>, bool) {
        // Same identity on both sides: merge the newer heartbeat
        // fields, whichever side wins the identity below.
        if let (Some(memory), Some(disk_lock)) = (memory, disk)
            && memory.locked_by == disk_lock.locked_by
            && memory.locked_at == disk_lock.locked_at
        {
            // Progress is sticky within a run, never across a worker restart.
            if memory.external_run != disk_lock.external_run {
                if snapshot
                    .as_ref()
                    .is_some_and(|s| s.external_run == memory.external_run)
                {
                    return (disk.clone(), true);
                }
                return (Some(memory.clone()), false);
            }
            let mut lock = memory.clone();
            let adopted = lock.merge_heartbeat(disk_lock);
            return (Some(lock), adopted);
        }
        // A stale in-memory lock is dead work, however the daemon
        // got it — but only against a disk change: a takeover (a
        // different lock on disk) or a clear (the snapshot held a
        // lock the disk removed) wins, so the daemon's next save
        // never writes the stale lock back over the takeover. A
        // disk that never carried the lock says nothing about it:
        // the daemon's own take is not on disk yet, so the
        // daemon-wins rule below keeps it. A live lock keeps that
        // rule too.
        if memory.as_ref().is_some_and(|lock| lock.reclaimable(now))
            && (disk.is_some() || snapshot.is_some())
        {
            return (disk.clone(), disk != memory);
        }
        // A lock this process took, or one the daemon touched since
        // the snapshot, is owned by the live daemon: it wins.
        if daemon_took || memory != snapshot {
            return (memory.clone(), false);
        }
        // Untouched, and a different (or removed) disk lock: adopt it.
        (disk.clone(), disk != memory)
    }

    /// Merge one shared entry's disk copy into the in-memory entry,
    /// field by field, with the load-time snapshot as the oracle: a
    /// field the daemon did not touch since the load (memory equals
    /// snapshot) adopts the disk value; a field the daemon touched
    /// (memory differs from snapshot) keeps the in-memory value. The
    /// journal always unions — it is append-only, so both actors'
    /// events survive — and the lock follows the shared merge (see
    /// `merge_lock_fields`): a live daemon lock wins when the daemon
    /// touched it, a stale one yields to the disk lock, a changed or
    /// removed disk lock on an untouched entry is adopted whole, and
    /// a disk lock of the same identity merges only its newer
    /// heartbeat fields. Returns true when the entry changed. The
    /// merge runs
    /// over the serialized JSON values, so a field added to the
    /// struct later is covered without a new merge arm: the field
    /// lists are the structs themselves. An entry created in memory
    /// after the load has no snapshot: the in-memory copy stands
    /// whole (see `merge_disk_changes`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn merge_entry_fields(
        entry: &mut QueueEntry,
        snapshot: Option<&QueueEntry>,
        disk: &QueueEntry,
        daemon_took: bool,
        baseline: Option<&EntryMergeBaseline>,
        now: u64,
        in_flight_sibling: bool,
        trace_suppression: bool,
    ) -> Result<bool, QueueError> {
        let previous = match baseline {
            Some(EntryMergeBaseline::Adopted { prior, .. }) => Some(prior.as_ref()),
            _ => None,
        };
        let Some(snapshot) = previous.or(snapshot) else {
            // Created in memory since the load, with a
            // different disk row under the same identity: the
            // disk row's safety state carries onto the memory
            // row whole — embargo, intents, spawn, filing and
            // escalation union toward safe like compaction, a
            // CLI claim lock adopts when the memory row holds
            // none, and the journal unions — instead of the
            // disk row dropping whole at the overwriting save.
            let before = entry.clone();
            // The carry merges the claim lock (escalating on
            // a conflict) and unions the journal sorted and
            // capped; repeating either merge here would
            // re-append the journal events the cap just
            // trimmed, past the cap and out of order.
            super::entry_ops::carry_lock_intent(entry, disk);
            if disk.status == "done"
                && entry.status == "pending"
                && disk.upstream_version == entry.upstream_version
            {
                entry.status = "done".to_string();
                entry.pending_filing = None;
            }
            let carried = *entry != before;
            // The drop traces instead of vanishing at the
            // save that overwrites it.
            if trace_suppression
                && disk != entry
                && entry
                    .events
                    .iter()
                    .filter(|event| event.event == SUPPRESSED_BINDING_TRACE)
                    .count()
                    <= disk
                        .events
                        .iter()
                        .filter(|event| event.event == SUPPRESSED_BINDING_TRACE)
                        .count()
            {
                eprintln!(
                    "freshcrab: {SUPPRESSED_BINDING_TRACE} ({} instance {:?})",
                    entry.package, entry.instance
                );
                let phase = Self::board_phase(entry);
                let journal = QueueEvent::now(
                    &entry.package.clone(),
                    &entry.instance.clone(),
                    phase,
                    phase,
                    SUPPRESSED_BINDING_TRACE,
                    "freshcrab",
                );
                entry.events.push(journal);
                return Ok(true);
            }
            return Ok(carried);
        };
        // Only the initial stale requeue needs special treatment. On retry,
        // compare against what we adopted, even if it had already completed.
        let provisional = !daemon_took
            && baseline.is_some_and(|r| r.assignment_unchanged(entry))
            && (previous.is_some() || snapshot.lock.as_ref().is_none_or(|old| old.is_stale(now)))
            && [&*entry, disk].iter().all(|e| {
                e.instance == snapshot.instance
                    && e.created_at == snapshot.created_at
                    && e.upstream_version == snapshot.upstream_version
                    && e.factory_version == snapshot.factory_version
                    && e.target == snapshot.target
            });
        let completed = baseline.is_some()
            && disk.lock.is_none()
            && match disk.status.as_str() {
                "blocked" | "escalated" | "done" => disk.status != snapshot.status,
                "pending" => {
                    disk.pending_filing.is_some() && disk.pending_filing != snapshot.pending_filing
                }
                _ => false,
            };
        let keep_local_assignment = (completed || previous.is_some())
            && !provisional
            && entry.lock.as_ref().is_none_or(|l| !l.reclaimable(now));
        // Same-worker restarts change the run ID; heartbeats don't.
        let replacement = provisional
            && disk.status == "in_progress"
            && disk.lock.as_ref().is_some_and(|new| {
                !new.reclaimable(now)
                    && snapshot.lock.as_ref().is_none_or(|old| {
                        old.locked_by != new.locked_by
                            || (new.external_run.is_some() && new.external_run != old.external_run)
                    })
            });
        let adopt_assignment = replacement || (provisional && (previous.is_some() || completed));
        // Reclaim cleared the spawn locally, but a matching claim still needs it for collect.
        let resume_spawn = replacement
            && disk.spawn_record.as_ref().is_some_and(|spawn| {
                disk.lock.as_ref().and_then(|l| l.external_run.as_deref()) == Some(&spawn.run_id)
            });
        let mem_v = serde_json::to_value(&*entry)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let snap_v = serde_json::to_value(snapshot)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let disk_v = serde_json::to_value(disk)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let mut merged_v = mem_v.clone();
        let mut adopted = false;
        let mut keys: Vec<&str> = Vec::new();
        for v in [&mem_v, &snap_v, &disk_v] {
            if let serde_json::Value::Object(map) = v {
                for k in map.keys() {
                    if !keys.contains(&k.as_str()) {
                        keys.push(k.as_str());
                    }
                }
            }
        }
        // Binding backstop: when the entry's question, run, or
        // held filing moved in memory since the snapshot, a disk
        // operator act validated against the older binding (a
        // decide's unpark, a cancel, a retry, a clear-backoff,
        // an external event) does not adopt onto the newer one,
        // however untouched its own fields read against the
        // snapshot. The daemon's row stands; the operator
        // re-acts against the current binding. Only an operator
        // act is suppressed (see `entry_disk_operator_act`): a
        // disk claim or takeover adoption is the merge working
        // as designed, not a stale binding, and bundling one
        // beside an act does not smuggle the act. A disk retry
        // beside an in-flight sibling the cycle created in
        // memory suppresses on the same terms: the handler
        // snapshot and the disk queue both predated the sibling.
        let disk_operator_act = entry_disk_operator_act(disk, snapshot, &disk_v, &snap_v);
        let binding_moved = disk_operator_act && entry_binding_moved(entry, snapshot);
        let retry_beside_sibling = in_flight_sibling
            && snapshot.status == "cancelled"
            && disk.status == "pending"
            && snapshot
                .cancellation
                .as_ref()
                .is_some_and(|c| c.phase == CancelPhase::Cancelled)
            && disk
                .cancellation
                .as_ref()
                .is_some_and(|c| c.phase == CancelPhase::Retried);
        let suppress_act = binding_moved || retry_beside_sibling;
        let suppression_trace = if retry_beside_sibling && !binding_moved {
            SUPPRESSED_SIBLING_TRACE
        } else {
            SUPPRESSED_BINDING_TRACE
        };
        if suppress_act && trace_suppression {
            eprintln!(
                "freshcrab: {suppression_trace} ({} instance {:?})",
                entry.package, entry.instance
            );
        }
        for key in keys {
            // The journal unions below, the lock merges by identity,
            // and `updated_at` takes the numeric max when anything
            // was adopted — none of the three follows the plain
            // adopt-when-untouched rule.
            if key == "events" || key == "lock" || key == "updated_at" {
                continue;
            }
            // A suppressed act adopts none of its diff: every
            // field the disk write changed since the snapshot
            // stands at the memory value, except the
            // claim/heartbeat-shaped fields that adopt on
            // their own terms below.
            if suppress_act
                && disk_v.get(key) != snap_v.get(key)
                && !entry_disk_diff_exempt(key, disk, snapshot)
            {
                continue;
            }
            // A new local take can return to the snapshot's in_progress status.
            // Don't attach the other run's completion to the winning entry.
            if keep_local_assignment
                && matches!(
                    key,
                    "status"
                        | "pending_filing"
                        | "testing"
                        | "sr_id"
                        | "filed_at"
                        | "filed_filing"
                        | "declined_filing"
                        | "escalated_at"
                        | "escalation_reason"
                        | "escalation_pending"
                        | "escalation_notified"
                        | "handoff"
                        | "handoff_decision"
                        | "ocr_waiver_decision"
                )
            {
                continue;
            }
            if key == "escalation_pending" {
                // A superseding escalation (new ask) landing on disk
                // while the daemon promotes the old marker: the
                // daemon cleared the field (memory null) for the old
                // marker, but the disk marker is a newer one, not
                // the promoted one — adopt it instead of dropping
                // the new ask's delivery record, or the next
                // re-escalation sends it once more. Any other case
                // (the daemon's own marker in memory, or the disk
                // still carrying the promoted marker) follows the
                // plain rule below.
                let memory_cleared = mem_v.get(key).is_none_or(|v| v.is_null());
                if memory_cleared
                    && let Some(disk_marker) = disk_v.get(key)
                    && !disk_marker.is_null()
                    && Some(disk_marker) != snap_v.get(key)
                {
                    let Some(merged) = merged_v.as_object_mut() else {
                        return Err(QueueError(
                            "queue entry did not serialize as an object".to_string(),
                        ));
                    };
                    merged.insert(key.to_string(), disk_marker.clone());
                    adopted = true;
                    continue;
                }
            }
            if mem_v.get(key) == snap_v.get(key)
                || (key == "status" && adopt_assignment)
                || (resume_spawn && matches!(key, "spawn_record" | "revoked_at"))
            {
                if disk_v.get(key) != mem_v.get(key) {
                    adopted = true;
                }
                let Some(merged) = merged_v.as_object_mut() else {
                    return Err(QueueError(
                        "queue entry did not serialize as an object".to_string(),
                    ));
                };
                match disk_v.get(key) {
                    Some(value) => {
                        merged.insert(key.to_string(), value.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
        }
        // Journal union: append disk events not already present, in
        // disk order, then cap like `push_event`. A suppressed
        // act's own events do not union — the journal must not
        // claim a resolved or blocked transition that never
        // landed — while a claim or working event bundled
        // beside it still does. The suppression itself leaves
        // one trace event, deduped across merges that run
        // before a save persists it.
        let mut journal = entry.events.clone();
        for event in &disk.events {
            if !journal.contains(event)
                && !(suppress_act
                    && !snapshot.events.contains(event)
                    && !entry_journal_event_exempt(event))
            {
                journal.push(event.clone());
                adopted = true;
            }
        }
        if suppress_act
            && trace_suppression
            && !journal
                .iter()
                .any(|event| event.event == suppression_trace && !snapshot.events.contains(event))
        {
            let phase = Self::board_phase(entry);
            journal.push(QueueEvent::now(
                &entry.package,
                &entry.instance,
                phase,
                phase,
                suppression_trace,
                "freshcrab",
            ));
            adopted = true;
        }
        if journal.len() > QUEUE_EVENT_JOURNAL_CAP {
            let overflow = journal.len() - QUEUE_EVENT_JOURNAL_CAP;
            journal.drain(..overflow);
        }
        // Lock: the shared merge (see `merge_lock_fields`) — a live
        // daemon lock wins when the daemon took or touched it, a
        // stale one yields to the disk lock; a changed or removed
        // disk lock on an untouched entry is a CLI takeover or clear
        // and is adopted whole.
        // A heartbeat changes progress, not ownership of a provisionally adopted run.
        let same_assignment = entry.lock.as_ref().map(ItemLock::assignment)
            == disk.lock.as_ref().map(ItemLock::assignment);
        let (mut merged_lock, lock_adopted) = if adopt_assignment && !same_assignment {
            (disk.lock.clone(), entry.lock != disk.lock)
        } else if keep_local_assignment || (adopt_assignment && disk.lock == snapshot.lock) {
            (entry.lock.clone(), false)
        } else {
            Self::merge_lock_fields(&entry.lock, &snapshot.lock, &disk.lock, daemon_took, now)
        };
        adopted = adopted || lock_adopted;
        // Resolve ownership first. Only the original unnamed attempt can contribute
        // progress to the winning named run, even if several CLI writes intervened.
        if let (Some(winner), Some(local), Some(remote)) =
            (&mut merged_lock, &entry.lock, &disk.lock)
            && winner.named_in_place
            && local.external_run.is_none() != remote.external_run.is_none()
            && local.locked_by == remote.locked_by
            && local.locked_at == remote.locked_at
        {
            let mut progress = local.clone();
            adopted |= progress.merge_progress(remote);
            winner.last_progress_at = progress.last_progress_at;
            winner.progress_at = progress.progress_at;
            winner.progress = progress.progress;
            winner.step = progress.step;
        }
        let mut merged_entry: QueueEntry = serde_json::from_value(merged_v)
            .map_err(|e| QueueError(format!("cannot deserialize merged queue entry: {e}")))?;
        // The serialized merge carries the digest, never the display bytes.
        merged_entry.comparison = [&*entry, disk]
            .into_iter()
            .filter_map(|candidate| candidate.comparison.as_ref())
            .find(|record| {
                record.matches(&merged_entry)
                    && merged_entry.comparison_id.as_ref() == Some(&record.id())
            })
            .cloned();
        merged_entry.events = journal;
        merged_entry.lock = merged_lock;
        if adopted {
            // `updated_at` holds epoch seconds as a string (see
            // `now_iso`): compare numerically, never lexicographically
            // — "9" sorts after "10" as text but is the older instant.
            let secs = |s: &str| s.parse::<u64>().unwrap_or(0);
            if secs(&disk.updated_at) > secs(&merged_entry.updated_at) {
                merged_entry.updated_at = disk.updated_at.clone();
            }
        }
        let changed = *entry != merged_entry;
        *entry = merged_entry;
        Ok(changed)
    }

    /// Fields the load repair (`repair_review_records`) clears
    /// for records whose action is not accept-trivial (or that
    /// are terminal): the disk copy the merge reads has already
    /// been repaired, so a disk null here is the repair, not
    /// another writer clearing the field — and only the daemon
    /// writes these fields, so a live in-memory value is never
    /// a stale one the disk should overwrite.
    pub(crate) const REPAIR_CLEARED_RECORD_KEYS: [&str; 10] = [
        "grace_until",
        "grace_tier",
        "grace_fingerprint",
        "grace_started",
        "pending_action_intent",
        "approval_approver",
        "approval_review_id",
        "approval_snapshot",
        "approval_head",
        "approval_at",
    ];

    /// Merge one shared review record's disk copy into the in-memory
    /// record, field by field, with the load-time snapshot as the
    /// oracle — the record half of `merge_entry_fields`. Review
    /// records carry no journal, so only the lock and `updated_at`
    /// take the special path.
    pub(crate) fn merge_record_fields(
        record: &mut ReviewRecord,
        snapshot: Option<&ReviewRecord>,
        disk: &ReviewRecord,
        daemon_took: bool,
        now: u64,
        trace_suppression: bool,
    ) -> Result<bool, QueueError> {
        let Some(snapshot) = snapshot else {
            if trace_suppression
                && disk != record
                && record
                    .audit_log
                    .iter()
                    .filter(|line| line.contains(SUPPRESSED_BINDING_TRACE))
                    .count()
                    <= disk
                        .audit_log
                        .iter()
                        .filter(|line| line.contains(SUPPRESSED_BINDING_TRACE))
                        .count()
            {
                eprintln!(
                    "freshcrab: {SUPPRESSED_BINDING_TRACE} ({:?} on {:?})",
                    record.reference, record.instance
                );
                record
                    .audit_log
                    .push(format!("{}: {SUPPRESSED_BINDING_TRACE}", now_iso()));
                return Ok(true);
            }
            return Ok(false);
        };
        let mem_v = serde_json::to_value(&*record)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let snap_v = serde_json::to_value(snapshot)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let disk_v = serde_json::to_value(disk)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let mut merged_v = mem_v.clone();
        let mut adopted = false;
        let mut keys: Vec<&str> = Vec::new();
        for v in [&mem_v, &snap_v, &disk_v] {
            if let serde_json::Value::Object(map) = v {
                for k in map.keys() {
                    if !keys.contains(&k.as_str()) {
                        keys.push(k.as_str());
                    }
                }
            }
        }
        // Binding backstop, the record half of the entry rule:
        // a disk operator act validated against the older
        // escalation, head, or accept binding does not adopt
        // onto the record that moved past it — a human or
        // testing-review decision, a staged pending grade, a
        // clear-backoff wait clear, or any future act field
        // (see `record_disk_operator_act`). A heartbeat or
        // takeover diffs only the lock and stays exempt.
        let disk_operator_act = record_disk_operator_act(disk, snapshot, &disk_v, &snap_v);
        let binding_moved = disk_operator_act && record_binding_moved(record, snapshot);
        if binding_moved && trace_suppression {
            eprintln!(
                "freshcrab: {SUPPRESSED_BINDING_TRACE} ({:?} on {:?})",
                record.reference, record.instance
            );
        }
        for key in keys {
            if key == "lock" || key == "updated_at" {
                continue;
            }
            // A suppressed act adopts none of its diff,
            // audit log included: the trace below replaces
            // the act's own audit entries instead of reading
            // as staged or decided.
            if binding_moved
                && disk_v.get(key) != snap_v.get(key)
                && !record_disk_diff_exempt(key, disk, snapshot)
            {
                continue;
            }
            if binding_moved && key == "audit_log" {
                continue;
            }
            // Never let a repaired-away null clobber a live
            // in-memory value (see `REPAIR_CLEARED_RECORD_KEYS`):
            // the disk copy was repaired on load, so its null
            // is the repair, not a writer clearing the field.
            let disk_is_null = disk_v.get(key).is_none_or(|v| v.is_null());
            let mem_is_set = mem_v.get(key).is_some_and(|v| !v.is_null());
            if Self::REPAIR_CLEARED_RECORD_KEYS.contains(&key) && disk_is_null && mem_is_set {
                continue;
            }
            if mem_v.get(key) == snap_v.get(key) {
                if disk_v.get(key) != mem_v.get(key) {
                    adopted = true;
                }
                let Some(merged) = merged_v.as_object_mut() else {
                    return Err(QueueError(
                        "review record did not serialize as an object".to_string(),
                    ));
                };
                match disk_v.get(key) {
                    Some(value) => {
                        merged.insert(key.to_string(), value.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
        }
        // Lock: the shared merge (see `merge_lock_fields`) — a live
        // daemon lock wins when the daemon took or touched it, a
        // stale one yields to the disk lock; a changed or removed
        // disk lock on an untouched record is a CLI takeover or clear
        // and is adopted whole.
        let (merged_lock, lock_adopted) =
            Self::merge_lock_fields(&record.lock, &snapshot.lock, &disk.lock, daemon_took, now);
        adopted = adopted || lock_adopted;
        let mut merged_record: ReviewRecord = serde_json::from_value(merged_v)
            .map_err(|e| QueueError(format!("cannot deserialize merged review record: {e}")))?;
        merged_record.lock = merged_lock;
        if binding_moved
            && trace_suppression
            && !merged_record.audit_log.iter().any(|line| {
                line.contains(SUPPRESSED_BINDING_TRACE) && !snapshot.audit_log.contains(line)
            })
        {
            merged_record
                .audit_log
                .push(format!("{}: {SUPPRESSED_BINDING_TRACE}", now_iso()));
            adopted = true;
        }
        if adopted {
            let secs = |s: &str| s.parse::<u64>().unwrap_or(0);
            if secs(&disk.updated_at) > secs(&merged_record.updated_at) {
                merged_record.updated_at = disk.updated_at.clone();
            }
        }
        let changed = *record != merged_record;
        *record = merged_record;
        Ok(changed)
    }

    /// Write the queue state file atomically. In dry-run the write
    /// lands on the shadow store; a dry save against the live store
    /// writes nothing. Before writing, the changes a
    /// lock-bypassing writer landed on disk since the load are merged
    /// in (see `merge_disk_changes`), so a daemon save never silently
    /// discards a mid-cycle CLI mutation. Terminal review
    /// records older than `TERMINAL_RETENTION_DAYS` are pruned from
    /// the file (not from memory) — except records whose FIXABLE
    /// verdict still holds the Factory forward
    /// (`ReviewRecord::hold`): a hold outlives terminal pruning,
    /// like the skill's prune keeps a FIXABLE stamp while it may
    /// hold the forward.
    pub fn save(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        self.save_checks(dry_run, &[])
    }

    /// Save where the caller acts on the record next (a spawn,
    /// a filing POST, a follow-up write): a live save must
    /// confirm the directory sync, or the record can revert
    /// on power loss beside the action it guards. Dry and
    /// shadow saves keep plain `save` semantics — nothing
    /// live acts on them.
    pub(crate) fn save_durable(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        if !dry_run.live() || self.shadow {
            return self.save(dry_run);
        }
        if self.save_with_durability(dry_run, true)? {
            Ok(())
        } else {
            Err(QueueError(
                "queue directory sync failed; the intent is not durable".to_string(),
            ))
        }
    }

    pub(crate) fn begin_discovery(&mut self) -> (Vec<QueueEntry>, Notifier) {
        let staged = self.notifier.staging();
        (
            self.entries.clone(),
            std::mem::replace(&mut self.notifier, staged),
        )
    }

    pub(crate) fn save_discovery(
        &mut self,
        dry_run: &DryRun,
        results: &[(u64, Outcome)],
        before: Option<(Vec<QueueEntry>, Notifier)>,
    ) -> Result<(), QueueError> {
        let Some((entries, notifier)) = before else {
            return self.save_checks(dry_run, results);
        };
        let staged = std::mem::replace(&mut self.notifier, notifier);
        self.save_checks(dry_run, results).inspect_err(|_| {
            // A rescue save must not publish work without its check outcome.
            self.entries = entries;
            self.bump_entries_shape();
        })?;
        staged.publish_to(&self.notifier);
        Ok(())
    }

    pub(crate) fn save_checks(
        &mut self,
        dry_run: &DryRun,
        results: &[(u64, Outcome)],
    ) -> Result<(), QueueError> {
        self.save_checks_at(dry_run, results, now_unix())
    }

    pub(crate) fn save_checks_at(
        &mut self,
        dry_run: &DryRun,
        results: &[(u64, Outcome)],
        now: u64,
    ) -> Result<(), QueueError> {
        let routing = self.pending_collection.is_some() && dry_run.live();
        if !self.save_with_writer(
            dry_run,
            results,
            now,
            routing,
            crate::atomic::atomic_write_private_with_durability,
        )? && routing
        {
            return Err(QueueError("collection directory sync failed".into()));
        }
        Ok(())
    }

    /// Only a confirmed directory sync permits discarding recovery evidence.
    pub(crate) fn save_with_durability(
        &mut self,
        dry_run: &DryRun,
        sync_unchanged: bool,
    ) -> Result<bool, QueueError> {
        self.save_with_writer(
            dry_run,
            &[],
            now_unix(),
            sync_unchanged,
            crate::atomic::atomic_write_private_with_durability,
        )
    }

    pub(crate) fn save_with_writer(
        &mut self,
        dry_run: &DryRun,
        results: &[(u64, Outcome)],
        now: u64,
        sync_unchanged: bool,
        write: impl FnOnce(&Path, &str) -> Result<bool, String>,
    ) -> Result<bool, QueueError> {
        // A read-only queue (`open_read`) holds no lock: refusing
        // the save keeps a read from racing a writer's
        // read-modify-write. The guarded save (`save_if_unmodified`)
        // is the exception: it checks the load-time mtime instead.
        if self.lock_file.is_none() {
            return Err(QueueError(
                "cannot save a read-only queue: open_read takes no lock".to_string(),
            ));
        }
        // A dry save against the live store writes nothing:
        // production dry writers hold the shadow fork, so
        // reaching here is a routing bug kept harmless.
        match dry_run.gate_state(
            self.shadow,
            &format!(
                "write queue state file {}",
                crate::dry_run::shadow_path_str(&self.path)
            ),
            &format!("write queue state file {}", self.path),
        ) {
            crate::dry_run::StateGate::Allowed => {}
            crate::dry_run::StateGate::DryOnLive => return Ok(false),
            crate::dry_run::StateGate::LiveOnShadow => {
                return Err(QueueError(format!(
                    "refusing to save dry-run shadow {} in live mode: shadow state is never adopted",
                    self.path
                )));
            }
        }
        // Serialize the merge-plus-write against guarded saves: the
        // CLI's guarded save takes the same guard lock inside
        // the guarded private atomic write, so no CLI write can land
        // between the merge's disk read and the rename below — the
        // merge always reads the current disk state, and the file it
        // writes is the merged one. The lock is held until the
        // function returns.
        let _guard = crate::atomic::guard_lock(Path::new(&self.path)).map_err(QueueError)?;
        // Persist deliveries from earlier flushes first: a pending
        // notification the notifier confirms delivered moves onto
        // its delivered marker here, so this save writes the
        // delivered state instead of re-saving the pending one.
        // A promotion that finds nothing delivered changes nothing.
        self.promote_delivered_notifications(dry_run);
        // Merge first: a change a lock-bypassing writer landed on
        // disk since this store was loaded would otherwise be
        // overwritten by the blind rename below (see
        // `merge_disk_changes`).
        let (_, disk) = self.merge_disk_state()?;
        self.outcomes.retain(now);
        let previous = self.update_checks.clone();
        for (id, outcome) in results {
            if let Some(check) = self
                .update_checks
                .iter_mut()
                .find(|c| c.id == *id && c.outcome == Outcome::Pending)
            {
                check.outcome = *outcome;
                check.completed_at = Some(now);
            }
        }
        let (text, durable) = (|| {
            let comparisons = crate::filing_diff::cache_update(
                &mut self.entries,
                self.loaded_entries.values(),
                self.comparisons_dirty,
            );
            let text = self.serialize_for_save()?;

            // Compare the final bytes under the guard, including pruning and migrations.
            // Replace symlinks as before: guarded writers require a regular file.
            let durable = if disk.as_deref() != Some(text.as_str())
                || !fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file())
            {
                if comparisons {
                    crate::filing_diff::stage(
                        &self.path,
                        disk.as_deref().map(str::as_bytes),
                        &text,
                        &mut self.entries,
                    );
                }
                write(Path::new(&self.path), &text).map_err(QueueError)?
            } else {
                sync_unchanged && crate::atomic::sync_parent(Path::new(&self.path))
            };
            if comparisons {
                self.comparisons_dirty =
                    !crate::filing_diff::store(&self.path, &text, &mut self.entries);
            }
            Ok((text, durable))
        })()
        .inspect_err(|_: &QueueError| self.update_checks = previous)?;

        // Even an identical file may contain a CLI edit just adopted above.
        self.loaded_mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
        self.refresh_loaded_snapshots();
        drop(_guard);
        self.report_progress();

        Ok(durable)
    }

    /// Serialize the store for a save: the entries plus the review records
    /// with terminal pruning, records older than `TERMINAL_RETENTION_DAYS`
    /// dropped from the written copy, not from memory, except records whose
    /// FIXABLE verdict still holds the Factory forward
    /// (`ReviewRecord::hold`): a hold outlives terminal pruning, like the
    /// skill's prune keeps a FIXABLE stamp while it may hold the forward.
    /// The text carries its trailing newline; callers write it exactly as
    /// given. Shared by `save` and `save_if_unmodified`, so the two writes
    /// never drift apart.
    pub(crate) fn serialize_for_save(&self) -> Result<String, QueueError> {
        let now = now_unix();
        let cutoff = now.saturating_sub(TERMINAL_RETENTION_DAYS * 86_400);
        let reviews: Vec<&ReviewRecord> = self
            .reviews
            .iter()
            .filter(|r| {
                r.status != "terminal"
                    || r.hold
                    || r.updated_at.parse::<u64>().map_or(true, |ts| ts > cutoff)
            })
            .collect();
        let store = QueueStoreFile {
            schema_version: Some(STORE_SCHEMA_VERSION),
            entries: &self.entries,
            reviews,
            batches: self.batches.clone(),
            pool_stamps: self.pool_stamps.clone(),
            cleanup_last_run_unix: self.cleanup_last_run_unix,
            cleanup_retry_after_unix: self.cleanup_backoff.retry_after(),
            cleanup_failure_count: self.cleanup_backoff.failure_count(),
            reviewer_discovery: self.reviewer_discovery.clone(),
            unknown_items: self.unknown_items.clone(),
            submission_baseline: self.submission_baseline.clone(),
            decisions: self.decisions.clone(),
            scan_cursor: self.scan_cursor.clone(),
            incoming_poll: self.incoming_poll.clone(),
            pending_collection: self.pending_collection.clone(),
            pending_dispatch: self.pending_dispatch.clone(),
            retire_charge: self.retire_charge.clone(),
            pending_marks: self.pending_marks.clone(),
            pending_receipts: self.pending_receipts.clone(),
            cleanup_hygiene_first_seen: self.cleanup_hygiene_first_seen.clone(),
            cleanup_hygiene_unrecorded: self.cleanup_hygiene_unrecorded,
            llm_backend_outage: self.llm_backend_outage.clone(),
            llm_outage_packages: self.llm_outage_packages.clone(),
            last_cycle_dispatch: self.last_cycle_dispatch.clone(),
            update_checks: self.update_checks.clone(),
            pending_target_cleanups: self.committed_target_cleanups(),
            outcomes: self.outcomes.clone(),
        };
        let mut text = serde_json::to_string_pretty(&store)
            .map_err(|e| QueueError(format!("cannot serialize queue: {e}")))?;
        text.push('\n');
        check_store_within_cap(text.len() as u64)?;
        Ok(text)
    }

    /// Write the queue state file atomically, but only when the target file is
    /// unchanged since this store was loaded (its mtime still equals the
    /// load-time stamp and its bytes still hash to the load-time hash): the
    /// heartbeat's guarded save, for a writer that cannot hold the file lock,
    /// the daemon holds it for its whole run, so the heartbeat CLI loads
    /// read-only and saves optimistically instead. The hash is the gate that
    /// makes the check reliable: the mtime alone cannot tell a concurrent save
    /// apart, two back-to-back writes can share one tick. In
    /// dry-run on the shadow store it writes the shadow like
    /// `save`, guard included; a dry save against the live store
    /// logs the would-do and writes nothing. Returns
    /// `Changed` when the file moved under the caller (nothing was written):
    /// the caller reloads, re-applies its mutation, and retries, bounded by
    /// `HEARTBEAT_SAVE_ATTEMPTS`. A successful write refreshes the load-time
    /// stamps, so a second guarded save without a reload compares against the
    /// just-written file. The guard read carries the queue
    /// read cap, the same bound the load enforces, so a store
    /// the load admitted can always heartbeat. The guard read
    /// allocates a second full copy of the file (peak 2x the
    /// store while the load's copy is held); the no-follow,
    /// nonblocking and regular-file checks still apply.
    pub fn save_if_unmodified(&mut self, dry_run: &DryRun) -> Result<GuardedSave, QueueError> {
        self.save_guarded(dry_run).map(|outcome| match outcome {
            crate::atomic::GuardedWrite::Changed => GuardedSave::Changed,
            _ => GuardedSave::Written,
        })
    }

    pub(crate) fn save_guarded(
        &mut self,
        dry_run: &DryRun,
    ) -> Result<crate::atomic::GuardedWrite, QueueError> {
        use crate::atomic::GuardedWrite;
        match dry_run.gate_state(
            self.shadow,
            &format!(
                "write queue state file {}",
                crate::dry_run::shadow_path_str(&self.path)
            ),
            &format!("write queue state file {}", self.path),
        ) {
            crate::dry_run::StateGate::Allowed => {}
            crate::dry_run::StateGate::DryOnLive => return Ok(GuardedWrite::Renamed),
            crate::dry_run::StateGate::LiveOnShadow => {
                return Err(QueueError(format!(
                    "refusing to save dry-run shadow {} in live mode: shadow state is never adopted",
                    self.path
                )));
            }
        }
        // Persist deliveries from earlier flushes first (see
        // `save`): the guarded save writes the delivered
        // markers, not the pending ones.
        self.promote_delivered_notifications(dry_run);
        let comparisons = crate::filing_diff::cache_update(
            &mut self.entries,
            self.loaded_entries.values(),
            self.comparisons_dirty,
        );
        self.outcomes.retain(now_unix());
        let text = self.serialize_for_save()?;
        let written = crate::atomic::atomic_write_if_unchanged_with_hooks_private(
            Path::new(&self.path),
            &text,
            self.loaded_mtime,
            self.loaded_hash,
            Some(MAX_QUEUE_FILE_BYTES),
            |path| match self.takeover_guard.take() {
                Some(guard) => Ok(guard),
                None => crate::atomic::guard_lock(path),
            },
            |current| {
                if comparisons {
                    crate::filing_diff::stage(&self.path, current, &text, &mut self.entries);
                }
            },
        )
        .map_err(|e| QueueError(e.message))?;
        if written != GuardedWrite::Changed {
            if comparisons {
                self.comparisons_dirty =
                    !crate::filing_diff::store_if_current(&self.path, &text, &mut self.entries);
            }
            self.loaded_mtime = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
            self.refresh_loaded_snapshots();
        }
        Ok(written)
    }

    /// Persist the store, then notify for what landed (the stage
    /// contract): a successful save flushes the notifications
    /// the run recorded; a failed save discards the pending events
    /// and returns the error. The discard is the point: the pending
    /// set is shared across views of the store, so without it the
    /// next stage's successful save and flush would send them for
    /// state that never landed. Retries stay queued for a later
    /// flush — the run continues past a stage failure, so one
    /// exists. When the save set markers for the discarded events
    /// (cooldown markers, hygiene first-seen), the caller clears
    /// them in the `Err` arm: a later save must not persist
    /// markers for events that were discarded.
    pub fn save_and_flush(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        match self.save(dry_run) {
            Ok(()) => {
                self.notifier().flush(dry_run);
                self.save_promoted_markers(dry_run);
                Ok(())
            }
            Err(e) => {
                self.notifier().discard_pending();
                Err(e)
            }
        }
    }

    /// Like `save_and_flush`, for the last save in the run: a
    /// failed save discards the pending events and then flushes
    /// the retries — they report state that already landed, and
    /// the run ends here, so no later flush exists to send them.
    /// The dispatcher is the last stage; a per-entry save failure
    /// aborts the batch the same way.
    pub fn save_and_flush_last(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        match self.save(dry_run) {
            Ok(()) => {
                self.notifier().flush(dry_run);
                self.save_promoted_markers(dry_run);
                Ok(())
            }
            Err(e) => {
                self.notifier().discard_pending();
                self.notifier().flush(dry_run);
                Err(e)
            }
        }
    }

    /// Move pending notifications the notifier confirms delivered
    /// onto their delivered markers: an escalation, cooldown-expiry,
    /// or hotfix-arrival the flush sent is marked notified, so a
    /// later sweep or re-escalation does not send it again. A
    /// pending notification the flush did not deliver stays
    /// pending — the next run re-sends it. Returns true when any
    /// marker moved. Delivery is read from the notifier's sent set
    /// (`was_told`, without counting dry-run notes: a preview is
    /// not a send). Callers save again when this returns true, so
    /// the moved markers reach the file promptly; a crash between
    /// the flush and that save re-sends once (the pending marker
    /// is still in the file), never loses the notification.
    pub fn promote_delivered_notifications(&mut self, dry_run: &DryRun) -> bool {
        // Namespace gate only, no would-do recording: promotion
        // runs unconditionally inside every save, and a dry
        // preview delivered nothing (`was_told` excludes dry
        // notes), so a mismatch simply promotes nothing.
        if !self.namespace_matches(dry_run) {
            return false;
        }
        let mut promoted = false;
        for entry in self.entries.iter_mut() {
            let Some(marker) = entry.escalation_pending.clone() else {
                continue;
            };
            // The marker carries the reason separately from the
            // fingerprint: the reason rebuilds the event from the
            // entry's current handoff, so the rebuilt event matches
            // the recorded one when the handoff is unchanged — the
            // normal case. A handoff that moved since the marker
            // was set leaves the pending marker for the next
            // escalation to supersede.
            let event = NotifyEvent::blocked_package(entry, &marker.reason);
            if self.notifier.was_told(&event, false) {
                entry.escalation_notified = Some(marker);
                entry.escalation_pending = None;
                promoted = true;
            }
        }
        for record in self.reviews.iter_mut() {
            if record.cooldown_expired_pending
                && let Some(event) = NotifyEvent::cooldown_expired(record)
                && self.notifier.was_told(&event, false)
            {
                record.cooldown_expired_notified = true;
                record.cooldown_expired_pending = false;
                promoted = true;
            }
            if let Some(fingerprint) = record.hotfix_arrival_pending.clone() {
                let event = NotifyEvent::hotfix_arrived_with_fingerprint(record, &fingerprint);
                if self.notifier.was_told(&event, false) {
                    record.hotfix_arrival_notified = true;
                    record.hotfix_arrival_pending = None;
                    promoted = true;
                }
            }
        }
        for item in self.unknown_items.iter_mut() {
            let Some(pending) = item.pending_reason.clone() else {
                continue;
            };
            if pending != item.reason {
                continue;
            }
            let event = NotifyEvent::unknown_item(item);
            if self.notifier.was_told(&event, false) {
                item.notified_reason = Some(pending);
                item.pending_reason = None;
                promoted = true;
            }
        }
        promoted
    }

    /// Re-record the outstanding notifications into the notifier:
    /// after a load (a restart, or the daemon's cycle-start reload)
    /// or a notifier attach, the pending markers in the file are
    /// the only record of notifications a failed send left
    /// undelivered — recording them again lets the next flush send
    /// them without a new escalation or sweep trigger. A disabled
    /// notifier records nothing, so the markers stay durable. The
    /// notifier dedups against sent, pending, and retries, so a
    /// requeue never double-records an event already queued.
    pub(crate) fn requeue_pending_notifications(&mut self) {
        for entry in &self.entries {
            let Some(marker) = &entry.escalation_pending else {
                continue;
            };
            let event = NotifyEvent::blocked_package(entry, &marker.reason);
            self.notifier.notify(&event);
        }
        for record in &self.reviews {
            if record.cooldown_expired_pending
                && let Some(event) = NotifyEvent::cooldown_expired(record)
            {
                self.notifier.notify(&event);
            }
            if let Some(fingerprint) = &record.hotfix_arrival_pending {
                let event = NotifyEvent::hotfix_arrived_with_fingerprint(record, fingerprint);
                self.notifier.notify(&event);
            }
        }
        for item in &self.unknown_items {
            if item.pending_reason.as_deref() == Some(item.reason.as_str()) {
                let event = NotifyEvent::unknown_item(item);
                self.notifier.notify(&event);
            }
        }
    }

    /// Persist markers a flush just promoted: after a successful
    /// save-and-flush, the delivered notifications' markers moved
    /// from pending to notified in memory — a second save writes
    /// them, so a crash before the next cycle does not re-send
    /// them. A failed promotion save is logged, not fatal: the
    /// delivery already landed, so the worst case is one duplicate
    /// send on the next run.
    pub(crate) fn save_promoted_markers(&mut self, dry_run: &DryRun) {
        if self.promote_delivered_notifications(dry_run)
            && let Err(e) = self.save(dry_run)
        {
            eprintln!(
                "could not persist delivered-notification markers ({e}): the next run may re-send once"
            );
        }
    }

    /// True when entries for the (package, instance) pair span
    /// several targets: a lookup naming no target cannot say
    /// which entry it means, so it acts on none of them.
    pub(crate) fn ambiguous_identity(&self, package: &str, instance: &str) -> bool {
        let mut targets = self
            .entries
            .iter()
            .filter(|e| e.matches_identity(package, instance))
            .map(|e| &e.target);
        match targets.next() {
            None => false,
            Some(first) => targets.any(|target| target != first),
        }
    }

    /// The one target every entry for the (package, instance)
    /// pair shares, or Factory when no entry matches (the
    /// target-named lookup then reports the missing entry).
    /// Callers check `ambiguous_identity` first.
    pub(crate) fn unambiguous_target(&self, package: &str, instance: &str) -> Target {
        self.entries
            .iter()
            .find(|e| e.matches_identity(package, instance))
            .map(|e| e.target.clone())
            .unwrap_or_default()
    }

    pub(crate) fn ambiguous_identity_error(package: &str, instance: &str) -> QueueError {
        QueueError(format!(
            "queue entry for package {package:?} (instance {instance:?}) exists for several targets; name the target"
        ))
    }

    /// The error for a lookup that found no entry for the
    /// (package, instance) pair. The instance is named only when
    /// one was given, so the legacy package-only callers keep
    /// their exact message.
    pub(crate) fn no_entry_error(package: &str, instance: &str) -> QueueError {
        if instance.is_empty() {
            QueueError(format!("no queue entry for package {package:?}"))
        } else {
            QueueError(format!(
                "no queue entry for package {package:?} (instance {instance:?})"
            ))
        }
    }

    /// Return the entry for `package`, or None. Matches the first
    /// entry for the package with no instance (see `find_for`):
    /// callers that hold an instance-carrying entry use that
    /// instead, so they never act on another instance's entry.
    pub fn find(&self, package: &str) -> Option<&QueueEntry> {
        self.find_for(package, "")
    }

    /// Return the entry for the (package, instance) pair, or None.
    /// Matches strictly (see `QueueEntry::matches_identity`): an
    /// empty instance matches only entries with no instance.
    /// `find_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn find_for(&self, package: &str, instance: &str) -> Option<&QueueEntry> {
        if self.ambiguous_identity(package, instance) {
            return None;
        }
        let target = self.unambiguous_target(package, instance);
        self.find_for_target(&target, package, instance)
    }

    pub fn find_for_target(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
    ) -> Option<&QueueEntry> {
        self.entries
            .iter()
            .find(|e| e.matches_identity_target(target, package, instance))
    }

    /// True when a task for `package` is already pending or running.
    /// Checks every entry, not just the first: once a non-pending
    /// entry (blocked / done) exists for a package, `find` would return
    /// that one and miss a later pending duplicate.
    pub fn in_flight(&self, package: &str) -> bool {
        self.in_flight_for(package, "")
    }

    /// True when a task for the (package, instance) work item is
    /// already pending or running. Keys on the work-item identity
    /// (see `QueueEntry::matches_work_item`): a pending Hotfix
    /// entry for another instance does not count, and a pending
    /// Routine entry (no instance) counts for every instance.
    /// `in_flight_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn in_flight_for(&self, package: &str, instance: &str) -> bool {
        if self.ambiguous_identity(package, instance) {
            // A query, not an act: work in flight on any target
            // is in flight, and answering false would admit a
            // duplicate beside it.
            return self.entries.iter().any(|e| {
                e.matches_work_item(package, instance)
                    && (e.status == "pending" || e.status == "in_progress")
            });
        }
        let target = self.unambiguous_target(package, instance);
        self.in_flight_for_target(&target, package, instance)
    }

    pub fn in_flight_for_target(&self, target: &Target, package: &str, instance: &str) -> bool {
        self.entries.iter().any(|e| {
            e.matches_work_item_target(target, package, instance)
                && (e.status == "pending" || e.status == "in_progress")
        })
    }

    /// Resolve an omitted instance the way the heartbeat does:
    /// the caller names the package only, and the store pins the
    /// one entry for it. A pinned instance passes through
    /// unchanged (the caller's lookup errors when no such entry
    /// exists); no entry for the package returns `None`, so the
    /// caller can take its creation path; several entries refuse
    /// as ambiguous, never guessed. The one omitted-instance rule,
    /// read by the external event, claim, and heartbeat paths, so
    /// it changes once.
    pub fn resolve_instance(
        &self,
        package: &str,
        instance: &str,
        action: &str,
    ) -> Result<Option<String>, QueueError> {
        if !instance.is_empty() {
            return Ok(Some(instance.to_string()));
        }
        let mut identities: Vec<(&Target, &str)> = self
            .entries
            .iter()
            .filter(|e| e.package == package)
            .map(|e| (&e.target, e.instance.as_str()))
            .collect();
        identities.sort();
        identities.dedup();
        match identities.as_slice() {
            [] => Ok(None),
            [(_, one)] => Ok(Some((*one).to_string())),
            several => {
                let named = several
                    .iter()
                    .map(|(target, instance)| format!("{target} instance {instance:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(QueueError(format!(
                    "cannot {action} {package}: the package exists for several targets/instances ({named}); name the instance"
                )))
            }
        }
    }

    /// Map a handover revoke outcome to the takeover refusal it
    /// carries, if any: a completed or failed run stays parked for
    /// collect, a revoked run with an unattested completion stays
    /// parked for watcher attestation, a permanently unreadable
    /// file stays for triage, a transient failure stays for the
    /// next cycle. One mapping for the read-only inspect, the
    /// dry-run preview, and the live revoke, so the three never
    /// drift apart: the inspect never checks for a sidecar, so
    /// the live eligibility passes a sidecar entry to the live
    /// revoke, which reports the revoked-with-completion arms
    /// and refuses; the dry preview computes those arms
    /// read-only and refuses the same way. A plain revoked
    /// handover carries no refusal here: the reconcile refuses
    /// it inside the attestation window and only takes over
    /// past it. A removed or gone file carries no refusal.
    pub(crate) fn handover_takeover_refusal(
        package: &str,
        path: &str,
        outcome: Result<Option<crate::handover::RevokeOutcome>, crate::handover::RevokeError>,
    ) -> Result<(), QueueError> {
        match outcome {
            Ok(Some(crate::handover::RevokeOutcome::Completed)) => Err(QueueError(format!(
                "cannot take over {package}: its handover already completed and awaits collection; run collect or reclaim first"
            ))),
            Ok(Some(crate::handover::RevokeOutcome::Failed)) => Err(QueueError(format!(
                "cannot take over {package}: its handover already failed and awaits collection; run collect or reclaim first"
            ))),
            Ok(Some(crate::handover::RevokeOutcome::RevokedWithCompletion)) => {
                Err(QueueError(format!(
                    "cannot take over {package}: its handover was revoked with an unattested completion and awaits watcher attestation; run reclaim first"
                )))
            }
            Ok(Some(crate::handover::RevokeOutcome::RevokedWithUnusableCompletion)) => {
                Err(QueueError(format!(
                    "cannot take over {package}: its handover was revoked with an unusable completion sidecar and awaits triage; run reclaim first"
                )))
            }
            Ok(Some(_)) | Ok(None) => Ok(()),
            Err(e) if e.is_permanent() => Err(QueueError(format!(
                "cannot take over {package}: handover file {path} permanently unreadable ({}); reclaim will escalate it for triage",
                e.message()
            ))),
            Err(e) => Err(QueueError(format!(
                "cannot take over {package}: cannot revoke handover file {path} ({}); retry next cycle",
                e.message()
            ))),
        }
    }

    /// Read-only eligibility for taking over a stale lock: the
    /// same refusals `reconcile_stale_lock_for` enforces — a
    /// finished handover stays parked for collect, an
    /// unreconciled action intent stays for the reclaim cycle,
    /// and an unreadable handover stays for triage or retry —
    /// without revoking, clearing, or dropping anything. A
    /// dry gate previews the revoke outcome read-only, so a
    /// dry-run claim or event refuses a sidecar or unusable
    /// completion like the live reconcile, and a dry-on-live
    /// gate also refuses a plain revocable handover inside
    /// the attestation window (it cannot anchor the window on
    /// the live store; the shadow reconcile anchors it in the
    /// preview instead). The live gate keeps the inspect, so
    /// the live revoke stays the enforcement point. Returns
    /// `true` when a stale lock is present and may be taken
    /// over, `false` when no stale lock is present.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stale_takeover_eligible(
        &self,
        target: &Target,
        package: &str,
        instance: &str,
        worker: &str,
        continuing: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        let (stale, finished, intent, dispatch_run, spawn) = match self
            .entries
            .iter()
            .find(|e| e.matches_identity_target(target, package, instance))
        {
            Some(entry) if entry.cancelling() || entry.needs_cancel_collection() => {
                return Err(QueueError("cancellation pending".into()));
            }
            Some(entry) if entry.settlement_deferred() => {
                return Err(QueueError(format!(
                    "cannot take over {package}: settlement pending"
                )));
            }
            Some(entry) => match &entry.lock {
                Some(lock) if lock.locked_by != worker && lock.reclaimable(now) => (
                    true,
                    entry.muse_spawn_finished(),
                    entry.action_intent.clone(),
                    // Crash-residue orphan runs other than the
                    // continuing claim's own run and the spawn
                    // record's run: a takeover would start work
                    // beside a possible orphan. The matching run
                    // is that worker itself, preserved live and
                    // unclaimed, claiming its own intent.
                    entry
                        .first_orphan_run_id_except(continuing)
                        .map(str::to_string),
                    entry
                        .spawn_record
                        .as_ref()
                        .map(|spawn| (spawn.run_id.clone(), entry.spawn_container_bearing())),
                ),
                _ => (false, false, None, None, None),
            },
            None => return Err(Self::no_entry_error(package, instance)),
        };
        if !stale {
            return Ok(false);
        }
        if finished {
            return Err(QueueError(format!(
                "cannot take over {package}: its handover already completed and awaits collection; run collect or reclaim first"
            )));
        }
        if let Some(intent) = intent {
            return Err(QueueError(format!(
                "cannot take over {package}: unreconciled action intent ({intent}); reclaim will escalate it"
            )));
        }
        if let Some(run_id) = dispatch_run {
            return Err(QueueError(format!(
                "cannot take over {package}: unreconciled dispatch intent (run {run_id}); the dispatch guard resolves it on the next dispatch"
            )));
        }
        // A distinct container-bearing spawn is never cleared
        // by a takeover: the queue owns no container kill, so
        // clearing its record would leave a still-running
        // container unrecorded beside the claimant. Refuse
        // and keep the spawn for reclaim (whose kill pass
        // stops it) or the dispatch guard. The spawn run's
        // own claim is that worker continuing and proceeds;
        // a distinct handover spawn resolves by the revoke
        // below, like reclaim.
        if let Some((spawn_run, container_bearing)) = &spawn
            && continuing != Some(spawn_run.as_str())
            && *container_bearing
        {
            return Err(QueueError(format!(
                "cannot take over {package}: unreconciled spawn (run {spawn_run}) may still be running; run reclaim or dispatch first so its container is stopped before the record clears"
            )));
        }
        // The continuing run's own handover is never inspected
        // for revoke: it is the claimant's live request.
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
            // A distinct handover spawn with no derivable or
            // recorded path cannot be revoked here: clearing
            // it would drop the only record of a possible
            // live request.
            if spawn.is_some() && paths.is_empty() {
                return Err(QueueError(format!(
                    "cannot take over {package}: spawn (run {run_id}) handover path cannot be derived; run reclaim first"
                )));
            }
            for path in &paths {
                if dry_run.enabled() {
                    // Preview the revoke outcome per path: the
                    // inspect cannot distinguish a plain revoke
                    // from a sidecar or unusable completion, or
                    // a removed requested file, so it would pass
                    // a run collect owns and park one live takes
                    // over at once. Where the live revoke would
                    // mutate — a refusal, or a plain revoke past
                    // the attestation window live re-revokes
                    // before clearing — the plan records the
                    // would-revoke; the shadow reconcile records
                    // its own for a plain revoke it parks or
                    // clears.
                    match crate::handover::preview_revoke_outcome(
                        std::path::Path::new(path),
                        &run_id,
                    ) {
                        Ok(crate::handover::RevokeOutcome::Revoked) if !self.shadow => {
                            let elapsed = self
                                .revoked_at_for(target, package, instance, &run_id)
                                .is_some_and(|revoked_at| {
                                    now.saturating_sub(revoked_at)
                                        > crate::handover::ATTESTATION_WINDOW_SECS
                                });
                            dry_run.allow(&format!("revoke handover file {path}"));
                            if !elapsed {
                                return Err(QueueError(format!(
                                    "cannot take over {package}: its handover would be revoked and awaits watcher attestation for the attestation window; run reclaim first"
                                )));
                            }
                        }
                        Ok(
                            outcome @ (crate::handover::RevokeOutcome::RevokedWithCompletion
                            | crate::handover::RevokeOutcome::RevokedWithUnusableCompletion),
                        ) => {
                            dry_run.allow(&format!("revoke handover file {path}"));
                            Self::handover_takeover_refusal(package, path, Ok(Some(outcome)))?;
                        }
                        outcome => {
                            Self::handover_takeover_refusal(package, path, outcome.map(Some))?;
                        }
                    }
                } else {
                    let outcome = crate::handover::inspect_handover_for_revoke(
                        std::path::Path::new(path),
                        &run_id,
                    );
                    Self::handover_takeover_refusal(package, path, outcome)?;
                }
            }
        }
        Ok(true)
    }

    /// Reconcile a stale lock held by another worker before a
    /// takeover, with the same rules `reclaim_stale` applies — the
    /// claim path never drops a lock silently. A lock held by the
    /// same worker, or one that is not reclaimable yet, is not
    /// stale: the caller leaves it to `lock_entry_for`, which
    /// heartbeats the former and refuses the latter. A finished
    /// run stays parked for collect, and an unreconciled action
    /// intent stays for the reclaim cycle to escalate: both refuse
    /// the takeover without mutating, so no prior work is lost.
    /// A handover file is revoked before the spawn is cleared, so
    /// a completed or failed run keeps its record for collect, a
    /// permanently unreadable one stays for reclaim's triage, and
    /// a transient revoke failure leaves the entry for the next
    /// cycle. Only a revoked handover without a completion
    /// sidecar past the attestation window, a removed, or a gone
    /// handover clears the spawn and drops the lock — inside the
    /// window the takeover refuses like the reclaim parks, so a
    /// completion landing after the probe still reaches collect.
    /// The eligibility runs in dry-run too
    /// (see `stale_takeover_eligible`); the gate below guards
    /// only the revoke, the spawn clear, and the lock drop.
    /// `reconcile_stale_lock_for_target` without naming the target: acts only
    /// when every entry for the (package, instance) pair shares
    /// one target. Several targets for one package make the
    /// pair ambiguous, and an ambiguous lookup acts on none of
    /// them rather than the first.
    pub fn reconcile_stale_lock_for(
        &mut self,
        package: &str,
        instance: &str,
        worker: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if self.ambiguous_identity(package, instance) {
            return Err(Self::ambiguous_identity_error(package, instance));
        }
        let target = self.unambiguous_target(package, instance);
        self.reconcile_stale_lock_for_target(&target, package, instance, worker, now, dry_run)
    }

    pub fn reconcile_stale_lock_for_target(
        &mut self,
        target: &Target,
        package: &str,
        instance: &str,
        worker: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.reconcile_stale_assignment(target, package, instance, worker, None, now, dry_run)
    }
}

#[cfg(test)]
mod durable_and_merge_tests {
    use super::*;

    fn entry() -> QueueEntry {
        QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        )
    }

    #[test]
    fn store_save_cap_matches_the_load_cap() {
        // serialize_for_save refuses past the load cap, so
        // a plain save can never land a store the next
        // load refuses.
        assert!(check_store_within_cap(MAX_QUEUE_FILE_BYTES).is_ok());
        assert!(check_store_within_cap(MAX_QUEUE_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn save_durable_refuses_an_unconfirmed_directory_sync() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let live = DryRun::new(false);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.add(entry(), DedupChecks::none(), &live).unwrap();
        crate::atomic::FAIL_DIR_SYNC.replace(Some(path.clone()));
        assert!(
            queue.save_durable(&live).is_err(),
            "live intent save accepted an unconfirmed directory sync"
        );
        // Plain save keeps its semantics for non-intent state.
        queue.save(&live).unwrap();
    }

    #[test]
    fn merge_without_snapshot_carries_the_disk_row_state() {
        let mut memory = entry();
        let mut disk = entry();
        disk.embargoed = true;
        disk.lock = Some(crate::queue::ItemLock::new("cli", 1000));
        disk.action_intent = Some("file SR for foo".to_string());
        disk.add_dispatch_intent(DispatchIntent::new("run-a", "1000"));
        let changed =
            Queue::merge_entry_fields(&mut memory, None, &disk, false, None, 2000, false, false)
                .unwrap();
        assert!(changed);
        assert!(memory.embargoed, "disk embargo dropped in merge");
        assert_eq!(
            memory.lock.as_ref().map(|lock| lock.locked_by.as_str()),
            Some("cli"),
            "CLI claim lock dropped in merge"
        );
        assert_eq!(memory.action_intent.as_deref(), Some("file SR for foo"));
        assert!(memory.has_dispatch_intent(), "disk intent dropped in merge");
    }

    #[test]
    fn merge_without_snapshot_journal_stays_sorted_and_capped() {
        // The disk journal unions once, sorted and capped:
        // a second union after the carry would re-append
        // the trimmed oldest events past the cap.
        let mut memory = entry();
        let mut disk = entry();
        for index in 0..(QUEUE_EVENT_JOURNAL_CAP + 5) {
            let mut event = QueueEvent::now("foo", "", "pending", "pending", "disk", "test");
            event.time = format!("{:04}", index);
            event.event = format!("event-{index}");
            disk.events.push(event);
        }
        Queue::merge_entry_fields(&mut memory, None, &disk, false, None, 2000, false, false)
            .unwrap();
        assert_eq!(memory.events.len(), QUEUE_EVENT_JOURNAL_CAP);
        assert!(
            memory
                .events
                .windows(2)
                .all(|pair| pair[0].time <= pair[1].time),
            "journal out of order after merge"
        );
        assert_eq!(memory.events[0].event, "event-5");
    }

    #[test]
    fn queue_read_refuses_a_file_over_the_cap() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        std::fs::write(&path, vec![b'x'; 4096]).unwrap();
        assert!(crate::atomic::read_state_text_bounded(&path, 1024).is_err());
        assert!(crate::atomic::read_state_text_bounded(&path, 8192).is_ok());
    }
}
