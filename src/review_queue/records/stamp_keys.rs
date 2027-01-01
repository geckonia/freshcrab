use super::*;

/// A human-edited prepared body is validated like the
/// composed body that will post before it can be approved:
/// non-empty, inside the size cap once the generated
/// grace sentence stands in it, and no approval-shaped
/// line (the follow-up commit message is size-checked
/// only). Validating the edit alone would approve an
/// at-cap body the mandatory sentence then pushes over.
fn validate_prepared_body(
    kind: &str,
    grace: Option<(&str, u64)>,
    body: &str,
) -> Result<(), ReviewQueueError> {
    if body.trim().is_empty() {
        return Err(ReviewQueueError::new(
            "prepared body must not be empty".to_string(),
        ));
    }
    let composed = match grace {
        Some((tier, days)) => compose_grace_body(body, &grace_sentence(tier, days)),
        None => body.to_string(),
    };
    check_body_size(&composed)?;
    if kind != "follow-up" {
        check_comment_body(&composed)?;
    }
    Ok(())
}

/// The Gitea stamp key (`incoming-review.sh` `derive_gitea`):
/// sha256 over canonical JSON of kind, id, creator, head, base,
/// base ref, merge base, files (path to sha and mode, from the
/// head tree) and base files (path to sha and mode, from the
/// merge-base tree, not the base branch).
///
/// The forge reads that feed it — the head-tree and merge-base-tree
/// file lists — are not re-derived live: the daemon lists no trees
/// itself, so the caller supplies the inputs it already holds.
#[allow(clippy::too_many_arguments)]
pub fn gitea_stamp_key(
    id: &str,
    creator: &str,
    head: &str,
    base: &str,
    base_ref: &str,
    merge_base: &str,
    files: &BTreeMap<String, (String, String)>,
    base_files: &BTreeMap<String, (String, String)>,
) -> String {
    let tree = |map: &BTreeMap<String, (String, String)>| {
        map.iter()
            .map(|(path, (sha, mode))| (path.clone(), serde_json::json!([sha, mode])))
            .collect::<BTreeMap<String, serde_json::Value>>()
    };
    let payload = serde_json::json!({
        "id": id,
        "creator": creator,
        "head": head,
        "base": base,
        "base_ref": base_ref,
        "merge_base": merge_base,
        "files": tree(files),
        "base_files": tree(base_files),
    });
    stamp_key("gitea", payload)
}

/// Whether a FIXABLE stamp still holds the Factory forward
/// (`incoming-review.sh` `holds()`): the target's files, minus
/// `_link`, still equal the stamp's recorded source files. A PR
/// FIXABLE always holds — its hold reads the commit OBS synced,
/// which this function does not check, so it stays. A verdict
/// other than FIXABLE never holds. A target that cannot be read
/// (`None`) holds: the skill's fail-safe is to keep the hold when
/// the comparison cannot be made, never to drop it on an
/// unreadable target.
pub fn fixable_holds(
    backend: &str,
    verdict: Option<&str>,
    target_files_now: Option<&BTreeMap<String, String>>,
    source_files: &BTreeMap<String, String>,
) -> bool {
    if verdict != Some("FIXABLE") {
        return false;
    }
    if backend == "gitea" {
        return true;
    }
    let Some(now) = target_files_now else {
        return true;
    };
    let now: BTreeMap<String, String> = now
        .iter()
        .filter(|(name, _)| name.as_str() != "_link")
        .map(|(name, md5)| (name.clone(), md5.clone()))
        .collect();
    let want: BTreeMap<String, String> = source_files
        .iter()
        .filter(|(name, _)| name.as_str() != "_link")
        .map(|(name, md5)| (name.clone(), md5.clone()))
        .collect();
    now == want
}

/// The review queue: a view over the review records in the single
/// queue store (`crate::queue::Queue`).
///
/// The records live in the store file (`queue.json`) alongside the
/// updater entries, under the store's lock, saved atomically
/// together — there is no second state file. The view holds a
/// working copy of the records; `save` writes it back into the
/// store and persists the whole file. A view borrows the store
/// mutably, so at most one view is live at a time, and the store
/// is never read in two generations at once.
/// The approval evidence `record_approval` stores (stage 7b):
/// the approver identity, the snapshot hash of the exact reviewed
/// revision, the head commit it was read at, and the review's
/// timestamp. The server-side review-event id comes from the
/// approval's `ReviewOpinion.event_id` when the backend supplies
/// one; None otherwise, never invented.
pub struct ApprovalEvidence<'a> {
    pub approver: &'a str,
    pub review_id: Option<&'a str>,
    pub snapshot: &'a str,
    pub head: Option<&'a str>,
    pub at: Option<&'a str>,
}

pub struct ReviewQueue<'a> {
    pub(crate) store: &'a mut Queue,
    pub(crate) records: Vec<ReviewRecord>,
    // Apply the first learned pin with the review save, never on a discarded view.
    pub(crate) learned_fix_pins: std::collections::HashMap<String, String>,
    /// The position of each record by (instance, reference), so
    /// lookups are indexed instead of a linear scan. Rebuilt on
    /// construction and maintained on every insert/drop; `save`
    /// never mutates `records`, so pruning there cannot stale it.
    pub(crate) index: std::collections::HashMap<(String, String), usize>,
    /// Hotfix entry positions by (instance, source identity),
    /// built lazily on first need: the upsert pin upgrade asks
    /// per record, never re-scanning and re-folding every store
    /// entry. Entries never mutate through this view — only
    /// records write back — so the index cannot stale.
    pub(crate) hotfix_entries: Option<std::collections::HashMap<(String, String), Vec<usize>>>,
    /// The notification sink: cloned from the store on
    /// construction, so every view over one store notifies from
    /// the same sink (and the same dedup set).
    pub(crate) notifier: Notifier,
}

impl<'a> ReviewQueue<'a> {
    /// Open the review queue over the already-open store: the
    /// records are copied out of the store, and `save` writes them
    /// back. The store holds the lock; the view borrows it until
    /// dropped.
    pub fn new(store: &'a mut Queue) -> Self {
        let notifier = store.notifier().clone();
        let mut queue = ReviewQueue {
            records: store.reviews().to_vec(),
            learned_fix_pins: Default::default(),
            store,
            index: std::collections::HashMap::new(),
            hotfix_entries: None,
            notifier,
        };
        queue.rebuild_index();
        queue
    }

    /// Open the review queue with an explicit notification sink,
    /// instead of the store's sink. Tests use this to attach a
    /// recording sink without configuring the store.
    pub fn with_notifier(store: &'a mut Queue, notifier: Notifier) -> Self {
        let mut queue = Self::new(store);
        queue.notifier = notifier;
        queue
    }

    /// The notification sink this view records into: the store's
    /// sink, cloned on construction, so every view over one store
    /// flushes the same pending set.
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// The trust this view acts under right now: the
    /// store snapshot held to the published restriction,
    /// so a mid-cycle review-trust flip binds the next
    /// transport checkpoint.
    pub fn trust(&self) -> crate::config::TrustSettings {
        self.store.trust()
    }

    /// State-mutation gate delegating to the store's namespace:
    /// dry-run mutates only the shadow fork.
    pub(crate) fn state_allowed(&self, dry_run: &DryRun, action: &str) -> bool {
        self.store.state_allowed(dry_run, action)
    }

    /// Whether the underlying store is the dry-run shadow fork.
    pub(crate) fn is_shadow(&self) -> bool {
        self.store.is_shadow()
    }

    /// Record a planned external action in the preview history:
    /// dry-run on the shadow store only. The id carries the
    /// `dry-run:` prefix so canary verification never treats a
    /// planned action as landed, while caps and re-run skips
    /// count it like a landed one. A dry call on a live store
    /// (namespace mismatch) records nothing.
    pub(crate) fn record_planned_action(
        &mut self,
        instance: &str,
        reference: &str,
        action: &str,
        id: &str,
        fingerprint: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !dry_run.enabled() || !self.is_shadow() {
            return false;
        }
        dry_run.allow_state(&format!("record planned {action} on {reference}"));
        self.record_action(instance, reference, action, id, fingerprint)
    }

    /// Rebuild the (instance, reference) index from `records`.
    pub(crate) fn rebuild_index(&mut self) {
        self.index.clear();
        for (i, record) in self.records.iter().enumerate() {
            self.index.insert(
                (
                    record.instance.clone(),
                    identity_reference(&record.reference),
                ),
                i,
            );
        }
    }

    /// The position of the record for (`instance`, `reference`),
    /// or None. The index is the lookup; a record with no index
    /// entry does not exist.
    pub(crate) fn position(&self, instance: &str, reference: &str) -> Option<usize> {
        self.index
            .get(&(instance.to_string(), identity_reference(reference)))
            .copied()
    }

    /// The record for (`instance`, `reference`), if the queue holds
    /// one. The daemon's ingest uses it to carry the existing
    /// binding into an upsert: upserting with no binding would reset
    /// the classification of a record discovery already bound.
    pub fn record(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        self.position(instance, reference).map(|i| &self.records[i])
    }

    /// Copy the view's records back into the store without saving:
    /// the coordinated operator-action path saves the store itself.
    pub fn write_back(&mut self) {
        self.store.learn_fix_pins(&self.learned_fix_pins);
        *self.store.reviews_mut() = self.records.clone();
    }

    /// Write the records back into the store and save the whole
    /// store file atomically. In dry-run the write lands on the
    /// shadow store. Terminal pruning (records older
    /// than `TERMINAL_RETENTION_DAYS`, except holds) happens in
    /// the store's save, on the written copy only.
    pub fn save(&mut self, dry_run: &DryRun) -> Result<(), ReviewQueueError> {
        self.write_back();
        self.store.save(dry_run).map_err(ReviewQueueError::from)
    }

    /// `save` for a record the caller acts on next (a filing
    /// or follow-up intent): the live directory sync must
    /// confirm, like `Queue::save_durable`.
    pub fn save_durable(&mut self, dry_run: &DryRun) -> Result<(), ReviewQueueError> {
        self.write_back();
        self.store
            .save_durable(dry_run)
            .map_err(ReviewQueueError::from)
    }

    /// Copy the view's records back into the store and save it guarded by
    /// the load-time mtime (see `Queue::save_if_unmodified`): the
    /// heartbeat's guarded save for review records, which land through
    /// this view. Returns `Changed` when the file moved under the caller
    /// (nothing was written).
    pub fn save_if_unmodified(
        &mut self,
        dry_run: &DryRun,
    ) -> Result<GuardedSave, ReviewQueueError> {
        self.write_back();
        self.store
            .save_if_unmodified(dry_run)
            .map_err(ReviewQueueError::from)
    }

    /// Persist the view, then notify for what landed: the same
    /// stage contract as `Queue::save_and_flush` — a successful
    /// save flushes the notifications the stage recorded, a failed
    /// save discards the pending events and returns the error.
    /// Retries wait for a later flush. When the save set markers
    /// for the discarded events, the caller clears them in the
    /// `Err` arm (see `notify_expired_cooldowns`).
    pub fn save_and_flush(&mut self, dry_run: &DryRun) -> Result<(), ReviewQueueError> {
        match self.save(dry_run) {
            Ok(()) => {
                self.notifier().flush(dry_run);
                // A flush that delivered a pending
                // notification must persist the delivery
                // marker, or the next run re-sends it. The
                // promotion save is best-effort: the delivery
                // already landed, so a failed save only risks
                // one duplicate, never a loss.
                if self.promote_delivered_notifications(dry_run)
                    && let Err(e) = self.save(dry_run)
                {
                    eprintln!(
                        "could not persist delivered-notification markers ({e}): the next run may re-send once"
                    );
                }
                Ok(())
            }
            Err(e) => {
                self.notifier().discard_pending();
                Err(e)
            }
        }
    }

    /// Move pending notifications the notifier confirms delivered
    /// onto their delivered markers, in this view and in the store
    /// behind it (the store also carries the updater entries, whose
    /// escalations the view never sees). Returns true when any
    /// marker moved. See `Queue::promote_delivered_notifications`.
    pub fn promote_delivered_notifications(&mut self, dry_run: &DryRun) -> bool {
        // The notifier is Arc-shared, so cloning it is cheap
        // and the clone reads the live sent set. An owned
        // handle is required here: `self.notifier()` borrows
        // the whole view, which conflicts with the mutable
        // borrow of the records below. The view's notifier,
        // not the store's: `with_notifier` replaces the
        // view's sink, and the sweeps recorded into it —
        // promoting against the store's sink would check a
        // notifier that never saw the events.
        let notifier = self.notifier().clone();
        let mut promoted = false;
        for record in self.records.iter_mut() {
            if record.cooldown_expired_pending
                && let Some(event) = NotifyEvent::cooldown_expired(record)
                && notifier.was_told(&event, false)
            {
                record.cooldown_expired_notified = true;
                record.cooldown_expired_pending = false;
                promoted = true;
            }
            if let Some(fingerprint) = record.hotfix_arrival_pending.clone() {
                let event = NotifyEvent::hotfix_arrived_with_fingerprint(record, &fingerprint);
                if notifier.was_told(&event, false) {
                    record.hotfix_arrival_notified = true;
                    record.hotfix_arrival_pending = None;
                    promoted = true;
                }
            }
        }
        if self.store.promote_delivered_notifications(dry_run) {
            promoted = true;
        }
        promoted
    }

    /// Clear the cooldown-expiry marker on the given records, in
    /// this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the markers in the store's memory: without
    /// this a later stage's successful save would persist markers
    /// for events that were discarded (see
    /// `notify_expired_cooldowns`).
    pub(crate) fn clear_cooldown_expired_notified(&mut self, keys: &[(String, String)]) {
        for (instance, reference) in keys {
            if let Some(i) = self.position(instance, reference) {
                self.records[i].cooldown_expired_notified = false;
                self.records[i].cooldown_expired_pending = false;
            }
        }
        let prepared: HashSet<(&str, String)> = keys
            .iter()
            .map(|(instance, reference)| (instance.as_str(), identity_reference(reference)))
            .collect();
        for record in self.store.reviews_mut() {
            let record_identity = identity_reference(&record.reference);
            if prepared.contains(&(record.instance.as_str(), record_identity)) {
                record.cooldown_expired_notified = false;
                record.cooldown_expired_pending = false;
            }
        }
    }

    /// Clear the hotfix-arrival marker on the given records,
    /// in this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the markers in the store's memory: without
    /// this a later stage's successful save would persist markers
    /// for events that were discarded (see
    /// `notify_hotfix_arrivals`). The arrival count is a sequence
    /// number, not a notification claim, so it needs no rollback:
    /// the unset marker is what makes the sweep retry the arrival.
    pub(crate) fn clear_hotfix_arrival_notified(&mut self, keys: &[(String, String)]) {
        for (instance, reference) in keys {
            if let Some(i) = self.position(instance, reference) {
                self.records[i].hotfix_arrival_notified = false;
                self.records[i].hotfix_arrival_pending = None;
            }
        }
        let prepared: HashSet<(&str, String)> = keys
            .iter()
            .map(|(instance, reference)| (instance.as_str(), identity_reference(reference)))
            .collect();
        for record in self.store.reviews_mut() {
            let record_identity = identity_reference(&record.reference);
            if prepared.contains(&(record.instance.as_str(), record_identity)) {
                record.hotfix_arrival_notified = false;
                record.hotfix_arrival_pending = None;
            }
        }
    }

    /// Clear the pending action intent on the given record, in
    /// this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the intent in the store's memory: without
    /// this a later stage's successful save would persist an
    /// intent for a write that never happened (see
    /// `follow_up_trivial_on`).
    pub(crate) fn clear_action_intent(&mut self, instance: &str, reference: &str) {
        if let Some(i) = self.position(instance, reference) {
            self.records[i].pending_action_intent = None;
        }
        let identity = identity_reference(reference);
        for record in self.store.reviews_mut() {
            if record.matches_review_identity(instance, &identity) {
                record.pending_action_intent = None;
            }
        }
    }

    /// Return the record for (`instance`, `reference`), or None.
    pub fn find(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        self.position(instance, reference)
            .and_then(|i| self.records.get(i))
    }

    /// Mutable access to the stored record for (`instance`,
    /// `reference`), for tests that need to construct states no
    /// queue method can produce (an unparsable deadline, a grace
    /// with no fingerprint). Upsert cannot build them: on an
    /// unchanged binding it refreshes server-derived fields only
    /// and never copies grace fields from the handed-in record.
    #[cfg(test)]
    pub(crate) fn record_mut(
        &mut self,
        instance: &str,
        reference: &str,
    ) -> Option<&mut ReviewRecord> {
        let i = self.position(instance, reference)?;
        Some(&mut self.records[i])
    }

    /// Insert a record, or refresh the existing one in place.
    /// Returns true when the record is new.
    ///
    /// Discovery never resets triage work: a record that was
    /// triaged, actioned, or escalated keeps its status; only a
    /// terminal record whose ref is open again returns to `open`.
    /// A reopened record leaves hotfix membership behind: its
    /// arrival was never sent — a terminal record never
    /// notifies — so the next FIXABLE verdict is a new arrival.
    /// Leaving it past the deadline consumes the expiry marker
    /// without notifying, like the other exits: the period was
    /// never waited out.
    /// A record handed in with status `terminal` marks the existing
    /// record terminal (the ref left the server). Server-derived
    /// fields (title, author, binding, last_checked) refresh on
    /// every sighting. Two exceptions: a human decision is final
    /// (a human-decided record is never reopened and its triage
    /// state is never refreshed — only the server-derived
    /// Bugzilla status still refreshes, so the record shows the
    /// bug as it stands), and a changed binding resets the
    /// classification explicitly
    /// (tier, action, rule, ruleset version, snapshot, escalation,
    /// the lock, and the attempt count are cleared, with an audit
    /// event). An alias
    /// rebound to another URL is another instance: the stored
    /// record is dropped and the fresh one inserted instead. The
    /// self-filed cooldown carries across the rebind, so a rebound
    /// alias never skips it. The cooldown-expiry marker carries
    /// with it — consumed without notifying when the dropped
    /// record was hotfix past its deadline — so a rebind never
    /// re-emits an expiry already notified for the period.
    pub fn upsert(&mut self, mut record: ReviewRecord) -> bool {
        let now = now_iso();
        if let Some(i) = self.position(&record.instance, &record.reference) {
            let stored_url = self.records[i].instance_url.clone();
            // Rebind only on a definite mismatch: an error
            // comparing the URLs keeps the record (with its
            // history and any human decision) instead of
            // dropping it on an unproven difference.
            if !stored_url.is_empty()
                && !record.instance_url.is_empty()
                && matches!(same_api_url(&stored_url, &record.instance_url), Ok(false))
            {
                let self_filed = self.records[i].self_filed;
                let cooldown_until = self.records[i].cooldown_until.clone();
                let self_filed_id = self.records[i].self_filed_id.clone();
                let self_filed_at = self.records[i].self_filed_at.clone();
                let testing_held = self.records[i].testing_held;
                let testing_hold_refused = self.records[i].testing_hold_refused;
                let testing_mapping_hold = self.records[i].testing_mapping_hold;
                // The testing-review decision does NOT carry
                // across: it was recorded for the old instance's
                // forward, and a rebind is another instance — the
                // target pin could have moved with the URL change,
                // and the binding-change reset would void the
                // decision for that move. The hold and the refusal
                // do carry: they only withhold, and the next
                // testing run re-records the hold.
                let had_testing_decision = self.records[i].testing_review_decision.is_some();
                // The marker carries across — consumed without
                // notifying when the dropped record was hotfix
                // past its deadline: the period was never waited
                // out, so the fresh record must not emit for it.
                let consumed = self.records[i].hotfix
                    && Self::cooldown_deadline_passed(
                        &self.records[i],
                        now.parse::<u64>().unwrap_or(0),
                        false,
                    );
                let notified = self.records[i].cooldown_expired_notified || consumed;
                // The outstanding notification carries across
                // with the marker — unless the period is
                // consumed without notifying, in which case
                // the outstanding event is withdrawn with it.
                let pending = self.records[i].cooldown_expired_pending && !consumed;
                self.records.remove(i);
                record.self_filed = self_filed;
                record.cooldown_until = cooldown_until;
                record.self_filed_id = self_filed_id;
                record.self_filed_at = self_filed_at;
                record.testing_held = testing_held;
                record.testing_hold_refused = testing_hold_refused;
                record.testing_mapping_hold = testing_mapping_hold;
                record.testing_review_decision = None;
                record.testing_refusals_by_destination.clear();
                record.cooldown_expired_notified = notified;
                record.cooldown_expired_pending = pending;
                record.audit_log.push(format!(
                    "{now}: instance alias rebound from {stored_url} to {}; record reset",
                    record.instance_url
                ));
                if had_testing_decision {
                    record.audit_log.push(format!(
                        "{now}: instance alias rebound; testing-review decision dropped (decided for the old instance)"
                    ));
                }
                if self_filed {
                    record.audit_log.push(format!(
                        "{now}: self-filed cooldown carried across the rebind"
                    ));
                }
                // A rebind stores the incoming record fresh, so
                // the first-ingest ask reconciliation applies.
                record.apply_listing_asks_on_first_ingest();
                self.records.push(record);
                self.rebuild_index();
                return true;
            }
        }
        match self.position(&record.instance, &record.reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                // A human decision is final: never reopen a
                // human-decided record, and never refresh its
                // triage state — the decision was made on the
                // binding it was recorded for. The one exception
                // is the server-derived Bugzilla status: it is
                // display state, not triage, so a re-polled bug
                // still carries its current status (an empty
                // incoming status never clobbers a known one).
                // The classification, the queue status, and the
                // decision itself never move here.
                if existing.human_decision.is_some() {
                    // The head, review state, and check state
                    // refresh together from the re-polled record
                    // (see `refresh_polled_review_state`): they
                    // are server-derived display state, not
                    // triage, so a re-polled record still
                    // carries its current head and reviews — and
                    // a state read at an older head reads stale
                    // once the head moves past it. The refresh
                    // runs first, before any field is moved out
                    // of the incoming record.
                    existing.refresh_polled_review_state(&mut record);
                    if !record.bugzilla_status.is_empty() {
                        existing.bugzilla_status = record.bugzilla_status;
                    }
                    // The retained ingest target refreshes the
                    // same way: server-derived scope evidence,
                    // not triage.
                    if !record.ingest_target.is_empty() {
                        existing.ingest_target = record.ingest_target;
                    }
                    existing.last_checked = now.clone();
                    existing.updated_at = now;
                    return false;
                }
                // A changed binding invalidates the
                // classification: reset the tier, the decided
                // action, the matching rule, the ruleset version,
                // the snapshot (it describes the old binding),
                // the escalation, the forward verdict (it was
                // decided for the old content), the lock (it
                // belongs to the old content's worker, not the
                // new binding), and the attempt count (it was
                // earned on the old content), and record the
                // reset as an audit event. A legacy record with
                // no binding that discovery first supplies one
                // for is a change too.
                // Merge the incoming and stored bindings' pins
                // before the exact comparison: a missing pin is a
                // read gap (an OBS search summary carries none, a
                // show read carries the target's current revision),
                // not a change — so the comparison sees whichever
                // pin either side knows, a summary upsert never
                // erases a known pin, and a pin learned from a
                // show read does not reset the classification. A
                // pin that moved (Some(A) to Some(B)) still fails
                // the exact comparison and resets. The stored
                // binding below takes the merged incoming one.
                let (incoming_binding, stored_binding) = match (&record.binding, &existing.binding)
                {
                    (Some(incoming), Some(stored)) => (
                        Some(incoming.fill_missing_pin(stored)),
                        Some(stored.fill_missing_pin(incoming)),
                    ),
                    _ => (record.binding.clone(), existing.binding.clone()),
                };
                if existing.backend == "obs"
                    && existing.fix_work_routed_key.is_some()
                    && stored_binding == incoming_binding
                    && existing.binding != incoming_binding
                {
                    // The merge filled None → Some without moving either endpoint.
                    // Upgrade only a handoff that still proves the unpinned origin.
                    // Candidates come from the prepared hotfix
                    // index, in entry order; the first that
                    // proves the origin wins, as the scan read.
                    let key = (
                        existing.instance.clone(),
                        identity_reference(&existing.reference),
                    );
                    if self.hotfix_entries.is_none() {
                        let mut index: std::collections::HashMap<(String, String), Vec<usize>> =
                            std::collections::HashMap::new();
                        for (position, entry) in self.store.entries().iter().enumerate() {
                            if entry.kind == UpdateKind::Hotfix {
                                index
                                    .entry((
                                        entry.instance.clone(),
                                        identity_reference(&entry.source),
                                    ))
                                    .or_default()
                                    .push(position);
                            }
                        }
                        self.hotfix_entries = Some(index);
                    }
                    let candidates = self
                        .hotfix_entries
                        .as_ref()
                        .and_then(|index| index.get(&key))
                        .cloned()
                        .unwrap_or_default();
                    let found = candidates.iter().find_map(|&position| {
                        let entry = &self.store.entries()[position];
                        existing.routed_fix_target(entry)?;
                        Some((entry.package.clone(), entry.fix_work_origin.clone()?))
                    });
                    if let Some((package, old)) = found {
                        existing.binding = incoming_binding.clone();
                        if let Some(pinned) = existing.fix_origin(&package) {
                            self.learned_fix_pins.entry(old).or_insert(pinned);
                        }
                    }
                }
                if stored_binding != incoming_binding {
                    // A changed binding is a moved key: the stamp
                    // was bound to the old content, so it goes with
                    // the classification — a verdict never survives
                    // onto content nobody reviewed.
                    let had_stamp = existing.stamp_key.is_some();
                    existing.tier = String::new();
                    existing.action = None;
                    existing.matched_rule = None;
                    existing.ruleset_version = None;
                    existing.signal_snapshot = None;
                    existing.escalation_reason = None;
                    existing.escalated_at = None;
                    existing.escalation_question = None;
                    existing.escalation_fingerprint = None;
                    existing.escalation_revision = None;
                    // A prepared act bound to the old content
                    // drops with the classification; an approved
                    // one is named in the audit trail below,
                    // never discarded silently.
                    let dropped_prepared = existing
                        .prepared_action
                        .as_ref()
                        .map(|prepared| (prepared.kind.clone(), prepared.is_approved()));
                    existing.prepared_action = None;
                    existing.verdict = None;
                    existing.verdict_role = String::new();
                    existing.verdict_grader = String::new();
                    existing.stamp_key = None;
                    // A pending grade was graded for the old
                    // content, so it goes with the verdict: a
                    // grade for content nobody reviewed must
                    // never record onto the new binding.
                    existing.pending_grade = None;
                    // The forward verdict was decided for the old
                    // content, so it goes with the classification:
                    // a DUE decided for content nobody reviewed
                    // must never survive onto the new binding for
                    // the submitter queue to read. The decision
                    // time goes with it.
                    let had_forward_verdict = existing.forward_verdict.is_some();
                    existing.forward_verdict = None;
                    existing.forward_factory_package = None;
                    existing.forward_decided_at = None;
                    // The testing-review decision was recorded for
                    // the old binding's forward, so it goes with
                    // the classification: an approval for content
                    // nobody reviewed must never release the new
                    // binding's forward. The snapshot drop alone
                    // is not the guard — the refresh re-supplies
                    // the snapshot, and the matcher forgives the
                    // pin the decision was recorded without, so a
                    // decision recorded pinless would answer a
                    // moved pin through its pin-less twin. The
                    // hold stays: it is the sticky guard that
                    // withholds the new forward until a human
                    // decides again, and the next testing run
                    // re-records it. Dropping it would let a live
                    // run file a DUE in-Factory forward unreviewed
                    // before the hold is re-recorded (the proof
                    // waiver in `evaluate_forward` needs no
                    // approval for one). The refusal mark stays
                    // too: it only withholds, and the next hold
                    // supersedes it.
                    let had_testing_decision = existing.testing_review_decision.is_some();
                    existing.testing_review_decision = None;
                    existing.testing_refusals_by_destination.clear();
                    existing.testing_factory_package = None;
                    // The grace was started for the old content's
                    // classification, so it goes with it: a
                    // deadline for content nobody reviewed must
                    // never survive onto the new binding for the
                    // stage-7b enforcer to read.
                    let had_grace = existing.grace_until.is_some()
                        || existing.grace_tier.is_some()
                        || existing.grace_fingerprint.is_some()
                        || existing.grace_started.is_some();
                    existing.grace_until = None;
                    existing.grace_tier = None;
                    existing.grace_fingerprint = None;
                    existing.grace_started = None;
                    // The intent was recorded for the old
                    // binding's write, so it goes with the grace:
                    // it must never escalate a follow-up on the
                    // new binding. A forward filing intent is
                    // the exception: it names a possibly-landed
                    // POST and stands until live forward
                    // evaluation reconciles it.
                    clear_intent_unless_forward(existing);
                    // The refusal streak was earned on the old
                    // content's refusals, so it goes with the
                    // classification: a count for content nobody
                    // reviewed must never escalate the new binding
                    // early.
                    let had_streak = existing.validator_refusal_count > 0;
                    existing.validator_refusal_rule = None;
                    existing.validator_refusal_count = 0;
                    // The approval was read for the old content's
                    // snapshot, so it goes with the grace: an
                    // approval for content nobody reviewed must
                    // never authorize a follow-up on the new
                    // binding.
                    existing.approval_approver = None;
                    existing.approval_review_id = None;
                    existing.approval_snapshot = None;
                    existing.approval_head = None;
                    existing.approval_at = None;
                    existing.hold = false;
                    // The hotfix membership rested on the dropped
                    // verdict, so it goes with it. Leaving it past
                    // the deadline consumes the expiry marker
                    // without notifying: the period was never
                    // waited out.
                    if existing.hotfix
                        && Self::cooldown_deadline_passed(
                            existing,
                            now.parse::<u64>().unwrap_or(0),
                            false,
                        )
                    {
                        existing.cooldown_expired_notified = true;
                        // The period is consumed without
                        // notifying: withdraw any outstanding
                        // notification for it, or a restart
                        // would resurrect it.
                        existing.cooldown_expired_pending = false;
                    }
                    existing.hotfix = false;
                    existing.status = "open".to_string();
                    let had_lock = existing.lock.is_some();
                    existing.lock = None;
                    existing.attempts = 0;
                    existing
                        .audit_log
                        .push(format!("{now}: binding changed; classification reset"));
                    if had_lock {
                        existing
                            .audit_log
                            .push(format!("{now}: binding changed; lock dropped"));
                    }
                    if had_stamp {
                        existing
                            .audit_log
                            .push(format!("{now}: binding changed; stamp dropped (key moved)"));
                    }
                    if had_forward_verdict {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; forward verdict dropped (decided for the old content)"
                        ));
                    }
                    if had_testing_decision {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; testing-review decision dropped (decided for the old content)"
                        ));
                    }
                    if had_grace {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; grace dropped (deadline belonged to the old content)"
                        ));
                    }
                    if had_streak {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; validator refusal streak dropped (refusals belonged to the old content)"
                        ));
                    }
                    if let Some((kind, approved)) = dropped_prepared {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; {}prepared {kind} dropped (bound to the old content)",
                            if approved { "approved " } else { "" }
                        ));
                    }
                }
                // A record without a backend gets it inferred
                // from its reference (a legacy record refreshed
                // in place), like `repair_records` on load.
                if existing.backend.is_empty()
                    && let Some((prefix, _)) = record.reference.split_once(':')
                    && (prefix == "obs" || prefix == "gitea")
                {
                    existing.backend = prefix.to_string();
                }
                // The head, review state, and check state
                // refresh together from the re-polled record (see
                // `refresh_polled_review_state`): they are
                // server-derived display state, not triage. The
                // refresh runs here, before any field is moved
                // out of the incoming record below.
                existing.refresh_polled_review_state(&mut record);
                // The displayed identity is part of the viewed
                // question: a title, author or instance-URL
                // change on an escalated record re-mints the
                // opaque decision revision, so a form viewed
                // before the refresh refuses as stale.
                let identity_changed = existing.title != record.title
                    || existing.author != record.author
                    || (!record.instance_url.is_empty()
                        && existing.instance_url != record.instance_url);
                existing.title = record.title;
                existing.author = record.author;
                existing.binding = incoming_binding;
                if !record.instance_url.is_empty() {
                    existing.instance_url = record.instance_url;
                }
                if identity_changed && existing.status == "escalated" {
                    existing.escalation_revision = Some(crate::queue::new_decision_revision());
                }
                // The credential reference re-fills the same way:
                // a record written before the field existed, or
                // whose source could not be determined at ingest,
                // takes the freshly computed reference; an empty
                // incoming reference never clobbers a known one.
                if !record.credential_ref.is_empty() {
                    existing.credential_ref = record.credential_ref;
                }
                // The Bugzilla status refreshes the same way: a
                // bug re-polled with a new status carries it, and
                // an empty incoming status never clobbers a known
                // one. Non-bug upserts carry none, so their records
                // keep the empty default. The refresh touches only
                // this field — the classification (tier, action,
                // rule) is never reset here.
                if !record.bugzilla_status.is_empty() {
                    existing.bugzilla_status = record.bugzilla_status;
                }
                // The retained ingest target refreshes the
                // same way, so scope judges the target the
                // latest poll named; an empty incoming
                // target never clobbers a known one.
                if !record.ingest_target.is_empty() {
                    existing.ingest_target = record.ingest_target;
                }
                existing.last_checked = now.clone();
                existing.updated_at = now.clone();
                // A hotfix sighting sticks: once an item is a
                // hotfix, later sightings that do not say so never
                // un-hotfix it. (The cooldown and the self-filed
                // flag are never refreshed here — they are
                // queue-side state, not server-derived.)
                if record.hotfix {
                    existing.hotfix = true;
                }
                // Going terminal or re-opening releases the lock:
                // a dead worker's lock never survives onto the
                // record's next life.
                if record.status == "terminal" {
                    existing.status = "terminal".to_string();
                    existing.lock = None;
                    existing.grace_until = None;
                    existing.grace_tier = None;
                    existing.grace_fingerprint = None;
                    existing.grace_started = None;
                } else if existing.status == "terminal" {
                    existing.status = "open".to_string();
                    existing.lock = None;
                    // A reopened record leaves hotfix membership
                    // behind, so the next FIXABLE verdict is a new
                    // arrival — whether the earlier arrival was
                    // sent (verdict while open) or not (verdict
                    // while terminal, which never notifies). A live
                    // hotfix sighting still sticks (see above).
                    // Leaving it past the deadline consumes the
                    // expiry marker without notifying, like the
                    // other exits: the period was never waited out.
                    if !record.hotfix {
                        if existing.hotfix
                            && Self::cooldown_deadline_passed(
                                existing,
                                now.parse::<u64>().unwrap_or(0),
                                false,
                            )
                        {
                            existing.cooldown_expired_notified = true;
                            // The period is consumed without
                            // notifying: withdraw any outstanding
                            // notification for it, or a restart
                            // would resurrect it.
                            existing.cooldown_expired_pending = false;
                        }
                        existing.hotfix = false;
                    }
                }
                false
            }
            None => {
                // First ingest: the listing's asks are
                // authoritative even when the review read did
                // not happen (see
                // `apply_listing_asks_on_first_ingest`).
                record.apply_listing_asks_on_first_ingest();
                self.records.push(record);
                let i = self.records.len() - 1;
                self.index.insert(
                    (
                        self.records[i].instance.clone(),
                        identity_reference(&self.records[i].reference),
                    ),
                    i,
                );
                true
            }
        }
    }

    /// Mark the record for (`instance`, `reference`) terminal: the
    /// ref left the server. Only the status and the check
    /// timestamps change; the title, author, and binding are kept
    /// (the server no longer serves them). A running grace is
    /// dropped with the record: a terminal record has no live
    /// deadline for any stage to enforce. Returns false when no
    /// such record exists.
    pub fn mark_terminal(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.status = "terminal".to_string();
                existing.lock = None;
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a fresh signal snapshot on the record for
    /// (`instance`, `reference`): only the snapshot and the check
    /// timestamps change; the status, tier, binding, and action
    /// history are kept. Returns false when no such record exists.
    pub fn set_signal_snapshot(
        &mut self,
        instance: &str,
        reference: &str,
        snapshot: serde_json::Value,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.signal_snapshot = Some(snapshot);
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a classification on the record for (`instance`,
    /// `reference`): the tier, the decided action, the matching
    /// rule, and the ruleset version that produced them. An `open`
    /// record becomes `triaged`; any other status is kept (an
    /// escalated record is re-classified only after the handoff
    /// re-opens it on a server-state change). When the tier
    /// becomes `mid` or `human` — first classification, or a
    /// transition from `auto` (or unclassified) into `mid`/`human`
    /// — the record lands in the human review queue and notifies.
    /// An `auto` verdict notifies nothing: the ruleset handles
    /// it. A record already at `mid`/`human` stays silent on
    /// re-classification.
    /// Returns false when no such record exists.
    pub fn set_classification(
        &mut self,
        instance: &str,
        reference: &str,
        tier: &str,
        action: &str,
        rule: Option<&str>,
        ruleset_version: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let event = {
                    let existing = &mut self.records[i];
                    let was_human_review = matches!(existing.tier.as_str(), "mid" | "human");
                    existing.tier = tier.to_string();
                    existing.action = Some(action.to_string());
                    existing.matched_rule = rule.map(str::to_string);
                    existing.ruleset_version = Some(ruleset_version.to_string());
                    // A record that leaves `accept-trivial` drops
                    // its grace with the verdict: the deadline was
                    // started for the old classification, and a
                    // stale deadline for content nobody reviewed
                    // must never reach the stage-7b enforcer. A
                    // record re-classified as `accept-trivial`
                    // keeps its grace — the fingerprint check in
                    // the Accept stage restarts it on a move.
                    if action != "accept-trivial"
                        && (existing.grace_until.is_some()
                            || existing.grace_tier.is_some()
                            || existing.grace_fingerprint.is_some()
                            || existing.grace_started.is_some()
                            || (existing.pending_action_intent.is_some()
                                && !is_forward_intent(existing.pending_action_intent.as_deref()))
                            || existing.approval_approver.is_some())
                    {
                        existing.grace_until = None;
                        existing.grace_tier = None;
                        existing.grace_fingerprint = None;
                        existing.grace_started = None;
                        // A forward filing intent stands until
                        // live forward evaluation reconciles it.
                        clear_intent_unless_forward(existing);
                        existing.approval_approver = None;
                        existing.approval_review_id = None;
                        existing.approval_snapshot = None;
                        existing.approval_head = None;
                        existing.approval_at = None;
                        existing.audit_log.push(format!(
                            "{now}: classification left accept-trivial; grace dropped"
                        ));
                    }
                    if existing.status == "open" {
                        existing.status = "triaged".to_string();
                    }
                    existing.last_checked = now.clone();
                    existing.updated_at = now;
                    if matches!(tier, "mid" | "human") && !was_human_review {
                        Some(NotifyEvent::review_queue_item(existing))
                    } else {
                        None
                    }
                };
                if let Some(event) = event {
                    self.notifier.notify(&event);
                }
                true
            }
            None => false,
        }
    }

    /// Start the trivial-fix grace period on the record for
    /// (`instance`, `reference`) : `grace_until` is the
    /// deadline (epoch seconds, as a string, like `updated_at`),
    /// `grace_tier` the tier the grace belongs to, and
    /// `grace_fingerprint` the content fingerprint the
    /// grace was started for. A fingerprint move re-opens the
    /// grace: the Accept stage starts a fresh grace for the new
    /// classification instead of honouring the old one.
    /// `started` is the seed time (epoch seconds, the Accept run
    /// that seeded the grace), stored alongside the deadline so
    /// the approval-freshness gate reads the seed the grace was
    /// seeded with (see `grace_started_at`). The fingerprint is
    /// also recorded in `grace_seeds`, so a later re-seed or a
    /// lifecycle end cannot erase the proof it landed (see
    /// `verify_canary_action`); the audit line is the
    /// human-readable trail of the same seed.
    /// Returns false when no such record exists.
    pub fn set_grace(
        &mut self,
        instance: &str,
        reference: &str,
        grace_until: u64,
        tier: &str,
        fingerprint: &str,
        started: u64,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.grace_until = Some(grace_until.to_string());
                existing.grace_tier = Some(tier.to_string());
                existing.grace_fingerprint = Some(fingerprint.to_string());
                existing.grace_started = Some(started.to_string());
                // The structured seed is the durable proof the grace
                // landed for this content: the live grace is
                // overwritten by a re-seed for newer content and
                // cleared when the lifecycle ends, but the seed
                // stays — the Accept canary reads it when the live
                // grace no longer carries the fingerprint (see
                // `verify_canary_action`). The audit line is the
                // human-readable trail of the same seed.
                if !existing.grace_seeds.iter().any(|seed| seed == fingerprint) {
                    existing.grace_seeds.push(fingerprint.to_string());
                    // The seeds are durable proof, not an archive:
                    // the canary only verifies the first few accept
                    // actions, so keep the recent seeds and drop
                    // the oldest once the list grows past the cap
                    // (see `MAX_GRACE_SEEDS`).
                    retain_recent_grace_seeds(&mut existing.grace_seeds);
                }
                existing.audit_log.push(format!(
                    "{now}: grace started ({fingerprint}, until {grace_until}, {tier})"
                ));
                // A fresh grace starts a fresh cycle: an approval
                // recorded for the old content must not survive
                // onto the new grace for the follow-up stage to
                // read. The evidence is re-recorded from the fresh
                // snapshot when the follow-up acts; the cleared
                // fields are never gating state (see
                // `record_approval`). The grace is cleared, not
                // the approval, once the follow-up lands: the
                // evidence is the audit trail of that write.
                existing.approval_approver = None;
                existing.approval_review_id = None;
                existing.approval_snapshot = None;
                existing.approval_head = None;
                existing.approval_at = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Clear the grace on the record for (`instance`, `reference`):
    /// the follow-up landed, so the deadline must not keep the
    /// record a follow-up target. The audit line keeps the
    /// record of when the grace was spent; the follow-up itself
    /// is in the action history. Returns false when no such
    /// record exists.
    pub fn clear_grace(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing
                    .audit_log
                    .push(format!("{now}: grace cleared (follow-up landed)"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Escalate the record for (`instance`, `reference`) to a
    /// human (human handoff): status `escalated`, with the reason, the
    /// exact question, and the fingerprint of the snapshot the
    /// escalation was raised on. Returns false when no such
    /// record exists.
    /// Append one audit entry (`"<epoch>: <what>"`, newest
    /// last): every autonomous act and escalation records one,
    /// naming forge, action, rule, and OCR state — never
    /// submission text or embargoed detail.
    pub fn append_audit(&mut self, instance: &str, reference: &str, entry: &str) {
        if let Some(i) = self.position(instance, reference) {
            let record = &mut self.records[i];
            record.audit_log.push(format!("{}: {entry}", now_iso()));
            record.updated_at = now_iso();
        }
    }

    pub fn escalate(
        &mut self,
        instance: &str,
        reference: &str,
        reason: &str,
        question: Option<&str>,
        fingerprint: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.status = "escalated".to_string();
                existing.escalation_reason = Some(reason.to_string());
                existing.escalated_at = Some(now.clone());
                existing.escalation_question = question.map(str::to_string);
                existing.escalation_fingerprint = Some(fingerprint.to_string());
                existing.escalation_revision = Some(crate::queue::new_decision_revision());
                existing.lock = None;
                // The human owns the record now: the intent is
                // consumed by this handoff, so a later run never
                // re-escalates over it.
                existing.pending_action_intent = None;
                // The refusal streak is consumed the same way: a
                // later attempt after the human's action starts a
                // fresh three-cycle grace, never one refusal away
                // from re-escalating.
                existing.validator_refusal_rule = None;
                existing.validator_refusal_count = 0;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                let event = NotifyEvent::blocked_escalated(existing, reason, fingerprint);
                // The recommendation evidence beside the
                // decision form prepares when either surface
                // asks for audit: review audit prepares each
                // escalation, decide audit prepares the
                // recommendation independent of the review
                // mode.
                let recommendation = (self.store.trust_review()
                    == crate::config::TrustMode::Audit
                    || self.store.trust_decide() == crate::config::TrustMode::Audit)
                    .then(|| PreparedReviewAction {
                        kind: "escalation".to_string(),
                        body: String::new(),
                        fingerprint: fingerprint.to_string(),
                        revision: String::new(),
                        state: "pending".to_string(),
                        evidence: vec![
                            format!("reason: {reason}"),
                            format!(
                                "question: {}",
                                question.unwrap_or("none recorded")
                            ),
                            format!(
                                "tier: {} action: {} rule: {}",
                                if existing.tier.is_empty() {
                                    "unclassified"
                                } else {
                                    &existing.tier
                                },
                                existing.action.as_deref().unwrap_or("none"),
                                existing.matched_rule.as_deref().unwrap_or("none"),
                            ),
                            format!(
                                "verdict: {} grader: {}",
                                existing.verdict.as_deref().unwrap_or("none"),
                                if existing.verdict_grader.is_empty() {
                                    "none"
                                } else {
                                    &existing.verdict_grader
                                },
                            ),
                            format!(
                                "head: {} binding: {} -> {}",
                                if existing.head.is_empty() {
                                    "none"
                                } else {
                                    &existing.head
                                },
                                existing
                                    .binding
                                    .as_ref()
                                    .map(|b| b.source_repository.as_str())
                                    .unwrap_or("none"),
                                existing
                                    .binding
                                    .as_ref()
                                    .map(|b| b.target_repository.as_str())
                                    .unwrap_or("none"),
                            ),
                            "accept, decline, and merge stay human-only;                              decide through the human decision flow"
                                .to_string(),
                        ],
                        created_at: String::new(),
                        grace_tier: None,
                        grace_days: None,
                        edited: false,
                        approved_at: None,
                        approver: None,
                    });
                self.notifier.notify(&event);
                if let Some(recommendation) = recommendation {
                    self.prepare_action(instance, reference, recommendation);
                }
                true
            }
            None => false,
        }
    }

    /// Store one act prepared for a human (audit trust).
    /// The same kind on the same fingerprint keeps the
    /// standing preparation — revision, edited body, and
    /// approval included — so a repeat cycle neither
    /// re-notifies nor voids the page the human is reading.
    /// A dismissed kind+fingerprint is not prepared again.
    /// A different act superseding a standing preparation
    /// audits the supersession; an approved executable is
    /// never discarded silently — the audit line names the
    /// discarded approval. Returns true when a new
    /// preparation landed.
    pub fn prepare_action(
        &mut self,
        instance: &str,
        reference: &str,
        mut prepared: PreparedReviewAction,
    ) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        let record = &mut self.records[i];
        let marker = format!("{}:{}", prepared.kind, prepared.fingerprint);
        if record.prepared_dismissed.contains(&marker) {
            return false;
        }
        if let Some(existing) = &record.prepared_action
            && existing.kind == prepared.kind
            && existing.fingerprint == prepared.fingerprint
        {
            return false;
        }
        if prepared.revision.is_empty() {
            prepared.revision = crate::queue::new_decision_revision();
        }
        if prepared.state.is_empty() {
            prepared.state = "pending".to_string();
        }
        let now = now_iso();
        if prepared.created_at.is_empty() {
            prepared.created_at = now.clone();
        }
        if let Some(existing) = &record.prepared_action {
            if existing.is_approved() && existing.is_executable() {
                record.audit_log.push(format!(
                    "{now}: approved prepared {} superseded by {} preparation; approval discarded (audit trust)",
                    existing.kind, prepared.kind
                ));
            } else {
                record.audit_log.push(format!(
                    "{now}: prepared {} superseded by {} preparation (audit trust)",
                    existing.kind, prepared.kind
                ));
            }
        }
        record.audit_log.push(format!(
            "{now}: prepared {} awaiting human approval (audit trust)",
            prepared.kind
        ));
        record.updated_at = now;
        let event = NotifyEvent::blocked_escalated(
            record,
            &format!(
                "prepared {} awaiting human approval (audit trust)",
                prepared.kind
            ),
            &format!("prepared:{marker}:{}", prepared.revision),
        );
        let notify = prepared.kind != "escalation";
        record.prepared_action = Some(prepared);
        if notify {
            self.notifier.notify(&event);
        }
        true
    }

    /// Approve the prepared act the human saw: the revision
    /// must bind the standing preparation, an edited body
    /// is validated like a composed one, and approval only
    /// records — the next stage run executes through the
    /// same arm after revalidating. Approving an already
    /// approved preparation is idempotent. `Ok(None)` is
    /// no such record, `Ok(Some(changed))` the outcome.
    pub fn approve_prepared(
        &mut self,
        instance: &str,
        reference: &str,
        revision: &str,
        body: Option<&str>,
    ) -> Result<Option<bool>, ReviewQueueError> {
        let Some(i) = self.position(instance, reference) else {
            return Ok(None);
        };
        let record = &mut self.records[i];
        let Some(prepared) = &mut record.prepared_action else {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: none stands".to_string(),
            ));
        };
        if prepared.revision != revision {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: revision moved".to_string(),
            ));
        }
        if !prepared.is_executable() {
            return Err(ReviewQueueError::new(
                "prepared escalation has no executable action: use the human decision".to_string(),
            ));
        }
        // The dashboard preview is scrubbed where private
        // content stands: submitting it back untouched is
        // approval of the original, never an edit storing
        // the redacted text. An explicit edit arrives
        // changed from the preview and stores as written.
        if let Some(body) = body
            && body != prepared.body
            && body.replace("\r\n", "\n")
                != crate::api::ocr::scrubbed(&prepared.body).replace("\r\n", "\n")
        {
            if prepared.is_approved() {
                return Err(ReviewQueueError::stale_prepared(
                    "stale prepared action: already approved".to_string(),
                ));
            }
            validate_prepared_body(
                &prepared.kind,
                prepared.grace_tier.as_deref().zip(prepared.grace_days),
                body,
            )?;
            prepared.body = body.to_string();
            prepared.edited = true;
        }
        if prepared.is_approved() {
            return Ok(Some(false));
        }
        let now = now_iso();
        prepared.state = "approved".to_string();
        prepared.approved_at = Some(now.clone());
        let kind = prepared.kind.clone();
        record.audit_log.push(format!(
            "{now}: human approved prepared {kind} (audit trust)"
        ));
        record.updated_at = now;
        Ok(Some(true))
    }

    /// Edit the standing prepared body without approving.
    /// The edit mints a new revision, so a page loaded
    /// before the edit cannot approve over it with the old
    /// revision and its stale body.
    pub fn edit_prepared(
        &mut self,
        instance: &str,
        reference: &str,
        revision: &str,
        body: &str,
    ) -> Result<Option<bool>, ReviewQueueError> {
        let Some(i) = self.position(instance, reference) else {
            return Ok(None);
        };
        let record = &mut self.records[i];
        let Some(prepared) = &mut record.prepared_action else {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: none stands".to_string(),
            ));
        };
        if prepared.revision != revision || prepared.is_approved() {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: revision moved or already approved".to_string(),
            ));
        }
        if !prepared.is_executable() {
            return Err(ReviewQueueError::new(
                "prepared escalation has no editable body".to_string(),
            ));
        }
        if prepared.body == body
            || crate::api::ocr::scrubbed(&prepared.body).replace("\r\n", "\n")
                == body.replace("\r\n", "\n")
        {
            return Ok(Some(false));
        }
        validate_prepared_body(
            &prepared.kind,
            prepared.grace_tier.as_deref().zip(prepared.grace_days),
            body,
        )?;
        prepared.body = body.to_string();
        prepared.edited = true;
        prepared.revision = crate::queue::new_decision_revision();
        let now = now_iso();
        let kind = prepared.kind.clone();
        record
            .audit_log
            .push(format!("{now}: human edited prepared {kind} (audit trust)"));
        record.updated_at = now;
        Ok(Some(true))
    }

    /// Dismiss the standing prepared act: it clears, and
    /// the same kind on the same fingerprint is not
    /// prepared again. An escalation beside it stands.
    pub fn dismiss_prepared(
        &mut self,
        instance: &str,
        reference: &str,
        revision: &str,
    ) -> Result<Option<bool>, ReviewQueueError> {
        let Some(i) = self.position(instance, reference) else {
            return Ok(None);
        };
        let record = &mut self.records[i];
        let Some(prepared) = &record.prepared_action else {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: none stands".to_string(),
            ));
        };
        if prepared.revision != revision {
            return Err(ReviewQueueError::stale_prepared(
                "stale prepared action: revision moved".to_string(),
            ));
        }
        let marker = format!("{}:{}", prepared.kind, prepared.fingerprint);
        let kind = prepared.kind.clone();
        // Capture before clearing: dismissing an approved
        // act cancels a human-approved action, and the
        // audit record must say so.
        let was_approved = prepared.is_approved();
        record.prepared_action = None;
        if !record.prepared_dismissed.contains(&marker) {
            record.prepared_dismissed.push(marker);
            let excess = record.prepared_dismissed.len().saturating_sub(32);
            record.prepared_dismissed.drain(..excess);
        }
        let now = now_iso();
        record.audit_log.push(if was_approved {
            format!(
                "{now}: human dismissed approved prepared {kind}, cancelling the approved action (audit trust)"
            )
        } else {
            format!("{now}: human dismissed prepared {kind} (audit trust)")
        });
        record.updated_at = now;
        Ok(Some(true))
    }

    /// Clear a prepared act after execution or a stale
    /// refusal, only while the standing preparation is
    /// still the kind+fingerprint the arm judged.
    pub fn clear_prepared(
        &mut self,
        instance: &str,
        reference: &str,
        kind: &str,
        fingerprint: &str,
        audit: &str,
    ) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        let record = &mut self.records[i];
        if !record
            .prepared_action
            .as_ref()
            .is_some_and(|prepared| prepared.kind == kind && prepared.fingerprint == fingerprint)
        {
            return false;
        }
        record.prepared_action = None;
        let now = now_iso();
        record.audit_log.push(format!("{now}: {audit}"));
        record.updated_at = now;
        true
    }

    /// Clear the escalation on the record for (`instance`,
    /// `reference`) and re-open it (human handoff): the server state
    /// changed, so the old escalation no longer describes the
    /// item. The human decision, if one was recorded, is kept.
    /// Returns false when no such record exists.
    pub fn clear_escalation(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                if existing.status == "escalated" {
                    existing.status = "open".to_string();
                }
                existing.escalation_reason = None;
                existing.escalated_at = None;
                existing.escalation_question = None;
                existing.escalation_fingerprint = None;
                existing.escalation_revision = None;
                // Capture before clearing, like the
                // binding-change path: dropping the standing
                // escalation recommendation is named in the
                // audit trail, with its approval state.
                let dropped_prepared = existing
                    .prepared_action
                    .as_ref()
                    .filter(|prepared| prepared.kind == "escalation")
                    .map(|prepared| (prepared.kind.clone(), prepared.is_approved()));
                if dropped_prepared.is_some() {
                    existing.prepared_action = None;
                }
                if let Some((kind, approved)) = dropped_prepared {
                    existing.audit_log.push(format!(
                        "{now}: escalation cleared; {}prepared {kind} dropped (server state changed)",
                        if approved { "approved " } else { "" }
                    ));
                }
                // The escalation is void because the server state
                // changed, so the reopened record starts a fresh
                // refusal count: the old streak must never
                // escalate the new attempt early.
                existing.validator_refusal_rule = None;
                existing.validator_refusal_count = 0;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Mark the record for (`instance`, `reference`) as filed by
    /// freshcrab itself, and start its 24-hour cooldown: the
    /// reviewer acts on it only after `cooldown_until`. A hotfix
    /// record still gets the cooldown recorded, but
    /// `cooldown_active` is false for it (hotfixes bypass the
    /// cooldown). Returns false when no such record exists. In
    /// dry-run, records the would-do and mutates the shadow preview.
    ///
    /// The filed path: the forward was filed, so the recorded
    /// forward verdict is spent — a DUE left standing would keep
    /// the pipeline gate's stranded-forward signal set for the
    /// whole 24h cooldown and gate new updates for the package.
    /// The verdict is cleared alongside the verdict time; the next
    /// evaluation after the cooldown re-decides from the live
    /// state. A detection (see `record_self_filed_detected`)
    /// never clears it: the verdict was not spent, only observed.
    /// The filed SR id and filed-at time are recorded beside
    /// `self_filed`: the durable cap record for the forward
    /// The count reads the record, not the bounded
    /// decision ledger.
    pub fn record_self_filed(
        &mut self,
        instance: &str,
        reference: &str,
        filed_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        self.record_self_filed_inner(instance, reference, Some(filed_id), now, dry_run, true)
    }

    /// Mark the record as self-filed from a server-confirmed
    /// detection (refresh): the filing exists on the server, so
    /// the 24h cooldown starts — but the recorded forward verdict
    /// is NOT spent, only observed. Clearing it here would drop a
    /// valid DUE and hide the stranded-forward signal for the
    /// cooldown, letting dispatch file over a stranded update.
    /// Only the filed path (`record_self_filed`) clears it.
    /// Neither is the validator-refusal streak cleared: the
    /// detected filing may be a direct filing unrelated to it.
    pub fn record_self_filed_detected(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        self.record_self_filed_inner(instance, reference, None, now, dry_run, false)
    }

    /// Mark the record as self-filed from an exact reconcile of
    /// a retained forward intent: the ambiguous POST landed as
    /// the exact forward `filed_id`, so the id and filed-at
    /// time record beside `self_filed` (the durable cap record)
    /// and the intent clears with them. Like a detection, the
    /// recorded forward verdict is observed, not spent, and the
    /// validator-refusal streak stands: the verdict the live
    /// evaluation just recorded (MINE-OPEN, FORWARDED,
    /// MINE-DECLINED, IN-FACTORY, an Ask verdict) is the state
    /// the cooldown waits on, never a DUE the filing spent.
    pub fn record_self_filed_reconciled(
        &mut self,
        instance: &str,
        reference: &str,
        filed_id: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        self.record_self_filed_inner(instance, reference, Some(filed_id), now, dry_run, false)
    }

    pub(crate) fn record_self_filed_inner(
        &mut self,
        instance: &str,
        reference: &str,
        filed_id: Option<&str>,
        now: u64,
        dry_run: &DryRun,
        clear_verdict: bool,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("record {reference} as self-filed")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        let record = &mut self.records[i];
        record.self_filed = true;
        if let Some(id) = filed_id {
            record.self_filed_id = Some(id.to_string());
            record.self_filed_at = Some(now.to_string());
            // The filing reconciled: the intent clears with the
            // recorded id.
            record.pending_action_intent = None;
        }
        if clear_verdict {
            record.forward_verdict = None;
            record.forward_factory_package = None;
            record.forward_decided_at = None;
            // Only the active destination filed. Other refusals survive cooldown.
            record.testing_held = false;
            record.testing_hold_refused = false;
            record.testing_mapping_hold = false;
            // A filed forward ends any validator-refusal streak:
            // the refusal was about content that has now filed, so
            // a later forward for new content starts its count at
            // zero. A detection never clears it: detection fires
            // for direct filings only (sr_id match), so the
            // detected filing may be unrelated to the forward
            // streak — clearing here would wipe a live streak and
            // delay escalation for an unrelated filing.
            record.validator_refusal_rule = None;
            record.validator_refusal_count = 0;
        }
        // Saturating: `now` is clock-derived, so overflow needs a
        // clock within a day of u64::MAX; saturating avoids an
        // unchecked addition here.
        record.cooldown_until = Some((now.saturating_add(COOLDOWN_SECS)).to_string());
        // A new cooldown period re-arms the expiry
        // notification: the marker only ever covers the period
        // it was set for. An outstanding notification for the
        // old period is superseded with it: the re-arm must
        // not let a stale pending promote the new period as
        // notified.
        record.cooldown_expired_notified = false;
        record.cooldown_expired_pending = false;
        record.updated_at = now_iso();
        true
    }

    /// Mark the record's forward as held in a testing run:
    /// the work is real, the filing is not filed. The hold is
    /// sticky — a later live run skips the held forward until a
    /// human approves the exact forward (see
    /// `ReviewRecord::testing_review_approved`) or the forward is
    /// filed (see `record_self_filed`). Dry-run holds in the
    /// shadow preview only. A record with no forward fingerprint (no
    /// snapshot, or one that does not parse) takes no hold: the
    /// hold would be unreleasable — `testing_review_fingerprint`
    /// is None, so no decision can approve it, and the sticky
    /// skip would hold it forever. The caller records the refusal
    /// instead (see `record_testing_hold_refused`): the next live
    /// run withholds the forward until a human decides, rather
    /// than filing it unreviewed. A hold that lands supersedes a
    /// recorded refusal — the record now has a fingerprint and a
    /// real, releasable hold.
    pub fn record_testing_held(
        &mut self,
        instance: &str,
        reference: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("hold {reference} for testing review")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if !self.records[i].has_forward_fingerprint() {
            return false;
        }
        let record = &mut self.records[i];
        record.testing_held = true;
        record.testing_hold_refused = false;
        record.updated_at = now_iso();
        true
    }

    /// Record that a testing run refused this record's forward hold:
    /// the record carries no forward fingerprint, so the
    /// hold cannot be recorded — and the escalation alone is
    /// report-only, so the next live run would file the forward
    /// unreviewed. The refusal is sticky: a later live run
    /// withholds the forward until a human decides (graduation
    /// releases it; a fingerprint arriving later lets the real hold
    /// land and supersedes the refusal), and filing clears it like
    /// the hold. Only a fingerprint-less record takes the mark.
    /// Dry-run marks in the shadow preview only.
    pub fn record_testing_hold_refused(
        &mut self,
        instance: &str,
        reference: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("record {reference} testing hold refused")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].has_forward_fingerprint() {
            return false;
        }
        let record = &mut self.records[i];
        record.testing_hold_refused = true;
        record.updated_at = now_iso();
        true
    }

    /// True when the reviewer must not act on `record` yet: the
    /// record is self-filed and its cooldown has not expired. A
    /// hotfix record never has an active cooldown (it bypasses it),
    /// and a record that was never self-filed has none either. The
    /// cooldown is a timer, not authorization: a self-authored
    /// submission still requires an independent human approval bound
    /// to the exact reviewed revision, cooldown or no cooldown. An
    /// unreadable cooldown time counts as still active (fail-closed:
    /// the reviewer waits).
    pub fn cooldown_active(record: &ReviewRecord, now: u64) -> bool {
        // The hotfix guard stays here, not in the helper: active
        // is the negation of passed, so the helper's hotfix
        // exclusion would invert into an active cooldown for
        // hotfix records.
        if record.hotfix || !record.self_filed {
            return false;
        }
        record.cooldown_until.is_some() && !Self::cooldown_deadline_passed(record, now, true)
    }

    /// True when the record's cooldown has run out: it was
    /// self-filed, a cooldown was recorded, and `now` is at or past
    /// it. This is the state the cooldown-expired notification
    /// event reads. A hotfix record never counts as expired (its
    /// cooldown never held it back).
    pub fn cooldown_expired(&self, instance: &str, reference: &str, now: u64) -> bool {
        let Some(record) = self.find(instance, reference) else {
            return false;
        };
        Self::cooldown_deadline_passed(record, now, true)
    }

    /// Notify once when the record's cooldown has expired, if
    /// it has not been notified for this cooldown period yet.
    /// The expiry is a persistent state, not a transition, so
    /// the marker (`cooldown_expired_notified`) is what makes
    /// it fire once: without it the event would re-fire on
    /// every sweep — and on every daemon restart, where the
    /// sink's in-memory dedup starts empty — for as long as
    /// the cooldown stayed expired. A new cooldown period
    /// re-arms the marker (see `record_self_filed`). A hotfix
    /// record never notifies: hotfix membership bypasses the
    /// cooldown, so there is no waiting-out to report. A terminal
    /// record never notifies: the ref is gone from the server, so
    /// there is no submission left to report on. A disabled
    /// sink records nothing, so the marker stays unset then:
    /// setting it would lose the event for the period — the sweep
    /// would report it notified while nothing was ever delivered
    /// — and the marker is what makes the event fire once a sink
    /// is configured. Returns true when a notification was
    /// recorded. The caller saves and flushes after (see
    /// `notify_expired_cooldowns`).
    pub fn notify_cooldown_expired_for(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
    ) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].cooldown_expired_notified
            || !self.cooldown_expired(instance, reference, now)
        {
            return false;
        }
        // A terminal record never notifies: the ref left the
        // server, so there is no submission left to report on.
        if self.records[i].status == "terminal" {
            return false;
        }
        // A disabled sink records nothing: leave the marker
        // unset, or the event would be lost for the period.
        if !self.notifier.enabled() {
            return false;
        }
        let existing = &mut self.records[i];
        let Some(event) = NotifyEvent::cooldown_expired(existing) else {
            return false;
        };
        // The pending marker is set only when the sink records
        // the event: a dedup hit leaves it unset, so the sweep
        // retries instead of persisting a marker for an event
        // that was never recorded. Delivery moves it onto the
        // notified marker (see `promote_delivered_notifications`);
        // a failed send leaves it pending, so the next sweep
        // re-sends it instead of suppressing the retry.
        if self.notifier.notify(&event) {
            existing.cooldown_expired_pending = true;
            true
        } else {
            false
        }
    }

    /// Notify once for a hotfix arrival that has not been
    /// notified yet (see `hotfix_arrival_notified`): the record
    /// arrived in the hotfix queue and the sweep has not emitted
    /// it. The arrival is a persistent state, not a transition,
    /// so this re-checks every sweep — a disabled sink records
    /// nothing, so the marker stays unset then and the next
    /// sweep retries; a dedup hit likewise leaves it unset. A
    /// terminal record never notifies. Returns true when a
    /// notification was recorded. The caller saves and flushes
    /// after (see `notify_hotfix_arrivals`).
    pub fn notify_hotfix_arrival_for(&mut self, instance: &str, reference: &str) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].hotfix_arrivals == 0
            || self.records[i].hotfix_arrival_notified
            || self.records[i].status == "terminal"
        {
            return false;
        }
        // A disabled sink records nothing: leave the marker
        // unset, or the arrival would be lost for the period.
        if !self.notifier.enabled() {
            return false;
        }
        let existing = &mut self.records[i];
        let event = NotifyEvent::hotfix_arrived(existing);
        // The pending marker is set only when the sink records
        // the event: a dedup hit leaves it unset, so the sweep
        // retries instead of persisting a marker for an event
        // that was never recorded. The fingerprint is stored,
        // not re-derived (see `hotfix_arrival_pending`).
        // Delivery moves it onto the notified marker (see
        // `promote_delivered_notifications`).
        if self.notifier.notify(&event) {
            existing.hotfix_arrival_pending = Some(format!(
                "{}:{}",
                existing.updated_at, existing.hotfix_arrivals
            ));
            true
        } else {
            false
        }
    }

    /// Take the assignment lock on the record for (`instance`,
    /// `reference`): the daemon assigns the item to one executor.
    /// Same rules as `Queue::lock_entry` (the same executor
    /// re-locking its own lock refreshes progress; a different
    /// executor errors naming the holder; locking bumps the attempt
    /// count). Locking a terminal record is refused: reclaim
    /// never looks at terminal records, so the lock would pin
    /// until the prune. Returns Ok(false) when no such record
    /// exists. In dry-run the lock lands in the shadow preview.
    pub fn lock_record(
        &mut self,
        instance: &str,
        reference: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, ReviewQueueError> {
        if !self.state_allowed(dry_run, &format!("lock {reference} for {executor}")) {
            return Ok(false);
        }
        let Some(i) = self.position(instance, reference) else {
            return Ok(false);
        };
        if self.records[i].status == "terminal" {
            return Err(ReviewQueueError::new(format!(
                "cannot lock {reference}: record is terminal"
            )));
        }
        let record = &mut self.records[i];
        match &mut record.lock {
            Some(lock) if lock.locked_by == executor => {
                lock.heartbeat(now);
            }
            Some(lock) => {
                return Err(ReviewQueueError::new(format!(
                    "{reference} is already locked by {}",
                    lock.locked_by
                )));
            }
            None => {
                record.lock = Some(ItemLock::new(executor, now));
                record.attempts += 1;
                // This process owns the lock from here on: a later
                // merge keeps it over a disk lock (see
                // `merge_lock_fields`).
                self.store.mark_record_lock_taken(instance, reference);
            }
        }
        record.updated_at = now_iso();
        Ok(true)
    }

    /// Report content on the locked record for (`instance`,
    /// `reference`): record the step reached and the artifact refs
    /// produced, refreshing both the progress timestamp and the
    /// content timestamp. A report that carries no new content
    /// refreshes the progress timestamp only. Returns false when
    /// no such record exists or it holds no lock. In dry-run,
    /// records the would-do and mutates the shadow preview.
    pub fn heartbeat_record(
        &mut self,
        instance: &str,
        reference: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(dry_run, &format!("heartbeat {reference}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        match &mut self.records[i].lock {
            Some(lock) => {
                lock.report_content(step, progress, now);
                self.records[i].updated_at = now_iso();
                true
            }
            None => false,
        }
    }

    /// Report content on the locked record for `reference`, across
    /// instances: the reference carries no host, so the same ref on
    /// two instances is two records. Exactly one match heartbeats;
    /// none returns false; several is an ambiguity error naming the
    /// instances, never a guess — the caller names the instance
    /// (see `heartbeat_record`) instead. A matched record that
    /// holds no lock is an error, not a silent skip: the live
    /// executor only heartbeats an item it holds the lock for, so
    /// an unlocked match means the lock was reclaimed or never
    /// taken. In dry-run, records the would-do and mutates the shadow preview.
    pub fn heartbeat_by_reference(
        &mut self,
        reference: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, ReviewQueueError> {
        let identity = identity_reference(reference);
        let instances: Vec<String> = self
            .records
            .iter()
            .filter(|r| identity_reference(&r.reference) == identity)
            .map(|r| r.instance.clone())
            .collect();
        match instances.len() {
            0 => Ok(false),
            1 => {
                let instance = instances[0].clone();
                let Some(i) = self.position(&instance, reference) else {
                    return Ok(false);
                };
                if self.records[i].lock.is_none() {
                    return Err(ReviewQueueError::new(format!(
                        "cannot heartbeat {reference} on {instance}: record is not locked"
                    )));
                }
                self.heartbeat_record(&instance, reference, step, progress, now, dry_run);
                Ok(true)
            }
            _ => Err(ReviewQueueError::new(format!(
                "cannot heartbeat {reference}: the reference exists on several instances ({}); name the instance",
                instances.join(", ")
            ))),
        }
    }

    /// Release the assignment lock on the record for (`instance`,
    /// `reference`). Idempotent: an unlocked record stays unlocked.
    /// A pending action intent survives the unlock: it is the
    /// durable guard against re-committing a possibly-landed
    /// write, cleared only by a reconciled action or an
    /// escalation. Returns false when no such record exists. In
    /// dry-run, records the would-do and mutates the shadow preview.
    pub fn unlock_record(&mut self, instance: &str, reference: &str, dry_run: &DryRun) -> bool {
        if !self.state_allowed(dry_run, &format!("unlock {reference}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        self.records[i].lock = None;
        self.records[i].updated_at = now_iso();
        true
    }

    /// Record the mutating action the lock holder is about to take:
    /// the durable action intent reclaim checks before
    /// auto-retrying. The intent lives on the record, not on the
    /// lock: unlocking must never lose the only guard against
    /// re-committing a possibly-landed write. Returns false when
    /// no such record exists or it holds no lock. A record that
    /// already carries an intent keeps it: an intent means a
    /// previous run may already have acted, so overwriting it
    /// would lose the only record of a possibly-landed write.
    /// Callers check `action_intent` first and escalate instead
    /// of re-acting. In dry-run, records the would-do and
    /// mutates the shadow preview.
    pub fn record_action_intent(
        &mut self,
        instance: &str,
        reference: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !self.state_allowed(
            dry_run,
            &format!("record action intent for {reference}: {intent}"),
        ) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].lock.is_none() {
            return false;
        }
        if self.records[i].pending_action_intent.is_some() {
            return false;
        }
        self.records[i].pending_action_intent = Some(intent.to_string());
        self.records[i].updated_at = now_iso();
        true
    }

    /// The pending action intent on the record, if one was
    /// recorded: the durable record that a previous run may already
    /// have acted (see `record_action_intent`). The follow-up arm
    /// checks this before recording a fresh intent.
    pub fn action_intent(&self, instance: &str, reference: &str) -> Option<String> {
        self.find(instance, reference)
            .and_then(|record| record.pending_action_intent.clone())
    }

    /// Record the forward filing intent before the POST: the
    /// durable record that the forward may have landed if the
    /// POST fails ambiguously or the run crashes. Unlike
    /// `record_action_intent` no lock is required — forward
    /// candidates hold no review lock; the submitter's live
    /// re-evaluation is the reconcile. First wins: an existing
    /// intent stands until reconciled. Returns false when no
    /// such record exists or an intent already stands. In
    /// dry-run, logs the would-do and changes nothing.
    pub fn record_forward_intent(
        &mut self,
        instance: &str,
        reference: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !dry_run.allow(&format!("record forward intent for {reference}: {intent}")) {
            return false;
        }
        if !self.state_allowed(dry_run, &format!("record forward intent for {reference}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].pending_action_intent.is_some() {
            return false;
        }
        self.records[i].pending_action_intent = Some(intent.to_string());
        self.records[i].updated_at = now_iso();
        true
    }

    /// Clear the forward filing intent: the POST proved nothing
    /// landed, or live re-evaluation reconciled it. Clears in
    /// this view and the store behind it, like
    /// `clear_action_intent`. Only a forward intent clears: a
    /// standing follow-up write is another action's evidence,
    /// and erasing it here would let the forward file over it
    /// — the caller's `record_forward_intent` then refuses
    /// first-wins and the forward defers.
    pub fn clear_forward_intent(&mut self, instance: &str, reference: &str, dry_run: &DryRun) {
        if !self.state_allowed(dry_run, &format!("clear forward intent for {reference}")) {
            return;
        }
        if is_forward_intent(self.action_intent(instance, reference).as_deref()) {
            self.clear_action_intent(instance, reference);
        }
    }

    /// Record the foreign-duplicate condition on the standing
    /// forward intent: the forward landed beside a foreign
    /// duplicate and its exact id is not yet reconciled, so
    /// adoption must escalate instead of reconciling clean.
    /// View and store, like `clear_action_intent`, so a save
    /// through either carries the marker.
    pub fn note_forward_foreign_duplicate(
        &mut self,
        instance: &str,
        reference: &str,
        dry_run: &DryRun,
    ) {
        self.note_forward_foreign_duplicate_with_reason(instance, reference, None, dry_run);
    }

    /// [`Self::note_forward_foreign_duplicate`] carrying an
    /// escalation reason on the retained intent, so a
    /// filed-foreign landing whose exact id cannot yet be
    /// recovered keeps its unwaived reason and revoke
    /// instruction through the later reconcile.
    pub fn note_forward_foreign_duplicate_with_reason(
        &mut self,
        instance: &str,
        reference: &str,
        reason: Option<&str>,
        dry_run: &DryRun,
    ) {
        if !self.state_allowed(
            dry_run,
            &format!("note forward foreign duplicate for {reference}"),
        ) {
            return;
        }
        if let Some(i) = self.position(instance, reference)
            && let Some(intent) = &self.records[i].pending_action_intent
            && is_forward_intent(Some(intent))
        {
            self.records[i].pending_action_intent = Some(
                crate::queue::mark_intent_foreign_duplicate_with_reason(intent, reason),
            );
        }
        for record in self.store.reviews_mut() {
            if record.instance == instance
                && record.reference == reference
                && let Some(intent) = &record.pending_action_intent
                && is_forward_intent(Some(intent))
            {
                record.pending_action_intent = Some(
                    crate::queue::mark_intent_foreign_duplicate_with_reason(intent, reason),
                );
            }
        }
    }

    /// Reclaim locks that are old and stale (see
    /// `ItemLock::reclaimable`) on records, mirroring
    /// `Queue::reclaim_stale`: a record with no mutating intent
    /// has its lock cleared (its stage is kept — the next sweep
    /// re-reads signals and re-classifies); a record carrying a
    /// pending action intent is escalated for manual handling
    /// instead — never auto-retried. An intent-carrying record is
    /// parked under the fingerprint of its stored snapshot and
    /// stored ruleset version (see `reclaim_fingerprint`), so the
    /// next classify run sees it as unchanged and keeps it parked;
    /// a changed snapshot or ruleset re-opens it. Terminal records
    /// are never reclaimed. The records are mutated in memory; the
    /// caller saves. Returns what happened; in dry-run the
    /// reclaim lands in the shadow preview and the report
    /// counts it.
    pub fn reclaim_stale_records(&mut self, now: u64, dry_run: &DryRun) -> ReclaimReport {
        let reclaimable: Vec<(String, String, Option<String>, String)> = self
            .records
            .iter()
            .filter(|r| r.status != "terminal")
            .filter_map(|r| {
                r.lock
                    .as_ref()
                    .filter(|lock| lock.reclaimable(now))
                    .map(|_| {
                        (
                            r.instance.clone(),
                            r.reference.clone(),
                            r.pending_action_intent.clone(),
                            Self::reclaim_fingerprint(r),
                        )
                    })
            })
            .collect();
        let mut report = ReclaimReport::default();
        for (instance, reference, intent, fingerprint) in reclaimable {
            match intent {
                Some(intent) => {
                    if self.state_allowed(
                        dry_run,
                        &format!("reclaim {reference}: escalate with unreconciled action intent"),
                    ) {
                        self.escalate(
                            &instance,
                            &reference,
                            &format!("{RECLAIMED_INTENT_PREFIX}{intent}"),
                            None,
                            &fingerprint,
                        );
                        report.parked += 1;
                    }
                }
                None => {
                    if self.state_allowed(dry_run, &format!("reclaim {reference}: requeue")) {
                        if let Some(i) = self.position(&instance, &reference) {
                            self.records[i].lock = None;
                            self.records[i].updated_at = now_iso();
                        }
                        report.requeued += 1;
                    }
                }
            }
        }
        report
    }

    /// Escalate records whose lock's content has not advanced for
    /// the reclaim window while heartbeats continue (see
    /// `ItemLock::content_silent`): the record escalates for
    /// human judgment with the frozen step and refs in the
    /// reason, parked under the reclaim fingerprint so the next
    /// classify run keeps it parked, and never auto-requeues.
    /// The build wait is not exempt here: build is never a
    /// legitimate review step, so a record whose lock is frozen
    /// at the build step escalates like any other — the
    /// exemption is updater-only (see
    /// `ItemLock::content_silent_updater`). Runs alongside
    /// `reclaim_stale_records` in the pipeline reclaim pass
    /// (`reclaim_for_cycle`). Dry-run escalates in the shadow
    /// preview.
    pub fn escalate_content_silence_records(&mut self, now: u64, dry_run: &DryRun) -> usize {
        let silent: Vec<(String, String, String, String, Option<String>)> = self
            .records
            .iter()
            .filter(|r| r.status != "terminal")
            .filter_map(|r| {
                r.lock
                    .as_ref()
                    .filter(|lock| lock.content_silent(now))
                    .map(|lock| {
                        (
                            r.instance.clone(),
                            r.reference.clone(),
                            // No intent here: the loop appends it
                            // below, so passing it to the helper
                            // would repeat it in the reason.
                            lock.content_silence_reason(None),
                            Self::reclaim_fingerprint(r),
                            r.pending_action_intent.clone(),
                        )
                    })
            })
            .collect();
        let mut escalated = 0;
        for (instance, reference, reason, fingerprint, intent) in silent {
            // The escalation consumes the pending intent (see
            // `escalate`), so the reason carries it: without the
            // text, no record survives that a mutating action may
            // already have landed.
            let reason = match &intent {
                Some(intent) => format!("{reason}; unreconciled action intent: {intent}"),
                None => reason,
            };
            if self.state_allowed(dry_run, &format!(
                "escalate {reference}: content unchanged for the reclaim window while heartbeating"
            )) {
                self.escalate(&instance, &reference, &reason, None, &fingerprint);
                escalated += 1;
            }
        }
        escalated
    }

    /// The fingerprint a reclaimed record is parked under: the
    /// fingerprint `classify_records` would compute over the stored
    /// snapshot and the stored ruleset version, so the next
    /// classify run sees the parked record as unchanged and keeps
    /// it parked. A record with no stored snapshot is parked under
    /// an empty fingerprint (classify parks snapshot-less records
    /// regardless of it); a record with an unparsable snapshot, or
    /// no stored ruleset version, cannot prove its park, so the
    /// next classify run re-opens it instead.
    pub(crate) fn reclaim_fingerprint(record: &ReviewRecord) -> String {
        match &record.signal_snapshot {
            Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                Ok(snapshot) => classification_fingerprint(
                    record.ruleset_version.as_deref().unwrap_or(""),
                    &snapshot,
                    &record.binding,
                ),
                Err(_) => String::new(),
            },
            None => String::new(),
        }
    }

    /// Records the reviewer may act on now, with no overrides
    /// configured (see `actionable_prioritized`).
    pub fn actionable(&self, now: u64) -> Vec<&ReviewRecord> {
        self.actionable_prioritized(&Config::default(), now)
    }

    /// Records the reviewer may act on now: status `open` or
    /// `triaged` (discovered, or classified and awaiting action),
    /// no active cooldown (see `cooldown_active`), ordered by
    /// effective priority, already-attempted records first within
    /// each rank (they are prioritised in the processing
    /// schedule), then file order. The effective priority is the
    /// override for the record's reference, if one is configured,
    /// else the record's own class: a hotfix record is Hotfix, any
    /// other record is Routine — with no overrides configured this
    /// is exactly the hotfix-first order `actionable` gives. An
    /// override can promote or demote a record, like on the queue
    /// side. The daemon core dispatches from this list.
    pub fn actionable_prioritized(&self, config: &Config, now: u64) -> Vec<&ReviewRecord> {
        let mut records: Vec<&ReviewRecord> = self
            .records
            .iter()
            .filter(|r| {
                (r.status == "open" || r.status == "triaged") && !Self::cooldown_active(r, now)
            })
            .collect();
        let overrides = config.prepare_priority_overrides();
        records.sort_by_cached_key(|r| {
            let default = if r.hotfix {
                Priority::Hotfix
            } else {
                Priority::Routine
            };
            (
                overrides.effective(&r.reference, default).rank(),
                r.attempts == 0,
            )
        });
        records
    }

    /// Record a human decision on the record for (`instance`,
    /// `reference`) (human handoff): `approved` | `declined` |
    /// `dismissed` (dismissed as not a queue item). A decision
    /// moves the record to `terminal`, so a re-run never
    /// re-escalates the same submission. A running grace is
    /// dropped with the record. Returns Ok(false) when
    /// no such record exists, and an error for any other
    /// decision string.
    pub fn record_human_decision(
        &mut self,
        instance: &str,
        reference: &str,
        decision: &str,
    ) -> Result<bool, ReviewQueueError> {
        if !HUMAN_DECISIONS.contains(&decision) {
            return Err(ReviewQueueError::new(format!(
                "invalid human decision {decision:?} (expected one of {})",
                HUMAN_DECISIONS.join(", ")
            )));
        }
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                // Capture before clearing, like the
                // binding-change path: a terminal decision
                // cancelling a standing preparation — above
                // all an approved one — is named in the audit
                // trail, never discarded silently.
                let dropped_prepared = existing
                    .prepared_action
                    .as_ref()
                    .map(|prepared| (prepared.kind.clone(), prepared.is_approved()));
                existing.human_decision = Some(decision.to_string());
                existing.human_decision_at = Some(now.clone());
                existing.status = "terminal".to_string();
                existing.lock = None;
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing.prepared_action = None;
                if let Some((kind, approved)) = dropped_prepared {
                    existing.audit_log.push(format!(
                        "{now}: human decision {decision}; {}prepared {kind} cancelled",
                        if approved { "approved " } else { "" }
                    ));
                }
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Record a human approval read from the server on a review
    /// item (stage 7b): the approver identity, the snapshot hash
    /// of the exact reviewed revision, the head commit it was read
    /// at, and the review's timestamp. The server-side review-
    /// event id, when the approval carries one
    /// (`ReviewOpinion.event_id`); None otherwise, never invented
    /// (see the field doc). The record
    /// stays actionable: the approval authorizes the follow-up
    /// stage, it does not close the item. The caller saves after
    /// recording (the evidence is queue state). Returns false
    /// when the record does not exist.
    pub fn record_approval(
        &mut self,
        instance: &str,
        reference: &str,
        evidence: ApprovalEvidence<'_>,
    ) -> Result<bool, ReviewQueueError> {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.approval_approver = Some(evidence.approver.to_string());
                existing.approval_review_id = evidence.review_id.map(str::to_string);
                existing.approval_snapshot = Some(evidence.snapshot.to_string());
                existing.approval_head = evidence.head.map(str::to_string);
                existing.approval_at = evidence.at.map(str::to_string);
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// True when the record's cooldown deadline has passed: the
    /// record was self-filed, a cooldown was recorded, and `now`
    /// is at or past it. An unreadable cooldown time counts as
    /// not passed. When `exclude_hotfix` is set, a hotfix record
    /// never counts as passed (its cooldown never held it back);
    /// when clear, the hotfix flag is ignored — the leave-hotfix
    /// call sites already guard on it, and the helper must not
    /// check the flag it is clearing. Used when a record leaves
    /// hotfix membership: the period was never waited out, so the
    /// expiry marker is consumed without notifying (see
    /// `record_verdict`).
    pub(crate) fn cooldown_deadline_passed(
        record: &ReviewRecord,
        now: u64,
        exclude_hotfix: bool,
    ) -> bool {
        if exclude_hotfix {
            return record.cooldown_expired(now);
        }
        if !record.self_filed {
            return false;
        }
        record
            .cooldown_until
            .as_ref()
            .is_some_and(|until| until.parse::<u64>().is_ok_and(|t| now >= t))
    }

    /// Drop the live verdict and its hold/hotfix membership: the
    /// key the verdict was bound to moved, or the verdict was
    /// recorded without a key the new grade cannot be checked
    /// against. Leaving membership past the cooldown deadline
    /// consumes the expiry marker without notifying, like the
    /// normal exit: the period was never waited out.
    pub(crate) fn drop_verdict_for_key_change(record: &mut ReviewRecord, now: &str, audit: &str) {
        record.verdict = None;
        record.verdict_role = String::new();
        record.verdict_grader = String::new();
        record.stamp_key = None;
        record.hold = false;
        if record.hotfix
            && Self::cooldown_deadline_passed(record, now.parse::<u64>().unwrap_or(0), false)
        {
            record.cooldown_expired_notified = true;
        }
        record.hotfix = false;
        record.audit_log.push(format!("{now}: {audit}"));
        record.last_checked = now.to_string();
        record.updated_at = now.to_string();
    }

    /// Record a review verdict for (`instance`, `reference`): role,
    /// verdict, grader, and stamp key re-derived from reviewed
    /// content. Own-change verdicts are PASS/BLOCK (FIXABLE refused);
    /// contributor verdicts are PASS/FIXABLE/BLOCK. FIXABLE sets hold
    /// and hotfix membership, other verdicts clear both; any verdict
    /// graded by the submission's author is refused and records
    /// nothing. Becoming a hotfix marks arrival un-notified for the
    /// sweep, once per arrival; terminal records never notify.
    /// Leaving membership past cooldown consumes the expiry marker
    /// silently and keeps any pending arrival marker. The caller
    /// saves after recording.
    ///
    /// A moved key refuses the verdict: the old stamp drops, an error
    /// returns, never a silent re-bind. Same key replaces. A live
    /// verdict with no key refuses a new grade likewise. A first
    /// grade checks its key against held OBS inputs before stamping.
    /// Ok(false) when no such record exists.
    pub fn record_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        role: &str,
        verdict: &str,
        grader: &str,
        key: &str,
    ) -> Result<bool, ReviewQueueError> {
        Self::validate_verdict_role(role)?;
        if !VERDICTS.contains(&verdict) {
            return Err(ReviewQueueError::new(format!(
                "invalid verdict {verdict:?} (expected one of {})",
                VERDICTS.join(", ")
            )));
        }
        if role == "own-change" && verdict == "FIXABLE" {
            return Err(ReviewQueueError::new(
                "an own-change verdict is binary PASS/BLOCK: FIXABLE is a contributor verdict"
                    .to_string(),
            ));
        }
        // Shape is validated before the record lookup: a
        // malformed grade is refused on its own terms even when
        // no record exists, instead of silently reporting
        // nothing recorded.
        Self::validate_grade_shape(grader, key)?;
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                // The self-grade compare normalizes both sides per
                // the record's forge: GitHub, Gitea and GitLab logins
                // are case-insensitive, so a case variant is the same
                // account; OBS compares exactly. An unparsed
                // backend fails toward exact, never toward folding.
                let self_graded = match existing.backend.parse::<ForgeKind>() {
                    Ok(forge) => {
                        forge.normalize_login(grader) == forge.normalize_login(&existing.author)
                    }
                    Err(_) => grader == existing.author,
                };
                if self_graded {
                    return Err(ReviewQueueError::new(format!(
                        "self-graded {verdict} refused for {reference} ({instance}): the grader {grader:?} is the submission's author; the grade comes from the independent OCR or review"
                    )));
                }
                if let Some(stored) = &existing.stamp_key {
                    if stored != key {
                        Self::drop_verdict_for_key_change(
                            existing,
                            &now,
                            "stamp key moved; verdict dropped",
                        );
                        return Err(ReviewQueueError::new(format!(
                            "stamp key moved for {reference} ({instance}): the review named a key the content no longer has; re-review what changed"
                        )));
                    }
                } else if existing.verdict.is_some() {
                    // A live verdict with no key to check the new
                    // grade against: the verdict was recorded
                    // before keys existed, so the grade cannot be
                    // checked against what was reviewed. Drop it
                    // like a moved key instead of stamping a first
                    // key silently onto unreviewed content.
                    Self::drop_verdict_for_key_change(
                        existing,
                        &now,
                        "live verdict without a stamp key; verdict dropped",
                    );
                    return Err(ReviewQueueError::new(format!(
                        "live verdict without a stamp key for {reference} ({instance}): the verdict was recorded without a key the new grade cannot be checked against; re-review what changed"
                    )));
                }
                // The stored-key checks above only compare the
                // grade against what was recorded before; they
                // say nothing about whether the grade still
                // describes what OBS holds now. A first grade
                // with no stored key and no live verdict would
                // otherwise stamp silently onto a moved head.
                refuse_stale_grade_stamp(existing, key, instance, reference)?;
                existing.verdict = Some(verdict.to_string());
                existing.verdict_role = role.to_string();
                existing.verdict_grader = grader.to_string();
                existing.stamp_key = Some(key.to_string());
                existing.hold = verdict == "FIXABLE";
                // Hotfix membership follows the live verdict
                // exactly, like `hold`: a FIXABLE verdict is an
                // OCR/review-graded low or nit confined to the
                // item under review, with no behaviour change
                // beyond the finding; anything touching secrets,
                // auth, or the secrecy rule is never a hotfix.
                // The record is the hotfix queue's record —
                // processed first and bypassing the cooldown so
                // the finding is quick-fixed and forwarded as
                // priority. A superseding PASS/BLOCK ends the
                // membership.
                let was_hotfix = existing.hotfix;
                existing.hotfix = verdict == "FIXABLE";
                // Leaving hotfix membership past the cooldown
                // deadline consumes the expiry marker without
                // notifying: the period was never waited out, so
                // there is no waiting-out to report.
                if was_hotfix && !existing.hotfix {
                    let now_secs = now.parse::<u64>().unwrap_or(0);
                    if Self::cooldown_deadline_passed(existing, now_secs, false) {
                        existing.cooldown_expired_notified = true;
                        // The period is consumed without
                        // notifying: withdraw any outstanding
                        // notification for it, or a restart
                        // would resurrect it.
                        existing.cooldown_expired_pending = false;
                    }
                }
                existing.last_checked = now.clone();
                existing.updated_at = now;
                // A hotfix arrival is a persistent state, not
                // a notification: the transition bumps the arrival
                // count and clears the marker, and the
                // `notify_hotfix_arrivals` sweep is what emits it.
                // A repeat FIXABLE verdict is not a new arrival,
                // and a superseding PASS/BLOCK followed by FIXABLE
                // is. A terminal record never notifies: the verdict
                // and the flag are still recorded, but there is no
                // submission left to prioritize — so no arrival is
                // counted for it either. A disabled sink cannot
                // drop the transition: the marker stays unset and
                // the sweep retries. A failed save cannot strand
                // the count: the marker is what gates the retry,
                // and it is only set when the sweep records the
                // event.
                if !was_hotfix && existing.hotfix && existing.status != "terminal" {
                    existing.hotfix_arrivals += 1;
                    existing.hotfix_arrival_notified = false;
                    existing.hotfix_arrival_pending = None;
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The shape rules a grade must pass before any semantic
    /// check: the grader is named and the stamp key is 64
    /// lowercase hex. Enforced where a grade is staged and
    /// re-enforced where it is recorded — in
    /// `record_graded_verdict`, which covers the borderline
    /// branch, and again in `record_verdict`, the direct choke
    /// point — so a hand-edited store grade never records.
    pub(crate) fn validate_grade_shape(
        grader: &str,
        stamp_key: &str,
    ) -> Result<(), ReviewQueueError> {
        if grader.is_empty() {
            return Err(ReviewQueueError::new(
                "grader is required: the grade comes from the independent OCR or review"
                    .to_string(),
            ));
        }
        if !crate::digest::is_stamp_key(stamp_key) {
            return Err(ReviewQueueError::new(
                "invalid stamp key: expected 64 lowercase hex characters".to_string(),
            ));
        }
        Ok(())
    }

    /// The role a verdict is recorded under: one of
    /// `VERDICT_ROLES`. Enforced where a verdict is recorded
    /// and where a grade is staged or recorded, so a bogus role
    /// is refused on the same terms at every entry point.
    pub(crate) fn validate_verdict_role(role: &str) -> Result<(), ReviewQueueError> {
        if !VERDICT_ROLES.contains(&role) {
            return Err(ReviewQueueError::new(format!(
                "invalid verdict role {role:?} (expected one of {})",
                VERDICT_ROLES.join(", ")
            )));
        }
        Ok(())
    }

    /// Record a graded verdict on the record for (`instance`,
    /// `reference`) through `record_verdict`: the grade bundle
    /// (`PendingGrade` — the role, the verdict, the grader, the
    /// finding behind it, and the stamp key the grader derived
    /// from fresh forge reads contemporaneous with the grade).
    /// The producer's checks
    /// live here, not in the caller: a FIXABLE verdict needs a
    /// grade (`low` | `nit`); a FIXABLE whose finding touches
    /// secrets, auth, or the secrecy rule is refused and records
    /// nothing; a grade with an empty grader or a malformed stamp
    /// key is refused and records nothing; a grade under a role
    /// outside `VERDICT_ROLES` is refused and records nothing; a
    /// borderline FIXABLE is escalated to the human
    /// reviewer for the grade (see `escalate`) and records no
    /// verdict — unless the record is terminal (nothing to grade),
    /// the role is own-change (refused like the direct shape),
    /// or the key moved or no key is stored over a live verdict
    /// (the verdict is dropped and the grade refused). The grade that lands is the one
    /// a human or the
    /// independent OCR gave, never the fixing agent's own call.
    /// The `escalation_fingerprint` is the classification
    /// fingerprint of the record's current snapshot (see
    /// `classification_fingerprint`): the escalation parks the
    /// record until the server state changes, like any handoff
    /// escalation. Returns `Recorded(false)` when no such record
    /// exists, `BorderlineEscalated` when the finding escalated;
    /// a borderline grade on a terminal record is refused, so the
    /// stage clears it instead of retrying it.
    /// The caller saves after recording, like `record_verdict`.
    pub fn record_graded_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        grade: &PendingGrade,
        escalation_fingerprint: &str,
    ) -> Result<GradedVerdictOutcome, ReviewQueueError> {
        // Shape and role are validated here, not only in
        // `record_verdict` below: the borderline branch returns
        // before reaching it, so a malformed borderline grade
        // would escalate unrefused and a bogus role would
        // escalate unchecked. `record_verdict` re-validates as
        // the direct choke point.
        Self::validate_grade_shape(&grade.grader, &grade.stamp_key)?;
        Self::validate_verdict_role(&grade.role)?;
        if grade.verdict == "FIXABLE" {
            if !VERDICT_GRADES.contains(&grade.finding.grade.as_str()) {
                return Err(ReviewQueueError::new(format!(
                    "FIXABLE needs a grade (expected one of {}); got {:?}",
                    VERDICT_GRADES.join(", "),
                    grade.finding.grade
                )));
            }
            if grade.finding.touches_secrets {
                return Err(ReviewQueueError::new(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches secrets; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.touches_auth {
                return Err(ReviewQueueError::new(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches auth; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.touches_secrecy {
                return Err(ReviewQueueError::new(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches the secrecy rule; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.borderline {
                let Some(i) = self.position(instance, reference) else {
                    return Ok(GradedVerdictOutcome::Recorded(false));
                };
                // A terminal record's submission is gone: the
                // grade has nothing to grade. Refused, not
                // recorded-as-absent: the stage clears a refused
                // grade, while `Recorded(false)` leaves it staged
                // to retry every cycle until pruning and counts
                // it as not-found.
                if self.records[i].status == "terminal" {
                    return Err(ReviewQueueError::new(format!(
                        "record is terminal for {reference} ({instance}): the submission is gone; the grade has nothing to grade"
                    )));
                }
                // An own-change FIXABLE is refused like the direct
                // shape: the own-change review is binary.
                if grade.role == "own-change" {
                    return Err(ReviewQueueError::new(
                        "an own-change verdict is binary PASS/BLOCK: FIXABLE is a contributor verdict"
                            .to_string(),
                    ));
                }
                // A moved key drops the verdict like the direct
                // shape instead of escalating the stale one. The
                // comparison reads the stored key in place: no
                // clone — the drop below needs the record
                // mutably, so the decision is taken first.
                let key_moved = matches!(
                    &self.records[i].stamp_key,
                    Some(stored) if *stored != grade.stamp_key
                );
                if key_moved {
                    let now = now_iso();
                    Self::drop_verdict_for_key_change(
                        &mut self.records[i],
                        &now,
                        "stamp key moved; verdict dropped",
                    );
                    return Err(ReviewQueueError::new(format!(
                        "stamp key moved for {reference} ({instance}): the review named a key the content no longer has; re-review what changed"
                    )));
                }
                // A live verdict with no key to check the new
                // grade against is refused like the direct shape:
                // the verdict predates keys, so the grade cannot
                // be checked against what was reviewed. Drop it
                // like a moved key instead of escalating the
                // stale one.
                else if self.records[i].stamp_key.is_none() && self.records[i].verdict.is_some() {
                    let now = now_iso();
                    Self::drop_verdict_for_key_change(
                        &mut self.records[i],
                        &now,
                        "live verdict without a stamp key; verdict dropped",
                    );
                    return Err(ReviewQueueError::new(format!(
                        "live verdict without a stamp key for {reference} ({instance}): the verdict was recorded without a key the new grade cannot be checked against; re-review what changed"
                    )));
                }
                // A grade whose key no longer matches the current
                // OBS inputs is refused like a moved key, not
                // escalated: escalating it would park the record
                // on a grade that can never record.
                refuse_stale_grade_stamp(
                    &mut self.records[i],
                    &grade.stamp_key,
                    instance,
                    reference,
                )?;
                let question = format!(
                    "Grade this {}: is it a FIXABLE low/nit, or does it need a different verdict?",
                    grade.finding.grade
                );
                self.escalate(
                    instance,
                    reference,
                    "borderline FIXABLE grade needs a human grade",
                    Some(&question),
                    escalation_fingerprint,
                );
                return Ok(GradedVerdictOutcome::BorderlineEscalated);
            }
        } else if grade.finding.borderline {
            return Err(ReviewQueueError::new(
                "borderline applies to a FIXABLE grade only".to_string(),
            ));
        }
        Ok(GradedVerdictOutcome::Recorded(self.record_verdict(
            instance,
            reference,
            &grade.role,
            &grade.verdict,
            &grade.grader,
            &grade.stamp_key,
        )?))
    }

    /// Stage a verdict grade on the record for (`instance`,
    /// `reference`) for the daemon reviewer stage to record on
    /// the next cycle (see `PendingGrade`): the role, the
    /// verdict, the grader, the finding, and the stamp key the
    /// grader derived from fresh forge reads. Shape only — the
    /// semantic checks (exclusions, borderline, self-grading,
    /// moved key) run in the stage through
    /// `record_graded_verdict`, when the record is there to
    /// check them against. A staged grade replaces any earlier
    /// staged grade for the record: the latest grade is the one
    /// the stage records. Returns false when no such record
    /// exists. The caller saves after staging.
    pub fn stage_pending_grade(
        &mut self,
        instance: &str,
        reference: &str,
        grade: PendingGrade,
    ) -> Result<bool, ReviewQueueError> {
        Self::validate_verdict_role(&grade.role)?;
        if !VERDICTS.contains(&grade.verdict.as_str()) {
            return Err(ReviewQueueError::new(format!(
                "invalid verdict {:?} (expected one of {})",
                grade.verdict,
                VERDICTS.join(", ")
            )));
        }
        Self::validate_grade_shape(&grade.grader, &grade.stamp_key)?;
        if grade.verdict == "FIXABLE" {
            if !VERDICT_GRADES.contains(&grade.finding.grade.as_str()) {
                return Err(ReviewQueueError::new(format!(
                    "FIXABLE needs a grade (expected one of {}); got {:?}",
                    VERDICT_GRADES.join(", "),
                    grade.finding.grade
                )));
            }
        } else {
            if !grade.finding.grade.is_empty() {
                return Err(ReviewQueueError::new(
                    "grade applies to a FIXABLE verdict only".to_string(),
                ));
            }
            if grade.finding.touches_secrets
                || grade.finding.touches_auth
                || grade.finding.touches_secrecy
            {
                return Err(ReviewQueueError::new(
                    "exclusion flags apply to a FIXABLE finding only".to_string(),
                ));
            }
            if grade.finding.borderline {
                return Err(ReviewQueueError::new(
                    "borderline applies to a FIXABLE grade only".to_string(),
                ));
            }
        }
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.pending_grade = Some(grade);
                existing
                    .audit_log
                    .push(format!("{now}: pending grade staged"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Clear the staged grade on the record for (`instance`,
    /// `reference`), recording why in the audit log. Returns
    /// false when no such record exists.
    pub fn clear_pending_grade(&mut self, instance: &str, reference: &str, audit: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.pending_grade = None;
                existing.audit_log.push(format!("{now}: {audit}"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record the submitter's retry backoff for (`instance`,
    /// `reference`): no filing retry before `until` (epoch seconds).
    /// Returns false when no such record exists.
    pub fn set_submitter_retry_after(
        &mut self,
        instance: &str,
        reference: &str,
        until: &str,
    ) -> bool {
        match self.position(instance, reference) {
            Some(i) => {
                self.records[i].submitter_retry_after = Some(until.to_string());
                self.records[i].updated_at = now_iso();
                true
            }
            None => false,
        }
    }

    /// The forward's validator-refusal streak: the
    /// rule refusing it and the consecutive count, or (None, 0)
    /// when no streak stands.
    pub fn validator_refusal(&self, instance: &str, reference: &str) -> (Option<String>, u32) {
        match self.position(instance, reference) {
            Some(i) => (
                self.records[i].validator_refusal_rule.clone(),
                self.records[i].validator_refusal_count,
            ),
            None => (None, 0),
        }
    }

    /// Record the forward's validator-refusal streak: the rule
    /// refusing it and the consecutive count. `None` clears the
    /// streak. Returns false when the record is not found.
    pub fn set_validator_refusal(
        &mut self,
        instance: &str,
        reference: &str,
        rule: Option<&str>,
        count: u32,
    ) -> bool {
        match self.position(instance, reference) {
            Some(i) => {
                self.records[i].validator_refusal_rule = rule.map(str::to_string);
                self.records[i].validator_refusal_count = count;
                self.records[i].updated_at = now_iso();
                true
            }
            None => false,
        }
    }

    /// Record the forward verdict decided for a review item:
    /// the `ForwardDecision` from
    /// `forward::evaluate_forward`, stored as its spelling with
    /// the decision time. The verdict is submitter input, not an
    /// act: recording files nothing, and a recorded DUE is never
    /// acted on without a fresh evaluation — the submitter queue
    /// re-evaluates from the live state before filing. The caller
    /// saves after recording (the verdict is queue state).
    /// Returns false when no such record exists.
    pub fn record_forward_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        factory_package: &str,
        decision: &ForwardDecision,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                // The decision time is the first evaluation that
                // reached this verdict: a re-evaluation with the
                // same verdict keeps it, so the per-day activity
                // counts the decision on the day it was made, not
                // on every re-evaluation. A changed verdict moves
                // it. `last_checked`/`updated_at` still move on
                // every evaluation.
                if existing.forward_verdict.as_deref() != Some(decision.verdict.as_str())
                    || existing
                        .forward_factory_package
                        .as_deref()
                        .is_some_and(|old| old != factory_package)
                {
                    existing.forward_decided_at = Some(now.clone());
                }
                existing.forward_verdict = Some(decision.verdict.as_str().to_string());
                existing.forward_factory_package = Some(factory_package.to_owned());
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a posted action on the record for (`instance`,
    /// `reference`): the action name (`comment`,
    /// `request-changes`, `follow-up`, `accept`), the server-side
    /// id it produced, and the fingerprint of the snapshot it
    /// was raised on. An accept id packs the comment id and the
    /// grace fingerprint ("{comment_id}@{grace_fingerprint}"):
    /// the canary proves both halves of the accept from it (see
    /// `verify_canary_action`). The
    /// record becomes `actioned` and the lock is released: the
    /// action is recorded, so a later reclaim must not park it as
    /// unreconciled intent. Returns false when no such record
    /// exists.
    pub fn record_action(
        &mut self,
        instance: &str,
        reference: &str,
        action: &str,
        id: &str,
        fingerprint: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.action_history.push(ReviewAction {
                    action: action.to_string(),
                    id: id.to_string(),
                    at: now.clone(),
                    fingerprint: fingerprint.to_string(),
                });
                existing.status = "actioned".to_string();
                existing.lock = None;
                // The action landed and is in the history: the
                // intent it was recorded under is reconciled, so
                // a later run never escalates over it.
                existing.pending_action_intent = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// True when `id` names a planned dry-run action recorded in
    /// the shadow preview: it never landed on the server, so
    /// canary verification must not read it as a landed action.
    pub(crate) fn is_planned_action_id(id: &str) -> bool {
        id.starts_with("dry-run:")
    }

    /// True when the record for (`instance`, `reference`) already
    /// carries an action named `action` raised on `fingerprint`
    /// A re-run skips it instead of acting again.
    /// False when no such record exists.
    pub fn action_recorded(
        &self,
        instance: &str,
        reference: &str,
        action: &str,
        fingerprint: &str,
    ) -> bool {
        self.find(instance, reference).is_some_and(|record| {
            record
                .action_history
                .iter()
                .any(|a| a.action == action && a.fingerprint == fingerprint)
        })
    }

    /// The records, in file order.
    pub fn entries(&self) -> &[ReviewRecord] {
        &self.records
    }
}
