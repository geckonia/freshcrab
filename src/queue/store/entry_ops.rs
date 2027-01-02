use super::*;
use crate::version::compare_evr;
use std::cmp::Ordering;

/// Whether a testing hold still withholds its filing:
/// the hold applies while it is recorded and no release lifts
/// it — neither an exact approval for the held tree nor a
/// graduation release. The one hold-release rule, read by the
/// direct leg (whose "held" is the testing-mode condition, via
/// `QueueEntry::testing_hold_applies`) and the forward leg (whose
/// "held" is the sticky mark), so a new release leg lands once
/// instead of once per filing kind.
pub(crate) fn testing_hold_withholds(held: bool, approved: bool, released: bool) -> bool {
    held && !approved && !released
}

/// Whether graduation releases a testing hold: a graduated
/// package files live, unless its current tree was declined. The one
/// graduation-release conjunction, read by the direct leg (whose
/// graduation lives on the entry) and the forward leg (whose
/// graduation lives on the entry found through the record), so the
/// declined-tree carve-out changes once, in one place.
pub(crate) fn graduation_releases(graduated: bool, declined: bool) -> bool {
    graduated && !declined
}

pub(crate) enum ClaimStart {
    At(u64),
    Continued(Option<u64>),
    Restart,
}

pub(crate) enum LegacyAssignment<'a> {
    Named { id: &'a str, started: Option<u64> },
    Working,
    UnnamedClaim,
}

impl QueueEntry {
    pub fn new(
        package: &str,
        factory_version: &str,
        upstream_version: &str,
        source: &str,
        target: &Target,
        kind: UpdateKind,
    ) -> Self {
        let now = now_iso();
        QueueEntry {
            package: package.to_string(),
            instance: String::new(),
            factory_version: factory_version.to_string(),
            upstream_version: upstream_version.to_string(),
            source: source.to_string(),
            fix_work_origin: None,
            status: "pending".to_string(),
            target: target.clone(),
            kind,
            batch_id: None,
            lock: None,
            action_intent: None,
            dispatch_intent: None,
            dispatch_orphans: Vec::new(),
            attempts: 0,
            source_states: BTreeMap::new(),
            wait: None,
            sr_id: None,
            filed_at: None,
            filed_filing: None,
            declined_filing: None,
            cves: Vec::new(),
            embargoed: false,
            escalation_reason: None,
            escalated_at: None,
            handoff: None,
            handoff_decision: None,
            graduation_decision: None,
            ocr_waiver_decision: None,
            gate_stamp: None,
            comparison_id: None,
            comparison: None,
            ocr_verdict: None,
            blocked_ocr: None,
            pending_filing: None,
            testing: false,
            testing_graduation_streak: 0,
            testing_graduated: false,
            spawn_record: None,
            revoked_at: None,
            obs_build: None,
            obs_submission: None,
            run_generation: 0,
            cancellation: None,
            events: Vec::new(),
            escalation_notified: None,
            escalation_pending: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// Whether this entry is the same work item as the (package,
    /// instance) pair: the same package, and the same instance --
    /// except an entry with no instance ("", every entry the
    /// fix-work router did not stamp, including all legacy queue
    /// files) matches any instance for the package, and a pair
    /// with no instance matches any entry for the package. Two
    /// Hotfix entries for the same package with different
    /// non-empty instances are different work items and never
    /// collide. This is the enqueue / pre-check rule, not the
    /// identity of a stored run.
    pub fn matches_work_item(&self, package: &str, instance: &str) -> bool {
        self.package == package
            && (self.instance.is_empty() || instance.is_empty() || self.instance == instance)
    }

    pub(crate) fn parks_decline(
        &self,
        package: &str,
        instance: &str,
        version: &str,
        kind: UpdateKind,
        target: &Target,
    ) -> bool {
        // A decline parks only its own target's work: a declined
        // Factory filing must not escalate (and thereby block) a
        // Leap security entry for the same upstream version, and
        // the reverse holds too.
        self.target == *target
            && self.matches_work_item(package, instance)
            && !self.cancelling()
            && !self.cancelled()
            && !(self.kind == UpdateKind::Hotfix && kind == UpdateKind::Hotfix)
            && self
                .declined_filing
                .as_ref()
                .is_some_and(|declined| same_candidate(&declined.upstream_version, version))
    }

    /// Whether this entry is exactly the (package, instance) pair:
    /// the same package and the same instance, no wildcard. The
    /// dispatcher and submitter act on the entry they hold, so
    /// their lookups match strictly -- an empty instance matches
    /// only entries with no instance.
    pub fn matches_identity(&self, package: &str, instance: &str) -> bool {
        self.package == package && self.instance == instance
    }

    /// Whether this entry is exactly the (target, package,
    /// instance) identity: the queue entry identity. A Factory
    /// entry and a Leap entry for one package are different
    /// work, as are entries for two Leap releases; a lookup
    /// naming a target never acts on another target's entry.
    pub fn matches_identity_target(&self, target: &Target, package: &str, instance: &str) -> bool {
        self.target == *target && self.matches_identity(package, instance)
    }

    /// `matches_work_item` bound to one target: the enqueue /
    /// pre-check rule within a target. Another target's entry
    /// for the package is different work and never parks,
    /// refreshes, or counts in flight for this target.
    pub fn matches_work_item_target(&self, target: &Target, package: &str, instance: &str) -> bool {
        self.target == *target && self.matches_work_item(package, instance)
    }

    pub(crate) fn settlement_deferred(&self) -> bool {
        self.spawn_record
            .as_ref()
            .is_some_and(|s| s.settlement_deferred)
    }

    /// True when this entry's handover run finished with a
    /// watcher-attested completion for this run: the watcher
    /// marked the pair `completed` (or `collected`) and the
    /// file names this run. A completion sidecar alone proves
    /// nothing, and a file naming another run proves nothing
    /// about this one. Reclaim and content-silence escalation
    /// both leave such a run parked for collect, which owns
    /// it — reclaiming or escalating it would drop the run
    /// collect is about to finish.
    pub(crate) fn muse_spawn_finished(&self) -> bool {
        // The union handover path set: a completion attested
        // at the matching intent's recorded path finishes the
        // run like one at the spawn's own path.
        self.union_spawn_record().is_some_and(|spawn| {
            spawn.backend.is_handover()
                && spawn.handover_paths().iter().any(|path| {
                    crate::handover::handover_completion_present_for(Path::new(path), &spawn.run_id)
                })
        })
    }

    /// The dispatch intent naming the spawn record's own run,
    /// merged across stored duplicates: the matching half of
    /// a same-run pair, whose identity unions with the
    /// spawn's on every read and clear. `None` when no spawn
    /// stands or no intent names its run.
    pub fn matching_dispatch_intent(&self) -> Option<DispatchIntent> {
        let spawn_run = self.spawn_record.as_ref()?.run_id.as_str();
        self.dispatch_intents()
            .into_iter()
            .find(|intent| intent.run_id == spawn_run)
    }

    /// The dispatch mode stamp judging this entry's run:
    /// with a spawn, the union of the spawn stamp and its
    /// matching intent's stamp — a distinct intent beside
    /// the spawn belongs to another run and never changes
    /// this run's mode. Without a spawn, the primary
    /// intent (merged across stored duplicates) judges.
    pub fn stamped_mode(&self) -> Option<crate::live_gate::LiveGate> {
        match &self.spawn_record {
            Some(spawn) => crate::live_gate::LiveGate::union(
                spawn.mode,
                self.matching_dispatch_intent()
                    .and_then(|intent| intent.mode),
            ),
            None => {
                let primary = self.dispatch_intent.as_ref()?;
                self.dispatch_intents()
                    .into_iter()
                    .find(|intent| intent.run_id == primary.run_id)
                    .and_then(|intent| intent.mode)
            }
        }
    }

    /// The spawn record with its matching intent's identity
    /// unioned in: the one read every guard, kill, revoke,
    /// and collect path takes for a same-run pair, so a
    /// container name/id or handover path only the intent
    /// recorded is never invisible beside the spawn.
    pub fn union_spawn_record(&self) -> Option<SpawnRecord> {
        let mut spawn = self.spawn_record.clone()?;
        if let Some(intent) = self.matching_dispatch_intent() {
            spawn.union_intent_identity(&intent);
        }
        Some(spawn)
    }

    /// Whether the standing spawn pair may have a live
    /// container only a container stop can resolve: the
    /// spawn's own container identity or its matching
    /// intent's. The one predicate claim, takeover,
    /// transition, and refresh-retire guards read.
    pub fn spawn_container_bearing(&self) -> bool {
        self.spawn_record
            .as_ref()
            .is_some_and(|spawn| spawn.container_bearing())
            || self
                .matching_dispatch_intent()
                .is_some_and(|intent| intent.container_bearing())
    }

    /// Every unresolved dispatch-intent orphan run on this
    /// entry, primary first, deduplicated by run id: the one
    /// identity list every guard, clear, and reclaim reads, so
    /// a distinct run is never treated as another run's
    /// duplicate.
    pub fn dispatch_intents(&self) -> Vec<DispatchIntent> {
        let mut intents: Vec<DispatchIntent> = Vec::new();
        for intent in self.dispatch_intents_ref() {
            match intents.iter_mut().find(|i| i.run_id == intent.run_id) {
                // A stored duplicate of one run merges its
                // identity halves instead of first-wins
                // dropping the richer half.
                Some(existing) => existing.merge_identity(intent),
                None => intents.push(intent.clone()),
            }
        }
        intents
    }

    /// Whether any dispatch-intent orphan stands.
    pub fn has_dispatch_intent(&self) -> bool {
        self.dispatch_intent.is_some() || !self.dispatch_orphans.is_empty()
    }

    /// Every recorded dispatch intent, primary first then
    /// orphans, borrowed: the one traversal ordering the
    /// cloned identity list and every run-id accessor read,
    /// so no two readers can disagree on which candidates
    /// exist or their order. Stored duplicates of one run
    /// appear per record; deduplication is the caller's
    /// (the cloned list merges, the count dedupes,
    /// presence and first do not need to).
    pub(crate) fn dispatch_intents_ref(&self) -> impl Iterator<Item = &DispatchIntent> {
        self.dispatch_intent
            .iter()
            .chain(self.dispatch_orphans.iter())
    }

    /// Every recorded dispatch intent, primary first then
    /// orphans, mutably borrowed: the mutable form of the
    /// one traversal ordering (identity scrubbing walks it).
    pub(crate) fn dispatch_intents_mut(&mut self) -> impl Iterator<Item = &mut DispatchIntent> {
        self.dispatch_intent
            .iter_mut()
            .chain(self.dispatch_orphans.iter_mut())
    }

    /// Every recorded dispatch-intent run id, in the one
    /// traversal ordering, borrowed.
    pub(crate) fn dispatch_intent_run_ids(&self) -> impl Iterator<Item = &str> {
        self.dispatch_intents_ref()
            .map(|intent| intent.run_id.as_str())
    }

    /// Whether `run` is a distinct orphan beside the spawn
    /// record: any run other than the standing spawn's
    /// (a matching intent is the spawn's duplicate). The
    /// one spawn-exclusion predicate the borrowed run-id
    /// accessors and the cloned distinct-orphan list judge.
    pub(crate) fn is_distinct_orphan_run(&self, run: &str) -> bool {
        self.spawn_record
            .as_ref()
            .is_none_or(|spawn| spawn.run_id != run)
    }

    /// Distinct orphan run ids beside the spawn record
    /// (primary-then-orphans order, standing-spawn run
    /// excluded), borrowed: the one candidate set the
    /// presence, count, first, and except accessors all
    /// judge, so the dispatch guard and the slot count see
    /// the same runs `distinct_orphan_intents` lists.
    pub(crate) fn distinct_orphan_run_ids(&self) -> impl Iterator<Item = &str> {
        self.dispatch_intent_run_ids()
            .filter(|run| self.is_distinct_orphan_run(run))
    }

    /// Whether a distinct orphan run stands beside the spawn
    /// record (see `distinct_orphan_intents`), without cloning
    /// any intent: the per-cycle predicate form, so an entry
    /// whose only evidence is a finished spawn (and its
    /// matching intent) is never cloned for work it cannot
    /// produce.
    pub fn has_distinct_orphan_intent(&self) -> bool {
        self.distinct_orphan_run_ids().next().is_some()
    }

    /// How many distinct orphan runs stand beside the spawn
    /// record, deduplicated by run id, without cloning any
    /// intent: the per-cycle counting form of
    /// `distinct_orphan_intents().len()`.
    pub fn distinct_orphan_intent_count(&self) -> usize {
        let mut seen: Vec<&str> = Vec::new();
        for run in self.distinct_orphan_run_ids() {
            if !seen.contains(&run) {
                seen.push(run);
            }
        }
        seen.len()
    }

    /// The first distinct orphan run id (primary-then-orphans
    /// order, as `distinct_orphan_intents` lists them),
    /// without cloning any intent: the refusal/reason form,
    /// where only the run id is read.
    pub fn first_distinct_orphan_run_id(&self) -> Option<&str> {
        self.distinct_orphan_run_ids().next()
    }

    /// The first orphan run id other than `run` and other
    /// than the spawn record's run (see
    /// `orphan_intents_except`), without cloning any intent.
    pub fn first_orphan_run_id_except(&self, run: Option<&str>) -> Option<&str> {
        self.distinct_orphan_run_ids()
            .find(|candidate| Some(*candidate) != run)
    }

    /// The first recorded dispatch-intent run id, without
    /// cloning any intent.
    pub fn first_dispatch_intent_run_id(&self) -> Option<&str> {
        self.dispatch_intent_run_ids().next()
    }

    /// Whether a dispatch intent naming `run_id` stands,
    /// without cloning any intent.
    pub fn has_dispatch_intent_run(&self, run_id: &str) -> bool {
        self.dispatch_intent_run_ids().any(|run| run == run_id)
    }

    /// The standing spawn while it is unfinished, borrowed:
    /// the one unfinished-spawn selection the slot count and
    /// terminal reconciliation both read.
    pub fn unfinished_spawn(&self) -> Option<&SpawnRecord> {
        self.spawn_record.as_ref().filter(|spawn| !spawn.finished)
    }

    /// The standing spawn while it is unfinished and not
    /// cancelling, borrowed: terminal reconciliation's
    /// spawn selection. The pre-clone filter and the
    /// reconciliation loop judge this one helper, so the
    /// filter cannot silently exclude a run the loop would
    /// handle (or clone one it would skip). A cancelling
    /// spawn is cancellation's and never resolves here;
    /// distinct orphans beside it are judged separately.
    pub fn unfinished_non_cancelling_spawn(&self) -> Option<&SpawnRecord> {
        self.unfinished_spawn().filter(|_| !self.cancelling())
    }

    /// The orphan runs that are not the spawn record's run:
    /// a matching intent is the spawn's duplicate, every other
    /// run is a distinct possible orphan beside it.
    pub fn distinct_orphan_intents(&self) -> Vec<DispatchIntent> {
        self.dispatch_intents()
            .into_iter()
            .filter(|intent| self.is_distinct_orphan_run(&intent.run_id))
            .collect()
    }

    /// Orphan runs other than `run` and other than the spawn
    /// record's run: the runs a claim by `run` would start
    /// beside. A claim naming its own intent/spawn run is that
    /// worker continuing, not a second worker.
    pub fn orphan_intents_except(&self, run: Option<&str>) -> Vec<DispatchIntent> {
        self.distinct_orphan_intents()
            .into_iter()
            .filter(|intent| Some(intent.run_id.as_str()) != run)
            .collect()
    }

    /// Record an unresolved orphan run, deduplicated by run
    /// id: a second record of the same run merges its
    /// identity halves into the standing one (see
    /// `DispatchIntent::merge_identity`), so complementary
    /// container/handover identity is never dropped, and a
    /// stored duplicate consolidates into one record.
    pub fn add_dispatch_intent(&mut self, intent: DispatchIntent) {
        if let Some(existing) = &mut self.dispatch_intent
            && existing.run_id == intent.run_id
        {
            existing.merge_identity(&intent);
            let duplicates: Vec<DispatchIntent> = self
                .dispatch_orphans
                .iter()
                .filter(|i| i.run_id == intent.run_id)
                .cloned()
                .collect();
            if let Some(existing) = &mut self.dispatch_intent {
                for duplicate in &duplicates {
                    existing.merge_identity(duplicate);
                }
            }
            self.dispatch_orphans.retain(|i| i.run_id != intent.run_id);
            return;
        }
        if let Some(existing) = self
            .dispatch_orphans
            .iter_mut()
            .find(|i| i.run_id == intent.run_id)
        {
            existing.merge_identity(&intent);
            return;
        }
        if self.dispatch_intent.is_none() {
            self.dispatch_intent = Some(intent);
        } else {
            self.dispatch_orphans.push(intent);
        }
    }

    /// Clear the orphan record for exactly `run_id` (its
    /// resolution is confirmed), promoting the next orphan to
    /// primary. Other runs stand.
    pub fn remove_dispatch_intent_run(&mut self, run_id: &str) {
        if self
            .dispatch_intent
            .as_ref()
            .is_some_and(|i| i.run_id == run_id)
        {
            self.dispatch_intent = None;
        }
        self.dispatch_orphans.retain(|i| i.run_id != run_id);
        if self.dispatch_intent.is_none() && !self.dispatch_orphans.is_empty() {
            self.dispatch_intent = Some(self.dispatch_orphans.remove(0));
        }
    }

    /// Clear only the intent that duplicates the spawn record
    /// (same run): the spawn is that run's record now, with
    /// the intent's identity unioned into it first — a
    /// recorded container name/id or handover path only the
    /// intent carried must not drop beside the possibly-live
    /// container it names. The intent's attestation anchor
    /// folds into the entry anchor the same way. A distinct
    /// intent stands — it names another possible orphan this
    /// transition stopped nothing of.
    pub fn clear_dispatch_intent_duplicate_of_spawn(&mut self) {
        let Some(intent) = self.matching_dispatch_intent() else {
            return;
        };
        if let Some(spawn) = &mut self.spawn_record {
            spawn.union_intent_identity(&intent);
        }
        if let Some(anchor) = &intent.revoked_at {
            let earlier = match (
                self.revoked_at
                    .as_deref()
                    .and_then(|at| at.parse::<u64>().ok()),
                anchor.parse::<u64>(),
            ) {
                (Some(current), Ok(anchor_at)) if current <= anchor_at => None,
                _ => Some(anchor.clone()),
            };
            if let Some(anchor) = earlier {
                self.revoked_at = Some(anchor);
            }
        }
        self.remove_dispatch_intent_run(&intent.run_id);
    }

    /// Clear every orphan record: only for a transition that
    /// resolved or retired every run (a refresh after the
    /// distinct-orphan park, a confirmed guard resolution).
    pub fn clear_all_dispatch_intents(&mut self) {
        self.dispatch_intent = None;
        self.dispatch_orphans.clear();
    }

    /// Attach the CVE ids this entry fixes (security entries).
    pub fn with_cves(mut self, cves: Vec<String>) -> Self {
        self.cves = cves;
        self
    }

    /// Mark this entry embargoed (or clear the mark): the
    /// watcher-to-queue admission carries the watcher's verdict
    /// explicitly, so an embargoed entry can never silently
    /// become public by reconstruction.
    pub fn with_embargoed(mut self, embargoed: bool) -> Self {
        self.embargoed = embargoed;
        self
    }

    /// The tree key for a file map (gate.sh `key()`): sha256 over
    /// `<md5>  <name>\n` per file, names sorted, over the whole map
    /// — a missing file (`"-"`) hashes like any other line. Only
    /// the nothing-tracked check reads the present files
    /// (gate.sh `present()`); the key does not. The skill's
    /// gate.sh stamp is the source of truth for this key — the
    /// stamp names it, this function recomputes the same
    /// algorithm — so a skill worker takes the key from the
    /// stamp, never a recomputation.
    pub fn gate_tree_key(files: &BTreeMap<String, String>) -> String {
        let mut hasher = Sha256::new();
        for (name, md5) in files {
            hasher.update(format!("{md5}  {name}\n").as_bytes());
        }
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The stored legs of the submitter's exact-tree check
    /// (`stamp_proves_tree`): the entry's gate stamp exists, names
    /// the filing's tree, and carries a GREEN build and a PASS
    /// review. The live branch re-hash is NOT checked here — it is
    /// the submitter's leg, read through the gateway. The
    /// held-filings listing on `status` shares these stored legs
    /// and the verdict classification (`ocr_verdict_proof`), so the
    /// two verdicts agree on everything except the live leg, which
    /// only the submitter checks.
    pub fn stored_stamp_proves_tree(&self, filing: &PendingFiling) -> bool {
        // The stamp identity must name the filing's pin: a
        // retarget between the gate stamp and the freeze
        // leaves the tree standing, so tree agreement alone
        // proves the wrong expansion. A legacy stamp without
        // identity proves nothing and drops the filing to be
        // rebuilt stamped.
        self.stored_stamp_legs_prove_tree(filing)
            && self
                .gate_stamp
                .as_ref()
                .is_some_and(|stamp| stamp.identity.matches_filing(filing))
    }

    /// The stored stamp legs without the identity leg: tree,
    /// build, and review. The submitter judges the pin shape
    /// and the identity leg separately so each refusal names
    /// its leg; display readers use
    /// `stored_stamp_proves_tree`.
    pub fn stored_stamp_legs_prove_tree(&self, filing: &PendingFiling) -> bool {
        let Some(stamp) = self.gate_stamp.as_ref() else {
            return false;
        };
        if stamp.tree != filing.tree {
            return false;
        }
        // Provenance is part of proof: the shared derivation
        // (`GateStamp::derived_provenance`) must be known — an
        // inconsistent stamp, a missing or unattributed build or
        // review sub-record, or an unattributed RPM sub-record
        // beside a known stamp proves nothing, however green it
        // reads.
        if !stamp.derived_provenance().is_known() {
            return false;
        }
        let build_green = stamp
            .build
            .as_ref()
            .is_some_and(|build| GateBuild::is_valid_kind(&build.kind));
        let review_pass = stamp
            .review
            .as_ref()
            .is_some_and(|review| review.verdict == "PASS");
        build_green && review_pass
    }

    /// Who stands behind this entry's filing evidence as a whole:
    /// the stamp's shared derivation
    /// (`GateStamp::derived_provenance` — consistency, build,
    /// review and RPM legs) weakest-folded with the recorded OCR
    /// verdict. `unknown` when any leg is missing, unattributed
    /// or inconsistent. Surfaces label a filing by this, so
    /// attested or inconsistent evidence never reads proven.
    pub fn evidence_provenance(&self) -> EvidenceProvenance {
        let Some(stamp) = self.gate_stamp.as_ref() else {
            return EvidenceProvenance::Unknown;
        };
        stamp.derived_provenance().weakest(
            self.ocr_verdict
                .as_ref()
                .map_or(EvidenceProvenance::Unknown, |verdict| verdict.provenance()),
        )
    }

    pub(crate) fn ocr_evidence_sensitive(&self) -> bool {
        self.kind != UpdateKind::Routine
            || !self.cves.is_empty()
            || self
                .pending_filing
                .as_ref()
                .is_some_and(|f| !f.cves.is_empty())
    }

    /// Whether an approved held filing can file as-is: the
    /// stored stamp proves the filing's tree and the verdict
    /// is a bound clean GO (or waived nits). The dispatcher
    /// re-dispatches every other approved shape for the
    /// grading/fix re-run and the submitter holds it
    /// meanwhile — one shared predicate so the two cannot
    /// drift into stale-dropping an approved filing.
    pub fn approved_filing_proven(&self, filing: &PendingFiling) -> bool {
        self.testing_review_approved()
            && self.stored_stamp_proves_tree(filing)
            && match self.ocr_verdict_proof(filing) {
                VerdictProof::CleanGo => true,
                VerdictProof::GoWithNits => self.ocr_nits_waived(filing),
                _ => false,
            }
    }

    /// Classify the recorded OCR verdict for `filing`'s tree. The
    /// submitter's verdict leg and the held-filings
    /// listing share this classification: a daemon-proven clean
    /// GO files, a daemon-proven GO with nits waits, an
    /// attested GO proves nothing, a NO-GO refuses, and no
    /// verdict — or a verdict for another tree — leaves the
    /// filing unproved.
    pub fn ocr_verdict_proof(&self, filing: &PendingFiling) -> VerdictProof {
        match self.ocr_verdict.as_ref() {
            None => VerdictProof::NoVerdict,
            Some(verdict) if verdict.tree() != filing.tree => VerdictProof::WrongTree,
            Some(verdict)
                if verdict.kind() == OcrVerdictKind::Go && !verdict.provenance().is_known() =>
            {
                VerdictProof::UnknownProvenance
            }
            Some(verdict)
                if verdict.kind() == OcrVerdictKind::Go
                    && !self
                        .gate_stamp
                        .as_ref()
                        .is_some_and(|stamp| stamp.verdict_evidence_bound(verdict)) =>
            {
                // The single explicit unbound policy, split by
                // who stands behind the GO: daemon-proven shape
                // bound to no stamp on this entry rebuilds
                // (the filing drops to be rebuilt graded);
                // attested shape escalates at live filing.
                // Neither is a clean GO, a waiver target, or a
                // graduation step.
                if verdict.is_daemon_proven() {
                    VerdictProof::UnboundDaemonGo {
                        nits: !verdict.findings().is_empty(),
                    }
                } else {
                    VerdictProof::AttestedGo {
                        nits: !verdict.findings().is_empty(),
                    }
                }
            }
            Some(verdict)
                if verdict.kind() == OcrVerdictKind::Go && verdict.findings().is_empty() =>
            {
                VerdictProof::CleanGo
            }
            Some(verdict) if verdict.kind() == OcrVerdictKind::Go => VerdictProof::GoWithNits,
            Some(_) => VerdictProof::NoGo,
        }
    }

    /// The fingerprint a testing-review decision must carry to answer
    /// this entry's held filing: the
    /// `testing-review` step with the pending filing's tree. None
    /// when the entry carries no pending filing — there is nothing
    /// to review. The fingerprint is short by construction (a step
    /// plus a 64-hex tree), far under `HANDOFF_TEXT_CAP`, so both
    /// sides compare untruncated.
    pub fn testing_review_fingerprint(&self) -> Option<String> {
        self.pending_filing
            .as_ref()
            .map(|filing| HandoffRecord::fingerprint_for(TESTING_REVIEW_STEP, &filing.tree))
    }

    /// Whether the entry carries an approved testing review for its
    /// held filing: a recorded decision whose value is `approve`
    /// (case-insensitive — operator free text, so `Approve` and
    /// `APPROVE` approve too) and whose fingerprint is the
    /// testing-review fingerprint for the filing's tree. The single
    /// definition of
    /// the approval rule — the submitter's hold release and the
    /// dispatcher's no-re-run skip both read it, so an approval
    /// files in one place and waits in the other, never one without
    /// the other. Any other decision value is feedback for the
    /// worker, never an approval; a fingerprint for another tree
    /// approves nothing.
    pub fn testing_review_approved(&self) -> bool {
        let Some(fingerprint) = self.testing_review_fingerprint() else {
            return false;
        };
        self.has_recorded_approve_for(&fingerprint)
    }

    /// Whether the entry carries a recorded approve for
    /// `fingerprint`: a recorded decision whose value is `approve`
    /// (case-insensitive — operator free text, so `Approve` and
    /// `APPROVE` approve too) and whose fingerprint is
    /// `fingerprint`. The one spelling of "recorded approve for
    /// this fingerprint", read by the approval rule, the streak
    /// replay guard, and the stale-approve clear, so the three
    /// agree on case as well as on shape.
    pub fn has_recorded_approve_for(&self, fingerprint: &str) -> bool {
        self.handoff_decision.as_ref().is_some_and(|decision| {
            decision.decision.eq_ignore_ascii_case("approve") && decision.fingerprint == fingerprint
        })
    }

    /// Whether this entry's filing will be held for human review
    /// in a testing run: the run is testing, or the entry
    /// was marked testing in an earlier run, or the entry targets
    /// Leap (Leap filings hold whatever run files them, mark or
    /// no mark — the filing-drop and escalation paths clear the
    /// mark with the filing, and a cleared mark must not turn a
    /// Leap entry left in the queue into a live filing), and no
    /// exact approval releases it, and graduation does not exempt
    /// it (a graduated package files live, unless its current
    /// tree was declined).
    /// The one spelling of "will this filing be held", read by
    /// the submitter's hold, the dispatcher's cap pre-check, and
    /// the dispatcher's handoff reserve, so the definition of
    /// "held" changes once, in one place.
    pub fn testing_hold_applies(&self, testing: bool) -> bool {
        self.testing_hold_applies_with(testing, false)
    }

    /// The hold under a non-agent updater (`trust.updater:
    /// audit` or `human`): graduation does not release it —
    /// only the explicit stamp-bound approval does, so every
    /// filing waits for the human click (audit) or drains
    /// into the hold (human).
    pub fn testing_hold_applies_with(&self, testing: bool, trust_hold: bool) -> bool {
        testing_hold_withholds(
            // The trust hold is itself a held surface: an
            // entry dispatched live before the updater flipped
            // to audit/human carries no testing mark, and cap
            // accounting must still read it held.
            testing || trust_hold || self.testing || self.target.is_leap(),
            self.testing_review_approved(),
            !trust_hold
                && graduation_releases(self.testing_graduated, self.testing_review_declined()),
        )
    }

    /// Whether the entry carries an explicit refusal of its held
    /// filing: a recorded decision whose value is not `approve` and
    /// whose fingerprint is the testing-review fingerprint for the
    /// filing's tree. The mirror of `testing_review_approved` — a
    /// human NO on the current tree holds the filing even for a
    /// graduated package (the graduation exemption releases only
    /// unreviewed trees, never a declined one). Any non-approve
    /// value counts: feedback text is a refusal of this tree, not
    /// an approval deferred.
    pub fn testing_review_declined(&self) -> bool {
        let Some(decision) = self.handoff_decision.as_ref() else {
            return false;
        };
        if decision.decision.eq_ignore_ascii_case("approve") {
            return false;
        }
        let Some(fingerprint) = self.testing_review_fingerprint() else {
            return false;
        };
        decision.fingerprint == fingerprint
    }

    /// The graduation fingerprint for this entry:
    /// `testing-graduation:<package>`. The `freshcrab decide`
    /// fingerprint that names the graduation question.
    pub fn testing_graduation_fingerprint(&self) -> String {
        testing_graduation_fingerprint_for(&self.package)
    }

    /// Reset the consecutive clean-GO run: a decline or a NO-GO
    /// breaks it. The one transition, called from the decide path
    /// and the verdict path alike, so a third break-event lands
    /// here instead of a third bare `= 0`.
    pub fn reset_graduation_streak(&mut self) {
        self.testing_graduation_streak = 0;
    }

    /// Count one more consecutive clean GO toward graduation: an
    /// approve on a clean GO for the held filing's tree. The
    /// replay guard lives at the call site — one clean-GO run is
    /// one streak step, however many times the operator re-runs
    /// the same decide.
    pub fn bump_graduation_streak(&mut self) {
        self.testing_graduation_streak = self.testing_graduation_streak.saturating_add(1);
    }

    /// Whether the entry is eligible for graduation: it has not
    /// graduated already and its consecutive clean-GO streak meets
    /// the threshold. The threshold is the configured
    /// `testing_graduate_after` count; unset means the default
    /// of one clean GO. Eligibility never graduates the package —
    /// a human still confirms with a graduation decision.
    pub fn testing_graduation_eligible(&self, threshold: Option<u32>) -> bool {
        if self.testing_graduated {
            return false;
        }
        // A zero threshold would make every package eligible with
        // no clean GO at all; clamp it to the default of one.
        // (The config loader already rejects 0 as unset and values
        // above u32::MAX — this holds the invariant for any caller.)
        self.testing_graduation_streak >= threshold.unwrap_or(1).max(1)
    }

    /// The fingerprint a decision must carry to waive this entry's
    /// GO-with-nits verdict: the `ocr-review` step with the
    /// pending filing's tree. None when the entry carries no
    /// pending filing — there is nothing to waive. Mirrors
    /// `testing_review_fingerprint`: the same step shape, the
    /// ocr-review step in place of the testing-review step.
    pub fn ocr_review_fingerprint(&self) -> Option<String> {
        self.pending_filing
            .as_ref()
            .map(|filing| HandoffRecord::fingerprint_for(OCR_REVIEW_STEP, &filing.tree))
    }

    /// Whether the entry carries an approved waiver for the
    /// GO-with-nits verdict on `filing`'s tree: a recorded
    /// decision whose value is exactly `approve` and whose
    /// fingerprint is the ocr-review fingerprint for the filing's
    /// tree. The single definition of the waiver rule —
    /// `stamp_proves_tree` reads it, so a waived GO-with-nits
    /// proves the tree. Any other decision value is feedback for
    /// the worker, never a waiver; a fingerprint for another tree
    /// waives nothing. The waiver does not survive a refresh: a
    /// new upstream version clears the handoff and its decisions,
    /// so a new tree needs a new verdict and a new waiver.
    /// The waiver stands in its own slot
    /// (`ocr_waiver_decision`), beside the testing approval
    /// in `handoff_decision`, so the two proofs coexist; a
    /// waiver recorded before that slot existed stands in
    /// `handoff_decision` and still reads here.
    pub fn ocr_nits_waived(&self, filing: &PendingFiling) -> bool {
        let fingerprint = HandoffRecord::fingerprint_for(OCR_REVIEW_STEP, &filing.tree);
        // The waiver slot, when it holds an answer, is the
        // answer; the legacy slot reads only beside an
        // empty waiver slot.
        let decision = self
            .ocr_waiver_decision
            .as_ref()
            .or(self.handoff_decision.as_ref());
        decision.is_some_and(|decision| {
            decision.decision == "approve" && decision.fingerprint == fingerprint
        })
    }

    /// The decision answering `handoff`, for re-spawn
    /// context: an ocr-review handoff is answered in the
    /// waiver slot (a legacy answer stands in
    /// `handoff_decision` under the handoff fingerprint),
    /// every other handoff in `handoff_decision`. Reading
    /// `handoff_decision` alone would hand the worker the
    /// testing approval — or nothing — instead of the
    /// operator's waiver feedback.
    pub fn decision_for_handoff(
        &self,
        handoff: Option<&HandoffRecord>,
    ) -> Option<&HandoffDecision> {
        match handoff {
            Some(handoff) if handoff.step == OCR_REVIEW_STEP => self
                .ocr_waiver_decision
                .as_ref()
                .filter(|decision| decision.fingerprint == handoff.fingerprint)
                .or_else(|| {
                    self.handoff_decision
                        .as_ref()
                        .filter(|decision| decision.fingerprint == handoff.fingerprint)
                }),
            _ => self.handoff_decision.as_ref(),
        }
    }

    /// Record a GREEN run's tree with no provenance: the stamp
    /// reads `unknown` and proves nothing at filing time. Callers
    /// that know who stands behind the run record through
    /// [`QueueEntry::record_gate_green_stamped`].
    pub fn record_gate_green(&mut self, files: BTreeMap<String, String>) -> bool {
        self.record_gate_green_inner(files, None)
    }

    /// Record a GREEN run's tree with its provenance stamp: the
    /// overall provenance and the per-check provenance the run
    /// recorded. The files the run judged, with `_link` and
    /// `_service:*` dropped (they are not part of the tree).
    /// Returns false — and stamps nothing — when no file carries
    /// a real md5 (nothing tracked). A rerun of the same tree
    /// keeps its review, build and RPM-check and takes the new
    /// run's provenance; a tree that differs only in `*.changes`
    /// keeps the build and the RPM-check (marked carried from the
    /// old tree, provenance carried with them) but never the
    /// review; any other difference starts a fresh stamp.
    pub fn record_gate_green_stamped(
        &mut self,
        files: BTreeMap<String, String>,
        provenance: EvidenceProvenance,
        checks: Vec<GateCheckProvenance>,
    ) -> bool {
        self.record_gate_green_inner(files, Some((provenance, checks)))
    }

    pub(crate) fn record_gate_green_inner(
        &mut self,
        files: BTreeMap<String, String>,
        stamped: Option<(EvidenceProvenance, Vec<GateCheckProvenance>)>,
    ) -> bool {
        let files: BTreeMap<String, String> = files
            .into_iter()
            .filter(|(name, _)| name != "_link" && !name.starts_with("_service:"))
            .collect();
        if !files.values().any(|md5| md5 != "-") {
            return false;
        }
        let tree = Self::gate_tree_key(&files);
        if self.gate_stamp.as_ref().is_none_or(|old| old.tree != tree) {
            self.comparison_id = None;
            self.comparison = None;
        }
        let (provenance, checks) = match stamped {
            Some((provenance, checks)) => (provenance, checks),
            // An unattributed rerun of the same tree keeps the
            // provenance the tree already carries; a moved tree
            // starts unknown.
            None => match &self.gate_stamp {
                Some(old) if old.tree == tree => (old.provenance, old.checks.clone()),
                _ => (EvidenceProvenance::Unknown, Vec::new()),
            },
        };
        let now = now_iso();
        match &self.gate_stamp {
            Some(old) if old.tree == tree => {
                let mut stamp = old.clone();
                stamp.files = files;
                stamp.provenance = provenance;
                stamp.checks = checks;
                // A fresh GREEN run judged the current
                // expansion, which may have moved under the
                // same tree key: the old identity is stale
                // evidence for it and never carries. The gate
                // record sets the current identity beside this
                // stamp (see `record_gate_identity`); without
                // one the stamp is of unknown provenance.
                stamp.identity.source_revs.clear();
                stamp.identity.gitea_head_sha = None;
                stamp.recorded_at = now;
                self.gate_stamp = Some(stamp);
                // The recorded verdict stays: it judged this tree.
            }
            Some(old) if changelog_only(&old.files, &files) => {
                let carried: String = old.tree.chars().take(12).collect();
                let mut build = old.build.clone();
                if let Some(build) = &mut build {
                    build.carried = carried.clone();
                }
                let mut rpms = old.rpms.clone();
                if let Some(rpms) = &mut rpms {
                    rpms.carried = carried;
                }
                self.gate_stamp = Some(GateStamp {
                    tree,
                    files,
                    identity: Default::default(),
                    review: None,
                    build,
                    rpms,
                    provenance,
                    checks,
                    recorded_at: now,
                });
                // The tree moved: the recorded verdict judged the
                // old tree, so it no longer binds this filing.
                self.ocr_verdict = None;
                self.blocked_ocr = None;
            }
            _ => {
                self.gate_stamp = Some(GateStamp {
                    tree,
                    files,
                    identity: Default::default(),
                    review: None,
                    build: None,
                    rpms: None,
                    provenance,
                    checks,
                    recorded_at: now,
                });
                self.ocr_verdict = None;
                self.blocked_ocr = None;
            }
        }
        self.updated_at = now_iso();
        true
    }

    /// Record the expanded identity the stamped tree's gate
    /// evidence judged (see [`StampIdentity`]): set on every
    /// GREEN gate record from the stamp evidence, never
    /// carried from an earlier stamp — a `.changes`-only diff
    /// carries the build and the RPM-check, but the expansion
    /// it names is a new identity and only the current
    /// capture proves it. Returns false when there is no
    /// stamp.
    pub fn record_gate_identity(&mut self, identity: &StampIdentity) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        stamp.identity.source_revs = identity.source_revs.clone();
        stamp.identity.gitea_head_sha = identity.gitea_head_sha.clone();
        self.updated_at = now_iso();
        true
    }

    /// Record the change review for the stamped tree with no
    /// provenance: it reads `unknown` and proves nothing. See
    /// [`QueueEntry::record_gate_review_stamped`].
    pub fn record_gate_review(&mut self, tree_prefix: &str, review_sha256: &str) -> bool {
        self.record_gate_review_stamped(tree_prefix, review_sha256, EvidenceProvenance::Unknown)
    }

    /// Record the change review for the stamped tree (gate.sh
    /// `--review`) with who stands behind it: the review file's
    /// PASS line must name this tree (a 12-or-more hex prefix of
    /// the tree key). A review naming another tree is refused and
    /// drops any recorded review, like the skill's RED verdict.
    /// Returns false when there is no stamp or the named tree is
    /// not this tree. A BLOCK verdict never records here — it maps
    /// onto the verdict sidecar instead (see
    /// `SkillVerdict::to_ocr_verdict` in `worker.rs`).
    pub fn record_gate_review_stamped(
        &mut self,
        tree_prefix: &str,
        review_sha256: &str,
        provenance: EvidenceProvenance,
    ) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        if !is_gate_tree_prefix(tree_prefix) || !stamp.tree.starts_with(tree_prefix) {
            stamp.review = None;
            return false;
        }
        let now = now_iso();
        stamp.review = Some(GateReview {
            verdict: "PASS".to_string(),
            provenance,
            sha256: review_sha256.to_string(),
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Record a build for the stamped tree with no provenance:
    /// it reads `unknown` and proves nothing. See
    /// [`QueueEntry::record_gate_build_stamped`].
    pub fn record_gate_build(&mut self, kind: &str) -> bool {
        self.record_gate_build_stamped(kind, EvidenceProvenance::Unknown)
    }

    /// Record a build for the stamped tree (a local build log, or
    /// OBS's build of the committed tree) with who stands behind
    /// the claim. Returns false when there is no stamp, and when
    /// the kind is not `log` or `obs`: an invalid kind is
    /// malformed input, not a build proof, so it is refused and
    /// the stamp is left untouched (a hand-edited store may still
    /// hold one — the pool gate reads that as not-green; see
    /// `GateBuild::is_valid_kind`).
    pub fn record_gate_build_stamped(
        &mut self,
        kind: &str,
        provenance: EvidenceProvenance,
    ) -> bool {
        if !GateBuild::is_valid_kind(kind) {
            return false;
        }
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        let now = now_iso();
        stamp.build = Some(GateBuild {
            kind: kind.to_string(),
            carried: String::new(),
            provenance,
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Record the shipped-binary (RPM) check for the stamped tree
    /// with no provenance. See
    /// [`QueueEntry::record_gate_rpms_stamped`].
    pub fn record_gate_rpms(&mut self, dir: &str) -> bool {
        self.record_gate_rpms_stamped(dir, EvidenceProvenance::Unknown)
    }

    /// Record the shipped-binary (RPM) check for the stamped tree
    /// with who stands behind it. Returns false when there is no
    /// stamp.
    pub fn record_gate_rpms_stamped(&mut self, dir: &str, provenance: EvidenceProvenance) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        let now = now_iso();
        stamp.rpms = Some(GateRpms {
            dir: dir.to_string(),
            carried: String::new(),
            provenance,
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Drop the tree's recorded build (a red build drops it).
    /// Returns false when there is no stamp or no recorded build.
    pub fn drop_gate_build(&mut self) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        if stamp.build.is_none() {
            return false;
        }
        stamp.build = None;
        self.updated_at = now_iso();
        true
    }

    /// Drop the whole stamp (a red run deletes it). Returns false
    /// when there is no stamp or blocked summary. The recorded verdict goes with it:
    /// it judged the stamp's tree, so a verdict without its stamp
    /// binds nothing (tree-move clearing rule — the verdict is
    /// cleared when the stamp moves, same rule as the review
    /// sub-record it sits beside).
    pub fn drop_gate_stamp(&mut self) -> bool {
        if self.gate_stamp.is_none() && self.blocked_ocr.is_none() {
            return false;
        }
        self.gate_stamp = None;
        self.comparison_id = None;
        self.comparison = None;
        self.ocr_verdict = None;
        self.blocked_ocr = None;
        self.updated_at = now_iso();
        true
    }
}

/// True when two file maps differ only in `*.changes` (gate.sh
/// `changelog_only`): the same key set, and every non-`.changes`
/// entry equal — a changelog builds nothing. The suffix test
/// is the shared case-insensitive predicate.
pub(crate) fn changelog_only(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
) -> bool {
    old.len() == new.len()
        && old.keys().eq(new.keys())
        && old
            .iter()
            .all(|(name, md5)| is_changes_file(name) || new.get(name) == Some(md5))
}

pub(crate) fn now_iso() -> String {
    // Seconds since the epoch. The queue is machine-read first, so a
    // plain epoch timestamp is enough for ordering.
    format!("{}", now_epoch())
}

/// Epoch seconds now, for lock/cooldown arithmetic (timestamps in
/// the store are epoch seconds as strings; see `now_iso`).
pub(crate) fn now_epoch() -> u64 {
    // Under a pinned test clock the epoch readers return the
    // pinned instant, so a test's stamps and the day-window
    // reads agree even across midnight (see `observer`).
    #[cfg(any(test, feature = "test-clock"))]
    if let Some(now) = crate::observer::pinned_now() {
        crate::observer::advance_pinned_epoch_tick();
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Epoch seconds now, for lock/cooldown arithmetic. The daemon loop
/// and the dispatcher read the clock through this instead of
/// inlining the `SystemTime` call.
pub fn now_unix() -> u64 {
    now_epoch()
}

/// Maps a package to the devel project's version of it (or None when the
/// devel project is unknown). Used by `Queue::add` for deduplication.
/// An error means the check could not run: `Queue::add` fails closed
/// when no credential may be presented to the devel index — none
/// configured (`MissingCredentials`), or the configured token
/// belongs to another Gitea host and is never forwarded
/// (`CredentialsNotForwarded`) — because an unchecked candidate
/// must not queue as a false update. A host mismatch is not an
/// ordinary lookup miss. The caller maps transient failures to
/// `Ok(None)` itself.
pub type DevelVersionCheck<'a> = dyn Fn(&str) -> Result<Option<String>, GeectlError> + 'a;
/// Maps a package to the devel project's name for it (or None when
/// the devel project is unknown). Used by `Queue::add` for
/// deduplication: the open-SR check names the devel package, since
/// the submit request targets the devel project under the devel name.
/// Same error contract as [`DevelVersionCheck`]: both
/// `MissingCredentials` and `CredentialsNotForwarded` fail closed
/// instead of falling back to the Factory name unchecked.
pub type DevelPackageCheck<'a> = dyn Fn(&str) -> Result<Option<String>, GeectlError> + 'a;

/// True when a devel-index read refused because no credential may
/// be presented to it: none configured (`MissingCredentials`), or
/// the configured token belongs to another Gitea host and is never
/// forwarded (`CredentialsNotForwarded`). Both leave the devel
/// state unchecked, so dedup fails closed on either; every other
/// failure is the caller's transient case. One predicate for the
/// pipeline closures and both `Queue::add` arms.
pub fn devel_credentials_unavailable(error: &GeectlError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::MissingCredentials | ErrorKind::CredentialsNotForwarded
    )
}
/// Reports whether an open submit request targets a package. Used by
/// `Queue::add` for deduplication. Returns an error when the check
/// itself fails: a non-auth failure (e.g. a transport error) is
/// fail-closed — `Queue::add` skips the package rather than queueing
/// it on an unchecked dedup — but an auth failure
/// ([`ErrorKind::AuthFailed`], e.g. the OBS search API 401s on
/// rotated credentials) propagates out of `Queue::add` so the run
/// fails loudly instead of silently skipping every candidate.
pub type OpenSrCheck<'a> = dyn Fn(&str) -> Result<bool, GeectlError> + 'a;

/// The dedup checkers for `Queue::add`. All are optional; a missing
/// checker skips that check.
#[derive(Clone, Copy)]
pub struct DedupChecks<'a> {
    pub devel_version: Option<&'a DevelVersionCheck<'a>>,
    pub devel_package: Option<&'a DevelPackageCheck<'a>>,
    pub has_open_sr: Option<&'a OpenSrCheck<'a>>,
}

impl<'a> DedupChecks<'a> {
    /// No dedup checks (both skipped).
    pub fn none() -> Self {
        DedupChecks {
            devel_version: None,
            devel_package: None,
            has_open_sr: None,
        }
    }
}

/// Error from queue operations.
#[derive(Debug)]
pub struct QueueError(pub String);

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "queue error: {}", self.0)
    }
}

impl std::error::Error for QueueError {}

/// The outcome of taking a spawn record: taken whole, no
/// spawn stood, or a broker operation is still in flight
/// past the quiesce bound — a deferral, not an error: the
/// spawn stands, and loop callers (collect, reclaim) skip
/// the entry and route the rest instead of aborting the
/// cycle for unrelated entries.
#[derive(Debug)]
pub(crate) enum SpawnTake {
    Taken(Box<SpawnRecord>, Option<String>),
    Absent,
    BrokerBusy(String),
}

/// The `clear_spawn_for` outcome with the same deferral.
#[derive(Debug)]
pub(crate) enum SpawnClear {
    Cleared(Option<String>),
    BrokerBusy(String),
}

/// The outcome of a guarded save (`save_if_unmodified`): the write landed,
/// or the file changed under the caller and nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedSave {
    /// The write landed.
    Written,
    /// The target changed since load; nothing was written.
    Changed,
}

/// One entry per work item: keep the most recently updated entry
/// for each (package, instance) identity (latest `updated_at`,
/// later position wins ties). Two Hotfix entries for the same
/// package on different instances are different work items (see
/// `QueueEntry::matches_work_item`) and both survive; a Routine
/// entry and a Hotfix entry for the same package collide, so the
/// newer wins. Recency is by stored `updated_at` alone: any store
/// write refreshes it, including a sweep recording a source state
/// on a `done` entry, so a swept `done` duplicate can be the kept
/// entry; on equal `updated_at` the later file position wins,
/// except that run history belongs to an exact instance even
/// after Retry. Order follows first appearance,
/// so a compacted file stays stable. A dropped duplicate's
/// lock-carried action intent moves onto the kept entry when the
/// kept entry has no intent of its own (see `carry_lock_intent`).
pub(crate) fn compact(entries: Vec<QueueEntry>) -> Vec<QueueEntry> {
    let mut kept: Vec<QueueEntry> = Vec::new();
    // Legacy rows may have been re-stamped. A new spawn clears cancellation but retains
    // its generation.
    let legacy =
        |e: &QueueEntry| e.run_generation == 0 && e.cancellation.is_none() && !e.cancelled();
    let mut slots = std::collections::HashMap::<String, Vec<usize>>::new();
    for entry in entries {
        let candidates = slots.entry(entry.package.clone()).or_default();
        let at = candidates
            .iter()
            .copied()
            .find(|&i| {
                kept[i].matches_identity_target(&entry.target, &entry.package, &entry.instance)
            })
            .or_else(|| {
                candidates.iter().copied().find(|&i| {
                    legacy(&entry)
                        && legacy(&kept[i])
                        && kept[i].matches_work_item_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                        )
                })
            });
        match at {
            Some(at) => {
                let prev = kept[at].updated_at.parse::<u64>().unwrap_or(0);
                let ts = entry.updated_at.parse::<u64>().unwrap_or(0);
                if ts >= prev {
                    // The kept entry is dropped: carry its
                    // lock-carried intent onto the replacement.
                    let mut replacement = entry;
                    carry_lock_intent(&mut replacement, &kept[at]);
                    kept[at] = replacement;
                } else {
                    // The incoming entry is dropped: carry its
                    // lock-carried intent onto the kept entry.
                    carry_lock_intent(&mut kept[at], &entry);
                }
            }
            None => {
                candidates.push(kept.len());
                kept.push(entry);
            }
        }
    }
    kept
}

/// Merge a dropped duplicate into the kept entry: mode and
/// testing state union toward safe, every distinct orphan
/// run and spawn identity carries, the cancellation slot
/// follows run/generation matching and phase recency, and
/// every distinct action intent names itself on the kept
/// record. Nothing a duplicate recorded is discarded as a
/// duplicate unless an exact record of it already stands.
pub(crate) fn carry_lock_intent(kept: &mut QueueEntry, dropped: &QueueEntry) {
    // Mode state unions toward safe, never toward live: a
    // testing mark on either duplicate holds the kept entry,
    // graduation stands only when both duplicates graduated
    // (one half's exemption must not release the other's
    // hold), and the streak keeps the smaller count.
    kept.testing |= dropped.testing;
    kept.testing_graduated = kept.testing_graduated && dropped.testing_graduated;
    kept.testing_graduation_streak = kept
        .testing_graduation_streak
        .min(dropped.testing_graduation_streak);
    if kept.graduation_decision.is_none() {
        kept.graduation_decision = dropped.graduation_decision.clone();
    }
    if kept.ocr_waiver_decision.is_none() {
        kept.ocr_waiver_decision = dropped.ocr_waiver_decision.clone();
    }
    // Every distinct orphan run survives compaction: each
    // intent names its own container/handover, so first-wins
    // would discard a possibly-live worker's only record.
    for intent in dropped.dispatch_intents() {
        kept.add_dispatch_intent(intent);
    }
    // The dropped spawn likewise: carry it when the kept entry
    // has none; a distinct second spawn becomes an orphan
    // record naming its run/container/handover, never a
    // discarded duplicate.
    if let Some(spawn) = &dropped.spawn_record {
        match &kept.spawn_record {
            None => {
                // The carried spawn brings its epoch when the
                // kept copy never ran: generation comparisons
                // and the settlement charge key read it.
                if kept.run_generation == 0 {
                    kept.run_generation = dropped.run_generation;
                }
                kept.spawn_record = Some(spawn.clone());
            }
            Some(existing) if existing.run_id != spawn.run_id => {
                kept.add_dispatch_intent(DispatchIntent::from_spawn(spawn));
            }
            // Same run, two spawn records: the dropped half's
            // identity unions into the kept spawn, never
            // discarded as a duplicate.
            Some(_) => {
                if let Some(existing) = &mut kept.spawn_record {
                    existing.union_spawn_identity(spawn);
                }
            }
        }
    }
    // A matching intent beside the kept spawn (carried from
    // either duplicate) unions into the spawn and clears as
    // its duplicate; a distinct orphan intent stands.
    kept.clear_dispatch_intent_duplicate_of_spawn();
    merge_compaction_cancellation(kept, dropped.cancellation.clone());
    merge_compaction_action_intents(kept, dropped);
    carry_compaction_filing_state(kept, dropped);
}

/// Merge a duplicate row's claim lock onto the kept row.
/// Returns true on conflict: locks differing in holder, run
/// identity, step or recorded progress escalate instead of
/// choosing a winner and discarding the other half's run.
/// A heartbeat-only difference is the same lock seen later,
/// so the newer progress stamps union onto the kept lock.
pub(crate) fn merge_duplicate_lock(
    kept: &mut Option<ItemLock>,
    dropped: &Option<ItemLock>,
) -> bool {
    match (kept.as_mut(), dropped) {
        (None, Some(lock)) => {
            *kept = Some(lock.clone());
            false
        }
        (Some(kept_lock), Some(dropped_lock)) if kept_lock != dropped_lock => {
            let mut normalised = dropped_lock.clone();
            normalised.last_progress_at = kept_lock.last_progress_at.clone();
            normalised.progress_at = kept_lock.progress_at.clone();
            if normalised != *kept_lock {
                return true;
            }
            let newer = |a: &str, b: &str| match (a.parse::<u64>(), b.parse::<u64>()) {
                (Ok(left), Ok(right)) => {
                    if right > left {
                        b.to_string()
                    } else {
                        a.to_string()
                    }
                }
                _ => a.max(b).to_string(),
            };
            kept_lock.last_progress_at =
                newer(&kept_lock.last_progress_at, &dropped_lock.last_progress_at);
            kept_lock.progress_at = newer(&kept_lock.progress_at, &dropped_lock.progress_at);
            false
        }
        _ => false,
    }
}

/// Join `reason` onto a standing escalation reason,
/// component by component (`; `-separated): a component
/// already standing — carried by an earlier compaction —
/// never duplicates when a later compaction accumulates
/// it beside a new one.
fn join_escalation_reason(existing: &mut String, reason: &str) {
    for component in reason.split("; ") {
        if !existing.split("; ").any(|standing| standing == component) {
            existing.push_str("; ");
            existing.push_str(component);
        }
    }
}

/// Carry the dropped duplicate's embargo, filing, escalation
/// and batch state onto the kept entry. The embargo unions
/// toward safe: either half embargoed holds the kept entry,
/// strips CVE detail and drops any pending filing whole —
/// an emptied filing kept standing would file an empty SR
/// description or PR title at disclosure, so the filing is
/// rebuilt after disclosure instead, like the embargo
/// transition in `add`. Filing and batch state carry only
/// between rows of the same upstream version: duplicates
/// group by identity without version, and a stale row's
/// SR, filed/declined record, pending filing or batch stamp
/// belongs to its version, never donated to a newer row.
/// Within a version, filing state carries when the kept
/// entry has none; a conflict (two different filed SRs, a
/// pending filing beside a filed SR for the same version,
/// two different pending filings, two batch stamps)
/// escalates instead of choosing a winner, and the pending
/// filing clears like any escalation, so the submitter
/// cannot file past the conflict. An escalation on either
/// half parks the kept entry, done rows included, and
/// releases its claim and testing mark like every
/// escalation.
fn carry_compaction_filing_state(kept: &mut QueueEntry, dropped: &QueueEntry) {
    if dropped.embargoed {
        kept.embargoed = true;
    }
    if kept.embargoed {
        kept.cves.clear();
        kept.pending_filing = None;
    }
    let same_version =
        compare_evr(&kept.upstream_version, &dropped.upstream_version) == Ordering::Equal;
    let mut conflict: Option<String> = None;
    // Distinct conflicts accumulate: a later check must not
    // overwrite an earlier one the operator also needs.
    let note_conflict = |conflict: &mut Option<String>, reason: &str| match conflict {
        None => *conflict = Some(reason.to_string()),
        Some(existing) => join_escalation_reason(existing, reason),
    };
    // The dropped row's claim lock, journal and gate stamps
    // carry like its filing state: a lock only the dropped
    // row held is a live claim compaction must not release,
    // the journal is append-only, and a gate stamp only the
    // dropped row carries is the proof the kept row files
    // against. Differing locks/stamps conflict instead of
    // choosing a winner.
    if merge_duplicate_lock(&mut kept.lock, &dropped.lock) {
        note_conflict(
            &mut conflict,
            "duplicate queue entries carry different claim locks",
        );
    }
    for event in &dropped.events {
        if !kept.events.contains(event) {
            kept.events.push(event.clone());
        }
    }
    kept.events.sort_by(|a, b| a.time.cmp(&b.time));
    if kept.events.len() > QUEUE_EVENT_JOURNAL_CAP {
        let overflow = kept.events.len() - QUEUE_EVENT_JOURNAL_CAP;
        kept.events.drain(..overflow);
    }
    // Proof and decision state is version-bound like the
    // filing state below: a stale row's gate/OCR stamps or
    // handoff decision belong to its tree/version and must
    // neither donate to nor conflict with the newer row.
    // The claim lock and journal above are not version-bound:
    // a live claim and append-only history carry regardless.
    // Filed evidence carries whenever the kept row has
    // none, whatever version it proves: refresh retains it
    // across versions because decline matching and the
    // unresolved-filing hold read it, and the
    // pending-beside-filed conflict below is version-gated,
    // so carrying it reintroduces no conflict. A record
    // proving this version replaces older evidence; two
    // records proving this version conflict. Declined
    // evidence stays version-gated inside the block below:
    // refresh clears it, so it must not park a newer row.
    let proves = |version: &str| compare_evr(version, &kept.upstream_version) == Ordering::Equal;
    match (&kept.filed_filing, &dropped.filed_filing) {
        (None, Some(filed)) => kept.filed_filing = Some(filed.clone()),
        (Some(kept_filed), Some(filed))
            if compare_evr(&filed.upstream_version, &kept_filed.upstream_version)
                == Ordering::Greater =>
        {
            kept.filed_filing = Some(filed.clone())
        }
        (Some(kept_filed), Some(dropped_filed))
            if kept_filed != dropped_filed
                && proves(&kept_filed.upstream_version)
                && proves(&dropped_filed.upstream_version) =>
        {
            note_conflict(
                &mut conflict,
                "duplicate queue entries name different filed submit requests",
            );
        }
        _ => {}
    }
    if same_version {
        match (&kept.gate_stamp, &dropped.gate_stamp) {
            (None, Some(stamp)) => kept.gate_stamp = Some(stamp.clone()),
            (Some(kept_stamp), Some(dropped_stamp)) if kept_stamp != dropped_stamp => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries carry different gate stamps",
                );
            }
            _ => {}
        }
        match (&kept.ocr_verdict, &dropped.ocr_verdict) {
            (None, Some(verdict)) => kept.ocr_verdict = Some(verdict.clone()),
            (Some(kept_verdict), Some(dropped_verdict)) if kept_verdict != dropped_verdict => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries carry different OCR verdicts",
                );
            }
            _ => {}
        }
        match (&kept.blocked_ocr, &dropped.blocked_ocr) {
            (None, Some(blocked)) => kept.blocked_ocr = Some(blocked.clone()),
            (Some(kept_blocked), Some(dropped_blocked)) if kept_blocked != dropped_blocked => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries carry different blocked OCR summaries",
                );
            }
            _ => {}
        }
        match (&kept.handoff_decision, &dropped.handoff_decision) {
            (None, Some(decision)) => kept.handoff_decision = Some(decision.clone()),
            (Some(kept_decision), Some(dropped_decision)) if kept_decision != dropped_decision => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries carry different handoff decisions",
                );
            }
            _ => {}
        }

        match (&kept.batch_id, &dropped.batch_id) {
            (None, Some(batch)) => kept.batch_id = Some(batch.clone()),
            (Some(kept_batch), Some(dropped_batch)) if kept_batch != dropped_batch => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries name different batches",
                );
            }
            _ => {}
        }
        match (&kept.sr_id, &dropped.sr_id) {
            (None, Some(sr)) => {
                kept.sr_id = Some(sr.clone());
                if kept.filed_at.is_none() {
                    kept.filed_at = dropped.filed_at.clone();
                }
            }
            (Some(kept_sr), Some(dropped_sr)) if kept_sr != dropped_sr => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries name different filed submit requests",
                );
            }
            (Some(_), Some(_)) if kept.filed_at.is_none() => {
                kept.filed_at = dropped.filed_at.clone();
            }
            _ => {}
        }
        match (&kept.declined_filing, &dropped.declined_filing) {
            (None, Some(declined)) if proves(&declined.upstream_version) => {
                kept.declined_filing = Some(declined.clone())
            }
            (Some(kept_declined), Some(declined))
                if proves(&declined.upstream_version)
                    && !proves(&kept_declined.upstream_version) =>
            {
                kept.declined_filing = Some(declined.clone())
            }
            (Some(kept_declined), Some(dropped_declined))
                if kept_declined != dropped_declined
                    && proves(&kept_declined.upstream_version)
                    && proves(&dropped_declined.upstream_version) =>
            {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries name different declined filings",
                );
            }
            _ => {}
        }
        match (&kept.pending_filing, &dropped.pending_filing) {
            (None, Some(pending)) => {
                // Beside an embargo the filing drops whole,
                // never carried as an emptied husk.
                if !kept.embargoed {
                    kept.pending_filing = Some(pending.clone());
                }
            }
            (Some(kept_pending), Some(dropped_pending)) if kept_pending != dropped_pending => {
                note_conflict(
                    &mut conflict,
                    "duplicate queue entries carry different pending filings",
                );
            }
            _ => {}
        }
    }
    // A dropped row newer than the kept row carrying
    // version-bound state the kept row lacks must not
    // vanish silently behind the recency-chosen kept row:
    // it escalates, so a human reconciles which row is
    // current instead of the stale row proceeding unparked.
    // Filed evidence is exempt — it carried above.
    if compare_evr(&dropped.upstream_version, &kept.upstream_version) == Ordering::Greater {
        // Differing state counts too: a stale copy on the
        // kept row must not silently win over the newer
        // row's version-bound state.
        let differs =
            |kept_has: bool, dropped_has: bool, equal: bool| dropped_has && (!kept_has || !equal);
        if differs(
            kept.pending_filing.is_some(),
            dropped.pending_filing.is_some(),
            kept.pending_filing == dropped.pending_filing,
        ) || differs(
            kept.escalation_reason.is_some(),
            dropped.escalation_reason.is_some(),
            kept.escalation_reason == dropped.escalation_reason,
        ) || differs(
            kept.gate_stamp.is_some(),
            dropped.gate_stamp.is_some(),
            kept.gate_stamp == dropped.gate_stamp,
        ) || differs(
            kept.ocr_verdict.is_some(),
            dropped.ocr_verdict.is_some(),
            kept.ocr_verdict == dropped.ocr_verdict,
        ) || differs(
            kept.blocked_ocr.is_some(),
            dropped.blocked_ocr.is_some(),
            kept.blocked_ocr == dropped.blocked_ocr,
        ) || differs(
            kept.handoff_decision.is_some(),
            dropped.handoff_decision.is_some(),
            kept.handoff_decision == dropped.handoff_decision,
        ) || differs(
            kept.batch_id.is_some(),
            dropped.batch_id.is_some(),
            kept.batch_id == dropped.batch_id,
        ) || differs(
            kept.sr_id.is_some(),
            dropped.sr_id.is_some(),
            kept.sr_id == dropped.sr_id,
        ) || differs(
            kept.declined_filing.is_some(),
            dropped.declined_filing.is_some(),
            kept.declined_filing == dropped.declined_filing,
        ) {
            note_conflict(
                &mut conflict,
                "duplicate queue entries carry newer-version state the kept entry lacks",
            );
        }
    }
    // The filed evidence proves only its own version: a
    // pending filing beside an older version's filed record
    // is the healthy second cycle (the evidence survives
    // refresh for decline matching), never a conflict. An
    // `sr_id` standing beside a pending filing is same-cycle
    // by construction — refresh clears it.
    let filed_proves_this_version = kept.filed_filing.as_ref().is_some_and(|filed| {
        compare_evr(&filed.upstream_version, &kept.upstream_version) == Ordering::Equal
    });
    if kept.pending_filing.is_some() && (kept.sr_id.is_some() || filed_proves_this_version) {
        // A filed SR beside a pending filing is the shape
        // `mark_filed` never leaves: one half filed while the
        // other still waits to file the same work.
        note_conflict(
            &mut conflict,
            "duplicate queue entries carry a pending filing beside a filed submit request",
        );
    }
    // A stale row's escalation was for its version —
    // refresh clears it for the new one — so it parks only
    // a same-version kept row.
    if same_version {
        if kept.escalation_reason.is_none() && dropped.escalation_reason.is_some() {
            kept.escalation_reason = dropped.escalation_reason.clone();
            kept.escalated_at = dropped.escalated_at.clone();
            if kept.handoff.is_none() {
                kept.handoff = dropped.handoff.clone();
            }
        }
        if kept.escalation_notified.is_none() {
            kept.escalation_notified = dropped.escalation_notified.clone();
        }
        if kept.escalation_pending.is_none() {
            kept.escalation_pending = dropped.escalation_pending.clone();
        }
    }
    if kept.embargoed {
        kept.pending_filing = None;
        // Work started before the embargo landed on either
        // duplicate is flagged for triage, mirroring the
        // refresh embargo hold: an in-progress row must not
        // keep running beside the hold just because the
        // embargo arrived by compaction. A standing
        // escalation reason (a conflict above, or one
        // carried from the dropped row) is the sharper
        // question and stands.
        if kept.status == "in_progress" && conflict.is_none() {
            if kept.escalation_reason.is_none() {
                kept.escalation_reason = Some(EMBARGO_HOLD_REASON.to_string());
                kept.escalated_at = Some(now_iso());
            }
            // The claim and testing mark stand, like the
            // refresh hold: disclosure releases this park
            // automatically, it is not a triage decision.
            kept.status = "escalated".to_string();
        }
    }
    if let Some(reason) = &conflict {
        // A conflict reason joins a standing escalation
        // reason instead of hiding behind it: the operator
        // triaging the row needs both questions. A done row
        // escalates too — fields and status move together,
        // never a reason written onto a done row.
        match &mut kept.escalation_reason {
            None => {
                kept.escalation_reason = Some(reason.clone());
                kept.escalated_at = Some(now_iso());
            }
            Some(existing) => join_escalation_reason(existing, reason),
        }
        kept.pending_filing = None;
    }
    if (conflict.is_some() || (same_version && dropped.escalation_reason.is_some()))
        && kept.escalation_reason.is_some()
    {
        kept.status = "escalated".to_string();
        // An escalated entry keeps no pending filing, like
        // every escalation: the human owns the triage. It
        // also holds no claim: a standing lock reads as
        // work in flight whatever the phase, so the claim
        // and testing mark release like the refresh
        // escalation. Unresolved spawn and intent evidence
        // stands — only the intent duplicating the spawn
        // clears.
        kept.pending_filing = None;
        kept.lock = None;
        kept.testing = false;
        kept.clear_dispatch_intent_duplicate_of_spawn();
    }
}

/// Phase progression for one cancellation identity: a later
/// phase is the newer fact about the same run, whatever the
/// stored timestamps say (a kill-progress stamp can touch a
/// cancelling copy after the settled copy was written).
pub(crate) fn cancel_phase_rank(phase: CancelPhase) -> u8 {
    match phase {
        CancelPhase::Requested => 0,
        CancelPhase::Uncertain => 1,
        CancelPhase::NeedsReview => 2,
        CancelPhase::Escalated
        | CancelPhase::Completed
        | CancelPhase::Failed
        | CancelPhase::Cancelled => 3,
        CancelPhase::Retried => 4,
    }
}

pub(crate) fn cancelling_phase(phase: CancelPhase) -> bool {
    matches!(
        phase,
        CancelPhase::Requested | CancelPhase::Uncertain | CancelPhase::NeedsReview
    )
}

pub(crate) fn kill_progress_rank(progress: KillProgress) -> u8 {
    match progress {
        KillProgress::Unsent => 0,
        KillProgress::Attempting => 1,
        KillProgress::Accepted => 2,
        KillProgress::ForceAttempting => 3,
        KillProgress::ForceAccepted => 4,
    }
}

/// A cancelling run that does not take the cancellation
/// slot stands as a dispatch-intent orphan: the guard stops
/// and resolves it like any distinct orphan, so losing the
/// slot never loses the run. The backend is unrecorded
/// here, so resolution checks both container and handover.
pub(crate) fn park_cancelling_orphan(kept: &mut QueueEntry, cancellation: &Cancellation) {
    if cancelling_phase(cancellation.phase)
        && kept
            .spawn_record
            .as_ref()
            .is_none_or(|spawn| spawn.run_id != cancellation.run_id)
    {
        kept.add_dispatch_intent(DispatchIntent::new(
            &cancellation.run_id,
            &cancellation.requested_at.to_string(),
        ));
    }
}

/// Advance the generation past a parked orphan run so a
/// later run never reuses it — but never past a standing
/// spawn: the spawn's epoch is what cancellation
/// collection, retry and the settlement charge key compare
/// against, and moving it strands a later cancellation
/// naming the standing spawn (it parks beside its own run
/// and collection refuses the generation mismatch). The
/// parked run stands by run id, which is never reused, so
/// a later spawn reusing the parked generation still
/// parks it by run mismatch, never matches it.
pub(crate) fn advance_generation_past_parked(kept: &mut QueueEntry, generation: u64) {
    if kept.spawn_record.is_none() {
        kept.run_generation = kept.run_generation.max(generation);
    }
}

/// Align the cancellation slot's generation with the entry
/// generation every comparison reads: a slot naming the
/// standing spawn carries the newer of the two epochs (the
/// cancellation was created against that spawn), and a
/// settled slot beside the spawn rebinds to the standing
/// epoch so retry stays reachable once the spawn clears.
/// Without the alignment a compaction that parked a newer
/// orphan leaves the slot generation-mismatched and
/// collection/retry refuse it forever.
pub(crate) fn align_cancellation_generation(kept: &mut QueueEntry) {
    let Some(cancellation) = &mut kept.cancellation else {
        return;
    };
    if kept
        .spawn_record
        .as_ref()
        .is_none_or(|spawn| spawn.run_id == cancellation.run_id)
    {
        kept.run_generation = kept.run_generation.max(cancellation.generation);
    }
    cancellation.generation = kept.run_generation;
}

/// A cancelling slot naming a run beside the standing
/// spawn is uncollectable: `cancelling()` blocks the entry
/// everywhere while collection requires the slot to name
/// the spawn, so the run parks as an orphan the guard can
/// resolve and the slot clears.
pub(crate) fn park_mismatched_cancelling_slot(kept: &mut QueueEntry) {
    let Some(cancellation) = kept.cancellation.clone() else {
        return;
    };
    if cancelling_phase(cancellation.phase)
        && kept
            .spawn_record
            .as_ref()
            .is_some_and(|spawn| spawn.run_id != cancellation.run_id)
    {
        park_cancelling_orphan(kept, &cancellation);
        advance_generation_past_parked(kept, cancellation.generation);
        kept.cancellation = None;
    }
}

/// Merge the dropped duplicate's cancellation into the kept
/// entry by identity and recency, never by duplicate order:
/// the same run/generation keeps its most advanced phase
/// (an older cancelling half never overwrites a settled or
/// retried one); a cancellation from an older generation
/// than the kept entry's current run never resurrects onto
/// it; and between distinct runs the slot goes to the run
/// matching the standing spawn, then the newer generation,
/// while a losing cancelling run stands as an orphan. A
/// cancelling winner that does not match the standing
/// spawn never takes the slot either — it parks as an
/// orphan beside the loser and the slot keeps a settled
/// record or stays empty. A cancellation naming the
/// standing spawn always takes the slot, whatever its
/// generation: parking it beside its own spawn loses it.
/// Parked orphans never move a standing spawn's epoch.
pub(crate) fn merge_compaction_cancellation(kept: &mut QueueEntry, dropped: Option<Cancellation>) {
    let Some(dropped) = dropped else {
        park_mismatched_cancelling_slot(kept);
        align_cancellation_generation(kept);
        return;
    };
    let Some(standing) = kept.cancellation.clone() else {
        let spawn_run = kept
            .spawn_record
            .as_ref()
            .map(|spawn| spawn.run_id.as_str());
        let matches_spawn = spawn_run == Some(dropped.run_id.as_str());
        if !matches_spawn
            && (dropped.generation < kept.run_generation
                || spawn_run.is_some_and(|run| run != dropped.run_id))
        {
            // Superseded by the kept entry's newer run, or
            // naming a run beside the standing spawn: the
            // slot stays empty (a mismatched slot blocks
            // collection with no path to reconcile it) and a
            // still-cancelling run parks as an orphan.
            park_cancelling_orphan(kept, &dropped);
            advance_generation_past_parked(kept, dropped.generation);
            return;
        }
        kept.cancellation = Some(dropped);
        align_cancellation_generation(kept);
        return;
    };
    if standing.run_id == dropped.run_id && standing.generation == dropped.generation {
        // One identity, two copies: the advanced phase wins,
        // then the newer write, and kill progress never
        // regresses.
        let standing_key = (
            cancel_phase_rank(standing.phase),
            standing.updated_at,
            kill_progress_rank(standing.kill),
        );
        let dropped_key = (
            cancel_phase_rank(dropped.phase),
            dropped.updated_at,
            kill_progress_rank(dropped.kill),
        );
        let (mut winner, loser) = if dropped_key > standing_key {
            (dropped, standing)
        } else {
            (standing, dropped)
        };
        if kill_progress_rank(loser.kill) > kill_progress_rank(winner.kill) {
            winner.kill = loser.kill;
        }
        kept.cancellation = Some(winner);
        park_mismatched_cancelling_slot(kept);
        align_cancellation_generation(kept);
        return;
    }
    // Distinct runs: the slot belongs to the run the standing
    // spawn names (the collectable one), then the newer
    // generation, then a still-cancelling run over a settled
    // one, then the newer write.
    let spawn_run = kept.spawn_record.as_ref().map(|spawn| spawn.run_id.clone());
    let score = |cancellation: &Cancellation| {
        (
            spawn_run.as_deref() == Some(cancellation.run_id.as_str()),
            cancellation.generation,
            cancelling_phase(cancellation.phase),
            cancellation.updated_at,
        )
    };
    let (winner, loser) = if score(&dropped) > score(&standing) {
        (dropped, standing)
    } else {
        (standing, dropped)
    };
    park_cancelling_orphan(kept, &loser);
    if spawn_run.as_deref().is_some_and(|run| run != winner.run_id) {
        // The winner names a run beside the standing spawn
        // (neither duplicate matched it, or the matched run
        // would have won): a cancelling winner parks as an
        // orphan like the loser instead of taking a slot
        // collection can never reconcile. The slot keeps
        // whichever record is settled, or stays empty when
        // both are still cancelling.
        park_cancelling_orphan(kept, &winner);
        advance_generation_past_parked(kept, winner.generation.max(loser.generation));
        kept.cancellation = if cancelling_phase(winner.phase) {
            (!cancelling_phase(loser.phase)).then_some(loser)
        } else {
            Some(winner)
        };
        align_cancellation_generation(kept);
        return;
    }
    kept.cancellation = Some(winner);
    align_cancellation_generation(kept);
}

/// Merge every action intent the two duplicates carry —
/// entry and lock on both sides — into the kept entry's
/// record. Each distinct write names itself once: dedup is
/// by exact component, never substring (a shorter intent
/// that happens to be a substring of a standing one is a
/// distinct write), and the foreign-duplicate marker stays
/// the suffix the reconcile escalation reads, whichever
/// component carried it.
pub(crate) fn merge_compaction_action_intents(kept: &mut QueueEntry, dropped: &QueueEntry) {
    let sources = [
        kept.action_intent.take(),
        kept.lock
            .as_mut()
            .and_then(|lock| lock.action_intent.take()),
        dropped.action_intent.clone(),
        dropped
            .lock
            .as_ref()
            .and_then(|lock| lock.action_intent.clone()),
    ];
    kept.action_intent = merge_action_intent_components(sources);
}

/// The one action-intent merge: exact-component dedup and
/// marker-suffix preservation over every source record, so
/// compaction and the load migration name the same writes
/// the same way.
pub(crate) fn merge_action_intent_components(
    sources: impl IntoIterator<Item = Option<String>>,
) -> Option<String> {
    let mut components: Vec<String> = Vec::new();
    let mut marked = false;
    for source in sources.into_iter().flatten() {
        for component in source.split("; also unreconciled: ") {
            let component = match component.strip_suffix(FOREIGN_DUPLICATE_INTENT_MARKER) {
                Some(stripped) => {
                    marked = true;
                    stripped
                }
                None => component,
            };
            if !component.is_empty() && !components.iter().any(|named| named == component) {
                components.push(component.to_string());
            }
        }
    }
    if components.is_empty() {
        return None;
    }
    let mut intent = components.join("; also unreconciled: ");
    if marked {
        intent.push_str(FOREIGN_DUPLICATE_INTENT_MARKER);
    }
    Some(intent)
}

/// One dispatcher decision: the outcome
/// for a package in a dispatch run, with the landed submit-request
/// id when the decision was `filed`. The ledger is the record of
/// what the dispatcher decided — and what landed where — so a later
/// run (or a human) can tell a filed SR from a skipped package
/// without re-reading the forge. Capped at
/// `DECISION_LEDGER_CAP` entries: the ledger is a record, not an
/// archive — the oldest entries drop first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub package: String,
    pub decision: String,
    pub landed_id: Option<String>,
    pub at: String,
    /// The instance the decision's work belongs to: request
    /// ids are per-instance, so the daily-cap count keys on
    /// (instance, id). Empty on ledger rows written before
    /// the field existed.
    #[serde(default)]
    pub instance: String,
}

/// The decision ledger cap: the newest entries are kept.
pub const DECISION_LEDGER_CAP: usize = 1000;

/// The queue store file: the updater entries plus the review
/// records, in one file, under one lock, saved atomically together.
/// A legacy bare-array file (updater entries only, from before the
/// review records moved in) still loads, as entries with no reviews.
/// When a hygiene entry first qualified and the reason it was
/// notified with. The grace period runs from `first_seen`; the
/// notified reason is the evidence the grace was granted for —
/// partition re-qualifies the entry (fresh notice, fresh grace)
/// when the current evidence differs from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneFirstSeen {
    /// When the entry first qualified (unix seconds).
    pub first_seen: u64,
    /// The reason the entry was notified with.
    #[serde(default)]
    pub notified_reason: String,
    /// True when the entry is notified but never enforced:
    /// an obsolete repository with an ambiguous target path
    /// (see `partition_qualified`). It stands held however
    /// old it gets — age alone never makes it due. Records
    /// written before the flag load with it unset; the
    /// published state also derives it from the notified
    /// evidence for those.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_never_enforce: bool,
}

/// Qualified hygiene entries whose notification was not
/// recorded at the last completed sweep, by cause: they
/// never entered grace, so they stand outside the
/// first-seen findings — published beside them, or an
/// empty findings list would read clean over entries still
/// qualifying unrecorded. Replaced whole by each completed
/// sweep; a failed sweep leaves the last completed sweep's
/// counts standing, like the findings it froze.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HygieneUnrecorded {
    /// The notifier was disabled (no webhook configured).
    #[serde(default)]
    pub notifier_disabled: usize,
    /// Notify trust is human, so the notice was suppressed.
    #[serde(default)]
    pub notify_suppressed: usize,
    /// The notice was a duplicate of one already recorded.
    #[serde(default)]
    pub duplicate: usize,
}

impl HygieneUnrecorded {
    /// Every qualified-but-unrecorded entry, all causes.
    pub fn total(self) -> usize {
        self.notifier_disabled
            .saturating_add(self.notify_suppressed)
            .saturating_add(self.duplicate)
    }

    /// True when the last completed sweep recorded every
    /// qualified entry's notification.
    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

/// A stored first-seen value: the current object form, or a bare
/// unix time from files written before the reason was stored.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum HygieneFirstSeenValue {
    Current(HygieneFirstSeen),
    Legacy(u64),
}

/// Load the first-seen map, accepting bare unix times from older
/// store files as records with no notified reason: an empty reason
/// never matches current evidence, so the entry re-qualifies once
/// with a fresh notice and grace period instead of enforcing on
/// evidence nobody pinned.
pub(crate) fn deserialize_hygiene_first_seen<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, HygieneFirstSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, HygieneFirstSeenValue>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(key, value)| {
            (
                key,
                match value {
                    HygieneFirstSeenValue::Current(record) => record,
                    HygieneFirstSeenValue::Legacy(first_seen) => HygieneFirstSeen {
                        first_seen,
                        notified_reason: String::new(),
                        held_never_enforce: false,
                    },
                },
            )
        })
        .collect())
}

/// A declared LLM-backend outage (the outage guard): the backend was
/// seen failing across distinct packages, so LLM dispatch is
/// paused until a probe run completes cleanly.
/// Persisted in the queue store, so the pause and the single
/// outage notification survive a daemon restart: a re-declaration
/// (and a second notification) needs a new detection after a clear,
/// not a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmBackendOutage {
    /// When the outage was declared (epoch seconds, like `updated_at`).
    pub declared_at: String,
    /// How many distinct packages the detector saw when it
    /// declared the outage.
    #[serde(alias = "fingerprints")]
    pub packages: usize,
}

/// The cleanup failure backoff as one validated value: a
/// cleared backoff has no retry deadline and a zero failure
/// count, a failed sweep has a deadline and a positive
/// count. The pair cannot diverge — snapshot, update and
/// rollback all carry this value, never the two fields
/// separately. The store file keeps the two wire fields;
/// loading repairs an inconsistent pair through
/// `from_persisted` instead of adopting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupBackoff {
    pub(crate) retry_after_unix: Option<u64>,
    pub(crate) failure_count: u32,
}

impl CleanupBackoff {
    /// No failure is backing off: a successful sweep (or a
    /// fresh store) clears the deadline and the count
    /// together.
    pub const fn cleared() -> Self {
        CleanupBackoff {
            retry_after_unix: None,
            failure_count: 0,
        }
    }

    /// A failed sweep backing off until `retry_after_unix`:
    /// the count is positive by construction.
    pub fn failed(retry_after_unix: u64, failure_count: std::num::NonZeroU32) -> Self {
        CleanupBackoff {
            retry_after_unix: Some(retry_after_unix),
            failure_count: failure_count.get(),
        }
    }

    /// The backoff a persisted wire pair names. A consistent
    /// pair reads as itself; an inconsistent pair (hand edit,
    /// corruption) is repaired, never adopted: a deadline
    /// with a zero count keeps its wait at the minimum
    /// positive count, and a count with no deadline names no
    /// wait to preserve, so it clears.
    pub(crate) fn from_persisted(retry_after_unix: Option<u64>, failure_count: u32) -> Self {
        match (retry_after_unix, failure_count) {
            (Some(retry_after), 0) => {
                CleanupBackoff::failed(retry_after, std::num::NonZeroU32::MIN)
            }
            (Some(retry_after), count) => CleanupBackoff::failed(
                retry_after,
                std::num::NonZeroU32::new(count).unwrap_or(std::num::NonZeroU32::MIN),
            ),
            (None, _) => CleanupBackoff::cleared(),
        }
    }

    /// When a failed cleanup sweep may retry (unix
    /// seconds), or None when no failure is backing off.
    pub fn retry_after(self) -> Option<u64> {
        self.retry_after_unix
    }

    /// Consecutive failed cleanup sweeps: the backoff
    /// growth input, zero exactly when cleared.
    pub fn failure_count(self) -> u32 {
        self.failure_count
    }

    /// The backoff after one more failed sweep: the count
    /// grows by one (saturating) and `retry_after` computes
    /// the deadline for that new count, so the deadline and
    /// the count it was computed from cannot diverge.
    pub fn next_failure(self, retry_after: impl FnOnce(std::num::NonZeroU32) -> u64) -> Self {
        let count = std::num::NonZeroU32::new(self.failure_count.saturating_add(1).max(1))
            .unwrap_or(std::num::NonZeroU32::MIN);
        CleanupBackoff::failed(retry_after(count), count)
    }
}

/// The queue store schema version this build writes and the
/// newest it reads. A store stamped with a newer version was
/// written by a newer build and may carry state this build
/// would silently drop on save, so loading it is refused. A
/// store with no version field predates the stamp and loads as
/// the legacy shape, as does the bare entry array.
pub(crate) const STORE_SCHEMA_VERSION: u32 = 1;

/// The top-level fields this build understands in the store
/// object: exactly `QueueStoreFile`'s fields. A store carrying
/// any other top-level field holds state this build would drop
/// on save, so it is refused (see `store_refusal`).
pub(crate) const STORE_FIELDS: &[&str] = &[
    "schema_version",
    "entries",
    "reviews",
    "batches",
    "pool_stamps",
    "cleanup_last_run_unix",
    "cleanup_retry_after_unix",
    "cleanup_failure_count",
    "reviewer_discovery",
    "unknown_items",
    "submission_baseline",
    "decisions",
    "scan_cursor",
    "incoming_poll",
    "pending_collection",
    "pending_dispatch",
    "retire_charge",
    "pending_marks",
    "pending_receipts",
    "cleanup_hygiene_first_seen",
    "cleanup_hygiene_unrecorded",
    "llm_backend_outage",
    "llm_outage_packages",
    "last_cycle_dispatch",
    "pending_target_cleanups",
    "update_checks",
    "outcomes",
];

/// Render a store-controlled value for a refusal message:
/// controls stripped and length bounded. The message is
/// logged and shown to the operator, so a crafted store must
/// not forge a log line or flood it through its field name
/// or version value.
pub(crate) fn bounded_store_value(text: &str) -> String {
    strip_newlines(text).chars().take(128).collect()
}

/// The schema version as named in a refusal: a scalar as
/// itself (a string bounded like a field name), a compound
/// value by its kind only — its contents are never rendered.
pub(crate) fn store_version_label(version: &serde_json::Value) -> String {
    match version {
        serde_json::Value::String(text) => format!("\"{}\"", bounded_store_value(text)),
        serde_json::Value::Array(_) => "<array>".to_string(),
        serde_json::Value::Object(_) => "<object>".to_string(),
        other => other.to_string(),
    }
}

/// Why a store object must be refused outright, if it must: a
/// schema version this build does not read, or an unknown
/// top-level field. Checked on the parsed JSON value before the
/// typed load, so the refusal is one decision shared by the
/// load and by the save-time disk merge — the merge heals over
/// unparsable bytes, but must never heal over a store written
/// by a newer build. A legacy bare array, an unversioned
/// object, and unparsable bytes carry no refusal here; the
/// typed load reports those shapes itself.
pub(crate) fn store_refusal(text: &str, path: &str) -> Option<QueueError> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let object = value.as_object()?;
    if let Some(version) = object.get("schema_version")
        && version.as_u64() != Some(u64::from(STORE_SCHEMA_VERSION))
    {
        return Some(QueueError(format!(
            "unsupported queue store schema_version {} in {path}: this build reads schema_version {STORE_SCHEMA_VERSION} and legacy unversioned stores, refusing to load state it may not understand",
            store_version_label(version)
        )));
    }
    object.keys().find(|key| !STORE_FIELDS.contains(&key.as_str())).map(|key| {
        QueueError(format!(
            "unknown top-level field `{}` in queue store {path}: refusing to load state this build does not understand",
            bounded_store_value(key)
        ))
    })
}

// Load owned rows, but borrow them when writing the same wire format.
// Unknown top-level fields are refused, like a future schema
// version: state this build does not understand must fail the
// load loudly instead of being dropped by the next save.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueueStoreFile<Entries = Vec<QueueEntry>, Reviews = Vec<ReviewRecord>> {
    /// The store schema version (see `STORE_SCHEMA_VERSION`):
    /// absent in stores written before the stamp existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) schema_version: Option<u32>,
    #[serde(default)]
    pub(crate) entries: Entries,
    #[serde(default)]
    pub(crate) reviews: Reviews,
    /// The batched coordinated-release records (see
    /// `crate::batch`). Queue files without a `batches` field
    /// load with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) batches: Vec<BatchRecord>,
    /// The pool-stamp records (see `PoolStamp`): one per pool key.
    /// Queue files without a `pool_stamps` field load with none.
    #[serde(default)]
    pub(crate) pool_stamps: Vec<PoolStamp>,
    /// The last cleanup run time (unix seconds, see
    /// `Queue::cleanup_last_run`): the timer trigger reads it, and
    /// the store persists it, so a daemon restart does not re-run
    /// a sweep on the first cycle. Queue files without the field
    /// load with none (no sweep has run).
    #[serde(default)]
    pub(crate) cleanup_last_run_unix: Option<u64>,
    /// When a failed cleanup sweep may retry (unix seconds,
    /// see `Queue::cleanup_retry_after`): the failure backoff
    /// the timer/threshold triggers read, persisted so a
    /// restart does not re-run a failing full sweep on the
    /// first cycle. Queue files without the field load with
    /// none (no failure is backing off).
    #[serde(default)]
    pub(crate) cleanup_retry_after_unix: Option<u64>,
    /// Consecutive failed cleanup sweeps, for the backoff
    /// growth. Queue files without the field load with zero.
    #[serde(default)]
    pub(crate) cleanup_failure_count: u32,
    /// The latest reviewer-discovery run. Queue files
    /// without the field load with none (no run has recorded yet).
    #[serde(default)]
    pub(crate) reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The durable unknown-items list (see `UnknownItemRecord`).
    /// Queue files without the field load with none.
    #[serde(default)]
    pub(crate) unknown_items: Vec<UnknownItemRecord>,
    /// The submission baseline for the delta watch.
    /// Queue files without the field load with none (no run has
    /// established it yet).
    #[serde(default)]
    pub(crate) submission_baseline: Option<SubmissionBaseline>,
    /// The decision ledger: one record per dispatcher
    /// decision. Queue files without the field load with none.
    #[serde(default)]
    pub(crate) decisions: Vec<DecisionRecord>,
    /// The dispatch scan cursor: the package the last
    /// scan stopped at, or None before the first scan. Queue files
    /// without the field load with none (scan from the start).
    #[serde(default)]
    pub(crate) scan_cursor: Option<String>,
    /// The OBS incoming poll's escalations and dedupe
    /// watermark (see `IncomingPollState`). Queue files
    /// without the field load with none (the poll has never
    /// recorded), and an empty state writes no field.
    #[serde(default, skip_serializing_if = "IncomingPollState::is_empty")]
    pub(crate) incoming_poll: IncomingPollState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_collection: Option<PendingCollection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_dispatch: Option<crate::observer::PendingDispatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retire_charge: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_marks: Vec<PendingMark>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_receipts: Vec<PendingReceipt>,
    /// When each hygiene entry first qualified and what it was
    /// notified with (see `Queue::hygiene_first_seen`): the key is
    /// `pkg:<project>/<package>` or
    /// `repo:<project>/<repository>`. Queue files without the field
    /// load with none (no entry has qualified). Files written
    /// before the reason was stored carry bare unix times; those
    /// load with an empty notified reason, so the entry
    /// re-qualifies once with a fresh notice and grace period
    /// instead of enforcing on evidence nobody pinned.
    #[serde(default, deserialize_with = "deserialize_hygiene_first_seen")]
    pub(crate) cleanup_hygiene_first_seen: BTreeMap<String, HygieneFirstSeen>,
    /// Qualified entries whose notification the last
    /// completed sweep could not record, by cause (see
    /// `HygieneUnrecorded`). Queue files without the field
    /// load with none recorded unrecorded; an empty count
    /// writes no field.
    #[serde(default, skip_serializing_if = "HygieneUnrecorded::is_empty")]
    pub(crate) cleanup_hygiene_unrecorded: HygieneUnrecorded,
    /// The declared LLM-backend outage, if one is in force (see
    /// `Queue::declare_llm_outage`). Queue files without the field
    /// load with none (no outage declared).
    #[serde(default)]
    pub(crate) llm_backend_outage: Option<LlmBackendOutage>,
    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear (see
    /// `Queue::note_llm_outage_package`): the detector accumulates
    /// them across runs, so a batch smaller than the threshold
    /// still trips the guard. Queue files without the field load
    /// with none.
    #[serde(default)]
    pub(crate) llm_outage_packages: std::collections::HashSet<String>,
    /// The last pipeline pass's per-forge dispatch counts. Queue files
    /// without the field load with none (no
    /// pass has recorded yet).
    #[serde(default)]
    pub(crate) last_cycle_dispatch: Option<LastCycleDispatch>,
    /// The deferred run-worktree cleanups (see
    /// `PendingTargetCleanup`): runs whose cache deletion could
    /// not finish when the spawn was cleared. Queue files
    /// without the field load with none.
    #[serde(default)]
    pub(crate) pending_target_cleanups: Vec<PendingTargetCleanup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) update_checks: Vec<Check>,
    #[serde(default)]
    pub(crate) outcomes: crate::outcomes::Outcomes,
}

/// The last pipeline pass's per-forge dispatch counts: what the cycle
/// log printed and the status view shows.
/// Persisted with the store (see `QueueStoreFile`), so a separate
/// `freshcrab status` invocation reads the last
/// counts-changing pass's counts. None before the first
/// pipeline pass has recorded. The
/// time is the last pass that changed the counts: a pass with
/// identical counts leaves the stored time alone (see
/// `Queue::record_last_cycle_dispatch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCycleDispatch {
    /// When the counts-changing pass ran, as epoch seconds:
    /// `Queue::record_last_cycle_dispatch` takes the instant and
    /// formats it — one spelling, in the record method.
    pub at: String,
    /// Per-forge dispatched/skipped counts, keyed
    /// `"{forge}/{instance}"` (see
    /// `crate::dispatcher::ForgeDispatchCounts`).
    pub by_forge: std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
    /// Entries stopped by the daily SR cap in that pass: the sum
    /// of the per-forge `cap_stopped` counts above, so the status
    /// view can mark cap exhaustion without summing the map.
    /// Queue files without the field load with zero (no pass
    /// recorded a cap stop yet).
    #[serde(default)]
    pub cap_stopped: usize,
}

// Failed writes leave the merge in memory without advancing the load snapshot.
#[derive(Clone)]
pub(crate) enum EntryMergeBaseline {
    StaleRequeue(Option<String>),
    Adopted {
        prior: Box<QueueEntry>,
        reclaimed_spawn: bool,
    },
}

impl EntryMergeBaseline {
    pub(crate) fn assignment_unchanged(&self, entry: &QueueEntry) -> bool {
        match self {
            Self::Adopted { prior, .. } => {
                entry.lock.as_ref().map(ItemLock::assignment)
                    == prior.lock.as_ref().map(ItemLock::assignment)
                    && entry.status == prior.status
                    && entry.pending_filing == prior.pending_filing
                    && entry.action_intent == prior.action_intent
                    && entry.dispatch_intent == prior.dispatch_intent
                    && entry.dispatch_orphans == prior.dispatch_orphans
                    && entry.spawn_record == prior.spawn_record
            }
            Self::StaleRequeue(_) => {
                entry.lock.is_none()
                    && entry.status == "pending"
                    && entry.pending_filing.is_none()
                    && entry.action_intent.is_none()
                    && entry.dispatch_intent.is_none()
                    && entry.dispatch_orphans.is_empty()
                    && entry.spawn_record.is_none()
            }
        }
    }
}

/// What a handoff decision recorded on, named by the
/// recorder that chose the target. Callers report this
/// outcome; re-reading post-state mislabels a decide when an
/// earlier recorded decision also satisfies the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffDecisionOutcome {
    /// An escalated entry unparked to pending.
    Unparked,
    /// A testing-review approve on a held filing.
    TestingReviewApproved,
    /// A testing-review approve on a held forward.
    ForwardApproved,
    /// Any other recorded decision (decline, waiver, feedback).
    Recorded,
}

impl HandoffDecisionOutcome {
    /// The outcome label the API and CLI report.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unparked => "unparked",
            Self::TestingReviewApproved => "testing-review-approved",
            Self::ForwardApproved => "forward-approved",
            Self::Recorded => "recorded",
        }
    }
}

/// The queue, backed by a JSON state file: updater entries,
/// review records and pool-stamp records in one file, one lock,
/// one generation, so a run never reads state from different
/// generations. Writers serialize on an exclusive flock beside
/// the queue, held from `open` to drop; flock releases on process
/// exit, so no stale lock survives a crash. The heartbeat CLI is
/// the exception: it loads read-only and saves optimistically
/// (`save_if_unmodified`), reloading and re-applying when the file
/// changed. The lock is not queued: a second writer retries
/// briefly, then errors instead of hanging; a failed open skips
/// the run. Same process must drop its `Queue` before reopening
/// the path.
pub struct Queue {
    /// Progress hook the daemon installs; public only so the
    /// freshcrab-ui integration tests can clear it.
    #[doc(hidden)]
    pub on_progress: Option<ProgressHook>,
    // Runtime only: the current config must still identify the daemon's bound OBS client.
    pub(crate) check_instance: Option<String>,
    /// The coverage the current pipeline run stage-published at
    /// its discovery boundary, retained so a later stage
    /// failure reports that sweep instead of replacing it with
    /// a failed-sweep banner. Cleared when a pipeline run
    /// starts; runtime only, never persisted.
    pub(crate) stage_coverage: Option<crate::api_dto::CoverageHealthDto>,
    pub(crate) check_wake: Option<std::sync::mpsc::SyncSender<()>>,
    pub(crate) update_checks: Vec<Check>,
    pub(crate) path: String,
    /// True when this store is the dry-run shadow fork. Inferred
    /// from the `.dry-run` suffix at construction so a directly
    /// opened shadow can never be saved live by mistake.
    pub(crate) shadow: bool,
    pub(crate) staged_comparison: Option<crate::filing_diff::Record>,
    // Queue snapshots advance even when their display sidecar could not be written.
    pub(crate) comparisons_dirty: bool,
    /// The target file's mtime as loaded: the optimistic-concurrency stamp for
    /// the heartbeat's guarded save (`save_if_unmodified`). `None` when the
    /// file did not exist at load. Kept in step by `load` and by a successful
    /// guarded save, so it always names the file content this store matches.
    pub(crate) loaded_mtime: Option<std::time::SystemTime>,
    /// The hash of the target file's bytes as loaded: the second
    /// optimistic-concurrency stamp for the guarded save. The mtime alone
    /// cannot tell a concurrent save apart (two back-to-back writes can share
    /// one tick), so the hash is what catches a same-tick change. `None` when
    /// the file did not exist at load. Kept in step with `loaded_mtime`.
    pub(crate) loaded_hash: Option<u64>,
    pub(crate) run_sync_pending: bool,
    /// The entries as loaded (or as last successfully saved): the
    /// "did the daemon touch this field?" oracle for the disk merge
    /// in `save` (see `merge_disk_changes`). Keyed by the entry
    /// identity (package, instance). Populated by `load`
    /// and refreshed after a successful save; never touched by a
    /// failed save or a `Changed` guarded save.
    pub(crate) loaded_entries: std::collections::HashMap<(Target, String, String), QueueEntry>,
    // Both merge and reclaim can lose a run record provisionally —
    // a spawn, or a dispatch-intent/orphan run beside it. Retire its
    // log receiver and stop its worker broker only when a successful
    // save or reload confirms the removal and no record still stands
    // for the run (see `worker_log::reconcile`). A run whose abandon
    // was unconfirmed stays in this set: no later capture names it,
    // so the next save or reload retries it from here.
    pub(crate) merged_away_runs: crate::worker_log::Parked,
    /// The review records as loaded (or as last successfully saved):
    /// the same oracle for review records, keyed by (instance,
    /// reference).
    pub(crate) loaded_reviews: std::collections::HashMap<(String, String), ReviewRecord>,
    /// The batch records as loaded (or as last successfully
    /// saved): the oracle for the disk merge's batch-decision
    /// adoption — a disk decision that differs from the
    /// snapshot is a CLI write to adopt; a disk copy equal to
    /// the snapshot is stale beside an in-memory decision.
    pub(crate) loaded_batches: std::collections::HashMap<String, BatchRecord>,
    /// The run ids of the pending target cleanups as loaded (or
    /// as last successfully saved): the oracle for the disk merge
    /// in `save` (see `merge_disk_changes`) — a disk cleanup
    /// whose run id is in neither memory nor this snapshot is a
    /// CLI addition and is adopted; one in the snapshot but not
    /// in memory was swept by this daemon since the load, so the
    /// disk copy carrying it is stale and must not resurrect it.
    pub(crate) loaded_pending_cleanups: std::collections::HashSet<String>,
    /// The update checks as loaded (or as last successfully
    /// saved): the oracle for the check merge in
    /// `merge_loaded_state` — a check in this snapshot but not
    /// on disk was pruned by a coordinated writer and must not
    /// resurrect past the admission cap; one on disk but not in
    /// memory was removed by this daemon since the load and
    /// stays removed unless the disk copy completed meanwhile.
    pub(crate) loaded_update_checks: Vec<Check>,
    /// Entries whose assignment lock this process took since the
    /// load, keyed by (package, instance): a lock the live daemon
    /// took wins a merge even when the snapshot — refreshed by our
    /// own save — already carries it, while a lock merely loaded
    /// adopts a CLI takeover or clear. In-memory only, never
    /// persisted; cleared on load, and pruned on snapshot refresh
    /// to entries that still hold a lock.
    pub(crate) entry_locks_taken: std::collections::HashSet<(Target, String, String)>,
    pub(crate) merge_baselines:
        std::collections::HashMap<(Target, String, String), EntryMergeBaseline>,
    /// The same, for review records, keyed by (instance, reference).
    pub(crate) record_locks_taken: std::collections::HashSet<(String, String)>,
    pub(crate) entries: Vec<QueueEntry>,
    pub(crate) reviews: Vec<ReviewRecord>,
    /// The batched coordinated-release records beside the
    /// entries (see `crate::batch`). Persisted with the store
    /// (see `QueueStoreFile`).
    pub(crate) batches: Vec<BatchRecord>,
    /// Shape generations for the prepared indexes
    /// (`EntryIndex`, `ReviewIndex`, and the pipeline gate's
    /// review index): bumped whenever existing entries or
    /// records may have moved or been rekeyed — a load, a
    /// rollback, a disk merge adopting field changes, an
    /// entry refresh restamping its instance, or a mutable
    /// handout of a row or the whole record list. Appends
    /// never bump: an index prepared before an append indexes
    /// the tail on refresh, and the generation is what tells
    /// append-only growth from a shift, which a boundary key
    /// cannot (a duplicate boundary key masks a shift).
    /// In-memory only, never persisted.
    pub(crate) entries_shape: u64,
    pub(crate) reviews_shape: u64,
    pub(crate) pool_stamps: Vec<PoolStamp>,
    /// The last cleanup run time (unix seconds), or None when no
    /// sweep has run since the store was created. Persisted with
    /// the store (see `QueueStoreFile`).
    pub(crate) cleanup_last_run_unix: Option<u64>,
    /// The cleanup failure backoff as one validated value
    /// (see `CleanupBackoff`). Persisted with the store as
    /// the two wire fields (see `QueueStoreFile`).
    pub(crate) cleanup_backoff: CleanupBackoff,
    /// The latest reviewer-discovery run, or None
    /// before the first run. Persisted with the store (see
    /// `QueueStoreFile`).
    pub(crate) reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The durable unknown-items list. Persisted with the store
    /// (see `QueueStoreFile`).
    pub(crate) unknown_items: Vec<UnknownItemRecord>,
    /// The submission baseline for the delta watch,
    /// or None before the first run. Persisted with the store (see
    /// `QueueStoreFile`).
    pub(crate) submission_baseline: Option<SubmissionBaseline>,
    /// The decision ledger: one record per dispatcher
    /// decision. Persisted with the store (see `QueueStoreFile`).
    pub(crate) decisions: Vec<DecisionRecord>,
    /// The dispatch scan cursor: the package the last scan stopped
    /// at, or None before the first scan. Persisted with the store
    /// (see `QueueStoreFile`).
    pub(crate) scan_cursor: Option<String>,
    /// The OBS incoming poll's escalations and dedupe
    /// watermark (see `IncomingPollState`). Persisted with
    /// the store (see `QueueStoreFile`).
    pub(crate) incoming_poll: IncomingPollState,
    pub(crate) pending_collection: Option<PendingCollection>,
    pub(crate) pending_dispatch: Option<crate::observer::PendingDispatch>,
    pub(crate) retire_charge: Option<String>,
    pub(crate) pending_marks: Vec<PendingMark>,
    pub(crate) pending_receipts: Vec<PendingReceipt>,
    /// When each hygiene entry first qualified and what it was
    /// notified with, or absent when it never qualified or stopped
    /// qualifying. Persisted with the store (see `QueueStoreFile`).
    pub(crate) cleanup_hygiene_first_seen: BTreeMap<String, HygieneFirstSeen>,
    /// Qualified-but-unrecorded counts from the last
    /// completed sweep (see `HygieneUnrecorded`).
    /// Persisted with the store (see `QueueStoreFile`).
    pub(crate) cleanup_hygiene_unrecorded: HygieneUnrecorded,
    /// The declared LLM-backend outage, if one is in force.
    /// Persisted with the store (see `QueueStoreFile`).
    pub(crate) llm_backend_outage: Option<LlmBackendOutage>,
    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear. Persisted with the store (see
    /// `QueueStoreFile`).
    pub(crate) llm_outage_packages: std::collections::HashSet<String>,
    /// The last pipeline pass's per-forge dispatch counts, or None
    /// before the first pass has recorded.
    /// Persisted with the store (see `QueueStoreFile`).
    pub(crate) last_cycle_dispatch: Option<LastCycleDispatch>,
    /// The deferred run-worktree cleanups (see
    /// `PendingTargetCleanup`): runs whose cache deletion could
    /// not finish when the spawn was cleared — an unconfirmed
    /// handover, a failed deletion, or a failed data-dir
    /// resolution — waiting for the reclaim sweep. Persisted
    /// with the store (see `QueueStoreFile`).
    pub(crate) pending_target_cleanups: Vec<PendingTargetCleanup>,
    pub(crate) outcomes: crate::outcomes::Outcomes,
    /// Daily-SR-cap slots the dispatcher has reserved for handoffs
    /// this run. In-memory only, never persisted (see
    /// `QueueStoreFile`): a restart starts with none reserved, and
    /// the submitter releases each reservation as it decides the
    /// filing — a run's reservations never outlive the run.
    pub(crate) reserved_sr_slots: std::collections::HashMap<(Target, String, String), u32>,
    // Maintained-only membership is proven by the current poll, never by a stored row.
    pub(crate) retry_scope: std::collections::HashSet<String>,
    /// The lock file, held open for the Queue's lifetime. It is never
    /// read — it exists only to hold the flock — so the dead-code lint
    /// is silenced.
    #[allow(dead_code)]
    pub(crate) lock_file: Option<std::fs::File>,
    pub(crate) takeover_guard: Option<std::fs::File>,
    /// The notification sink for escalations. The store carries it
    /// so every view over the store (`ReviewQueue`) notifies from
    /// the same sink — and the same dedup set — without threading a
    /// notifier through every pipeline function. Disabled (no
    /// webhook URLs) until `set_notifier` attaches one; a store
    /// that never gets one never notifies.
    pub(crate) notifier: Notifier,
    /// The trust settings for this run, in-memory only:
    /// escalations prepare their audit recommendation
    /// under audit wherever they land, the incoming poll
    /// attaches audit evidence, and graduation does not
    /// release an audit updater hold. Defaults until the
    /// pipeline sets them from config.
    pub(crate) trust: crate::config::TrustSettings,
    /// The daemon-shared broker state, when this store
    /// runs inside the daemon cycle: `trust()` holds the
    /// snapshot above to its published trust restriction,
    /// so a mid-cycle trust flip binds every surface that
    /// reads trust through the store. `None` on one-shot
    /// runs, which judge by their loaded config alone.
    /// In-memory only, like `trust`.
    pub(crate) broker_state: Option<std::sync::Arc<crate::worker_broker::BrokerState>>,
}

/// What one stage boundary publishes beside the queue snapshot:
/// the poll attempt and the discovery coverage known at that
/// boundary, so a long cycle advances all three together
/// instead of leaving poll and coverage at the previous cycle
/// until the cycle-end publish. Either half is `None` at a
/// boundary that produced neither.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct StageProgress {
    pub poll: Option<crate::daemon::PollAttemptRecord>,
    pub coverage: Option<crate::api_dto::CoverageHealthDto>,
}

pub(crate) type ProgressHook = Box<dyn Fn(&Queue, &StageProgress) + Send + Sync>;

/// One unreadable wait cleared by `clear_unreadable_waits`.
pub struct ClearedWait {
    /// Where the wait lived: `queue entry`, or the review record's
    /// instance and reference (`<instance> obs:<id>` or
    /// `<instance> gitea:<owner>/<repo>#<number>`).
    pub location: String,
    /// Which wait field was cleared: `retry_after`,
    /// `cooldown_until`, or `submitter_retry_after`.
    pub field: &'static str,
}

/// What `clear_unreadable_waits` found and did for a package.
pub struct ClearWaitsOutcome {
    /// True when the store holds a queue entry or a review record
    /// for the package; false means the package is unknown and
    /// nothing was cleared.
    pub known: bool,
    /// One entry per unreadable wait cleared, in file order. In
    /// dry-run the clear lands in the shadow preview; a dry call
    /// on the live store lists the waits without clearing them.
    pub cleared: Vec<ClearedWait>,
}

/// Lock-acquisition retries in `Queue::open`: the exclusive lock
/// is taken non-blocking, and a WouldBlock is retried this many times
/// with this delay between attempts (50 x 10ms, about 500ms worst
/// case) before the open fails. A queue reopened right after its
/// previous holder dropped can still see the flock held for a
/// scheduling instant under parallel load; the retry absorbs that
/// transient contention, and a lock held by a live writer still
/// errors out after the bounded wait instead of hanging.
/// Deliberately one window, unlike the guard lock's multi-window
/// retry in `src/atomic.rs`: the queue lock is an ownership lock a
/// live writer holds for its whole run, so a waiter past 500 ms is
/// waiting on a holder that will not release soon — retrying longer
/// only delays the same error. The guard lock is held only for a
/// short check-plus-rename, so a hold past one window there is a
/// scheduling anomaly worth waiting out.
pub(crate) const LOCK_RETRY_ATTEMPTS: u32 = 50;
pub(crate) const LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

/// Reload-and-retry attempts for the heartbeat's guarded save
/// (`save_if_unmodified`): a heartbeat that finds the file changed reloads
/// and re-applies, up to this many times, before giving up for this report.
/// The agent re-heartbeats on its next report, so an exhausted retry is an
/// error for this report, not a lost agent.
pub const HEARTBEAT_SAVE_ATTEMPTS: u32 = 10;

/// Back-off between guarded-save retries in the heartbeat CLI: the
/// daemon save that moved the file is still in flight when a retry
/// starts, so a retry with no sleep spins the attempts away before
/// it lands. Fifty milliseconds bounds ten retries to half a second
/// worst case, well inside a heartbeat's patience.
pub const HEARTBEAT_SAVE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Why a coordinated operator action did not land: the act refused,
/// the store failed, or the file kept moving under every attempt.
#[derive(Debug)]
pub enum CoordinatedError<E> {
    Act(E),
    Store(QueueError),
    ChangedExhausted,
}

/// One generation of the store rows a coordinated act can touch.
/// The act returns the rows as its landing attempt found them and
/// as it left them: the overlay diffs the two and applies only
/// the fields the act changed onto the published snapshot, so the
/// snapshot's cycle progress on the same row is never replaced by
/// the stale disk row, and a writer landing during the promotion
/// save never leaks into the overlay either.
pub struct DiskRows {
    pub entries: Vec<QueueEntry>,
    pub reviews: Vec<ReviewRecord>,
}

impl DiskRows {
    pub fn of(queue: &Queue) -> Self {
        DiskRows {
            entries: queue.entries.clone(),
            reviews: queue.reviews.clone(),
        }
    }
}

/// Whether an entry's operator-action binding moved between two
/// generations of the row: the handoff question (fingerprint and
/// opaque decision revision), the run (generation and spawn run
/// id), or the held filing a testing-review decision answers.
/// An operator act validated against the older binding — a
/// decide, a cancel, a retry — must not land on the newer one:
/// the field-by-field merge and the snapshot overlay both check
/// this before adopting the act's fields, because the act's own
/// fields (status, decision, cancellation) can read untouched
/// against the load-time snapshot while the binding they answer
/// moved in another field.
pub(crate) fn entry_binding_moved(current: &QueueEntry, base: &QueueEntry) -> bool {
    fn question(entry: &QueueEntry) -> Option<(&String, &String)> {
        entry
            .handoff
            .as_ref()
            .map(|handoff| (&handoff.fingerprint, &handoff.decision_revision))
    }
    question(current) != question(base)
        || current.run_generation != base.run_generation
        || current.spawn_record.as_ref().map(|spawn| &spawn.run_id)
            != base.spawn_record.as_ref().map(|spawn| &spawn.run_id)
        || current.pending_filing.as_ref().map(|filing| &filing.tree)
            != base.pending_filing.as_ref().map(|filing| &filing.tree)
        || current.testing_graduation_streak != base.testing_graduation_streak
}

/// The review-record half of [`entry_binding_moved`]: the
/// escalation question (opaque revision), the reviewed head, or
/// the accept binding moved, so a human or testing-review
/// decision validated against the older record must not adopt
/// onto the newer one.
pub(crate) fn record_binding_moved(current: &ReviewRecord, base: &ReviewRecord) -> bool {
    current.escalation_revision != base.escalation_revision
        || current.head != base.head
        || current.binding != base.binding
        || current
            .prepared_action
            .as_ref()
            .map(|prepared| &prepared.revision)
            != base
                .prepared_action
                .as_ref()
                .map(|prepared| &prepared.revision)
}

/// Whether a disk-diff field is claim/heartbeat-shaped, so
/// it still adopts when an act bundled beside it suppresses:
/// the lock and its spawn/revoke companions, the assignment
/// count, identity, the journal (judged per event below),
/// and a claim's pending-to-in_progress status. The drain
/// brake's flips are exempt in the brake direction only —
/// `testing` set, `testing_graduated` revoked: a brake pulled
/// mid-cycle (`drain_hold_pending` on disk) is not an act
/// answering a stale question, and suppressing it would let
/// the daemon save overwrite the hold. Graduation itself
/// (the reverse flip, with its decision slot) stays an act.
pub(crate) fn entry_disk_diff_exempt(key: &str, disk: &QueueEntry, snapshot: &QueueEntry) -> bool {
    matches!(
        key,
        "lock"
            | "spawn_record"
            | "revoked_at"
            | "attempts"
            | "updated_at"
            | "events"
            | "package"
            | "instance"
            | "created_at"
    ) || (key == "status"
        && disk.status == "in_progress"
        && matches!(snapshot.status.as_str(), "pending" | "in_progress"))
        || (key == "testing" && !snapshot.testing && disk.testing)
        || (key == "testing_graduated" && snapshot.testing_graduated && !disk.testing_graduated)
}

/// The record half of [`entry_disk_diff_exempt`]: a record
/// heartbeat or takeover diffs only the lock; the audit log
/// rides the act it traces and is judged with it, never as
/// an act of its own. The drain brake setting `testing_held`
/// is exempt in that direction, like the entry brake flips;
/// clearing the hold stays judged with the act that clears it.
pub(crate) fn record_disk_diff_exempt(
    key: &str,
    disk: &ReviewRecord,
    snapshot: &ReviewRecord,
) -> bool {
    matches!(
        key,
        "lock" | "updated_at" | "audit_log" | "instance" | "reference"
    ) || (key == "testing_held" && !snapshot.testing_held && disk.testing_held)
}

/// Whether a disk-diff field is lifecycle-shaped, so it does
/// not by itself make the write an operator act: claim
/// completion (a bare blocked/done/pending status, a filed
/// or pending filing, gate stamps), worker reports (a stuck
/// handoff, an action intent), and discovery refresh
/// (versions, wait, source states, escalation markers) all
/// land on disk beside claims and must adopt like the claim
/// does — the provisional-completion merge depends on it.
/// Every operator act diffs at least one field outside this
/// set or leaves a non-exempt journal event: decide and
/// graduation their decision slots, cancel and retry the
/// cancellation, clear-backoff a wait clear (judged below),
/// an external event its journal transition. A field a
/// future act adds defaults to act, never to a smuggle past
/// the binding backstop, and bundling a claim or a
/// completion beside an act cannot hide the act.
pub(crate) fn entry_disk_diff_lifecycle(key: &str) -> bool {
    matches!(
        key,
        "status"
            | "sr_id"
            | "filed_at"
            | "filed_filing"
            | "gate_stamp"
            | "ocr_verdict"
            | "blocked_ocr"
            | "handoff"
            | "escalation_reason"
            | "escalated_at"
            | "escalation_notified"
            | "escalation_pending"
            | "declined_filing"
            | "action_intent"
            | "wait"
            | "source_states"
            | "cves"
            | "factory_version"
            | "upstream_version"
            | "source"
            | "fix_work_origin"
            | "target"
            | "kind"
            | "testing"
            | "comparison_id"
            | "obs_build"
            | "obs_submission"
    )
}

/// The record half of [`entry_disk_diff_lifecycle`]:
/// discovery refresh (head, binding, reviews, checks, the
/// retained ingest target and the other poll-derived
/// display fields, escalation and approval evidence),
/// verdict consumption
/// and forward evaluation, grace and self-filed state, and
/// a bare status transition are lifecycle; a human or
/// testing-review decision, a staged pending grade, and a
/// wait clear are the acts.
pub(crate) fn record_disk_diff_lifecycle(key: &str) -> bool {
    matches!(
        key,
        "status"
            | "instance_url"
            | "credential_ref"
            | "backend"
            | "title"
            | "author"
            | "bugzilla_status"
            | "ingest_target"
            | "head"
            | "review_state"
            | "reviews"
            | "review_sha"
            | "asked_reviewers"
            | "asked_teams"
            | "assignees"
            | "draft"
            | "mergeable"
            | "check_state"
            | "checks"
            | "check_sha"
            | "tier"
            | "signal_snapshot"
            | "ruleset_version"
            | "matched_rule"
            | "action"
            | "escalation_reason"
            | "escalated_at"
            | "escalation_question"
            | "escalation_fingerprint"
            | "escalation_revision"
            | "human_decision_at"
            | "approval_approver"
            | "approval_review_id"
            | "approval_snapshot"
            | "approval_head"
            | "approval_at"
            | "binding"
            | "verdict"
            | "verdict_role"
            | "verdict_grader"
            | "stamp_key"
            | "fix_work_routed_key"
            | "hold"
            | "hotfix"
            | "hotfix_arrivals"
            | "hotfix_arrival_notified"
            | "hotfix_arrival_pending"
            | "cooldown_expired_notified"
            | "cooldown_expired_pending"
            | "forward_verdict"
            | "forward_factory_package"
            | "forward_decided_at"
            | "validator_refusal_rule"
            | "validator_refusal_count"
            | "grace_until"
            | "grace_tier"
            | "grace_fingerprint"
            | "grace_started"
            | "grace_periods"
            | "last_checked"
            | "last_detail_refresh"
            | "pending_action_intent"
            | "attempts"
            | "self_filed"
            | "self_filed_id"
            | "self_filed_at"
    )
}

/// Whether a journal event the disk write added is
/// claim/working-shaped: a claim, or a working-phase
/// transition that rides the lock. A resolved, escalated,
/// blocked, waiting-user, ready-to-file, or queued event is
/// an operator act's trace.
pub(crate) fn entry_journal_event_exempt(event: &QueueEvent) -> bool {
    event.event == "claimed" || BOARD_WORKING_PHASES.contains(&event.to.as_str())
}

/// Whether the disk entry carries an operator act against
/// the load-time snapshot: any field diff outside the
/// claim and lifecycle sets, a clear-backoff wait clear
/// inside the pending filing, or a non-exempt journal event
/// the snapshot lacks.
pub(crate) fn entry_disk_operator_act(
    disk: &QueueEntry,
    snapshot: &QueueEntry,
    disk_v: &serde_json::Value,
    snap_v: &serde_json::Value,
) -> bool {
    // Clear-backoff clears an unreadable retry wait inside
    // the filing; a filing appearing or changing tree is a
    // completion report, judged lifecycle above.
    let wait_cleared = match (&snapshot.pending_filing, &disk.pending_filing) {
        (Some(before), Some(after)) => before.retry_after.is_some() && after.retry_after.is_none(),
        _ => false,
    };
    let field_act = match (disk_v.as_object(), snap_v.as_object()) {
        (Some(disk_map), Some(snap_map)) => {
            disk_map.iter().any(|(key, value)| {
                snap_map.get(key) != Some(value)
                    && key != "pending_filing"
                    && !entry_disk_diff_exempt(key, disk, snapshot)
                    && !entry_disk_diff_lifecycle(key)
            }) || snap_map.keys().any(|key| {
                !disk_map.contains_key(key)
                    && key != "pending_filing"
                    && !entry_disk_diff_exempt(key, disk, snapshot)
                    && !entry_disk_diff_lifecycle(key)
            })
        }
        _ => false,
    };
    wait_cleared
        || field_act
        || disk
            .events
            .iter()
            .any(|event| !snapshot.events.contains(event) && !entry_journal_event_exempt(event))
}

/// The record half of [`entry_disk_operator_act`]: a wait
/// clear (cooldown or submitter retry going from set to
/// cleared) is the clear-backoff act; setting a wait is
/// lifecycle.
pub(crate) fn record_disk_operator_act(
    disk: &ReviewRecord,
    snapshot: &ReviewRecord,
    disk_v: &serde_json::Value,
    snap_v: &serde_json::Value,
) -> bool {
    let wait_cleared = (snapshot.cooldown_until.is_some() && disk.cooldown_until.is_none())
        || (snapshot.submitter_retry_after.is_some() && disk.submitter_retry_after.is_none());
    let field_act = match (disk_v.as_object(), snap_v.as_object()) {
        (Some(disk_map), Some(snap_map)) => {
            disk_map.iter().any(|(key, value)| {
                snap_map.get(key) != Some(value)
                    && key != "cooldown_until"
                    && key != "submitter_retry_after"
                    && !record_disk_diff_exempt(key, disk, snapshot)
                    && !record_disk_diff_lifecycle(key)
            }) || snap_map.keys().any(|key| {
                !disk_map.contains_key(key)
                    && key != "cooldown_until"
                    && key != "submitter_retry_after"
                    && !record_disk_diff_exempt(key, disk, snapshot)
                    && !record_disk_diff_lifecycle(key)
            })
        }
        _ => false,
    };
    wait_cleared || field_act
}

/// The trace a suppressed disk act leaves: the journal and
/// audit log name the suppression instead of claiming the
/// act landed, and the daemon log carries the same line.
pub(crate) const SUPPRESSED_BINDING_TRACE: &str =
    "disk operator act suppressed: binding moved since load; re-act against the current row";
pub(crate) const SUPPRESSED_SIBLING_TRACE: &str =
    "disk retry suppressed: an in-flight sibling exists for the work item";

/// Run one operator action on the queue store without the exclusive
/// lock: load read-only, run the act, and save only when the file
/// has not moved under the load — reloading and re-applying the act
/// when it has. The daemon holds the exclusive lock across a cycle,
/// so this coordinated path is how an operator action (a CLI decide,
/// a dashboard mutation during a cycle) lands while a cycle runs;
/// the daemon's next save merges the landed change field by field
/// (see `Queue::merge_disk_changes`). In dry-run the disk store
/// is the shadow fork, so the act records in the preview and
/// live state is never written. The act runs once per attempt,
/// so it must re-validate its binding against the queue it is given
/// and be re-runnable. It returns its value and whether it changed
/// the store, so a read-only act never writes. A landed save flushes
/// the notifications the act recorded; a refused save or a read-only
/// act discards them, so a retry never re-records state that never
/// landed and a preview never leaks a pending notification into a
/// later flush. Returns the value and the rows before and after
/// the landing attempt.
pub fn coordinated_disk_action<T, E, F>(
    queue_path: &str,
    dry_run: &DryRun,
    notifier: Notifier,
    mut act: F,
) -> Result<(T, DiskRows, DiskRows), CoordinatedError<E>>
where
    F: FnMut(&mut Queue) -> Result<(T, bool), E>,
{
    for attempt in 1..=HEARTBEAT_SAVE_ATTEMPTS {
        let mut queue =
            Queue::open_read_for_mode(queue_path, dry_run).map_err(CoordinatedError::Store)?;
        queue.set_notifier(notifier.clone());
        let before = DiskRows::of(&queue);
        match act(&mut queue) {
            Ok((value, false)) => {
                notifier.discard_pending();
                let after = DiskRows::of(&queue);
                return Ok((value, before, after));
            }
            Ok((value, true)) => match queue.save_if_unmodified(dry_run) {
                Ok(GuardedSave::Written) => {
                    // Capture the landed rows before the promotion
                    // save: its reload on a racing writer must not
                    // widen the overlay past this act's own change.
                    let after = DiskRows::of(&queue);
                    notifier.flush_recorded(dry_run);
                    persist_delivered_markers(queue_path, dry_run, &notifier, &mut queue);
                    return Ok((value, before, after));
                }
                Ok(GuardedSave::Changed) => {
                    notifier.discard_pending();
                    if attempt == HEARTBEAT_SAVE_ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
                }
                Err(e) => {
                    notifier.discard_pending();
                    return Err(CoordinatedError::Store(e));
                }
            },
            Err(e) => {
                notifier.discard_pending();
                return Err(CoordinatedError::Act(e));
            }
        }
    }
    Err(CoordinatedError::ChangedExhausted)
}

/// Persist the delivered-notification markers a flush just earned:
/// a pending notification the flush delivered must move onto its
/// delivered marker in the file, or the next run re-sends it. The
/// promotion save is guarded like the act's; a writer landing
/// between the two saves answers `Changed`, so reload and promote
/// on the fresh store (the notifier's sent set is the evidence,
/// not the stale queue) instead of silently dropping the marker.
/// Bounded like the act; exhaustion or a store error only risks
/// one duplicate, never a loss, and says so.
pub(crate) fn persist_delivered_markers(
    queue_path: &str,
    dry_run: &DryRun,
    notifier: &Notifier,
    queue: &mut Queue,
) {
    for attempt in 1..=HEARTBEAT_SAVE_ATTEMPTS {
        if !queue.promote_delivered_notifications(dry_run) {
            return;
        }
        match queue.save_if_unmodified(dry_run) {
            Ok(GuardedSave::Written) => return,
            Ok(GuardedSave::Changed) => {
                if attempt == HEARTBEAT_SAVE_ATTEMPTS {
                    break;
                }
                std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
                match Queue::open_read_for_mode(queue_path, dry_run) {
                    Ok(fresh) => {
                        *queue = fresh;
                        queue.set_notifier(notifier.clone());
                    }
                    Err(e) => {
                        eprintln!(
                            "could not persist delivered-notification markers ({e}): the next run may re-send once"
                        );
                        return;
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "could not persist delivered-notification markers ({e}): the next run may re-send once"
                );
                return;
            }
        }
    }
    eprintln!(
        "could not persist delivered-notification markers (queue kept changing): the next run may re-send once"
    );
}

/// The reason recorded when the daily SR cap stops a filing, shared
/// by the dispatcher's skip and the submitter's refusal so both
/// stages record the same reason for one entry.
pub const DAILY_SR_CAP_REASON: &str = "daily SR cap reached";

/// A record a decision can be recorded on: the tail stamps
/// it after the assignment. Both record types carry
/// `updated_at`; the trait is the one place the tail learns
/// how to stamp.
pub(crate) trait DecisionTarget {
    fn stamp_updated_at(&mut self);
}

impl DecisionTarget for QueueEntry {
    fn stamp_updated_at(&mut self) {
        self.updated_at = now_iso();
    }
}

impl DecisionTarget for ReviewRecord {
    fn stamp_updated_at(&mut self) {
        self.updated_at = now_iso();
    }
}

/// A status view has no merge baseline, so it must never expose `&mut Queue`.
pub(crate) struct StatusQueue {
    pub(crate) queue: Queue,
    /// The store file did not exist at the single read that
    /// built this view: missing, distinct from present-empty.
    pub(crate) missing: bool,
}

impl std::ops::Deref for StatusQueue {
    type Target = Queue;

    fn deref(&self) -> &Queue {
        &self.queue
    }
}

/// The queue error for a state file whose presence refuses an
/// absence decision (see `crate::atomic::verified_state_file_presence`).
pub(crate) fn queue_file_refusal(
    path: &str,
    refusal: crate::atomic::FilePresenceRefusal,
) -> QueueError {
    use crate::atomic::FilePresenceRefusal;
    match refusal {
        FilePresenceRefusal::NotRegular => {
            QueueError(format!("queue file {path} is not a regular file"))
        }
        FilePresenceRefusal::Unresolvable => QueueError(format!(
            "queue file {path} does not resolve to a regular file"
        )),
        FilePresenceRefusal::Unverifiable(e) => {
            QueueError(format!("cannot inspect queue file {path}: {e}"))
        }
    }
}

impl StatusQueue {
    pub(crate) fn open(path: &str) -> Result<Self, QueueError> {
        let (queue, missing) = Queue::read_store(path)?;
        Ok(StatusQueue { queue, missing })
    }

    pub(crate) fn missing(&self) -> bool {
        self.missing
    }

    /// Status view for the resolved namespace. Live reads the live
    /// store. Dry-run reads the shadow fork; when no shadow exists
    /// yet it reads the live bytes in memory as the preview seed.
    /// Status never writes: it seeds nothing on disk.
    pub(crate) fn open_for_mode(path: &str, dry: bool) -> Result<Self, QueueError> {
        crate::dry_run::validate_live_path_str(path, "queue").map_err(QueueError)?;
        if dry {
            let shadow = crate::dry_run::shadow_path_str(path);
            // Only verified absence of the shadow previews the
            // live seed: a dangling shadow symlink refuses
            // instead of reading as no shadow yet.
            match crate::atomic::verified_state_file_presence(Path::new(&shadow)) {
                Ok(crate::atomic::FilePresence::Regular) => return Self::open(&shadow),
                Ok(crate::atomic::FilePresence::VerifiedAbsent) => {}
                Err(refusal) => return Err(queue_file_refusal(&shadow, refusal)),
            }
            let (queue, missing) = Queue::read_store_as(&shadow, path)?;
            return Ok(StatusQueue { queue, missing });
        }
        Self::open(path)
    }
}

/// The membership set narrowing one pass's entry scope,
/// with its provenance: the maintained set names OBS
/// packages, so configured forge involvement (a GitHub
/// repo/org) admits beside it; an explicit CLI package
/// list bounds the pass itself, empty included, so no
/// entry dispatches or files outside it. `Unbounded` is
/// the configured scope alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryMembership<'a> {
    Unbounded,
    Maintained(&'a BTreeSet<String>),
    Explicit(&'a BTreeSet<String>),
}

impl<'a> EntryMembership<'a> {
    /// The maintained reading of an optional set: `None`
    /// is unbounded, `Some` is the maintained set.
    #[cfg(test)]
    pub(crate) fn maintained(set: Option<&'a BTreeSet<String>>) -> Self {
        match set {
            None => EntryMembership::Unbounded,
            Some(set) => EntryMembership::Maintained(set),
        }
    }

    /// The narrowing set, when the pass carries one.
    pub(crate) fn set(self) -> Option<&'a BTreeSet<String>> {
        match self {
            EntryMembership::Unbounded => None,
            EntryMembership::Maintained(set) | EntryMembership::Explicit(set) => Some(set),
        }
    }

    /// True when `name` passes the narrowing: unbounded
    /// passes everything, a set passes its members.
    pub(crate) fn contains(self, name: &str) -> bool {
        self.set().is_none_or(|set| set.contains(name))
    }
}

/// The owned form of [`EntryMembership`], for a pass
/// that resolves and carries its own narrowing set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnedEntryMembership {
    Unbounded,
    Maintained(BTreeSet<String>),
    Explicit(BTreeSet<String>),
}

impl OwnedEntryMembership {
    pub(crate) fn as_entry_membership(&self) -> EntryMembership<'_> {
        match self {
            OwnedEntryMembership::Unbounded => EntryMembership::Unbounded,
            OwnedEntryMembership::Maintained(set) => EntryMembership::Maintained(set),
            OwnedEntryMembership::Explicit(set) => EntryMembership::Explicit(set),
        }
    }
}

/// The entry watch scope prepared for per-entry questions:
/// every forge's watch scope folds once here, so a dispatch
/// scan asking once per entry reads set membership instead
/// of re-scanning the configured package and exclusion lists
/// per entry. A loop prepares once and reads
/// [`PreparedEntryScope::watches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedEntryScope {
    pub(crate) scopes: std::collections::HashMap<ForgeKind, PreparedWatchScope>,
    /// GitHub involvement by configuration, per host: the
    /// shared preparation the acting scope reads, so routed
    /// GitHub work stays selectable under the configuration
    /// that admitted it.
    pub(crate) github_scope: crate::config::PreparedGitHubScope,
    /// True when the package list names a bare selector: an
    /// alias destination can only match one of those.
    pub(crate) has_bare_selector: bool,
    /// The review index for the Hotfix entry-scope lookup,
    /// when the caller prepared it from the queue it scans.
    pub(crate) reviews: Option<ReviewIndex>,
}

impl PreparedEntryScope {
    pub(crate) fn new(config: &crate::config::Config) -> Self {
        Self {
            scopes: ForgeKind::ALL
                .into_iter()
                .map(|forge| (forge, config.prepare_scope(forge)))
                .collect(),
            github_scope: crate::config::PreparedGitHubScope::new(config),
            has_bare_selector: config.packages.iter().any(|p| !p.contains('/')),
            reviews: None,
        }
    }

    /// Prepare the review index from the queue this scope
    /// will scan, so a Hotfix entry's record lookup is one
    /// indexed read instead of a scan per entry.
    pub(crate) fn with_queue(mut self, queue: &Queue) -> Self {
        self.reviews = Some(ReviewIndex::prepare(queue));
        self
    }

    pub(crate) fn scope(&self, forge: ForgeKind) -> &PreparedWatchScope {
        &self.scopes[&forge]
    }

    /// True when `entry` is in the watch scope: the one
    /// entry-scope reading the dispatcher, the submitter,
    /// and the scope preview share.
    pub(crate) fn watches(
        &self,
        queue: &Queue,
        entry: &QueueEntry,
        membership: EntryMembership<'_>,
        gateway: Option<&dyn crate::obs_gateway::ObsGateway>,
    ) -> bool {
        self.watches_indexed(queue, entry, membership, gateway, self.reviews.as_ref())
    }

    /// `watches` with the review index supplied by the
    /// caller (the dispatcher prepares it from the first
    /// queue it scans, after construction).
    pub(crate) fn watches_indexed(
        &self,
        queue: &Queue,
        entry: &QueueEntry,
        membership: EntryMembership<'_>,
        gateway: Option<&dyn crate::obs_gateway::ObsGateway>,
        reviews: Option<&ReviewIndex>,
    ) -> bool {
        use crate::factory::FACTORY_PROJECT;
        let member = |name: &str| membership.contains(name);
        let (target, record) = match queue.entry_scope_indexed(entry, reviews) {
            EntryScope::Package => {
                return member(&entry.package)
                    && self.scope(ForgeKind::Obs).watched(&entry.package);
            }
            EntryScope::StaleFix => return false,
            EntryScope::Repository(target, record) => (target, record),
        };
        if record.backend != "obs" {
            let forge = forge_of_backend(&record.backend);
            let scope = self.scope(forge);
            // GitHub involvement is configuration on the
            // record's own host, the same scope the acting
            // stage admitted the record under: a configured
            // repo or queue org keeps the routed entry
            // selectable beside an unrelated OBS selector and
            // a maintained membership naming only OBS
            // packages. An explicit CLI package list bounds
            // the pass itself, so it narrows this arm too:
            // the entry's package must be named, and an
            // empty list admits nothing. Exclusions still
            // win.
            if forge == ForgeKind::GitHub
                && scope.repository_target_admissible(target)
                && !scope.excludes_name(&entry.package)
                && (!matches!(membership, EntryMembership::Explicit(_))
                    || member(&entry.package)
                    || member(crate::ident::last_segment_package(target)))
                && self
                    .github_scope
                    .admits(&record.instance, &record.instance_url, target)
            {
                return true;
            }
            // Bound fix work admits on its package: maintained
            // or CLI membership of the repository basename.
            // Exclusions on either name still win. GitHub is
            // the exception, mirroring the acting scope: its
            // involvement is the configured repo/org list
            // above (or a qualified packages entry / the broad
            // opt-in), so the empty-list and bare-selector
            // basename legs never select a routed GitHub entry
            // the configuration no longer names.
            if forge == ForgeKind::GitHub {
                return member(crate::ident::last_segment_package(target))
                    && !scope.excludes_name(&entry.package)
                    && scope.repository_in_scope(target, None);
            }
            return member(crate::ident::last_segment_package(target))
                && scope.bound_repository_in_scope(target, Some(&entry.package));
        }
        let Some(gateway) = gateway else {
            // Offline selection binds the bare package to this
            // already-routed repository; the live gateway check
            // below still verifies the OBS mapping at dispatch.
            return member(&entry.package)
                && self
                    .scope(ForgeKind::Obs)
                    .bound_repository_in_scope(target, Some(&entry.package));
        };
        let Some((project, package)) = crate::ident::split_repository(ForgeKind::Obs, target)
        else {
            return false;
        };
        if package != entry.package
            || self.scope(ForgeKind::Obs).excludes_name(&entry.package)
            || membership.set().is_some_and(BTreeSet::is_empty)
            || crate::error::auth_rejection_noted()
            || !gateway
                .resolve_instance(&entry.instance)
                .is_ok_and(|instance| {
                    instance.is_default
                        && geectl::auth::same_api_url(&instance.url, &record.instance_url)
                            .unwrap_or(false)
                })
        {
            return false;
        }
        // Cheap impossibility check before any live OBS read:
        // an alias destination can only match a bare package
        // selector, so a qualified-only list that does not name
        // this repository admits nothing here.
        if !self.scope(ForgeKind::Obs).packages_empty()
            && !self.scope(ForgeKind::Obs).packages_contain(target)
            && !self.has_bare_selector
        {
            return false;
        }
        let view = match gateway.for_instance(&entry.instance) {
            Ok(view) => view,
            Err(e) => {
                eprintln!(
                    "scope: {}: OBS gateway unavailable for {}: {e}; deferring",
                    entry.package, target
                );
                return false;
            }
        };
        let destinations = match view.factory_packages_for_devel(project, package) {
            Ok(destinations) => destinations,
            Err(e) => {
                eprintln!(
                    "scope: {}: Factory destinations for {} unreadable: {e}; deferring",
                    entry.package, target
                );
                return false;
            }
        };
        // Reverse search can omit an implicit same-name destination.
        let same = match view.devel_project(FACTORY_PROJECT, package) {
            Ok(Some((p, n))) => p == project && n == package,
            Ok(None) => false,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => {
                eprintln!(
                    "scope: {}: devel mapping for {} unreadable: {e}; deferring",
                    entry.package, target
                );
                return false;
            }
        };
        let allowed = |name| {
            member(name)
                && self
                    .scope(ForgeKind::Obs)
                    .bound_repository_in_scope(target, Some(name))
        };
        // A new package has no Factory destination and no
        // confirmed same-name mapping yet: the forward leg
        // resolves that shape as unconfirmed, so bound fix work
        // admits on the selector alone. A recorded destination
        // under another name is a rename, not a new package.
        let previously_renamed = [
            record.forward_factory_package.as_deref(),
            record.testing_factory_package.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|name| name != package);
        match destinations.as_slice() {
            [] => allowed(package) && (same || !previously_renamed),
            [name] if name == package => same && allowed(package),
            [name] if !same && allowed(name) => {
                matches!(view.devel_project(FACTORY_PROJECT, name), Ok(Some((p, n))) if p == project && n == package)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod compaction_carry_tests {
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
    fn pending() -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:foo".to_string(),
            target_releaseproject: None,
            description: "Update foo".to_string(),
            changes_entry: String::new(),
            cves: Vec::new(),
            tree: "a".repeat(64),
            identity: Default::default(),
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

    #[test]
    fn compaction_unions_embargo_and_carries_filing_state() {
        let mut kept = entry();
        kept.cves = vec!["CVE-1".to_string()];
        let mut dropped = entry();
        dropped.embargoed = true;
        let mut embargoed_pending = pending();
        embargoed_pending.description = "Fix CVE-2099-1 detail".to_string();
        embargoed_pending.changes_entry = "- Fix CVE-2099-1".to_string();
        embargoed_pending.cves = vec!["CVE-2099-1".to_string()];
        dropped.pending_filing = Some(embargoed_pending);
        dropped.batch_id = Some("batch-1".to_string());
        carry_lock_intent(&mut kept, &dropped);
        assert!(kept.embargoed, "embargo hold dropped in compaction");
        assert!(kept.cves.is_empty(), "embargoed entry carries CVE detail");
        assert!(
            kept.pending_filing.is_none(),
            "embargoed pending filing kept as an emptied husk"
        );
        assert_eq!(kept.batch_id.as_deref(), Some("batch-1"));
        // An escalated duplicate parks the kept entry and
        // clears its pending filing, like any escalation.
        let mut kept = entry();
        kept.pending_filing = Some(pending());
        let mut dropped = entry();
        dropped.escalation_reason = Some("held for review".to_string());
        dropped.escalated_at = Some("1000".to_string());
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.escalation_reason.as_deref(), Some("held for review"));
        assert_eq!(kept.status, "escalated");
        assert!(kept.pending_filing.is_none());
    }

    #[test]
    fn compaction_conflicting_filing_state_escalates() {
        let mut kept = entry();
        kept.pending_filing = Some(pending());
        kept.sr_id = Some("111".to_string());
        let mut dropped = entry();
        dropped.sr_id = Some("222".to_string());
        dropped.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "222".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        dropped.declined_filing = Some(DeclinedFiling {
            sr_id: "222".to_string(),
            decliner: "reviewer".to_string(),
            comment: "no".to_string(),
            upstream_version: "2.0".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.status, "escalated",
            "conflicting filing state not escalated"
        );
        assert!(
            kept.pending_filing.is_none(),
            "pending filing stands beside a filed SR"
        );
        assert!(kept.declined_filing.is_some(), "declined filing dropped");
        assert!(kept.escalation_reason.is_some());
    }

    #[test]
    fn compaction_carries_filed_state_when_kept_has_none() {
        let mut kept = entry();
        let mut dropped = entry();
        dropped.sr_id = Some("222".to_string());
        dropped.filed_at = Some("1000".to_string());
        dropped.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "222".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.sr_id.as_deref(), Some("222"));
        assert_eq!(kept.filed_at.as_deref(), Some("1000"));
        assert!(kept.filed_filing.is_some());
    }

    #[test]
    fn compaction_stale_version_filing_state_does_not_donate() {
        // Duplicates group by identity without version: a
        // stale row's filed/declined/batch state belongs to
        // its version and must not land on the newer row,
        // and a healthy second-cycle pending filing beside
        // the kept row's older filed evidence (which
        // survives refresh for decline matching) is no
        // conflict.
        let mut kept = entry();
        kept.upstream_version = "2.1".to_string();
        kept.pending_filing = Some(pending());
        kept.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "111".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        let mut dropped = entry();
        dropped.sr_id = Some("222".to_string());
        dropped.filed_at = Some("1000".to_string());
        dropped.batch_id = Some("batch-old".to_string());
        dropped.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "222".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        dropped.declined_filing = Some(DeclinedFiling {
            sr_id: "222".to_string(),
            decliner: "reviewer".to_string(),
            comment: "no".to_string(),
            upstream_version: "2.0".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.sr_id, None, "stale SR id donated");
        assert_eq!(kept.filed_at, None, "stale filed-at donated");
        assert_eq!(kept.batch_id, None, "stale batch stamp donated");
        assert_eq!(
            kept.filed_filing.as_ref().map(|f| f.sr_id.as_str()),
            Some("111"),
            "stale filed evidence replaced the kept row's"
        );
        assert!(kept.declined_filing.is_none(), "stale decline donated");
        assert!(
            kept.pending_filing.is_some(),
            "second-cycle pending filing cleared as a conflict"
        );
        assert_ne!(kept.status, "escalated");
        assert!(kept.escalation_reason.is_none());
    }

    #[test]
    fn compaction_carries_filed_evidence_and_escalates_newer_dropped_state() {
        // Filed evidence survives refresh across versions
        // (decline matching and the unresolved hold read
        // it), so compaction carries it even when it proves
        // an older version and kept has none — the
        // pending-beside-filed conflict is version-gated,
        // so carrying it reintroduces no conflict.
        let mut kept = entry();
        kept.upstream_version = "2.1".to_string();
        kept.pending_filing = Some(pending());
        let mut dropped = entry();
        dropped.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "111".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.filed_filing.as_ref().map(|f| f.sr_id.as_str()),
            Some("111"),
            "filed evidence dropped in compaction"
        );
        assert!(kept.pending_filing.is_some());
        assert_ne!(kept.status, "escalated");
        // A dropped row newer than the kept row carrying
        // state the kept row lacks must not vanish
        // silently: it escalates for a human instead of
        // the stale kept row proceeding unparked.
        let mut kept = entry();
        let mut dropped = entry();
        dropped.upstream_version = "2.1".to_string();
        dropped.pending_filing = Some(pending());
        dropped.escalation_reason = Some("held for review".to_string());
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.status, "escalated",
            "newer dropped row state vanished silently"
        );
        assert!(kept.escalation_reason.is_some());
        assert!(kept.pending_filing.is_none());
    }

    #[test]
    fn compaction_newer_dropped_differing_state_escalates() {
        // Newer dropped state the kept row holds a stale
        // copy of must not vanish either: kept pending
        // beside a newer row's different pending filing
        // escalates instead of submitting the stale filing.
        let mut kept = entry();
        kept.pending_filing = Some(pending());
        let mut dropped = entry();
        dropped.upstream_version = "2.1".to_string();
        let mut newer_pending = pending();
        newer_pending.description = "Update foo to 2.1".to_string();
        dropped.pending_filing = Some(newer_pending);
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.status, "escalated",
            "newer dropped pending filing vanished behind the stale one"
        );
        assert!(kept.pending_filing.is_none());
        // Newer filed evidence replaces older evidence
        // instead of vanishing or escalating.
        let mut kept = entry();
        kept.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "111".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.0".to_string(),
        });
        let mut dropped = entry();
        dropped.upstream_version = "2.1".to_string();
        dropped.filed_filing = Some(FiledFiling {
            instance: "default".to_string(),
            sr_id: "222".to_string(),
            package: "foo".to_string(),
            upstream_version: "2.1".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.filed_filing.as_ref().map(|f| f.sr_id.as_str()),
            Some("222"),
            "newer filed evidence vanished behind older evidence"
        );
        assert_ne!(kept.status, "escalated");
    }

    #[test]
    fn compaction_carries_lock_journal_and_gate_stamp() {
        let mut kept = entry();
        kept.events = vec![QueueEvent::now(
            "foo", "", "pending", "pending", "kept", "test",
        )];
        let mut dropped = entry();
        dropped.lock = Some(ItemLock::new("worker-1", 1000));
        let mut dropped_event =
            QueueEvent::now("foo", "", "pending", "in_progress", "claimed", "test");
        dropped_event.time = "9999-01-01T00:00:00Z".to_string();
        dropped.events = vec![dropped_event];
        dropped.gate_stamp = Some(GateStamp {
            tree: "a".repeat(64),
            files: Default::default(),
            identity: Default::default(),
            review: None,
            build: None,
            rpms: None,
            provenance: Default::default(),
            checks: Vec::new(),
            recorded_at: "1000".to_string(),
        });
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.lock.as_ref().map(|lock| lock.locked_by.as_str()),
            Some("worker-1"),
            "dropped row claim lock released by compaction"
        );
        assert_eq!(kept.events.len(), 2, "dropped row journal dropped");
        assert!(kept.gate_stamp.is_some(), "dropped row gate stamp dropped");
        // Differing claim locks escalate instead of picking one.
        let mut kept = entry();
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        let mut dropped = entry();
        dropped.lock = Some(ItemLock::new("worker-2", 2000));
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.status, "escalated");
        assert!(kept.escalation_reason.is_some());
    }

    #[test]
    fn compaction_conflicting_handoff_decision_escalates() {
        let decision = |answer: &str| HandoffDecision {
            fingerprint: "fp-1".to_string(),
            decision: answer.to_string(),
            decided_by: "tom".to_string(),
            decided_at: "1000".to_string(),
            review_event_id: None,
            snapshot_hash: None,
        };
        let mut kept = entry();
        kept.handoff_decision = Some(decision("approve"));
        let mut dropped = entry();
        dropped.handoff_decision = Some(decision("decline"));
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.status, "escalated",
            "differing handoff decisions silently kept one winner"
        );
        assert!(kept.escalation_reason.is_some());
    }

    #[test]
    fn compaction_same_holder_lock_identity_or_progress_conflict_escalates() {
        // Same holder and take time, different run identity:
        // the dropped lock's run must not vanish silently.
        let mut kept = entry();
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        let mut dropped = entry();
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.external_run = Some("run-b".to_string());
        lock.step = Some("build".to_string());
        dropped.lock = Some(lock);
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(
            kept.status, "escalated",
            "same-holder lock with differing run identity/progress discarded"
        );
        assert!(kept.escalation_reason.is_some());
        // Heartbeat-only difference is the same lock later:
        // the newer progress stamps union, no escalation.
        let mut kept = entry();
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        let mut dropped = entry();
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.last_progress_at = "1500".to_string();
        lock.progress_at = "1400".to_string();
        dropped.lock = Some(lock);
        carry_lock_intent(&mut kept, &dropped);
        assert_ne!(kept.status, "escalated");
        let lock = kept.lock.as_ref().unwrap();
        assert_eq!(lock.last_progress_at, "1500");
        assert_eq!(lock.progress_at, "1400");
    }

    #[test]
    fn compaction_embargoed_duplicate_escalates_in_progress_kept() {
        // Work started before the embargo landed on the
        // duplicate is flagged for triage, like the refresh
        // embargo hold, not left running in progress.
        let mut kept = entry();
        kept.status = "in_progress".to_string();
        kept.pending_filing = Some(pending());
        let mut dropped = entry();
        dropped.embargoed = true;
        carry_lock_intent(&mut kept, &dropped);
        assert!(kept.embargoed);
        assert_eq!(kept.status, "escalated");
        assert_eq!(kept.escalation_reason.as_deref(), Some(EMBARGO_HOLD_REASON));
        assert!(kept.pending_filing.is_none());
    }

    #[test]
    fn compaction_conflict_escalation_releases_claim_and_testing() {
        // A parked row holds no claim: a standing lock reads
        // as work in flight whatever the phase, and the
        // testing mark goes with the claim. Unresolved spawn
        // and intent evidence stands.
        let mut kept = entry();
        kept.status = "in_progress".to_string();
        kept.testing = true;
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        kept.pending_filing = Some(pending());
        kept.sr_id = Some("111".to_string());
        kept.add_dispatch_intent(DispatchIntent::new("run-a", "1000"));
        let mut dropped = entry();
        dropped.sr_id = Some("222".to_string());
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.status, "escalated");
        assert!(kept.lock.is_none(), "escalated row kept its claim lock");
        assert!(!kept.testing, "escalated row kept its testing mark");
        assert!(kept.has_dispatch_intent(), "intent evidence erased");
        assert!(kept.pending_filing.is_none());
    }

    #[test]
    fn compaction_conflict_on_done_row_escalates_consistently() {
        // Escalation fields and status move together: a
        // conflict on a done row parks it for triage instead
        // of writing a reason onto a done row. Distinct
        // conflicts all survive in the reason: the
        // pending-beside-filed conflict must not overwrite
        // the claim-lock conflict.
        let mut kept = entry();
        kept.status = "done".to_string();
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        kept.pending_filing = Some(pending());
        kept.sr_id = Some("111".to_string());
        let mut dropped = entry();
        dropped.lock = Some(ItemLock::new("worker-2", 2000));
        dropped.sr_id = Some("111".to_string());
        carry_lock_intent(&mut kept, &dropped);
        assert_eq!(kept.status, "escalated");
        let reason = kept.escalation_reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("different claim locks"),
            "claim conflict lost: {reason}"
        );
        assert!(
            reason.contains("pending filing beside a filed"),
            "pending-beside-filed conflict lost: {reason}"
        );
        assert!(kept.lock.is_none());
        assert!(kept.pending_filing.is_none());
        // A component already standing from an earlier
        // compaction joins once, not once per compaction.
        let mut kept = entry();
        kept.status = "done".to_string();
        kept.escalation_reason =
            Some("duplicate queue entries carry different claim locks".to_string());
        kept.lock = Some(ItemLock::new("worker-1", 1000));
        kept.pending_filing = Some(pending());
        kept.sr_id = Some("111".to_string());
        let mut dropped = entry();
        dropped.lock = Some(ItemLock::new("worker-2", 2000));
        dropped.sr_id = Some("111".to_string());
        carry_lock_intent(&mut kept, &dropped);
        let reason = kept.escalation_reason.as_deref().unwrap_or_default();
        assert_eq!(
            reason.matches("different claim locks").count(),
            1,
            "standing component duplicated: {reason}"
        );
        assert_eq!(
            reason.matches("pending filing beside a filed").count(),
            1,
            "new component lost: {reason}"
        );
    }
}
