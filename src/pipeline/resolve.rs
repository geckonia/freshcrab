use super::*;

/// The project half of a target repository, from the forge's
/// split (`crate::ident::split_repository`): a first-segment read
/// would disagree with the last-segment package on a multi-slash
/// repo (`a/b/c` reads project `a`, package `c`), so an
/// unparsable target reads as no project at all. Every caller
/// compares against a real project name, which is never empty, so
/// `""` keeps the fail-closed direction at each site.
pub(crate) fn target_project(forge: ForgeKind, repository: &str) -> &str {
    split_repository(forge, repository)
        .map(|(project, _)| project)
        .unwrap_or("")
}

/// The submission-baseline key for a review record: the instance
/// plus the handle (`<alias>::<reference>`), so the same `obs:<id>`
/// on two instances is two entries, never one colliding row — the
/// handle carries no host. The separator is `::`, so neither an
/// instance alias nor a handle may contain it: a `::` in either
/// half would misparse in `baseline_instance` / `baseline_display`
/// and attribute the entry to the wrong instance, so this returns
/// None for such a record instead of keying it. It never asserts:
/// stored data is untrusted input — a stale queue file (from
/// before enumeration rejected `::` aliases) or a hand edit can
/// carry `::` in either half, and an assert would crash the
/// daemon loop on every cycle. Callers skip-and-warn the record
/// instead (see `run_delta_watch`); load drops such records in
/// `repair_review_records`.
pub(crate) fn baseline_key(instance: &str, reference: &str) -> Option<String> {
    if instance.contains("::") || reference.contains("::") {
        return None;
    }
    Some(format!("{instance}::{reference}"))
}

/// The handle a baseline key displays as: the reference half. A
/// legacy bare key without the separator displays as-is.
pub(crate) fn baseline_display(key: &str) -> &str {
    key.split_once("::")
        .map(|(_, reference)| reference)
        .unwrap_or(key)
}

/// The instance a baseline handle belongs to: the `::` prefix.
/// A legacy bare key has none.
pub(crate) fn baseline_instance(handle: &str) -> Option<&str> {
    handle.split_once("::").map(|(instance, _)| instance)
}

/// Whether a prs-leg key is unknown this run: its instance's
/// refresh failed or its Gitea identity is unresolved. A bare key
/// counts as unknown whenever any instance is unknown — it may
/// belong to one of them, so it is kept, never resolved away.
pub(crate) fn prs_key_unknown(
    handle: &str,
    refresh_failed_gitea: &std::collections::HashSet<String>,
    prs_identity_unknown: &std::collections::HashSet<String>,
) -> bool {
    match baseline_instance(handle) {
        Some(instance) => {
            refresh_failed_gitea.contains(instance) || prs_identity_unknown.contains(instance)
        }
        None => !refresh_failed_gitea.is_empty() || !prs_identity_unknown.is_empty(),
    }
}

/// Whether an OBS-leg key is unknown this run: its instance's
/// refresh failed. A bare key counts as unknown whenever any
/// instance is unknown — it may belong to one of them, so it is
/// kept, never resolved away.
pub(crate) fn obs_key_unknown(
    handle: &str,
    refresh_failed_obs: &std::collections::HashSet<String>,
) -> bool {
    match baseline_instance(handle) {
        Some(instance) => refresh_failed_obs.contains(instance),
        None => !refresh_failed_obs.is_empty(),
    }
}

/// Whether a baseline key belongs to a deferred instance: the
/// instance's leg was unreadable when the baseline was
/// established, so its keys were never adopted and the first run
/// that can read them takes them as the baseline, silently. A
/// bare key counts as deferred whenever any instance is
/// deferred — it may belong to one of them, so it is adopted,
/// never logged as NEW.
pub(crate) fn key_deferred(handle: &str, deferred: &std::collections::BTreeSet<String>) -> bool {
    match baseline_instance(handle) {
        Some(instance) => deferred.contains(instance),
        None => !deferred.is_empty(),
    }
}

/// The explicitly tracked filings, prepared for per-handle
/// questions: the (instance, request id) pairs queue entries
/// carry `filed_filing` evidence for, indexed once so the
/// delta watch never re-scans every entry per handle.
pub(crate) struct TrackedFilings {
    pub(crate) filings: std::collections::HashSet<(String, String)>,
}

impl TrackedFilings {
    pub(crate) fn prepare(queue: &Queue) -> Self {
        Self {
            filings: queue
                .entries()
                .iter()
                .filter_map(|entry| entry.filed_filing.as_ref())
                .map(|filed| (filed.instance.clone(), filed.sr_id.clone()))
                .collect(),
        }
    }

    /// Whether a baseline handle is an explicitly tracked
    /// filing: only a keyed OBS handle can match — a
    /// bare key or a Gitea reference names no filing, so it
    /// stays unknown — an unknown pre-baseline request keeps
    /// the deferred skip, while a tracked filing earns the
    /// final-state read its absence from a healthy listing
    /// implies.
    pub(crate) fn contains(&self, handle: &str) -> bool {
        let Some((instance, reference)) = handle.split_once("::") else {
            return false;
        };
        let Some(sr_id) = ForgeKind::Obs.strip_handle_prefix(reference) else {
            return false;
        };
        self.filings
            .contains(&(instance.to_string(), sr_id.to_string()))
    }
}

/// A baseline key's identity: the reference half folds on a
/// folding forge, so a record stored under another spelling
/// carries its baseline state instead of reading as new.
pub(crate) fn baseline_key_identity(key: &str) -> String {
    match key.split_once("::") {
        Some((instance, reference)) => {
            format!("{instance}::{}", identity_reference(reference))
        }
        None => identity_reference(key),
    }
}

/// The skipped baseline keys, prepared for per-handle
/// questions: reference identities fold once here, keyed to
/// the instances that skipped them, so the diff never
/// re-scans and re-folds every skipped key per previous
/// handle.
pub(crate) struct SkippedKeys {
    pub(crate) instances_by_identity:
        std::collections::HashMap<String, std::collections::HashSet<String>>,
}

impl SkippedKeys {
    pub(crate) fn prepare(skipped_keys: &[String]) -> Self {
        let mut instances_by_identity: std::collections::HashMap<
            String,
            std::collections::HashSet<String>,
        > = std::collections::HashMap::new();
        for key in skipped_keys {
            let (instance, reference) = match key.split_once("::") {
                Some((instance, reference)) => (instance, reference),
                None => ("", key.as_str()),
            };
            instances_by_identity
                .entry(identity_reference(reference))
                .or_default()
                .insert(instance.to_string());
        }
        Self {
            instances_by_identity,
        }
    }

    /// Whether a previous baseline key belongs to an open
    /// record skipped for lack of a binding: its old entry
    /// carries forward at the save, so the diff must skip it
    /// like an unknown or deferred key — never read as
    /// RESOLVE. A bare previous key matches a skipped key by
    /// its reference half (it may belong to that instance, so
    /// it is kept, never resolved away); a keyed previous key
    /// matches only its own instance.
    pub(crate) fn contains(&self, handle: &str) -> bool {
        let (handle_instance, handle_reference) = match handle.split_once("::") {
            Some((instance, reference)) => (Some(instance), reference),
            None => (None, handle),
        };
        let Some(instances) = self
            .instances_by_identity
            .get(&identity_reference(handle_reference))
        else {
            return false;
        };
        handle_instance.is_none_or(|instance| instances.contains(instance))
    }
}

#[cfg(test)]
pub(crate) fn key_skipped(handle: &str, skipped_keys: &[String]) -> bool {
    SkippedKeys::prepare(skipped_keys).contains(handle)
}

/// A previous baseline leg prepared for per-handle lookups:
/// key identities fold once here, so the diff never re-scans
/// and re-folds every previous key per current handle. The
/// first key in map order wins a folded collision, the same
/// reading the scan gave.
pub(crate) struct BaselinePrevious<'a> {
    pub(crate) map: &'a std::collections::BTreeMap<String, String>,
    pub(crate) by_identity: std::collections::HashMap<String, (&'a String, &'a String)>,
    pub(crate) bare_by_identity: std::collections::HashMap<String, (&'a String, &'a String)>,
}

impl<'a> BaselinePrevious<'a> {
    pub(crate) fn prepare(map: &'a std::collections::BTreeMap<String, String>) -> Self {
        let mut by_identity = std::collections::HashMap::new();
        let mut bare_by_identity = std::collections::HashMap::new();
        for (key, state) in map {
            by_identity
                .entry(baseline_key_identity(key))
                .or_insert((key, state));
            if !key.contains("::") {
                bare_by_identity
                    .entry(identity_reference(key))
                    .or_insert((key, state));
            }
        }
        Self {
            map,
            by_identity,
            bare_by_identity,
        }
    }

    /// Look a current handle up in the previous baseline: a
    /// keyed lookup first, else the bare reference half (a
    /// legacy baseline stored bare keys, and matching them
    /// keeps the run from logging them as NEW), else the
    /// folded identity, else a legacy bare key under another
    /// case — a keyed previous key never matches that last
    /// arm, its instance is part of its identity above.
    /// Keeping the previous key: the caller re-inserts under
    /// it, so a bare entry survives verbatim.
    pub(crate) fn entry(&self, handle: &str) -> Option<(&'a String, &'a String)> {
        self.map
            .get_key_value(handle)
            .or_else(|| {
                handle
                    .split_once("::")
                    .and_then(|(_, reference)| self.map.get_key_value(reference))
            })
            .or_else(|| {
                self.by_identity
                    .get(&baseline_key_identity(handle))
                    .copied()
            })
            .or_else(|| {
                let (_, reference) = handle.split_once("::")?;
                self.bare_by_identity
                    .get(&identity_reference(reference))
                    .copied()
            })
    }

    pub(crate) fn state(&self, handle: &str) -> Option<&'a String> {
        self.entry(handle).map(|(_, state)| state)
    }
}

#[cfg(test)]
pub(crate) fn baseline_previous<'a>(
    previous: &'a std::collections::BTreeMap<String, String>,
    handle: &str,
) -> Option<&'a String> {
    BaselinePrevious::prepare(previous).state(handle)
}

/// A current baseline leg prepared for per-previous-key
/// questions: key and reference identities fold once here.
pub(crate) struct BaselineCurrent<'a> {
    pub(crate) map: &'a std::collections::BTreeMap<String, String>,
    pub(crate) identities: std::collections::HashSet<String>,
    pub(crate) reference_identities: std::collections::HashSet<String>,
}

impl<'a> BaselineCurrent<'a> {
    pub(crate) fn prepare(map: &'a std::collections::BTreeMap<String, String>) -> Self {
        Self {
            map,
            identities: map.keys().map(|key| baseline_key_identity(key)).collect(),
            reference_identities: map
                .keys()
                .filter_map(|key| key.split_once("::"))
                .map(|(_, reference)| identity_reference(reference))
                .collect(),
        }
    }

    /// Whether a previous key is still present in the current
    /// map: an exact match, else a bare previous key matches
    /// any current key with the same reference half.
    pub(crate) fn still_present(&self, previous_key: &str) -> bool {
        if self.map.contains_key(previous_key) {
            return true;
        }
        let identity = baseline_key_identity(previous_key);
        self.identities.contains(&identity) || self.reference_identities.contains(&identity)
    }
}

#[cfg(test)]
pub(crate) fn baseline_still_present(
    current: &std::collections::BTreeMap<String, String>,
    previous_key: &str,
) -> bool {
    BaselineCurrent::prepare(current).still_present(previous_key)
}

/// The maintenance reading prepared for per-handle questions:
/// the reference identities of maintenance keys index once.
pub(crate) struct MaintenanceIndex<'a> {
    pub(crate) map: &'a std::collections::HashMap<String, bool>,
    pub(crate) true_reference_identities: std::collections::HashSet<String>,
}

impl<'a> MaintenanceIndex<'a> {
    pub(crate) fn prepare(map: &'a std::collections::HashMap<String, bool>) -> Self {
        Self {
            map,
            true_reference_identities: map
                .iter()
                .filter(|(_, maintenance)| **maintenance)
                .filter_map(|(key, _)| key.split_once("::"))
                .map(|(_, reference)| identity_reference(reference))
                .collect(),
        }
    }

    /// Whether a baseline handle targets a maintenance
    /// project: the exact key first, else — for a bare
    /// previous key only — any key with the same reference
    /// half.
    pub(crate) fn is_maintenance(&self, handle: &str) -> bool {
        if let Some(maintenance) = self.map.get(handle) {
            return *maintenance;
        }
        if baseline_instance(handle).is_some() {
            return false;
        }
        self.true_reference_identities
            .contains(&identity_reference(handle))
    }
}

/// Record a declined own devel filing on the queue entry: a
/// Declined OBS SR with a submit action to a non-Factory project,
/// recorded per package with its instance. Attribution: with a
/// resolved login, only our own requests count; without one, the
/// queue's filing evidence (instance, request id, package) is the
/// attribution. Never guess from the package alone. Returns false
/// only when recording failed, or the decline could not be
/// recorded for a tracked filing still in progress, so the caller
/// retains the baseline handle; a decline with no filed evidence
/// resolves like a foreign handle (true, nothing recorded), as do
/// a non-declined request and another creator's.
pub(crate) fn record_declined_devel_filing(
    queue: &mut Queue,
    request: &geectl::obs::Request,
    instance: &str,
    acting_login: Option<&str>,
    dry_run: &DryRun,
) -> bool {
    if request.state.name != geectl::obs::RequestState::Declined {
        return true;
    }
    if let Some(acting) = acting_login
        && request.creator != acting
    {
        return true;
    }
    // A decline with no recordable entry still resolves the handle
    // away — unless it is a tracked filing's on an entry in
    // progress: the decline is unrecordable right now but not
    // foreign, and the entry settles into a recordable state.
    // Retain those handles; a later run re-reads them once the
    // entry settles. An escalated entry never settles back on its
    // own, so its handle resolves — retaining it would re-read a
    // decline that can never record. A decline with no filed
    // evidence at all is not ours to park, so it resolves like a
    // foreign one.
    let sr_id = request.id.to_string();
    let mut unresolved = false;
    for action in &request.actions {
        let geectl::obs::RequestAction::Submit {
            source_package,
            target_project: Some(target),
            ..
        } = action
        else {
            continue;
        };
        if target == FACTORY_PROJECT {
            continue;
        }
        match queue.record_declined_filing(
            source_package,
            instance,
            &sr_id,
            &request.state.who,
            &request.state.comment,
            dry_run,
        ) {
            Ok(true) => {}
            Ok(false) => {
                if queue.has_filed_filing_in_progress(instance, &sr_id, source_package) {
                    unresolved = true;
                }
            }
            Err(e) => {
                eprintln!(
                    "delta watch: cannot record declined filing obs:{} for {}: {e}",
                    request.id,
                    strip_newlines(source_package)
                );
                // The outcome is unknown, not resolved: the decline
                // was observed but not recorded, so the handle is
                // retained for a later run instead of consumed.
                return false;
            }
        }
    }
    !unresolved
}

/// Diff review records against the stored submission baseline and
/// log NEW, state-change and RESOLVE lines. Legs are stored record
/// states, not the forge. A failed refresh skips only that
/// instance: healthy legs refresh, old entries carry forward, no
/// RESOLVE is fabricated for unread data. A first run establishes
/// healthy legs, defers unreadable instances for silent adoption
/// later, and emits no NEW lines for what it already holds.
/// Maintenance items aggregate into one counted line; the baseline
/// stays per-handle. Returns true when a baseline save failed, so
/// the caller takes the rescue save.
pub(crate) fn run_delta_watch(
    queue: &mut Queue,
    identities: &InstanceIdentities,
    refresh_failed_obs: &std::collections::HashSet<String>,
    refresh_failed_gitea: &std::collections::HashSet<String>,
    instance_obs: &std::collections::HashMap<
        String,
        (String, crate::credential_policy::SshObsClient<'_>),
    >,
    dry_run: &DryRun,
) -> bool {
    // A failed baseline save leaves the baseline in memory only:
    // the flag rides the return to the cycle-end save, so the
    // flush shortcut cannot drop it on the next cycle's reload.
    let mut save_failed = false;
    let mut outgoing: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut incoming: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut prs: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    // Whether each incoming handle targets a maintenance project,
    // for the aggregated log line.
    let mut maintenance: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    // The instances whose Gitea identity is unresolved this run:
    // the prs leg is unknown for those instances, never empty —
    // see the gitea arm below.
    let mut prs_identity_unknown: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut skipped_no_binding = 0usize;
    // The baseline keys of open records skipped for lack of a
    // binding: their old entries carry forward at the save, so a
    // record the run could not classify is not resolved away.
    let mut skipped_keys: Vec<String> = Vec::new();
    // The per-instance Gitea user, folded once per instance:
    // records never re-fold the invariant user.
    let mut prepared_gitea_users: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for record in queue.reviews() {
        // A stored record whose instance or reference contains the
        // separator cannot key a baseline entry at all. Skip it
        // with a warning, like the legacy paths skip what they
        // cannot classify — never panic on stored data. The load
        // repair drops such records, so this fires only for a
        // record that appeared after load; an open record's bare
        // reference keeps a bare old baseline entry at the save
        // (a keyed old entry resolves away — its instance no
        // longer matches — which cleans the stale entry up), while
        // a terminal record's entry resolves away as usual.
        let Some(key) = baseline_key(&record.instance, &record.reference) else {
            eprintln!(
                "delta watch: skipping record with '::' in instance or reference: {} / {}",
                strip_newlines(&record.instance),
                strip_newlines(&record.reference)
            );
            if record.status != "terminal" {
                skipped_keys.push(record.reference.clone());
            }
            continue;
        };
        // Maintenance-ness is recorded for terminal records too:
        // a RESOLVE for a maintenance item aggregates into the
        // counted line instead of printing per-item, and the
        // record is still in the store when it resolves
        // (terminal records prune only after 90 days).
        if let Some(binding) = &record.binding
            && record.backend.as_str() == "obs"
            && target_project(ForgeKind::Obs, &binding.target_repository) != FACTORY_PROJECT
        {
            maintenance.insert(
                key.clone(),
                is_maintenance_target(&binding.target_repository),
            );
        }
        if record.status == "terminal" {
            continue;
        }
        let Some(binding) = &record.binding else {
            skipped_no_binding += 1;
            skipped_keys.push(key);
            continue;
        };
        match record.backend.as_str() {
            "obs" => {
                // A failed refresh for this instance skips only
                // its records: the healthy instances' requests
                // still refresh, and the failed instance's old
                // entries are kept at the save.
                if refresh_failed_obs.contains(&record.instance) {
                    continue;
                }
                if target_project(ForgeKind::Obs, &binding.target_repository) == FACTORY_PROJECT {
                    outgoing.insert(key, record.status.clone());
                } else {
                    incoming.insert(key, record.status.clone());
                }
            }
            "gitea" => {
                // A failed refresh for this instance skips only
                // its records: the healthy instances' pull
                // requests still refresh, and the failed
                // instance's old entries are kept at the save.
                if refresh_failed_gitea.contains(&record.instance) {
                    continue;
                }
                // No resolved Gitea identity for this instance:
                // the prs leg is unknown for it, never empty.
                // Treating it as empty would fabricate a RESOLVE
                // line for every previously seen pull request
                // from the instance and overwrite the baseline
                // with the empty set — the same loss the
                // refresh-failure guard exists to prevent.
                let Some((_, gitea_user)) = identities.get(&record.instance) else {
                    prs_identity_unknown.insert(record.instance.clone());
                    continue;
                };
                if gitea_user.is_none() {
                    prs_identity_unknown.insert(record.instance.clone());
                    continue;
                }
                if gitea_user.as_deref().is_some_and(|user| {
                    ForgeKind::Gitea.login_matches_prepared(
                        &record.author,
                        prepared_gitea_users
                            .entry(record.instance.clone())
                            .or_insert_with(|| ForgeKind::Gitea.normalize_login(user)),
                    )
                }) {
                    prs.insert(key, record.status.clone());
                }
            }
            _ => {}
        }
    }
    if skipped_no_binding > 0 {
        eprintln!(
            "delta watch: {skipped_no_binding} open record(s) without a binding skipped (no target to classify)"
        );
    }
    if !refresh_failed_obs.is_empty() {
        let mut failed: Vec<String> = refresh_failed_obs
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        failed.sort_unstable();
        eprintln!(
            "delta watch: OBS leg failed on {} this run; submission baseline kept for those instances",
            failed.join(", ")
        );
    }
    if !refresh_failed_gitea.is_empty() {
        let mut failed: Vec<String> = refresh_failed_gitea
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        failed.sort_unstable();
        eprintln!(
            "delta watch: Gitea leg failed on {} this run; pull-request baseline kept for those instances",
            failed.join(", ")
        );
    }
    if !prs_identity_unknown.is_empty() {
        let mut unknown: Vec<String> = prs_identity_unknown
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        unknown.sort_unstable();
        eprintln!(
            "delta watch: Gitea identity unresolved on {} this run; pull-request baseline kept for those instances",
            unknown.join(", ")
        );
    }
    let Some(old) = queue.submission_baseline().cloned() else {
        // Establish the healthy legs now; the unreadable ones are
        // recorded as deferred, not refused: their keys were never
        // adopted, so the first run that can read them adopts them
        // silently instead of logging every pre-existing item as
        // NEW. A leg that fails after establishment keeps its old
        // entries through the per-instance carry-forward below,
        // never by re-entering the deferred sets.
        let deferred_obs: std::collections::BTreeSet<String> =
            refresh_failed_obs.iter().cloned().collect();
        let mut deferred_prs: std::collections::BTreeSet<String> =
            refresh_failed_gitea.iter().cloned().collect();
        deferred_prs.extend(prs_identity_unknown.iter().cloned());
        let mut detail = format!(
            "{} outgoing, {} incoming, {} prs",
            outgoing.len(),
            incoming.len(),
            prs.len()
        );
        if !deferred_obs.is_empty() {
            let mut deferred: Vec<String> = deferred_obs
                .iter()
                .map(|name| strip_newlines(name))
                .collect();
            deferred.sort_unstable();
            detail.push_str(&format!("; OBS deferred on {}", deferred.join(", ")));
        }
        if !deferred_prs.is_empty() {
            let mut deferred: Vec<String> = deferred_prs
                .iter()
                .map(|name| strip_newlines(name))
                .collect();
            deferred.sort_unstable();
            detail.push_str(&format!("; prs deferred on {}", deferred.join(", ")));
        }
        if dry_run.live() {
            eprintln!("delta watch: baseline established: {detail}");
        } else {
            dry_run.note(&format!("would establish delta-watch baseline: {detail}"));
        }
        queue.set_submission_baseline(
            SubmissionBaseline {
                outgoing,
                incoming,
                prs,
                deferred_obs,
                deferred_prs,
                unresolved_obs: std::collections::BTreeSet::new(),
                updated_at: now_iso(),
            },
            dry_run,
        );
        if let Err(e) = queue.save(dry_run) {
            eprintln!("delta watch: cannot save queue: {e}");
            save_failed = true;
        }
        return save_failed;
    };
    // NEW and state changes per leg; maintenance items count into
    // one line instead of one line each.
    let mut maintenance_changed = 0usize;
    // A resolved maintenance handle and its display text: the
    // aggregate prints after the final-state reads, so a handle
    // whose read failed — or whose detail is still open — is
    // retained, not closed, and must not be counted.
    let mut maintenance_resolved: Vec<(String, String)> = Vec::new();
    // Resolved OBS handles whose final state is read live: the
    // outgoing leg and the incoming leg (a declined devel
    // filing is an incoming resolve, and its outcome is
    // otherwise never read). Each entry carries its
    // leg, so the log line names it.
    // Each entry carries its baseline handle: a final-state
    // read that fails — or reports the request still open —
    // retains the handle, so the next cycle retries it instead
    // of resolving it away for good.
    let mut resolve_final: Vec<(String, u64, &'static str, String)> = Vec::new();
    // Baseline indexes prepared once: the diff asks per
    // handle, never re-scanning entries, skipped keys, or
    // previous/current keys per handle.
    let tracked_filings = TrackedFilings::prepare(queue);
    let skipped = SkippedKeys::prepare(&skipped_keys);
    let maintenance_index = MaintenanceIndex::prepare(&maintenance);
    for (leg, current, previous) in [
        ("outgoing", &outgoing, &old.outgoing),
        ("incoming", &incoming, &old.incoming),
        ("prs", &prs, &old.prs),
    ] {
        let previous_index = BaselinePrevious::prepare(previous);
        let current_index = BaselineCurrent::prepare(current);
        for (handle, state) in current {
            // A failed, identity-unknown or deferred instance
            // keeps its old entries: its keys skip the diff,
            // never read as NEW or as a state change.
            let unknown = match leg {
                "prs" => {
                    prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown)
                        || key_deferred(handle, &old.deferred_prs)
                }
                _ => {
                    obs_key_unknown(handle, refresh_failed_obs)
                        || key_deferred(handle, &old.deferred_obs)
                }
            };
            if unknown {
                continue;
            }
            match previous_index.state(handle) {
                None => {
                    if leg == "incoming" && maintenance_index.is_maintenance(handle) {
                        maintenance_changed += 1;
                    } else {
                        eprintln!(
                            "delta watch: NEW {leg} {}: {}",
                            strip_newlines(baseline_display(handle)),
                            strip_newlines(state)
                        );
                    }
                }
                Some(old_state) if old_state != state => {
                    if leg == "incoming" && maintenance_index.is_maintenance(handle) {
                        maintenance_changed += 1;
                    } else {
                        eprintln!(
                            "delta watch: {leg} {}: {} -> {}",
                            strip_newlines(baseline_display(handle)),
                            strip_newlines(old_state),
                            strip_newlines(state)
                        );
                    }
                }
                _ => {}
            }
        }
        for handle in previous.keys() {
            // A failed, identity-unknown or deferred instance
            // keeps its old entries: its keys skip the diff,
            // never read as RESOLVE — except an explicitly
            // tracked filing: a
            // filing recorded while its instance was deferred
            // is known, not a pre-baseline unknown, so its
            // absence from a healthy listing resolves it
            // through the final-state read below instead of
            // dropping it with the deferral unread.
            let unknown = match leg {
                "prs" => {
                    prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown)
                        || key_deferred(handle, &old.deferred_prs)
                }
                _ => {
                    obs_key_unknown(handle, refresh_failed_obs)
                        || (key_deferred(handle, &old.deferred_obs)
                            && !tracked_filings.contains(handle))
                }
            };
            if unknown {
                continue;
            }
            // An open record skipped for lack of a binding keeps
            // its old entry at the save: the diff skips it like an
            // unknown or deferred key, never a false RESOLVE (and
            // never a bogus outgoing final-state read).
            if skipped.contains(handle) {
                continue;
            }
            if !current_index.still_present(handle) {
                // A resolved maintenance item aggregates into the
                // counted line (the skill protocol's INCOMING
                // MAINTENANCE closed line), never a per-item
                // RESOLVE that reads like a review to-do — but
                // its outcome is still read below: a maintenance
                // filing of ours that was declined must record
                // the decline like any other incoming resolve.
                // The read itself stays silent, the
                // aggregated line is the only log line.
                if leg == "incoming" && maintenance_index.is_maintenance(handle) {
                    maintenance_resolved
                        .push((handle.clone(), strip_newlines(baseline_display(handle))));
                } else {
                    eprintln!(
                        "delta watch: RESOLVE {leg} {}",
                        strip_newlines(baseline_display(handle))
                    );
                }
                if leg == "outgoing" || leg == "incoming" {
                    // The instance rides in the key: a legacy
                    // bare baseline entry has no separator and
                    // yields no final-state read (its plain RESOLVE line
                    // above still prints; a maintenance resolve
                    // prints only the aggregated line).
                    if let Some((instance, rest)) = handle.split_once("::")
                        && let Some(id) = ForgeKind::Obs
                            .strip_handle_prefix(rest)
                            .and_then(|rest| rest.parse::<u64>().ok())
                    {
                        resolve_final.push((instance.to_string(), id, leg, handle.clone()));
                    }
                }
            }
        }
    }
    if maintenance_changed > 0 {
        eprintln!("delta watch: incoming maintenance: {maintenance_changed} new/changed item(s)");
    }
    // Outgoing RESOLVE lines carry the final state, read live: an
    // accepted request names its acceptor, a declined one its
    // decliner, so the log says what happened, not just that the
    // request left the open list. Each id is read on the instance
    // it lives on: the same number on another instance is another
    // request, and reading it on the filing instance's client
    // would report the wrong request's outcome. An instance with
    // no OBS client this run gets no final-state read — its plain
    // RESOLVE line above already printed.
    // Final-state reads whose outcome is still unknown this run,
    // as (leg, handle): a failed fetch, no client, or a detail
    // that still reports an open state. Their handles are
    // retained and their filings deferred until resolved.
    let mut failed_final: Vec<(&'static str, String)> = Vec::new();
    if !resolve_final.is_empty() {
        // One pending final-state read: the request id, its leg,
        // and its baseline handle — the handle rides along so a
        // failed read retains the exact key, never a
        // reconstruction.
        type PendingFinalRead = (u64, &'static str, String);
        let mut by_instance: Vec<(String, Vec<PendingFinalRead>)> = Vec::new();
        let mut group_of: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for (instance, id, leg, handle) in &resolve_final {
            let group = *group_of.entry(instance.as_str()).or_insert_with(|| {
                by_instance.push((instance.clone(), Vec::new()));
                by_instance.len() - 1
            });
            by_instance[group].1.push((*id, leg, handle.clone()));
        }
        for (instance, ids) in by_instance {
            if crate::error::auth_rejection_noted() {
                for (_, leg, handle) in &ids {
                    failed_final.push((*leg, (*handle).clone()));
                }
                continue;
            }
            let Some((_, client_obs)) = instance_obs.get(&instance) else {
                eprintln!(
                    "delta watch: no OBS client for instance {}; final states unread",
                    strip_newlines(&instance)
                );
                // No client is a failed read, not a resolve: the
                // outcomes are unknown, so the handles are retained
                // and their filings deferred like a failed fetch.
                // Dropping them would lose the
                // disappearance the same way.
                for (_, leg, handle) in &ids {
                    failed_final.push((*leg, (*handle).clone()));
                }
                continue;
            };
            let client =
                crate::credential_policy::SshPullRequestClient::new(Some(client_obs), None);
            let only_ids: Vec<u64> = ids.iter().map(|(id, _, _)| *id).collect();
            // The fetch preserves input order, so zipping pairs
            // each result with its leg and handle.
            for ((id, leg, handle), (_, result)) in
                ids.iter().zip(fetch_final_requests(&client, &only_ids))
            {
                // A maintenance resolve reads silently: its
                // closure is already in the aggregated line,
                // never a per-item RESOLVE — but a decline is
                // still recorded below.
                let silent = *leg == "incoming" && maintenance_index.is_maintenance(handle);
                match result {
                    Ok(request) => {
                        // A still-open detail is not a resolution:
                        // the request left the open listing, but the
                        // listing omitted it — it is still awaiting
                        // a decision. Treat it like a failed read:
                        // retain the handle and defer the matching
                        // filing until a terminal state is read.
                        // Resolving it away here would lose
                        // the outcome if the request is declined
                        // before the next listing, leaving nothing
                        // to poll. `is_open` is the library's own
                        // spelling, so a new open state lands here
                        // with the enum instead of a copied match.
                        if request.state.name.is_open() {
                            if !silent {
                                eprintln!(
                                    "delta watch: RESOLVE {leg} obs:{id}: still open \
                                     ({}); outcome unread, handle retained",
                                    strip_newlines(request.state.name.as_str())
                                );
                            }
                            failed_final.push((*leg, (*handle).clone()));
                        } else {
                            if !silent {
                                let rendered = render_final_state(&request);
                                eprintln!(
                                    "delta watch: RESOLVE {leg} obs:{id}: {}",
                                    strip_newlines(&rendered)
                                );
                            }
                            if *leg == "incoming" {
                                // An unrecorded decline retains its
                                // handle: the outcome is unresolved
                                // until the decline is recorded, so
                                // a later run retries it instead of
                                // resolving it away for good.
                                if !record_declined_devel_filing(
                                    queue,
                                    &request,
                                    &instance,
                                    identities
                                        .get(&instance)
                                        .and_then(|(obs, _)| obs.as_deref()),
                                    dry_run,
                                ) {
                                    failed_final.push((*leg, (*handle).clone()));
                                }
                            }
                        }
                    }
                    Err(error) => {
                        crate::error::note_geectl_auth_rejection(&error);
                        if !silent {
                            eprintln!(
                                "delta watch: RESOLVE {leg} obs:{id}: final state unknown: {}",
                                strip_newlines(&error.to_string())
                            );
                        }
                        // The outcome is unknown, not resolved:
                        // retain the handle and defer the matching
                        // filing until a later run reads it.
                        failed_final.push((*leg, (*handle).clone()));
                    }
                }
            }
        }
    }
    // The maintenance aggregate prints after the final-state
    // reads, not with the diff: a maintenance handle whose read
    // failed — or whose detail is still open — is retained and
    // its filing deferred, so counting it closed would
    // contradict the persisted state. Only handles whose
    // outcome was actually read are listed; if none resolved,
    // no line prints at all.
    let failed_incoming: std::collections::HashSet<&str> = failed_final
        .iter()
        .filter(|(leg, _)| *leg == "incoming")
        .map(|(_, handle)| handle.as_str())
        .collect();
    let maintenance_closed: Vec<&str> = maintenance_resolved
        .iter()
        .filter(|(handle, _)| !failed_incoming.contains(handle.as_str()))
        .map(|(_, display)| display.as_str())
        .collect();
    if !maintenance_closed.is_empty() {
        eprintln!(
            "delta watch: incoming maintenance: {} closed ({})",
            maintenance_closed.len(),
            maintenance_closed.join(", ")
        );
    }
    // The baseline save merges per instance: a failed or
    // identity-unknown Gitea instance keeps its old pull-request
    // entries (under their original keys, bare or keyed), a
    // failed OBS instance keeps its old outgoing and incoming
    // entries the same way, and records skipped for lack of a
    // binding keep theirs on every leg — the fresh maps hold only
    // what this run could read, never an empty set for what it
    // could not.
    let mut new_prs = prs;
    for (handle, state) in &old.prs {
        if prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown) {
            new_prs.insert(handle.clone(), state.clone());
        }
    }
    let mut new_outgoing = outgoing;
    let mut new_incoming = incoming;
    for (handle, state) in &old.outgoing {
        if obs_key_unknown(handle, refresh_failed_obs) {
            new_outgoing.insert(handle.clone(), state.clone());
        }
    }
    for (handle, state) in &old.incoming {
        if obs_key_unknown(handle, refresh_failed_obs) {
            new_incoming.insert(handle.clone(), state.clone());
        }
    }
    let old_outgoing = BaselinePrevious::prepare(&old.outgoing);
    let old_incoming = BaselinePrevious::prepare(&old.incoming);
    let old_prs = BaselinePrevious::prepare(&old.prs);
    for key in &skipped_keys {
        if let Some((old_key, state)) = old_outgoing.entry(key) {
            new_outgoing.insert(old_key.to_string(), state.clone());
        }
        if let Some((old_key, state)) = old_incoming.entry(key) {
            new_incoming.insert(old_key.to_string(), state.clone());
        }
        if let Some((old_key, state)) = old_prs.entry(key) {
            new_prs.insert(old_key.to_string(), state.clone());
        }
    }
    // A final-state read whose outcome is still unknown leaves
    // its handle in the baseline: the request left the open
    // list, but its outcome is unknown — it may have been
    // declined, or it may still be open behind a listing gap.
    // Dropping the handle would lose the disappearance, so the
    // next cycle would have nothing to retry and the same
    // version could file blind.
    for (leg, handle) in &failed_final {
        match *leg {
            "outgoing" => {
                if let Some(state) = old.outgoing.get(handle) {
                    new_outgoing.insert(handle.clone(), state.clone());
                }
            }
            _ => {
                if let Some(state) = old.incoming.get(handle) {
                    new_incoming.insert(handle.clone(), state.clone());
                }
            }
        }
    }
    // The unresolved set carries forward every old handle still
    // present in the new baseline (a listing failure or skipped
    // key keeps the outcome unknown too), plus this run's failed
    // reads, plus tracked filings retained on a failed arm (their
    // handles never reached the diff, so neither the
    // carry-forward nor the failed reads see them). A handle
    // drops out only when its outcome is read: the read removes
    // it from the baseline maps, so it leaves the set with it.
    let mut new_unresolved_obs: std::collections::BTreeSet<String> = old
        .unresolved_obs
        .iter()
        .filter(|handle| new_outgoing.contains_key(*handle) || new_incoming.contains_key(*handle))
        .cloned()
        .collect();
    for (_, handle) in &failed_final {
        new_unresolved_obs.insert(handle.clone());
    }
    // A tracked filing on a failed arm is unresolved too:
    // The diff skipped its handle and the
    // save retained it, but it reached neither `failed_final`
    // nor the carry-forward above, so the dispatcher and the
    // submitter would see a known outcome and re-file the same
    // version blind. Mark it unresolved until a healthy read
    // establishes its state: the next healthy cycle reads its
    // outcome — a terminal read resolves it away with the
    // handle, a still-open detail keeps it through
    // `failed_final`. Only explicitly tracked filings: an
    // untracked handle names no filing the gates consult. A
    // record skipped for lack of a binding counts as unknown
    // here too: its open status is stale — no listing was read
    // on the failed arm — and the binding refills on a healthy
    // cycle, so the handle resolves through the normal read
    // then instead of stranding the filing. The fresh maps hold
    // nothing for a failed instance, so every handle in the new
    // baseline on that arm was retained at the save.
    let failed_arm_tracked: Vec<String> = new_outgoing
        .keys()
        .chain(new_incoming.keys())
        .filter(|handle| {
            obs_key_unknown(handle, refresh_failed_obs) && tracked_filings.contains(handle)
        })
        .cloned()
        .collect();
    for handle in failed_arm_tracked {
        new_unresolved_obs.insert(handle);
    }
    // The new deferred sets are the old ones minus the instances
    // whose leg read this run (OBS: not in `refresh_failed_obs`;
    // prs: not failed and identity resolved — a healthy run adopts
    // their keys silently in the diff above, so they drop out
    // here). A leg that fails after establishment never enters the
    // sets: its old entries carry forward through the per-instance
    // merge above instead.
    let new_deferred_obs: std::collections::BTreeSet<String> = old
        .deferred_obs
        .iter()
        .filter(|instance| refresh_failed_obs.contains(*instance))
        .cloned()
        .collect();
    let new_deferred_prs: std::collections::BTreeSet<String> = old
        .deferred_prs
        .iter()
        .filter(|instance| {
            refresh_failed_gitea.contains(*instance) || prs_identity_unknown.contains(*instance)
        })
        .cloned()
        .collect();
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: new_outgoing,
            incoming: new_incoming,
            prs: new_prs,
            deferred_obs: new_deferred_obs,
            deferred_prs: new_deferred_prs,
            unresolved_obs: new_unresolved_obs,
            updated_at: now_iso(),
        },
        dry_run,
    );
    if let Err(e) = queue.save(dry_run) {
        eprintln!("delta watch: cannot save queue: {e}");
        save_failed = true;
    }
    save_failed
}

/// One instance's reviewer-discovery state prepared for
/// per-entry gate questions: the leg/unknown errors render
/// once, and bucket references index by package in bucket
/// chain order, so a gate call never re-chains every bucket
/// or re-renders every leg error per entry.
pub(crate) struct PreparedGateInstance {
    pub(crate) alias: String,
    pub(crate) errors: Vec<String>,
    pub(crate) references: Vec<String>,
    pub(crate) by_package: std::collections::HashMap<String, Vec<usize>>,
    pub(crate) empty_package: Vec<usize>,
}

/// The reviewer-discovery record prepared for the gate.
pub(crate) struct PreparedGateDiscovery {
    pub(crate) unresolved_devel_packages: std::collections::HashSet<String>,
    pub(crate) instances: Vec<PreparedGateInstance>,
}

impl PreparedGateDiscovery {
    pub(crate) fn prepare(
        record: &ReviewerDiscoveryRecord,
        listed_unknowns: &std::collections::BTreeSet<(String, String)>,
    ) -> Self {
        Self {
            unresolved_devel_packages: record
                .unresolved_devel_packages
                .iter()
                .cloned()
                .collect(),
            instances: record
                .instances
                .iter()
                .map(|instance| {
                    let mut errors = Vec::new();
                    // Listed unknowns are known-unknowns: recorded
                    // on the durable list, never acted upon, and
                    // not a gate failure — but only when this
                    // run's reason is stable. The list holds
                    // stably unclassifiable items only (see
                    // `Queue::merge_unknown_items`); an item
                    // listed for a stable reason that this run
                    // fails transiently is not exempt — the
                    // transient read may succeed next run, so it
                    // keeps failing until the item is
                    // reclassified. Only unlisted or transiently
                    // unknown items fail closed. The match is on
                    // the owning alias plus the structured handle
                    // and reason, never a parsed string; the list
                    // keys on (alias, key) with the key built by
                    // `UnknownItemRecord::key_for`, so the pair
                    // stays exact even when aliases contain `:`.
                    let unlisted: Vec<&StoredUnknownItem> = instance
                        .unknown_items
                        .iter()
                        .filter(|item| {
                            !(UnknownItem::reason_is_stable(&item.reason)
                                && listed_unknowns.contains(&(
                                    instance.alias.clone(),
                                    UnknownItemRecord::key_for(&instance.alias, &item.handle),
                                )))
                        })
                        .collect();
                    if !unlisted.is_empty() {
                        errors.push(format!(
                            "reviewer discovery: {} unknown item(s) on instance {}, first {}",
                            unlisted.len(),
                            instance.alias,
                            unlisted[0].render()
                        ));
                    }
                    for (leg, outcome) in [
                        ("obs", &instance.obs_leg),
                        ("gitea", &instance.gitea_leg),
                        ("github", &instance.github_leg),
                        ("gitlab", &instance.gitlab_leg),
                    ] {
                        if !outcome.is_known() {
                            errors.push(format!(
                                "reviewer discovery: {leg} leg not known on instance {}: {outcome}",
                                instance.alias
                            ));
                        }
                    }
                    for (forge, legs) in [
                        ("github", &instance.github_legs),
                        ("gitlab", &instance.gitlab_legs),
                    ] {
                        for (host, leg) in legs {
                            if !leg.is_known() {
                                errors.push(format!(
                                    "reviewer discovery: {forge} leg not known on host {host} on instance {}: {leg}",
                                    instance.alias
                                ));
                            }
                        }
                    }
                    let mut references = Vec::new();
                    let mut by_package: std::collections::HashMap<String, Vec<usize>> =
                        std::collections::HashMap::new();
                    let mut empty_package = Vec::new();
                    for item in instance.bucket_items() {
                        let position = references.len();
                        references.push(item.reference.clone());
                        if item.package.is_empty() {
                            empty_package.push(position);
                        } else {
                            by_package
                                .entry(item.package.clone())
                                .or_default()
                                .push(position);
                        }
                    }
                    PreparedGateInstance {
                        alias: instance.alias.clone(),
                        errors,
                        references,
                        by_package,
                        empty_package,
                    }
                })
                .collect(),
        }
    }
}

/// The store's review records prepared for per-entry gate
/// questions: indexed by the package their binding targets,
/// so a gate call reads the records for its package (and
/// devel package) instead of scanning every record per
/// dispatched entry. A record with no binding, or a binding
/// target that names no package, is an always-candidate:
/// the gate must read it live every call (an unparsable
/// target fails the gate closed for every package), so it
/// never hides behind the index. Candidates return in
/// record order, the scan's order. Prepared from the first
/// queue the gate scans and refreshed per call, so records
/// appended mid-run index instead of scanning; the queue's
/// reviews shape generation tells append-only growth from
/// records that moved or were rekeyed under the index, and
/// a refresh that finds the generation moved rebuilds. A
/// candidate position that no longer holds a record for its
/// key falls back to every position — the full scan — so
/// the gate reads the scan's records either way. Status and
/// instance read live on each candidate.
pub(crate) struct PreparedGateReviews {
    pub(crate) by_target_package: std::collections::HashMap<String, Vec<usize>>,
    pub(crate) always: Vec<usize>,
    pub(crate) prepared_len: usize,
    /// The reviews shape generation the positions were
    /// prepared from.
    pub(crate) shape: u64,
}

impl PreparedGateReviews {
    pub(crate) fn prepare(queue: &Queue) -> Self {
        let mut index = Self {
            by_target_package: std::collections::HashMap::new(),
            always: Vec::new(),
            prepared_len: 0,
            shape: queue.reviews_shape(),
        };
        index.refresh(queue);
        index
    }

    /// Every target repository a record names: its binding
    /// plus every per-action binding its snapshot carries, so
    /// a multi-action record bound to one queued package is
    /// still a candidate for the other.
    pub(crate) fn targets(record: &ReviewRecord) -> Vec<String> {
        let mut targets: Vec<String> = Vec::new();
        if let Some(binding) = &record.binding
            && !binding.target_repository.is_empty()
        {
            targets.push(binding.target_repository.clone());
        }
        if let Some(snapshot) = Self::snapshot(record) {
            for target in std::iter::once(snapshot.target_repository)
                .chain(snapshot.action_targets)
                .chain(
                    snapshot
                        .action_diffs
                        .into_iter()
                        .map(|binding| binding.target_repository),
                )
            {
                if !target.is_empty() && !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
        targets
    }

    /// True when the record snapshot cannot prove its
    /// complete action targets: missing or unparsable, or
    /// an unknown snapshot written before every action
    /// target was preserved (read errors, no action
    /// targets). Such an OBS record may target packages
    /// its binding does not name, so it is always a gate
    /// candidate and the gate leg live-reads its actions.
    /// A clean snapshot written by current code carries
    /// action_targets, so it never widens to those.
    pub(crate) fn snapshot_incomplete(record: &ReviewRecord) -> bool {
        record.backend == "obs"
            && match Self::snapshot(record) {
                None => true,
                Some(snapshot) => {
                    snapshot.action_targets.is_empty()
                        && snapshot.action_diffs.is_empty()
                        && !snapshot.read_errors.is_empty()
                }
            }
    }

    pub(crate) fn snapshot(record: &ReviewRecord) -> Option<crate::review_queue::SignalSnapshot> {
        record.signal_snapshot.as_ref().and_then(|stored| {
            serde_json::from_value::<crate::review_queue::SignalSnapshot>(stored.clone()).ok()
        })
    }

    /// The index keys for one record: the package of every
    /// target it names, or `None` for an always-candidate
    /// (no target, or a target naming no package).
    pub(crate) fn keys(record: &ReviewRecord) -> Option<Vec<String>> {
        // An OBS record with no readable snapshot may target
        // packages its binding does not name (a multi-action
        // request before its first refresh): always a
        // candidate, and the gate leg live-reads its actions.
        if Self::snapshot_incomplete(record) {
            return None;
        }
        let targets = Self::targets(record);
        if targets.is_empty() {
            return None;
        }
        let mut keys: Vec<String> = Vec::new();
        for target in &targets {
            let (_, package) = split_repository(forge_of_backend(&record.backend), target)?;
            if !keys.iter().any(|key| key == package) {
                keys.push(package.to_string());
            }
        }
        Some(keys)
    }

    pub(crate) fn refresh(&mut self, queue: &Queue) {
        let records = queue.reviews();
        if self.shape != queue.reviews_shape() || records.len() < self.prepared_len {
            self.by_target_package.clear();
            self.always.clear();
            self.prepared_len = 0;
            self.shape = queue.reviews_shape();
        }
        for (offset, record) in records.iter().skip(self.prepared_len).enumerate() {
            let position = self.prepared_len + offset;
            match Self::keys(record) {
                Some(packages) => {
                    for package in packages {
                        self.by_target_package
                            .entry(package)
                            .or_default()
                            .push(position);
                    }
                }
                None => self.always.push(position),
            }
        }
        self.prepared_len = records.len();
    }

    /// The candidate record positions for one gate call, in
    /// record order: the always-candidates plus the records
    /// targeting `package` or `devel_package`, validated
    /// against the live records, with the full scan as the
    /// fallback when validation fails.
    pub(crate) fn candidates(
        &mut self,
        queue: &Queue,
        package: &str,
        devel_package: &str,
    ) -> Vec<usize> {
        self.refresh(queue);
        let records = queue.reviews();
        let mut positions: Vec<usize> = self.always.clone();
        for name in [package, devel_package] {
            if let Some(found) = self.by_target_package.get(name) {
                positions.extend(found.iter().copied());
            }
        }
        positions.sort_unstable();
        positions.dedup();
        for &position in &positions {
            let Some(record) = records.get(position) else {
                return (0..records.len()).collect();
            };
            // A position whose live record still qualifies as
            // a candidate for this call (always-candidate, or
            // targeting this package or its devel name) reads
            // as the scan would read it; anything else means
            // the records moved under the index.
            let valid = match Self::keys(record) {
                None => true,
                Some(targets) => targets
                    .iter()
                    .any(|target| target == package || target == devel_package),
            };
            if !valid {
                return (0..records.len()).collect();
            }
        }
        positions
    }
}

/// The production dispatch-gate source:
/// gate inputs built from the store's review records plus live
/// OBS reads, all through geectl. The reviewer-discovery record
/// supplies the contributor buckets; the acting login for an
/// instance is that instance's own client credentials, resolved
/// per entry like the gateway resolves a filing.
pub(crate) struct PipelineGateSource<'h, 'o> {
    pub(crate) obs: &'o crate::credential_policy::SshObsClient<'h>,
    pub(crate) identities: InstanceIdentities,
    pub(crate) reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The discovery record prepared for per-entry gate
    /// questions (see `PreparedGateDiscovery`): rebuilt when
    /// the listed unknowns land, since they decide the
    /// unknown-item errors.
    pub(crate) gate_discovery: Option<PreparedGateDiscovery>,
    /// The durable unknown-items list's (alias, key) pairs, for
    /// the gate's listed-unknown exemption: an unknown item
    /// whose (alias, key) is listed is a recorded known-unknown,
    /// exempt only while this run's reason for it is stable — a
    /// listed item failing for a transient reason still fails
    /// the gate. The pair, not the bare key: the key string
    /// alone collides across instances when aliases contain `:`
    /// (see `UnknownItemRecord`), so a bare-key match would
    /// exempt another instance's item. Empty unless the caller
    /// sets it (see `with_listed_unknowns`).
    pub(crate) listed_unknowns: std::collections::BTreeSet<(String, String)>,
    /// The filing-instance devel resolutions the discovery scope
    /// read this run: Factory package name -> (devel project,
    /// devel package). The gate reuses them instead of re-reading
    /// each queued package's devel name (see `devel_project`).
    /// Empty unless the caller sets it (see
    /// `with_devel_resolutions`).
    pub(crate) devel_resolutions: std::collections::BTreeMap<String, Option<(String, String)>>,
    /// The devel resolutions this run already read, per (instance
    /// alias, package): the gate reads each (instance, package)
    /// devel name at most once per run. Failed reads are never
    /// cached, so a transient failure retries on the next gate
    /// call.
    pub(crate) devel_cache: std::cell::RefCell<DevelCache>,
    /// The review-record index for gate questions, prepared
    /// from the first queue this run scans (see
    /// `PreparedGateReviews`): a gate call reads its
    /// package's records, never every record per entry.
    pub(crate) gate_reviews: std::cell::RefCell<Option<PreparedGateReviews>>,
    /// One OBS client per instance: the same numeric request id
    /// on two instances is two requests, and reading both on the
    /// filing instance's client misjudges the second. The map
    /// also resolves the gate's other reads (devel project,
    /// versions, reviewers) per entry: the entry's instance
    /// client, the filing instance's client for an untagged
    /// entry, the pipeline's own `obs` client only when no
    /// filing instance is known.
    pub(crate) instance_obs:
        std::collections::HashMap<String, &'o crate::credential_policy::SshObsClient<'h>>,
    /// The filing instance's alias, for the reviewer-role
    /// self-filter: only the filing instance's acting identity
    /// proves a role holder is self. None when the run could not
    /// match the filing URL to an enumerated instance.
    pub(crate) filing_alias: Option<String>,
}

/// The username an OBS client authenticates as, if any: Basic
/// and Signature credentials carry one; Bearer-only and
/// anonymous clients name no login.
pub(crate) fn username_of_obs_client(
    client: &crate::credential_policy::SshObsClient<'_>,
) -> Option<String> {
    client.credentials().username().map(str::to_string)
}

/// The maintained-packages lookup failed: a static message, so
/// the lookup's own error — which can name the login through the
/// OBS search URL it carries — never surfaces in a log.
pub(crate) const MAINTAINED_PACKAGES_LOOKUP_FAILED: &str = "cannot list maintained packages";

/// The login for the maintained-only poll scope, or `None`
/// when the pass is not maintained-scoped: the shared gate
/// for the maintained resolution, so the OBS-only and the
/// OBS+git resolutions validate the same way. An explicit
/// scope (a CLI package list, a non-empty configured
/// `packages` list), `watch_all_packages` (the broad
/// Factory default), or a config with no Factory target
/// (the maintainer scope bounds the Factory poll only; a
/// Leap-only sweep is bounded by the maintained Leap set
/// in the watcher) resolves to `None` without touching OBS.
/// A missing or invalid login fails the pass: a failed scope
/// read must not scope the poll to nothing or to everything.
/// The login is validated against the server login shape and
/// never goes into an error — a credential, and the error is
/// logged.
pub(crate) fn poll_maintained_login(
    config: &Config,
    packages: Option<&[String]>,
    login: Option<&str>,
) -> Result<Option<String>, String> {
    if packages.is_some()
        || !config.packages.is_empty()
        || config.watch_all_packages
        || !config.has_factory_target()
    {
        return Ok(None);
    }
    let Some(login) = login.filter(|v| !v.trim().is_empty()) else {
        return Err(
            "missing OBS login for the maintained-only poll default: OBS authentication is SSH-only, configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY (or the alias forms), or set watch_all_packages: true to scan all of Factory"
                .to_string(),
        );
    };
    let login = login.trim();
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid GEECTL_OBS_USERNAME: expected a valid OBS username".to_string());
    }
    Ok(Some(login.to_string()))
}

/// The maintained-only poll scope for one pass, with the git
/// leg: the maintained set, the failed git-maintainership
/// reads, and the Factory list the scope fetched. `None` for
/// the set means the pass is not maintained-scoped: then the
/// failures are empty and no Factory list was fetched. A
/// failed OBS lookup resolves to the static
/// [`MAINTAINED_PACKAGES_LOOKUP_FAILED`]: the lookup's own
/// error can name the login (the OBS search URL carries it)
/// and the error is logged, so it never surfaces. A failed
/// Factory list passes through — it names no login. The git
/// leg never fails the resolution: its failures ride in
/// `git_failures` for the coverage merge (see
/// `WatchCoverage::merge_git_scope_failures`).
#[derive(Debug)]
pub(crate) struct PollMaintainedScope {
    pub(crate) maintained: Option<BTreeSet<String>>,
    pub(crate) git_failures: Vec<crate::hygiene::GitScopeFailure>,
    pub(crate) factory_packages: Option<Vec<String>>,
}

/// The same resolution with the maintained packages listed
/// from OBS ∪ git for the authenticated user: the login comes
/// from the OBS client's credentials, never from the
/// environment, so the resolution stays hermetic — the daemon
/// and the CLI commands pass the client they already built.
/// The Factory list the scope fetched is returned so the
/// candidate build reuses it — one Factory read per pass.
/// `gitea` None (no Gitea client) records one leg-level git
/// failure the same way. Pass the client-build error as
/// `gitea_error` when the caller could not build a client, so
/// the failure names the build error instead of the missing
/// token — the same threading as the CLI `--maintainer` path.
pub(crate) fn resolve_poll_maintained_packages_for_obs(
    factory: &FactoryClient<'_>,
    obs: &crate::credential_policy::SshObsClient<'_>,
    gitea: Option<&geectl::gitea::GiteaClient<'_>>,
    gitea_error: Option<&str>,
    config: &Config,
    packages: Option<&[String]>,
) -> Result<PollMaintainedScope, String> {
    let Some(login) =
        poll_maintained_login(config, packages, username_of_obs_client(obs).as_deref())?
    else {
        return Ok(PollMaintainedScope {
            // A CLI list bounds dispatch and submission even when empty.
            maintained: packages.map(|list| list.iter().cloned().collect()),
            git_failures: vec![],
            factory_packages: None,
        });
    };
    // The scope is OBS ∪ git, intersected with Factory (see
    // `crate::feed::resolve_maintainer_scope`). A failed OBS
    // lookup maps to the static failure; a failed Factory list
    // passes through (it names no login).
    // The selection's build error rides as `gitea_error`: a
    // configured token whose client failed to build is a
    // configuration error, not a missing token — the leg-level
    // failure names it. A genuinely absent client keeps the
    // no-token wording.
    let (scope, all) =
        crate::feed::resolve_maintainer_scope(factory, obs, gitea, gitea_error, &login).map_err(
            |e| {
                if e == "maintainer scope lookup failed" {
                    MAINTAINED_PACKAGES_LOOKUP_FAILED.to_string()
                } else if e.starts_with("maintainer scope lookup failed:") {
                    // Auth kind preserved by the marker suffix;
                    // the login stays out of the static text.
                    format!(
                        "{MAINTAINED_PACKAGES_LOOKUP_FAILED}: {}",
                        crate::error::AUTH_REJECTED_MARKER
                    )
                } else {
                    e
                }
            },
        )?;
    Ok(PollMaintainedScope {
        maintained: Some(scope.packages.into_iter().collect()),
        git_failures: scope.git_failures,
        factory_packages: Some(all),
    })
}

/// The candidate packages for one poll pass, in list order:
/// the configured scope (`Config::watched`, so the exclusions
/// always win) plus the maintained-only default when
/// `maintained` is `Some` (an empty `packages` list with
/// `watch_all_packages` off). `None` leaves the candidate
/// list as the configured scope alone: an explicit list, or
/// the broad default.
pub(crate) fn poll_in_scope<'a>(
    candidates: &[&'a str],
    config: &Config,
    maintained: Option<&BTreeSet<String>>,
) -> Vec<&'a str> {
    let scope = config.prepare_scope(ForgeKind::Obs);
    candidates
        .iter()
        .copied()
        .filter(|&p| scope.watched(p))
        .filter(|&p| maintained.is_none_or(|m| m.contains(p)))
        .collect()
}

/// Which discovery sweep a pipeline pass runs: the daemon's
/// scheduled cycle (consumes pending update checks), the
/// one-shot CLI pass (never consumes them), or a requested wake.
#[derive(Clone, Copy, PartialEq)]
pub enum Sweep {
    Scheduled,
    OneShot,
    Requested,
}

#[derive(Debug)]
pub(crate) struct UpdateDiscovery {
    pub(crate) entries: Vec<crate::watcher::QueueEntry>,
    pub(crate) coverage: WatchCoverage,
    /// The pass's entry membership with provenance: an
    /// explicit bound (a CLI package list, or a requested
    /// wake with nothing pending) admits nothing outside
    /// it, GitHub configured involvement included; the
    /// maintained set admits configured involvement
    /// beside it.
    pub(crate) maintained: crate::queue::OwnedEntryMembership,
}

/// The packages a set of git-scope failures affects,
/// prepared once for per-check questions: a failure naming
/// packages affects those; a failure naming none affects
/// every Factory package (the scope it could not read), or
/// nothing when the Factory list itself is unknown.
pub(crate) fn git_failure_affected_packages<'a>(
    failures: impl IntoIterator<Item = &'a crate::hygiene::GitScopeFailure>,
    factory_packages: Option<&'a [String]>,
) -> std::collections::HashSet<&'a str> {
    let mut affected = std::collections::HashSet::new();
    for failure in failures {
        if failure.packages.is_empty() {
            if let Some(all) = factory_packages {
                affected.extend(all.iter().map(String::as_str));
            }
        } else {
            affected.extend(failure.packages.iter().map(String::as_str));
        }
    }
    affected
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_updates(
    obs: &crate::credential_policy::SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    dry_run: &DryRun,
    sweep: Sweep,
    gitea: Option<&geectl::gitea::GiteaClient<'_>>,
    gitea_error: Option<&str>,
    scope_git_failures: &[crate::hygiene::GitScopeFailure],
) -> Result<UpdateDiscovery, String> {
    // Pending checks consume only in the namespace they were
    // queued in: live checks on the live store, dry-run checks
    // on the shadow store. A mismatch consumes nothing.
    let consume = sweep != Sweep::OneShot
        && queue.check_instance.is_some()
        && packages.is_none()
        && queue.namespace_matches(dry_run)
        && !config.report_only
        && !config.kill_switch;
    let (mut pending, stale): (Vec<_>, Vec<_>) = queue
        .update_checks
        .iter()
        .filter(|c| consume && c.outcome == Outcome::Pending)
        .cloned()
        .partition(|c| Some(&c.instance) == queue.check_instance.as_ref());
    if sweep == Sweep::Requested {
        pending.truncate(1);
    }
    if !stale.is_empty() {
        let results: Vec<_> = stale
            .iter()
            .map(|c| (c.id, Outcome::InstanceChanged))
            .collect();
        queue
            .save_checks(dry_run, &results)
            .map_err(|e| e.to_string())?;
    }
    if sweep == Sweep::Requested && pending.is_empty() {
        let (entries, coverage) = watcher.check_packages(&[], &config.package_overrides);
        return Ok(UpdateDiscovery {
            entries,
            coverage,
            maintained: crate::queue::OwnedEntryMembership::Explicit(BTreeSet::new()),
        });
    }
    let stop_discovery = |queue: &mut Queue, message: String, results: Vec<(u64, Outcome)>| {
        let noted = crate::error::take_auth_rejection();
        let rejected = noted.is_some() || crate::error::auth_rejection_reason(&message).is_some();
        if !results.is_empty()
            && let Err(e) = queue.save_checks(dry_run, &results)
        {
            if !rejected {
                return Err(e.to_string());
            }
            eprintln!("cannot save discovery before stopping: {e}");
        }
        Err(if rejected {
            crate::error::auth_rejected_error("update discovery")
        } else {
            message
        })
    };
    let scope_error = |queue: &mut Queue, message: String| {
        stop_discovery(
            queue,
            message,
            pending
                .iter()
                .map(|c| (c.id, Outcome::ScopeFailed))
                .collect(),
        )
    };
    // Explicit CLI packages bypass the maintained default; wakes must resolve normal scope.
    let poll_packages = if sweep == Sweep::Requested {
        None
    } else {
        packages
    };
    let scope = match resolve_poll_maintained_packages_for_obs(
        factory,
        obs,
        gitea,
        gitea_error,
        config,
        poll_packages,
    ) {
        Ok(scope) => scope,
        Err(e) => return scope_error(queue, e),
    };
    let maintained = scope.maintained.as_ref();
    let watch_scope = config.prepare_scope(ForgeKind::Obs);
    let rejected = scope
        .git_failures
        .iter()
        .chain(scope_git_failures)
        .find(|failure| crate::error::auth_rejection_reason(&failure.error).is_some());
    if rejected.is_some() || crate::error::auth_rejection_noted() {
        // The rejected failure's affected packages prepared
        // once: the pending filter asks per check, never
        // re-scanning the failure's list (or the whole Factory
        // list, when the failure names no packages) per check.
        let rejected_affected = rejected.map(|failure| {
            git_failure_affected_packages([failure], scope.factory_packages.as_deref())
        });
        // A requested wake resolves scope for one check. A poll can also contain
        // unrelated packages whose probes have not run yet.
        let results = pending
            .iter()
            .filter(|c| {
                sweep == Sweep::Requested
                    || (watch_scope.watched(&c.package)
                        && !maintained.is_some_and(|packages| packages.contains(&c.package))
                        && rejected_affected
                            .as_ref()
                            .is_some_and(|affected| affected.contains(c.package.as_str())))
            })
            .map(|c| (c.id, Outcome::ScopeFailed))
            .collect();
        return stop_discovery(queue, crate::error::AUTH_REJECTED_MARKER.into(), results);
    }
    let candidates: Vec<_> = pending
        .iter()
        .filter(|c| checks::supported(config) && checks::valid(&c.package))
        .map(|c| c.package.as_str())
        .collect();
    // Narrow a wake only after establishing the same membership as a normal poll.
    let fetched;
    let leap_listed;
    let list = if let Some(list) = poll_packages {
        list
    } else if !config.packages.is_empty() {
        &config.packages
    } else if !config.has_factory_target() {
        // No Factory target: the Factory package list is not
        // sweep input. The listed Leap packages are the
        // sweep list; discovered packages inside the
        // maintained Leap set join it in the watcher, which
        // bounds the Leap checks by that set.
        let mut listed: Vec<String> = Vec::new();
        for entry in &config.leap_cves {
            if !listed.contains(&entry.package) {
                listed.push(entry.package.clone());
            }
        }
        leap_listed = listed;
        &leap_listed
    } else if let Some(all) = &scope.factory_packages {
        all
    } else {
        fetched = match factory.list_packages() {
            Ok(all) => all,
            Err(e) => {
                return scope_error(queue, format!("cannot list Factory packages: {e}"));
            }
        };
        &fetched
    };
    let names: Vec<_> = list.iter().map(String::as_str).collect();
    let in_scope = poll_in_scope(&names, config, maintained);
    let in_scope_set: std::collections::HashSet<&str> = in_scope.iter().copied().collect();
    let requested: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|p| in_scope_set.contains(p))
        .collect();
    let requested_set: std::collections::HashSet<&str> = requested.iter().copied().collect();
    let candidates_set: std::collections::HashSet<&str> = candidates.iter().copied().collect();
    let poll = if sweep == Sweep::Requested {
        &requested
    } else {
        &in_scope
    };
    let (entries, mut coverage, rejected) =
        watcher.check_packages_with_auth(poll, &config.package_overrides);

    // The git leg's failures degrade the coverage: the scope is
    // partial, never empty — the OBS packages still resolved, so
    // the sweep ran; the verdict only says the git leg did not.
    // The `--maintainer` scope's own failures ride in
    // `scope_git_failures` (the main path resolves that scope
    // before the run); the daemon passes none.
    // One merge for both scopes, so the collapsed warning
    // counts every failed project once in one line.
    let git_failures: Vec<_> = scope
        .git_failures
        .iter()
        .chain(scope_git_failures)
        .cloned()
        .collect();
    coverage.merge_git_scope_failures(&git_failures);

    // Queue admission can stop on authentication after the watcher has finished.
    log_discovery_coverage(&coverage);
    if crate::error::auth_rejection_noted() {
        let results = pending
            .iter()
            .filter(|c| Some(c.package.as_str()) == rejected)
            .map(|c| (c.id, Outcome::Failed))
            .collect();
        return stop_discovery(queue, crate::error::AUTH_REJECTED_MARKER.into(), results);
    }

    // The exclusions apply even to the full-Factory list, and the
    // maintained-only default applies to the entries too: the
    // watcher must not hand the queue a package the scope pass
    // did not admit.
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|e| watch_scope.watched(&e.package))
        .filter(|e| maintained.is_none_or(|m| m.contains(&e.package)))
        .collect();

    // Feed the watcher entries into the queue. In dry-run the queue
    // evaluates the dedup rules and records the decision for each
    // candidate in the shadow store; in live mode it enqueues and
    // the live state file is written — unless the loop below fails
    // loudly on an auth rejection, which returns before `save`;
    // the next run re-derives the entries that were dropped.
    // Membership sets prepared once: the outcome map asks per
    // pending check, never re-scanning entries, notes, or the
    // candidate lists per check.
    let in_flight_packages: std::collections::HashSet<&str> = queue
        .entries()
        .iter()
        .filter(|e| e.status == "pending" || e.status == "in_progress")
        .map(|e| e.package.as_str())
        .collect();
    let skip_notes: std::collections::HashSet<&str> = coverage
        .notes
        .iter()
        .filter(|note| note.override_applied == crate::watcher::OverrideKind::Skip)
        .map(|note| note.package.as_str())
        .collect();
    let non_registry_notes: std::collections::HashSet<&str> = coverage
        .notes
        .iter()
        .filter(|note| note.override_applied != crate::watcher::OverrideKind::Registry)
        .map(|note| note.package.as_str())
        .collect();
    let coverage_packages: std::collections::HashSet<&str> = coverage
        .packages
        .iter()
        .map(|p| p.package.as_str())
        .collect();
    // The git failures' affected packages and the coverage
    // verdict's undetermined packages, prepared once like the
    // sets above: the outcome map asks per pending check,
    // never re-scanning the failure lists, the Factory list,
    // or the undetermined list per check.
    let git_failure_affected =
        git_failure_affected_packages(&scope.git_failures, scope.factory_packages.as_deref());
    let undetermined_packages: std::collections::HashSet<&str> = match &coverage.verdict {
        crate::discovery::CoverageVerdict::Partial { undetermined, .. } => {
            undetermined.iter().map(String::as_str).collect()
        }
        _ => std::collections::HashSet::new(),
    };
    let mut results: Vec<_> = pending
        .iter()
        .map(|c| {
            let outcome = if !requested_set.contains(c.package.as_str()) {
                // A failed Git lookup can leave an otherwise eligible package out of membership.
                if watch_scope.watched(&c.package)
                    && candidates_set.contains(c.package.as_str())
                    && git_failure_affected.contains(c.package.as_str())
                {
                    Outcome::ScopeFailed
                } else {
                    Outcome::OutsideScope
                }
            } else if in_flight_packages.contains(c.package.as_str()) {
                Outcome::InFlight
            } else if skip_notes.contains(c.package.as_str()) {
                // Skips have no probe, so Git failures can mark even OBS-confirmed
                // skips undetermined.
                Outcome::Overridden
            } else if undetermined_packages.contains(c.package.as_str()) {
                // A discarded candidate can leave a track note even when the authority failed.
                Outcome::Failed
            } else if non_registry_notes.contains(c.package.as_str()) {
                Outcome::Overridden
            } else if !coverage_packages.contains(c.package.as_str()) {
                Outcome::Failed
            } else {
                Outcome::Current
            };
            (c.id, outcome)
        })
        .collect();
    let before = (!pending.is_empty()).then(|| queue.begin_discovery());
    // First pending check per package, prepared once: the
    // entry loop asks per entry.
    let mut pending_by_package: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    for (index, check) in pending.iter().enumerate() {
        pending_by_package
            .entry(check.package.as_str())
            .or_insert(index);
    }
    let mut handled: BTreeSet<(usize, crate::target::Target)> = BTreeSet::new();
    let mut auth_error = None;
    // The by-package entry index prepared once: the requested
    // sweep asks per entry, never re-scanning every entry per
    // requested entry. It refreshes per entry — `Queue::add`
    // grows the queue in this loop, and the appended entries
    // index instead of scanning.
    let mut entry_index = EntryIndex::prepare(queue);
    for (index, entry) in entries.iter().enumerate() {
        entry_index.refresh(queue);
        let package = entry.package.as_str();
        let declined = |old: &QueueEntry| {
            old.parks_decline(
                package,
                "",
                &entry.upstream_version,
                entry.kind,
                &entry.target,
            )
        };
        let check = pending_by_package
            .get(package)
            .copied()
            .filter(|_| requested_set.contains(package));
        // An embargoed entry always reaches Queue::add: the
        // in-flight and requested-sweep continues below would
        // swallow the held entry and leave a pre-queued
        // sibling dispatchable while the marking stands.
        if let Some(i) = check
            && !entry.embargoed
        {
            if !handled.insert((i, entry.target.clone())) || results[i].1 == Outcome::InFlight {
                continue;
            }
            // Scheduled polls always use Queue::add, including its late-decline handling.
            if sweep == Sweep::Requested
                && entry_index.any_for_package(queue, package, |old| {
                    declined(old)
                        || (old.target == entry.target
                            && old.matches_work_item_target(&entry.target, package, "")
                            && old.sr_id.is_some()
                            && !crate::version::is_newer(
                                &entry.upstream_version,
                                &old.upstream_version,
                            ))
                })
            {
                if results[i].1 != Outcome::Queued {
                    results[i].1 = Outcome::Filed;
                }
                continue;
            }
        }
        // The devel-version check reads the devel-packages index,
        // which needs Gitea credentials: missing credentials fail
        // closed in `Queue::add` (an unchecked candidate must not
        // queue as a false update), while a transient failure logs
        // loudly and skips that check (fail-open for this check
        // only — a hiccup must not drop the package).
        let devel_version = |pkg: &str| match obs.devel_version(pkg) {
            Ok(version) => Ok(version),
            Err(e) if devel_credentials_unavailable(&e) => Err(e),
            Err(e) => {
                eprintln!("warning: devel version check failed for {pkg}: {e}");
                Ok(None)
            }
        };
        // The open-SR check is fail-closed for a non-auth failure:
        // `Queue::add` skips the package instead of queueing it on an
        // unchecked dedup. Without OBS credentials geectl refuses the
        // check before any request (a MissingCredentials refusal
        // naming its own `GEECTL_OBS_*` variables, which freshcrab
        // reads too),
        // so without them an error here is the normal no-credentials
        // case, and skipping is the safe answer until credentials are
        // provided. An auth failure (rotated or expired credentials)
        // is different: it would strike every candidate, so
        // `Queue::add` returns it as an error and the run fails
        // loudly below instead of exiting 0 with an empty batch.
        // The refusal is `MissingCredentials`: the search refuses without auth
        // after building its URL, and a Bearer token is auth — no username
        // is involved (geectl `has_auth` accepts Basic and Bearer alike).
        // The error passes through verbatim.
        let skipped = std::cell::Cell::new(Outcome::Deferred);
        let has_open_sr = |pkg: &str| {
            let result = obs.has_open_sr(pkg);
            skipped.set(match result {
                Ok(true) => Outcome::InFlight,
                Ok(false) => Outcome::Deferred,
                Err(_) => Outcome::Failed,
            });
            result
        };
        // The devel-package lookup names the renamed target for the
        // open-SR check: the submit request targets the devel
        // project under the devel name, so the Factory name misses
        // an open SR for a renamed target. A transiently failed
        // lookup falls back to the Factory name (fail-open, like
        // the devel-version check above): the check still runs,
        // just under the Factory name. Missing credentials fail
        // closed in `Queue::add` instead of falling back unchecked.
        let devel_package = |pkg: &str| match obs.devel_project(FACTORY_PROJECT, pkg) {
            Ok(Some(record)) => Ok(Some(record.package)),
            Ok(None) => Ok(None),
            Err(e) if devel_credentials_unavailable(&e) => Err(e),
            Err(e) => {
                eprintln!("warning: devel package lookup failed for {pkg}: {e}");
                Ok(None)
            }
        };
        // Queue entries are keyed by (target, package,
        // instance): a live entry for another target coexists
        // with this one, and `Queue::add` dedups within the
        // target only.
        // The devel/open-SR dedup is Factory filing dedup: a
        // Leap entry files a maintenance update, and its dedup
        // is the changelog policy that produced it plus the
        // open-incident check at filing time.
        let dedup = if entry.target.is_leap() {
            DedupChecks::none()
        } else {
            DedupChecks {
                devel_version: Some(&devel_version),
                devel_package: Some(&devel_package),
                has_open_sr: Some(&has_open_sr),
            }
        };
        // A Leap entry is admitted marked testing: Leap filings
        // hold for review until live Leap filing is proven. The
        // hold itself is the target's, not the mark's
        // (`testing_hold_applies` holds every Leap entry whatever
        // run files it, so one left in the queue across a restart
        // onto a non-testing Factory run cannot file live even
        // after a filing-drop cleared the mark); the mark keeps
        // the held filing on the review surface from admission.
        // An exact approval or graduation releases it, as for any
        // held filing.
        let mut admitted = QueueEntry::new(
            package,
            &entry.factory_version,
            &entry.upstream_version,
            &entry.source,
            &entry.target,
            entry.kind,
        )
        .with_cves(entry.cves.clone())
        // The embargo verdict carries explicitly: reconstructing
        // the admitted entry without it would silently make an
        // embargoed entry public and dispatchable.
        .with_embargoed(entry.embargoed);
        admitted.testing = entry.target.is_leap();
        match queue.add(admitted, dedup, dry_run) {
            Ok(added) => {
                if let Some(i) = check {
                    entry_index.refresh(queue);
                    let outcome = if added.is_some() {
                        Outcome::Queued
                    } else if entry_index.any_for_package(queue, package, |old| {
                        old.status == "escalated" && declined(old)
                    }) {
                        Outcome::Escalated
                    } else {
                        skipped.get()
                    };
                    // One check can queue several targets; a
                    // queued target is the check's outcome even
                    // when a sibling target deferred.
                    if results[i].1 != Outcome::Queued || outcome == Outcome::Queued {
                        results[i].1 = outcome;
                    }
                }
            }
            Err(e) => {
                if let Some(i) = check {
                    results[i].1 = Outcome::AuthRejected;
                }
                // `Queue::add` only propagates auth rejections (every other
                // check failure is a fail-closed skip inside `add`).
                let _ = crate::error::take_auth_rejection();
                let error = format!(
                    "OBS {} ({e}); stopping — check {OBS_CREDENTIAL_SOURCES}",
                    crate::error::AUTH_REJECTED_MARKER
                );
                if pending.is_empty() {
                    return Err(error);
                }
                auth_error = Some(error);
                // Checks without a candidate are final. A duplicate in the tail may be final too.
                let mut deferred: BTreeSet<_> =
                    entries[index + 1..].iter().map(|e| &e.package).collect();
                for entry in &entries[..=index] {
                    deferred.remove(&entry.package);
                }
                results = results
                    .into_iter()
                    .zip(&pending)
                    .filter_map(|(result, check)| {
                        (!deferred.contains(&check.package)).then_some(result)
                    })
                    .collect();
                coverage.packages.retain(|p| !deferred.contains(&p.package));
                break;
            }
        }
    }
    // Refreshing an entry clears its source states; a requested sweep has no later save.
    record_coverage_states(queue, &coverage, dry_run);
    let saved = queue.save_discovery(dry_run, &results, before);
    if let Some(error) = auth_error {
        if let Err(e) = saved {
            eprintln!("cannot save discovery before stopping: {e}");
        }
        return Err(error);
    }
    saved.map_err(|e| e.to_string())?;

    Ok(UpdateDiscovery {
        entries,
        coverage,
        // A CLI list bounds the pass; a requested wake
        // resolves the normal maintained scope instead.
        maintained: match scope.maintained {
            None => crate::queue::OwnedEntryMembership::Unbounded,
            Some(set) if sweep != Sweep::Requested && packages.is_some() => {
                crate::queue::OwnedEntryMembership::Explicit(set)
            }
            Some(set) => crate::queue::OwnedEntryMembership::Maintained(set),
        },
    })
}

pub(crate) fn log_discovery_coverage(coverage: &WatchCoverage) {
    // Warnings are log text only, never an auth
    // classification: a typed rejection was already noted
    // at its presentation site (confirm/date/collector in
    // the sweep, guarded OBS reads, git-scope reads), and
    // an unauthenticated 401 warning carries the bare
    // status text a marker scan would misread as a
    // rejected credential that was never presented.
    for warning in &coverage.warnings {
        eprintln!("updater discovery: {warning}");
    }
    // CSAF corroboration evidence for the listed public Leap
    // CVEs judged unfixed: public ids only (an embargoed
    // package fetches nothing and carries no record), beside
    // the changelog rule that decided the queueing.
    for record in &coverage.csaf {
        eprintln!(
            "updater discovery: {} for {} on leap-{}: {}",
            record.cve, record.package, record.leap_version, record.verdict
        );
    }
    // The maintained Leap scope (testing mode, or a
    // maintained-bound sweep): the maintained set read
    // through geectl's leaf, judged against the sweep and
    // the listed CVEs.
    for scope in &coverage.maintained_scope {
        eprintln!("updater discovery: {}", scope.log_line());
    }
    // The bounded CSAF discovery scan (testing mode): hits
    // admitted inside the maintained set and the scope
    // bound, completeness, and the
    // watermark progress. Incomplete is loud here, never a
    // silent no-discovered-CVEs.
    if let Some(discovery) = &coverage.csaf_discovery {
        eprintln!("updater discovery: {}", discovery.log_line());
    }
    // Override notes are stderr-visible in every mode, not only in
    // the report-only feed: a dispatcher run prints no feed, so
    // without this a skip would be silent there.
    for note in &coverage.notes {
        // An embargo hold note names no package on stderr:
        // the log is not an operator-only surface, and which
        // package carries an undisclosed CVE is embargoed
        // detail. The operator feed keeps the package.
        if note.reason == crate::queue::EMBARGO_HOLD_REASON {
            eprintln!(
                "updater discovery: override {}: {}",
                note.override_applied, note.reason
            );
        } else {
            eprintln!(
                "updater discovery: override {} for {}: {}",
                note.override_applied, note.package, note.reason
            );
        }
    }
    match &coverage.verdict {
        crate::discovery::CoverageVerdict::Complete => {
            eprintln!(
                "updater discovery: coverage Complete, {} package(s) checked",
                coverage.checked
            );
        }
        crate::discovery::CoverageVerdict::CompleteExceptDeliberate(skips) => {
            eprintln!(
                "updater discovery: coverage Complete except deliberate skips: {}",
                skips.join(", ")
            );
        }
        crate::discovery::CoverageVerdict::Partial { lost, undetermined } => {
            eprintln!(
                "updater discovery: coverage Partial, {} package(s) checked, lost sources: {}, undetermined packages: {}",
                coverage.checked,
                lost.join(", "),
                undetermined.join(", ")
            );
        }
    }
}

impl<'h, 'o> PipelineGateSource<'h, 'o> {
    pub(crate) fn new(
        obs: &'o crate::credential_policy::SshObsClient<'h>,
        identities: InstanceIdentities,
        reviewer_discovery: Option<ReviewerDiscoveryRecord>,
        instance_obs: std::collections::HashMap<
            String,
            &'o crate::credential_policy::SshObsClient<'h>,
        >,
        filing_alias: Option<String>,
    ) -> Self {
        if reviewer_discovery.is_none() {
            eprintln!(
                "dispatch gate: no reviewer-discovery record: contributor items cannot be matched, other-authored items read as foreign"
            );
        }
        let gate_discovery = reviewer_discovery
            .as_ref()
            .map(|record| PreparedGateDiscovery::prepare(record, &Default::default()));
        PipelineGateSource {
            obs,
            identities,
            reviewer_discovery,
            gate_discovery,
            listed_unknowns: std::collections::BTreeSet::new(),
            devel_resolutions: std::collections::BTreeMap::new(),
            devel_cache: std::cell::RefCell::new(std::collections::HashMap::new()),
            gate_reviews: std::cell::RefCell::new(None),
            instance_obs,
            filing_alias,
        }
    }

    /// The durable unknown-items list's (alias, key) pairs, for
    /// the gate's listed-unknown exemption (see
    /// `listed_unknowns`).
    pub(crate) fn with_listed_unknowns(
        mut self,
        listed_unknowns: std::collections::BTreeSet<(String, String)>,
    ) -> Self {
        self.listed_unknowns = listed_unknowns;
        self.gate_discovery = self
            .reviewer_discovery
            .as_ref()
            .map(|record| PreparedGateDiscovery::prepare(record, &self.listed_unknowns));
        self
    }

    /// The filing-instance devel resolutions, for the gate's
    /// devel reuse (see `devel_resolutions`).
    pub(crate) fn with_devel_resolutions(
        mut self,
        devel_resolutions: std::collections::BTreeMap<String, Option<(String, String)>>,
    ) -> Self {
        self.devel_resolutions = devel_resolutions;
        self
    }

    /// The devel (project, package) for one entry's package: the
    /// filing-instance resolution the discovery scope already read
    /// when the entry files on the filing instance, else the
    /// per-run cache for the entry's instance, else one forge read
    /// (cached for the run). A queued package's devel name is one
    /// fact per (instance, package) per run — the scope, the gate
    /// and a repeated gate evaluation never read it twice. A
    /// package the scope could not resolve still reads here: the
    /// scope's failure may be transient, so a map miss falls
    /// through to the read instead of failing the gate closed.
    /// A failed read is never cached: only `Ok` results land in
    /// the cache.
    pub(crate) fn devel_project(
        &self,
        entry: &QueueEntry,
        package: &str,
        obs: &crate::credential_policy::SshObsClient<'_>,
    ) -> Result<Option<(String, String)>, geectl::error::GeectlError> {
        let alias = if entry.instance.is_empty() {
            self.filing_alias.clone().unwrap_or_default()
        } else {
            entry.instance.clone()
        };
        if Some(alias.as_str()) == self.filing_alias.as_deref()
            && let Some(resolved) = self.devel_resolutions.get(package)
        {
            return Ok(resolved.clone());
        }
        if let Some(cached) = self
            .devel_cache
            .borrow()
            .get(&(alias.clone(), package.to_string()))
        {
            return Ok(cached.clone());
        }
        let resolved = obs
            .devel_project(FACTORY_PROJECT, package)?
            .map(|record| (record.project, record.package));
        self.devel_cache
            .borrow_mut()
            .insert((alias, package.to_string()), resolved.clone());
        Ok(resolved)
    }

    /// The OBS client for one entry's preflight reads, resolved
    /// the way the gateway resolves a filing: the entry's
    /// instance client; for an untagged entry the filing
    /// instance's client when one is known, else the pipeline's
    /// own (default) client. A tagged entry with no client is an
    /// error: the gate fails closed for that entry instead of
    /// reading on the default client.
    pub(crate) fn obs_for_entry(
        &self,
        entry: &QueueEntry,
    ) -> Result<&'o crate::credential_policy::SshObsClient<'h>, String> {
        if entry.instance.is_empty() {
            if let Some(alias) = &self.filing_alias
                && let Some(client) = self.instance_obs.get(alias)
            {
                return Ok(client);
            }
            return Ok(self.obs);
        }
        match self.instance_obs.get(&entry.instance) {
            Some(client) => Ok(client),
            None => Err(format!(
                "cannot read gate inputs for {}: no OBS client for instance {:?}",
                entry.package, entry.instance
            )),
        }
    }

    /// The acting login for an instance: the Signature
    /// username its own client authenticates as (OBS
    /// authentication is SSH-only). The default
    /// instance falls back to the pipeline's own client; any
    /// other instance without a client has no login, so its
    /// records read as
    /// foreign, never as the default user's.
    pub(crate) fn client_username(&self, instance: &str) -> Option<String> {
        if let Some(client) = self.instance_obs.get(instance) {
            return username_of_obs_client(client);
        }
        if instance.is_empty() || Some(instance) == self.filing_alias.as_deref() {
            return username_of_obs_client(self.obs);
        }
        None
    }

    /// Whether a discovery record instance is in scope for the
    /// gate: the entry's own instance when tagged, the filing
    /// instance when the entry is unlabeled, every instance when
    /// neither is known. Only the entry instance's buckets count
    /// — a contributor item or an outage on another instance is
    /// that instance's state, not this entry's, and must not
    /// INCOMING-gate a filing on the first. The synthetic unknown
    /// filing leg needs no special case: it exists only when no
    /// enumerated instance matches the filing URL, and then the
    /// filing alias is unknown too, so scope is already
    /// everything.
    pub(crate) fn instance_in_gate_scope(&self, entry: &QueueEntry, alias: &str) -> bool {
        let scope = if entry.instance.is_empty() {
            self.filing_alias.as_deref()
        } else {
            Some(entry.instance.as_str())
        };
        match scope {
            None => true,
            Some(scope) => alias == scope,
        }
    }
}

impl GateSource for PipelineGateSource<'_, '_> {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        let mut input_errors: Vec<String> = Vec::new();
        // A reviewer-discovery record is required: without it the
        // contributor buckets are unknown, so the gate would PROCEED
        // where a partial record would CheckFailed — a total
        // discovery failure must fail closed, never read as "nothing
        // pending". (A stale stored record is never substituted:
        // `discovery_for_gate` returns the fresh record only.)
        if self.reviewer_discovery.is_none() {
            input_errors.push(
                "reviewer discovery: no record: contributor items cannot be matched".to_string(),
            );
        }
        // The acting OBS identity, per instance: a login on one
        // instance never proves authorship on another. When
        // discovery resolved no identity for an instance, the
        // pipeline's own credentials name its user there; an
        // instance discovery never saw has no identity at all, so
        // its records read as foreign, never own.
        let obs_user_for = |instance: &str| -> Option<String> {
            match self.identities.get(instance) {
                Some((Some(user), _)) => Some(user.clone()),
                Some((None, _)) => self.client_username(instance),
                None => None,
            }
        };
        // The OBS client for this entry's preflight reads,
        // resolved the way the gateway resolves a filing (see
        // `obs_for_entry`): a tagged entry with no client fails
        // the gate closed for that entry instead of reading on
        // the default client.
        let obs = match self.obs_for_entry(entry) {
            Ok(obs) => obs,
            Err(message) => {
                input_errors.push(message);
                return Ok(GateInput {
                    package: package.to_string(),
                    input_errors,
                    ..GateInput::default()
                });
            }
        };
        // Without a devel project there is nothing to gate
        // against: the worker escalates NoDevelProject, so the
        // gate must not CHECK-FAILED a package that simply has no
        // devel project. A failed lookup is different: the gate
        // cannot read its inputs, so it fails closed.
        let (devel_project, devel_package) = match self.devel_project(entry, package, obs) {
            Ok(Some((project, devel_package))) => (project, devel_package),
            Ok(None) => {
                return Ok(GateInput {
                    package: package.to_string(),
                    devel_scmsync: Some(false),
                    input_errors,
                    ..GateInput::default()
                });
            }
            Err(e) => {
                // An auth failure aborts the run: rotated
                // credentials must not gate/skip every package
                // with a green exit (see `GateError::Auth`).
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("devel project lookup failed: {e}")));
                }
                // Chain the devel error after the discovery error
                // pushed above: a fresh GateInput here would drop
                // it, and CheckFailed would keep only the devel
                // half of the context.
                input_errors.push(format!("devel project lookup failed: {e}"));
                return Ok(GateInput {
                    package: package.to_string(),
                    input_errors,
                    ..GateInput::default()
                });
            }
        };
        // Landed: devel already at or past the entry's upstream
        // version (EVR >=, the shared landed predicate).
        // The Factory version is the old one in the normal
        // pre-update state (devel == Factory == old), so comparing
        // against it would STOP every package; an already-landed
        // new devel would read as not landed instead. The version
        // comes from the spec read below, not a second devel
        // lookup: the devel resolution is already known here, so
        // re-reading it through `devel_version` would re-fetch
        // the Factory meta the scope already resolved. The version
        // is the canonical macro-expanded read: a `Version:
        // %{version}` resolves against the spec's own `%define`,
        // where geectl's `devel_version` read the literal macro
        // reference — the expanded version is the one the gate
        // judges landed on.
        let spec_file = format!("{devel_package}.spec");
        let spec = match crate::error::guarded_geectl(|| {
            obs.cat(&devel_project, &devel_package, &spec_file, None)
        }) {
            Ok(spec) => Some(spec),
            // A 404 is a fact (the package is not in devel yet),
            // never an error — like the .changes read below: a
            // new package proceeds to the worker instead of
            // blocking dispatch on an input error.
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!(
                        "cannot read {devel_project}/{devel_package}/{spec_file}: {e}"
                    )));
                }
                input_errors.push(format!(
                    "cannot read {devel_project}/{devel_package}/{spec_file}: {e}"
                ));
                None
            }
        };
        // Landed judges the devel EVR, epoch included: a
        // devel spec at `Epoch: 1, Version: 0.9` has
        // landed past a `2.0` candidate. The version read
        // stays the macro-expanded one; a malformed epoch
        // is unjudgeable and never landed.
        let landed = match spec.as_deref() {
            Some(spec) => match crate::version::parse_spec_evr(spec) {
                Ok(evr) => crate::version::landed_at_or_past(
                    &format!("{}:{}", evr.epoch, evr.version),
                    &entry.upstream_version,
                ),
                Err(error) => {
                    // An unjudgeable devel EVR (conditional
                    // or malformed Epoch/Version tag) may
                    // already sit past the candidate:
                    // dispatch must not proceed on an empty
                    // input-error set.
                    input_errors.push(format!(
                        "cannot judge EVR in {devel_project}/{devel_package}/{spec_file}: {error}"
                    ));
                    false
                }
            },
            None => false,
        };
        // .changes readability (preflight check 1): a failed read
        // fails the gate closed; a 404 is a fact (the package is
        // not in devel yet), never an error.
        let changes_file = format!("{devel_package}.changes");
        match crate::error::guarded_geectl(|| {
            obs.cat(&devel_project, &devel_package, &changes_file, None)
        }) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!(
                        "cannot read {devel_project}/{devel_package}/{changes_file}: {e}"
                    )));
                }
                input_errors.push(format!(
                    "cannot read {devel_project}/{devel_package}/{changes_file}: {e}"
                ));
            }
        }
        // Scmsync + reviewer role (preflight checks 4-5).
        let devel_scmsync = match obs.project_has_scmsync(&devel_project) {
            Ok(has) => Some(has),
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("scmsync lookup failed: {e}")));
                }
                input_errors.push(format!("scmsync lookup failed: {e}"));
                None
            }
        };
        // The reviewer role is read on the entry's instance
        // (`obs`, the per-entry client resolved above via
        // `obs_for_entry`), so only the entry instance's acting
        // identity filters it: a login that is the user on another
        // instance never proves the holder is self here. An
        // unlabeled entry reads the filing instance. The fallback
        // is the entry client's own username (the pipeline's OBS
        // credentials), so it is an entry-instance identity too.
        let mut filing_users: Vec<String> = Vec::new();
        let self_alias = if entry.instance.is_empty() {
            self.filing_alias.as_deref()
        } else {
            Some(entry.instance.as_str())
        };
        if let Some(alias) = self_alias
            && let Some(user) = obs_user_for(alias)
        {
            filing_users.push(user);
        }
        let filing_user_set: std::collections::HashSet<&str> =
            filing_users.iter().map(String::as_str).collect();
        let reviewer_role = match obs.reviewers(&devel_project, &devel_package) {
            Ok(holders) => {
                let others: Vec<&str> = holders
                    .iter()
                    .map(String::as_str)
                    .filter(|holder| !filing_user_set.contains(holder))
                    .collect();
                if others.is_empty() {
                    ReviewerRoleRead::None
                } else {
                    ReviewerRoleRead::Present(others.join(", "))
                }
            }
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("reviewer lookup failed: {e}")));
                }
                ReviewerRoleRead::Unknown(e.to_string())
            }
        };
        // A partial discovery never reads as complete: empty
        // buckets from an UNKNOWN or truncated leg — or with
        // unreadable items — are not "nothing pending". The same
        // fail-closed conditions as `ReviewerDiscovery::check_complete`,
        // over the stored record's leg strings. Listed unknowns are
        // the exception: a listed item is a recorded known-unknown,
        // so it does not fail the gate — but only when this run's
        // reason is stable (see below); a transient reason keeps
        // failing until the item is reclassified. Only unlisted or
        // transiently unknown items fail closed.
        // This applies only on the
        // filing instance, when it is known: partiality on another
        // instance means that instance's buckets are incomplete,
        // not this package's filing state — a second instance's
        // outage must not gate every package filed on the first.
        // The filing instance is the one the SR goes to, so its
        // buckets are the ones that must be whole. When the filing
        // instance is unknown (`filing_alias` None) there is no
        // instance to scope to, so every instance fails closed as
        // before. Partiality on a non-filing instance is still
        // logged loudly once per run by reviewer discovery itself
        // ("incomplete: nothing pending cannot be read from this
        // run") and by the watcher coverage verdict — it is not
        // silent, it just does not block this filing.
        if let Some(discovery) = &self.gate_discovery {
            // A package whose devel name could not be resolved
            // this run fails closed on its own: the scope may have
            // dropped its contributor rows, so the gate must not
            // PROCEED over them — but only that package waits, not
            // the whole batch.
            if discovery.unresolved_devel_packages.contains(package) {
                input_errors.push(format!(
                    "reviewer discovery: devel name for {package} could not be resolved: the scope may have dropped its contributor rows"
                ));
            }
            for instance in &discovery.instances {
                if self.instance_in_gate_scope(entry, &instance.alias) {
                    input_errors.extend(instance.errors.iter().cloned());
                }
            }
        }
        // Contributor items for this package, from the
        // reviewer-discovery record's buckets A, B, C, GitHub and
        // GitLab: a bucket-C Gitea PR is a contributor's submission
        // on a scmsync devel repo awaiting the user's review, and a
        // GitHub or GitLab bucket item is a contributor's submission
        // on that forge awaiting the user's review, so they gate
        // INCOMING like the OBS buckets do. A bucket item
        // names its devel package, so it matches the Factory name
        // or the devel name: comparing to the Factory name only
        // misses renamed devel packages. Only the filing
        // instance's buckets count — a contributor item on
        // another instance is that instance's state, not this
        // filing's, and must not INCOMING-gate a filing on the
        // first. When the filing instance is unknown (None)
        // there is nothing to scope to, so every instance reads
        // as before. An empty package cannot be proven
        // irrelevant: the target was unparsable, so the item
        // matches (fails closed) — filing over it would submit
        // on top of an unknown in-flight update. Positions merge
        // in bucket chain order; a primary-host item sits in both
        // its single field and its per-host map entry, so each
        // reference lists once, first occurrence wins.
        let mut contributor: Vec<String> = Vec::new();
        if let Some(discovery) = &self.gate_discovery {
            let mut seen = std::collections::HashSet::new();
            for instance in &discovery.instances {
                if !self.instance_in_gate_scope(entry, &instance.alias) {
                    continue;
                }
                let mut positions: Vec<usize> = instance.empty_package.clone();
                if let Some(found) = instance.by_package.get(package) {
                    positions.extend(found.iter().copied());
                }
                if devel_package != package
                    && let Some(found) = instance.by_package.get(devel_package.as_str())
                {
                    positions.extend(found.iter().copied());
                }
                positions.sort_unstable();
                for position in positions {
                    let reference = &instance.references[position];
                    if seen.insert(reference.clone()) {
                        contributor.push(reference.clone());
                    }
                }
            }
        }
        // The open records for this package, partitioned by target
        // and author. Only the filing instance's records count:
        // a record on another instance is that instance's state,
        // not this filing's — it must not STOP/INCOMING-gate a
        // filing on the first, and its unreadable identity must
        // not CheckFailed every filing. When the filing instance
        // is unknown (None) there is nothing to scope to, so
        // every record reads as before. Submit actions only: the
        // raw request must carry exactly one submit action — a
        // set_bugowner, add_role or delete request moves no code
        // and is not an update in flight. An unreadable request
        // fails the gate closed.
        let contributor_set: std::collections::HashSet<&str> =
            contributor.iter().map(String::as_str).collect();
        let mut outgoing = Vec::new();
        let mut own_incoming = Vec::new();
        let mut own_prs = Vec::new();
        // The per-instance Gitea user, folded once per
        // instance: records never re-fold the invariant user.
        let mut prepared_gitea_users: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut sweep_blocking = Vec::new();
        let mut foreign_in_flight = Vec::new();
        let mut stranded_forward = false;
        // Instances whose Gitea identity could not be proven, so
        // the unresolvable-identity error is reported once each.
        let mut gitea_identity_unproven: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // The records for this package (and its devel name),
        // plus the always-candidates, in record order: the
        // prepared index decides, never a scan of every
        // record per dispatched entry.
        let candidate_positions = {
            let mut gate_reviews = self.gate_reviews.borrow_mut();
            gate_reviews
                .get_or_insert_with(|| PreparedGateReviews::prepare(queue))
                .candidates(queue, package, &devel_package)
        };
        for position in candidate_positions {
            let record = &queue.reviews()[position];
            if record.status == "terminal" {
                continue;
            }
            if !self.instance_in_gate_scope(entry, &record.instance) {
                continue;
            }
            if record.binding.is_none()
                && PreparedGateReviews::targets(record).is_empty()
                && !PreparedGateReviews::snapshot_incomplete(record)
            {
                continue;
            }
            // The target names the devel package when the devel
            // package is renamed, so a record matches the Factory
            // name or the devel name: filtering on the Factory
            // name only drops renamed in-flight submissions.
            // A target naming no package cannot be classified:
            // it fails the gate closed instead of being silently
            // skipped — filing over a record the gate cannot read
            // would submit on top of an unknown in-flight update.
            // Every target the record names (binding plus
            // per-action bindings): a multi-action record
            // bound to another package still gates this one
            // when a later action targets it, and the live
            // read below then fails closed on its shape.
            let targets = PreparedGateReviews::targets(record);
            let mut matched: Option<(String, String, String)> = None;
            let mut unparsable: Option<String> = None;
            for repository in &targets {
                match split_repository(forge_of_backend(&record.backend), repository) {
                    Some((project, target)) => {
                        if (target == package || target == devel_package.as_str())
                            && matched.is_none()
                        {
                            matched =
                                Some((project.to_string(), target.to_string(), repository.clone()));
                        }
                    }
                    None => unparsable = Some(repository.clone()),
                }
            }
            let matched = match matched {
                Some(matched) => Some(matched),
                // No readable snapshot: the binding alone
                // cannot prove this record does not target the
                // package on a later action. Live-read the raw
                // request and match any action target; the OBS
                // leg below then fails closed on its shape.
                None if PreparedGateReviews::snapshot_incomplete(record) => {
                    let id = ForgeKind::Obs
                        .strip_handle_prefix(&record.reference)
                        .and_then(|rest| rest.parse::<u64>().ok());
                    match (id, self.instance_obs.get(&record.instance)) {
                        (Some(id), Some(instance_obs)) => {
                            let client = crate::credential_policy::SshPullRequestClient::new(
                                Some(*instance_obs),
                                None,
                            );
                            match client.obs_request(id) {
                                Ok(request) => request
                                    .actions
                                    .iter()
                                    .filter_map(crate::review_queue::obs_action_target_repository)
                                    .find_map(|repository| {
                                        let (project, target) =
                                            split_repository(ForgeKind::Obs, &repository)?;
                                        let (project, target) =
                                            (project.to_string(), target.to_string());
                                        (target == package || target == devel_package.as_str())
                                            .then_some((project, target, repository))
                                    }),
                                Err(e) if e.kind() == ErrorKind::AuthFailed => {
                                    return Err(GateError::Auth(format!(
                                        "cannot read obs:{id}: {e}"
                                    )));
                                }
                                Err(e) => {
                                    input_errors.push(format!("cannot read obs:{id}: {e}"));
                                    continue;
                                }
                            }
                        }
                        (None, _) => {
                            input_errors
                                .push(format!("malformed OBS reference: {}", record.reference));
                            continue;
                        }
                        (Some(id), None) => {
                            input_errors.push(format!(
                                "cannot read obs:{id}: no OBS client for instance {}",
                                record.instance
                            ));
                            continue;
                        }
                    }
                }
                None => None,
            };
            let Some((project, target, matched_repository)) = matched else {
                if let Some(repository) = unparsable {
                    input_errors.push(format!(
                        "unparsable target repository for review record {}: {:?}",
                        record.reference, repository
                    ));
                }
                continue;
            };
            let (project, target) = (project.as_str(), target.as_str());
            // A DUE forward verdict on a matching record means the
            // devel update is stranded: the submitter evaluated it
            // as due to forward, so the gate reports it instead of
            // letting the dispatcher file over it.
            if record
                .forward_verdict
                .as_deref()
                .and_then(ForwardVerdict::parse)
                .is_some_and(|v| v.is_due())
            {
                // Legacy verdicts have only the devel binding. A different
                // forward must not reappear below as an incoming submission.
                if record.backend != "obs"
                    || project != devel_project
                    || target != devel_package
                    || record
                        .forward_factory_package
                        .as_deref()
                        .is_some_and(|name| name != package)
                {
                    continue;
                }
                stranded_forward = true;
            }
            match record.backend.as_str() {
                "obs" => {
                    let id = match ForgeKind::Obs
                        .strip_handle_prefix(&record.reference)
                        .and_then(|rest| rest.parse::<u64>().ok())
                    {
                        Some(id) => id,
                        None => {
                            input_errors
                                .push(format!("malformed OBS reference: {}", record.reference));
                            continue;
                        }
                    };
                    // The request is read on the instance it lives
                    // on: the same numeric id on another instance is
                    // another request, and the filing instance's
                    // client would report the wrong request's shape.
                    // No client for the instance fails closed: the
                    // record cannot be judged, so the gate cannot
                    // PROCEED past it.
                    let Some(instance_obs) = self.instance_obs.get(&record.instance) else {
                        input_errors.push(format!(
                            "cannot read obs:{id}: no OBS client for instance {}",
                            record.instance
                        ));
                        continue;
                    };
                    let client = crate::credential_policy::SshPullRequestClient::new(
                        Some(*instance_obs),
                        None,
                    );
                    match client.obs_request(id) {
                        Ok(request) => {
                            let types: Vec<&str> = request
                                .actions
                                .iter()
                                .map(|action| action.type_name())
                                .collect();
                            // Anything but exactly one submit action
                            // is unknown, never classified from the
                            // first action's endpoints: fail closed
                            // like the review queue's signal read
                            // does, instead of silently skipping the
                            // record and filing over it.
                            if !(request.actions.len() == 1 && types.first() == Some(&"submit")) {
                                input_errors.push(format!(
                                    "obs:{id} carries {} action(s) ({}); only a single submit action is supported",
                                    request.actions.len(),
                                    types.join(", ")
                                ));
                                continue;
                            }
                        }
                        Err(e) => {
                            if e.kind() == ErrorKind::AuthFailed {
                                return Err(GateError::Auth(format!("cannot read obs:{id}: {e}")));
                            }
                            input_errors.push(format!("cannot read obs:{id}: {e}"));
                            continue;
                        }
                    }
                    let is_own = obs_user_for(&record.instance)
                        .as_deref()
                        .is_some_and(|user| user == record.author.as_str());
                    if target_project(ForgeKind::Obs, &matched_repository) == FACTORY_PROJECT {
                        outgoing.push(record.reference.clone());
                    } else if is_own {
                        own_incoming.push(record.reference.clone());
                    } else if target_project(ForgeKind::Obs, &matched_repository) == devel_project {
                        if !contributor_set.contains(record.reference.as_str()) {
                            foreign_in_flight.push(record.reference.clone());
                        }
                    } else {
                        sweep_blocking.push(record.reference.clone());
                    }
                }
                "gitea" => {
                    // Ownership is proven per instance only: a
                    // login on another instance never proves this
                    // record is the user's own. When the instance
                    // has no resolved Gitea identity and the devel
                    // project is scmsync-backed, ownership cannot
                    // be proven at all, so the gate fails closed
                    // instead of letting the PR pass as PROCEED.
                    match self
                        .identities
                        .get(&record.instance)
                        .and_then(|(_, gitea)| gitea.clone())
                    {
                        Some(user) => {
                            // The Gitea PR leg runs only on a
                            // scmsync devel project: with no
                            // scmsync the list stays empty, or the
                            // gate would error on its own input.
                            if ForgeKind::Gitea.login_matches_prepared(
                                &record.author,
                                prepared_gitea_users
                                    .entry(record.instance.clone())
                                    .or_insert_with(|| ForgeKind::Gitea.normalize_login(&user)),
                            ) && devel_scmsync == Some(true)
                            {
                                own_prs.push(record.reference.clone());
                            }
                        }
                        None => {
                            if devel_scmsync == Some(true)
                                && gitea_identity_unproven.insert(record.instance.clone())
                            {
                                input_errors.push(format!(
                                    "cannot prove Gitea ownership for instance {}: no resolved Gitea identity (scmsync devel: own PRs unreadable)",
                                    record.instance
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(GateInput {
            package: package.to_string(),
            outgoing,
            own_incoming,
            own_prs,
            sweep_blocking,
            contributor_incoming: contributor,
            foreign_in_flight,
            landed,
            // The submitter queue evaluates the forward verdict
            // per run and records it on the review record
            // (`ReviewRecord::forward_verdict`); a DUE verdict on
            // a matching record means the devel update is stranded
            // for forwarding.
            stranded_forward,
            devel_scmsync,
            reviewer_role,
            input_errors,
        })
    }

    fn build_results(
        &self,
        entry: &QueueEntry,
    ) -> Result<(crate::waits::BuildMatrix, String), GeectlError> {
        // The devel read runs on the entry's own OBS client: a
        // tagged entry with no client fails the wait closed for
        // that entry instead of judging another instance's builds.
        // The dispatcher records the failure as a skip, never a
        // proceed.
        let obs = self
            .obs_for_entry(entry)
            .map_err(|message| GeectlError::new(ErrorKind::ConfigError, message))?;
        // The same devel resolution the gate input reads: the
        // scope's map or the per-run cache, never a second
        // Factory-meta read for the same (instance, package).
        let devel = self.devel_project(entry, &entry.package, obs)?;
        let Some((devel_project, devel_package)) = devel else {
            // No devel project: nothing builds there. An empty
            // matrix reads NoAnswer, so the dispatcher proceeds to
            // the worker, which escalates NoDevelProject.
            return Ok((
                crate::waits::BuildMatrix::new(
                    "",
                    BuildResults {
                        state: None,
                        results: Vec::new(),
                    },
                ),
                entry.package.to_string(),
            ));
        };
        // The matrix is queried by the devel package name, and the
        // judge runs on it too: the devel name can differ from the
        // Factory name, and a package-filtered read omits a
        // never-scheduled name, so querying (or judging) on the
        // Factory name would read NoAnswer for a renamed devel
        // package and file on a failed build.
        let client = crate::credential_policy::SshPullRequestClient::new(Some(obs), None);
        let results = client.build_results(&devel_project, &devel_package)?;
        Ok((
            crate::waits::BuildMatrix::new(devel_project, results),
            devel_package,
        ))
    }
}
