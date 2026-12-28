//! Record load repair: compaction to one record per
//! (instance, ref), legacy-record repair on load (backend
//! inference, dead grace/intent/approval normalization, grace
//! seed backfill from the audit trail), the forward filing
//! intent spelling the normalizations preserve, and the
//! terminal-record retention bound. The parent module owns
//! the records and the queue view; tests stay in the parent.

use super::ReviewRecord;
use crate::ident::identity_reference;

/// One record per (instance, ref): keep the most recently updated
/// record for each key (latest `updated_at`, later position wins
/// ties). Order follows first appearance, so a compacted file stays
/// stable. Same convention as `crate::queue::compact`.
pub(crate) fn compact_review_records(records: Vec<ReviewRecord>) -> Vec<ReviewRecord> {
    use std::collections::HashMap;
    let mut best: HashMap<(String, String), usize> = HashMap::new();
    let mut order: Vec<(String, String)> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        // Folded identity: case-variant folding-forge
        // records stored by older runs are one record,
        // compacted to the newest like an exact duplicate.
        let key = (r.instance.clone(), identity_reference(&r.reference));
        let ts = r.updated_at.parse::<u64>().unwrap_or(0);
        match best.get(&key) {
            Some(&j) => {
                let prev = records[j].updated_at.parse::<u64>().unwrap_or(0);
                if ts >= prev {
                    best.insert(key, i);
                }
            }
            None => {
                best.insert(key.clone(), i);
                order.push(key);
            }
        }
    }
    order.iter().map(|key| records[best[key]].clone()).collect()
}

/// Repair legacy records on load: a record without a backend gets
/// it inferred from its reference prefix (`obs:` / `gitea:`);
/// a record whose reference names neither backend is dropped
/// with a warning, never carried as an orphan no arm can act on.
/// A grace on a terminal record, or on a record whose action is
/// not `accept-trivial`, is dropped: the follow-up stage only
/// enforces graces on live `accept-trivial` records, and the
/// write path drops the grace when the action leaves
/// `accept-trivial` — a stale or hand-edited file must not
/// carry one forward.
/// A record whose instance or reference contains the baseline
/// separator `::` is dropped the same way: it cannot key a
/// baseline entry (see `baseline_key`), and carrying it would
/// panic the delta watch on every daemon cycle — a stale queue
/// file from before enumeration rejected `::` aliases, or a hand
/// edit, must degrade to a warning, never a crash loop.
/// How many grace seeds a record keeps: the Accept canary
/// verifies at most the first few accept actions (canary_size,
/// default 3), so the seeds that can ever be consulted are
/// recent; each re-seed is a content move, and 32 covers any
/// realistic re-seed chain while bounding the list. The oldest
/// seeds drop first — the accept they proved has long since
/// resolved or been superseded (see `retain_recent_grace_seeds`).
pub(super) const MAX_GRACE_SEEDS: usize = 32;

/// Keep only the most recent grace seeds on a record (see
/// `MAX_GRACE_SEEDS`): called wherever seeds are added — by
/// `set_grace` on every push and by the load backfill in
/// `repair_review_records` — so the list is bounded at every
/// entry point, not just one.
pub(super) fn retain_recent_grace_seeds(seeds: &mut Vec<String>) {
    if seeds.len() > MAX_GRACE_SEEDS {
        let excess = seeds.len() - MAX_GRACE_SEEDS;
        seeds.drain(..excess);
    }
}

/// The fingerprints a record's audit trail proves a grace was
/// started for: `set_grace` writes one "grace started (FP,
/// until ..., tier)" line per seed, and the seed list is the
/// structured copy of the same proof. Records written before
/// `grace_seeds` existed carry the proof only here; the load
/// backfill restores it from these lines. A line must match the
/// full shape — `FP, until <deadline>, <tier>)` — to count: a
/// truncated line is skipped, never misread.
fn grace_fingerprints_from_audit(audit_log: &[String]) -> impl Iterator<Item = &str> {
    audit_log.iter().filter_map(|line| {
        let rest = line.split_once("grace started (")?.1;
        let (fingerprint, tail) = rest.split_once(", until ")?;
        let (deadline, tier) = tail.split_once(", ")?;
        if fingerprint.is_empty() || deadline.is_empty() || tier.is_empty() || !tier.ends_with(')')
        {
            None
        } else {
            Some(fingerprint)
        }
    })
}

/// The forward filing intent's prefix: the submitter records
/// `file forward for <package>` before the forward POST, and
/// every normalization that would clear a dead intent reads
/// this one spelling to tell it from a follow-up intent.
pub(crate) const FORWARD_INTENT_PREFIX: &str = "file forward";

/// Whether `intent` is a forward filing intent: it names a
/// possibly-landed forward POST and stands until live forward
/// evaluation reconciles it, whatever the record's action or
/// status — forward records carry no accept-trivial action.
pub(crate) fn is_forward_intent(intent: Option<&str>) -> bool {
    intent.is_some_and(|intent| intent.starts_with(FORWARD_INTENT_PREFIX))
}

/// Clear the record's pending action intent unless it is a
/// forward filing intent ([`is_forward_intent`]): the one
/// intent-clearing rule load repair and the upsert
/// normalizations share, so no path erases a forward intent
/// another path preserves.
pub(super) fn clear_intent_unless_forward(record: &mut ReviewRecord) {
    if !is_forward_intent(record.pending_action_intent.as_deref()) {
        record.pending_action_intent = None;
    }
}

pub(crate) fn repair_review_records(records: Vec<ReviewRecord>) -> Vec<ReviewRecord> {
    records
        .into_iter()
        .filter_map(|mut record| {
            if record.instance.contains("::") || record.reference.contains("::") {
                eprintln!(
                    "warning: dropping review record {:?} / {:?} with '::' in instance or reference (cannot key a baseline entry)",
                    record.instance, record.reference
                );
                return None;
            }
            if record.backend.is_empty() {
                if let Some(backend) = record
                    .reference
                    .split_once(':')
                    .map(|(prefix, _)| prefix)
                {
                    match backend {
                        "obs" | "gitea" => record.backend = backend.to_string(),
                        _ => {
                            eprintln!(
                                "warning: dropping review record {:?} with unparsable reference (no backend)",
                                record.reference
                            );
                            return None;
                        }
                    }
                } else {
                    eprintln!(
                        "warning: dropping review record {:?} with unparsable reference (no backend)",
                        record.reference
                    );
                    return None;
                }
            }
            // A grace on a terminal record, or on a record whose
            // action is not accept-trivial, is dead state — and so
            // are the intent and approval that belonged to it:
            // normalize on load so a stale or hand-edited file
            // cannot carry one forward. Inert as stored (the
            // follow-up needs accept-trivial plus a live grace),
            // but a dead record must not keep a live-looking
            // intent or approval. A forward filing intent is the
            // exception: forward records carry no accept-trivial
            // action, and the intent names a possibly-landed POST
            // that stands until live forward evaluation
            // reconciles it — erasing it on load would re-POST
            // unreconciled after a restart.
            if record.status == "terminal"
                || record.action.as_deref() != Some("accept-trivial")
            {
                record.grace_until = None;
                record.grace_tier = None;
                record.grace_fingerprint = None;
                record.grace_started = None;
                clear_intent_unless_forward(&mut record);
                record.approval_approver = None;
                record.approval_review_id = None;
                record.approval_snapshot = None;
                record.approval_head = None;
                record.approval_at = None;
            }
            // Pre-`grace_seeds` records carry the seed proof only
            // in the audit trail ("grace started (FP, until ...)");
            // restore it into the structured list on load, so a
            // still-Open superseded accept verifies instead of
            // pausing "grace not seeded" until the next re-seed.
            // Merge in audit (chronological) order, then truncate:
            // appending missing fingerprints at the tail inverted
            // the order ([new.., old..]) and, past the cap, rotated
            // the window every load — each load re-appended
            // already-evicted old fingerprints and drained the head
            // until it evicted the fingerprint the Accept canary
            // needs. Audit-ordered merge is a
            // no-op on the second load. Hand-added seeds the audit
            // does not name go last, so a truncate can never evict
            // proof that cannot be re-derived from the audit.
            let mut merged: Vec<String> = Vec::new();
            for fingerprint in grace_fingerprints_from_audit(&record.audit_log) {
                if !merged.iter().any(|seed| seed == fingerprint) {
                    merged.push(fingerprint.to_string());
                }
            }
            for seed in &record.grace_seeds {
                if !merged.iter().any(|fingerprint| fingerprint == seed) {
                    merged.push(seed.clone());
                }
            }
            record.grace_seeds = merged;
            retain_recent_grace_seeds(&mut record.grace_seeds);
            Some(record)
        })
        .collect()
}

/// Terminal records older than this are pruned on save: the
/// queue is a working set, not an archive — a terminal record
/// nobody touched for 90 days is gone from the file on the next
/// save (the in-memory queue keeps it until reopened). A record
/// whose FIXABLE verdict still holds the Factory forward is
/// exempt: the hold outlives terminal pruning (see
/// `crate::queue::Queue::save`).
pub(crate) const TERMINAL_RETENTION_DAYS: u64 = 90;
