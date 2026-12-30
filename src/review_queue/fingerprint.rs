//! Classification and content fingerprints: the persisted
//! identity of the snapshot a verdict, escalation, or grace
//! period was raised on, and the parked-record determination
//! over it. The parent module owns the records and the stages
//! that compare fingerprints; tests stay in the parent.

use super::{ReviewBinding, ReviewRecord, ReviewSignal, SignalSnapshot};

/// The fingerprint of the snapshot a verdict was raised on: the
/// ruleset version, the snapshot with its read time blanked (the
/// read time changes on every run and is not server state), and
/// the binding. Two runs over unchanged server state produce the
/// same fingerprint; any server change — or a new ruleset
/// version — produces a different one. The handoff parks escalated
/// records on it; the acting stages use it to tell a changed item (act
/// again) from an unchanged one (skip).
pub fn classification_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    let mut snapshot = scrubbed_snapshot(snapshot);
    // `when`, `event_id`, and `commit_id` on each review are the
    // same class: the server timestamp, id, and reviewed head of
    // a review event, not the content it classified. They must be
    // blanked too, or the first serialization after a field was
    // introduced flips every fingerprint at once (old files lack
    // the key; new ones emit `"when":null`) and reposts every
    // comment. This fingerprint is the comment and escalation
    // identity, not the grace identity (see `content_fingerprint`),
    // so the blanking never restarts a grace.
    snapshot.review.reviews.iter_mut().for_each(|review| {
        review.when = None;
        review.event_id = None;
        review.commit_id = None;
    });
    hash_fingerprint(ruleset_version, &snapshot, binding)
}

/// The content fingerprint: the classification fingerprint with
/// the review signal blanked whole (reviewer, state, timestamps).
/// This is the identity a grace period is seeded for: an approval
/// arrival must not move it, or the Accept stage restarts the
/// grace on every approval and the approval-freshness gate —
/// which requires the approval to postdate the grace seed — can
/// never pass, deadlocking the stage fail-closed. Approval
/// presence is gated separately by the when-check in the
/// follow-up arm, so excluding the signal here loses no binding:
/// heads and content moves still restart the grace through the
/// binding and the snapshot. The comment dedup and the escalation
/// fingerprint keep the full classification fingerprint: the
/// triage comment body names the review state, so a review change
/// reposts it.
pub fn content_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    let mut snapshot = scrubbed_snapshot(snapshot);
    snapshot.review = ReviewSignal::default();
    hash_fingerprint(ruleset_version, &snapshot, binding)
}

/// The binding with the target pin blanked: the binding as a
/// summary read it, before a detail read learned the pin. A
/// fingerprint over this binding is the fingerprint the record
/// carried before the pin was learned.
pub(super) fn binding_without_target_pin(binding: &Option<ReviewBinding>) -> Option<ReviewBinding> {
    binding.as_ref().map(|binding| ReviewBinding {
        target_commit: None,
        ..binding.clone()
    })
}

/// True when `stored` is the classification fingerprint of
/// (`ruleset_version`, `snapshot`, `binding`) — or of the same
/// triple with the target pin not yet learned. A summary with no
/// target pin seeds a fingerprint the detail read then moves by
/// learning the pin; the pin is a read gap, not a change, so a
/// stored fingerprint still matches the pin-less triple. A moved
/// pin still fails both halves when the stored fingerprint was
/// computed with a pin; when the stored fingerprint was itself
/// computed without a pin, any pin matches — the matcher alone
/// cannot tell a first-learned pin from a moved one. The call
/// sites guarantee that is a learn: a base move clears the
/// stored fingerprint (the upsert reset drops the grace and the
/// escalation) or the recorded decision it would answer (the
/// reset drops the testing-review decision, so no pre-move
/// decision survives to match the re-supplied snapshot), so a
/// match here is always the read gap, never the
/// move. A moved source commit, different endpoints, a changed
/// snapshot, or a new ruleset version still fail both halves.
pub(super) fn classification_fingerprint_matches(
    stored: &str,
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> bool {
    stored == classification_fingerprint(ruleset_version, snapshot, binding)
        || stored
            == classification_fingerprint(
                ruleset_version,
                snapshot,
                &binding_without_target_pin(binding),
            )
}

/// True when the record is still parked after classification
/// (human handoff): it carries an escalation whose fingerprint still
/// matches its current snapshot under the LOADED ruleset
/// version, so the server state has not changed since the
/// escalation. Learning the target pin is not a server-state
/// change (see `classification_fingerprint_matches`). The
/// fingerprint is over the current snapshot and the LOADED
/// ruleset version, so a new ruleset re-opens the record too
/// (the stored version is the old one — using it would park
/// the record under the new ruleset forever). No snapshot
/// cannot prove a change, so the record stays parked; an
/// unparsable snapshot cannot prove the state is unchanged, so
/// it re-opens. Classification and the review-handover
/// dispatch share this one determination: a record parked
/// here must not be re-dispatched there for the same
/// unchanged state.
pub(super) fn record_is_parked(record: &ReviewRecord, ruleset_version: &str) -> bool {
    if record.status != "escalated" {
        return false;
    }
    match &record.signal_snapshot {
        None => true,
        Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
            Ok(snapshot) => record
                .escalation_fingerprint
                .as_deref()
                .is_some_and(|stored| {
                    classification_fingerprint_matches(
                        stored,
                        ruleset_version,
                        &snapshot,
                        &record.binding,
                    )
                }),
            Err(_) => false,
        },
    }
}

/// True when `stored` is the content fingerprint of
/// (`ruleset_version`, `snapshot`, `binding`) — or of the same
/// triple with the target pin not yet learned: the grace twin of
/// `classification_fingerprint_matches`, with the same read-gap
/// rule (see there), including its pinless-stored caveat — a
/// base move clears the stored grace, so a match here is always
/// the read gap.
pub(super) fn content_fingerprint_matches(
    stored: &str,
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> bool {
    stored == content_fingerprint(ruleset_version, snapshot, binding)
        || stored
            == content_fingerprint(
                ruleset_version,
                snapshot,
                &binding_without_target_pin(binding),
            )
}

/// The snapshot with its per-run fields blanked: the read time
/// changes on every run and is not server state, and the
/// freshness token is per-run too — either would flip the
/// fingerprint on every run and an escalated record would never
/// stay parked.
fn scrubbed_snapshot(snapshot: &SignalSnapshot) -> SignalSnapshot {
    let mut snapshot = snapshot.clone();
    snapshot.read_at = String::new();
    snapshot.freshness = String::new();
    // The held stamp inputs refresh every cycle: they are the
    // router's re-derivation input, not the classification
    // identity — blank them, or every refresh flips the
    // fingerprint and reposts every comment.
    snapshot.stamp_inputs = None;
    snapshot
}

/// Hash a prepared snapshot with the ruleset version and the
/// binding. The snapshot and binding are freshcrab's own
/// serialization, so this cannot fail in practice; a failure
/// hashes the empty string instead of refusing the run.
fn hash_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    // The binding hashes whole, target commit included: a Gitea
    // base move must flip the fingerprint, or retained action
    // history suppresses the fresh action on the new base when
    // the parsed signals are unchanged — the binding-change
    // reset drops the verdict, grace, and stamp, but the posted
    // actions stay, and only a changed fingerprint reposts them.
    // A refresh cannot flip it through the pin: the stored
    // binding never loses a known pin (the upsert merges pins
    // before comparing), so the pin is stable once learned, and
    // learning it is a one-time move, not a per-refresh flip.
    // The comparisons that read the fingerprint forgive that one
    // move (see `classification_fingerprint_matches` and
    // `content_fingerprint_matches`): a grace seeded or an
    // escalation parked before the pin was learned still matches
    // it — the fingerprint changes, the behaviour does not.
    // The source commit stays: a moved head must still move the
    // fingerprint.
    let text = serde_json::to_string(&(ruleset_version, snapshot, binding)).unwrap_or_default();
    // FNV-1a, not std's DefaultHasher: the fingerprint is
    // persisted, and std does not guarantee its hash algorithm
    // across releases — a toolchain bump must not flip every
    // fingerprint at once.
    format!("{:016x}", crate::atomic::fnv1a_64(text.as_bytes()))
}
