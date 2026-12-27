//! The signing delta guard: the candidate's keyring and
//! signature set judged against the previous (target)
//! package's, beside geectl's cryptographic verification of
//! the candidate itself (`ByteContentValidator` in
//! opensuse-source-validator 0.5.3: signature and keyring
//! both present and valid verify, a signature with no
//! keyring warns, anything exotic refuses — fail-closed, no
//! full GPG machinery here either).
//!
//! Verification alone cannot see a trust downgrade: a
//! candidate that simply drops the keyring and signature
//! the previous package carried verifies vacuously, and a
//! candidate that swaps the keyring re-roots trust in a new
//! key with no signal. The delta guard refuses both for
//! human analysis: upstream signing discontinuation and
//! key rotation are legitimate events for a person to
//! confirm, and this leg refuses them for that analysis.
//! Signing added where the previous package had none is
//! accepted: the candidate's own verification judges it,
//! and an added signature that does not verify already
//! refuses there.
//!
//! A side whose state comes from an unexpanded listing
//! carrying a `_link` is unread, not partial: the plain
//! listing names the link and its local overrides only,
//! and the expanded tree's keyring and signature names
//! are absent from it. Callers pass such a side as `None`
//! and the comparison reads unknown. A git tree listing
//! names every committed file, `_link` included, so its
//! state is complete as listed.
//!
//! The bound is deliberately shallow, matching the
//! verification surface: signatures are counted, not
//! name-matched (a version bump renames the tarball and its
//! signature together), and keyring identity is the keyring
//! bytes — byte-identical is the same key material proven,
//! any byte change escalates: telling a re-export of the
//! same key from a different key needs a key-identity seam
//! geectl does not export, so the byte change itself is
//! the escalation signal.

use std::collections::{BTreeMap, BTreeSet};

use opensuse_source_validator::validators::signed_file_name;

/// One side's signing state: the keyring files present
/// (plain names), the keyring bytes actually read for them
/// (a subset when a read did not run or could not be
/// verified), and the signature files present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningState {
    /// Plain names of the `.keyring` files present.
    pub keyring_names: BTreeSet<String>,
    /// Keyring bytes by plain name, for the keyrings whose
    /// bytes were read and verified.
    pub keyring_bytes: BTreeMap<String, Vec<u8>>,
    /// Plain names of the signature files present
    /// (`.sig`/`.sign`/`.asc`/`.minisig`, the validator's
    /// own derivation).
    pub signatures: BTreeSet<String>,
}

impl SigningState {
    /// The proven-empty state: a previous package that
    /// carries no keyring and no signature, or no previous
    /// package at all (a first submission).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build the state from one side's plain file names and
    /// a byte lookup consulted for keyring names only. A
    /// lookup returning `None` leaves that keyring's bytes
    /// unread: the identity comparison then reports unknown
    /// instead of guessing.
    pub fn from_names<'a>(
        names: impl IntoIterator<Item = &'a str>,
        mut keyring_bytes: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Self {
        let mut state = Self::default();
        for name in names {
            if crate::validate::has_suffix_ignore_case(name, ".keyring") {
                if state.keyring_names.insert(name.to_string())
                    && let Some(bytes) = keyring_bytes(name)
                {
                    state.keyring_bytes.insert(name.to_string(), bytes);
                }
            } else if signed_file_name(name).is_some() {
                state.signatures.insert(name.to_string());
            }
        }
        state
    }

    /// Whether every keyring present has its bytes read, so
    /// the identity comparison can run.
    fn keyring_bytes_complete(&self) -> bool {
        self.missing_keyring_bytes().is_empty()
    }

    /// The keyring names whose bytes were not read, so an
    /// incomplete identity comparison names the side (and
    /// the files) it could not judge.
    fn missing_keyring_bytes(&self) -> Vec<&str> {
        self.keyring_names
            .iter()
            .filter(|name| !self.keyring_bytes.contains_key(*name))
            .map(String::as_str)
            .collect()
    }
}

/// The delta guard's outcome: refusal findings as
/// (rule, message) pairs, and the comparisons that could
/// not run, named so the caller reads unknown, never a
/// silent pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningDelta {
    /// Proven trust downgrades: a dropped keyring, dropped
    /// signatures, or changed keyring material.
    pub findings: Vec<(&'static str, String)>,
    /// Comparisons the evidence cannot judge.
    pub unknowns: Vec<String>,
}

/// One diagnostic message, length-bounded as
/// `source_policy` bounds its verdict messages: a single
/// submitter-controlled name must not mint a message as
/// large as the listing it came from. The truncation is
/// named, never silent.
fn bounded_message(message: String) -> String {
    const MAX_MESSAGE_CHARS: usize = 512;
    if message.chars().count() <= MAX_MESSAGE_CHARS {
        return message;
    }
    let mut bounded: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
    bounded.push_str("... (truncated)");
    bounded
}

/// A name list for one diagnostic, sampled as
/// `source_policy` samples: the first names plus the count
/// of the remainder, so a listing naming thousands of
/// signing files cannot mint a message per name.
fn sampled_join<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    const SAMPLE: usize = 8;
    let names: Vec<&str> = names.into_iter().collect();
    if names.len() <= SAMPLE {
        return names.join(", ");
    }
    format!(
        "{}, and {} more",
        names[..SAMPLE].join(", "),
        names.len() - SAMPLE
    )
}

/// Judge the candidate signing state against the previous
/// package's. A `None` side is a signing state that was not
/// read — an unread previous package, or a candidate read
/// from an unexpanded linked listing whose expanded signing
/// names are absent: the comparison did not run and reads
/// unknown, never proven-clean and never a proven drop. A
/// proven-empty previous state is
/// `Some(SigningState::empty())`: signing added against it
/// is accepted, judged by the candidate's own verification.
pub fn judge_signing_delta(
    previous: Option<&SigningState>,
    current: Option<&SigningState>,
) -> SigningDelta {
    let (Some(previous), Some(current)) = (previous, current) else {
        let mut unknowns = Vec::new();
        if previous.is_none() {
            unknowns.push(
                "the previous package's signing state was not read, so the signing delta \
                 comparison did not run"
                    .to_string(),
            );
        }
        if current.is_none() {
            unknowns.push(
                "the candidate package's signing state was not read, so the signing delta \
                 comparison did not run"
                    .to_string(),
            );
        }
        return SigningDelta {
            findings: Vec::new(),
            unknowns,
        };
    };
    let mut delta = SigningDelta::default();
    if !previous.keyring_names.is_empty() && current.keyring_names.is_empty() {
        delta.findings.push((
            "signing-keyring-dropped",
            bounded_message(format!(
                "the previous package carries keyring {} but the candidate carries none: \
                 upstream signing discontinuation must be analysed by a human",
                sampled_join(previous.keyring_names.iter().map(String::as_str))
            )),
        ));
    }
    if current.signatures.len() < previous.signatures.len() {
        delta.findings.push((
            "signing-signature-dropped",
            bounded_message(format!(
                "the previous package carries {} signature file(s) ({}) but the candidate \
                 carries {} ({}): dropped signing must be analysed by a human",
                previous.signatures.len(),
                sampled_join(previous.signatures.iter().map(String::as_str)),
                current.signatures.len(),
                if current.signatures.is_empty() {
                    "none".to_string()
                } else {
                    sampled_join(current.signatures.iter().map(String::as_str))
                },
            )),
        ));
    }
    if !previous.keyring_names.is_empty() && !current.keyring_names.is_empty() {
        if previous.keyring_bytes_complete() && current.keyring_bytes_complete() {
            let previous_material: BTreeSet<&Vec<u8>> = previous.keyring_bytes.values().collect();
            let current_material: BTreeSet<&Vec<u8>> = current.keyring_bytes.values().collect();
            if previous_material != current_material {
                delta.findings.push((
                    "signing-keyring-changed",
                    bounded_message(format!(
                        "the candidate keyring material ({}) differs from the previous \
                         package's ({}): a key identity change or re-export must be \
                         analysed by a human before trust re-roots in it",
                        sampled_join(current.keyring_names.iter().map(String::as_str)),
                        sampled_join(previous.keyring_names.iter().map(String::as_str)),
                    )),
                ));
            }
        } else {
            // Name the incomplete side(s): "not read on both
            // sides" reads as neither side read, when either
            // one alone leaves the comparison unjudged.
            let mut missing: Vec<String> = Vec::new();
            let previous_missing = previous.missing_keyring_bytes();
            if !previous_missing.is_empty() {
                missing.push(format!(
                    "the previous package's ({})",
                    sampled_join(previous_missing.iter().copied())
                ));
            }
            let current_missing = current.missing_keyring_bytes();
            if !current_missing.is_empty() {
                missing.push(format!(
                    "the candidate package's ({})",
                    sampled_join(current_missing.iter().copied())
                ));
            }
            delta.unknowns.push(bounded_message(format!(
                "keyring bytes are missing on at least one side — {} — so the keyring \
                 identity comparison did not run",
                missing.join(" and ")
            )));
        }
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(keyring: Option<&[u8]>, signatures: &[&str]) -> SigningState {
        let mut names: Vec<&str> = signatures.to_vec();
        if keyring.is_some() {
            names.push("foo.keyring");
        }
        SigningState::from_names(names, |_| keyring.map(<[u8]>::to_vec))
    }

    #[test]
    fn dropped_keyring_and_signature_refuse() {
        // The discontinuation shape: previous signed, candidate
        // carries neither keyring nor signature. Verification of
        // the candidate alone passes vacuously; the delta refuses.
        let previous = state(Some(b"key"), &["foo-1.0.tar.gz.asc"]);
        let delta = judge_signing_delta(Some(&previous), Some(&SigningState::empty()));
        let rules: Vec<&str> = delta.findings.iter().map(|(rule, _)| *rule).collect();
        assert_eq!(
            rules,
            ["signing-keyring-dropped", "signing-signature-dropped"]
        );
        assert!(delta.unknowns.is_empty());
    }

    #[test]
    fn dropped_signature_beside_retained_keyring_refuses() {
        let previous = state(Some(b"key"), &["foo-1.0.tar.gz.asc"]);
        let current = state(Some(b"key"), &[]);
        let delta = judge_signing_delta(Some(&previous), Some(&current));
        assert_eq!(delta.findings.len(), 1);
        assert_eq!(delta.findings[0].0, "signing-signature-dropped");
    }

    #[test]
    fn partial_signature_drop_refuses_but_rename_passes() {
        // Two signatures down to one refuses; a version bump
        // renaming the one signature passes on the count.
        let previous = state(Some(b"key"), &["foo-1.0.tar.gz.asc", "data.zip.asc"]);
        let dropped = state(Some(b"key"), &["foo-2.0.tar.gz.asc"]);
        assert_eq!(
            judge_signing_delta(Some(&previous), Some(&dropped))
                .findings
                .len(),
            1
        );
        let renamed = state(Some(b"key"), &["foo-2.0.tar.gz.asc", "data.zip.asc"]);
        assert_eq!(
            judge_signing_delta(Some(&previous), Some(&renamed)),
            SigningDelta::default()
        );
    }

    #[test]
    fn changed_keyring_material_refuses() {
        let previous = state(Some(b"old key"), &["foo-1.0.tar.gz.asc"]);
        let current = state(Some(b"new key"), &["foo-2.0.tar.gz.asc"]);
        let delta = judge_signing_delta(Some(&previous), Some(&current));
        assert_eq!(delta.findings.len(), 1);
        assert_eq!(delta.findings[0].0, "signing-keyring-changed");
    }

    #[test]
    fn added_signing_is_accepted() {
        // Previous unsigned, candidate signed: no delta finding;
        // the candidate's own verification judges the addition.
        let current = state(Some(b"key"), &["foo-2.0.tar.gz.asc"]);
        assert_eq!(
            judge_signing_delta(Some(&SigningState::empty()), Some(&current)),
            SigningDelta::default()
        );
        // Unsigned on both sides is likewise clean.
        assert_eq!(
            judge_signing_delta(Some(&SigningState::empty()), Some(&SigningState::empty())),
            SigningDelta::default()
        );
    }

    #[test]
    fn diagnostics_sample_names_and_bound_message() {
        // Many dropped signatures/keyrings: the diagnostic
        // samples names with an omitted count and the final
        // message stays bounded, however long the names are.
        let long = "x".repeat(200);
        let previous_sigs: Vec<String> =
            (0..40).map(|i| format!("{long}-{i}.tar.gz.asc")).collect();
        let previous = SigningState::from_names(previous_sigs.iter().map(String::as_str), |_| None);
        let delta = judge_signing_delta(Some(&previous), Some(&SigningState::empty()));
        assert_eq!(delta.findings.len(), 1);
        let message = &delta.findings[0].1;
        assert!(
            message.chars().count() <= 512 + "... (truncated)".len(),
            "bounded: {} chars",
            message.chars().count()
        );
        // Short names: sampled with the omitted count named.
        let sigs: Vec<String> = (0..20).map(|i| format!("f{i}.tar.gz.asc")).collect();
        let previous = SigningState::from_names(sigs.iter().map(String::as_str), |_| None);
        let delta = judge_signing_delta(Some(&previous), Some(&SigningState::empty()));
        let message = &delta.findings[0].1;
        assert!(message.contains("and 12 more"), "sampled: {message}");
        assert!(!message.contains("f19"), "tail omitted: {message}");
        // Missing-byte unknown samples too.
        let keyrings: Vec<String> = (0..20).map(|i| format!("k{i}.keyring")).collect();
        let previous = SigningState::from_names(keyrings.iter().map(String::as_str), |_| None);
        let current = SigningState::from_names(keyrings.iter().map(String::as_str), |_| None);
        let delta = judge_signing_delta(Some(&previous), Some(&current));
        assert_eq!(delta.unknowns.len(), 1);
        assert!(
            delta.unknowns[0].contains("and 12 more"),
            "sampled unknown: {}",
            delta.unknowns[0]
        );
    }

    #[test]
    fn unread_previous_or_keyring_bytes_read_unknown() {
        let current = state(Some(b"key"), &["foo-2.0.tar.gz.asc"]);
        let delta = judge_signing_delta(None, Some(&current));
        assert!(delta.findings.is_empty());
        assert_eq!(delta.unknowns.len(), 1);
        // An unread candidate state (an unexpanded linked
        // listing) is likewise no comparison: no proven drop
        // over names the listing cannot show.
        let previous = state(Some(b"key"), &["foo-1.0.tar.gz.asc"]);
        let delta = judge_signing_delta(Some(&previous), None);
        assert!(delta.findings.is_empty());
        assert_eq!(delta.unknowns.len(), 1);
        assert!(delta.unknowns[0].contains("candidate package's signing state"));
        // Keyring present both sides but bytes unread on one:
        // identity unjudged, never assumed unchanged, and the
        // unknown names the incomplete side.
        let previous = SigningState::from_names(["foo.keyring"], |_| None);
        let delta = judge_signing_delta(Some(&previous), Some(&current));
        assert!(delta.findings.is_empty());
        assert_eq!(delta.unknowns.len(), 1);
        assert!(
            delta.unknowns[0].contains("missing on at least one side")
                && delta.unknowns[0].contains("the previous package's (foo.keyring)")
                && !delta.unknowns[0].contains("candidate"),
            "unknown names the previous side: {}",
            delta.unknowns[0]
        );
        // Bytes missing on the candidate side alone name the
        // candidate; missing on both name both.
        let previous = state(Some(b"key"), &["foo-1.0.tar.gz.asc"]);
        let current_unread = SigningState::from_names(["foo.keyring"], |_| None);
        let delta = judge_signing_delta(Some(&previous), Some(&current_unread));
        assert_eq!(delta.unknowns.len(), 1);
        assert!(
            delta.unknowns[0].contains("the candidate package's (foo.keyring)")
                && !delta.unknowns[0].contains("previous"),
            "unknown names the candidate side: {}",
            delta.unknowns[0]
        );
        let previous_unread = SigningState::from_names(["foo.keyring"], |_| None);
        let delta = judge_signing_delta(Some(&previous_unread), Some(&current_unread));
        assert_eq!(delta.unknowns.len(), 1);
        assert!(
            delta.unknowns[0].contains("the previous package's (foo.keyring)")
                && delta.unknowns[0].contains("the candidate package's (foo.keyring)"),
            "unknown names both sides: {}",
            delta.unknowns[0]
        );
    }
}
