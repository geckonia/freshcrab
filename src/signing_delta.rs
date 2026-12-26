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
//! human analysis — upstream signing discontinuation and
//! key rotation are legitimate events a person must
//! confirm, never a change this leg papers over. Signing
//! added where the previous package had none is accepted:
//! the candidate's own verification judges it, and an
//! added signature that does not verify already refuses
//! there.
//!
//! The bound is deliberately shallow, matching the
//! verification surface: signatures are counted, not
//! name-matched (a version bump renames the tarball and its
//! signature together), and keyring identity is the keyring
//! bytes — byte-identical is the same key material proven,
//! any byte change escalates, because telling a re-export
//! of the same key from a different key needs a key-identity
//! seam geectl does not export, and guessing would paper
//! over exactly the swap this guard exists to surface.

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
        self.keyring_bytes.len() == self.keyring_names.len()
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

/// Judge the candidate signing state against the previous
/// package's. `previous: None` is a previous state that was
/// not read: the comparison did not run and reads unknown,
/// never proven-clean. A proven-empty previous state is
/// `Some(SigningState::empty())`: signing added against it
/// is accepted, judged by the candidate's own verification.
pub fn judge_signing_delta(
    previous: Option<&SigningState>,
    current: &SigningState,
) -> SigningDelta {
    let Some(previous) = previous else {
        return SigningDelta {
            findings: Vec::new(),
            unknowns: vec![
                "the previous package's signing state was not read, so the signing delta \
                 comparison did not run"
                    .to_string(),
            ],
        };
    };
    let mut delta = SigningDelta::default();
    if !previous.keyring_names.is_empty() && current.keyring_names.is_empty() {
        delta.findings.push((
            "signing-keyring-dropped",
            format!(
                "the previous package carries keyring {} but the candidate carries none: \
                 upstream signing discontinuation must be analysed by a human, never \
                 papered over",
                previous
                    .keyring_names
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    if current.signatures.len() < previous.signatures.len() {
        delta.findings.push((
            "signing-signature-dropped",
            format!(
                "the previous package carries {} signature file(s) ({}) but the candidate \
                 carries {} ({}): dropped signing must be analysed by a human, never \
                 papered over",
                previous.signatures.len(),
                previous
                    .signatures
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                current.signatures.len(),
                if current.signatures.is_empty() {
                    "none".to_string()
                } else {
                    current
                        .signatures
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            ),
        ));
    }
    if !previous.keyring_names.is_empty() && !current.keyring_names.is_empty() {
        if previous.keyring_bytes_complete() && current.keyring_bytes_complete() {
            let previous_material: BTreeSet<&Vec<u8>> = previous.keyring_bytes.values().collect();
            let current_material: BTreeSet<&Vec<u8>> = current.keyring_bytes.values().collect();
            if previous_material != current_material {
                delta.findings.push((
                    "signing-keyring-changed",
                    format!(
                        "the candidate keyring material ({}) differs from the previous \
                         package's ({}): a key identity change or re-export must be \
                         analysed by a human before trust re-roots in it",
                        current
                            .keyring_names
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", "),
                        previous
                            .keyring_names
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                ));
            }
        } else {
            delta.unknowns.push(
                "keyring bytes were not read on both sides, so the keyring identity \
                 comparison did not run"
                    .to_string(),
            );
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
        let delta = judge_signing_delta(Some(&previous), &SigningState::empty());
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
        let delta = judge_signing_delta(Some(&previous), &current);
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
            judge_signing_delta(Some(&previous), &dropped)
                .findings
                .len(),
            1
        );
        let renamed = state(Some(b"key"), &["foo-2.0.tar.gz.asc", "data.zip.asc"]);
        assert_eq!(
            judge_signing_delta(Some(&previous), &renamed),
            SigningDelta::default()
        );
    }

    #[test]
    fn changed_keyring_material_refuses() {
        let previous = state(Some(b"old key"), &["foo-1.0.tar.gz.asc"]);
        let current = state(Some(b"new key"), &["foo-2.0.tar.gz.asc"]);
        let delta = judge_signing_delta(Some(&previous), &current);
        assert_eq!(delta.findings.len(), 1);
        assert_eq!(delta.findings[0].0, "signing-keyring-changed");
    }

    #[test]
    fn added_signing_is_accepted() {
        // Previous unsigned, candidate signed: no delta finding;
        // the candidate's own verification judges the addition.
        let current = state(Some(b"key"), &["foo-2.0.tar.gz.asc"]);
        assert_eq!(
            judge_signing_delta(Some(&SigningState::empty()), &current),
            SigningDelta::default()
        );
        // Unsigned on both sides is likewise clean.
        assert_eq!(
            judge_signing_delta(Some(&SigningState::empty()), &SigningState::empty()),
            SigningDelta::default()
        );
    }

    #[test]
    fn unread_previous_or_keyring_bytes_read_unknown() {
        let current = state(Some(b"key"), &["foo-2.0.tar.gz.asc"]);
        let delta = judge_signing_delta(None, &current);
        assert!(delta.findings.is_empty());
        assert_eq!(delta.unknowns.len(), 1);
        // Keyring present both sides but bytes unread on one:
        // identity unjudged, never assumed unchanged.
        let previous = SigningState::from_names(["foo.keyring"], |_| None);
        let delta = judge_signing_delta(Some(&previous), &current);
        assert!(delta.findings.is_empty());
        assert_eq!(delta.unknowns.len(), 1);
    }
}
