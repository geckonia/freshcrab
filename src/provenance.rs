//! Evidence provenance: who stands behind a recorded claim.
//!
//! `Proven` is evidence the daemon itself verified (a read through
//! the gateway, a validator it ran, a fact true by construction,
//! or the daemon-spawned grader's verdict bound to the exact
//! tree and evidence digest it judged).
//! `Attested` is evidence an executor reported and the daemon
//! recorded without independently verifying it: the steps a
//! worker claims it ran, the build and review it claims, the
//! OCR verdict it hands over, and the rpmcrab counters it
//! reports (bound to the tree by digest, still attested). `Unknown` is evidence with no
//! recorded provenance — a legacy store record, or a caller that
//! recorded a claim without saying who stands behind it. Unknown
//! is never proof: a filing whose stamp, build, review or verdict
//! provenance is unknown does not file, and surfaces label
//! attested evidence as attested, never as proven.
//!
//! Provenance is a classification the daemon stamps when it
//! records evidence, not a signature: it does not make a
//! forgeable claim unforgeable. The daemon grader verdict is
//! proven because the daemon spawned the grader itself over
//! staged evidence in a workdir the worker never mounts and
//! bound the result to that evidence; a worker file claiming
//! proven provenance or daemon evidence records as attested
//! with the evidence stripped. Provenance stops attested and
//! unattributed claims being read, displayed or filed as if the
//! daemon had proven them.

use serde::{Deserialize, Serialize};

/// Who stands behind one piece of recorded evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceProvenance {
    /// The daemon verified it itself.
    Proven,
    /// An executor or grader reported it; the daemon recorded
    /// the claim without independently verifying it.
    Attested,
    /// No provenance was recorded. Never proof.
    #[default]
    Unknown,
}

impl EvidenceProvenance {
    /// The label surfaces render: `proven`, `attested` or
    /// `unknown`.
    pub fn label(&self) -> &'static str {
        match self {
            EvidenceProvenance::Proven => "proven",
            EvidenceProvenance::Attested => "attested",
            EvidenceProvenance::Unknown => "unknown",
        }
    }

    /// True when provenance was recorded at all. Unknown evidence
    /// never proves a filing, however green it reads.
    pub fn is_known(&self) -> bool {
        !matches!(self, EvidenceProvenance::Unknown)
    }

    /// The weaker of two provenances: a claim resting on both a
    /// proven and an attested leg is attested; any unknown leg
    /// makes the whole claim unknown.
    pub fn weakest(self, other: EvidenceProvenance) -> EvidenceProvenance {
        match (self, other) {
            (EvidenceProvenance::Unknown, _) | (_, EvidenceProvenance::Unknown) => {
                EvidenceProvenance::Unknown
            }
            (EvidenceProvenance::Attested, _) | (_, EvidenceProvenance::Attested) => {
                EvidenceProvenance::Attested
            }
            _ => EvidenceProvenance::Proven,
        }
    }

    /// The weakest provenance in `items`; an empty set proves
    /// nothing and reads Unknown.
    pub fn weakest_of(items: impl IntoIterator<Item = EvidenceProvenance>) -> EvidenceProvenance {
        items
            .into_iter()
            .reduce(EvidenceProvenance::weakest)
            .unwrap_or(EvidenceProvenance::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weakest_is_the_least_trusted_leg() {
        use EvidenceProvenance::*;
        assert_eq!(Proven.weakest(Proven), Proven);
        assert_eq!(Proven.weakest(Attested), Attested);
        assert_eq!(Attested.weakest(Proven), Attested);
        assert_eq!(Attested.weakest(Unknown), Unknown);
        assert_eq!(Proven.weakest(Unknown), Unknown);
        assert_eq!(EvidenceProvenance::weakest_of([]), Unknown);
        assert_eq!(EvidenceProvenance::weakest_of([Proven, Proven]), Proven);
    }

    #[test]
    fn serde_spelling_is_stable_and_legacy_is_unknown() {
        assert_eq!(
            serde_json::to_string(&EvidenceProvenance::Attested).unwrap(),
            "\"attested\""
        );
        let legacy: EvidenceProvenance = serde_json::from_str("\"unknown\"").unwrap();
        assert_eq!(legacy, EvidenceProvenance::Unknown);
        assert!(!legacy.is_known());
    }

    #[test]
    fn labels_name_each_provenance() {
        assert_eq!(EvidenceProvenance::Proven.label(), "proven");
        assert_eq!(EvidenceProvenance::Attested.label(), "attested");
        assert_eq!(EvidenceProvenance::Unknown.label(), "unknown");
    }
}
