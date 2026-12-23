//! The EVR downgrade guard: a submitted spec older than the
//! target's spec is a downgrade on every target kind,
//! Factory included. The geectl registry validator this
//! complements judges `Version:` only and never runs on a
//! Tumbleweed target, so an epoch drop, a release drop, and
//! a Factory version downgrade all read clean through it.
//! This guard is freshcrab's own leg over the same spec
//! bytes, shared by the daemon gate and the review-queue
//! validator grading so the two consumers cannot diverge.
//!
//! Semantics (see [`crate::version::SpecEvr`] for the EVR
//! reading itself): every submitted spec is matched against
//! its base counterpart by file name first, then by the
//! spec's own `Name:` tag, so a renamed spec still compares.
//! A submitted spec with no counterpart is new and carries
//! no downgrade; when no submitted spec matches any base
//! spec at all, the comparison never ran and reads Unknown
//! — a rename must never hide a downgrade. A malformed or
//! missing deciding input (epoch, version, or the release
//! on an epoch+version tie) is Unknown, never a pass. No
//! base at all is a first submission: skipped, recorded,
//! never silently passed. An intentional downgrade has no
//! silent path here: it surfaces as a downgrade verdict for
//! an explicit human decision.

use crate::gates::is_spec_file;
use crate::version::{parse_spec_evr, parse_spec_name};
use std::cmp::Ordering;

/// One guard judgement: downgrade findings and unjudgeable
/// comparisons, each named, plus the recorded skip when no
/// base exists. Empty downgrades, empty unknowns, and no
/// skip is the only pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DowngradeJudgement {
    pub downgrades: Vec<String>,
    pub unknowns: Vec<String>,
    pub skipped: Option<String>,
}

impl DowngradeJudgement {
    #[cfg(test)]
    pub fn is_pass(&self) -> bool {
        self.downgrades.is_empty() && self.unknowns.is_empty() && self.skipped.is_none()
    }
}

/// Judge the submitted specs against the base specs. Both
/// sides are `(file name, spec text)` pairs; non-spec files
/// are ignored. `base` is `None` only when the target
/// carries no package yet (a first submission).
pub fn judge_evr_downgrade(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
) -> DowngradeJudgement {
    let Some(base_files) = base_files else {
        return DowngradeJudgement {
            skipped: Some(
                "skipped: version-downgrade: no base to compare against (first submission)"
                    .to_string(),
            ),
            ..DowngradeJudgement::default()
        };
    };
    let new_specs: Vec<&(String, String)> = new_files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .collect();
    let base_specs: Vec<&(String, String)> = base_files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .collect();
    let mut judgement = DowngradeJudgement::default();
    if new_specs.is_empty() {
        judgement
            .unknowns
            .push("the submitted set carries no .spec file, so no EVR comparison ran".to_string());
        return judgement;
    }
    if base_specs.is_empty() {
        judgement
            .unknowns
            .push("the base set carries no .spec file, so no EVR comparison ran".to_string());
        return judgement;
    }
    let mut matched_any = false;
    for (new_file, new_text) in &new_specs {
        // The base counterpart by file name first, then by
        // the spec's own Name: tag. Two counterparts either
        // way is ambiguous: which base EVR the submission
        // replaces is not guessed.
        let by_file: Vec<&(String, String)> = base_specs
            .iter()
            .copied()
            .filter(|(base_file, _)| base_file.eq_ignore_ascii_case(new_file))
            .collect();
        let counterparts = if !by_file.is_empty() {
            by_file
        } else if let Some(name) = parse_spec_name(new_text) {
            base_specs
                .iter()
                .copied()
                .filter(|(_, base_text)| parse_spec_name(base_text).as_deref() == Some(&name))
                .collect()
        } else {
            Vec::new()
        };
        let base = match counterparts.as_slice() {
            [] => continue,
            [base] => *base,
            many => {
                matched_any = true;
                judgement.unknowns.push(format!(
                    "{new_file}: {} base specs match it, so the EVR comparison is ambiguous",
                    many.len()
                ));
                continue;
            }
        };
        matched_any = true;
        let filed = match parse_spec_evr(new_text) {
            Ok(evr) => evr,
            Err(error) => {
                judgement
                    .unknowns
                    .push(format!("{new_file}: cannot judge the filed EVR: {error}"));
                continue;
            }
        };
        let current = match parse_spec_evr(&base.1) {
            Ok(evr) => evr,
            Err(error) => {
                judgement
                    .unknowns
                    .push(format!("{new_file}: cannot judge the target EVR: {error}"));
                continue;
            }
        };
        match filed.compare(&current) {
            Some(Ordering::Less) => judgement.downgrades.push(format!(
                "{new_file}: filed EVR {filed} is older than {current} in the target — a downgrade; an intentional downgrade needs an explicit human decision, never a silent pass"
            )),
            Some(Ordering::Equal | Ordering::Greater) => {}
            None => {
                let side = match (&filed.release, &current.release) {
                    (
                        crate::version::SpecRelease::Concrete(_),
                        crate::version::SpecRelease::Concrete(_),
                    ) => unreachable!("a tied comparison with both releases decides"),
                    (crate::version::SpecRelease::Concrete(_), _) => "the target side",
                    (_, crate::version::SpecRelease::Concrete(_)) => "the filed side",
                    _ => "both sides",
                };
                judgement.unknowns.push(format!(
                    "{new_file}: filed EVR {filed} ties the target {current} on epoch and version, and the release is missing or malformed on {side}, so the EVR comparison is unjudgeable"
                ));
            }
        }
    }
    if !matched_any {
        judgement.unknowns.push(
            "no shared spec between the submitted and base sets — the specs were renamed, so no EVR comparison ran"
                .to_string(),
        );
    }
    judgement
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, epoch: Option<&str>, version: &str, release: Option<&str>) -> String {
        let mut text = format!("Name: {name}\n");
        if let Some(epoch) = epoch {
            text.push_str(&format!("Epoch: {epoch}\n"));
        }
        text.push_str(&format!("Version: {version}\n"));
        if let Some(release) = release {
            text.push_str(&format!("Release: {release}\n"));
        }
        text
    }

    fn pair(file: &str, text: String) -> Vec<(String, String)> {
        vec![(file.to_string(), text)]
    }

    #[test]
    fn newer_and_equal_evr_pass() {
        for (new, base) in [
            (
                spec("foo", None, "2.0", Some("0")),
                spec("foo", None, "1.0", Some("9")),
            ),
            (
                spec("foo", None, "2.0", Some("1")),
                spec("foo", None, "2.0", Some("1")),
            ),
            (
                spec("foo", Some("1"), "1.0", Some("0")),
                spec("foo", None, "9.9", Some("9")),
            ),
            // A build-counter release cannot mask or block a
            // version decision: epoch+version already decides.
            (
                spec("foo", None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                spec("foo", None, "1.0", Some("0")),
            ),
            // Tied epoch+version with the same release absence
            // or the same build-counter spelling on both sides
            // ties equal: nothing was downgraded.
            (
                spec("foo", None, "2.0", None),
                spec("foo", None, "2.0", None),
            ),
            (
                spec("foo", None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                spec("foo", None, "2.0", Some("<CI_CNT>.<B_CNT>")),
            ),
        ] {
            let judgement =
                judge_evr_downgrade(&pair("foo.spec", new), Some(&pair("foo.spec", base)));
            assert!(judgement.is_pass(), "{judgement:?}");
        }
    }

    #[test]
    fn version_epoch_and_release_downgrades_fail() {
        for (new, base) in [
            (
                spec("foo", None, "1.0", Some("0")),
                spec("foo", None, "2.0", Some("0")),
            ),
            // Epoch drop under a newer version.
            (
                spec("foo", None, "2.0", Some("0")),
                spec("foo", Some("1"), "1.0", Some("0")),
            ),
            // Release drop under the same version.
            (
                spec("foo", None, "2.0", Some("1")),
                spec("foo", None, "2.0", Some("2")),
            ),
            // Tilde pre-release under the release version.
            (
                spec("foo", None, "2.0~rc1", Some("0")),
                spec("foo", None, "2.0", Some("0")),
            ),
        ] {
            let judgement =
                judge_evr_downgrade(&pair("foo.spec", new), Some(&pair("foo.spec", base)));
            assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
            assert!(judgement.unknowns.is_empty(), "{judgement:?}");
        }
    }

    #[test]
    fn malformed_or_missing_deciding_input_is_unknown() {
        for (new, base) in [
            // No Version: on the filed side.
            (
                "Name: foo\nRelease: 0\n".to_string(),
                spec("foo", None, "1.0", Some("0")),
            ),
            // Malformed epoch on the target side.
            (
                spec("foo", None, "2.0", Some("0")),
                spec("foo", Some("x"), "1.0", Some("0")),
            ),
            // Epoch past u64: malformed, never saturated into
            // an ordering.
            (
                spec("foo", Some("99999999999999999999999999"), "1.0", Some("0")),
                spec("foo", None, "1.0", Some("0")),
            ),
            // Tied epoch+version, release missing on one side.
            (
                spec("foo", None, "2.0", None),
                spec("foo", None, "2.0", Some("0")),
            ),
            // Tied epoch+version, build-counter release.
            (
                spec("foo", None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                spec("foo", None, "2.0", Some("0")),
            ),
            // Guarded version: the branch is not picked.
            (
                "Name: foo\n%if 1\nVersion: 2.0\n%endif\nRelease: 0\n".to_string(),
                spec("foo", None, "1.0", Some("0")),
            ),
        ] {
            let judgement =
                judge_evr_downgrade(&pair("foo.spec", new), Some(&pair("foo.spec", base)));
            assert!(judgement.downgrades.is_empty(), "{judgement:?}");
            assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        }
    }

    #[test]
    fn macro_expanded_evr_judges() {
        let new =
            "%define major 2\nName: foo\nVersion: %{major}.0\nRelease: 1%{?dist}\n".to_string();
        let base = spec("foo", None, "2.0", Some("2"));
        let judgement = judge_evr_downgrade(&pair("foo.spec", new), Some(&pair("foo.spec", base)));
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
    }

    #[test]
    fn renamed_spec_matches_by_name_and_disjoint_is_unknown() {
        let renamed = judge_evr_downgrade(
            &pair("bar.spec", spec("foo", None, "1.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
        );
        assert_eq!(renamed.downgrades.len(), 1, "{renamed:?}");
        let disjoint = judge_evr_downgrade(
            &pair("bar.spec", spec("bar", None, "1.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
        );
        assert_eq!(disjoint.unknowns.len(), 1, "{disjoint:?}");
    }

    #[test]
    fn first_submission_skips_and_empty_base_is_unknown() {
        let new = pair("foo.spec", spec("foo", None, "1.0", Some("0")));
        let first = judge_evr_downgrade(&new, None);
        assert!(first.skipped.is_some(), "{first:?}");
        assert!(!first.is_pass(), "{first:?}");
        let empty_base = judge_evr_downgrade(&new, Some(&[]));
        assert_eq!(empty_base.unknowns.len(), 1, "{empty_base:?}");
    }

    #[test]
    fn new_spec_beside_a_matched_spec_carries_no_downgrade() {
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "1.0", Some("0"))),
        ];
        let base = pair("foo.spec", spec("foo", None, "1.0", Some("0")));
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert!(judgement.is_pass(), "{judgement:?}");
    }
}
