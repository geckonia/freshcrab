//! Consumer downgrade policy over the validator's full-EVR
//! judgement (`geectl::validators::judge_evr_downgrade`): the
//! validator judges the downgrade itself on every target kind,
//! and freshcrab's recorded intentional-downgrade decisions
//! (`downgrade_overrides:` config entries) authorize exact
//! proven downgrades over its typed EVR pairs. An intentional
//! downgrade has no silent path here: it surfaces as a
//! downgrade verdict unless an entry names exactly this
//! package, target project, and EVR pair — then it is an
//! allowed verdict naming who decided and why, never a silent
//! pass. One matching entry never authorizes a sibling
//! downgrade beside it, and an unjudgeable comparison is
//! never authorized by any entry.

use crate::config::DowngradeOverride;
use geectl::validators::{EffectivePackage, judge_evr_downgrade};

/// One proven downgrade: the exact spec and EVR pair (in
/// the validator's spelling) a registry downgrade error
/// names, so a consumer suppresses or replaces that error
/// only for its own spec and preserves a sibling's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DowngradeSpec {
    pub file: String,
    pub filed_evr: String,
    pub target_evr: String,
}

/// One policy judgement: unauthorized downgrade findings and
/// unjudgeable comparisons, each named, the authorized
/// downgrades with their recorded decisions, the matched
/// specs newer than the base, and the validator's recorded
/// skip when no comparison ran. Empty downgrades, empty
/// unknowns, and no skip is the only pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DowngradeJudgement {
    pub downgrades: Vec<String>,
    pub unknowns: Vec<String>,
    /// Downgrades an operator override authorized, each
    /// naming the decision: recorded, never silent, and not
    /// a refusal.
    pub allowed: Vec<String>,
    /// Matched specs whose filed EVR is newer than the base:
    /// the forward path reads this to decide Factory files
    /// are older over every spec, not only the stem.
    pub newer: Vec<String>,
    pub skipped: Option<String>,
    /// The authorized downgrades as exact spec/EVR pairs, for
    /// suppressing precisely their registry findings.
    pub authorized_specs: Vec<DowngradeSpec>,
    /// The unauthorized downgrades as exact spec/EVR pairs,
    /// for replacing precisely their registry findings with
    /// the policy rendering.
    pub unauthorized_specs: Vec<DowngradeSpec>,
}

impl DowngradeJudgement {
    /// Whether a recorded override authorizes every proven
    /// downgrade between the two sets, with at least one
    /// proven downgrade and nothing unjudgeable: the one
    /// decision the filing-force, changelog, and
    /// review-grading consumers share.
    pub fn fully_authorized(&self) -> bool {
        !self.authorized_specs.is_empty() && self.downgrades.is_empty() && self.unknowns.is_empty()
    }
}

/// The EVR spelling a judged downgrade carries, canonicalized
/// for the override match: a zero epoch spells either way
/// (`0:1.0` in the validator, `1.0` in a config entry), so
/// both sides drop it. The release spelling stands as
/// judged.
fn canonical_judged_evr(spelling: &str) -> String {
    match spelling.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            let epoch = epoch.trim_start_matches('0');
            if epoch.is_empty() {
                rest.to_string()
            } else {
                format!("{epoch}:{rest}")
            }
        }
        _ => spelling.to_string(),
    }
}

/// The EVR spelling a config entry carries, canonicalized
/// for the override match: the judged canonicalization,
/// plus the all-`?` release escape — a literal all-`?`
/// release carries one extra `?` in a config entry (the
/// escape that keeps it distinct from the
/// ambiguous-release spelling there), so an entry release
/// of two or more `?` names the literal one-shorter
/// spelling the judgement prints. Version carries no '-',
/// so the first dash opens the release.
fn canonical_entry_evr(spelling: &str) -> String {
    let rest = canonical_judged_evr(spelling);
    match rest.split_once('-') {
        Some((version, release)) if release.len() >= 2 && release.chars().all(|c| c == '?') => {
            format!("{version}-{}", &release[1..])
        }
        _ => rest,
    }
}

/// Judge the submitted specs against the base specs: the
/// validator's full-EVR judgement, with a proven downgrade
/// allowed only when an override names exactly the OBS
/// `package` (not the spec `Name:`, which may differ from
/// the package), `target_project`, and both EVRs; with no
/// package or no target project named no override can match,
/// so every proven downgrade refuses. `base` is `None` only
/// when the target carries no package yet (a first
/// submission), which the validator records as its skip.
pub fn judge_downgrade(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
    package: Option<&str>,
    target_project: Option<&str>,
    overrides: &[DowngradeOverride],
) -> DowngradeJudgement {
    let new_package = EffectivePackage::new(new_files.to_vec());
    let base_package = base_files.map(|files| EffectivePackage::new(files.to_vec()));
    let judgement = judge_evr_downgrade(&new_package, base_package.as_ref());
    let mut policy = DowngradeJudgement {
        unknowns: judgement.unjudgeable,
        newer: judgement.newer,
        skipped: judgement.skipped,
        ..DowngradeJudgement::default()
    };
    for downgrade in judgement.downgrades {
        let authorized = target_project.zip(package).and_then(|(target, package)| {
            overrides.iter().find(|entry| {
                entry.package == package
                    && entry.target_project == target
                    && canonical_entry_evr(&entry.filed_evr)
                        == canonical_judged_evr(&downgrade.filed_evr)
                    && canonical_entry_evr(&entry.target_evr)
                        == canonical_judged_evr(&downgrade.target_evr)
            })
        });
        match authorized {
            Some(entry) => {
                policy.allowed.push(format!(
                    "{}: filed EVR {} is older than {} in {} — an intentional downgrade authorized by {}: {}",
                    downgrade.file,
                    downgrade.filed_evr,
                    downgrade.target_evr,
                    entry.target_project,
                    entry.decided_by,
                    entry.reason
                ));
                policy.authorized_specs.push(DowngradeSpec {
                    file: downgrade.file,
                    filed_evr: downgrade.filed_evr,
                    target_evr: downgrade.target_evr,
                });
            }
            None => {
                policy.unauthorized_specs.push(DowngradeSpec {
                    file: downgrade.file.clone(),
                    filed_evr: downgrade.filed_evr.clone(),
                    target_evr: downgrade.target_evr.clone(),
                });
                policy.downgrades.push(format!(
                "{}: filed EVR {} is older than {} in the target — a downgrade; an intentional downgrade needs a recorded downgrade_overrides config entry naming this package, target, and EVR pair, never a silent pass",
                    downgrade.file, downgrade.filed_evr, downgrade.target_evr
                ))
            }
        }
    }
    policy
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

    fn override_entry(filed_evr: &str, target_evr: &str) -> DowngradeOverride {
        DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: filed_evr.to_string(),
            target_evr: target_evr.to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        }
    }

    #[test]
    fn an_unauthorized_downgrade_refuses_with_the_override_hint() {
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "1.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[],
        );
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        assert!(
            judgement.downgrades[0].contains("downgrade_overrides"),
            "{}",
            judgement.downgrades[0]
        );
        assert!(!judgement.fully_authorized());
    }

    #[test]
    fn an_exact_override_authorizes_and_records_the_decision() {
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "1.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-0", "2.0-0")],
        );
        assert!(judgement.downgrades.is_empty(), "{judgement:?}");
        assert_eq!(judgement.allowed.len(), 1, "{judgement:?}");
        assert!(
            judgement.allowed[0].contains("authorized by tom: bad upstream release"),
            "{}",
            judgement.allowed[0]
        );
        assert_eq!(
            judgement.authorized_specs,
            vec![DowngradeSpec {
                file: "foo.spec".to_string(),
                filed_evr: "1.0-0".to_string(),
                target_evr: "2.0-0".to_string(),
            }]
        );
        assert!(judgement.fully_authorized());
    }

    #[test]
    fn a_zero_epoch_spelling_matches_either_way() {
        // The validator spells an explicit zero epoch; a
        // config entry canonicalizes it away. Both spellings
        // of the same pair authorize.
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", Some("0"), "1.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-0", "2.0-0")],
        );
        assert!(judgement.fully_authorized(), "{judgement:?}");
        assert_eq!(judgement.authorized_specs[0].filed_evr, "0:1.0-0");
    }

    #[test]
    fn one_entry_never_authorizes_a_sibling_downgrade() {
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "1.0", Some("0"))),
        ];
        let base = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "2.0", Some("0"))),
        ];
        let judgement = judge_downgrade(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-0", "2.0-0")],
        );
        // The entry names the pair, so both specs carrying
        // that exact pair are its downgrades; a sibling at a
        // different pair beside them still refuses.
        assert_eq!(judgement.allowed.len(), 2, "{judgement:?}");
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "0.9", Some("0"))),
        ];
        let judgement = judge_downgrade(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-0", "2.0-0")],
        );
        assert_eq!(judgement.allowed.len(), 1, "{judgement:?}");
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        assert!(!judgement.fully_authorized());
    }

    #[test]
    fn no_package_or_target_named_authorizes_nothing() {
        for (package, target) in [(None, Some("openSUSE:Factory")), (Some("foo"), None)] {
            let judgement = judge_downgrade(
                &pair("foo.spec", spec("foo", None, "1.0", Some("0"))),
                Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
                package,
                target,
                &[override_entry("1.0-0", "2.0-0")],
            );
            assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
            assert!(judgement.allowed.is_empty(), "{judgement:?}");
        }
    }

    #[test]
    fn an_unjudgeable_comparison_is_never_authorized() {
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "%{version}", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-0", "2.0-0")],
        );
        assert!(!judgement.unknowns.is_empty(), "{judgement:?}");
        assert!(!judgement.fully_authorized());
    }

    #[test]
    fn a_literal_question_release_matches_through_the_entry_escape() {
        // A literal `??` release spells `???` in a config
        // entry (one extra `?`); the judgement prints the
        // literal spelling, and the entry authorizes it.
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "1.0", Some("??"))),
            Some(&pair("foo.spec", spec("foo", None, "2.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[override_entry("1.0-???", "2.0-0")],
        );
        assert!(judgement.fully_authorized(), "{judgement:?}");
    }

    #[test]
    fn newer_and_no_base_read_as_the_validator_judges_them() {
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "2.0", Some("0"))),
            Some(&pair("foo.spec", spec("foo", None, "1.0", Some("0")))),
            Some("foo"),
            Some("openSUSE:Factory"),
            &[],
        );
        assert_eq!(judgement.newer.len(), 1, "{judgement:?}");
        assert!(judgement.downgrades.is_empty(), "{judgement:?}");
        let judgement = judge_downgrade(
            &pair("foo.spec", spec("foo", None, "1.0", Some("0"))),
            None,
            Some("foo"),
            Some("openSUSE:Factory"),
            &[],
        );
        assert!(judgement.skipped.is_some(), "{judgement:?}");
        assert!(!judgement.fully_authorized());
    }
}
