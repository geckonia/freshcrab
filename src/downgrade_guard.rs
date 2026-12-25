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
//! spec's own `Name:` tag, so a renamed spec still compares;
//! a file match whose `Name:` matches a different base spec
//! is ambiguous identity, never the file match alone, and
//! two submitted specs claiming the same base spec — the
//! retained file under a new `Name:` beside a renamed file
//! carrying the old one — is ambiguous the same way: no
//! claimant judges, downgrades, or takes an override. An
//! unmatched submitted spec is genuinely new only when its
//! own identity parses and every base identity parses —
//! otherwise it can be a renamed base spec carrying a
//! downgrade beside a matched spec, and reads Unknown. The
//! mirror holds for a disappearing base spec: it is simply
//! removed only when its identity and every submitted
//! identity parse. When no submitted spec matches any base
//! spec at all, the comparison never ran and reads Unknown
//! — a rename must never hide a downgrade. A malformed or
//! missing deciding input (epoch, version, or the release
//! on an epoch+version tie) is Unknown, never a pass. No
//! base at all is a first submission: skipped, recorded,
//! never silently passed. An intentional downgrade has no
//! silent path here: it surfaces as a downgrade verdict
//! unless the operator recorded the decision as a
//! `downgrade_overrides:` config entry naming exactly this
//! package, target project, and EVR pair (see
//! [`crate::config::DowngradeOverride`]) — then it is an
//! allowed verdict naming who decided and why, never a
//! silent pass.

use crate::config::DowngradeOverride;
use crate::gates::is_spec_file;
use crate::version::{compare_versions, parse_spec_evr, parse_spec_name};
use std::cmp::Ordering;

/// One guard judgement: downgrade findings and unjudgeable
/// comparisons, each named, plus the recorded skip when no
/// base exists. Empty downgrades, empty unknowns, and no
/// skip is the only pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DowngradeJudgement {
    pub downgrades: Vec<String>,
    pub unknowns: Vec<String>,
    /// Downgrades an operator override authorized, each
    /// naming the decision: recorded, never silent, and not
    /// a refusal.
    pub allowed: Vec<String>,
    /// Matched specs whose filed EVR is newer than the
    /// base: the forward path reads this to decide Factory
    /// files are older over every spec, not only the stem.
    pub newer: Vec<String>,
    pub skipped: Option<String>,
}

impl DowngradeJudgement {
    #[cfg(test)]
    pub fn is_pass(&self) -> bool {
        self.downgrades.is_empty() && self.unknowns.is_empty() && self.skipped.is_none()
    }
}

/// Judge the submitted specs against the base specs with no
/// downgrade authorized: every proven downgrade refuses.
#[cfg(test)]
pub fn judge_evr_downgrade(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
) -> DowngradeJudgement {
    judge_evr_downgrade_with_overrides(new_files, base_files, None, None, &[])
}

/// The base counterpart of one submitted spec, resolved the
/// one way every consumer resolves it: by file name first
/// (case-insensitive), then by the spec's own `Name:` tag.
/// A file match whose `Name:` matches a different base spec
/// is ambiguous identity, and two counterparts either way
/// is ambiguous — which base EVR the submission replaces is
/// never guessed, and no consumer authorizes on a first
/// match the guard itself reads Unknown.
enum Counterpart {
    /// Exactly one base spec, by index.
    One(usize),
    /// No base spec matches.
    None,
    /// File and Name: match different base specs; the
    /// indices both identities named.
    FileNameDiffer(Vec<usize>),
    /// Several base specs match; their indices.
    Many(Vec<usize>),
}

impl Counterpart {
    /// The base indices this resolution names, whichever
    /// way it resolved.
    fn indices(&self) -> &[usize] {
        match self {
            Counterpart::One(index) => std::slice::from_ref(index),
            Counterpart::None => &[],
            Counterpart::FileNameDiffer(indices) | Counterpart::Many(indices) => indices,
        }
    }
}

/// How many submitted specs claim each base spec, counting
/// every index a resolution names: a base claimed more
/// than once has no single submitted counterpart, so a
/// one-to-one claim on it beside another claimant — a
/// retained `foo.spec` renamed to `Name: bar` beside an
/// added `renamed.spec` carrying `Name: foo`, both naming
/// the base `foo.spec`/`Name: foo` — is ambiguous identity
/// for every claimant, never two judgements against the
/// same base EVR and never an override for either.
fn base_claim_counts(counterparts: &[Counterpart], base_len: usize) -> Vec<usize> {
    let mut claims = vec![0usize; base_len];
    for counterpart in counterparts {
        // One submitted spec naming a base twice (file and
        // Name: both) is one claim, not two.
        let mut named: Vec<usize> = Vec::new();
        for index in counterpart.indices() {
            if !named.contains(index) {
                named.push(*index);
                claims[*index] += 1;
            }
        }
    }
    claims
}

fn counterpart(
    new_file: &str,
    new_name: Option<&str>,
    base_specs: &[&(String, String)],
    base_names: &[Option<String>],
) -> Counterpart {
    let by_file: Vec<usize> = base_specs
        .iter()
        .enumerate()
        .filter(|(_, (base_file, _))| base_file.eq_ignore_ascii_case(new_file))
        .map(|(index, _)| index)
        .collect();
    let by_name: Vec<usize> = match new_name {
        Some(name) => base_names
            .iter()
            .enumerate()
            .filter(|(_, base_name)| base_name.as_deref() == Some(name))
            .map(|(index, _)| index)
            .collect(),
        None => Vec::new(),
    };
    let counterparts = if by_file.is_empty() {
        by_name
    } else if by_name.is_empty() || by_name == by_file {
        by_file
    } else {
        return Counterpart::FileNameDiffer(by_file.into_iter().chain(by_name).collect());
    };
    match counterparts.as_slice() {
        [] => Counterpart::None,
        [index] => Counterpart::One(*index),
        many => Counterpart::Many(many.to_vec()),
    }
}

/// Judge the submitted specs against the base specs. Both
/// sides are `(file name, spec text)` pairs; non-spec files
/// are ignored. `base` is `None` only when the target
/// carries no package yet (a first submission). A proven
/// downgrade is allowed only when an override names exactly
/// the OBS `package` (not the spec `Name:`, which may differ
/// from the package), `target_project`, and both EVRs as
/// spelled here; with no package or no target project named
/// no override can match, so the downgrade refuses.
pub fn judge_evr_downgrade_with_overrides(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
    package: Option<&str>,
    target_project: Option<&str>,
    overrides: &[DowngradeOverride],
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
    // Identity per spec, read once: `None` is an identity
    // this guard cannot establish (absent, empty, guarded,
    // duplicated, or malformed Name:), never a name that
    // simply matches nothing.
    let new_names: Vec<Option<String>> = new_specs
        .iter()
        .map(|(_, text)| parse_spec_name(text))
        .collect();
    let base_names: Vec<Option<String>> = base_specs
        .iter()
        .map(|(_, text)| parse_spec_name(text))
        .collect();
    // Every counterpart resolved before any judgement: a
    // base spec claimed by two submitted specs is
    // ambiguous for both claimants, so neither judges
    // against it and no override authorizes either.
    let counterparts: Vec<Counterpart> = new_specs
        .iter()
        .enumerate()
        .map(|(new_index, (new_file, _))| {
            counterpart(
                new_file,
                new_names[new_index].as_deref(),
                &base_specs,
                &base_names,
            )
        })
        .collect();
    let claims = base_claim_counts(&counterparts, base_specs.len());
    let mut matched_any = false;
    let mut matched_base = vec![false; base_specs.len()];
    let mut unmatched_new: Vec<usize> = Vec::new();
    for (new_index, (new_file, new_text)) in new_specs.iter().enumerate() {
        let base = match &counterparts[new_index] {
            Counterpart::None => {
                unmatched_new.push(new_index);
                continue;
            }
            Counterpart::One(index) if claims[*index] > 1 => {
                matched_base[*index] = true;
                matched_any = true;
                judgement.unknowns.push(format!(
                    "{new_file}: another submitted spec also matches base spec {}, so the EVR comparison is ambiguous",
                    base_specs[*index].0
                ));
                continue;
            }
            Counterpart::One(index) => {
                matched_base[*index] = true;
                base_specs[*index]
            }
            Counterpart::FileNameDiffer(indices) => {
                for index in indices {
                    matched_base[*index] = true;
                }
                matched_any = true;
                judgement.unknowns.push(format!(
                    "{new_file}: its file name and its Name: tag match different base specs, so the EVR comparison is ambiguous"
                ));
                continue;
            }
            Counterpart::Many(indices) => {
                for index in indices {
                    matched_base[*index] = true;
                }
                matched_any = true;
                judgement.unknowns.push(format!(
                    "{new_file}: {} base specs match it, so the EVR comparison is ambiguous",
                    indices.len()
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
            Some(Ordering::Less) => {
                // The recorded human decision, when one names
                // exactly this package, target, and EVR pair.
                // Anything less exact refuses: the override
                // authorizes that one downgrade, no other.
                let authorized = target_project.zip(package).and_then(|(target, package)| {
                    overrides.iter().find(|entry| {
                        entry.package == package
                            && entry.target_project == target
                            && entry.filed_evr == filed.to_string()
                            && entry.target_evr == current.to_string()
                    })
                });
                match authorized {
                    Some(entry) => judgement.allowed.push(format!(
                        "{new_file}: filed EVR {filed} is older than {current} in {} — an intentional downgrade authorized by {}: {}",
                        entry.target_project, entry.decided_by, entry.reason
                    )),
                    None => judgement.downgrades.push(format!(
                        "{new_file}: filed EVR {filed} is older than {current} in the target — a downgrade; an intentional downgrade needs a recorded downgrade_overrides config entry naming this package, target, and EVR pair, never a silent pass"
                    )),
                }
            }
            Some(Ordering::Greater) => {
                judgement.newer.push(format!(
                    "{new_file}: filed EVR {filed} is newer than {current} in the target"
                ));
            }
            Some(Ordering::Equal) => {}
            None => {
                let side = match (&filed.release, &current.release) {
                    (
                        crate::version::SpecRelease::Concrete(_),
                        crate::version::SpecRelease::Concrete(_),
                    ) => "both sides",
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
        return judgement;
    }
    // An unmatched submitted spec beside a matched one is
    // genuinely new only when its identity parses and every
    // base identity parses: with an unreadable identity on
    // either side it can be a renamed base spec, and a
    // rename must never hide a downgrade beside the match.
    let mut unmatched_unknown = false;
    for index in unmatched_new {
        if new_names[index].is_none() || base_names.iter().any(Option::is_none) {
            unmatched_unknown = true;
            judgement.unknowns.push(format!(
                "{}: no base spec matches it and a spec identity cannot be read, so it cannot be established as a genuinely new spec",
                new_specs[index].0
            ));
        }
    }
    // The mirror: a disappearing base spec is simply removed
    // only when its identity and every submitted identity
    // parse, so an unreadable identity cannot hide which
    // package went away beside a matched spec. When an
    // unmatched submitted spec already reported the same
    // identity gap, it is not reported twice.
    for (index, (base_file, _)) in base_specs.iter().enumerate() {
        if unmatched_unknown {
            break;
        }
        if !matched_base[index]
            && (base_names[index].is_none() || new_names.iter().any(Option::is_none))
        {
            judgement.unknowns.push(format!(
                "{base_file}: no submitted spec matches it and a spec identity cannot be read, so it cannot be established as simply removed"
            ));
        }
    }
    judgement
}

/// One spec an override decision affects: a proven
/// downgrade, or the epoch-bump sibling (filed EVR newer
/// by epoch while the version goes backwards, which the
/// version-only registry and changelog rules refuse).
/// `authorized` is whether a recorded entry names exactly
/// this package, target, and EVR pair.
struct AffectedSpec {
    file: String,
    filed: crate::version::SpecEvr,
    current: crate::version::SpecEvr,
    authorized: bool,
    decided_by: String,
    reason: String,
}

/// Every affected spec between the two sets, resolved
/// through the guard's own counterpart resolution: an
/// ambiguous match affects nothing here either — a
/// first-match authorization beside the guard's Unknown
/// would be a false audit record. A base spec claimed by
/// two submitted specs is ambiguous the same way, so no
/// claimant's downgrade or epoch bump is authorized,
/// suppressed, or recorded here.
fn affected_specs(
    new_files: &[(String, String)],
    base_files: &[(String, String)],
    package: &str,
    target_project: &str,
    overrides: &[DowngradeOverride],
) -> Vec<AffectedSpec> {
    let base_specs: Vec<&(String, String)> = base_files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .collect();
    let base_names: Vec<Option<String>> = base_specs
        .iter()
        .map(|(_, text)| parse_spec_name(text))
        .collect();
    let new_specs: Vec<&(String, String)> = new_files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .collect();
    let counterparts: Vec<Counterpart> = new_specs
        .iter()
        .map(|(new_file, new_text)| {
            counterpart(
                new_file,
                parse_spec_name(new_text).as_deref(),
                &base_specs,
                &base_names,
            )
        })
        .collect();
    let claims = base_claim_counts(&counterparts, base_specs.len());
    let mut affected = Vec::new();
    for (new_index, (new_file, new_text)) in new_specs.iter().enumerate() {
        let Counterpart::One(index) = counterparts[new_index] else {
            continue;
        };
        if claims[index] > 1 {
            continue;
        }
        let base_text = &base_specs[index].1;
        let (Ok(filed), Ok(current)) = (parse_spec_evr(new_text), parse_spec_evr(base_text)) else {
            continue;
        };
        let downgrade = filed.compare(&current) == Some(Ordering::Less);
        let epoch_bump = filed.epoch > current.epoch
            && compare_versions(&filed.version, &current.version) == Ordering::Less;
        if !downgrade && !epoch_bump {
            continue;
        }
        let entry = overrides.iter().find(|entry| {
            entry.package == package
                && entry.target_project == target_project
                && entry.filed_evr == filed.to_string()
                && entry.target_evr == current.to_string()
        });
        affected.push(AffectedSpec {
            file: new_file.clone(),
            filed,
            current,
            authorized: entry.is_some(),
            decided_by: entry
                .map(|entry| entry.decided_by.clone())
                .unwrap_or_default(),
            reason: entry.map(|entry| entry.reason.clone()).unwrap_or_default(),
        });
    }
    affected
}

/// One authorized affected spec: the exact spec and EVR
/// pair a registry downgrade error names, so a consumer
/// suppresses that error only for its own authorized
/// spec and preserves a sibling's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedDowngradeSpec {
    pub file: String,
    pub filed_evr: String,
    pub target_evr: String,
}

/// The authorized affected specs between the two sets:
/// plain downgrades (version-, release-only and
/// epoch-drop alike) and epoch-bump siblings, each named
/// by its own recorded entry. `affected_specs` already
/// yields only those shapes, so no version filter here:
/// a release-only or epoch-drop downgrade is waivable
/// exactly like a version downgrade.
pub fn authorized_downgrade_specs(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
    package: Option<&str>,
    target_project: Option<&str>,
    overrides: &[DowngradeOverride],
) -> Vec<AuthorizedDowngradeSpec> {
    let (Some(base_files), Some(package), Some(target)) = (base_files, package, target_project)
    else {
        return Vec::new();
    };
    affected_specs(new_files, base_files, package, target, overrides)
        .into_iter()
        .filter(|spec| spec.authorized)
        .map(|spec| AuthorizedDowngradeSpec {
            file: spec.file,
            filed_evr: spec.filed.to_string(),
            target_evr: spec.current.to_string(),
        })
        .collect()
}

/// The epoch-bump sibling of an authorized downgrade: filed
/// EVR newer by epoch while the version goes backwards. The
/// guard passes it (EVR order), but the version-only registry
/// and changelog rules refuse it, so the same recorded entry
/// authorizes those legs. Returns one message per spec whose
/// version is lower under a newer epoch and whose exact EVR
/// pair an entry names for this package and target; empty
/// authorizes nothing.
pub fn authorized_version_lower(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
    package: Option<&str>,
    target_project: Option<&str>,
    overrides: &[DowngradeOverride],
) -> Vec<String> {
    let (Some(base_files), Some(package), Some(target)) = (base_files, package, target_project)
    else {
        return Vec::new();
    };
    affected_specs(new_files, base_files, package, target, overrides)
        .into_iter()
        .filter(|spec| {
            spec.authorized
                && spec.filed.epoch > spec.current.epoch
                && compare_versions(&spec.filed.version, &spec.current.version) == Ordering::Less
        })
        .map(|spec| {
            format!(
                "{}: filed version {} is older than {} in {} under a newer epoch — authorized by {}: {}",
                spec.file,
                spec.filed.version,
                spec.current.version,
                target, spec.decided_by, spec.reason,
            )
        })
        .collect()
}

/// Whether a recorded override authorizes every affected
/// spec between the two sets — every proven downgrade and
/// every epoch-bump sibling — with nothing unjudgeable.
/// One matching entry never authorizes the whole filing
/// beside an unauthorized sibling. The one decision the
/// filing-force, changelog, and review-grading consumers
/// share.
pub fn downgrade_fully_authorized(
    new_files: &[(String, String)],
    base_files: Option<&[(String, String)]>,
    package: Option<&str>,
    target_project: Option<&str>,
    overrides: &[DowngradeOverride],
) -> bool {
    let (Some(base_files), Some(package), Some(target)) = (base_files, package, target_project)
    else {
        return false;
    };
    let judgement = judge_evr_downgrade_with_overrides(
        new_files,
        Some(base_files),
        Some(package),
        Some(target),
        overrides,
    );
    let affected = affected_specs(new_files, base_files, package, target, overrides);
    !affected.is_empty()
        && affected.iter().all(|spec| spec.authorized)
        && judgement.downgrades.is_empty()
        && judgement.unknowns.is_empty()
}

/// The filing-force decision over already-read spec pairs:
/// `Some(message)` only when a recorded entry authorizes
/// every proven downgrade (or epoch-bump sibling) and
/// nothing is unjudgeable. Pure, so the gateway wiring and
/// its test judge the same decision.
pub fn filing_force_authorized(
    new_files: &[(String, String)],
    base_files: &[(String, String)],
    package: &str,
    target_project: &str,
    overrides: &[DowngradeOverride],
) -> Option<String> {
    if !downgrade_fully_authorized(
        new_files,
        Some(base_files),
        Some(package),
        Some(target_project),
        overrides,
    ) {
        return None;
    }
    let judgement = judge_evr_downgrade_with_overrides(
        new_files,
        Some(base_files),
        Some(package),
        Some(target_project),
        overrides,
    );
    let version_lower = authorized_version_lower(
        new_files,
        Some(base_files),
        Some(package),
        Some(target_project),
        overrides,
    );
    Some(
        judgement
            .allowed
            .iter()
            .chain(version_lower.iter())
            .cloned()
            .collect::<Vec<_>>()
            .join("; "),
    )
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
            // One-sided build-counter spelling against a
            // concrete release on an epoch+version tie: the
            // placeholder is OBS-assigned at build time, not a
            // release value, so a same-version resubmission is
            // not a downgrade and not unjudgeable.
            (
                spec("foo", None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                spec("foo", None, "2.0", Some("0")),
            ),
            (
                spec("foo", None, "2.0", Some("150600.3.1")),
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
            // Tied epoch+version, a malformed release that is
            // not the build-counter placeholder.
            (
                spec("foo", None, "2.0", Some("%(echo 1)")),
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

    #[test]
    fn unmatched_spec_with_unreadable_identity_is_unknown_beside_a_match() {
        // A renamed spec whose Name: cannot be read beside a
        // matched spec must not pass as genuinely new: it can
        // carry the disappearing base spec's downgrade.
        let base = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "2.0", Some("0"))),
        ];
        for unreadable in [
            // Guarded Name:.
            "%if 1\nName: bar\n%endif\nVersion: 1.0\nRelease: 0\n".to_string(),
            // Empty Name:.
            "Name:\nVersion: 1.0\nRelease: 0\n".to_string(),
            // Duplicated Name:.
            "Name: bar\nName: bar\nVersion: 1.0\nRelease: 0\n".to_string(),
            // Absent Name:.
            "Version: 1.0\nRelease: 0\n".to_string(),
        ] {
            let new = vec![
                ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
                ("baz.spec".to_string(), unreadable),
            ];
            let judgement = judge_evr_downgrade(&new, Some(&base));
            assert!(judgement.downgrades.is_empty(), "{judgement:?}");
            assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        }
        // Mirror: the disappearing base spec's identity is
        // unreadable, so a readable unmatched submitted spec
        // cannot be established as genuinely new.
        let base_unreadable = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            (
                "bar.spec".to_string(),
                "%if 1\nName: bar\n%endif\nVersion: 2.0\nRelease: 0\n".to_string(),
            ),
        ];
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("baz.spec".to_string(), spec("baz", None, "1.0", Some("0"))),
        ];
        let judgement = judge_evr_downgrade(&new, Some(&base_unreadable));
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        // A disappearing base spec with unreadable identity
        // beside a matched spec is unknown even with no
        // unmatched submitted spec.
        let new = pair("foo.spec", spec("foo", None, "2.0", Some("0")));
        let judgement = judge_evr_downgrade(&new, Some(&base_unreadable));
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        // Mirror: a readable disappearing base spec beside a
        // matched submitted spec whose identity is unreadable
        // cannot be established as simply removed.
        let new = pair(
            "foo.spec",
            "%if 1\nName: foo\n%endif\nVersion: 2.0\nRelease: 0\n".to_string(),
        );
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        // A genuinely new spec does not rescue a readable
        // disappearing base spec beside a matched submitted
        // spec whose identity is unreadable.
        let new = vec![
            (
                "foo.spec".to_string(),
                "%if 1\nName: foo\n%endif\nVersion: 2.0\nRelease: 0\n".to_string(),
            ),
            ("baz.spec".to_string(), spec("baz", None, "1.0", Some("0"))),
        ];
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        // Genuinely new beside a matched spec, with a readable
        // disappearing base spec: every identity parses and
        // no name matches, so this still passes.
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("baz.spec".to_string(), spec("baz", None, "1.0", Some("0"))),
        ];
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert!(judgement.is_pass(), "{judgement:?}");
    }

    #[test]
    fn recorded_override_allows_exactly_the_named_downgrade() {
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let new = pair("foo.spec", spec("foo", None, "1.0", Some("0")));
        let base = pair("foo.spec", spec("foo", None, "2.0", Some("0")));
        let allowed = judge_evr_downgrade_with_overrides(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert!(allowed.downgrades.is_empty(), "{allowed:?}");
        assert!(allowed.unknowns.is_empty(), "{allowed:?}");
        assert_eq!(allowed.allowed.len(), 1, "{allowed:?}");
        assert!(
            allowed.allowed[0].contains("authorized by tom"),
            "{allowed:?}"
        );
        assert!(
            allowed.allowed[0].contains("bad upstream release"),
            "{allowed:?}"
        );
        // Anything less exact refuses: another target, no
        // target named, another filed EVR, another package.
        for (target, overrides) in [
            (Some("devel:foo"), std::slice::from_ref(&entry)),
            (None, std::slice::from_ref(&entry)),
        ] {
            let judgement = judge_evr_downgrade_with_overrides(
                &new,
                Some(&base),
                Some("foo"),
                target,
                overrides,
            );
            assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
            assert!(judgement.allowed.is_empty(), "{judgement:?}");
        }
        let other_filed = pair("foo.spec", spec("foo", None, "0.9", Some("0")));
        let judgement = judge_evr_downgrade_with_overrides(
            &other_filed,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        let renamed = pair("bar.spec", spec("bar", None, "1.0", Some("0")));
        let bar_base = pair("bar.spec", spec("bar", None, "2.0", Some("0")));
        let judgement = judge_evr_downgrade_with_overrides(
            &renamed,
            Some(&bar_base),
            Some("bar"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        // An override never rescues an unjudgeable comparison.
        let unjudgeable = pair("foo.spec", "Name: foo\nRelease: 0\n".to_string());
        let judgement = judge_evr_downgrade_with_overrides(
            &unjudgeable,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
        assert!(judgement.allowed.is_empty(), "{judgement:?}");
    }

    #[test]
    fn override_binds_obs_package_not_spec_name_and_epoch_bump() {
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        // A renamed spec still matches on the OBS package;
        // the spec Name: alone authorizes nothing.
        let new = pair("foo.spec", spec("foo-rename", None, "1.0", Some("0")));
        let base = pair("foo.spec", spec("foo-rename", None, "2.0", Some("0")));
        let judgement = judge_evr_downgrade_with_overrides(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.allowed.len(), 1, "{judgement:?}");
        let judgement = judge_evr_downgrade_with_overrides(
            &new,
            Some(&base),
            Some("foo-rename"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        // The epoch-bump sibling: EVR newer, version older.
        let bumped = pair("foo.spec", spec("foo", Some("1"), "1.0", Some("0")));
        let base = pair("foo.spec", spec("foo", None, "2.0", Some("0")));
        let mut bump_entry = entry.clone();
        bump_entry.filed_evr = "1:1.0-0".to_string();
        let messages = authorized_version_lower(
            &bumped,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&bump_entry),
        );
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(
            authorized_version_lower(
                &bumped,
                Some(&base),
                Some("foo"),
                Some("devel:foo"),
                std::slice::from_ref(&bump_entry),
            )
            .is_empty()
        );
    }

    #[test]
    fn filing_force_decision_is_exact() {
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:foo".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let new = pair("foo.spec", spec("foo", None, "1.0", Some("0")));
        let base = pair("foo.spec", spec("foo", None, "2.0", Some("0")));
        assert!(
            filing_force_authorized(
                &new,
                &base,
                "foo",
                "devel:foo",
                std::slice::from_ref(&entry),
            )
            .is_some()
        );
        // Wrong target, wrong package, no entry: no force.
        for (package, target, overrides) in [
            ("foo", "openSUSE:Factory", std::slice::from_ref(&entry)),
            ("bar", "devel:foo", std::slice::from_ref(&entry)),
            ("foo", "devel:foo", &[][..]),
        ] {
            assert!(filing_force_authorized(&new, &base, package, target, overrides).is_none());
        }
        // A plain downgrade never reads as epoch-bump.
        assert!(
            authorized_version_lower(
                &new,
                Some(&base),
                Some("foo"),
                Some("devel:foo"),
                std::slice::from_ref(&entry),
            )
            .is_empty()
        );
        // Renamed spec file epoch-bump matches by Name:.
        let bumped = pair("bar.spec", spec("foo", Some("1"), "1.0", Some("0")));
        let mut bump_entry = entry.clone();
        bump_entry.filed_evr = "1:1.0-0".to_string();
        assert_eq!(
            authorized_version_lower(
                &bumped,
                Some(&base),
                Some("foo"),
                Some("devel:foo"),
                std::slice::from_ref(&bump_entry),
            )
            .len(),
            1
        );
    }

    #[test]
    fn filing_force_requires_every_affected_spec_authorized() {
        // An authorized downgrade beside an unauthorized
        // epoch bump (version lower, EVR newer): the one
        // entry authorizes its own spec only, never force
        // for the whole filing.
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:foo".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let new = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            (
                "bar.spec".to_string(),
                spec("bar", Some("1"), "1.0", Some("0")),
            ),
        ];
        let base = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "2.0", Some("0"))),
        ];
        assert!(
            filing_force_authorized(
                &new,
                &base,
                "foo",
                "devel:foo",
                std::slice::from_ref(&entry),
            )
            .is_none()
        );
        // With its own entry for the epoch bump, force is
        // authorized for both.
        let mut bump_entry = entry.clone();
        bump_entry.filed_evr = "1:1.0-0".to_string();
        assert!(
            filing_force_authorized(&new, &base, "foo", "devel:foo", &[entry, bump_entry],)
                .is_some()
        );
    }

    #[test]
    fn version_lower_never_authorizes_on_an_ambiguous_counterpart() {
        // File-vs-Name matching different base specs, and
        // duplicate base specs: the guard reads Unknown, so
        // the epoch-bump sibling authorizes nothing either —
        // no first-match audit line beside the Unknown.
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "1:1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "epoch bump".to_string(),
        };
        let bumped = pair("foo.spec", spec("bar", Some("1"), "1.0", Some("0")));
        let differ = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "2.0", Some("0"))),
        ];
        assert!(
            authorized_version_lower(
                &bumped,
                Some(&differ),
                Some("foo"),
                Some("openSUSE:Factory"),
                std::slice::from_ref(&entry),
            )
            .is_empty()
        );
        let bumped = pair("foo.spec", spec("foo", Some("1"), "1.0", Some("0")));
        let duplicate = vec![
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
            ("foo.spec".to_string(), spec("foo", None, "2.0", Some("0"))),
        ];
        assert!(
            authorized_version_lower(
                &bumped,
                Some(&duplicate),
                Some("foo"),
                Some("openSUSE:Factory"),
                std::slice::from_ref(&entry),
            )
            .is_empty()
        );
    }

    #[test]
    fn name_matching_a_different_base_than_the_file_is_unknown() {
        // The submitted file matches one base spec while its
        // Name: matches another, disappearing one: which EVR
        // it replaces is ambiguous, never the file match alone.
        let base = vec![
            ("foo.spec".to_string(), spec("foo", None, "1.0", Some("0"))),
            ("bar.spec".to_string(), spec("bar", None, "9.0", Some("0"))),
        ];
        let new = pair("foo.spec", spec("bar", None, "2.0", Some("0")));
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert!(judgement.downgrades.is_empty(), "{judgement:?}");
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
    }

    #[test]
    fn two_submitted_specs_claiming_one_base_are_ambiguous() {
        // The retained foo.spec renamed to Name: bar (file
        // match) beside an added renamed.spec carrying
        // Name: foo (name match): both claim the one base
        // foo.spec/Name: foo. Neither judges against it —
        // no downgrade, no newer, and no override for
        // either claimant, in grading or in affected_specs.
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let base = pair("foo.spec", spec("foo", None, "2.0", Some("0")));
        let new = vec![
            ("foo.spec".to_string(), spec("bar", None, "1.0", Some("0"))),
            (
                "renamed.spec".to_string(),
                spec("foo", None, "1.0", Some("0")),
            ),
        ];
        let judgement = judge_evr_downgrade_with_overrides(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert!(judgement.downgrades.is_empty(), "{judgement:?}");
        assert!(judgement.allowed.is_empty(), "{judgement:?}");
        assert!(judgement.newer.is_empty(), "{judgement:?}");
        assert_eq!(judgement.unknowns.len(), 2, "{judgement:?}");
        assert!(
            judgement
                .unknowns
                .iter()
                .all(|unknown| unknown.contains("another submitted spec also matches")),
            "{judgement:?}"
        );
        // affected_specs grants nothing either: no registry
        // suppression, no epoch-bump line, no filing force.
        assert!(
            authorized_downgrade_specs(
                &new,
                Some(&base),
                Some("foo"),
                Some("openSUSE:Factory"),
                std::slice::from_ref(&entry),
            )
            .is_empty()
        );
        assert!(!downgrade_fully_authorized(
            &new,
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        ));
        assert!(
            filing_force_authorized(
                &new,
                &base,
                "foo",
                "openSUSE:Factory",
                std::slice::from_ref(&entry),
            )
            .is_none()
        );
        // One claimant alone still judges and takes the
        // override: the ambiguity is the reuse, not the
        // rename.
        let judgement = judge_evr_downgrade_with_overrides(
            &new[1..],
            Some(&base),
            Some("foo"),
            Some("openSUSE:Factory"),
            std::slice::from_ref(&entry),
        );
        assert_eq!(judgement.allowed.len(), 1, "{judgement:?}");
        assert!(judgement.unknowns.is_empty(), "{judgement:?}");
    }
}
