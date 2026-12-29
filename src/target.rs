//! Distribution targets: Factory and Leap.
//!
//! freshcrab watches Factory, and a maintained Leap release in
//! testing mode (see `docs/leap-and-cve.md`): stable distros
//! backport security patches instead of bumping versions, so the
//! "is this fixed?" question is different there — a CVE is fixed
//! when the backported patch is present, not when the version
//! number rises. This module is the extension point for that: the
//! target identity, the per-target update policy, and the
//! implemented gate.
//!
//! A Leap target runs only for a maintained release
//! (`Target::maintenance_route`): an end-of-life or unknown
//! release has no maintenance to file to and is refused. The
//! Leap watcher produces security entries for the configured
//! `leap_cves`; the worker's maintenance filing path
//! (`Worker::run_maintenance`) consumes them, held by testing
//! mode until live Leap filing is proven.

use crate::cve::{CveId, changelog_names_cve};
use crate::version::{is_newer, strip_version_prefix};
use geectl::obs::{MaintainedInstance, SleMembershipKind};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A distribution the pipeline can target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Target {
    /// openSUSE:Factory (Tumbleweed rolling).
    #[default]
    Factory,
    /// An openSUSE Leap release, e.g. `Leap { version: "16.0" }`.
    Leap { version: String },
}

impl Target {
    /// Parse a target name: `"factory"`, `"leap-16.0"`, `"leap-15.6"`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "factory" => Ok(Target::Factory),
            _ => match s.strip_prefix("leap-") {
                Some(version) if is_leap_version(version) => Ok(Target::Leap {
                    version: version.to_string(),
                }),
                _ => Err(format!(
                    "unknown distribution target: {shown:?}",
                    shown = crate::url::redact_label_for_error(s)
                )),
            },
        }
    }

    /// The OBS project for this target.
    pub fn obs_project(&self) -> String {
        match self {
            Target::Factory => "openSUSE:Factory".to_string(),
            Target::Leap { version } => format!("openSUSE:Leap:{version}"),
        }
    }

    /// True when the pipeline implements this target: Factory,
    /// and a Leap release with a maintenance route. A Leap
    /// release with no route (end-of-life, unknown) is refused
    /// at startup and at check time. Testing mode gates the
    /// Leap target separately (see `Config::validate_targets`).
    pub fn is_implemented(&self) -> bool {
        match self {
            Target::Factory => true,
            Target::Leap { .. } => self.maintenance_route() != MaintenanceRoute::NotMaintained,
        }
    }

    /// The Leap release version (`"16.0"`), or `None` for
    /// Factory.
    pub fn leap_version(&self) -> Option<&str> {
        match self {
            Target::Leap { version } => Some(version),
            Target::Factory => None,
        }
    }

    /// True for Leap targets.
    pub fn is_leap(&self) -> bool {
        matches!(self, Target::Leap { .. })
    }

    /// Whether this release is maintained on git (Gitea):
    /// 16.0 and 16.1 have no `:Update` project and are
    /// maintained on the pool repos. The allowlist is explicit:
    /// a future git-maintained release is added here, never
    /// inferred from the version shape.
    pub fn is_git_maintained(&self) -> bool {
        matches!(self, Target::Leap { version } if version == "16.0" || version == "16.1")
    }

    /// Which forge a maintenance update for this target files
    /// to. One helper, shared by `run_maintenance` and the
    /// executor's branch step, so the two can never route the
    /// same release differently: a git-maintained release files
    /// a Gitea pull request; anything else is not maintained
    /// (15.6 and older are end-of-life; an unknown version has
    /// no maintenance to file to). Factory is not maintained
    /// either — it files submit requests, never maintenance
    /// updates.
    pub fn maintenance_route(&self) -> MaintenanceRoute {
        if self.is_git_maintained() {
            MaintenanceRoute::Gitea
        } else {
            MaintenanceRoute::NotMaintained
        }
    }
}

/// Which forge a Leap maintenance update files to, decided
/// once from the release: a git-maintained release files a
/// Gitea pull request; anything else is not maintained — no
/// pool read, no filing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintenanceRoute {
    /// File a Gitea pull request against the pool repo.
    Gitea,
    /// Not a maintained release: refuse, do not file anywhere.
    NotMaintained,
}

/// Where a package's update routes once its SLE/SLFO membership
/// in the entry target is known (geectl's `sle_membership` leaf,
/// mirroring check_source's routing decline). Only `Community`
/// may file through freshcrab's Factory submit or community Leap
/// maintenance routes. An SLE-base package routes through the
/// SLE workflow and an SLFO package through a Leap feature
/// request. SLE 12/15 are supported and still use OBS
/// Maintenance workflows, so the OBS incident arm is retained
/// as the SLE 12/15 incident path: Leap 15.6 reaching
/// end-of-life removes Leap's use of the arm, not the arm's
/// merit. The arm is gated on the proof chain in
/// [`sle_incident_target`] and [`select_sle_instance`], and
/// filing waits a proven maintenance target (see
/// `docs/leap-and-cve.md`); until then both routings refuse
/// the community routes before any pool read, branch, or
/// filing, naming the redirect instead of filing a request
/// check_source would decline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SleRouting {
    /// Neither decline applies: the community route stands.
    Community,
    /// The package exists in the SLE project: the SLE workflow
    /// owns it. `update_project` is the name-derived SLE update
    /// sibling (`SUSE:SLE-15-SP6:GA` ->
    /// `SUSE:SLE-15-SP6:Update`), a redirect hint only: it is a
    /// proven incident target only when the server records it
    /// as the SLE project's `OBS:UpdateProject`
    /// ([`sle_refusal_reason`]); any other project shape names
    /// no sibling rather than guessing one.
    SleWorkflow {
        sle_project: String,
        update_project: Option<String>,
    },
    /// The package is listed in the SLFO packagelist: updating
    /// it from SLFO goes through a Leap feature request.
    SlfoFeatureRequest {
        pseudometa_project: String,
        pseudometa_package: String,
        packagelist_file: String,
    },
}

/// The routing decision for one membership verdict: the typed
/// input is geectl's leaf verdict, never a local re-derivation
/// of the `OSRT:Config` rules.
pub fn sle_routing(kind: &SleMembershipKind) -> SleRouting {
    match kind {
        SleMembershipKind::NotSle => SleRouting::Community,
        SleMembershipKind::SleBase { sle_project } => SleRouting::SleWorkflow {
            update_project: sle_update_project(sle_project),
            sle_project: sle_project.clone(),
        },
        SleMembershipKind::Slfo {
            pseudometa_project,
            pseudometa_package,
            packagelist_file,
        } => SleRouting::SlfoFeatureRequest {
            pseudometa_project: pseudometa_project.clone(),
            pseudometa_package: pseudometa_package.clone(),
            packagelist_file: packagelist_file.clone(),
        },
    }
}

/// The SLE release beside a proven-shape SLE GA or update
/// project: exactly `SUSE:SLE-12[-SP<digits>]` or
/// `SUSE:SLE-15[-SP<digits>]` before the suffix. SLE 12/15
/// are the supported OBS-maintenance lines; any other major
/// or shape derives nothing rather than guessing a sibling
/// from an arbitrary configured project name.
fn sle_release<'a>(project: &'a str, suffix: &str) -> Option<&'a str> {
    let release = project.strip_prefix("SUSE:SLE-")?.strip_suffix(suffix)?;
    let (major, service_pack) = match release.split_once("-SP") {
        Some((major, service_pack)) => (major, Some(service_pack)),
        None => (release, None),
    };
    let digits = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit());
    if matches!(major, "12" | "15") && service_pack.is_none_or(digits) {
        Some(release)
    } else {
        None
    }
}

/// The SLE update project beside a proven-shape SLE GA
/// project (`SUSE:SLE-12[-SP<digits>]:GA` or
/// `SUSE:SLE-15[-SP<digits>]:GA`), or `None` for any other
/// shape or major.
fn sle_update_project(sle_project: &str) -> Option<String> {
    sle_release(sle_project, ":GA").map(|release| format!("SUSE:SLE-{release}:Update"))
}

/// Whether `project` is a proven-shape SLE 12/15 update
/// project (`SUSE:SLE-12[-SP<digits>]:Update` or
/// `SUSE:SLE-15[-SP<digits>]:Update`). Shape only: a filing
/// baseline still needs the server-recorded proof in
/// [`sle_incident_target`] before it may file.
pub fn is_sle_update_project(project: &str) -> bool {
    sle_release(project, ":Update").is_some()
}

/// The one maintained instance an SLE incident may branch
/// from: exactly the instance whose source project is the
/// proven update project and whose source package is the
/// entry package. Zero matches prove the package is not
/// maintained there; several matches are ambiguous. Both
/// refuse — the branch source and target come from that one
/// instance only, never from a first-match guess.
pub fn select_sle_instance<'a>(
    instances: &'a [MaintainedInstance],
    update_project: &str,
    package: &str,
) -> Result<&'a MaintainedInstance, String> {
    let mut matches = instances
        .iter()
        .filter(|i| i.source_project == update_project && i.source_package == package);
    match (matches.next(), matches.next()) {
        (Some(instance), None) => Ok(instance),
        (None, _) => Err(format!(
            "no maintained instance for {package} on {update_project}: the package is not maintained there, so no SLE incident can be filed"
        )),
        (Some(_), Some(_)) => Err(format!(
            "multiple maintained instances for {package} on {update_project}: the SLE incident branch is ambiguous, so none is chosen"
        )),
    }
}

/// The SLE incident target proof: the update project an SLE
/// incident may name, or why none is proven. `recorded` is the
/// server-recorded `OBS:UpdateProject` of the SLE project
/// (geectl's proof leaf): `Some` names what the server itself
/// records, `None` proves no update project is recorded. The
/// name-derived update project is a redirect hint, never a
/// filing target on its own: only a recorded value matching
/// the derived sibling proves the target. No recorded value,
/// a mismatching one, an unproven project shape, and every
/// non-SLE routing refuse — there is no guessed project and
/// no community-filing fallback. A proven update project is
/// one link of the chain: the maintained instance must also
/// match exactly ([`select_sle_instance`]) and the incident's
/// maintenance target must come from a proven source before
/// anything files.
pub fn sle_incident_target(routing: &SleRouting, recorded: Option<&str>) -> Result<String, String> {
    let SleRouting::SleWorkflow {
        sle_project,
        update_project,
    } = routing
    else {
        return Err("not an SLE-base routing: no SLE incident target".to_string());
    };
    let Some(derived) = update_project else {
        return Err(format!(
            "{sle_project} has no proven update-project sibling: no SLE incident target may be guessed from its name"
        ));
    };
    match recorded {
        Some(recorded) if recorded == derived => Ok(derived.clone()),
        Some(recorded) => Err(format!(
            "{sle_project} records update project {recorded}, not the derived {derived}: the SLE incident target is unjudgeable"
        )),
        None => Err(format!(
            "{sle_project} records no OBS:UpdateProject: no SLE incident target may be guessed from its name"
        )),
    }
}

/// The SLE/SLFO refusal for one filing, with the SLE incident
/// target judged by its live proof: `recorded` reads the
/// server-recorded `OBS:UpdateProject` of the SLE project
/// (geectl's `project_update_project` leaf) and runs only for
/// an SLE-base routing whose project shape derives an update
/// sibling — Community, SLFO, and an unproven SLE shape fetch
/// nothing. Only a recorded value exactly matching the derived
/// sibling proves the update project, and a proven update
/// project alone still files nothing on a community route:
/// the SLE incident arm judges its own proof chain and its
/// maintenance target is unproven, so the refusal names the
/// proven update project and files no incident. A missing or
/// mismatching recorded value refuses naming the SLE project
/// and the failed proof, never the derived name as a target. A
/// failed recorded-value read is an error: the caller defers
/// fail-closed instead of judging on the name alone.
pub fn sle_refusal_reason<E>(
    routing: &SleRouting,
    target: &Target,
    package: &str,
    recorded: impl FnOnce(&str) -> Result<Option<String>, E>,
) -> Result<Option<String>, E> {
    let SleRouting::SleWorkflow {
        sle_project,
        update_project: Some(_),
    } = routing
    else {
        return Ok(routing.refusal_reason(target, package));
    };
    let recorded = recorded(sle_project)?;
    Ok(Some(
        match sle_incident_target(routing, recorded.as_deref()) {
            Ok(proven) => format!(
                "{package} is an SLE-base package on {target} (it exists in {sle_project}): no Factory or community Leap filing; route it through the SLE workflow, as a maintenance incident to {proven}, instead; the update project is proven by the server-recorded OBS:UpdateProject, but a proven update project alone files nothing while the SLE maintenance target is unproven"
            ),
            Err(proof) => format!(
                "{package} is an SLE-base package on {target} (it exists in {sle_project}): no Factory or community Leap filing; submit it to {sle_project} through the SLE workflow instead; {proof}"
            ),
        },
    ))
}

impl SleRouting {
    /// Why this routing refuses a community filing for
    /// `package` on `target`, naming the redirect, or `None`
    /// when the community route stands. The proof-less form:
    /// an SLE-base refusal names the SLE project only, never
    /// the name-derived update sibling as a target — naming a
    /// proven target takes [`sle_refusal_reason`] with the
    /// server-recorded `OBS:UpdateProject` read.
    pub fn refusal_reason(&self, target: &Target, package: &str) -> Option<String> {
        match self {
            SleRouting::Community => None,
            SleRouting::SleWorkflow { sle_project, .. } => Some(format!(
                "{package} is an SLE-base package on {target} (it exists in {sle_project}): no Factory or community Leap filing; submit it to {sle_project} through the SLE workflow instead"
            )),
            SleRouting::SlfoFeatureRequest {
                pseudometa_project,
                pseudometa_package,
                packagelist_file,
            } => Some(format!(
                "{package} is an SLFO package on {target} (listed in {pseudometa_project}/{pseudometa_package}/{packagelist_file}): no Factory or community Leap filing; create a feature request at https://code.opensuse.org/leap/features/issues for updating it from SLFO instead"
            )),
        }
    }
}

/// A Leap release number: `major.minor`, e.g. `"16.0"`, `"15.6"`.
/// A bare major (`"16"`) is a typo, not a release, so it is rejected.
pub(crate) fn is_leap_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Factory => write!(f, "factory"),
            Target::Leap { version } => write!(f, "leap-{version}"),
        }
    }
}

// Serialize a target as its name ("factory", "leap-16.0") so queue state
// stays human-readable.
impl Serialize for Target {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Target::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Decides whether a target needs an update, given the version the target
/// currently ships and the candidate upstream version.
///
/// Factory's policy is a plain RPM version comparison. Leap's
/// policy is backport-aware: a CVE is fixed when the backported
/// patch is present in the Leap package, even if the version did
/// not rise — so it applies the CVE changelog rule
/// (`crate::cve`) beside the version comparison. The watcher
/// builds the per-target policy per package; a policy set
/// through `Watcher::with_policy` replaces both.
pub trait UpdatePolicy {
    /// True when the target needs an update.
    fn needs_update(&self, current: &str, candidate: &str) -> bool;
}

/// The Factory policy: an update is needed exactly when the candidate
/// version is newer (proper RPM version comparison).
pub struct FactoryPolicy;

impl UpdatePolicy for FactoryPolicy {
    fn needs_update(&self, current: &str, candidate: &str) -> bool {
        // The candidate is a collector spelling: `v2.0`
        // names the 2.0 release, and the raw compare reads
        // the prefix as an older version than any plain
        // spelling. The current version is the spec's own
        // `Version:` and keeps its spelling.
        is_newer(strip_version_prefix(candidate), current)
    }
}

/// The Leap policy: a candidate update is needed exactly when
/// the candidate is newer than the Leap version AND at least
/// one listed public CVE is absent from the Leap package's
/// changelog. A changelog naming every listed public CVE is
/// the backport already landed — the version staying put is
/// the stable-release shape, not a missing update — so a newer
/// upstream alone queues nothing. With no listed CVE there is
/// no Leap work: routine version bumps are not Leap
/// maintenance. The candidate test is only the version-bump
/// arm: a listed public CVE absent from the changelog is Leap
/// work even with no newer upstream and no Factory presence
/// (a Leap-only CVE, fixed by backport at the shipped
/// version), and the watcher queues it when no candidate
/// does. A listed embargoed CVE absent from the changelog
/// holds the package instead: it is not disclosed, so it
/// queues held and files nothing (see docs/leap-and-cve.md).
pub struct LeapPolicy {
    /// The listed public CVEs the changelog does not name,
    /// computed once at construction: every candidate the
    /// watcher judges reuses this set instead of re-scanning
    /// (and re-lowercasing) the changelog per candidate.
    unfixed: Vec<CveId>,
    /// True when a listed embargoed CVE is absent from the
    /// changelog. The ids are not stored: a held entry must
    /// not carry embargoed detail onto any surface.
    embargoed_unfixed: bool,
}

impl LeapPolicy {
    pub fn new(cves: Vec<CveId>, embargoed_cves: Vec<CveId>, changelog: String) -> Self {
        Self::from_changelogs(cves, embargoed_cves, &[changelog])
    }

    /// The policy over every component changelog of a
    /// git-maintained Leap package: a CVE is fixed on the
    /// release only when every component the maintained set
    /// records for the package names it — one component
    /// naming it leaves the other component's copy unfixed.
    /// An embargoed CVE absent from any component changelog
    /// holds the same way. No changelog at all judges
    /// nothing fixed: every listed CVE is unfixed.
    pub fn from_changelogs(
        cves: Vec<CveId>,
        embargoed_cves: Vec<CveId>,
        changelogs: &[String],
    ) -> Self {
        let unfixed_in_any = |cve: &CveId| {
            changelogs.is_empty()
                || changelogs
                    .iter()
                    .any(|changelog| !changelog_names_cve(changelog, cve))
        };
        LeapPolicy {
            embargoed_unfixed: embargoed_cves.iter().any(&unfixed_in_any),
            unfixed: cves
                .iter()
                .filter(|cve| unfixed_in_any(cve))
                .cloned()
                .collect(),
        }
    }

    /// The listed public CVEs the changelog does not name: the
    /// set a queued Leap entry carries.
    pub fn unfixed(&self) -> &[CveId] {
        &self.unfixed
    }

    /// True when a listed embargoed CVE is absent from the
    /// changelog: the package's Leap work holds until
    /// disclosure, whatever public CVEs it also carries.
    pub fn embargoed_unfixed(&self) -> bool {
        self.embargoed_unfixed
    }
}

impl UpdatePolicy for LeapPolicy {
    fn needs_update(&self, current: &str, candidate: &str) -> bool {
        is_newer(strip_version_prefix(candidate), current) && !self.unfixed().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_version_is_some_only_for_leap() {
        assert_eq!(Target::Factory.leap_version(), None);
        assert_eq!(
            Target::Leap {
                version: "16.0".to_string()
            }
            .leap_version(),
            Some("16.0")
        );
    }

    #[test]
    fn parse_factory() {
        assert_eq!(Target::parse("factory").unwrap(), Target::Factory);
    }

    #[test]
    fn parse_leap() {
        assert_eq!(
            Target::parse("leap-16.0").unwrap(),
            Target::Leap {
                version: "16.0".to_string()
            }
        );
        assert_eq!(
            Target::parse("leap-15.6").unwrap(),
            Target::Leap {
                version: "15.6".to_string()
            }
        );
    }

    #[test]
    fn parse_unknown_rejected() {
        assert!(Target::parse("sles").is_err());
        assert!(Target::parse("leap").is_err());
        assert!(Target::parse("leap-").is_err());
        assert!(Target::parse("leap-16").is_err());
        assert!(Target::parse("leap-16.x").is_err());
        assert!(Target::parse("leap-16.").is_err());
        assert!(Target::parse("leap-16.0.1").is_err());
        assert!(Target::parse("").is_err());
    }

    #[test]
    fn obs_project() {
        assert_eq!(Target::Factory.obs_project(), "openSUSE:Factory");
        assert_eq!(
            Target::Leap {
                version: "16.0".to_string()
            }
            .obs_project(),
            "openSUSE:Leap:16.0"
        );
    }

    #[test]
    fn maintenance_route() {
        // 15.6 is end-of-life: no maintenance route
        // remains for it.
        assert_eq!(
            Target::Leap {
                version: "15.6".to_string()
            }
            .maintenance_route(),
            MaintenanceRoute::NotMaintained
        );
        assert!(
            !Target::Leap {
                version: "15.6".to_string()
            }
            .is_implemented()
        );
        // 16.0/16.1 are allowlisted for Gitea.
        for version in ["16.0", "16.1"] {
            assert_eq!(
                Target::Leap {
                    version: version.to_string()
                }
                .maintenance_route(),
                MaintenanceRoute::Gitea
            );
        }
        // Anything else is not maintained: 15.6 and older are
        // end-of-life, an unknown version has no
        // maintenance to file to — and none of them may fall
        // through to the Gitea arm.
        for version in ["15.6", "15.5", "15.4", "99.9"] {
            assert_eq!(
                Target::Leap {
                    version: version.to_string()
                }
                .maintenance_route(),
                MaintenanceRoute::NotMaintained
            );
        }
        assert_eq!(
            Target::Factory.maintenance_route(),
            MaintenanceRoute::NotMaintained
        );
    }

    #[test]
    fn sle_incident_target_needs_recorded_proof() {
        let sle = sle_routing(&SleMembershipKind::SleBase {
            sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        });
        // Only the server-recorded value matching the derived
        // sibling proves the target.
        assert_eq!(
            sle_incident_target(&sle, Some("SUSE:SLE-15-SP6:Update")).unwrap(),
            "SUSE:SLE-15-SP6:Update"
        );
        // No recorded value: the derived name alone never files.
        let reason = sle_incident_target(&sle, None).unwrap_err();
        assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
        // A mismatching recorded value is unjudgeable, never
        // resolved toward either name.
        let reason = sle_incident_target(&sle, Some("SUSE:SLE-15-SP7:Update")).unwrap_err();
        assert!(reason.contains("unjudgeable"), "{reason}");
        // An unproven project shape proves nothing even with a
        // recorded value beside it.
        let odd = sle_routing(&SleMembershipKind::SleBase {
            sle_project: "SUSE:Something:GA".to_string(),
        });
        assert!(sle_incident_target(&odd, Some("SUSE:Something:Update")).is_err());
        // Non-SLE routings name no SLE incident target.
        assert!(sle_incident_target(&SleRouting::Community, None).is_err());
    }

    #[test]
    fn sle_incident_shape_is_sle_12_and_15_only() {
        // SLE 12 and 15, with or without a service pack, derive
        // an update sibling; every other major or shape refuses
        // naming the redirect, never a guessed sibling.
        for (ga, update) in [
            ("SUSE:SLE-12:GA", "SUSE:SLE-12:Update"),
            ("SUSE:SLE-12-SP5:GA", "SUSE:SLE-12-SP5:Update"),
            ("SUSE:SLE-15:GA", "SUSE:SLE-15:Update"),
            ("SUSE:SLE-15-SP6:GA", "SUSE:SLE-15-SP6:Update"),
        ] {
            let routing = sle_routing(&SleMembershipKind::SleBase {
                sle_project: ga.to_string(),
            });
            assert_eq!(
                sle_incident_target(&routing, Some(update)).unwrap(),
                update,
                "{ga}"
            );
            assert!(is_sle_update_project(update), "{update}");
        }
        for ga in [
            "SUSE:SLE-11-SP4:GA",
            "SUSE:SLE-16:GA",
            "SUSE:SLE-15-SP:GA",
            "SUSE:SLE-15-SP6:Update",
            "openSUSE:Leap:15.6",
        ] {
            let routing = sle_routing(&SleMembershipKind::SleBase {
                sle_project: ga.to_string(),
            });
            assert!(
                sle_incident_target(&routing, Some("SUSE:SLE-15-SP6:Update")).is_err(),
                "{ga} derives no incident target"
            );
        }
        for project in [
            "SUSE:SLE-16:Update",
            "SUSE:SLE-15-SP6:GA",
            "openSUSE:Leap:15.6:Update",
            "openSUSE:Maintenance",
        ] {
            assert!(!is_sle_update_project(project), "{project}");
        }
    }

    #[test]
    fn sle_instance_selection_needs_exactly_one_match() {
        let instance = |source_project: &str, source_package: &str| MaintainedInstance {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            devel_project: None,
            devel_package: None,
            target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
            target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
        };
        let exact = instance("SUSE:SLE-15-SP6:Update", "foo");
        // Instances for other projects/packages beside the exact
        // one do not disturb the selection.
        let listing = vec![
            instance("SUSE:SLE-15-SP5:Update", "foo"),
            exact.clone(),
            instance("SUSE:SLE-15-SP6:Update", "bar"),
        ];
        assert_eq!(
            select_sle_instance(&listing, "SUSE:SLE-15-SP6:Update", "foo").unwrap(),
            &exact
        );
        // The SLE 12 shape selects the same way.
        let sle12 = crate::test_support::sle_12_sp5_instance();
        let selected = select_sle_instance(
            std::slice::from_ref(&sle12),
            "SUSE:SLE-12-SP5:Update",
            "foo",
        )
        .unwrap();
        assert_eq!(selected.target_package, "foo.SUSE_SLE-12-SP5_Update");
        // Zero matches: not maintained there.
        let reason = select_sle_instance(&listing, "SUSE:SLE-12-SP5:Update", "foo").unwrap_err();
        assert!(reason.contains("no maintained instance"), "{reason}");
        // Multiple exact matches: ambiguous, none is chosen.
        let listing = vec![exact.clone(), exact];
        let reason = select_sle_instance(&listing, "SUSE:SLE-15-SP6:Update", "foo").unwrap_err();
        assert!(reason.contains("multiple maintained instances"), "{reason}");
    }

    #[test]
    fn sle_refusal_reason_judges_the_recorded_proof() {
        let leap = Target::Leap {
            version: "15.6".to_string(),
        };
        let sle = sle_routing(&SleMembershipKind::SleBase {
            sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        });
        // Proven: the recorded value matches the derived
        // sibling exactly, so the refusal may name it — and
        // still files nothing.
        let mut fetched = Vec::new();
        let reason = sle_refusal_reason(&sle, &leap, "bash", |project| {
            fetched.push(project.to_string());
            Ok::<_, String>(Some("SUSE:SLE-15-SP6:Update".to_string()))
        })
        .unwrap()
        .expect("SLE-base refuses");
        assert_eq!(fetched, vec!["SUSE:SLE-15-SP6:GA".to_string()]);
        assert!(
            reason.contains("maintenance incident to SUSE:SLE-15-SP6:Update"),
            "{reason}"
        );
        assert!(reason.contains("files nothing"), "{reason}");
        // Missing recorded value (the live SLE GA shape): no
        // guessed target is named.
        let reason = sle_refusal_reason(&sle, &leap, "bash", |_| Ok::<_, String>(None))
            .unwrap()
            .expect("SLE-base refuses");
        assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
        assert!(!reason.contains("maintenance incident to"), "{reason}");
        // Mismatching recorded value: unjudgeable, neither name
        // is resolved toward.
        let reason = sle_refusal_reason(&sle, &leap, "bash", |_| {
            Ok::<_, String>(Some("SUSE:SLE-15-SP7:Update".to_string()))
        })
        .unwrap()
        .expect("SLE-base refuses");
        assert!(reason.contains("unjudgeable"), "{reason}");
        assert!(!reason.contains("maintenance incident to"), "{reason}");
        // A failed proof read is an error, never a refusal
        // judged on the name alone.
        assert!(
            sle_refusal_reason(&sle, &leap, "bash", |_| Err::<Option<String>, _>(
                "read failed".to_string()
            ))
            .is_err()
        );
        // Non-SLE routings and an unproven SLE shape fetch
        // nothing: no proof read is spent where no target can
        // be proven.
        for routing in [
            SleRouting::Community,
            sle_routing(&SleMembershipKind::Slfo {
                pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
                pseudometa_package: "dashboard".to_string(),
                packagelist_file: "SLFO_Packagelist.group".to_string(),
            }),
            sle_routing(&SleMembershipKind::SleBase {
                sle_project: "SUSE:Something:GA".to_string(),
            }),
        ] {
            let reason = sle_refusal_reason(
                &routing,
                &leap,
                "bash",
                |_| -> Result<Option<String>, String> {
                    panic!("no proof fetch for a non-provable routing")
                },
            )
            .unwrap();
            assert_eq!(reason, routing.refusal_reason(&leap, "bash"));
        }
    }

    #[test]
    fn sle_routing_decides_from_membership_kind() {
        assert_eq!(
            sle_routing(&SleMembershipKind::NotSle),
            SleRouting::Community
        );
        // The live Leap 15.6 verdict for bash: SLE-base in
        // SUSE:SLE-15-SP6:GA, whose update project is the
        // verified SUSE:SLE-15-SP6:Update.
        let sle = sle_routing(&SleMembershipKind::SleBase {
            sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        });
        assert_eq!(
            sle,
            SleRouting::SleWorkflow {
                sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
                update_project: Some("SUSE:SLE-15-SP6:Update".to_string()),
            }
        );
        let reason = sle
            .refusal_reason(
                &Target::Leap {
                    version: "15.6".to_string(),
                },
                "bash",
            )
            .expect("SLE-base refuses the community route");
        // The proof-less refusal names the SLE project only:
        // the derived update sibling is no target until the
        // server records it (see `sle_refusal_reason`).
        assert!(!reason.contains("SUSE:SLE-15-SP6:Update"), "{reason}");
        assert!(reason.contains("SUSE:SLE-15-SP6:GA"), "{reason}");
        assert!(reason.contains("SLE workflow"), "{reason}");
        // An SLE project shape with no proven update sibling
        // names no update project: the refusal redirects to
        // the SLE project itself, never a guessed project.
        let odd = sle_routing(&SleMembershipKind::SleBase {
            sle_project: "SUSE:Something:GA".to_string(),
        });
        assert_eq!(
            odd,
            SleRouting::SleWorkflow {
                sle_project: "SUSE:Something:GA".to_string(),
                update_project: None,
            }
        );
        // Only the proven release shape derives an update
        // project: SLE-<digits> and SLE-<digits>-SP<digits>.
        // Anything else under SUSE:SLE- names no update
        // project rather than guessing one.
        for (project, update) in [
            ("SUSE:SLE-15:GA", Some("SUSE:SLE-15:Update")),
            ("SUSE:SLE-12-SP5:GA", Some("SUSE:SLE-12-SP5:Update")),
            ("SUSE:SLE-foo:GA", None),
            ("SUSE:SLE-15-SP6:GA:GA", None),
            ("SUSE:SLE-15-SP:GA", None),
            ("SUSE:SLE-15-SP6x:GA", None),
            ("SUSE:SLE-:GA", None),
            ("SUSE:SLE-15-SP6:Update", None),
        ] {
            assert_eq!(
                sle_routing(&SleMembershipKind::SleBase {
                    sle_project: project.to_string(),
                }),
                SleRouting::SleWorkflow {
                    sle_project: project.to_string(),
                    update_project: update.map(str::to_string),
                },
                "{project}"
            );
        }
        // The live Leap 16.0 verdict for bash: SLFO, refused
        // to the feature-request route with the packagelist
        // coordinates named.
        let slfo = sle_routing(&SleMembershipKind::Slfo {
            pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
            pseudometa_package: "dashboard".to_string(),
            packagelist_file: "SLFO_Packagelist.group".to_string(),
        });
        let reason = slfo
            .refusal_reason(
                &Target::Leap {
                    version: "16.0".to_string(),
                },
                "bash",
            )
            .expect("SLFO refuses the community route");
        assert!(
            reason.contains("https://code.opensuse.org/leap/features/issues"),
            "{reason}"
        );
        assert!(reason.contains("SLFO_Packagelist.group"), "{reason}");
        assert_eq!(
            SleRouting::Community.refusal_reason(&Target::Factory, "bash"),
            None
        );
    }

    #[test]
    fn implemented_gate() {
        assert!(Target::Factory.is_implemented());
        for version in ["16.0", "16.1"] {
            assert!(
                Target::Leap {
                    version: version.to_string()
                }
                .is_implemented(),
                "leap-{version}"
            );
        }
        for version in ["15.6", "15.5"] {
            assert!(
                !Target::Leap {
                    version: version.to_string()
                }
                .is_implemented(),
                "leap-{version} is end-of-life"
            );
        }
        assert!(
            Target::Leap {
                version: "16.0".to_string()
            }
            .is_leap()
        );
        assert!(!Target::Factory.is_leap());
    }

    #[test]
    fn display_roundtrip() {
        assert_eq!(Target::Factory.to_string(), "factory");
        assert_eq!(
            Target::Leap {
                version: "16.0".to_string()
            }
            .to_string(),
            "leap-16.0"
        );
        assert_eq!(
            Target::parse(&Target::Factory.to_string()).unwrap(),
            Target::Factory
        );
    }

    #[test]
    fn serde_roundtrip() {
        let json = serde_json::to_string(&Target::Factory).unwrap();
        assert_eq!(json, "\"factory\"");
        assert_eq!(
            serde_json::from_str::<Target>(&json).unwrap(),
            Target::Factory
        );
        let leap = Target::Leap {
            version: "16.0".to_string(),
        };
        let json = serde_json::to_string(&leap).unwrap();
        assert_eq!(json, "\"leap-16.0\"");
        assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), leap);
        assert!(serde_json::from_str::<Target>("\"sles\"").is_err());
    }

    #[test]
    fn leap_policy_is_backport_aware() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        // Unfixed CVE and a newer upstream: queue the backport.
        let policy = LeapPolicy::new(
            vec![cve.clone()],
            Vec::new(),
            "- Update to 1.9.\n".to_string(),
        );
        assert!(policy.needs_update("1.9", "2.0"));
        assert_eq!(policy.unfixed(), [cve.clone()].as_slice());
        // The changelog names the CVE: the backport landed, a
        // newer upstream queues nothing.
        let policy = LeapPolicy::new(
            vec![cve.clone()],
            Vec::new(),
            "- Backport the fix for CVE-2026-12345.\n".to_string(),
        );
        assert!(!policy.needs_update("1.9", "2.0"));
        assert!(policy.unfixed().is_empty());
        // No newer upstream: the candidate arm queues nothing,
        // but the unfixed set still names Leap-only work the
        // watcher queues at the shipped version.
        let policy = LeapPolicy::new(
            vec![cve.clone()],
            Vec::new(),
            "- Update to 1.9.\n".to_string(),
        );
        assert!(!policy.needs_update("1.9", "1.9"));
        assert!(!policy.needs_update("1.9", "1.8"));
        assert_eq!(policy.unfixed(), [cve.clone()].as_slice());
        assert!(!policy.embargoed_unfixed());
        // An embargoed CVE absent from the changelog holds,
        // and its id is not carried; named in the changelog, it
        // no longer holds.
        let policy = LeapPolicy::new(
            Vec::new(),
            vec![cve.clone()],
            "- Update to 1.9.\n".to_string(),
        );
        assert!(policy.embargoed_unfixed());
        assert!(policy.unfixed().is_empty());
        let policy = LeapPolicy::new(
            Vec::new(),
            vec![cve],
            "- Backport the fix for CVE-2026-12345.\n".to_string(),
        );
        assert!(!policy.embargoed_unfixed());
        // No listed CVE: routine bumps are not Leap work.
        let policy = LeapPolicy::new(Vec::new(), Vec::new(), String::new());
        assert!(!policy.needs_update("1.9", "2.0"));
        // Every component changelog must name the CVE: one
        // component naming it leaves the other unfixed, and
        // an embargoed CVE absent from any component holds.
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        let named = "- Fix CVE-2026-12345.\n".to_string();
        let silent = "- Update.\n".to_string();
        let policy = LeapPolicy::from_changelogs(
            vec![cve.clone()],
            vec![cve.clone()],
            &[named.clone(), silent.clone()],
        );
        assert_eq!(policy.unfixed(), std::slice::from_ref(&cve));
        assert!(policy.embargoed_unfixed());
        let policy = LeapPolicy::from_changelogs(
            vec![cve.clone()],
            vec![cve.clone()],
            &[named.clone(), named],
        );
        assert!(policy.unfixed().is_empty());
        assert!(!policy.embargoed_unfixed());
        let policy = LeapPolicy::from_changelogs(vec![cve.clone()], vec![cve], &[]);
        assert_eq!(policy.unfixed().len(), 1);
        assert!(policy.embargoed_unfixed());
    }

    #[test]
    fn factory_policy_matches_is_newer() {
        let policy = FactoryPolicy;
        assert!(policy.needs_update("1.9", "2.0"));
        assert!(policy.needs_update("1.9", "1.10"));
        assert!(!policy.needs_update("2.0", "2.0"));
        assert!(!policy.needs_update("1.0", "1.0~rc1"));
        // A collector candidate spelled `v2.0` is the 2.0
        // release: newer than 1.9, not older by its prefix.
        assert!(policy.needs_update("1.9", "v2.0"));
        assert!(!policy.needs_update("2.0", "V2.0"));
        // A PEP 440 epoch candidate orders by its epoch, not
        // as epoch zero against a higher plain version.
        assert!(policy.needs_update("2.0", "1!1.0"));
    }
}
