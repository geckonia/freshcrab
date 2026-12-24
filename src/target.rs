//! Distribution targets: Factory and Leap.
//!
//! freshcrab watches Factory. Leap is the not-yet-implemented second target
//! (see `docs/leap-and-cve.md`): stable distros backport security patches
//! instead of bumping versions, so the "is this fixed?" question is
//! different there — a CVE is fixed when the backported patch is present,
//! not when the version number rises. This module is the extension point
//! for that: the target identity, the per-target update-policy hook, and
//! the implemented / not-yet-implemented gate.
//!
//! Only Factory is implemented. A Leap target parses (so the config
//! shape is real) but the pipeline refuses to run it: the worker's
//! maintenance-incident filing path is implemented
//! (`Worker::run_maintenance`), and what is still missing is the Leap
//! watcher that produces Leap entries — see `Target::is_implemented`
//! and `docs/leap-and-cve.md`.

use crate::version::{is_newer, strip_version_prefix};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A distribution the pipeline can target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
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

    /// True when the pipeline implements this target. Only Factory;
    /// Leap is scaffolded but not implemented (see `docs/leap-and-cve.md`).
    pub fn is_implemented(&self) -> bool {
        matches!(self, Target::Factory)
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

    /// The maintenance update project this Leap release publishes
    /// into, when it is known. Only `15.6` is verified
    /// (`openSUSE:Leap:15.6:Update` exists); 16.0 and 16.1 have no
    /// `:Update` project at all (verified live 2026-11-21 — Leap
    /// 16.x is Git-tracked via scmsync, so the OBS incident model
    /// here covers the 15.x line). An incident for a release with no
    /// known update project omits the release project; geectl
    /// documents the server stores a filing-time-resolved value when
    /// none is filed (see `docs/leap-and-cve.md`). Unreachable via
    /// `run_maintenance`: a release with no known update project is
    /// refused before any payload is built. Factory has no update
    /// project.
    pub fn update_project(&self) -> Option<String> {
        match self {
            Target::Factory => None,
            Target::Leap { version } if version == "15.6" => {
                Some("openSUSE:Leap:15.6:Update".to_string())
            }
            Target::Leap { .. } => None,
        }
    }

    /// Whether this release is maintained on git (Gitea), not OBS:
    /// 16.0 and 16.1 have no `:Update` project (verified live) and
    /// are maintained on the pool repos. The allowlist is explicit:
    /// a future git-maintained release is added here, never inferred
    /// from the absence of an update project.
    fn is_git_maintained(&self) -> bool {
        matches!(self, Target::Leap { version } if version == "16.0" || version == "16.1")
    }

    /// Which forge a maintenance update for this target files to.
    /// One helper, shared by `run_maintenance` and the executor's
    /// branch step, so the two can never route the same release to
    /// different forges: a known update project means OBS, a
    /// git-maintained release means Gitea, anything else is not
    /// maintained (15.5/15.4 are end-of-life; an unknown version
    /// has no maintenance to file to). Factory is not maintained
    /// either — it files submit requests, never maintenance updates.
    pub fn maintenance_route(&self) -> MaintenanceRoute {
        if let Some(update_project) = self.update_project() {
            MaintenanceRoute::Obs { update_project }
        } else if self.is_git_maintained() {
            MaintenanceRoute::Gitea
        } else {
            MaintenanceRoute::NotMaintained
        }
    }
}

/// Which forge a Leap maintenance update files to, decided once
/// from the release: a release with a known update project files
/// an OBS incident; a git-maintained release files a Gitea pull
/// request; anything else is not maintained — no listing lookup,
/// no Gitea filing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintenanceRoute {
    /// File an OBS incident into this update project.
    Obs { update_project: String },
    /// File a Gitea pull request against the pool repo.
    Gitea,
    /// Not a maintained release: refuse, do not file anywhere.
    NotMaintained,
}

/// A Leap release number: `major.minor`, e.g. `"16.0"`, `"15.6"`.
/// A bare major (`"16"`) is a typo, not a release, so it is rejected.
fn is_leap_version(version: &str) -> bool {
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
/// Factory's policy is a plain RPM version comparison. Leap's policy
/// (planned) is backport-aware: a CVE is fixed when the backported
/// patch is present in the Leap package, even if the version did not
/// rise — so it applies the CVE changelog rule (`crate::cve`) instead of
/// comparing versions alone. The watcher holds a policy behind this
/// trait (`Watcher::with_policy`) so the Leap policy can replace the
/// Factory one without changing the watcher.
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
    fn update_project() {
        assert_eq!(Target::Factory.update_project(), None);
        assert_eq!(
            Target::Leap {
                version: "15.6".to_string()
            }
            .update_project()
            .as_deref(),
            Some("openSUSE:Leap:15.6:Update")
        );
        // 16.0 has no `:Update` project (see docs/leap-and-cve.md):
        // the incident omits the release project and the server
        // resolves it from the link target.
        assert_eq!(
            Target::Leap {
                version: "16.0".to_string()
            }
            .update_project(),
            None
        );
    }

    #[test]
    fn maintenance_route() {
        // 15.6 files an OBS incident into its update project.
        assert_eq!(
            Target::Leap {
                version: "15.6".to_string()
            }
            .maintenance_route(),
            MaintenanceRoute::Obs {
                update_project: "openSUSE:Leap:15.6:Update".to_string()
            }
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
        // Anything else with no update project is not maintained:
        // 15.5/15.4 are end-of-life, an unknown version has no
        // maintenance to file to — and none of them may fall
        // through to the Gitea arm.
        for version in ["15.5", "15.4", "99.9"] {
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
    fn implemented_gate() {
        assert!(Target::Factory.is_implemented());
        assert!(
            !Target::Leap {
                version: "16.0".to_string()
            }
            .is_implemented()
        );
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
