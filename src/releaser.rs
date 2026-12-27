//! The releaser role: staging accept, decline, supersede, and
//! rebuild decisions as typed data.
//!
//! Scaffold only. The role exists beside the updater and the
//! maintainer so config, status, and decision types have one
//! home, but no decision executes: the mode is disabled by
//! default, dry-run records a would-do line and writes
//! nothing, and live mode refuses at config load and again in
//! [`execute`]. There is no OBS client in this module, so a
//! decision cannot reach a forge from here. Execution, gate
//! checks, and a UI surface are unproven seams, tracked from
//! the releaser issue; nothing here claims them.
//! Deserializing a mode or a decision authorizes nothing:
//! config load still refuses live, and [`execute`] still
//! refuses live and invalid data, however the values were
//! constructed.

use std::fmt;

/// A freshcrab role. The updater files updates, the
/// maintainer reviews them, and the releaser owns release
/// decisions. Only the releaser has mode and decision types
/// here; the other roles keep their existing surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Updater,
    Maintainer,
    Releaser,
}

impl Role {
    /// Every role, in pipeline order.
    pub const ALL: [Role; 3] = [Role::Updater, Role::Maintainer, Role::Releaser];

    /// The stable lowercase label config and status use.
    pub fn label(self) -> &'static str {
        match self {
            Role::Updater => "updater",
            Role::Maintainer => "maintainer",
            Role::Releaser => "releaser",
        }
    }
}

/// How far the releaser role may go. Disabled is the
/// default and refuses every decision. Dry-run turns a
/// decision into a would-do line and writes nothing. Live
/// is named so the refusal is typed, not a missing variant:
/// config load refuses it and [`execute`] refuses it, until
/// execution is proven and the refusal is lifted in code.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaserMode {
    #[default]
    Disabled,
    DryRun,
    Live,
}

impl ReleaserMode {
    /// The stable label config and status use.
    pub fn label(self) -> &'static str {
        match self {
            ReleaserMode::Disabled => "disabled",
            ReleaserMode::DryRun => "dry-run",
            ReleaserMode::Live => "live",
        }
    }

    /// Parse a config value. Anything but the three labels
    /// refuses, naming the expected values; an unknown
    /// spelling never reads as a mode, and empty refuses
    /// like any other typo — an absent key is the config
    /// loader's default, never a parsed value.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "disabled" => Ok(ReleaserMode::Disabled),
            "dry-run" => Ok(ReleaserMode::DryRun),
            "live" => Ok(ReleaserMode::Live),
            other => Err(format!(
                "expected disabled, dry-run, or live, got {other:?}"
            )),
        }
    }

    /// Refuse a mode config may not carry. Live execution
    /// is not proven, so a config asking for it fails at
    /// load instead of starting a daemon that claims a
    /// release authority it cannot exercise.
    pub fn validate_config(self) -> Result<(), String> {
        match self {
            ReleaserMode::Disabled | ReleaserMode::DryRun => Ok(()),
            ReleaserMode::Live => {
                Err("live releaser execution is not proven; use disabled or dry-run".to_string())
            }
        }
    }

    /// Permissiveness rank for the config reload boundary:
    /// a reload may move only toward disabled, never away.
    pub(crate) fn rank(self) -> u8 {
        match self {
            ReleaserMode::Disabled => 0,
            ReleaserMode::DryRun => 1,
            ReleaserMode::Live => 2,
        }
    }

    /// The safer of two modes, by rank.
    pub(crate) fn safer(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }
}

/// One typed releaser decision, as data. Constructing a
/// decision authorizes nothing: [`execute`] is the only
/// path from a decision to an outcome, and it refuses or
/// would-does, never writes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum ReleaserDecision {
    /// Accept a submit request into its target project.
    Accept {
        /// The request id, as the forge spells it.
        request: String,
    },
    /// Decline a submit request, with the reason the
    /// submitter reads. The reason is required: a decline
    /// without one is invalid data, not a terse decline.
    Decline {
        /// The request id, as the forge spells it.
        request: String,
        /// Why the request is declined.
        reason: String,
    },
    /// Supersede a submit request with a newer one.
    Supersede {
        /// The request being superseded.
        request: String,
        /// The request that replaces it.
        superseded_by: String,
    },
    /// Trigger a rebuild of one package in one project.
    Rebuild {
        /// The project holding the package.
        project: String,
        /// The package to rebuild.
        package: String,
    },
}

impl ReleaserDecision {
    /// The stable kind label status and logs use.
    pub fn kind(&self) -> &'static str {
        match self {
            ReleaserDecision::Accept { .. } => "accept",
            ReleaserDecision::Decline { .. } => "decline",
            ReleaserDecision::Supersede { .. } => "supersede",
            ReleaserDecision::Rebuild { .. } => "rebuild",
        }
    }

    /// Refuse decision data no forge could act on: an
    /// empty or whitespace-bearing id, a self-supersede,
    /// or a decline with no reason. Control and format
    /// characters (Unicode Cf — bidi overrides, zero-width)
    /// refuse everywhere, so a decision can never forge
    /// lines in a log or status view or visually spoof its
    /// target, and field lengths are bounded so a would-do
    /// line cannot flood the dry-run plan. Validation
    /// judges shape only; whether the request exists is a
    /// forge read execution does not have yet.
    pub fn validate(&self) -> Result<(), ReleaserRefusal> {
        // Shape bounds: generous for forge ids and a decline
        // reason, finite so no field is unbounded.
        const MAX_ID_CHARS: usize = 256;
        const MAX_REASON_CHARS: usize = 4096;
        let categories =
            icu_properties::CodePointMapData::<icu_properties::props::GeneralCategory>::new();
        let is_format =
            |c: char| categories.get(c) == icu_properties::props::GeneralCategory::Format;
        let invalid = |detail: String| Err(ReleaserRefusal::Invalid(detail));
        let id = |name: &str, value: &str| -> Result<(), ReleaserRefusal> {
            if value.is_empty() {
                return invalid(format!("{name} must not be empty"));
            }
            if value.chars().count() > MAX_ID_CHARS {
                return invalid(format!("{name} must be at most {MAX_ID_CHARS} characters"));
            }
            if value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || is_format(c))
            {
                return invalid(format!(
                    "{name} must not contain whitespace, control, or format characters"
                ));
            }
            Ok(())
        };
        match self {
            ReleaserDecision::Accept { request } => id("request", request),
            ReleaserDecision::Decline { request, reason } => {
                id("request", request)?;
                if reason.trim().is_empty() {
                    return invalid("decline reason must not be empty".to_string());
                }
                if reason.chars().count() > MAX_REASON_CHARS {
                    return invalid(format!(
                        "decline reason must be at most {MAX_REASON_CHARS} characters"
                    ));
                }
                if reason.chars().any(|c| c.is_control() || is_format(c)) {
                    return invalid(
                        "decline reason must not contain control or format characters".to_string(),
                    );
                }
                Ok(())
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => {
                id("request", request)?;
                id("superseded_by", superseded_by)?;
                if request == superseded_by {
                    return invalid("a request cannot supersede itself".to_string());
                }
                Ok(())
            }
            ReleaserDecision::Rebuild { project, package } => {
                id("project", project)?;
                id("package", package)
            }
        }
    }

    /// The would-do line a dry run records. Crate-private:
    /// [`execute`] is the only path from a decision to an
    /// outcome, and it validates and mode-checks before
    /// this line exists, so no caller can record a would-do
    /// line for an invalid decision or under a refusing
    /// mode.
    pub(crate) fn plan_line(&self) -> String {
        match self {
            ReleaserDecision::Accept { request } => {
                format!("releaser would accept request {request}")
            }
            ReleaserDecision::Decline { request, reason } => {
                format!(
                    "releaser would decline request {request}: {}",
                    reason.trim()
                )
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => format!("releaser would supersede request {request} with {superseded_by}"),
            ReleaserDecision::Rebuild { project, package } => {
                format!("releaser would rebuild {package} in {project}")
            }
        }
    }
}

/// Why a decision did not execute. Every variant is a
/// refusal: there is no executed outcome to construct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaserRefusal {
    /// The role is disabled, the default.
    Disabled,
    /// Live execution is not proven.
    NotProven,
    /// The decision data is invalid; the detail names why.
    Invalid(String),
}

impl fmt::Display for ReleaserRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaserRefusal::Disabled => write!(f, "releaser role is disabled"),
            ReleaserRefusal::NotProven => {
                write!(f, "releaser live execution is not proven; refusing")
            }
            ReleaserRefusal::Invalid(detail) => write!(f, "invalid releaser decision: {detail}"),
        }
    }
}

impl std::error::Error for ReleaserRefusal {}

/// A dry-run outcome: the would-do line, and nothing
/// written. The type carries no forge result because no
/// forge was touched. Construction is crate-private —
/// [`execute`] is the only constructor — so a would-do
/// outcome cannot be forged outside the mode check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaserWouldDo {
    /// The would-do line for the dry-run plan.
    pub(crate) line: String,
}

/// Decide what a decision may do under `mode`. Pure: no
/// client, no file, no state. Disabled refuses, dry-run
/// would-does, live refuses as not proven, and invalid
/// data refuses under every mode. A caller that records
/// the would-do line does so through the dry-run plan,
/// which is the only write a dry run makes here.
pub fn execute(
    mode: ReleaserMode,
    decision: &ReleaserDecision,
) -> Result<ReleaserWouldDo, ReleaserRefusal> {
    decision.validate()?;
    match mode {
        ReleaserMode::Disabled => Err(ReleaserRefusal::Disabled),
        ReleaserMode::DryRun => Ok(ReleaserWouldDo {
            line: decision.plan_line(),
        }),
        ReleaserMode::Live => Err(ReleaserRefusal::NotProven),
    }
}

/// The status section for the role: the configured mode
/// and what execution does under it, stated plainly. The
/// section renders under every mode, disabled included,
/// so a missing releaser never reads as a missing section.
pub fn status_section(mode: ReleaserMode) -> String {
    let execution = match mode {
        ReleaserMode::Disabled => "refused (role disabled)",
        ReleaserMode::DryRun => "dry-run only (would-do, no writes)",
        ReleaserMode::Live => "refused (live execution not proven)",
    };
    format!(
        "== releaser ==\nrole: {}\nmode: {}\nexecution: {execution}\ndecisions: accept, decline, supersede, rebuild (typed, not executed)\n",
        Role::Releaser.label(),
        mode.label(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_decisions() -> Vec<ReleaserDecision> {
        vec![
            ReleaserDecision::Accept {
                request: "123".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "does not build".to_string(),
            },
            ReleaserDecision::Supersede {
                request: "123".to_string(),
                superseded_by: "124".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: "foo".to_string(),
            },
        ]
    }

    #[test]
    fn roles_label_in_pipeline_order() {
        let labels: Vec<&str> = Role::ALL.iter().map(|role| role.label()).collect();
        assert_eq!(labels, vec!["updater", "maintainer", "releaser"]);
    }

    #[test]
    fn default_mode_is_disabled_and_refuses_every_decision() {
        assert_eq!(ReleaserMode::default(), ReleaserMode::Disabled);
        for decision in sample_decisions() {
            assert_eq!(
                execute(ReleaserMode::Disabled, &decision),
                Err(ReleaserRefusal::Disabled),
                "{} must refuse while disabled",
                decision.kind()
            );
        }
    }

    #[test]
    fn live_mode_refuses_every_decision_as_not_proven() {
        for decision in sample_decisions() {
            assert_eq!(
                execute(ReleaserMode::Live, &decision),
                Err(ReleaserRefusal::NotProven),
                "{} must refuse live",
                decision.kind()
            );
        }
        // Config refuses live before a daemon starts.
        assert!(ReleaserMode::Live.validate_config().is_err());
        assert!(ReleaserMode::Disabled.validate_config().is_ok());
        assert!(ReleaserMode::DryRun.validate_config().is_ok());
    }

    #[test]
    fn dry_run_would_does_and_writes_nothing() {
        // A sentinel file stands in for every write target:
        // execute takes no client or path, and the sentinel
        // proves the dry run left the filesystem alone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let sentinel = dir.path().join("sentinel");
        std::fs::write(&sentinel, "untouched").unwrap();
        // The tempdir carries its own marker files; the
        // entry set before the dry run is the baseline.
        let entries = |dir: &std::path::Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = entries(dir.path());
        let dry = crate::dry_run::DryRun::new(true);
        for decision in sample_decisions() {
            let would = execute(ReleaserMode::DryRun, &decision).unwrap();
            assert_eq!(would.line, decision.plan_line());
            assert!(would.line.starts_with("releaser would "), "{}", would.line);
            dry.note(&would.line);
        }
        assert_eq!(dry.plan().len(), 4);
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "untouched");
        assert_eq!(entries(dir.path()), before, "dry-run created a file");
    }

    #[test]
    fn invalid_decisions_refuse_under_every_mode() {
        let invalid = vec![
            ReleaserDecision::Accept {
                request: String::new(),
            },
            ReleaserDecision::Accept {
                request: "12 3".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "  ".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "bad\nforged line".to_string(),
            },
            ReleaserDecision::Supersede {
                request: "123".to_string(),
                superseded_by: "123".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: String::new(),
            },
        ];
        for decision in invalid {
            for mode in [
                ReleaserMode::Disabled,
                ReleaserMode::DryRun,
                ReleaserMode::Live,
            ] {
                assert!(
                    matches!(execute(mode, &decision), Err(ReleaserRefusal::Invalid(_))),
                    "{decision:?} must refuse under {}",
                    mode.label()
                );
            }
        }
    }

    #[test]
    fn mode_parse_is_exact_and_empty_refuses() {
        assert!(ReleaserMode::parse("").is_err(), "empty must refuse");
        assert_eq!(ReleaserMode::parse("disabled"), Ok(ReleaserMode::Disabled));
        assert_eq!(ReleaserMode::parse("dry-run"), Ok(ReleaserMode::DryRun));
        assert_eq!(ReleaserMode::parse("live"), Ok(ReleaserMode::Live));
        for bad in ["dry_run", "DryRun", "enabled", "true", " dry-run"] {
            assert!(ReleaserMode::parse(bad).is_err(), "{bad:?} must refuse");
        }
    }

    #[test]
    fn config_defaults_disabled_and_live_refuses_at_load() {
        let config = crate::config::load_config_text("").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::Disabled);
        let config = crate::config::load_config_text("releaser_mode: dry-run\n").unwrap();
        assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
        let err = crate::config::load_config_text("releaser_mode: live\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        assert!(err.0.contains("not proven"), "{}", err.0);
        let err = crate::config::load_config_text("releaser_mode: enabled\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        let err = crate::config::load_config_text("releaser_mode: \"\"\n").unwrap_err();
        assert!(err.0.contains("releaser_mode"), "{}", err.0);
        let err = crate::config::load_config_text("releaser_mode: true\n").unwrap_err();
        assert!(err.0.contains("expected a string"), "{}", err.0);
    }

    #[test]
    fn reload_may_only_move_toward_disabled() {
        use crate::config::{Config, ModeBoundary};
        // Startup disabled: a reload naming dry-run is
        // refused and disabled stands.
        let mut boundary = ModeBoundary::new(&Config::default(), None, None);
        let mut reloaded = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        assert!(refused.contains(&"releaser_mode"), "{refused:?}");
        // Startup dry-run: disabling on reload stands and
        // ratchets, so re-enabling after it refuses.
        let startup = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let mut boundary = ModeBoundary::new(&startup, None, None);
        let mut reloaded = Config::default();
        boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        let mut reloaded = Config {
            releaser_mode: ReleaserMode::DryRun,
            ..Config::default()
        };
        let refused = boundary.clamp_reload(&mut reloaded);
        assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
        assert!(refused.contains(&"releaser_mode"), "{refused:?}");
    }

    #[test]
    fn format_chars_and_overlong_fields_refuse() {
        // Bidi overrides, zero-width and isolate format
        // characters (Unicode Cf) can visually spoof a
        // would-do line's target; they refuse in ids and in
        // the decline reason alike.
        let spoofed = vec![
            ReleaserDecision::Accept {
                request: "12\u{202e}34".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "bad\u{200b}reason".to_string(),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "\u{2066}forged\u{2069}".to_string(),
            },
            ReleaserDecision::Rebuild {
                project: "openSUSE:Factory".to_string(),
                package: "foo\u{feff}bar".to_string(),
            },
        ];
        for decision in spoofed {
            for mode in [
                ReleaserMode::Disabled,
                ReleaserMode::DryRun,
                ReleaserMode::Live,
            ] {
                assert!(
                    matches!(execute(mode, &decision), Err(ReleaserRefusal::Invalid(_))),
                    "{decision:?} must refuse under {}",
                    mode.label()
                );
            }
        }
        // Lengths are bounded: an overlong id or reason
        // refuses instead of flooding the dry-run plan.
        let overlong = vec![
            ReleaserDecision::Accept {
                request: "1".repeat(257),
            },
            ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "x".repeat(4097),
            },
        ];
        for decision in overlong {
            assert!(
                matches!(
                    execute(ReleaserMode::DryRun, &decision),
                    Err(ReleaserRefusal::Invalid(_))
                ),
                "{decision:?} must refuse as overlong"
            );
        }
        // The bounds themselves are accepted shape.
        let at_bound = ReleaserDecision::Decline {
            request: "1".repeat(256),
            reason: "x".repeat(4096),
        };
        assert!(execute(ReleaserMode::DryRun, &at_bound).is_ok());
    }

    #[test]
    fn unknown_decision_fields_refuse_and_deserialization_authorizes_nothing() {
        // An unknown field is refused, never ignored: a
        // decision carrying a stray authority-shaped field
        // does not deserialize.
        let err = serde_json::from_str::<ReleaserDecision>(
            r#"{"kind":"accept","request":"1","live":true}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
        let decision: ReleaserDecision =
            serde_json::from_str(r#"{"kind":"accept","request":"1"}"#).unwrap();
        assert_eq!(
            decision,
            ReleaserDecision::Accept {
                request: "1".to_string()
            }
        );
        // Deserializing a mode authorizes nothing: live
        // still refuses at config validation and in execute.
        let mode: ReleaserMode = serde_json::from_str(r#""live""#).unwrap();
        assert_eq!(mode, ReleaserMode::Live);
        assert!(mode.validate_config().is_err());
        assert_eq!(execute(mode, &decision), Err(ReleaserRefusal::NotProven));
        assert!(serde_json::from_str::<ReleaserMode>(r#""enabled""#).is_err());
        assert!(serde_json::from_str::<Role>(r#""admin""#).is_err());
    }

    #[test]
    fn status_section_states_mode_and_refusal_plainly() {
        let section = status_section(ReleaserMode::Disabled);
        assert!(section.contains("== releaser ==\n"), "{section}");
        assert!(section.contains("mode: disabled\n"), "{section}");
        assert!(
            section.contains("execution: refused (role disabled)\n"),
            "{section}"
        );
        let section = status_section(ReleaserMode::DryRun);
        assert!(section.contains("mode: dry-run\n"), "{section}");
        assert!(
            section.contains("execution: dry-run only (would-do, no writes)\n"),
            "{section}"
        );
        let section = status_section(ReleaserMode::Live);
        assert!(
            section.contains("execution: refused (live execution not proven)\n"),
            "{section}"
        );
        assert!(section.contains("not executed"), "{section}");
    }
}
