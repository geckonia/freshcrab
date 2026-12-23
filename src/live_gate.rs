//! One authority for the operating mode.
//!
//! `LiveGate` resolves the mode from `kill_switch`, `report_only`,
//! dry-run and testing inputs, stamps it on the spawn record at
//! dispatch, and every later stage judges the entry by the more
//! restrictive of stamped and current mode. A mode change toward
//! live never upgrades a stamped run; a change toward safe drains
//! in-flight runs into the hold.

use crate::config::Config;
use crate::dry_run::DryRun;
use serde::Serialize;

/// The operating mode, most restrictive first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LiveGate {
    KillSwitch,
    DryRun,
    ReportOnly,
    Testing,
    Live,
}

impl<'de> serde::Deserialize<'de> for LiveGate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // An unknown mode string (newer build, corruption) fails
        // closed to the kill switch instead of bricking the
        // queue load or, worse, reading as live.
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Ok(match text.as_str() {
            "dry-run" => LiveGate::DryRun,
            "report-only" => LiveGate::ReportOnly,
            "testing" => LiveGate::Testing,
            "live" => LiveGate::Live,
            _ => LiveGate::KillSwitch,
        })
    }
}

impl LiveGate {
    /// Resolve the current mode: kill beats dry-run beats
    /// report-only beats testing beats live.
    pub fn resolve(config: &Config, dry_run: &DryRun, testing: bool) -> Self {
        if config.kill_switch {
            LiveGate::KillSwitch
        } else if !dry_run.live() {
            LiveGate::DryRun
        } else if config.report_only {
            LiveGate::ReportOnly
        } else if testing {
            LiveGate::Testing
        } else {
            LiveGate::Live
        }
    }

    fn rank(self) -> u8 {
        match self {
            LiveGate::KillSwitch => 0,
            LiveGate::DryRun => 1,
            LiveGate::ReportOnly => 2,
            LiveGate::Testing => 3,
            LiveGate::Live => 4,
        }
    }

    /// The mode an in-flight entry is judged by: the more
    /// restrictive of its dispatch stamp and the current mode.
    /// A legacy spawn with no stamp judges by current alone.
    /// A flip toward live never upgrades a stamped run; a flip
    /// toward safe always downgrades it.
    pub fn effective(stamped: Option<LiveGate>, current: LiveGate) -> LiveGate {
        match stamped {
            Some(stamped) if stamped.rank() < current.rank() => stamped,
            _ => current,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LiveGate::KillSwitch => "kill-switch",
            LiveGate::DryRun => "dry-run",
            LiveGate::ReportOnly => "report-only",
            LiveGate::Testing => "testing",
            LiveGate::Live => "live",
        }
    }

    /// New work may dispatch (dry-run plans, testing works).
    pub fn may_dispatch(self) -> bool {
        matches!(self, LiveGate::DryRun | LiveGate::Testing | LiveGate::Live)
    }

    /// Work may act and spend: testing and live. The one
    /// derivation callers previously spelled as
    /// `live && !kill && !report_only` (sometimes omitting kill).
    pub fn may_act(self) -> bool {
        matches!(self, LiveGate::Testing | LiveGate::Live)
    }

    /// A filing may reach the forge.
    pub fn may_file(self) -> bool {
        self == LiveGate::Live
    }

    /// Collect routes outcomes but withholds filing: the drain
    /// modes. In-flight runs finish into a held state instead
    /// of sitting parked or filing after a flip back.
    pub fn drains(self) -> bool {
        matches!(self, LiveGate::KillSwitch | LiveGate::ReportOnly)
    }

    /// The testing hold applies to a filing judged by this gate:
    /// testing holds by design, drain modes hold because the
    /// operator pulled the brake mid-flight.
    pub fn holds_filing(self) -> bool {
        matches!(
            self,
            LiveGate::KillSwitch | LiveGate::ReportOnly | LiveGate::Testing
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(kill: bool, report: bool) -> Config {
        Config {
            kill_switch: kill,
            report_only: report,
            ..Config::default()
        }
    }

    #[test]
    fn resolve_precedence() {
        let live = DryRun::new(false);
        let dry = DryRun::new(true);
        assert_eq!(
            LiveGate::resolve(&config(true, true), &dry, true),
            LiveGate::KillSwitch
        );
        assert_eq!(
            LiveGate::resolve(&config(false, true), &dry, true),
            LiveGate::DryRun
        );
        assert_eq!(
            LiveGate::resolve(&config(false, true), &live, true),
            LiveGate::ReportOnly
        );
        assert_eq!(
            LiveGate::resolve(&config(false, false), &live, true),
            LiveGate::Testing
        );
        assert_eq!(
            LiveGate::resolve(&config(false, false), &live, false),
            LiveGate::Live
        );
    }

    #[test]
    fn effective_never_upgrades_a_stamp() {
        // Dispatched under testing, flipped live: still testing.
        assert_eq!(
            LiveGate::effective(Some(LiveGate::Testing), LiveGate::Live),
            LiveGate::Testing
        );
        // Dispatched live, kill pulled: drains.
        assert_eq!(
            LiveGate::effective(Some(LiveGate::Live), LiveGate::KillSwitch),
            LiveGate::KillSwitch
        );
        // Legacy unstamped: current alone.
        assert_eq!(LiveGate::effective(None, LiveGate::Live), LiveGate::Live);
    }

    #[test]
    fn unknown_mode_string_fails_closed() {
        let gate: LiveGate = serde_json::from_str("\"banana\"").unwrap();
        assert_eq!(gate, LiveGate::KillSwitch);
        let gate: LiveGate = serde_json::from_str("\"testing\"").unwrap();
        assert_eq!(gate, LiveGate::Testing);
    }

    #[test]
    fn gate_capabilities() {
        assert!(!LiveGate::KillSwitch.may_dispatch());
        assert!(!LiveGate::ReportOnly.may_dispatch());
        assert!(LiveGate::Testing.may_dispatch() && !LiveGate::Testing.may_file());
        assert!(LiveGate::Live.may_file() && !LiveGate::Live.holds_filing());
        assert!(LiveGate::KillSwitch.drains() && LiveGate::ReportOnly.drains());
        // may_act: testing and live act/spend; every brake does not.
        assert!(LiveGate::Testing.may_act() && LiveGate::Live.may_act());
        assert!(!LiveGate::KillSwitch.may_act());
        assert!(!LiveGate::DryRun.may_act());
        assert!(!LiveGate::ReportOnly.may_act());
    }

    #[test]
    fn mode_strings_round_trip_and_holds_filing() {
        // Every mode spelling parses back to its own gate: a
        // deleted deserialize arm would fail closed to the kill
        // switch instead of reading the stamped mode.
        for (gate, text) in [
            (LiveGate::KillSwitch, "kill-switch"),
            (LiveGate::DryRun, "dry-run"),
            (LiveGate::ReportOnly, "report-only"),
            (LiveGate::Testing, "testing"),
            (LiveGate::Live, "live"),
        ] {
            assert_eq!(gate.as_str(), text);
            // The serialized stamp spelling is the same text.
            assert_eq!(serde_json::to_string(&gate).unwrap(), format!("\"{text}\""));
            let parsed: LiveGate = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(parsed, gate);
        }
        // The drain and testing modes hold a filing; dry-run
        // plans and live files, neither holds.
        assert!(LiveGate::KillSwitch.holds_filing());
        assert!(LiveGate::ReportOnly.holds_filing());
        assert!(LiveGate::Testing.holds_filing());
        assert!(!LiveGate::DryRun.holds_filing());
        assert!(!LiveGate::Live.holds_filing());
    }
}
