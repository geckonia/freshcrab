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
use crate::releaser::{ModeCap, ReleaserMode};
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

    pub(crate) fn rank(self) -> u8 {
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

    /// The more restrictive of two modes: the union rule for
    /// same-run records, so merging two halves never upgrades
    /// the run toward live.
    pub fn most_restrictive(a: LiveGate, b: LiveGate) -> LiveGate {
        if a.rank() <= b.rank() { a } else { b }
    }

    /// The union of two optional mode stamps: the more
    /// restrictive stamp that stands, `None` only when neither
    /// half was stamped.
    pub fn union(a: Option<LiveGate>, b: Option<LiveGate>) -> Option<LiveGate> {
        match (a, b) {
            (Some(a), Some(b)) => Some(Self::most_restrictive(a, b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        }
    }

    pub(crate) fn from_rank(rank: u8) -> LiveGate {
        match rank {
            0 => LiveGate::KillSwitch,
            1 => LiveGate::DryRun,
            2 => LiveGate::ReportOnly,
            3 => LiveGate::Testing,
            4 => LiveGate::Live,
            // An unknown rank (corruption, a newer build)
            // fails closed to the kill switch, like an
            // unknown mode string — never to live.
            _ => LiveGate::KillSwitch,
        }
    }

    /// The effective releaser mode under this gate and its
    /// cap, shared by the operator producer and the daemon's
    /// autonomous source so the cap policy cannot drift
    /// between them: the kill switch refuses outright,
    /// dry-run, report-only, and testing cap live at dry-run
    /// and name their cap, and a live gate leaves the
    /// configured mode standing only with an explicit live
    /// invocation (`explicit_live`: the operator's `--live`
    /// flag, or the daemon's live gate itself).
    pub fn releaser_mode(
        self,
        configured: ReleaserMode,
        explicit_live: bool,
    ) -> (ReleaserMode, Option<ModeCap>) {
        match self {
            LiveGate::KillSwitch => (ReleaserMode::Disabled, Some(ModeCap::KillSwitch)),
            LiveGate::Live if explicit_live => (configured, None),
            LiveGate::Live => (configured.effective(true), Some(ModeCap::MissingLiveFlag)),
            LiveGate::DryRun => (configured.effective(true), Some(ModeCap::GlobalDryRun)),
            LiveGate::ReportOnly => (configured.effective(true), Some(ModeCap::ReportOnly)),
            LiveGate::Testing => (configured.effective(true), Some(ModeCap::Testing)),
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

    /// Work may act, spend and mutate: testing and live do
    /// the real work (testing holds only the filing); kill,
    /// dry-run and report-only refuse new mutations while
    /// reads and completion stand.
    pub fn may_mutate(self) -> bool {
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

    /// The capability token for this gate, minted inside the
    /// crate only: a public `LiveGate::Live.may_act()` would
    /// let any caller forge a live token from a bare enum
    /// variant, so external callers mint through
    /// [`MayAct::resolve`] (config + dry-run + testing) and
    /// tests through the test-support helper. The inputs
    /// recorded here are the gate-consistent defaults (the
    /// one input the gate names); production tokens come
    /// from `MayAct::resolve`, which records the exact
    /// inputs, so predicates that judge combinations the
    /// gate precedence collapses (kill+dry, dry+report)
    /// stay exact there.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn may_act(self) -> MayAct {
        MayAct {
            gate: self,
            kill_switch: self == LiveGate::KillSwitch,
            report_only: self == LiveGate::ReportOnly,
            trust_mutations: crate::config::TrustMode::Agent,
            trust_updater: crate::config::TrustMode::Agent,
        }
    }

    /// Effective Testing: the resolved gate is Testing, so
    /// the raw testing flag survived kill/dry-run/report-only
    /// precedence. Under dry-run (or a drain mode) testing
    /// has no effect, whatever the flag says.
    pub fn is_testing(self) -> bool {
        self == LiveGate::Testing
    }

    /// The testing hold applies to a filing judged by this gate:
    /// testing holds by design, drain modes hold because the
    /// operator pulled the brake mid-flight, and dry-run holds
    /// because adding dry-run beside kill/report-only resolves
    /// to dry-run (it outranks report-only) and must not remove
    /// the drain hold the brake had already engaged.
    /// A mid-cycle flip toward a mutation-refusing gate:
    /// the cycle snapshot may mutate, the effective gate
    /// (the more restrictive of snapshot and the shared
    /// current gate) may not. Acting stages, dispatch and
    /// filing bind at their boundaries; reads and
    /// completion stand.
    pub fn flipped_safe(snapshot: LiveGate, current: LiveGate) -> bool {
        snapshot.may_mutate() && !Self::most_restrictive(snapshot, current).may_mutate()
    }

    /// A mid-cycle Live -> Testing flip: mutations stand
    /// (testing does the real work), but the filing hold
    /// engages — new dispatches stamp testing and the
    /// submitter holds filings instead of filing them live.
    /// Keying the flip on `may_mutate` alone misses this:
    /// testing mutates, so the cycle would file live.
    pub fn flipped_to_testing(snapshot: LiveGate, current: LiveGate) -> bool {
        snapshot == LiveGate::Live && Self::most_restrictive(snapshot, current) == LiveGate::Testing
    }

    /// The testing hold applies to a filing judged by this gate:
    /// testing holds by design, drain modes hold because the
    /// operator pulled the brake mid-flight, and dry-run holds
    /// because adding dry-run beside kill/report-only resolves
    /// to dry-run (it outranks report-only) and must not remove
    /// the drain hold the brake had already engaged.
    pub fn holds_filing(self) -> bool {
        matches!(
            self,
            LiveGate::KillSwitch | LiveGate::DryRun | LiveGate::ReportOnly | LiveGate::Testing
        )
    }
}

/// The gate capability token threaded to the acting entry
/// points (submitter, cleanup enforcement, rebuild
/// triggering): it carries the resolved [`LiveGate`] plus
/// the exact inputs it resolved from, and answers every act
/// predicate from that one resolution, so callers cannot
/// re-derive a live boolean
/// from scattered `dry_run.live() && !report_only` formulas
/// that drift (the testing-mode cleanup deletion was
/// exactly that drift). The fields are private and the only
/// public constructor resolves from config + dry-run +
/// testing, so a token naming `Live` cannot be forged from
/// a bare bool or a bare gate variant; it is
/// unforgeable-ish, not a signature — in-process code that
/// can resolve a gate can still resolve the wrong one,
/// which is why entry points take the token instead of
/// resolving again. The exact kill/report inputs ride
/// along because the gate precedence collapses
/// combinations the manual-check admission judges
/// differently (kill+dry, dry+report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MayAct {
    gate: LiveGate,
    kill_switch: bool,
    report_only: bool,
    trust_mutations: crate::config::TrustMode,
    trust_updater: crate::config::TrustMode,
}

impl MayAct {
    /// Resolve the token from the operating-mode inputs: the
    /// one predicate every acting entry point shares.
    pub fn resolve(config: &Config, dry_run: &DryRun, testing: bool) -> Self {
        MayAct {
            gate: LiveGate::resolve(config, dry_run, testing),
            kill_switch: config.kill_switch,
            report_only: config.report_only,
            trust_mutations: config.trust.mutations,
            trust_updater: config.trust.updater,
        }
    }

    /// The resolved gate this token carries.
    pub fn gate(self) -> LiveGate {
        self.gate
    }

    /// This token tightened by a later gate observation (a
    /// mid-cycle safe flip published to the broker boundary):
    /// the carried gate becomes the more restrictive of the
    /// two, and a kill/report-only observation sets the exact
    /// input flags, so no predicate loosens. Restricting by
    /// a looser gate changes nothing.
    pub fn restrict(self, gate: LiveGate) -> Self {
        MayAct {
            gate: LiveGate::most_restrictive(self.gate, gate),
            kill_switch: self.kill_switch || gate == LiveGate::KillSwitch,
            report_only: self.report_only || gate == LiveGate::ReportOnly,
            trust_mutations: self.trust_mutations,
            trust_updater: self.trust_updater,
        }
    }

    /// This token tightened by a published trust
    /// restriction (a mid-cycle trust flip toward
    /// human/audit): the carried updater and mutations
    /// trust become the safer of snapshot and restriction,
    /// so a flip the reload published binds filings,
    /// cleanup enforcement and rebuild triggering already
    /// in flight. Restricting by a looser trust changes
    /// nothing.
    pub fn restrict_trust(self, trust: crate::config::TrustSettings) -> Self {
        MayAct {
            trust_mutations: self.trust_mutations.safer(trust.mutations),
            trust_updater: self.trust_updater.safer(trust.updater),
            ..self
        }
    }

    /// This token tightened by a boundary config whole:
    /// its resolved gate, its exact kill/report inputs,
    /// and its trust, all tighten-only. The exact inputs
    /// ride beside the resolved gate because resolution
    /// collapses combinations the drain decision judges
    /// differently (dry+report resolves DryRun, which
    /// does not drain, while the report-only brake
    /// does), so restricting by the resolved gate alone
    /// would lose the brake whenever the boundary config
    /// is not the config the token resolved from.
    pub fn restrict_config(self, config: &Config, dry_run: &DryRun) -> Self {
        MayAct {
            kill_switch: self.kill_switch || config.kill_switch,
            report_only: self.report_only || config.report_only,
            ..self
                .restrict(LiveGate::resolve(config, dry_run, self.effective_testing()))
                .restrict_trust(config.trust)
        }
    }

    /// A filing may reach the forge without a per-entry hold
    /// decision (see [`LiveGate::may_file`]). The submitter
    /// still judges testing holds per entry: a graduated
    /// package files in a testing run, so this predicate is
    /// the unheld case, not the submitter's whole decision.
    pub fn may_file(self) -> bool {
        self.gate.may_file() && self.trust_updater != crate::config::TrustMode::Human
    }

    /// The updater trust this token carries: audit holds
    /// every filing for the approval click, human drains
    /// pending work into the hold and files nothing.
    pub fn trust_updater(self) -> crate::config::TrustMode {
        self.trust_updater
    }

    /// Cleanup enforcement (package deletes, repository
    /// removals) may execute: live only. Testing, report-only,
    /// dry-run and the kill switch all suppress deletions —
    /// testing work is real but nothing irreversible lands.
    pub fn may_enforce_cleanup(self) -> bool {
        self.cleanup_enforcement_holding().is_none()
    }

    /// Why cleanup enforcement is held, naming every holding
    /// cause — the operating gate when it is not live, and
    /// the mutations trust when it is not agent — or `None`
    /// when enforcement may execute. The one predicate every
    /// enforcement surface reads (the executor, the hygiene
    /// section, the trust strip), so no surface can read
    /// live while another leg holds deletions.
    pub fn cleanup_enforcement_holding(self) -> Option<String> {
        let mut causes: Vec<String> = Vec::new();
        if self.gate != LiveGate::Live {
            causes.push(
                match self.gate {
                    LiveGate::KillSwitch => "kill switch",
                    LiveGate::DryRun => "dry-run",
                    LiveGate::ReportOnly => "report-only",
                    LiveGate::Testing => "testing",
                    LiveGate::Live => unreachable!("live gate holds nothing"),
                }
                .to_string(),
            );
        }
        if self.trust_mutations != crate::config::TrustMode::Agent {
            causes.push(format!(
                "mutations trust is {}",
                self.trust_mutations.label()
            ));
        }
        if causes.is_empty() {
            None
        } else {
            Some(causes.join(" and "))
        }
    }

    /// The mutations trust this token carries: audit
    /// plans/reports prepared deletions and rebuilds,
    /// human refuses enforcement; neither executes.
    pub fn trust_mutations(self) -> crate::config::TrustMode {
        self.trust_mutations
    }

    /// Leaf rebuild triggering may fire live rebuilds: live
    /// only, like cleanup enforcement. Testing, report-only,
    /// dry-run and the kill switch all keep triggering dry
    /// (would-trigger only) despite an explicit `--live`.
    pub fn may_trigger_rebuilds(self) -> bool {
        self.gate.may_file() && self.trust_mutations == crate::config::TrustMode::Agent
    }

    /// The drain modes: collect routes outcomes but withholds
    /// filing (see [`LiveGate::drains`]). Judged on the
    /// exact kill/report inputs beside the resolved gate:
    /// dry-run outranks report-only in resolution but does
    /// not drain, so a DryRun restriction tightened onto a
    /// report-only token (or dry+report at resolve) must
    /// not remove the brake the exact inputs engaged. A
    /// human updater drains the same way whatever the
    /// gate says: pending direct, batch, and forward
    /// filings recorded under an earlier agent cycle hold
    /// instead of filing live, and graduation is revoked
    /// with the hold so flipping back cannot file them
    /// unreviewed.
    pub fn drains(self) -> bool {
        self.gate.drains()
            || self.kill_switch
            || self.report_only
            || self.trust_updater == crate::config::TrustMode::Human
    }

    /// How a drain names its cause in the log: every
    /// exact brake that engaged, so a report-only drain
    /// collapsed to the DryRun gate never logs as a
    /// dry-run, and a human-trust drain beside a live
    /// gate names the trust.
    pub fn drain_cause(self) -> String {
        let mut causes: Vec<&str> = Vec::new();
        if self.kill_switch {
            causes.push("kill-switch");
        }
        if self.report_only {
            causes.push("report-only");
        }
        if self.gate == LiveGate::DryRun {
            causes.push("dry-run");
        }
        if causes.is_empty() && self.gate.drains() {
            causes.push(self.gate.as_str());
        }
        if self.trust_updater == crate::config::TrustMode::Human {
            causes.push("trust.updater human");
        }
        if causes.is_empty() {
            causes.push(self.gate.as_str());
        }
        causes.join(", ")
    }

    /// A live run for dispatch/collect purposes: dry-run
    /// off, kill switch off, report-only off. Testing counts
    /// (work is real); filing and cleanup enforcement have
    /// their own stricter predicates above.
    pub fn live_run(self) -> bool {
        matches!(self.gate, LiveGate::Testing | LiveGate::Live)
    }

    /// Effective Testing, from the one resolution: the
    /// submitter filing loops judge their holds and the
    /// WrongDevel preview by this, never by reconstructing
    /// Testing from the raw flag and the dry-run state.
    pub fn effective_testing(self) -> bool {
        self.gate.is_testing()
    }

    /// The operator paused the daemon or put it in
    /// report-only, judged on the exact inputs: the
    /// manual-check admission refuses on either, including
    /// dry+report (the gate collapses that to dry-run,
    /// whose shadow queueing the admission never allowed
    /// under report-only) and kill+dry.
    pub fn paused_or_report_only(self) -> bool {
        self.kill_switch || self.report_only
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
    fn trust_mutations_gate_cleanup_and_rebuilds() {
        let live = DryRun::new(false);
        for mode in [
            crate::config::TrustMode::Audit,
            crate::config::TrustMode::Human,
        ] {
            let mut config = config(false, false);
            config.trust.mutations = mode;
            let may_act = MayAct::resolve(&config, &live, false);
            assert_eq!(may_act.gate(), LiveGate::Live);
            assert!(!may_act.may_enforce_cleanup(), "{mode:?} deletes nothing");
            assert!(!may_act.may_trigger_rebuilds(), "{mode:?} triggers nothing");
            assert_eq!(may_act.trust_mutations(), mode);
        }
        let may_act = MayAct::resolve(&config(false, false), &live, false);
        assert!(may_act.may_enforce_cleanup());
        assert!(may_act.may_trigger_rebuilds());
    }

    #[test]
    fn cleanup_enforcement_holding_names_gate_and_mutations_causes() {
        let live = DryRun::new(false);
        let dry = DryRun::new(true);
        // Live gate, agent mutations: nothing holds.
        let may_act = MayAct::resolve(&config(false, false), &live, false);
        assert_eq!(may_act.cleanup_enforcement_holding(), None);
        // Live gate, audit/human mutations: the trust leg
        // holds, named — enforcement never reads live.
        for mode in [
            crate::config::TrustMode::Audit,
            crate::config::TrustMode::Human,
        ] {
            let mut config = config(false, false);
            config.trust.mutations = mode;
            let may_act = MayAct::resolve(&config, &live, false);
            assert_eq!(may_act.gate(), LiveGate::Live);
            assert_eq!(
                may_act.cleanup_enforcement_holding().as_deref(),
                Some(format!("mutations trust is {}", mode.label()).as_str())
            );
            assert!(!may_act.may_enforce_cleanup());
        }
        // Agent mutations under a held gate: the gate leg
        // holds, named.
        for (may_act, cause) in [
            (
                MayAct::resolve(&config(true, false), &live, false),
                "kill switch",
            ),
            (
                MayAct::resolve(&config(false, false), &dry, false),
                "dry-run",
            ),
            (
                MayAct::resolve(&config(false, true), &live, false),
                "report-only",
            ),
            (
                MayAct::resolve(&config(false, false), &live, true),
                "testing",
            ),
        ] {
            assert_eq!(
                may_act.cleanup_enforcement_holding().as_deref(),
                Some(cause)
            );
            assert!(!may_act.may_enforce_cleanup());
        }
        // Both legs holding: both causes named.
        let mut config = config(false, false);
        config.trust.mutations = crate::config::TrustMode::Human;
        let may_act = MayAct::resolve(&config, &dry, false);
        assert_eq!(
            may_act.cleanup_enforcement_holding().as_deref(),
            Some("dry-run and mutations trust is human")
        );
    }

    #[test]
    fn trust_updater_human_drains_and_never_files() {
        let live = DryRun::new(false);
        for mode in [
            crate::config::TrustMode::Agent,
            crate::config::TrustMode::Audit,
        ] {
            let mut config = config(false, false);
            config.trust.updater = mode;
            let may_act = MayAct::resolve(&config, &live, false);
            assert!(!may_act.drains(), "{mode:?} does not drain");
            assert!(may_act.may_file(), "{mode:?} may file");
        }
        let mut config = config(false, false);
        config.trust.updater = crate::config::TrustMode::Human;
        let may_act = MayAct::resolve(&config, &live, false);
        assert_eq!(may_act.gate(), LiveGate::Live);
        assert!(may_act.drains(), "human updater drain-holds pending work");
        assert!(!may_act.may_file(), "human updater files nothing");
        assert!(may_act.live_run(), "review/incoming still run live");
        assert!(
            may_act.restrict(LiveGate::Testing).drains(),
            "a later gate observation never loosens the human drain"
        );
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
    fn may_act_token_answers_from_the_resolved_gate() {
        let live = DryRun::new(false);
        let dry = DryRun::new(true);
        // Testing suppresses cleanup enforcement and unheld
        // filing, but stays live for the budget gate.
        let testing = MayAct::resolve(&config(false, false), &live, true);
        assert_eq!(testing.gate(), LiveGate::Testing);
        assert!(!testing.may_enforce_cleanup() && !testing.may_file());
        assert!(testing.live_run() && !testing.drains());
        assert!(testing.effective_testing());
        // Effective Testing is the resolved gate, not the raw
        // flag: dry-run, report-only and the kill switch each
        // collapse it away.
        assert!(!MayAct::resolve(&config(false, false), &dry, true).effective_testing());
        assert!(!MayAct::resolve(&config(false, true), &live, true).effective_testing());
        assert!(!MayAct::resolve(&config(true, false), &live, true).effective_testing());
        assert!(!MayAct::resolve(&config(false, false), &live, false).effective_testing());
        // Every brake, kill included, is not budget-live:
        // an unlimited budget stays valid while paused.
        assert!(!MayAct::resolve(&config(false, true), &live, false).live_run());
        assert!(!MayAct::resolve(&config(false, false), &dry, false).live_run());
        assert!(!MayAct::resolve(&config(true, false), &live, false).live_run());
        assert!(MayAct::resolve(&config(true, false), &live, false).drains());
        // Exact combinations the gate precedence collapses:
        // kill+dry and kill+report are not budget-live, and
        // dry+report still refuses manual-check admission.
        assert!(!MayAct::resolve(&config(true, false), &dry, false).live_run());
        assert!(!MayAct::resolve(&config(true, true), &live, false).live_run());
        assert!(MayAct::resolve(&config(false, true), &dry, false).paused_or_report_only());
        assert!(MayAct::resolve(&config(true, false), &dry, false).paused_or_report_only());
        assert!(!MayAct::resolve(&config(false, false), &dry, false).paused_or_report_only());
        assert!(!MayAct::resolve(&config(false, false), &live, true).paused_or_report_only());
        // The drain decision reads the exact inputs too:
        // dry-run collapses dry+report to a non-draining
        // gate, but the brake still drains, at resolve and
        // when a DryRun restriction lands on a report-only
        // token; dry-run alone never drains.
        assert!(MayAct::resolve(&config(false, true), &dry, false).drains());
        assert!(MayAct::resolve(&config(true, false), &dry, false).drains());
        assert!(!MayAct::resolve(&config(false, false), &dry, false).drains());
        assert!(
            MayAct::resolve(&config(false, true), &live, false)
                .restrict(LiveGate::DryRun)
                .drains()
        );
        assert!(
            MayAct::resolve(&config(false, false), &dry, false)
                .restrict(LiveGate::ReportOnly)
                .drains()
        );
        // Restricting by a boundary config carries its
        // exact inputs, not only its collapsed gate:
        // report-only beside a genuinely dry dry_run
        // resolves DryRun, and the brake still drains on
        // a token resolved from the un-cloned config.
        assert!(
            MayAct::resolve(&config(false, false), &dry, false)
                .restrict_config(&config(false, true), &dry)
                .drains()
        );
        // The drain log names every brake that engaged,
        // including a DryRun restriction beside the
        // human-trust cause.
        let mut human = config(false, false);
        human.trust.updater = crate::config::TrustMode::Human;
        assert_eq!(
            MayAct::resolve(&human, &live, false).drain_cause(),
            "trust.updater human"
        );
        assert_eq!(
            MayAct::resolve(&human, &live, false)
                .restrict(LiveGate::DryRun)
                .drain_cause(),
            "dry-run, trust.updater human"
        );
        assert_eq!(
            MayAct::resolve(&config(false, true), &live, false)
                .restrict(LiveGate::DryRun)
                .drain_cause(),
            "report-only, dry-run"
        );
        assert_eq!(
            MayAct::resolve(&config(true, false), &live, false).drain_cause(),
            "kill-switch"
        );
        // Rebuild triggering is live-only like cleanup
        // enforcement: every brake suppresses it.
        assert!(!testing.may_trigger_rebuilds());
        assert!(!MayAct::resolve(&config(false, true), &live, false).may_trigger_rebuilds());
        assert!(!MayAct::resolve(&config(false, false), &dry, false).may_trigger_rebuilds());
        assert!(!MayAct::resolve(&config(true, false), &live, false).may_trigger_rebuilds());
        assert!(MayAct::resolve(&config(false, false), &live, false).may_trigger_rebuilds());
        let live_token = MayAct::resolve(&config(false, false), &live, false);
        assert!(live_token.may_enforce_cleanup() && live_token.may_file());
    }

    #[test]
    fn unknown_rank_fails_closed() {
        // Every stored rank decodes to its own gate, and an
        // out-of-range byte (corruption, a newer build) fails
        // closed to the kill switch like an unknown mode
        // string — never to live.
        for gate in [
            LiveGate::KillSwitch,
            LiveGate::DryRun,
            LiveGate::ReportOnly,
            LiveGate::Testing,
            LiveGate::Live,
        ] {
            assert_eq!(LiveGate::from_rank(gate.rank()), gate);
        }
        assert_eq!(LiveGate::from_rank(5), LiveGate::KillSwitch);
        assert_eq!(LiveGate::from_rank(u8::MAX), LiveGate::KillSwitch);
    }

    #[test]
    fn gate_capabilities() {
        assert!(!LiveGate::KillSwitch.may_dispatch());
        assert!(!LiveGate::ReportOnly.may_dispatch());
        assert!(LiveGate::Testing.may_dispatch() && !LiveGate::Testing.may_file());
        assert!(LiveGate::Live.may_file() && !LiveGate::Live.holds_filing());
        assert!(LiveGate::KillSwitch.drains() && LiveGate::ReportOnly.drains());
        // may_act().live_run(): testing and live act/spend; brakes do not.
        assert!(LiveGate::Testing.may_act().live_run() && LiveGate::Live.may_act().live_run());
        assert!(!LiveGate::KillSwitch.may_act().live_run());
        assert!(!LiveGate::DryRun.may_act().live_run());
        assert!(!LiveGate::ReportOnly.may_act().live_run());
        // Dry-run holds a filing: it outranks report-only in
        // resolution, so excluding it would let adding dry-run
        // beside the brake remove the drain hold.
        assert!(LiveGate::DryRun.holds_filing());
        assert_eq!(
            LiveGate::union(Some(LiveGate::Live), Some(LiveGate::Testing)),
            Some(LiveGate::Testing)
        );
        assert_eq!(
            LiveGate::union(None, Some(LiveGate::DryRun)),
            Some(LiveGate::DryRun)
        );
        assert_eq!(LiveGate::union(None, None), None);
        // Mid-cycle flips: Live -> Testing holds filing but
        // stands mutations; Live -> kill/dry/report binds
        // every acting boundary; a flip toward live binds
        // nothing.
        assert!(LiveGate::flipped_to_testing(
            LiveGate::Live,
            LiveGate::Testing
        ));
        assert!(!LiveGate::flipped_safe(LiveGate::Live, LiveGate::Testing));
        for gate in [LiveGate::KillSwitch, LiveGate::DryRun, LiveGate::ReportOnly] {
            assert!(LiveGate::flipped_safe(LiveGate::Live, gate), "{gate:?}");
            assert!(LiveGate::flipped_safe(LiveGate::Testing, gate), "{gate:?}");
            assert!(!LiveGate::flipped_to_testing(LiveGate::Live, gate));
        }
        assert!(!LiveGate::flipped_safe(LiveGate::Testing, LiveGate::Live));
        assert!(!LiveGate::flipped_to_testing(
            LiveGate::Testing,
            LiveGate::Live
        ));
        assert!(!LiveGate::flipped_safe(
            LiveGate::KillSwitch,
            LiveGate::Live
        ));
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
        // The drain, dry-run and testing modes hold a
        // filing; only live files.
        assert!(LiveGate::KillSwitch.holds_filing());
        assert!(LiveGate::ReportOnly.holds_filing());
        assert!(LiveGate::Testing.holds_filing());
        assert!(LiveGate::DryRun.holds_filing());
        assert!(!LiveGate::Live.holds_filing());
    }
}
