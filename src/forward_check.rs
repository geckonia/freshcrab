//! Read-only forward check: the autoforward gate verdict and the
//! forward verdict for one package, from live OBS reads — the same
//! reads the submitter judges its candidates by, without a request
//! record. The verdicts print to stdout; the exit code is the gate
//! verdict's (see [`AutoforwardVerdict::exit_code`]).
//!
//! The check reads only: it takes an immutable gateway view and
//! touches no store, files nothing, and writes nothing. A failed
//! read is UNREADABLE, never ELIGIBLE — the caller fails closed.
//! The project is discovered from Factory's own devel lookup, so
//! it is the devel project by construction: WRONG-DEVEL cannot
//! arise here, and the gate's project leg is never guessed.

use crate::factory::FACTORY_PROJECT;
use crate::forward::{
    AutoforwardVerdict, ForwardVerdict, decide_forward, forward_reason, gate_reason,
};
use crate::obs_gateway::ObsGateway;
use crate::submitter::forward_input_for_package;
use serde::Serialize;

/// The forward check's answer for one package: the gate verdict
/// and the forward verdict, each with its reason, plus the
/// project and instance they were read on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardCheckReport {
    /// The package checked.
    pub package: String,
    /// The devel project the check read on: None when no devel
    /// project could be found for the package.
    pub project: Option<String>,
    /// The instance alias the check read on.
    pub instance: String,
    /// The autoforward gate's verdict.
    pub gate: AutoforwardVerdict,
    /// Why the gate reached its verdict.
    pub gate_reason: String,
    /// The forward verdict.
    pub forward: ForwardVerdict,
    /// Why the forward decision reached its verdict.
    pub forward_reason: String,
}

impl ForwardCheckReport {
    /// The exit code: the gate verdict's code (see
    /// [`AutoforwardVerdict::exit_code`]).
    pub fn exit_code(&self) -> u8 {
        self.gate.exit_code()
    }

    /// The text form: one `key: value` line per field, the
    /// verdicts carrying their reasons.
    pub fn to_text(&self) -> String {
        format!(
            "package: {}\nproject: {}\ninstance: {}\ngate: {} ({})\nforward: {} ({})\n",
            self.package,
            self.project.as_deref().unwrap_or("unknown"),
            self.instance,
            self.gate.as_str(),
            self.gate_reason,
            self.forward.as_str(),
            self.forward_reason,
        )
    }

    /// The JSON form: the same fields, in the same order.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&ForwardCheckJson {
            package: &self.package,
            project: self.project.as_deref(),
            instance: &self.instance,
            gate: self.gate.as_str(),
            gate_reason: &self.gate_reason,
            forward: self.forward.as_str(),
            forward_reason: &self.forward_reason,
        })
        .expect("the report is plain strings")
    }
}

/// The JSON shape of [`ForwardCheckReport`], in field order.
#[derive(Serialize)]
struct ForwardCheckJson<'a> {
    package: &'a str,
    project: Option<&'a str>,
    instance: &'a str,
    gate: &'a str,
    gate_reason: &'a str,
    forward: &'a str,
    forward_reason: &'a str,
}

/// Check the forward for one package on one gateway view, from
/// live OBS reads. Never fails on a read problem: a failed read,
/// an undecidable state, no acting login, or no devel project all
/// read UNREADABLE / UNKNOWN — a failed read is UNREADABLE, never
/// ELIGIBLE.
pub fn check_forward(
    gateway: &dyn ObsGateway,
    package: &str,
    instance: &str,
) -> ForwardCheckReport {
    check_forward_with_overrides(gateway, package, instance, &[])
}

/// [`check_forward`] with the operator's recorded
/// intentional-downgrade decisions: a devel EVR older than
/// Factory one of them names exactly reads as the forward
/// the decision authorized, not as no forward.
pub fn check_forward_with_overrides(
    gateway: &dyn ObsGateway,
    package: &str,
    instance: &str,
    downgrade_overrides: &[crate::config::DowngradeOverride],
) -> ForwardCheckReport {
    // The fail-closed answer, with the project filled in once it
    // is known: the gate is UNREADABLE, the forward UNKNOWN.
    let unreadable = |project: Option<String>, reason: String| ForwardCheckReport {
        package: package.to_string(),
        project,
        instance: instance.to_string(),
        gate: AutoforwardVerdict::Unreadable,
        gate_reason: reason,
        forward: ForwardVerdict::Unknown,
        forward_reason: "the forward state could not be read".to_string(),
    };
    // The project is discovered first, so even a later failure
    // names the project it failed on: the lookup is a public
    // read, and it needs no acting login.
    let (project, devel_package) = match gateway.devel_project(FACTORY_PROJECT, package) {
        Ok(Some((project, devel_package))) => (project, devel_package),
        Ok(None) => {
            return unreadable(None, format!("no devel project for {package} in Factory"));
        }
        Err(err) => {
            return unreadable(
                None,
                format!("cannot read the devel project for {package}: {err}"),
            );
        }
    };
    // Without an acting login the maintainership legs cannot be
    // judged: no person entry can match an unknown caller, so the
    // gate reads UNREADABLE instead of NOT_YOURS on nothing read
    // — the same fail-closed rule the submitter defers on.
    let Some(acting_login) = gateway
        .acting_login()
        .filter(|login| !login.trim().is_empty())
    else {
        return unreadable(
            Some(project),
            "no acting login: the instance carries no proven OBS identity (OBS authentication is SSH-only: configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the alias forms)".to_string(),
        );
    };
    let inputs = match forward_input_for_package(
        gateway,
        &project,
        &devel_package,
        package,
        &acting_login,
        downgrade_overrides,
    ) {
        Ok(Some(inputs)) => inputs,
        Ok(None) => {
            return unreadable(
                Some(project),
                format!("the forward state for {package} could not be judged from live reads"),
            );
        }
        Err(err) => {
            return unreadable(
                Some(project),
                format!("cannot read the forward state for {package}: {err}"),
            );
        }
    };
    // The mapping must still be the one resolved above: the
    // reads were judged against it, so a mapping that changed
    // under the check fails closed instead of stamping a verdict
    // for a mapping that no longer holds. This also catches a
    // change after the input core read the mapping: the core
    // compares the full pair, but only the pair it read at the
    // start of the check.
    match gateway.devel_project(FACTORY_PROJECT, package) {
        Ok(Some((project_now, package_now)))
            if project_now == project && package_now == devel_package => {}
        Ok(Some(_)) => {
            return unreadable(
                Some(project),
                format!("devel package mapping changed for {package} during the check"),
            );
        }
        Ok(None) => {
            return unreadable(
                Some(project),
                format!("devel package mapping for {package} disappeared during the check"),
            );
        }
        Err(err) => {
            return unreadable(
                Some(project),
                format!("cannot re-read the devel project for {package}: {err}"),
            );
        }
    }
    let gate = inputs.forward.gate;
    let forward = decide_forward(&inputs.forward);
    ForwardCheckReport {
        package: package.to_string(),
        project: Some(project),
        instance: instance.to_string(),
        gate,
        gate_reason: gate_reason(&inputs.gate),
        forward,
        forward_reason: forward_reason(&inputs.forward),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::ReviewerRole;
    use crate::test_support::FakeObsGateway;
    use geectl::error::{ErrorKind, GeectlError};
    use geectl::maintainership::{MaintainerInfo, Maintainership};
    use geectl::obs::{HistoryEntry, NamedRole, Owner, parse_request};

    const PROJECT: &str = "devel:languages:python";
    const PACKAGE: &str = "foo";

    fn accepted_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" />
    <target project="devel:languages:python" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    }

    fn owner(package: Option<&str>, persons: Vec<(&str, &str)>) -> Owner {
        Owner {
            root_project: PROJECT.to_string(),
            project: PROJECT.to_string(),
            package: package.map(str::to_string),
            persons: persons
                .into_iter()
                .map(|(name, role)| NamedRole {
                    name: name.to_string(),
                    role: role.to_string(),
                    email: None,
                    realname: None,
                })
                .collect(),
            groups: Vec::new(),
        }
    }

    /// A gateway judging DUE for a new-to-Factory package: alice
    /// maintains the package, Factory does not hold it, the first
    /// revision came from her accepted request, and Factory never
    /// held it.
    fn due_gateway() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("alice".to_string());
        gateway.devel_project = Ok(Some((PROJECT.to_string(), PACKAGE.to_string())));
        gateway.owners = Ok(vec![owner(
            Some(PACKAGE),
            vec![("alice", "maintainer"), ("alice", "bugowner")],
        )]);
        gateway.source_files_err_by_key.insert(
            (FACTORY_PROJECT.to_string(), PACKAGE.to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.package_log = Ok(vec![HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        gateway.show_request = Ok(parse_request(accepted_request_xml()).expect("parse request"));
        gateway.source_files = Ok(std::collections::BTreeMap::from([(
            "foo.spec".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        )]));
        gateway
    }

    #[test]
    fn eligible_and_due_on_the_happy_path() {
        let gateway = due_gateway();
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.package, PACKAGE);
        assert_eq!(report.project.as_deref(), Some(PROJECT));
        assert_eq!(report.instance, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Due);
        assert_eq!(report.exit_code(), 0);
        assert!(
            report
                .gate_reason
                .contains("holds maintainer on the package")
        );
        assert!(report.forward_reason.contains("new to Factory"));
    }

    #[test]
    fn text_and_json_carry_both_verdicts_with_reasons() {
        let gateway = due_gateway();
        let report = check_forward(&gateway, PACKAGE, "default");
        let text = report.to_text();
        assert!(text.contains("gate: ELIGIBLE (the caller holds maintainer on the package)"));
        assert!(text.contains("forward: DUE ("));
        assert!(text.contains("project: devel:languages:python"));
        let parsed: serde_json::Value =
            serde_json::from_str(&report.to_json()).expect("valid JSON");
        assert_eq!(parsed["package"], PACKAGE);
        assert_eq!(parsed["project"], PROJECT);
        assert_eq!(parsed["instance"], "default");
        assert_eq!(parsed["gate"], "ELIGIBLE");
        assert_eq!(parsed["forward"], "DUE");
        assert!(
            parsed["gate_reason"]
                .as_str()
                .unwrap()
                .contains("holds maintainer")
        );
        assert!(
            parsed["forward_reason"]
                .as_str()
                .unwrap()
                .contains("new to Factory")
        );
    }

    #[test]
    fn reviewer_role_reads_blocked() {
        let mut gateway = due_gateway();
        gateway.reviewer_role = Ok(ReviewerRole::Package);
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Blocked);
        assert_eq!(report.forward, ForwardVerdict::Maintainers);
        assert_eq!(report.exit_code(), 3);
        assert!(
            report
                .gate_reason
                .contains("reviewer role is set on the package")
        );
        assert!(report.forward_reason.contains("gate is BLOCKED"));
    }

    #[test]
    fn caller_without_maintainership_reads_not_yours() {
        let mut gateway = due_gateway();
        gateway.owners = Ok(vec![owner(
            Some(PACKAGE),
            vec![("bob", "maintainer"), ("alice", "bugowner")],
        )]);
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::NotYours);
        assert_eq!(report.forward, ForwardVerdict::Maintainers);
        assert_eq!(report.exit_code(), 4);
        assert!(
            report
                .gate_reason
                .contains("no maintainership the gate accepts")
        );
    }

    #[test]
    fn failed_meta_read_reads_unreadable_never_eligible() {
        let mut gateway = due_gateway();
        gateway.owners = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("cannot read the forward state"));
    }

    #[test]
    fn no_devel_project_reads_unreadable() {
        let mut gateway = due_gateway();
        gateway.devel_project = Ok(None);
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.project, None);
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("no devel project"));
        assert!(report.to_text().contains("project: unknown"));
    }

    #[test]
    fn failed_devel_lookup_reads_unreadable() {
        let mut gateway = due_gateway();
        gateway.devel_project = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.project, None);
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("cannot read the devel project"));
    }

    #[test]
    fn no_acting_login_reads_unreadable_not_not_yours() {
        let mut gateway = due_gateway();
        gateway.acting_login = None;
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.project.as_deref(), Some(PROJECT));
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("no acting login"));
        assert!(
            report.gate_reason.contains("SSH-only"),
            "{}",
            report.gate_reason
        );
        assert!(
            report.gate_reason.contains("GEECTL_OBS_SSH_KEY"),
            "{}",
            report.gate_reason
        );
    }

    #[test]
    fn over_limit_open_requests_reads_unreadable() {
        let mut gateway = due_gateway();
        gateway.open_requests_for_package = Ok((1..=51).map(|id| id.to_string()).collect());
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("could not be judged"));
    }

    #[test]
    fn factory_older_files_read_due_on_the_gate_alone() {
        let mut gateway = due_gateway();
        // Factory holds the package: drop the NotFound pin, and pin
        // both specs so the version comparison reads 2.0 over 1.0.
        gateway.source_files_err_by_key.clear();
        gateway.source_file_by_key.insert(
            (
                FACTORY_PROJECT.to_string(),
                PACKAGE.to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                PROJECT.to_string(),
                PACKAGE.to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Due);
        assert_eq!(report.exit_code(), 0);
        assert!(report.forward_reason.contains("older files"));
    }

    fn declined_own_request_xml() -> &'static str {
        r#"<request id="1002" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" rev="abc123" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    }

    /// The older-files fixture with the caller's own declined
    /// forward to Factory, pinned at the revision the decline
    /// judged, and no accepted or open forward in play.
    fn older_files_declined_gateway() -> FakeObsGateway {
        let mut gateway = due_gateway();
        // Factory holds the package: drop the NotFound pin, and pin
        // both specs so the version comparison reads 2.0 over 1.0.
        gateway.source_files_err_by_key.clear();
        gateway.source_file_by_key.insert(
            (
                FACTORY_PROJECT.to_string(),
                PACKAGE.to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                PROJECT.to_string(),
                PACKAGE.to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.search_requests = Ok(vec![
            parse_request(declined_own_request_xml()).expect("parse request"),
        ]);
        gateway
    }

    #[test]
    fn failed_carries_read_on_own_declined_forward_reads_unreadable() {
        // An OBS 500 on the pinned-revision read must not stamp
        // MINE-DECLINED under an ELIGIBLE gate: the decline's
        // fixed-ness was never read, so the check is UNREADABLE.
        let mut gateway = older_files_declined_gateway();
        gateway.source_revision_carries_current =
            Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("cannot read the forward state"));
    }

    #[test]
    fn unchanged_tree_on_own_declined_forward_reads_mine_declined() {
        // The control: a successful read that still carries the
        // current tree leaves the decline standing — MINE-DECLINED
        // under an ELIGIBLE gate, exit 0. Only the failed read is
        // UNREADABLE.
        let mut gateway = older_files_declined_gateway();
        gateway.source_revision_carries_current = Ok(true);
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::MineDeclined);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn gone_devel_package_reads_gone() {
        let mut gateway = due_gateway();
        gateway.source_files_err_by_key.insert(
            (PROJECT.to_string(), PACKAGE.to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Gone);
        assert_eq!(report.exit_code(), 0);
        assert!(
            report
                .forward_reason
                .contains("gone from the devel project")
        );
    }

    #[test]
    fn renamed_devel_package_reads_devel_bar_and_factory_foo() {
        let mut gateway = due_gateway();
        // Factory foo maps to devel bar: the devel reads use bar,
        // the Factory reads use foo.
        gateway.devel_project = Ok(Some((PROJECT.to_string(), "bar".to_string())));
        gateway.owners = Ok(vec![owner(Some("bar"), vec![("alice", "maintainer")])]);
        // Factory holds foo: drop the NotFound pin, and pin both
        // specs so the version comparison reads 2.0 over 1.0.
        gateway.source_files_err_by_key.clear();
        gateway.source_file_by_key.insert(
            (
                FACTORY_PROJECT.to_string(),
                PACKAGE.to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                PROJECT.to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 2.0\n".to_string(),
        );
        gateway.source_files_by_key.insert(
            (PROJECT.to_string(), "bar".to_string()),
            std::collections::BTreeMap::from([(
                "bar.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            )]),
        );
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Due);
        assert_eq!(report.exit_code(), 0);
        assert!(report.forward_reason.contains("older files"));
    }

    #[test]
    fn mapping_change_mid_check_reads_unreadable() {
        let gateway = due_gateway();
        // The mapping changes after the inputs were read: the
        // resolution and the leg still see bar, the re-read after
        // the inputs sees baz.
        gateway
            .devel_project_staged
            .borrow_mut()
            .push_back(Some((PROJECT.to_string(), "bar".to_string())));
        gateway
            .devel_project_staged
            .borrow_mut()
            .push_back(Some((PROJECT.to_string(), "bar".to_string())));
        gateway
            .devel_project_staged
            .borrow_mut()
            .push_back(Some((PROJECT.to_string(), "baz".to_string())));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("mapping changed"));
    }

    #[test]
    fn failed_log_read_reads_unreadable_never_eligible() {
        let mut gateway = due_gateway();
        gateway.package_log = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("cannot read the forward state"));
    }

    #[test]
    fn failed_show_request_read_reads_unreadable_never_eligible() {
        let mut gateway = due_gateway();
        gateway.show_request = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(report.gate_reason.contains("cannot read the forward state"));
    }

    /// A gateway whose git leg decides the gate: OBS owners name
    /// bob only (NOT_YOURS without the git leg), the scmsync
    /// maintainership names alice on the package (ELIGIBLE with
    /// it). The fake's Gitea endpoint is the scmsync host, so the
    /// endpoint binding passes for a URL on that host and refuses
    /// any other.
    fn scmsync_decides_gateway(scmsync_url: &str) -> FakeObsGateway {
        let mut gateway = due_gateway();
        gateway.owners = Ok(vec![owner(
            Some(PACKAGE),
            vec![("bob", "maintainer"), ("alice", "bugowner")],
        )]);
        gateway.package_scmsync = Ok(Some(scmsync_url.to_string()));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        gateway.maintainership = Ok(Maintainership {
            version: "1.0".to_string(),
            project: MaintainerInfo {
                users: vec!["carol".to_string()],
                groups: Vec::new(),
            },
            packages: [(
                PACKAGE.to_string(),
                MaintainerInfo {
                    users: vec!["alice".to_string()],
                    groups: Vec::new(),
                },
            )]
            .into_iter()
            .collect(),
        });
        gateway.workflow_reviewers = Ok(Vec::new());
        gateway
    }

    #[test]
    fn scmsync_package_maintainership_decides_the_gate() {
        let gateway =
            scmsync_decides_gateway("https://src.opensuse.org/devel:languages:python/foo");
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Due);
        assert_eq!(report.exit_code(), 0);
        assert_eq!(
            gateway.maintainership_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
    }

    /// The CR case at the verdict level: the scmsync URL names a
    /// foreign host, so the git leg abstains and the gate reads
    /// UNREADABLE — never ELIGIBLE from the wrong server's
    /// maintainers, never NOT_YOURS on nothing read.
    /// The canned maintainership would decide ELIGIBLE if it
    /// were read; the empty call record proves it was not.
    #[test]
    fn scmsync_foreign_host_reads_unreadable() {
        let gateway =
            scmsync_decides_gateway("https://gitea.example.com/devel:languages:python/foo");
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(
            report
                .gate_reason
                .contains("could not be judged from live reads"),
            "the reason names the refusal: {}",
            report.gate_reason
        );
        assert!(
            gateway.maintainership_calls().is_empty(),
            "the refusal must precede any read"
        );
    }

    /// The same host on a different explicit HTTPS port is
    /// another server: UNREADABLE, never ELIGIBLE.
    #[test]
    fn scmsync_different_explicit_https_port_reads_unreadable() {
        let gateway =
            scmsync_decides_gateway("https://src.opensuse.org:8443/devel:languages:python/foo");
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Unreadable);
        assert_eq!(report.forward, ForwardVerdict::Unknown);
        assert_eq!(report.exit_code(), 5);
        assert!(
            gateway.maintainership_calls().is_empty(),
            "the refusal must precede any read"
        );
    }

    /// An explicit default port is the same endpoint: the git
    /// leg reads and the gate still decides ELIGIBLE.
    #[test]
    fn scmsync_explicit_default_https_port_still_eligible() {
        let gateway =
            scmsync_decides_gateway("https://src.opensuse.org:443/devel:languages:python/foo");
        let report = check_forward(&gateway, PACKAGE, "default");
        assert_eq!(report.gate, AutoforwardVerdict::Eligible);
        assert_eq!(report.forward, ForwardVerdict::Due);
        assert_eq!(report.exit_code(), 0);
    }
}
