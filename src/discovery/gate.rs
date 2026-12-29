use super::*;

/// Decide whether `package` takes a new worker, in precedence
/// order: in-flight STOP > INCOMING > landed-STOP > FORWARD >
/// PROCEED. A gate that cannot read its inputs fails closed
/// (`CheckFailed`) instead of reporting proceed.
pub fn dispatch_gate(input: GateInput) -> Result<GateVerdict, GateError> {
    if input.package.is_empty() {
        return Err(GateError::Usage("package must not be empty".to_string()));
    }
    if input.devel_scmsync == Some(false) && !input.own_prs.is_empty() {
        return Err(GateError::Usage(
            "own Gitea PRs listed for a devel project without scmsync: the PR leg runs only on a scmsync devel project".to_string(),
        ));
    }
    let mut reasons = Vec::new();
    for error in &input.input_errors {
        reasons.push(format!("gate input unreadable: {error}"));
    }
    if input.devel_scmsync.is_none() {
        reasons.push("devel scmsync state unknown".to_string());
    }
    if let ReviewerRoleRead::Unknown(reason) = &input.reviewer_role {
        reasons.push(format!("reviewer-role lookup failed: {reason}"));
    }
    if !reasons.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::CheckFailed,
            reasons,
            notices: Vec::new(),
        });
    }
    let mut notices = Vec::new();
    if let ReviewerRoleRead::Present(detail) = &input.reviewer_role {
        notices.push(format!(
            "reviewer role: {detail} — branch, do not commit directly"
        ));
    }
    // In-flight STOP first: your own request in flight still wins
    // over INCOMING. Only the incoming leg narrows to your own;
    // outgoing and sweep-blocking STOPs fire for any creator.
    let mut stop_reasons = Vec::new();
    if !input.outgoing.is_empty() {
        stop_reasons.push(format!(
            "outgoing SRs in flight: {}",
            input.outgoing.join(", ")
        ));
    }
    if !input.own_incoming.is_empty() {
        stop_reasons.push(format!(
            "own incoming items in flight: {}",
            input.own_incoming.join(", ")
        ));
    }
    if !input.own_prs.is_empty() {
        stop_reasons.push(format!("own PRs in flight: {}", input.own_prs.join(", ")));
    }
    if !input.sweep_blocking.is_empty() {
        stop_reasons.push(format!(
            "sweep-blocking requests: {}",
            input.sweep_blocking.join(", ")
        ));
    }
    if !input.foreign_in_flight.is_empty() {
        stop_reasons.push(format!(
            "in-flight items, not yours to review: {}",
            input.foreign_in_flight.join(", ")
        ));
    }
    if !stop_reasons.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::Stop,
            reasons: stop_reasons,
            notices,
        });
    }
    if !input.contributor_incoming.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::Incoming,
            reasons: vec![format!(
                "contributors' submissions in flight: {}",
                input.contributor_incoming.join(", ")
            )],
            notices,
        });
    }
    if input.landed {
        return Ok(GateVerdict {
            kind: GateKind::LandedStop,
            reasons: vec!["devel and target already at the same version".to_string()],
            notices,
        });
    }
    if input.stranded_forward {
        return Ok(GateVerdict {
            kind: GateKind::Forward,
            reasons: vec!["stranded devel update: a forward is due".to_string()],
            notices,
        });
    }
    Ok(GateVerdict {
        kind: GateKind::Proceed,
        reasons: Vec::new(),
        notices,
    })
}
