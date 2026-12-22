use super::*;
use crate::handover::{RevokeOutcome, cancel_matching_handover};
use crate::queue::{CancelPhase, IdentityResolution, KillProgress, RunAction};
use std::path::Path;

pub(super) fn inspect(
    queue: &mut Queue,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    inspector: &dyn ContainerInspector,
    dry: &DryRun,
    overdue: bool,
    alias: Option<&str>,
) -> Result<CancelPhase, QueueError> {
    let Some(c) = &entry.cancellation else {
        return Ok(CancelPhase::Uncertain);
    };
    if !dry.live()
        || entry.run_request(RunAction::Cancel).is_none()
        || c.run_id != spawn.run_id
        || c.generation != entry.run_generation
    {
        return Ok(CancelPhase::Uncertain);
    }
    queue.confirm_run_sync()?;
    // The shared resolution, re-read here beside the
    // run-request gate: cancellation stops the one identity
    // whole or nothing — a mixed union never inspects/kills
    // one identity and clears beside the other.
    if spawn.backend.is_handover() {
        return Ok(match (alias, spawn.identity_resolution()) {
            (Some(alias), IdentityResolution::Handover(_)) => handover(entry, spawn, alias),
            _ => CancelPhase::Uncertain,
        });
    }
    if !matches!(
        spawn.identity_resolution(),
        IdentityResolution::Container(_)
    ) {
        return Ok(CancelPhase::Uncertain);
    }
    let Some(id) = spawn.container_id.as_deref().filter(|id| !id.is_empty()) else {
        return Ok(CancelPhase::Uncertain);
    };
    let mut kill = c.kill;
    let mut state = inspector.inspect(id);
    if matches!(state, Ok(ContainerState::Running))
        && matches!(kill, KillProgress::Unsent | KillProgress::Attempting)
    {
        // A crash between these saves cannot prove whether Podman received the signal.
        if kill == KillProgress::Unsent {
            queue.save_kill_progress(entry, KillProgress::Attempting, dry)?;
        }
        kill = KillProgress::Attempting;
        match inspector.kill(id) {
            Ok(()) => {
                queue.save_kill_progress(entry, KillProgress::Accepted, dry)?;
                kill = KillProgress::Accepted;
            }
            Err(e) => eprintln!(
                "cancel: {}: kill failed, checking exit: {}",
                entry.package,
                strip_newlines(&e)
            ),
        }
        state = inspector.inspect(id);
    }
    if overdue
        && matches!(state, Ok(ContainerState::Running))
        && matches!(kill, KillProgress::Accepted | KillProgress::ForceAttempting)
        && c.kill != KillProgress::Unsent
        && c.kill != KillProgress::Attempting
    {
        // The accepted stop signal did not stop the worker by
        // the deadline: escalate once to SIGKILL. A crash
        // between these saves retries the force kill, which is
        // idempotent; an accepted force kill is never re-sent.
        if kill == KillProgress::Accepted {
            queue.save_kill_progress(entry, KillProgress::ForceAttempting, dry)?;
        }
        kill = KillProgress::ForceAttempting;
        match inspector.kill_force(id) {
            Ok(()) => {
                queue.save_kill_progress(entry, KillProgress::ForceAccepted, dry)?;
                kill = KillProgress::ForceAccepted;
            }
            Err(e) => eprintln!(
                "cancel: {}: force kill failed, checking exit: {}",
                entry.package,
                strip_newlines(&e)
            ),
        }
        state = inspector.inspect(id);
    }
    // An ambiguous exit may need a decision, but only a confirmed stop
    // permits releasing the assignment to the normal escalation path.
    let ambiguous_exit = if overdue {
        CancelPhase::Escalated
    } else {
        CancelPhase::Uncertain
    };
    let killed = match state {
        Err(e) => {
            eprintln!(
                "cancel: {}: Podman inspect failed: {}",
                entry.package,
                strip_newlines(&e)
            );
            return Ok(CancelPhase::Uncertain);
        }
        Ok(ContainerState::Running) => return Ok(CancelPhase::Uncertain),
        Ok(ContainerState::Gone | ContainerState::Exited { exit_code: 137 }) => {
            matches!(kill, KillProgress::Accepted | KillProgress::ForceAccepted)
        }
        Ok(ContainerState::Exited { .. }) => false,
    };
    // --rm can win the race with kill. Only look for evidence after exit.
    let dir = Path::new(&spawn.workdir);
    Ok(match CompletionFile::read_from(dir) {
        Ok(file) if file.validate_for(spawn, entry).is_ok() => CancelPhase::Completed,
        Err(_)
            if killed
                && dir.is_dir()
                && matches!(dir.join("completion.json").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound) =>
        {
            CancelPhase::Cancelled
        }
        _ if kill == KillProgress::Unsent => CancelPhase::Failed,
        _ => ambiguous_exit,
    })
}

pub(super) fn matches_handover(
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    alias: &str,
    h: &HandoverFile,
) -> bool {
    // The executor labels the file with the resolved alias but heartbeats the raw queue key.
    h.run_id == spawn.run_id
        && h.package == entry.package
        && h.backend == spawn.backend
        && !alias.is_empty()
        && h.instance == alias
        && (entry.instance.is_empty() || entry.instance == alias)
        && h.heartbeat.package == entry.package
        && h.heartbeat.instance == entry.instance
}

pub(super) fn retire_receipt(receipt: &crate::queue::PendingReceipt) -> bool {
    if let Err(e) = crate::handover::remove_cancel_receipt(Path::new(&receipt.path), |h| {
        h.run_id == receipt.run_id
            && h.backend == receipt.backend
            && h.package == receipt.package
            && h.instance == receipt.alias
            && h.heartbeat.package == receipt.package
            && h.heartbeat.instance == receipt.instance
    }) {
        eprintln!(
            "cancel: {} run {}: receipt cleanup failed: {}",
            receipt.package,
            receipt.run_id,
            strip_newlines(e.message())
        );
        return false;
    }
    true
}

fn handover(entry: &QueueEntry, spawn: &SpawnRecord, alias: &str) -> CancelPhase {
    let Some(path) = spawn.handover_path.as_deref().map(Path::new) else {
        return CancelPhase::Uncertain;
    };
    let matches = |h: &HandoverFile| matches_handover(entry, spawn, alias, h);
    match cancel_matching_handover(path, &spawn.run_id, matches) {
        Ok(RevokeOutcome::Removed) => return CancelPhase::Cancelled,
        Err(e) => eprintln!(
            "cancel: {} run {}: handover revoke failed: {}",
            entry.package,
            spawn.run_id,
            strip_newlines(e.message())
        ),
        _ => {}
    }
    // Neither a revoke nor a lone sidecar attests that the watcher stopped.
    match HandoverFile::read_live(path) {
        Ok(h) if matches(&h) && h.state == HANDOVER_STATE_COMPLETED => CancelPhase::Completed,
        // Already routed, but the queue lost its outcome. Never file or charge it again.
        Ok(h) if matches(&h) && h.state == HANDOVER_STATE_COLLECTED => CancelPhase::Escalated,
        Ok(h) if matches(&h) && h.state == HANDOVER_STATE_FAILED => {
            if h.revoked.as_deref() == Some(crate::handover::OPERATOR_CANCELLATION_REASON) {
                CancelPhase::Cancelled
            } else {
                CancelPhase::Failed
            }
        }
        _ => CancelPhase::Uncertain,
    }
}
