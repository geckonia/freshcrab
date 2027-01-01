//! Worker branch display evidence. Never consumed by dispatch or submission gates.
use crate::api::lock_queue;
use crate::credential_policy::SshObsClient;
use crate::error::guarded_geectl;
use crate::live_executor::read_workdir_file;
use crate::obs_gateway::{ResolvedInstance, service_settled};
use crate::queue::{Queue, QueueEntry, SpawnRecord};
use crate::review_queue::{enumerate_instances, instance_clients};
use crate::scope::flavor_suffix;
use crate::sources::{ForgeKind, registry::DownSet};
use crate::worker::UpdatePlan;
use geectl::obs::{ResultsQuery, RevisionSpec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

const MAX_ROWS: usize = 32;
const MAX_POLLS: usize = 4;
const MAX_JOB_READS: usize = 4;
const PERIOD: u64 = 60;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Target {
    instance: String,
    project: String,
    package: String,
    server: String,
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512
}

impl Target {
    fn valid(&self) -> bool {
        valid_label(&self.instance)
            && valid_label(&self.project)
            && valid_label(&self.package)
            && crate::digest::is_lower_hex_digest(&self.server, 64)
    }

    fn public(&self) -> bool {
        self.server == server("https://api.opensuse.org")
    }
}

pub(crate) fn stored_target<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Target>, D::Error> {
    Ok(Option::<Target>::deserialize(d)?.filter(Target::valid))
}

fn server(url: &str) -> String {
    Sha256::digest(url.trim_end_matches('/').as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl SpawnRecord {
    pub(crate) fn with_build_target(
        mut self,
        plan: &UpdatePlan,
        resolved: &ResolvedInstance,
    ) -> Self {
        // An SLE incident plan builds the maintained
        // instance's dotted target package; a Leap plan the
        // entry package, a Factory plan the devel package. A
        // present but unjudged SLE plan stamps nothing: it
        // never folds into the plain Leap arm, and a target
        // an earlier stamp left on the record does not stand.
        let package = match crate::worker::judged_sle_incident(plan) {
            Ok(Some(sle)) => Some(&sle.target_package),
            Ok(None) => match plan.target {
                crate::target::Target::Leap { .. } => Some(&plan.package),
                crate::target::Target::Factory => plan.devel_package.as_ref(),
            },
            Err(_) => {
                self.build_target = None;
                return self;
            }
        };
        if let (Some(project), Some(package)) = (&plan.branch_project, package)
            && !resolved.url.is_empty()
        {
            self.build_target = Some(Target {
                instance: resolved.alias.clone(),
                project: project.clone(),
                package: package.clone(),
                server: server(&resolved.url),
            })
            .filter(Target::valid);
        }
        self
    }
}

// A submission orders reports even when there is no OBS observation yet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Submission {
    run_id: String,
    revision: String,
    at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discarded_poll: Option<PollAttempt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PollAttempt {
    checked_at: u64,
    incomplete: bool,
    // Job cursor after this inspection; a discarded inspection has no
    // observation to carry it. Missing in legacy records: unknown, not zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_job: Option<usize>,
}

// The cursor of the newest inspection for this run and revision, whether
// it published an observation or was discarded by a newer marker.
fn job_cursor(
    previous: Option<&Observation>,
    submission: Option<&Submission>,
    run_id: &str,
    revision: &str,
) -> usize {
    let published = previous
        .filter(|old| old.run_id == run_id && old.revision == revision)
        .map(|old| (old.last_poll.map(|poll| poll.checked_at), old.next_job));
    let discarded = submission
        .filter(|marker| marker.run_id == run_id && marker.revision == revision)
        .and_then(|marker| marker.discarded_poll)
        .and_then(|poll| poll.next_job.map(|cursor| (Some(poll.checked_at), cursor)));
    match (published, discarded) {
        (Some((at, cursor)), Some((discarded_at, discarded_cursor))) => {
            if discarded_at > at {
                discarded_cursor
            } else {
                cursor
            }
        }
        (Some((_, cursor)), None) => cursor,
        (None, Some((_, cursor))) => cursor,
        (None, None) => 0,
    }
}

impl Submission {
    pub(crate) fn valid_for(&self, spawn: Option<&SpawnRecord>) -> bool {
        spawn.is_some_and(|s| s.build_target.is_some() && self.run_id == s.run_id)
            && valid_label(&self.run_id)
            && crate::obs_gateway::is_srcmd5_digest(&self.revision)
    }
}

#[derive(Deserialize)]
struct Report {
    run_id: String,
    instance: String,
    project: String,
    package: String,
    revision: String,
    observed_at: u64,
    rows: Option<Targets>,
    #[serde(default)]
    incomplete: bool,
}

impl Report {
    fn is_marker(&self) -> bool {
        self.rows.is_none() && !self.incomplete
    }

    fn has_evidence(&self) -> bool {
        self.rows
            .as_ref()
            .is_some_and(|targets| targets.counts.has_evidence())
    }

    fn worker_sample(
        mut self,
        target: &Target,
        submission: Option<&Submission>,
        previous: Option<&Observation>,
        completing: bool,
    ) -> Option<Observation> {
        let at = self.observed_at;
        // A worker result dates its evidence, not the submission.
        let submitted_at = submission
            .map_or(0, |marker| marker.at)
            .max(previous.map_or(0, |old| old.submitted_at));
        if self.superseded(submission, previous, completing) {
            if let Some(old) = previous.filter(|o| {
                o.run_id == self.run_id
                    && o.history_revision() == self.revision
                    && at >= submitted_at
                    && !self.blocked_by_submission(submission, completing)
            }) {
                // A delayed success can advance the verified floor behind newer activity.
                let mut updated = old.clone();
                let targets = self.rows.as_ref()?;
                let mut missing = Vec::new();
                for success in targets.rows.iter().filter(|r| r.state == "succeeded") {
                    if let Some(row) = updated
                        .rows
                        .iter_mut()
                        .filter(|_| old.revision == self.revision)
                        .chain(&mut updated.history)
                        .find(|r| r.same_target(success))
                    {
                        row.remember_success(at, old);
                    } else if old.evicted_at.is_some_and(|floor| at < floor) {
                        continue;
                    } else if missing.len() < MAX_ROWS {
                        let mut row = success.clone();
                        row.confirmed_at = Some(at);
                        missing.push(row);
                    } else {
                        updated.evicted_at = updated.evicted_at.max(Some(at));
                    }
                }
                updated.history.extend(missing);
                bound_history(
                    &mut updated.history,
                    &mut updated.evicted_at,
                    &mut updated.unresolved,
                );
                return (updated != *old).then_some(updated);
            }
            let old = previous.filter(|old| {
                !old.incomplete
                    && old
                        .evidence()
                        .is_some_and(|e| self.observed_at == e.at && self.revision != e.revision)
            })?;
            return Some(Observation {
                incomplete: true,
                ..old.clone()
            });
        }
        let mut rows = self.rows.take().unwrap_or_default();
        for row in &mut rows.rows {
            row.confirmed_at = None;
        }
        let mut result = sample(self, target, rows, at, submitted_at, previous);
        result.next_job = job_cursor(previous, submission, &result.run_id, &result.revision);
        if let Some(old) =
            previous.filter(|old| old.run_id == result.run_id && old.revision == result.revision)
        {
            result.checked_at = result.checked_at.max(old.checked_at);
        }
        Some(result)
    }

    fn predates_marker(&self, submitted_at: u64) -> bool {
        self.observed_at < submitted_at
    }

    fn superseded(
        &self,
        submission: Option<&Submission>,
        previous: Option<&Observation>,
        completing: bool,
    ) -> bool {
        self.blocked_by_submission(submission, completing)
            || previous.is_some_and(|old| self.superseded_by(old, completing))
    }

    fn blocked_by_submission(&self, submission: Option<&Submission>, completing: bool) -> bool {
        submission.is_some_and(|s| {
            self.predates_marker(s.at)
                || (self.observed_at == s.at
                    && self.revision != s.revision
                    && !self.is_marker()
                    && !completing)
        })
    }

    fn superseded_by(&self, old: &Observation, completing: bool) -> bool {
        if self.predates_marker(old.submitted_at) {
            return true;
        }
        let Some(evidence) = old.evidence() else {
            return false;
        };
        // A marker requests a fresh inspection; it cannot overwrite results itself.
        if self.is_marker() {
            return self.revision != evidence.revision && self.observed_at < evidence.at;
        }
        // A different target's timestamp cannot settle a failure on this revision.
        if self.run_id == old.run_id
            && evidence.revision == self.revision
            && self.rows.as_ref().is_some_and(|targets| {
                targets.rows.iter().any(|row| {
                    let Some(next) = row.result(self.observed_at) else {
                        return false;
                    };
                    let prior = old.target_result(row);
                    if prior.is_none() && old.evicted_at.is_some_and(|floor| next.at < floor) {
                        return false;
                    }
                    Some(next) > prior && (next.failed || prior.is_some_and(|p| p.failed))
                })
            })
        {
            return false;
        }
        if self.observed_at == evidence.at {
            // Only completion settles a tie between reports for different revisions.
            return if self.revision != evidence.revision {
                !completing
            } else {
                evidence.failed || !self.has_evidence()
            };
        }
        self.observed_at < evidence.at
    }

    fn accept_marker<'a>(
        &self,
        queue: &'a mut Queue,
        entry: &QueueEntry,
        completing: bool,
        discarded_poll: Option<PollAttempt>,
    ) -> Option<&'a QueueEntry> {
        let marker = Submission {
            run_id: self.run_id.clone(),
            revision: self.revision.clone(),
            at: self.observed_at,
            discarded_poll: discarded_poll.or_else(|| {
                entry
                    .obs_submission
                    .as_ref()
                    .filter(|s| s.revision == self.revision && s.run_id == self.run_id)
                    .and_then(|s| s.discarded_poll)
            }),
        };
        if !completing && entry.obs_submission.as_ref() == Some(&marker) {
            return None;
        }
        let current = queue.obs_entry_mut(entry)?;
        current.obs_submission = Some(marker);
        if let Some(old) = &mut current.obs_build {
            old.incomplete |=
                completing || self.revision != old.revision || self.observed_at > old.observed_at;
        }
        Some(current)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub repository: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flavor: String,
    pub state: String,
    #[serde(default)]
    pub revision_bound: bool,
    #[serde(default)]
    pub daemon_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_observed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_verified: Option<TargetResult>,
}

// Time orders verified results; failure wins a tie.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
struct TargetResult {
    at: u64,
    failed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Evidence {
    at: u64,
    failed: bool,
    #[serde(default)]
    revision: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub run_id: String,
    pub instance: String,
    pub project: String,
    pub package: String,
    pub revision: String,
    pub observed_at: u64,
    pub rows: Vec<Row>,
    pub omitted: usize,
    pub incomplete: bool,
    pub url: Option<String>,
    pub counts: Counts,
    checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_poll: Option<PollAttempt>,
    #[serde(default, alias = "failed_at", skip_serializing_if = "Option::is_none")]
    evidence_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evicted_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Unresolved::is_empty")]
    unresolved: Unresolved,
    submitted_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_evidence: Option<Evidence>,
    // Verified targets absent from the display, scoped to the evidence revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<Row>,
    #[serde(default)]
    next_job: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub pending: usize,
    pub running: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub unknown: usize,
}

impl Observation {
    fn target_result(&self, row: &Row) -> Option<TargetResult> {
        self.rows
            .iter()
            .filter(|_| self.revision == self.history_revision())
            .chain(&self.history)
            .find(|r| r.same_target(row))
            .and_then(|r| r.result(r.at(self)))
            .or_else(|| {
                self.unresolved
                    .targets
                    .iter()
                    .find(|target| target.matches(row))
                    .map(|UnresolvedTarget(_, _, at, _)| TargetResult {
                        at: *at,
                        failed: true,
                    })
            })
    }

    fn history_revision(&self) -> &str {
        self.prior_evidence
            .as_ref()
            .map_or(&self.revision, |e| &e.revision)
    }

    fn evidence(&self) -> Option<Evidence> {
        // Counts include omitted targets and unresolved failures.
        if self.counts.has_evidence() {
            Some(Evidence {
                at: self.evidence_at.unwrap_or(self.observed_at),
                failed: self.counts.failed > 0,
                revision: self.revision.clone(),
            })
        } else {
            self.prior_evidence.clone()
        }
    }

    pub(crate) fn matches_spawn(&self, spawn: &SpawnRecord) -> bool {
        self.run_id == spawn.run_id
            && spawn.build_target.as_ref().is_some_and(|t| {
                self.instance == t.instance
                    && self.project == t.project
                    && self.package == t.package
            })
    }

    pub(crate) fn for_entry(entry: &QueueEntry) -> Option<&Self> {
        entry.obs_build.as_ref().filter(|b| {
            entry
                .spawn_record
                .as_ref()
                .is_none_or(|s| b.matches_spawn(s))
        })
    }

    pub(crate) fn public_link_allowed(spawn: Option<&SpawnRecord>) -> bool {
        spawn.is_some_and(|s| s.build_target.as_ref().is_some_and(Target::public))
    }

    pub fn package_url(&self) -> Option<&str> {
        self.url
            .as_deref()
            .filter(|url| *url == public_url(&self.project, &self.package))
    }

    pub fn stale(&self, now: u64) -> bool {
        self.incomplete
            || self.observed_at > now
            || now.saturating_sub(self.observed_at) > 5 * PERIOD
    }
}

fn public_url(project: &str, package: &str) -> String {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    format!(
        "https://build.opensuse.org/package/show/{}/{}",
        utf8_percent_encode(project, NON_ALPHANUMERIC),
        utf8_percent_encode(package, NON_ALPHANUMERIC)
    )
}

fn valid_identity(run: &str, instance: &str, project: &str, package: &str, revision: &str) -> bool {
    [run, instance, project, package]
        .iter()
        .all(|s| valid_label(s))
        && crate::obs_gateway::is_srcmd5_digest(revision)
}

impl Row {
    fn failed(&self) -> bool {
        self.revision_bound && crate::hygiene::is_failure_code(&self.state)
    }

    fn key(&self) -> (String, String, String) {
        (
            self.repository.clone(),
            self.arch.clone(),
            self.flavor.clone(),
        )
    }

    fn same_target(&self, other: &Self) -> bool {
        self.repository == other.repository
            && self.arch == other.arch
            && self.flavor == other.flavor
    }

    fn at(&self, observation: &Observation) -> u64 {
        self.confirmed_at
            .or(self.stale_observed_at)
            .unwrap_or(observation.observed_at)
    }

    fn result(&self, at: u64) -> Option<TargetResult> {
        if self.revision_bound {
            Some(TargetResult {
                at,
                failed: self.failed(),
            })
        } else {
            self.last_verified
        }
    }

    fn verified_copy(&self, observed_at: u64) -> Option<Self> {
        let result = self.result(
            self.confirmed_at
                .or(self.stale_observed_at)
                .unwrap_or(observed_at),
        )?;
        Some(Self {
            repository: self.repository.clone(),
            arch: self.arch.clone(),
            flavor: self.flavor.clone(),
            state: if result.failed {
                self.state.clone()
            } else {
                "succeeded".into()
            },
            daemon_verified: self.revision_bound && self.daemon_verified,
            confirmed_at: Some(result.at),
            revision_bound: true,
            stale_observed_at: None,
            last_verified: None,
        })
    }

    fn remember_success(&mut self, at: u64, old: &Observation) {
        let prior = self.result(self.at(old));
        let next = Some(TargetResult { at, failed: false });
        if next > prior && !self.failed() {
            if self.revision_bound {
                self.confirmed_at = Some(at);
                self.daemon_verified = false;
            } else {
                self.last_verified = next;
            }
        }
    }

    fn reconcile(&mut self, last: &Row, old: &Observation, now: u64) {
        let at = last.at(old);
        let prior = last.result(at);
        let new_at = self.confirmed_at.unwrap_or(now);
        if let Some(next) = self.result(new_at) {
            if !next.failed
                && matches!(last.state.as_str(), "scheduled" | "building")
                && at > new_at
            {
                let mut active = last.clone();
                active.confirmed_at = Some(at);
                active.remember_success(new_at, old);
                *self = active;
                return;
            }
            if Some(next) >= prior {
                return;
            }
        } else if self.state != "unknown" && !prior.is_some_and(|p| p.failed || p.at > new_at) {
            self.last_verified = prior;
            return;
        }
        let stale = !self.revision_bound;
        *self = last.clone();
        self.confirmed_at = Some(at);
        if stale {
            self.stale_observed_at = Some(at);
        }
    }

    fn counted_state(&self) -> &str {
        if (self.stale_observed_at.is_some() && !self.failed())
            || (!self.revision_bound && crate::hygiene::is_failure_code(&self.state))
        {
            "unknown"
        } else {
            &self.state
        }
    }

    fn normalize_binding(&mut self) -> bool {
        self.daemon_verified &= self.revision_bound;
        if self.state == "succeeded" || crate::hygiene::is_failure_code(&self.state) {
            if !self.revision_bound {
                if matches!(self.state.as_str(), "succeeded" | "failed") {
                    self.state = "unknown".into();
                }
                return true;
            }
        } else if self.revision_bound {
            self.revision_bound = false;
            self.daemon_verified = false;
            return true;
        }
        false
    }

    fn valid(&self) -> bool {
        self.flavor.len() <= 128
            && [&self.repository, &self.arch, &self.state]
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 128)
    }
}

impl Counts {
    fn bucket(&mut self, state: &str) -> &mut usize {
        match state {
            "scheduled" => &mut self.pending,
            "building" => &mut self.running,
            "succeeded" => &mut self.succeeded,
            code if crate::hygiene::is_failure_code(code) => &mut self.failed,
            _ => &mut self.unknown,
        }
    }

    fn has_evidence(&self) -> bool {
        self.failed > 0 || self.succeeded > 0 || self.running > 0 || self.pending > 0
    }

    fn covers(&self, retained: &Self, total: usize) -> bool {
        self.failed >= retained.failed
            && self.succeeded >= retained.succeeded
            && self.pending >= retained.pending
            && self.running >= retained.running
            && self.unknown >= retained.unknown
            && [
                self.failed,
                self.succeeded,
                self.pending,
                self.running,
                self.unknown,
            ]
            .into_iter()
            .try_fold(0usize, usize::checked_add)
                == Some(total)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct Unresolved {
    targets: Vec<UnresolvedTarget>,
    // Beyond the identity budget only a change of evidence revision can clear uncertainty.
    saturated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct UnresolvedTarget(String, String, u64, #[serde(default)] String);

impl UnresolvedTarget {
    fn matches(&self, row: &Row) -> bool {
        self.0 == row.repository && self.1 == row.arch && self.3 == row.flavor
    }
}

impl Unresolved {
    fn is_empty(&self) -> bool {
        self.targets.is_empty() && !self.saturated
    }

    fn remember(&mut self, row: &Row) {
        let at = row.confirmed_at.unwrap_or_default();
        if let Some(UnresolvedTarget(_, _, prior, _)) =
            self.targets.iter_mut().find(|target| target.matches(row))
        {
            *prior = (*prior).max(at);
        } else if self.targets.len() < 2 * MAX_ROWS {
            self.targets.push(UnresolvedTarget(
                row.repository.clone(),
                row.arch.clone(),
                at,
                row.flavor.clone(),
            ));
        } else {
            self.saturated = true;
        }
    }

    fn reconcile(&mut self, rows: &mut [Row], now: u64, counts: &mut Counts) -> usize {
        let mut missing = usize::from(self.saturated);
        self.targets.retain(|target| {
            let at = &target.2;
            let Some(row) = rows.iter_mut().find(|r| target.matches(r)) else {
                missing += 1;
                return true;
            };
            if row.revision_bound
                && row.stale_observed_at.is_none()
                && (row.confirmed_at.unwrap_or(now) > *at
                    || (row.failed() && row.confirmed_at.unwrap_or(now) == *at))
            {
                return false;
            }
            *counts.bucket(row.counted_state()) -= 1;
            counts.unknown += 1;
            row.state = "unknown".into();
            row.revision_bound = false;
            row.daemon_verified = false;
            true
        });
        missing
    }
}

fn bound_history(rows: &mut Vec<Row>, evicted_at: &mut Option<u64>, unresolved: &mut Unresolved) {
    if rows.len() > MAX_ROWS {
        rows.sort_by_key(|r| (!r.failed(), std::cmp::Reverse(r.confirmed_at)));
        // Once an identity is evicted, older untracked reports cannot prove freshness.
        *evicted_at =
            (*evicted_at).max(rows[MAX_ROWS..].iter().filter_map(|r| r.confirmed_at).max());
        for row in rows[MAX_ROWS..].iter().filter(|r| r.failed()) {
            unresolved.remember(row);
        }
        rows.truncate(MAX_ROWS);
    }
}

fn retain_overflow(
    rows: &mut Vec<Row>,
    observed_at: u64,
    history: &mut Vec<Row>,
    evicted_at: &mut Option<u64>,
    unresolved: &mut Unresolved,
) {
    for row in rows
        .iter()
        .skip(MAX_ROWS)
        .filter_map(|r| r.verified_copy(observed_at))
    {
        history.push(row);
        if history.len() >= 2 * MAX_ROWS {
            bound_history(history, evicted_at, unresolved);
        }
    }
    bound_history(history, evicted_at, unresolved);
    rows.truncate(MAX_ROWS);
}

pub(crate) fn stored<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Observation>, D::Error> {
    let Some(mut b) = Option::<Observation>::deserialize(d)? else {
        return Ok(None);
    };
    if !valid_identity(&b.run_id, &b.instance, &b.project, &b.package, &b.revision) {
        return Ok(None);
    }
    if let Some(prior) = &mut b.prior_evidence {
        // Older snapshots only carried evidence within one revision.
        if prior.revision.is_empty() {
            prior.revision.clone_from(&b.revision);
        }
    }
    if b.package_url().is_none() {
        b.url = None;
    }
    b.history.retain(|r| {
        r.valid()
            && r.revision_bound
            && r.confirmed_at.is_some()
            && (r.state == "succeeded" || r.failed())
    });
    if b.unresolved.targets.len() > 2 * MAX_ROWS {
        b.unresolved.targets.truncate(2 * MAX_ROWS);
        b.unresolved.saturated = true;
    }
    b.unresolved
        .targets
        .retain(|UnresolvedTarget(repo, arch, _, flavor)| {
            let valid = !repo.is_empty()
                && repo.len() <= 128
                && !arch.is_empty()
                && arch.len() <= 128
                && flavor.len() <= 128;
            b.unresolved.saturated |= !valid;
            valid
        });
    let n = b.rows.len();
    b.rows.retain(Row::valid);
    b.incomplete |= b.rows.len() != n || b.counts == Counts::default();
    for row in &mut b.rows {
        b.incomplete |= row.normalize_binding();
    }
    retain_overflow(
        &mut b.rows,
        b.observed_at,
        &mut b.history,
        &mut b.evicted_at,
        &mut b.unresolved,
    );
    let total = n.checked_add(b.omitted).unwrap_or_else(|| {
        b.incomplete = true;
        n
    });
    b.omitted = total - b.rows.len();
    let mut retained = Counts::default();
    for row in &b.rows {
        // A missing confirmation cannot clear a verified failure.
        *retained.bucket(row.counted_state()) += 1;
    }
    if !b.counts.covers(&retained, total) {
        b.incomplete = true;
        retained.unknown += b.omitted;
        b.counts = retained;
    }
    Ok(Some(b))
}

/// The expanded srcmd5 a linked package's jobs must match,
/// through geectl's expanded listing at `revision`: the
/// listing must bind to that exact unexpanded revision
/// (`link_lsrcmd5`, compared case-insensitively like every
/// other digest leg), a link identity it carries
/// (`link_xsrcmd5`) must name the same expanded revision,
/// and its expanded `srcmd5` must be a digest. Anything
/// else proves nothing and answers `None`.
fn expanded_md5(client: &SshObsClient, target: &Target, revision: &str) -> Option<String> {
    let rev = RevisionSpec::parse(revision).ok()?;
    let listing =
        guarded_geectl(|| client.list_files_expanded(&target.project, &target.package, Some(&rev)))
            .ok()?;
    let settled = service_settled(&listing);
    let md5 = listing.srcmd5?;
    (listing.link_error.is_none()
        && settled
        && listing
            .link_lsrcmd5
            .as_deref()
            .is_some_and(|binding| binding.eq_ignore_ascii_case(revision))
        && listing
            .link_xsrcmd5
            .as_deref()
            .is_none_or(|identity| identity.eq_ignore_ascii_case(&md5))
        && crate::obs_gateway::is_srcmd5_digest(&md5))
    .then_some(md5)
}

struct Inspection<'a> {
    clock: &'a dyn Fn() -> u64,
    next_job: usize,
    incomplete: bool,
}

impl<'a> Inspection<'a> {
    fn new(clock: &'a dyn Fn() -> u64, next_job: usize) -> Self {
        Self {
            clock,
            next_job,
            incomplete: false,
        }
    }
}

fn inspect(
    base: &str,
    client: &SshObsClient,
    target: &Target,
    revision: &str,
    inspection: &mut Inspection<'_>,
) -> Option<Vec<Row>> {
    if server(base) != target.server {
        return None;
    }
    let head =
        || guarded_geectl(|| client.list_files(&target.project, &target.package, None, false)).ok();
    let source = head()?;
    if !source
        .srcmd5
        .as_deref()
        .is_some_and(|head| head.eq_ignore_ascii_case(revision))
    {
        return None;
    }
    let linked = source.link_present
        || source.linkinfo.is_some()
        || source.link_error.is_some()
        || source.entries.iter().any(|e| e.name == "_link");
    let expanded = if linked {
        expanded_md5(client, target, revision)
    } else {
        Some(revision.to_owned())
    };
    let matrix = guarded_geectl(|| {
        client.results(
            &target.project,
            &ResultsQuery {
                package: Some(target.package.clone()),
                multibuild: true,
                ..Default::default()
            },
        )
    })
    .ok()?;
    // Rotate over jobs, not architectures: one cell can exhaust the read budget.
    let mut jobs = Vec::new();
    for cell in &matrix.results {
        let before = jobs.len();
        if cell.project == target.project && !cell.dirty {
            for status in &cell.statuses {
                let Some(flavor) = flavor_suffix(&status.package, &target.package) else {
                    continue;
                };
                let flavor = flavor.strip_prefix(':').unwrap_or(flavor);
                jobs.push((cell, Some(status), flavor));
            }
        }
        if jobs.len() == before {
            jobs.push((cell, None, ""));
        }
    }
    // Resume after the last attempted job, including failed reads and skipping ineligible cells.
    let len = jobs.len();
    let start = inspection.next_job % len.max(1);
    jobs.rotate_left(start);
    let mut resume = 0;
    // A stable source head does not bind the scheduler's cached matrix to it.
    let mut remaining = MAX_JOB_READS;
    let rows = jobs
        .into_iter()
        .enumerate()
        .filter_map(|(index, (cell, status, flavor))| {
            if cell.project != target.project {
                inspection.incomplete = true;
                return None;
            }
            let mut requested_at = None;
            let confirmed = status.and_then(|status| {
                match status.code.as_str() {
                    "scheduled" | "building" => {}
                    code if expanded.is_some()
                        && (code == "succeeded" || crate::hygiene::is_failure_code(code)) => {}
                    _ => return None,
                }
                remaining = remaining.checked_sub(1)?;
                if remaining == 0 {
                    resume = (start + index + 1) % len;
                }
                // A delayed response may predate a worker report received in flight.
                requested_at = Some((inspection.clock)());
                // _jobstatus can be empty until the scheduler assigns a worker.
                if status.code == "scheduled" {
                    let code = guarded_geectl(|| {
                        client.build_status(
                            &target.project,
                            &status.package,
                            &cell.repository,
                            &cell.arch,
                        )
                    })
                    .ok()??;
                    return (code == status.code).then_some(code);
                }
                if status.code == "building" {
                    let job = guarded_geectl(|| {
                        client.job_status(
                            &target.project,
                            &status.package,
                            &cell.repository,
                            &cell.arch,
                        )
                    })
                    .ok()??;
                    return (job.code == status.code
                        && job.result.is_none()
                        && job.endtime.is_none()
                        && job.arch.as_ref().is_none_or(|a| a == &cell.arch))
                    .then(|| status.code.clone());
                }
                let build_source = expanded.as_deref()?;
                let jobs = guarded_geectl(|| {
                    client.job_history(
                        &target.project,
                        &cell.repository,
                        &cell.arch,
                        Some(&status.package),
                        Some(1),
                        None,
                    )
                })
                .ok()?;
                let [job] = jobs.as_slice() else { return None };
                (job.package == status.package
                    && job.code == status.code
                    && job
                        .srcmd5
                        .as_deref()
                        .is_some_and(|srcmd5| srcmd5.eq_ignore_ascii_case(build_source))
                    && job
                        .repository
                        .as_ref()
                        .is_none_or(|r| r == &cell.repository)
                    && job.arch.as_ref().is_none_or(|a| a == &cell.arch))
                .then(|| status.code.clone())
            });
            let revision_bound = confirmed
                .as_deref()
                .is_some_and(|code| code == "succeeded" || crate::hygiene::is_failure_code(code));
            let state = confirmed.unwrap_or_else(|| match status.map(|s| s.code.as_str()) {
                Some(code @ ("broken" | "unresolvable")) => code.into(),
                _ => "unknown".into(),
            });
            let row = Row {
                repository: cell.repository.clone(),
                arch: cell.arch.clone(),
                flavor: flavor.into(),
                revision_bound,
                daemon_verified: revision_bound,
                state,
                stale_observed_at: None,
                confirmed_at: requested_at,
                last_verified: None,
            };
            Some(row)
        })
        .collect();
    if !head()?
        .srcmd5
        .as_deref()
        .is_some_and(|head| head.eq_ignore_ascii_case(revision))
    {
        return None;
    }
    inspection.next_job = resume;
    Some(rows)
}

fn read_report(spawn: &SpawnRecord, target: &Target, now: u64) -> Option<Report> {
    let text = read_workdir_file(
        Path::new(&spawn.workdir),
        "obs-build.json",
        "OBS build report",
    )
    .ok()?;
    let mut report: Report = serde_json::from_str(&text).ok()?;
    if let Some(targets) = &mut report.rows {
        for row in &mut targets.rows {
            row.daemon_verified = false;
        }
    }
    (report.run_id == spawn.run_id
        && report.instance == target.instance
        && report.project == target.project
        && report.package == target.package
        && valid_identity(
            &report.run_id,
            &report.instance,
            &report.project,
            &report.package,
            &report.revision,
        )
        && (spawn.started_at.parse::<u64>().ok()?..=now).contains(&report.observed_at))
    .then_some(report)
}

// Ordering and publication must use the same per-target evidence.
#[derive(Default, Deserialize)]
#[serde(from = "Vec<Row>")]
struct Targets {
    rows: Vec<Row>,
    seen: HashMap<(String, String, String), usize>,
    counts: Counts,
    incomplete: bool,
}

impl From<Vec<Row>> for Targets {
    fn from(rows: Vec<Row>) -> Self {
        let mut counts = Counts::default();
        let mut seen = HashMap::new();
        let mut incomplete = false;
        let mut unique: Vec<Row> = Vec::new();
        for mut row in rows {
            row.stale_observed_at = None;
            row.last_verified = None;
            if row.state.is_empty() || row.state.len() > 128 {
                row.state = "unknown".into();
            }
            incomplete |= row.normalize_binding();
            let index = *seen.entry(row.key()).or_insert(unique.len());
            if let Some(first) = unique.get_mut(index) {
                incomplete = true;
                // A verified failure wins; other disagreements cannot establish success.
                if row.failed() {
                    *first = row;
                } else if !first.failed() && first.state != row.state {
                    first.state = "unknown".into();
                    first.revision_bound = false;
                    first.daemon_verified = false;
                }
            } else {
                unique.push(row);
            }
        }
        unique.retain(|row| {
            if !row.valid() {
                incomplete = true;
                counts.unknown += 1;
                return false;
            }
            incomplete |= row.state == "unknown";
            *counts.bucket(row.counted_state()) += 1;
            true
        });
        Self {
            rows: unique,
            seen,
            counts,
            incomplete,
        }
    }
}

fn sample(
    report: Report,
    target: &Target,
    targets: Targets,
    now: u64,
    submitted_at: u64,
    previous: Option<&Observation>,
) -> Observation {
    let Targets {
        mut rows,
        seen,
        mut counts,
        mut incomplete,
    } = targets;
    incomplete |= report.incomplete || seen.is_empty();
    let mut total = seen.len();
    let previous = previous.filter(|old| old.run_id == report.run_id);
    let same = previous.filter(|old| old.revision == report.revision);
    // Ordering spans the entire revision, including targets outside the display.
    let evidence_at = rows
        .iter()
        .filter(|r| r.revision_bound || matches!(r.state.as_str(), "scheduled" | "building"))
        .map(|r| r.confirmed_at.unwrap_or(now))
        .max()
        .max(
            previous
                .and_then(Observation::evidence)
                .filter(|e| e.revision == report.revision)
                .map(|e| e.at),
        );
    let mut evicted_at = None;
    let mut unresolved = Unresolved::default();
    let mut history = Vec::new();
    if let Some(old) = previous {
        if same.is_some() && seen.is_empty() {
            return Observation {
                incomplete: true,
                checked_at: now,
                submitted_at,
                ..old.clone()
            };
        }
        let returning = old.history_revision() == report.revision;
        if returning || !counts.has_evidence() {
            evicted_at = old.evicted_at;
            unresolved.clone_from(&old.unresolved);
        }
        if let Some(floor) = evicted_at.filter(|_| returning) {
            for row in &mut rows {
                if row.revision_bound
                    && row.confirmed_at.unwrap_or(now) < floor
                    && old.target_result(row).is_none()
                {
                    *counts.bucket(&row.state) -= 1;
                    counts.unknown += 1;
                    row.state = "unknown".into();
                    row.revision_bound = false;
                    row.daemon_verified = false;
                    incomplete = true;
                }
            }
        }
        if !returning && !counts.has_evidence() {
            history.clone_from(&old.history);
            if old.revision == old.history_revision() {
                history.extend(
                    old.rows
                        .iter()
                        .filter_map(|row| row.verified_copy(old.observed_at)),
                );
            }
        }
        let visible = old
            .rows
            .iter()
            .filter(|_| same.is_some())
            .map(|r| (r, false));
        let hidden = old.history.iter().filter(|_| returning).map(|r| (r, true));
        for (last, hidden) in visible.chain(hidden) {
            let at = last.at(old);
            let incoming = rows.iter_mut().find(|r| r.same_target(last));
            if let Some(row) = incoming {
                *counts.bucket(row.counted_state()) -= 1;
                row.reconcile(last, old, now);
                incomplete |= row.stale_observed_at.is_some();
                *counts.bucket(row.counted_state()) += 1;
            } else if hidden && !last.failed() {
                history.push(last.clone());
            } else if !seen.contains_key(&last.key()) {
                let mut carried = last.clone();
                incomplete = true;
                total += 1;
                if at <= now {
                    carried.stale_observed_at = Some(at);
                }
                carried.confirmed_at = Some(at);
                *counts.bucket(carried.counted_state()) += 1;
                rows.push(carried);
            }
        }
        if returning && !unresolved.is_empty() {
            let missing = unresolved.reconcile(&mut rows, now, &mut counts);
            incomplete |= !unresolved.is_empty();
            total += missing;
            counts.unknown += missing;
        }
    }
    if let Some(old) = same {
        // Omitted and visible targets can overlap, so totals form a floor.
        let floor = old.rows.len().saturating_add(old.omitted);
        if total < floor {
            incomplete = true;
            counts.unknown += floor - total;
            total = floor;
        }
    }
    if rows.len() > MAX_ROWS {
        rows.sort_by_key(|r| (!r.failed(), !r.revision_bound && r.last_verified.is_none()));
    }
    retain_overflow(
        &mut rows,
        now,
        &mut history,
        &mut evicted_at,
        &mut unresolved,
    );
    let url = target
        .public()
        .then(|| public_url(&report.project, &report.package));
    Observation {
        run_id: report.run_id,
        instance: report.instance,
        project: report.project,
        package: report.package,
        observed_at: now,
        checked_at: now,
        last_poll: same.and_then(|old| old.last_poll),
        evidence_at,
        evicted_at,
        unresolved,
        history,
        submitted_at,
        prior_evidence: previous
            .filter(|_| !counts.has_evidence())
            .and_then(Observation::evidence),
        revision: report.revision,
        next_job: same.map_or(0, |old| old.next_job),
        counts,
        incomplete,
        url,
        omitted: total - rows.len(),
        rows,
    }
}

pub(crate) fn active(e: &QueueEntry) -> bool {
    matches!(e.status.as_str(), "pending" | "in_progress")
        && e.spawn_record
            .as_ref()
            .is_some_and(|s| s.build_target.is_some())
}

// A worker can finish between the daemon poll and completion collection.
pub(crate) fn finish(
    queue: &mut Queue,
    entry: &QueueEntry,
    now: u64,
    dry_run: &crate::dry_run::DryRun,
) {
    let Some(spawn) = &entry.spawn_record else {
        return;
    };
    let Some(target) = &spawn.build_target else {
        return;
    };
    let old = entry.obs_build.as_ref();
    let submission = entry.obs_submission.as_ref();
    if let Some(report) = read_report(spawn, target, now) {
        if report.is_marker() {
            if !report.superseded(submission, old, true) {
                report.accept_marker(queue, entry, true, None);
            }
        } else if let Some(sample) = report.worker_sample(target, submission, old, true) {
            queue.publish_obs_build(entry, sample, dry_run);
        }
    } else if let Some(old) = old {
        queue.publish_obs_build(
            entry,
            Observation {
                incomplete: true,
                ..old.clone()
            },
            dry_run,
        );
    }
}

pub(crate) fn poll(queue: &Mutex<Queue>, down: &DownSet, dry_run: &crate::dry_run::DryRun) -> bool {
    let http = geectl::http::UreqClient::new(geectl::http::Timeout {
        connect: Duration::from_secs(2),
        read: Duration::from_secs(3),
        total: Duration::from_secs(5),
    })
    .ok();
    let scan = enumerate_instances().ok();
    refresh_with_clock(
        queue,
        crate::queue::now_unix,
        down,
        |_, target, revision, next_job| {
            let instance = scan
                .as_ref()?
                .instances
                .iter()
                .find(|i| i.alias == target.instance && server(&i.url) == target.server)?;
            let http = http.as_ref()?;
            let client = instance_clients(http, instance).obs?;
            inspect(&instance.url, &client, target, revision, next_job)
        },
        dry_run,
    )
}

fn refresh_with_clock(
    queue: &Mutex<Queue>,
    clock: impl Fn() -> u64,
    down: &DownSet,
    mut inspect: impl FnMut(&QueueEntry, &Target, &str, &mut Inspection<'_>) -> Option<Vec<Row>>,
    dry_run: &crate::dry_run::DryRun,
) -> bool {
    let mut active: Vec<_> = lock_queue(queue)
        .entries()
        .iter()
        .filter(|e| active(e))
        .cloned()
        .collect();
    let mut updates = Vec::new();
    let mut marker_changed = false;
    active.sort_by_key(|e| e.obs_build.as_ref().map_or(0, |o| o.checked_at));
    let mut polled = HashSet::new();
    for mut entry in active {
        let spawn = entry.spawn_record.as_ref().unwrap();
        let target = spawn.build_target.as_ref().unwrap();
        let previous = entry.obs_build.as_ref();
        let now = clock();
        let Some(report) = read_report(spawn, target, now) else {
            if let Some(old) = previous.filter(|o| !o.incomplete) {
                let stale = Observation {
                    incomplete: true,
                    ..old.clone()
                };
                updates.push((entry, stale));
            }
            continue;
        };
        let submission = entry.obs_submission.as_ref();
        let observation = if !report.is_marker() {
            report.worker_sample(target, submission, previous, false)
        } else {
            if report.superseded(submission, previous, false) {
                continue;
            }
            let last = previous
                .filter(|o| o.run_id == report.run_id && report.revision == o.revision)
                .and_then(|o| o.last_poll);
            let discarded = submission
                .filter(|s| s.run_id == report.run_id && report.revision == s.revision)
                .and_then(|s| s.discarded_poll);
            let cooling = discarded
                .into_iter()
                .chain(last)
                .max_by_key(|p| p.checked_at)
                .is_some_and(|p| {
                    now.saturating_sub(p.checked_at)
                        < if p.incomplete { 4 * PERIOD } else { PERIOD }
                });
            if let Some(updated) = report.accept_marker(&mut lock_queue(queue), &entry, false, None)
            {
                entry.obs_submission.clone_from(&updated.obs_submission);
                entry.obs_build.clone_from(&updated.obs_build);
                marker_changed = true;
            }
            let previous = entry.obs_build.as_ref();
            if entry.lock.as_ref().and_then(|l| l.step.as_deref()) != Some("build")
                || down.matching(ForgeKind::Obs, &target.instance).is_some()
                || cooling
                || polled.len() >= MAX_POLLS
                || !polled.insert((
                    target.server.clone(),
                    target.project.clone(),
                    target.package.clone(),
                    report.revision.clone(),
                ))
            {
                continue;
            }
            let next_job = job_cursor(
                previous,
                entry.obs_submission.as_ref(),
                &report.run_id,
                &report.revision,
            );
            let mut inspection = Inspection::new(&clock, next_job);
            let rows =
                inspect(&entry, target, &report.revision, &mut inspection).unwrap_or_default();
            let now = clock();
            let Some(latest) = read_report(spawn, target, now) else {
                let submitted_at = report.observed_at;
                let mut stale = sample(
                    report,
                    target,
                    Targets::default(),
                    now,
                    submitted_at,
                    previous,
                );
                stale.next_job = inspection.next_job;
                stale.last_poll = Some(PollAttempt {
                    checked_at: now,
                    incomplete: true,
                    next_job: Some(inspection.next_job),
                });
                updates.push((entry, stale));
                continue;
            };
            let current = !latest.predates_marker(report.observed_at);
            let same_revision = latest.revision == report.revision;
            let submission = entry.obs_submission.as_ref();
            if current
                && latest.is_marker()
                && (!same_revision || latest.observed_at != report.observed_at)
            {
                if !latest.superseded(submission, previous, false) {
                    // The marker invalidates the rows, not the cost of the same-revision read.
                    let discarded = same_revision.then(|| PollAttempt {
                        checked_at: now,
                        incomplete: inspection.incomplete
                            || rows.is_empty()
                            || Targets::from(rows).incomplete,
                        next_job: Some(inspection.next_job),
                    });
                    marker_changed |= latest
                        .accept_marker(&mut lock_queue(queue), &entry, false, discarded)
                        .is_some();
                }
                continue;
            }
            let submitted_at = report.observed_at;
            let mut targets = Targets::from(rows);
            targets.incomplete |= inspection.incomplete;
            let observed_at = targets
                .rows
                .iter()
                .filter(|r| r.state != "unknown")
                .filter_map(|r| r.confirmed_at)
                .min()
                .unwrap_or(now);
            let incomplete = targets.incomplete || targets.rows.is_empty();
            let mut inspected =
                sample(report, target, targets, observed_at, submitted_at, previous);
            inspected.checked_at = now;
            inspected.last_poll = Some(PollAttempt {
                checked_at: now,
                incomplete,
                next_job: Some(inspection.next_job),
            });
            inspected.next_job = inspection.next_job;
            if latest.is_marker() {
                Some(inspected)
            } else {
                // Order as if the inspection had already published, without changing the guard.
                latest
                    .worker_sample(target, submission, Some(&inspected), false)
                    .or(Some(inspected))
            }
        };
        if let Some(observation) = observation.filter(|o| entry.obs_build.as_ref() != Some(o)) {
            updates.push((entry, observation));
        }
    }
    let changed = marker_changed || !updates.is_empty();
    let mut queue = lock_queue(queue);
    for (entry, sample) in updates {
        queue.publish_obs_build(&entry, sample, dry_run);
    }
    changed
}

#[cfg(test)]
mod tests;
