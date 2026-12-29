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
        spawn.is_none_or(|s| s.build_target.as_ref().is_some_and(Target::public))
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
    let listing = client
        .list_files_expanded(&target.project, &target.package, Some(&rev))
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
    let head = || {
        client
            .list_files(&target.project, &target.package, None, false)
            .ok()
    };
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
mod tests {
    use super::*;
    use crate::queue::{DedupChecks, ItemLock, UpdateKind};
    use crate::test_support::{live, test_tempdir, tmp_queue};
    use std::fs;

    fn refresh(
        queue: &Mutex<Queue>,
        now: u64,
        down: &DownSet,
        mut inspect: impl FnMut(&QueueEntry, &Target, &str) -> Option<Vec<Row>>,
    ) -> bool {
        refresh_with_clock(
            queue,
            || now,
            down,
            |entry, target, revision, _| inspect(entry, target, revision),
            &live(),
        )
    }

    #[test]
    fn with_build_target_stamps_nothing_for_an_unjudged_sle_plan() {
        // A present sle_incident the judge refuses (end-of-life
        // Leap target, or an unproven update shape beside the
        // Gitea-route target) stamps no build target: the
        // evidence reader must not observe the plain Leap
        // package as if the plan were a community Leap plan,
        // and a stamp already on the record is cleared. The
        // judged SLE shape stamps the dotted target package;
        // no SLE plan stamps the entry package.
        let resolved = ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: true,
            is_default: true,
            url: "https://api.opensuse.org".to_string(),
        };
        let sle_plan = |version: &str, update_project: &str| {
            let mut plan = crate::test_support::factory_plan();
            plan.target = crate::target::Target::Leap {
                version: version.to_string(),
            };
            plan.devel_project = None;
            plan.devel_package = None;
            plan.branch_project = Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string());
            plan.sle_incident = Some(crate::worker::SleIncidentPlan {
                sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
                update_project: update_project.to_string(),
                source_project: "SUSE:SLE-15-SP6:Update".to_string(),
                source_package: "foo".to_string(),
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
                proven_maintenance_target: "fixture:Maintenance".to_string(),
            });
            plan
        };
        let stamped_package = |plan: &crate::worker::UpdatePlan| {
            SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1")
                .with_build_target(plan, &resolved)
                .build_target
                .map(|target| target.package)
        };
        assert_eq!(
            stamped_package(&sle_plan("15.6", "SUSE:SLE-15-SP6:Update")),
            None
        );
        assert_eq!(
            stamped_package(&sle_plan("16.0", "openSUSE:Leap:15.6:Update")),
            None
        );
        assert_eq!(
            stamped_package(&sle_plan("16.0", "SUSE:SLE-15-SP6:Update")).as_deref(),
            Some("foo.SUSE_SLE-15-SP6_Update")
        );
        let mut plain = sle_plan("16.0", "SUSE:SLE-15-SP6:Update");
        plain.sle_incident = None;
        assert_eq!(stamped_package(&plain).as_deref(), Some("foo"));
        // A stamp already on the record does not survive the
        // refused plan.
        let mut spawn =
            SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1");
        spawn.build_target = Some(Target {
            instance: "default".to_string(),
            project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
            package: "foo".to_string(),
            server: server("https://api.opensuse.org"),
        });
        let spawn = spawn.with_build_target(&sle_plan("15.6", "SUSE:SLE-15-SP6:Update"), &resolved);
        assert!(spawn.build_target.is_none());
    }

    #[test]
    fn refresh_accepts_worker_report_written_during_another_inspection() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        add(&mut q, dir.path(), "first", "https://api.opensuse.org");
        let second = add(&mut q, dir.path(), "second", "https://example.org");
        let q = Mutex::new(q);
        let clock = std::cell::Cell::new(120);
        refresh_with_clock(
            &q,
            || clock.get(),
            &DownSet::default(),
            |entry, _, _, _| {
                assert_eq!(entry.instance, "first");
                clock.set(125);
                write(&second, 124, 'a', Some(rows(&["failed"])));
                Some(rows(&["building"]))
            },
            &live(),
        );
        let guard = lock_queue(&q);
        let first = guard
            .find_for("factory-name", "first")
            .unwrap()
            .obs_build
            .as_ref()
            .unwrap();
        let second = guard
            .find_for("factory-name", "second")
            .unwrap()
            .obs_build
            .as_ref()
            .unwrap();
        assert_eq!(first.checked_at, 125);
        assert_eq!((second.observed_at, second.counts.failed), (124, 1));
    }

    fn add(queue: &mut Queue, root: &Path, instance: &str, host: &str) -> SpawnRecord {
        let mut entry = QueueEntry::new(
            "factory-name",
            "1",
            "2",
            "test",
            &crate::target::Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = instance.into();
        entry.status = "in_progress".into();
        let mut lock = ItemLock::new("worker", 100);
        lock.step = Some("build".into());
        entry.lock = Some(lock);
        let work = root.join(instance);
        fs::create_dir(&work).unwrap();
        let mut spawn = SpawnRecord::new(instance, "cid", "worker", work.to_str().unwrap());
        spawn.started_at = "100".into();
        spawn.build_target = Some(Target {
            instance: instance.into(),
            project: "home:me:branches:foo".into(),
            package: "renamed".into(),
            server: server(host),
        });
        entry.spawn_record = Some(spawn.clone());
        queue
            .add(entry, DedupChecks::none(), &live())
            .unwrap()
            .unwrap();
        write(&spawn, 110, 'a', None);
        spawn
    }

    fn write(spawn: &SpawnRecord, at: u64, revision: char, rows: Option<Vec<Row>>) {
        let t = spawn.build_target.as_ref().unwrap();
        let report = serde_json::json!({"instance":t.instance,"project":t.project,"package":t.package,"run_id":spawn.run_id,"revision":revision.to_string().repeat(32),"observed_at":at,"rows":rows});
        fs::write(
            Path::new(&spawn.workdir).join("obs-build.json"),
            report.to_string(),
        )
        .unwrap();
    }

    fn rows(codes: &[&str]) -> Vec<Row> {
        codes
            .iter()
            .enumerate()
            .map(|(i, code)| Row {
                repository: "standard".into(),
                arch: format!("arch{i}"),
                flavor: String::new(),
                daemon_verified: false,
                state: code.to_string(),
                revision_bound: matches!(*code, "failed" | "succeeded"),
                stale_observed_at: None,
                confirmed_at: None,
                last_verified: None,
            })
            .collect()
    }

    #[test]
    fn rejected_job_history_stops_further_obs_reads_this_cycle() {
        let http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/home:me:branches:foo/renamed",
                  r#"<directory name="renamed" rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/_result?package=renamed&multibuild=1",
                  r#"<resultlist state="token">
                  <result project="home:me:branches:foo" repository="standard" arch="x86_64" code="published"><status package="renamed" code="failed"/></result>
                  <result project="home:me:branches:foo" repository="standard" arch="aarch64" code="published"><status package="renamed" code="succeeded"/></result>
                  </resultlist>"#)
            .with_status("https://api.opensuse.org/build/home:me:branches:foo/standard/x86_64/_jobhistory?package=renamed&limit=1", 401, "rejected");
        let client = crate::test_support::test_obs_client(&http);
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let target = add(&mut queue, dir.path(), "public", "https://api.opensuse.org")
            .build_target
            .unwrap();
        let read = || {
            inspect(
                geectl::obs::OBS_API_BASE,
                &client,
                &target,
                &"a".repeat(32),
                &mut Inspection::new(&|| 120, 0),
            )
        };
        let first = read();
        let second = read();
        assert!(crate::error::take_auth_rejection().is_some());
        assert!(first.is_none() && second.is_none());
        let gets = http.authed_gets();
        assert_eq!(gets.len(), 3);
        assert!(gets[2].contains("x86_64/_jobhistory"));
    }

    #[test]
    fn branch_matrix_requires_matching_source_and_package_not_project_state() {
        let http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/home:me:branches:foo/renamed",
                r#"<directory name="renamed" rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/_result?package=renamed&multibuild=1",
                r#"<resultlist state="token">
                <result project="home:me:branches:foo" repository="standard" arch="x86_64" code="published"><status package="renamed" code="failed"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="aarch64" code="published"><status package="factory-name" code="succeeded"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="ppc64le" code="published" dirty="true"><status package="renamed" code="succeeded"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="s390x" code="published"><status package="renamed" code="succeeded"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="i586" code="published"><status package="renamed" code="succeeded"/></result>
                </resultlist>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/x86_64/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" code="failed" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></jobhistlist>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/s390x/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" code="succeeded" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></jobhistlist>"#);
        let client = crate::test_support::test_obs_client(&http);
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let target = add(&mut q, dir.path(), "public", "https://api.opensuse.org")
            .build_target
            .unwrap();
        assert!(
            inspect(
                geectl::obs::OBS_API_BASE,
                &client,
                &target,
                &"b".repeat(32),
                &mut Inspection::new(&|| 120, 0),
            )
            .is_none()
        );
        let rows = inspect(
            geectl::obs::OBS_API_BASE,
            &client,
            &target,
            &"a".repeat(32),
            &mut Inspection::new(&|| 120, 0),
        )
        .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.state.as_str()).collect::<Vec<_>>(),
            ["failed", "unknown", "unknown", "unknown", "unknown"]
        );
    }

    fn job_matrix(codes: &[&str]) -> crate::http::FakeHttpClient {
        job_matrix_with_extra(codes, "")
    }

    fn job_matrix_with_extra(codes: &[&str], extra: &str) -> crate::http::FakeHttpClient {
        let base = "https://api.opensuse.org";
        let project = "home:me:branches:foo";
        let md5 = "a".repeat(32);
        let mut http = crate::http::FakeHttpClient::new().with(
            &format!("{base}/source/{project}/renamed"),
            &format!(r#"<directory name="renamed" rev="3" srcmd5="{md5}"/>"#),
        );
        let mut matrix = String::from(r#"<resultlist state="token">"#);
        matrix.push_str(extra);
        for (i, code) in codes.iter().enumerate() {
            matrix.push_str(&format!(r#"<result project="{project}" repository="standard" arch="arch{i}" code="published"><status package="renamed" code="{code}"/></result>"#));
            http = http.with(
                &format!("{base}/build/{project}/standard/arch{i}/_jobhistory?package=renamed&limit=1"),
                &format!(r#"<jobhistlist><jobhist package="renamed" code="{code}" srcmd5="{md5}"/></jobhistlist>"#),
            );
        }
        matrix.push_str("</resultlist>");
        http.with(
            &format!("{base}/build/{project}/_result?package=renamed&multibuild=1"),
            &matrix,
        )
    }

    #[test]
    fn marker_staleness_does_not_change_success_or_error_cooldown() {
        for (result, due) in [(Some(rows(&["succeeded"])), 180), (None, 360)] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 120, &down, |_, _, _| result.clone());
            write(&spawn, 150, 'a', None);
            refresh(&q, 150, &down, |_, _, _| panic!());
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                assert!(queue.entries()[0].obs_build.as_ref().unwrap().incomplete);
            }
            refresh(&q, due - 1, &down, |_, _, _| panic!());
            assert!(refresh(&q, due, &down, |_, _, _| Some(rows(&["building"]))));
            assert_eq!(
                lock_queue(&q).entries()[0]
                    .obs_build
                    .as_ref()
                    .unwrap()
                    .checked_at,
                due
            );
        }
    }

    #[test]
    fn unrelated_target_success_cannot_suppress_worker_failure() {
        for failed in [0, 1] {
            for concurrent in [false, true] {
                for completing in [false, true] {
                    let dir = test_tempdir().unwrap();
                    let mut queue = tmp_queue(dir.path());
                    let base = "https://api.opensuse.org";
                    let spawn = add(&mut queue, dir.path(), "public", base);
                    let q = Mutex::new(queue);
                    let down = DownSet::default();
                    write(&spawn, 180, 'a', None);
                    let history = format!(
                        "{base}/build/home:me:branches:foo/standard/arch{failed}/_jobhistory?package=renamed&limit=1"
                    );
                    let http = job_matrix(&["succeeded", "succeeded"])
                        .with_status(&history, 504, "timeout");
                    let client = crate::test_support::test_obs_client(&http);
                    let publish = |at, index, state: &str| {
                        let mut row = rows(&[state]);
                        row[0].arch = format!("arch{index}");
                        write(&spawn, at, 'a', Some(row));
                    };
                    let clock = || match http.authed_gets().len() {
                        0 => 180,
                        2 => 181,
                        3 => 189,
                        5 => 190,
                        _ => panic!(),
                    };
                    refresh_with_clock(
                        &q,
                        clock,
                        &down,
                        |_, target, revision, inspection| {
                            let result =
                                inspect(base, &client, target, revision, inspection).unwrap();
                            assert_eq!(result[failed].state, "unknown");
                            assert_eq!(result[1 - failed].state, "succeeded");
                            if concurrent {
                                publish(185, failed, "failed");
                            }
                            Some(result)
                        },
                        &live(),
                    );
                    {
                        let mut queue = lock_queue(&q);
                        queue.save(&live()).unwrap();
                        queue.load().unwrap();
                    }
                    if !concurrent {
                        publish(185, failed, "failed");
                    }
                    if !completing {
                        refresh(&q, 191, &down, |_, _, _| panic!());
                    }
                    {
                        let mut queue = lock_queue(&q);
                        let entry = queue.entries()[0].clone();
                        if concurrent || !completing {
                            assert_eq!(entry.obs_build.as_ref().unwrap().counts.failed, 1);
                        }
                        finish(&mut queue, &entry, 192, &live());
                        queue.save(&live()).unwrap();
                        queue.load().unwrap();
                        let b = queue.entries()[0].obs_build.as_ref().unwrap();
                        assert_eq!(b.counts.failed, 1, "{failed} {concurrent} {completing}");
                        assert_eq!(b.counts.succeeded, usize::from(failed == 0));
                        assert!(
                            b.rows
                                .iter()
                                .any(|r| r.arch == format!("arch{failed}") && r.state == "failed")
                        );
                    }
                    publish(193, 1 - failed, "succeeded");
                    refresh(&q, 193, &down, |_, _, _| panic!());
                    assert_eq!(
                        lock_queue(&q).entries()[0]
                            .obs_build
                            .as_ref()
                            .unwrap()
                            .counts
                            .failed,
                        1
                    );
                    publish(194, failed, "succeeded");
                    refresh(&q, 194, &down, |_, _, _| panic!());
                    assert_eq!(
                        lock_queue(&q).entries()[0]
                            .obs_build
                            .as_ref()
                            .unwrap()
                            .counts
                            .failed,
                        0
                    );
                }
            }
        }
    }

    #[test]
    fn failure_resolution_is_scoped_to_target_revision_and_run() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        let publish = |at, revision, repo: &str, state: &str| {
            let mut input = rows(&[state]);
            input[0].repository = repo.into();
            write(&spawn, at, revision, Some(input));
            refresh(&q, 200, &down, |_, _, _| panic!());
        };
        publish(185, 'a', "standard", "failed");
        publish(189, 'a', "extra", "succeeded");
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        for at in [184, 185] {
            publish(at, 'a', "standard", "succeeded");
            let queue = lock_queue(&q);
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(b.counts.failed, 1);
            assert!(
                b.rows
                    .iter()
                    .any(|r| r.repository == "standard" && r.stale_observed_at == Some(185))
            );
        }
        publish(186, 'a', "standard", "succeeded");
        assert_eq!(
            lock_queue(&q).entries()[0]
                .obs_build
                .as_ref()
                .unwrap()
                .counts
                .failed,
            0
        );
        publish(190, 'a', "standard", "failed");
        publish(191, 'b', "extra", "succeeded");
        {
            let mut queue = lock_queue(&q);
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!((b.counts.failed, b.rows.len()), (0, 1));
            assert_eq!(b.revision, "b".repeat(32));
            queue
                .clear_spawn_for("factory-name", "public", &live())
                .unwrap();
            spawn.run_id = "next".into();
            queue
                .record_spawn_for("factory-name", "public", spawn.clone(), &live())
                .unwrap();
        }
        write(&spawn, 192, 'b', Some(rows(&["failed"])));
        refresh(&q, 192, &down, |_, _, _| panic!());
        let queue = lock_queue(&q);
        let b = queue.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(b.run_id, "next");
        assert_eq!((b.counts.failed, b.rows.len()), (1, 1));
    }

    #[test]
    fn delayed_target_response_cannot_overwrite_worker_failure() {
        for code in ["succeeded", "scheduled", "building"] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let base = "https://api.opensuse.org";
            let spawn = add(&mut queue, dir.path(), "public", base);
            let q = Mutex::new(queue);
            write(&spawn, 180, 'a', None);
            let http = job_matrix(&[code])
                .with("https://api.opensuse.org/build/home:me:branches:foo/standard/arch0/renamed/_status",
                    r#"<status package="renamed" code="scheduled"/>"#)
                .with("https://api.opensuse.org/build/home:me:branches:foo/standard/arch0/renamed/_jobstatus",
                    r#"<jobstatus code="building"><starttime>1770000000</starttime><workerid>builder:1</workerid><arch>arch0</arch><job>home:me:branches:foo::standard::renamed</job><jobid>1234567890abcdef1234567890abcdef</jobid></jobstatus>"#);
            let client = crate::test_support::test_obs_client(&http);
            let clock = || match http.authed_gets().len() {
                0 => 180,
                2 => 181,
                3 => 189,
                4 => 190,
                _ => panic!("unexpected OBS read"),
            };
            let down = DownSet::default();
            refresh_with_clock(
                &q,
                clock,
                &down,
                |_, target, revision, inspection| {
                    let result = inspect(base, &client, target, revision, inspection).unwrap();
                    assert_eq!(result[0].state, code);
                    assert_eq!(result[0].confirmed_at, Some(181));
                    write(&spawn, 185, 'a', Some(rows(&["failed"])));
                    Some(result)
                },
                &live(),
            );
            let mut queue = lock_queue(&q);
            let b = queue.entries()[0].obs_build.clone().unwrap();
            assert_eq!(
                (b.observed_at, b.counts.failed, b.checked_at),
                (185, 1, 190),
                "{code}"
            );
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            let entry = queue.entries()[0].clone();
            finish(&mut queue, &entry, 191, &live());
            assert_eq!(queue.entries()[0].obs_build.as_ref(), Some(&b));
        }
    }

    #[test]
    fn same_revision_worker_reports_preserve_job_cursor_across_reload_and_cooldown() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        // A same-revision worker report arriving during the inspection.
        let clock = std::cell::Cell::new(120);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                write(&spawn, 125, 'a', Some(rows(&["succeeded"])));
                inspection.next_job = 4;
                clock.set(130);
                Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 4);
        // A later same-revision report while the poll is cooling down.
        write(&spawn, 135, 'a', Some(rows(&["succeeded"])));
        refresh(&q, 136, &down, |_, _, _| panic!("poll during cooldown"));
        assert_eq!(reload_build(&q).next_job, 4);
        // A same-revision marker during cooldown does not reset it either.
        write(&spawn, 140, 'a', None);
        refresh(&q, 141, &down, |_, _, _| panic!("poll during cooldown"));
        assert_eq!(reload_build(&q).next_job, 4);
        // After cooldown the inspection resumes at the fifth job.
        refresh_with_clock(
            &q,
            || 371,
            &down,
            |_, _, _, inspection| {
                assert_eq!(inspection.next_job, 4);
                inspection.next_job = 1;
                Some(rows(&["failed"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 1);
        // A revision change resets the cursor.
        write(&spawn, 380, 'b', Some(rows(&["succeeded"])));
        refresh(&q, 381, &down, |_, _, _| {
            panic!("worker report needs no poll")
        });
        let b = reload_build(&q);
        assert_eq!(b.revision, "b".repeat(32));
        assert_eq!(b.next_job, 0);
    }

    #[test]
    fn discarded_inspection_cursor_survives_marker_churn_and_reload() {
        for revision in ['a', 'b'] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            // A newer marker arrives while the inspection is in flight.
            let clock = std::cell::Cell::new(120);
            refresh_with_clock(
                &q,
                || clock.get(),
                &down,
                |_, _, _, inspection| {
                    write(&spawn, 125, revision, None);
                    inspection.next_job = 4;
                    clock.set(130);
                    Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
                },
                &live(),
            );
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                assert!(queue.entries()[0].obs_build.is_none());
            }
            let expected = if revision == 'a' { 4 } else { 0 };
            // A later worker report for that revision keeps the cursor.
            write(&spawn, 135, revision, Some(rows(&["succeeded"])));
            refresh(&q, 136, &down, |_, _, _| {
                panic!("worker report needs no poll")
            });
            assert_eq!(reload_build(&q).next_job, expected, "{revision}");
            // The next inspection for the revision resumes from it.
            write(&spawn, 140, revision, None);
            let now = if revision == 'a' { 371 } else { 141 };
            refresh_with_clock(
                &q,
                || now,
                &down,
                |_, _, _, inspection| {
                    assert_eq!(inspection.next_job, expected, "{revision}");
                    inspection.next_job = 1;
                    Some(rows(&["failed"]))
                },
                &live(),
            );
            assert_eq!(reload_build(&q).next_job, 1, "{revision}");
        }
    }

    #[test]
    fn discarded_cursor_resumes_inspection_after_cooldown_without_worker_report() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        let clock = std::cell::Cell::new(120);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                write(&spawn, 125, 'a', None);
                inspection.next_job = 4;
                clock.set(130);
                Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
            },
            &live(),
        );
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            assert!(queue.entries()[0].obs_build.is_none());
        }
        // No worker report imports the cursor; the marker after cooldown
        // resumes the inspection from the discarded poll alone.
        write(&spawn, 140, 'a', None);
        refresh(&q, 141, &down, |_, _, _| panic!("poll during cooldown"));
        refresh_with_clock(
            &q,
            || 371,
            &down,
            |_, _, _, inspection| {
                assert_eq!(inspection.next_job, 4);
                inspection.next_job = 1;
                Some(rows(&["failed"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 1);
    }

    #[test]
    fn newest_inspection_cursor_wins_between_published_and_discarded() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        // Published inspection leaves the cursor at 2.
        let clock = std::cell::Cell::new(120);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                inspection.next_job = 2;
                clock.set(130);
                Some(rows(&["unknown", "unknown"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 2);
        // A newer inspection is discarded by a same-revision marker at 4.
        write(&spawn, 140, 'a', None);
        let clock = std::cell::Cell::new(371);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                assert_eq!(inspection.next_job, 2);
                write(&spawn, 375, 'a', None);
                inspection.next_job = 4;
                clock.set(380);
                Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
            },
            &live(),
        );
        // The discarded cursor is newer than the published one.
        write(&spawn, 385, 'a', Some(rows(&["succeeded"])));
        refresh(&q, 386, &down, |_, _, _| {
            panic!("worker report needs no poll")
        });
        assert_eq!(reload_build(&q).next_job, 4);
        // A still newer published inspection moves the cursor to 1; the
        // stale discarded cursor must not resurrect.
        write(&spawn, 390, 'a', None);
        let clock = std::cell::Cell::new(621);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                assert_eq!(inspection.next_job, 4);
                inspection.next_job = 1;
                clock.set(630);
                Some(rows(&["failed"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 1);
        write(&spawn, 635, 'a', Some(rows(&["succeeded"])));
        refresh(&q, 636, &down, |_, _, _| {
            panic!("worker report needs no poll")
        });
        assert_eq!(reload_build(&q).next_job, 1);
    }

    #[test]
    fn legacy_discarded_poll_without_cursor_preserves_published_cursor() {
        // Missing next_job is unknown; an explicit zero is a real reset.
        for (discarded, expected) in [(None, 4), (Some(0), 0)] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            // Published inspection leaves the cursor at 4.
            let clock = std::cell::Cell::new(120);
            refresh_with_clock(
                &q,
                || clock.get(),
                &down,
                |_, _, _, inspection| {
                    inspection.next_job = 4;
                    clock.set(130);
                    Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
                },
                &live(),
            );
            assert_eq!(reload_build(&q).next_job, 4);
            // A newer discarded poll, as stored before the cursor existed
            // (or with an explicit zero), survives a reload.
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                let path = dir.path().join("queue.json");
                let mut value: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                let mut poll = serde_json::json!({"checked_at": 200, "incomplete": false});
                if let Some(cursor) = discarded {
                    poll["next_job"] = cursor.into();
                }
                value["entries"][0]["obs_submission"] = serde_json::json!({
                    "run_id": spawn.run_id,
                    "revision": "a".repeat(32),
                    "at": 140,
                    "discarded_poll": poll,
                });
                fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
                queue.load().unwrap();
                let stored = queue.entries()[0]
                    .obs_submission
                    .as_ref()
                    .unwrap()
                    .discarded_poll
                    .unwrap();
                assert_eq!(stored.next_job, discarded);
                // A genuine zero serializes explicitly; unknown stays absent.
                let serialized = serde_json::to_value(stored).unwrap();
                assert_eq!(
                    serialized.get("next_job"),
                    discarded.map(Into::into).as_ref()
                );
            }
            // A later worker report keeps the winning cursor.
            write(&spawn, 210, 'a', Some(rows(&["succeeded"])));
            refresh(&q, 211, &down, |_, _, _| {
                panic!("worker report needs no poll")
            });
            assert_eq!(reload_build(&q).next_job, expected, "{discarded:?}");
            // The next inspection resumes from it after cooldown.
            write(&spawn, 220, 'a', None);
            refresh_with_clock(
                &q,
                || 300,
                &down,
                |_, _, _, inspection| {
                    assert_eq!(inspection.next_job, expected, "{discarded:?}");
                    inspection.next_job = 1;
                    Some(rows(&["failed"]))
                },
                &live(),
            );
            assert_eq!(reload_build(&q).next_job, 1, "{discarded:?}");
        }
    }

    #[test]
    fn different_run_same_revision_carries_neither_cursor() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        // Published inspection for the old run leaves the cursor at 4.
        let clock = std::cell::Cell::new(120);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, inspection| {
                inspection.next_job = 4;
                clock.set(130);
                Some(rows(&["unknown", "unknown", "unknown", "unknown"]))
            },
            &live(),
        );
        let published = reload_build(&q);
        assert_eq!(published.next_job, 4);
        // A new run for the same revision, with the old run's published
        // observation and a discarded cursor of 2 still on the entry.
        let mut next = spawn.clone();
        next.run_id = "next".into();
        {
            let mut queue = lock_queue(&q);
            queue
                .clear_spawn_for("factory-name", "public", &live())
                .unwrap();
            queue
                .record_spawn_for("factory-name", "public", next.clone(), &live())
                .unwrap();
            let entry = queue.entries()[0].clone();
            queue.publish_obs_build(&entry, published, &live());
            let entry = queue.entries()[0].clone();
            let report = Report {
                run_id: spawn.run_id.clone(),
                instance: "public".into(),
                project: "home:me:branches:foo".into(),
                package: "renamed".into(),
                revision: "a".repeat(32),
                observed_at: 190,
                rows: None,
                incomplete: false,
            };
            report
                .accept_marker(
                    &mut queue,
                    &entry,
                    false,
                    Some(PollAttempt {
                        checked_at: 200,
                        incomplete: false,
                        next_job: Some(2),
                    }),
                )
                .unwrap();
        }
        // The worker sample starts at zero, not 4 or 2.
        write(&next, 210, 'a', Some(rows(&["succeeded"])));
        refresh(&q, 211, &down, |_, _, _| {
            panic!("worker report needs no poll")
        });
        let b = reload_build(&q);
        assert_eq!((b.run_id.as_str(), b.next_job), ("next", 0));
        // So does the next inspection.
        write(&next, 220, 'a', None);
        refresh_with_clock(
            &q,
            || 221,
            &down,
            |_, _, _, inspection| {
                assert_eq!(inspection.next_job, 0);
                inspection.next_job = 1;
                Some(rows(&["failed"]))
            },
            &live(),
        );
        assert_eq!(reload_build(&q).next_job, 1);
    }

    #[test]
    fn same_revision_marker_churn_preserves_attempt_without_publishing_rows() {
        for prior in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            if prior {
                refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            }
            let clock = std::cell::Cell::new(180);
            refresh_with_clock(
                &q,
                || clock.get(),
                &down,
                |_, _, _, _| {
                    write(&spawn, 185, 'a', None);
                    clock.set(190);
                    Some(rows(&["failed"]))
                },
                &live(),
            );
            for now in [191, 210, 249] {
                {
                    let mut queue = lock_queue(&q);
                    queue.save(&live()).unwrap();
                    queue.load().unwrap();
                    let entry = &queue.entries()[0];
                    assert_eq!(entry.obs_build.is_some(), prior);
                    if let Some(b) = &entry.obs_build {
                        assert!(b.incomplete && b.counts.succeeded == 1 && b.observed_at == 120);
                    }
                }
                write(&spawn, now, 'a', None);
                refresh(&q, now, &down, |_, _, _| {
                    panic!("early poll at {now}, prior={prior}")
                });
            }
            assert!(refresh(&q, 250, &down, |_, _, _| Some(rows(&["building"]))));
            assert_eq!(
                lock_queue(&q).entries()[0]
                    .obs_build
                    .as_ref()
                    .unwrap()
                    .counts
                    .running,
                1
            );
        }
    }

    #[test]
    fn discarded_error_backs_off_only_the_original_run() {
        for replace in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let mut spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 180, &down, |_, _, _| {
                write(&spawn, 175, 'a', None);
                if replace {
                    let mut queue = lock_queue(&q);
                    queue
                        .clear_spawn_for("factory-name", "public", &live())
                        .unwrap();
                    spawn.run_id = "retry".into();
                    queue
                        .record_spawn_for("factory-name", "public", spawn.clone(), &live())
                        .unwrap();
                }
                None
            });
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                let entry = &queue.entries()[0];
                assert!(entry.obs_build.is_none());
                assert_eq!(entry.obs_submission.is_none(), replace);
            }
            write(&spawn, 181, 'a', None);
            if !replace {
                refresh(&q, 419, &down, |_, _, _| panic!("lost error backoff"));
            }
            let now = if replace { 181 } else { 420 };
            refresh(&q, now, &down, |_, _, _| Some(rows(&["succeeded"])));
            let queue = lock_queue(&q);
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(b.run_id, spawn.run_id);
            assert_eq!(b.checked_at, now);
        }
    }

    #[test]
    fn worker_failure_between_target_reads_survives_reload_and_completion() {
        check_target_times("succeeded", "failed", 185);
    }

    #[test]
    fn later_target_failure_outranks_intervening_worker_success() {
        check_target_times("failed", "succeeded", 181);
    }

    fn check_target_times(second: &str, worker: &str, expected_at: u64) {
        for concurrent in [true, false] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let base = "https://api.opensuse.org";
            let spawn = add(&mut queue, dir.path(), "public", base);
            let q = Mutex::new(queue);
            write(&spawn, 180, 'a', None);
            let http = job_matrix(&["succeeded", second]);
            let client = crate::test_support::test_obs_client(&http);
            let publish = || write(&spawn, 185, 'a', Some(rows(&[worker])));
            let clock = || match http.authed_gets().len() {
                0 => 180,
                2 => 181,
                3 => {
                    if concurrent {
                        publish();
                    }
                    189
                }
                5 => 190,
                _ => panic!("unexpected OBS read"),
            };
            let down = DownSet::default();
            refresh_with_clock(
                &q,
                clock,
                &down,
                |_, target, revision, inspection| {
                    inspect(base, &client, target, revision, inspection)
                },
                &live(),
            );
            if concurrent {
                let queue = lock_queue(&q);
                let b = queue.entries()[0].obs_build.as_ref().unwrap();
                assert_eq!((b.observed_at, b.counts.failed), (expected_at, 1));
            } else {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                let b = queue.entries()[0].obs_build.as_ref().unwrap();
                assert_eq!((b.observed_at, b.checked_at), (181, 190));
                assert_eq!(b.evidence().unwrap().at, 189);
                publish();
            }
            refresh(&q, 191, &down, |_, _, _| panic!());
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            let entry = queue.entries()[0].clone();
            let b = entry.obs_build.as_ref().unwrap();
            assert_eq!(
                (b.observed_at, b.counts.failed, b.checked_at),
                (expected_at, 1, 190)
            );
            finish(&mut queue, &entry, 192, &live());
            assert_eq!(queue.entries()[0].obs_build.as_ref(), Some(b));
        }
    }

    #[test]
    fn unreadable_recheck_preserves_evidence_and_backs_off_from_completion() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
        let clock = std::cell::Cell::new(180);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, _| {
                fs::remove_file(Path::new(&spawn.workdir).join("obs-build.json")).unwrap();
                clock.set(190);
                Some(rows(&["failed"]))
            },
            &live(),
        );
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert!(b.incomplete);
            assert_eq!(
                (b.observed_at, b.counts.succeeded, b.checked_at),
                (120, 1, 190)
            );
        }
        write(&spawn, 110, 'a', None);
        assert!(!refresh(&q, 429, &down, |_, _, _| panic!()));
        assert!(refresh(&q, 430, &down, |_, _, _| Some(rows(&["failed"]))));
    }

    #[test]
    fn unreadable_first_recheck_records_attempt_only_for_original_run() {
        for replace in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let mut spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 180, &down, |_, _, _| {
                fs::write(Path::new(&spawn.workdir).join("obs-build.json"), "{").unwrap();
                if replace {
                    let mut queue = lock_queue(&q);
                    queue
                        .clear_spawn_for("factory-name", "public", &live())
                        .unwrap();
                    spawn.run_id = "retry".into();
                    queue
                        .record_spawn_for("factory-name", "public", spawn.clone(), &live())
                        .unwrap();
                }
                Some(rows(&["succeeded"]))
            });
            let queue = lock_queue(&q);
            let build = queue.entries()[0].obs_build.as_ref();
            if replace {
                assert!(build.is_none());
            } else {
                let b = build.unwrap();
                assert!(b.incomplete && b.evidence().is_none() && b.rows.is_empty());
                assert_eq!(b.checked_at, 180);
            }
        }
    }

    #[test]
    fn multibuild_failure_survives_base_success() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let base = "https://api.opensuse.org";
        let spawn = add(&mut queue, dir.path(), "public", base);
        let q = Mutex::new(queue);
        let http = job_matrix_with_extra(&[], r#"<result project="home:me:branches:foo" repository="standard" arch="arch0" code="published"><status package="renamed" code="succeeded"/><status package="renamed:debug" code="failed"/><status package="renamed-other:debug" code="failed"/></result>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/arch0/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" code="succeeded" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></jobhistlist>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/arch0/_jobhistory?package=renamed%3Adebug&limit=1",
                r#"<jobhistlist><jobhist package="renamed:debug" code="failed" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></jobhistlist>"#);
        let client = crate::test_support::test_obs_client(&http);
        refresh(&q, 120, &DownSet::default(), |_, target, revision| {
            inspect(
                base,
                &client,
                target,
                revision,
                &mut Inspection::new(&|| 120, 0),
            )
        });
        let b = reload_build(&q);
        assert_eq!(
            (b.counts.failed, b.counts.succeeded, b.rows.len()),
            (1, 1, 2),
            "{:?}",
            http.authed_gets()
        );
        write(&spawn, 130, 'a', Some(rows(&["succeeded"])));
        refresh_or_finish(&q, true, 130);
        assert_eq!(reload_build(&q).counts.failed, 1);
    }

    #[test]
    fn flavor_rotation_checks_exact_job_and_source_within_budget() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let base = "https://api.opensuse.org";
        let target = add(&mut queue, dir.path(), "public", base)
            .build_target
            .unwrap();
        let mut cell = String::from(
            r#"<result project="home:me:branches:foo" repository="standard" arch="arch0" code="published">"#,
        );
        for i in 0..5 {
            cell.push_str(&format!(
                r#"<status package="renamed:f{i}" code="failed"/>"#
            ));
        }
        cell.push_str("</result>");
        let mut http = job_matrix_with_extra(&[], &cell);
        for i in 0..5 {
            let package = if i == 0 {
                "renamed".into()
            } else {
                format!("renamed:f{i}")
            };
            let md5 = if i == 1 { "b" } else { "a" }.repeat(32);
            http = http.with(&format!("{base}/build/home:me:branches:foo/standard/arch0/_jobhistory?package=renamed%3Af{i}&limit=1"),
                &format!(r#"<jobhistlist><jobhist package="{package}" code="failed" srcmd5="{md5}"/></jobhistlist>"#));
        }
        let client = crate::test_support::test_obs_client(&http);
        let mut inspection = Inspection::new(&|| 120, 0);
        for turn in 0..2 {
            let rows = inspect(base, &client, &target, &"a".repeat(32), &mut inspection).unwrap();
            assert_eq!(rows.len(), 5);
            assert!(
                rows.iter()
                    .filter(|r| matches!(r.flavor.as_str(), "f0" | "f1"))
                    .all(|r| !r.revision_bound)
            );
            assert_eq!(
                rows.iter()
                    .find(|r| r.flavor == "f4")
                    .unwrap()
                    .daemon_verified,
                turn == 1
            );
            assert_eq!(
                http.authed_gets()
                    .iter()
                    .filter(|s| s.contains("_jobhistory"))
                    .count(),
                (turn + 1) * MAX_JOB_READS
            );
        }
    }

    #[test]
    fn terminal_labels_require_matching_history_for_failure_counts() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let base = "https://api.opensuse.org";
        add(&mut queue, dir.path(), "public", base);
        let q = Mutex::new(queue);
        let http = job_matrix_with_extra(&["broken", "unresolvable"],
            r#"<result project="home:me:branches:foo" repository="standard" arch="missing" code="published"><status package="renamed" code="broken"/></result>
            <result project="home:me:branches:foo" repository="standard" arch="old" code="published"><status package="renamed" code="unresolvable"/></result>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/old/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" code="unresolvable" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></jobhistlist>"#);
        let client = crate::test_support::test_obs_client(&http);
        refresh(&q, 120, &DownSet::default(), |_, target, revision| {
            inspect(
                base,
                &client,
                target,
                revision,
                &mut Inspection::new(&|| 120, 0),
            )
        });
        let b = reload_build(&q);
        assert_eq!(b.counts.failed, 2);
        assert!(b.incomplete && b.counts.unknown == 2);
        for state in ["broken", "unresolvable"] {
            assert!(
                b.rows
                    .iter()
                    .any(|r| r.state == state && r.revision_bound && r.daemon_verified)
            );
            assert!(
                b.rows
                    .iter()
                    .any(|r| r.state == state && !r.revision_bound && !r.daemon_verified)
            );
        }
    }

    #[test]
    fn worker_cannot_claim_daemon_verification() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        write(&spawn, 130, 'a', Some(rows(&["failed"])));
        let path = Path::new(&spawn.workdir).join("obs-build.json");
        let mut report: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        report["rows"][0]["daemon_verified"] = true.into();
        fs::write(path, report.to_string()).unwrap();
        refresh_or_finish(&q, true, 130);
        let b = reload_build(&q);
        assert_eq!(
            serde_json::to_value(&b.rows[0]).unwrap()["daemon_verified"],
            false
        );
    }

    #[test]
    fn mixed_project_matrix_keeps_valid_jobs_and_cursor() {
        for n in [1, 5] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let base = "https://api.opensuse.org";
            add(&mut queue, dir.path(), "public", base);
            let q = Mutex::new(queue);
            let http = job_matrix_with_extra(
                &vec!["failed"; n],
                r#"<result project="foreign" repository="other" arch="wrong" code="published"><status package="renamed" code="succeeded"/></result>"#,
            );
            let client = crate::test_support::test_obs_client(&http);
            for turn in 0..2 {
                let before = http.authed_gets().len();
                refresh_with_clock(
                    &q,
                    || 120 + turn * 4 * PERIOD,
                    &DownSet::default(),
                    |_, target, revision, inspection| {
                        inspect(base, &client, target, revision, inspection)
                    },
                    &live(),
                );
                let b = reload_build(&q);
                assert_eq!(
                    b.counts.failed,
                    if turn == 0 { n.min(MAX_JOB_READS) } else { n }
                );
                assert!(b.incomplete && b.last_poll.unwrap().incomplete);
                assert_eq!(b.rows.len(), n);
                assert!(b.rows.iter().all(|r| r.repository == "standard"));
                let gets = http.authed_gets();
                assert!(
                    gets.iter()
                        .all(|s| !s.contains("foreign") && !s.contains("wrong"))
                );
                let jobs: Vec<_> = gets[before..]
                    .iter()
                    .filter(|s| s.contains("_jobhistory"))
                    .collect();
                assert_eq!(jobs.len(), n.min(MAX_JOB_READS));
                if n == 5 && turn == 0 {
                    assert_eq!(b.next_job, 5);
                } else if n == 5 {
                    assert!(jobs[0].contains("/arch4/"));
                }
            }
        }
    }

    #[test]
    fn bounded_job_reads_reach_fifth_failure_across_reloads() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let base = "https://api.opensuse.org";
        add(&mut q, dir.path(), "public", base);
        let q = Mutex::new(q);
        let http = job_matrix(&["succeeded", "succeeded", "succeeded", "succeeded", "failed"]);
        let client = crate::test_support::test_obs_client(&http);
        for turn in 0..6 {
            let now = 120 + turn * 4 * PERIOD;
            let before = http.authed_gets().len();
            refresh_with_clock(
                &q,
                || now,
                &DownSet::default(),
                |_, target, revision, next_job| inspect(base, &client, target, revision, next_job),
                &live(),
            );
            let gets = http.authed_gets();
            assert_eq!(
                gets[before..]
                    .iter()
                    .filter(|s| s.contains("_jobhistory"))
                    .count(),
                MAX_JOB_READS
            );
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(b.counts.failed, usize::from(turn != 0));
            assert_eq!(b.counts.unknown, usize::from(turn != 5));
            if turn == 1 {
                let last = b.rows.iter().find(|r| r.arch == "arch3").unwrap();
                assert!(last.revision_bound && last.state == "succeeded");
                assert_eq!(last.stale_observed_at, Some(120));
            }
            if turn == 5 {
                let last = b.rows.iter().find(|r| r.arch == "arch4").unwrap();
                assert!(last.revision_bound && last.state == "failed");
                assert_eq!(last.stale_observed_at, Some(now - 4 * PERIOD));
            }
        }
        let gets = http.authed_gets();
        for i in 0..5 {
            assert_eq!(
                gets.iter()
                    .filter(|s| s.contains(&format!("/arch{i}/_jobhistory")))
                    .count(),
                if i == 4 { 4 } else { 5 }
            );
        }
    }

    #[test]
    fn expanded_md5_binds_case_insensitively_and_rejects_two_identities() {
        // The binding compare matches geectl's own pin proof:
        // an uppercase revision binds the lowercase lsrcmd5.
        // A link identity naming another expanded revision
        // than the listing srcmd5 proves neither.
        let target = Target {
            instance: "default".to_string(),
            project: "home:me:branches:foo".to_string(),
            package: "renamed".to_string(),
            server: "https://api.opensuse.org".to_string(),
        };
        let http = crate::http::FakeHttpClient::new().with(
            "https://api.opensuse.org/source/home:me:branches:foo/renamed?expand=1&rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            r#"<directory name="renamed" rev="3" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><linkinfo project="devel:foo" package="renamed" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" xsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/><entry name="renamed.spec" md5="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" size="1710" mtime="1770000000"/></directory>"#,
        );
        let client = crate::test_support::test_obs_client(&http);
        assert_eq!(
            expanded_md5(&client, &target, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        let http = crate::http::FakeHttpClient::new().with(
            "https://api.opensuse.org/source/home:me:branches:foo/renamed?expand=1&rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            r#"<directory name="renamed" rev="3" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><linkinfo project="devel:foo" package="renamed" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" xsrcmd5="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"/><entry name="renamed.spec" md5="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" size="1710" mtime="1770000000"/></directory>"#,
        );
        let client = crate::test_support::test_obs_client(&http);
        assert_eq!(
            expanded_md5(&client, &target, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None
        );
    }

    #[test]
    fn inspect_binds_head_and_job_srcmd5_case_insensitively() {
        // Every identity leg compares case-insensitively, like
        // the expanded binding: an uppercase revision binds the
        // server's lowercase head srcmd5 at both head reads, and
        // an uppercase job srcmd5 binds the expanded identity.
        // A case-sensitive leg anywhere in the chain rejects
        // the whole inspection or leaves the cell unbound.
        let target = Target {
            instance: "default".to_string(),
            project: "home:me:branches:foo".to_string(),
            package: "renamed".to_string(),
            server: server(geectl::obs::OBS_API_BASE),
        };
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:me:branches:foo/renamed",
                r#"<directory name="renamed" rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"><linkinfo project="devel:foo" package="renamed" xsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/><entry name="_link" md5="dddddddddddddddddddddddddddddddd" size="87" mtime="1770000000"/></directory>"#,
            )
            .with(
                "https://api.opensuse.org/source/home:me:branches:foo/renamed?expand=1&rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                r#"<directory name="renamed" rev="3" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><linkinfo project="devel:foo" package="renamed" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" xsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/><entry name="renamed.spec" md5="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" size="1710" mtime="1770000000"/></directory>"#,
            )
            .with(
                "https://api.opensuse.org/build/home:me:branches:foo/_result?package=renamed&multibuild=1",
                r#"<resultlist state="token"><result project="home:me:branches:foo" repository="standard" arch="x86_64" code="published"><status package="renamed" code="succeeded"/></result></resultlist>"#,
            )
            .with(
                "https://api.opensuse.org/build/home:me:branches:foo/standard/x86_64/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" rev="3" code="succeeded" srcmd5="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" starttime="1770000000" endtime="1770000070"/></jobhistlist>"#,
            );
        let client = crate::test_support::test_obs_client(&http);
        let rows = inspect(
            geectl::obs::OBS_API_BASE,
            &client,
            &target,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &mut Inspection::new(&|| 120, 0),
        )
        .expect("uppercase revision binds the lowercase head");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "succeeded");
        assert!(rows[0].revision_bound, "uppercase job srcmd5 binds");
    }

    #[test]
    fn linked_source_and_live_activity_use_distinct_obs_evidence() {
        let http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/home:me:branches:foo/renamed",
                r#"<directory name="renamed" rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
                  <linkinfo project="devel:foo" package="renamed" srcmd5="cccccccccccccccccccccccccccccccc" xsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/>
                  <entry name="_link" md5="dddddddddddddddddddddddddddddddd" size="87" mtime="1770000000"/>
                </directory>"#)
            .with("https://api.opensuse.org/source/home:me:branches:foo/renamed?expand=1&rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                r#"<directory name="renamed" rev="3" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">
                  <linkinfo project="devel:foo" package="renamed" srcmd5="cccccccccccccccccccccccccccccccc" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>
                  <entry name="renamed.spec" md5="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" size="1710" mtime="1770000000"/>
                </directory>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/_result?package=renamed&multibuild=1",
                r#"<resultlist state="token">
                <result project="home:me:branches:foo" repository="standard" arch="x86_64" code="building"><status package="renamed" code="building"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="aarch64" code="building"><status package="renamed" code="scheduled"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="ppc64le" code="published"><status package="renamed" code="succeeded"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="s390x" code="published"><status package="renamed" code="succeeded"/></result>
                <result project="home:me:branches:foo" repository="standard" arch="i586" code="building"><status package="renamed" code="building"/></result>
                </resultlist>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/x86_64/renamed/_jobstatus",
                r#"<jobstatus code="building"><starttime>1770000000</starttime><workerid>builder:1</workerid><arch>x86_64</arch><job>home:me:branches:foo::standard::renamed</job><jobid>1234567890abcdef1234567890abcdef</jobid></jobstatus>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/aarch64/renamed/_status",
                r#"<status package="renamed" code="scheduled"/>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/ppc64le/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" rev="3" code="succeeded" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" starttime="1770000000" endtime="1770000070"/></jobhistlist>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/standard/s390x/_jobhistory?package=renamed&limit=1",
                r#"<jobhistlist><jobhist package="renamed" rev="2" code="succeeded" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" starttime="1769999000" endtime="1769999070"/></jobhistlist>"#);
        let client = crate::test_support::test_obs_client(&http);
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let target = spawn.build_target.as_ref().unwrap();
        let report = read_report(&spawn, target, 120).unwrap();
        let rows = inspect(
            geectl::obs::OBS_API_BASE,
            &client,
            target,
            &report.revision,
            &mut Inspection::new(&|| 120, 0),
        )
        .unwrap();
        let b = sample(report, target, rows.into(), 120, 110, None);
        assert_eq!(
            b.counts,
            Counts {
                pending: 1,
                running: 1,
                succeeded: 1,
                failed: 0,
                unknown: 2
            }
        );
        assert_eq!(
            b.rows
                .iter()
                .map(|r| (r.state.as_str(), r.revision_bound))
                .collect::<Vec<_>>(),
            [
                ("building", false),
                ("scheduled", false),
                ("succeeded", true),
                ("unknown", false),
                ("unknown", false)
            ]
        );
        assert_eq!(http.authed_gets().len(), 4 + MAX_JOB_READS);
    }

    #[test]
    fn unverified_worker_success_is_unknown() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let mut result = rows(&["succeeded"]);
        result[0].revision_bound = false;
        write(&spawn, 150, 'a', Some(result));
        let entry = q.entries()[0].clone();
        finish(&mut q, &entry, 160, &live());
        let b = q.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!((b.counts.succeeded, b.counts.unknown), (0, 1));
    }

    #[test]
    fn older_same_revision_report_cannot_replace_newer_poll_even_at_completion() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 180, &DownSet::default(), |_, _, _| {
            Some(rows(&["failed"]))
        });
        let original = lock_queue(&q).entries()[0].clone();
        assert_eq!(original.obs_build.as_ref().unwrap().observed_at, 180);
        write(&spawn, 150, 'a', Some(rows(&["succeeded"])));
        assert!(!refresh(&q, 200, &DownSet::default(), |_, _, _| panic!()));
        let mut q = lock_queue(&q);
        finish(&mut q, &original, 220, &live());
        assert_eq!(q.entries()[0].obs_build, original.obs_build);
    }

    #[test]
    fn tied_worker_success_cannot_clear_failure_on_refresh_or_completion() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 180, &DownSet::default(), |_, _, _| {
            Some(rows(&["failed"]))
        });
        write(&spawn, 180, 'a', Some(rows(&["succeeded"])));
        assert!(!refresh(&q, 181, &DownSet::default(), |_, _, _| panic!()));
        let mut q = lock_queue(&q);
        let entry = q.entries()[0].clone();
        finish(&mut q, &entry, 182, &live());
        let b = q.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!((b.counts.failed, b.counts.succeeded), (1, 0));
        assert!(b.rows[0].revision_bound);
    }

    #[test]
    fn tied_submission_marker_rechecks_the_new_revision_until_completion() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        let down = DownSet::default();
        refresh(&q, 180, &down, |_, _, _| Some(rows(&["failed"])));
        write(&spawn, 180, 'b', None);

        let mut polls = Vec::new();
        for now in [181, 182, 241, 301, 901] {
            refresh(&q, now, &down, |_, _, revision| {
                assert_eq!(revision, "b".repeat(32));
                let guard = q.try_lock().unwrap();
                let old = guard.entries()[0].obs_build.as_ref().unwrap();
                if polls.is_empty() {
                    assert_eq!(old.revision, "a".repeat(32));
                    assert_eq!(old.counts.failed, 1);
                    assert!(old.incomplete && old.stale(now));
                }
                polls.push(now);
                Some(rows(&["building"]))
            });
        }
        assert_eq!(polls, [181, 241, 301, 901]);
        let guard = lock_queue(&q);
        let b = guard.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(b.revision, "b".repeat(32));
        assert_eq!(
            (b.observed_at, b.counts.running, b.counts.failed),
            (901, 1, 0)
        );
        assert!(!b.stale(901));
    }

    #[test]
    fn completion_settles_same_second_revision_change() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 180, &DownSet::default(), |_, _, _| {
            Some(rows(&["succeeded"]))
        });
        write(&spawn, 180, 'b', Some(rows(&["failed"])));
        assert!(refresh(&q, 181, &DownSet::default(), |_, _, _| panic!()));
        assert!(!refresh(&q, 182, &DownSet::default(), |_, _, _| panic!()));
        let mut q = lock_queue(&q);
        let entry = q.entries()[0].clone();
        let prior = entry.obs_build.as_ref().unwrap();
        assert_eq!(prior.revision, "a".repeat(32));
        assert_eq!((prior.observed_at, prior.counts.succeeded), (180, 1));
        assert!(prior.incomplete && prior.stale(182));
        finish(&mut q, &entry, 182, &live());
        let b = q.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(b.revision, "b".repeat(32));
        assert!(!b.incomplete && !b.stale(182));
        assert_eq!((b.counts.failed, b.counts.succeeded), (1, 0));
    }

    #[test]
    fn malformed_target_is_not_also_missing() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["failed", "building"]))
        });
        write(&spawn, 130, 'a', Some(rows(&["", "succeeded"])));
        refresh(&q, 130, &DownSet::default(), |_, _, _| panic!());
        let guard = lock_queue(&q);
        let b = guard.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(
            (b.counts.failed, b.counts.succeeded, b.counts.unknown),
            (1, 1, 0)
        );
        assert_eq!((b.omitted, b.rows.len()), (0, 2));
        assert_eq!(b.rows[0].stale_observed_at, Some(120));
        assert!(b.incomplete);
    }

    #[test]
    fn building_does_not_forget_a_verified_success() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        for (now, at, state) in [
            (190, 190, "succeeded"),
            (200, 200, "building"),
            (201, 185, "failed"),
        ] {
            write(&spawn, at, 'a', Some(rows(&[state])));
            refresh(&q, now, &DownSet::default(), |_, _, _| panic!());
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        let mut queue = lock_queue(&q);
        let entry = queue.entries()[0].clone();
        finish(&mut queue, &entry, 202, &live());
        let b = queue.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(
            (b.counts.running, b.counts.failed, b.observed_at),
            (1, 0, 200)
        );
        assert!(!b.rows[0].revision_bound);
    }

    #[test]
    fn returning_revision_restores_unresolved_target_failure() {
        for completing in [false, true] {
            for replacement in [vec![], rows(&["unknown"])] {
                let dir = test_tempdir().unwrap();
                let mut queue = tmp_queue(dir.path());
                let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                let q = Mutex::new(queue);
                let down = DownSet::default();
                write(&spawn, 190, 'a', Some(rows(&["failed"])));
                refresh(&q, 190, &down, |_, _, _| panic!());
                write(&spawn, 200, 'b', Some(replacement));
                refresh(&q, 200, &down, |_, _, _| panic!());
                let b = reload_build(&q);
                assert_eq!(b.revision, "b".repeat(32));
                assert!(
                    b.incomplete
                        && b.counts.failed == 0
                        && b.rows.iter().all(|r| !r.revision_bound)
                );
                write(
                    &spawn,
                    195,
                    'a',
                    Some(vec![rows(&["unknown", "succeeded"]).pop().unwrap()]),
                );
                refresh_or_finish(&q, completing, 201);
                let b = reload_build(&q);
                assert_eq!(b.revision, "a".repeat(32));
                assert_eq!(
                    (b.counts.failed, b.counts.succeeded, b.counts.unknown),
                    (1, 1, 0)
                );
                assert!(b.rows.iter().any(|r| r.arch == "arch0"
                    && r.state == "failed"
                    && r.stale_observed_at == Some(190)));
                write(&spawn, 196, 'a', Some(rows(&["succeeded"])));
                refresh_or_finish(&q, completing, 202);
                assert_eq!(reload_build(&q).counts.failed, 0);
            }
        }
    }

    fn reload_build(q: &Mutex<Queue>) -> Observation {
        let mut queue = lock_queue(q);
        queue.save(&live()).unwrap();
        queue.load().unwrap();
        queue.entries()[0].obs_build.clone().unwrap()
    }

    fn refresh_or_finish(q: &Mutex<Queue>, completing: bool, now: u64) {
        if completing {
            let mut queue = lock_queue(q);
            let entry = queue.entries()[0].clone();
            finish(&mut queue, &entry, now, &live());
        } else {
            refresh(q, now, &DownSet::default(), |_, _, _| panic!());
        }
    }

    #[test]
    fn returning_partial_success_cannot_clear_evicted_failures() {
        for n in [MAX_ROWS + 1, MAX_ROWS, 2 * MAX_ROWS, 2 * MAX_ROWS + 1] {
            for completing in [false, true] {
                for substitute in [false, true] {
                    let dir = test_tempdir().unwrap();
                    let mut queue = tmp_queue(dir.path());
                    let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                    let q = Mutex::new(queue);
                    write(&spawn, 180, 'a', Some(rows(&vec!["failed"; n])));
                    refresh_or_finish(&q, false, 180);
                    let original = reload_build(&q);
                    assert_eq!(original.counts.failed, n);
                    for revision in ['b', 'c'] {
                        write(&spawn, 190, revision, Some(rows(&["unknown"])));
                        refresh_or_finish(&q, completing, 190);
                        let b = reload_build(&q);
                        assert!(b.incomplete && b.counts.failed == 0);
                        assert!(b.history.len() <= MAX_ROWS);
                    }
                    let hidden = reload_build(&q).history;
                    let mut partial = rows(&vec!["succeeded"; n]);
                    let absent = partial
                        .iter()
                        .position(|row| !hidden.iter().any(|r| r.same_target(row)))
                        .unwrap_or(n - 1);
                    if substitute {
                        partial[absent].repository = "other".into();
                    } else {
                        partial.remove(absent);
                    }
                    write(&spawn, 200, 'a', Some(partial));
                    refresh_or_finish(&q, completing, 200);
                    let b = reload_build(&q);
                    assert!(
                        b.incomplete && b.counts.failed + b.counts.unknown > 0,
                        "clean partial {n} {completing} {substitute}"
                    );
                    write(&spawn, 210, 'b', Some(vec![]));
                    refresh_or_finish(&q, false, 210);
                    reload_build(&q);
                    let mut full = rows(&vec!["succeeded"; n]);
                    full.reverse();
                    write(&spawn, 220, 'a', Some(full));
                    refresh_or_finish(&q, completing, 220);
                    let b = reload_build(&q);
                    assert!(!b.incomplete);
                    assert_eq!(
                        (b.counts.succeeded, b.counts.unknown, b.counts.failed),
                        (n, 0, 0)
                    );
                }
            }
        }
    }

    #[test]
    fn overflow_success_blocks_older_failure_through_completion() {
        for n in [MAX_ROWS + 1, MAX_ROWS, 2 * MAX_ROWS, 2 * MAX_ROWS + 1] {
            for completing in [false, true] {
                for at in [195, 200, 201] {
                    let dir = test_tempdir().unwrap();
                    let mut queue = tmp_queue(dir.path());
                    let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                    let q = Mutex::new(queue);
                    write(&spawn, 200, 'a', Some(rows(&vec!["succeeded"; n])));
                    refresh_or_finish(&q, false, 200);
                    let saved = reload_build(&q);
                    assert_eq!((saved.rows.len(), saved.omitted), (MAX_ROWS, n - MAX_ROWS));
                    let mut failure = rows(&["failed"]);
                    failure[0].arch = format!("arch{}", n - 1);
                    write(&spawn, at, 'a', Some(failure));
                    refresh_or_finish(&q, completing, 202);
                    let b = reload_build(&q);
                    assert_eq!(
                        b.counts.failed,
                        usize::from(at >= 200),
                        "{n} {at} {completing}"
                    );
                    assert_eq!(saved.history.len(), (n - MAX_ROWS).min(MAX_ROWS));
                    assert!(b.history.len() <= MAX_ROWS && b.rows.len() <= MAX_ROWS);
                    if at < 200 {
                        assert_eq!(b, saved);
                    }
                }
            }
        }
    }

    #[test]
    fn delayed_target_failure_cannot_lower_revision_watermark() {
        for partial in [false, true] {
            for completing in [false, true] {
                for at in [190, 200, 201] {
                    let dir = test_tempdir().unwrap();
                    let mut queue = tmp_queue(dir.path());
                    let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                    let q = Mutex::new(queue);
                    write(&spawn, 200, 'a', Some(rows(&["succeeded"])));
                    refresh_or_finish(&q, false, 200);
                    write(
                        &spawn,
                        185,
                        'a',
                        Some(vec![rows(&["unknown", "failed"]).pop().unwrap()]),
                    );
                    refresh_or_finish(&q, completing, 201);
                    let b = reload_build(&q);
                    assert_eq!(
                        (b.observed_at, b.counts.failed, b.counts.succeeded),
                        (185, 1, 1)
                    );
                    if partial {
                        write(&spawn, 210, 'c', Some(rows(&["unknown"])));
                        refresh_or_finish(&q, false, 210);
                        assert!(reload_build(&q).incomplete);
                    }
                    write(&spawn, at, 'b', Some(rows(&["succeeded"])));
                    refresh_or_finish(&q, completing, 211);
                    let saved = reload_build(&q);
                    let accepted = at > 200 || (at == 200 && completing);
                    assert_eq!(
                        saved.revision == "b".repeat(32),
                        accepted,
                        "{at} {partial} {completing}"
                    );
                    if !accepted {
                        let evidence = saved.evidence().unwrap();
                        assert_eq!(evidence.revision, "a".repeat(32));
                        assert_eq!(evidence.at, 200);
                    }
                    refresh_or_finish(&q, true, 212);
                    assert_eq!(reload_build(&q).revision == "b".repeat(32), at >= 200);
                }
            }
        }
    }

    #[test]
    fn watermark_survives_eviction_of_the_newest_target() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        write(&spawn, 200, 'a', Some(rows(&["succeeded"])));
        refresh_or_finish(&q, false, 200);
        let mut failures = rows(&["failed"; 2 * MAX_ROWS + 1]);
        failures.remove(0);
        write(&spawn, 185, 'a', Some(failures));
        refresh_or_finish(&q, false, 201);
        let b = reload_build(&q);
        assert_eq!((b.observed_at, b.evidence().unwrap().at), (185, 200));
        assert_eq!((b.rows.len(), b.history.len()), (MAX_ROWS, MAX_ROWS));
        assert!(b.rows.iter().chain(&b.history).all(|r| r.arch != "arch0"));
        for revision in ['a', 'b'] {
            write(&spawn, 195, revision, Some(rows(&["failed"])));
            refresh_or_finish(&q, true, 202);
            assert_eq!(reload_build(&q), b);
        }
        write(&spawn, 201, 'b', Some(rows(&["succeeded"])));
        refresh_or_finish(&q, true, 203);
        let next = reload_build(&q);
        assert_eq!(next.revision, "b".repeat(32));
        assert!(next.history.is_empty() && next.evicted_at.is_none());
    }

    #[test]
    fn hidden_history_is_bounded_and_expires_on_verified_revision_change() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        write(&spawn, 200, 'a', Some(rows(&["failed"])));
        refresh_or_finish(&q, false, 200);
        let mut many = rows(&["succeeded"; MAX_ROWS * 2]);
        many.remove(0);
        write(&spawn, 195, 'a', Some(many));
        refresh_or_finish(&q, false, 201);
        let b = reload_build(&q);
        assert_eq!((b.rows.len(), b.history.len()), (1, MAX_ROWS));
        for revision in ['b', 'c'] {
            write(&spawn, 202, revision, Some(rows(&["unknown"])));
            refresh_or_finish(&q, false, 202);
            let b = reload_build(&q);
            assert_eq!(b.history.len(), MAX_ROWS);
            assert!(
                b.history
                    .iter()
                    .any(|r| r.arch == "arch0" && r.state == "failed")
            );
            assert_eq!((b.counts.failed, b.counts.succeeded), (0, 0));
        }
        write(&spawn, 203, 'c', Some(rows(&["succeeded"])));
        refresh_or_finish(&q, true, 203);
        let b = reload_build(&q);
        assert!(b.history.is_empty());
        assert_eq!((b.counts.failed, b.counts.succeeded), (0, 1));
    }

    #[test]
    fn delayed_success_for_absent_target_orders_later_reports() {
        for completing in [false, true] {
            for at in [193, 195, 196] {
                let dir = test_tempdir().unwrap();
                let mut queue = tmp_queue(dir.path());
                let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                let q = Mutex::new(queue);
                write(&spawn, 200, 'a', Some(rows(&["building"])));
                refresh_or_finish(&q, false, 200);
                let publish = |at, state| {
                    write(
                        &spawn,
                        at,
                        'a',
                        Some(vec![rows(&["unknown", state]).pop().unwrap()]),
                    )
                };
                publish(195, "succeeded");
                refresh_or_finish(&q, completing, 201);
                let b = reload_build(&q);
                assert_eq!((b.observed_at, b.counts.running, b.rows.len()), (200, 1, 1));
                publish(at, "failed");
                refresh_or_finish(&q, completing, 202);
                let b = reload_build(&q);
                assert_eq!(b.counts.failed, usize::from(at >= 195));
                if at < 195 {
                    assert_eq!(b.observed_at, 200);
                }
            }
        }
    }

    #[test]
    fn delayed_success_advances_history_without_replacing_newer_activity() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        for (at, state) in [
            (190, "succeeded"),
            (200, "building"),
            (195, "succeeded"),
            (193, "failed"),
        ] {
            write(&spawn, at, 'a', Some(rows(&[state])));
            refresh(&q, 201, &DownSet::default(), |_, _, _| panic!());
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        let mut queue = lock_queue(&q);
        let entry = queue.entries()[0].clone();
        let b = entry.obs_build.as_ref().unwrap();
        assert_eq!(
            (b.observed_at, b.counts.running, b.counts.failed),
            (200, 1, 0)
        );
        write(&spawn, 196, 'a', Some(rows(&["failed"])));
        finish(&mut queue, &entry, 202, &live());
        assert_eq!(
            queue.entries()[0].obs_build.as_ref().unwrap().counts.failed,
            1
        );
    }

    #[test]
    fn target_history_survives_partial_inspections_in_either_arrival_order() {
        for state in ["", "missing", "unknown", "building", "scheduled"] {
            for (prior, later) in [("succeeded", "failed"), ("failed", "succeeded")] {
                for at in [185, 190, 195] {
                    let serial = partial_then_verified(false, state, prior, later, at);
                    let concurrent = partial_then_verified(true, state, prior, later, at);
                    assert_eq!(serial, concurrent, "{state} {prior} {at}");
                    let failed = if at == 190 {
                        true
                    } else if at > 190 {
                        later == "failed"
                    } else {
                        prior == "failed"
                    };
                    assert_eq!(
                        serial.counts.failed,
                        usize::from(failed),
                        "{state} {prior} {at}"
                    );
                    assert_eq!(serial.rows.len() + serial.omitted, 2);
                    assert_eq!(serial.rows.iter().filter(|r| r.arch == "arch0").count(), 1);
                }
            }
        }
    }

    fn partial_then_verified(
        concurrent: bool,
        state: &str,
        prior: &str,
        later: &str,
        at: u64,
    ) -> Observation {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        write(&spawn, 190, 'a', Some(rows(&[prior])));
        refresh(&q, 190, &down, |_, _, _| panic!());
        write(&spawn, 180, 'a', None);
        let publish = || write(&spawn, at, 'a', Some(rows(&[later])));
        refresh(&q, 200, &down, |_, _, _| {
            if concurrent {
                publish();
            }
            let mut partial = rows(&[state, "succeeded"]);
            if state == "missing" {
                partial.remove(0);
            }
            Some(partial)
        });
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        if !concurrent {
            publish();
        }
        refresh(&q, 201, &down, |_, _, _| panic!());
        let mut queue = lock_queue(&q);
        let entry = queue.entries()[0].clone();
        finish(&mut queue, &entry, 202, &live());
        let b = queue.entries()[0].obs_build.clone().unwrap();
        assert_eq!(entry.obs_build.as_ref(), Some(&b));
        b
    }

    #[test]
    fn stored_build_bounds_apply_before_raw_entry_serialization() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["building"]))
        });
        let mut value = serde_json::to_value(&lock_queue(&q).entries()[0]).unwrap();
        let row = value["obs_build"]["rows"][0].clone();
        value["obs_build"]["rows"] = serde_json::json!(vec![row; 40]);
        value["obs_build"]["url"] = "https://build.opensuse.org/package/show/wrong/target".into();
        let load = |v| serde_json::from_value::<QueueEntry>(v).unwrap().obs_build;
        let b = load(value.clone()).unwrap();
        assert_eq!((b.rows.len(), b.omitted), (32, 8));
        assert!(b.url.is_none());
        for field in ["revision", "instance", "project", "package", "run_id"] {
            let mut bad = value.clone();
            bad["obs_build"][field] = "x".repeat(4096).into();
            assert!(load(bad).is_none(), "{field}");
        }
        value["obs_build"]["rows"][0]["arch"] = "x".repeat(129).into();
        let b = load(value).unwrap();
        assert_eq!((b.rows.len(), b.omitted), (32, 8));
        assert!(b.incomplete && b.rows.iter().all(|r| r.arch.len() <= 128));
    }

    #[test]
    fn partial_reads_preserve_target_floor_without_counting_overlap_twice() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["succeeded"; 40]))
        });
        for (now, index) in [(160, 0), (200, 35), (240, 35)] {
            let mut input = rows(&["building"]);
            input[0].arch = format!("arch{index}");
            write(&spawn, now, 'a', Some(input));
            refresh(&q, now, &DownSet::default(), |_, _, _| panic!());
            let guard = lock_queue(&q);
            let b = guard.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!((b.counts.running, b.counts.unknown, b.omitted), (1, 39, 8));
            assert!(b.incomplete);
        }
    }

    #[test]
    fn invalid_spawn_targets_are_not_polled_or_echoed() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let value = serde_json::to_value(&q.entries()[0]).unwrap();
        assert!(active(&serde_json::from_value(value.clone()).unwrap()));
        for (key, bad) in [
            ("instance", String::new()),
            ("project", "x".repeat(513)),
            ("package", String::new()),
            ("server", "A".repeat(64)),
            ("server", "a".repeat(63)),
            ("server", "z".repeat(64)),
        ] {
            let mut v = value.clone();
            v["spawn_record"]["build_target"][key] = bad.into();
            let entry: QueueEntry = serde_json::from_value(v).unwrap();
            assert!(!active(&entry), "{key}");
            assert!(
                serde_json::to_value(entry).unwrap()["spawn_record"]
                    .get("build_target")
                    .is_none()
            );
        }
    }

    #[test]
    fn queue_reload_rejects_misattribution_before_serving_raw_entries() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["failed"]))
        });
        let mut q = lock_queue(&q);
        let mut entry = serde_json::to_value(&q.entries()[0]).unwrap();
        let mut reload = |value: &serde_json::Value| {
            fs::write(
                dir.path().join("queue.json"),
                serde_json::to_vec(&[value]).unwrap(),
            )
            .unwrap();
            q.load().unwrap();
            q.entries()[0].obs_build.clone()
        };
        assert!(reload(&entry).unwrap().url.is_some());
        entry["spawn_record"]["build_target"]["server"] = server("https://private.example").into();
        assert!(reload(&entry).unwrap().url.is_none());
        entry["spawn_record"]["run_id"] = "replacement".into();
        assert!(reload(&entry).is_none());
    }

    #[test]
    fn stored_counts_and_revision_flags_must_agree_with_retained_evidence() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["succeeded", "failed", "building", "scheduled"]))
        });
        let value = serde_json::to_value(&lock_queue(&q).entries()[0]).unwrap();
        let load = |v| {
            serde_json::from_value::<QueueEntry>(v)
                .unwrap()
                .obs_build
                .unwrap()
        };
        assert!(!load(value.clone()).incomplete);
        for n in [2, usize::MAX] {
            let mut v = value.clone();
            v["obs_build"]["counts"]["succeeded"] = n.into();
            let b = load(v);
            assert!(b.incomplete);
            assert_eq!(b.counts.succeeded, 1);
        }
        let mut v = value.clone();
        v["obs_build"]["counts"]["succeeded"] = 2.into();
        v["obs_build"]["counts"]["failed"] = 0.into();
        let b = load(v);
        assert!(b.incomplete && b.counts.failed == 1);
        let mut v = value.clone();
        v["obs_build"]["omitted"] = usize::MAX.into();
        assert!(load(v).incomplete);
        let mut v = value;
        for row in v["obs_build"]["rows"].as_array_mut().unwrap() {
            row["revision_bound"] = (!row["revision_bound"].as_bool().unwrap()).into();
        }
        let b = load(v);
        assert!(b.incomplete && b.rows.iter().all(|r| !r.revision_bound));
        assert_eq!(
            (b.counts.failed, b.counts.succeeded, b.counts.unknown),
            (0, 0, 2)
        );
        assert_eq!(b.rows[0].state, "unknown");
    }

    #[test]
    fn partial_failure_keeps_missing_target_and_original_time_across_polls() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["building", "succeeded"]))
        });
        for at in [160, 200] {
            write(&spawn, at, 'a', Some(rows(&["failed"])));
            refresh(&q, at, &DownSet::default(), |_, _, _| panic!());
            let q = lock_queue(&q);
            let b = q.entries()[0].obs_build.as_ref().unwrap();
            assert!(b.incomplete && b.stale(at));
            assert_eq!(
                (b.counts.failed, b.counts.unknown, b.counts.succeeded),
                (1, 1, 0)
            );
            assert_eq!(b.rows[0].state, "failed");
            assert_eq!(b.rows[1].state, "succeeded");
            assert_eq!(b.rows[1].stale_observed_at, Some(120));
            let loaded: QueueEntry =
                serde_json::from_value(serde_json::to_value(&q.entries()[0]).unwrap()).unwrap();
            assert_eq!(loaded.obs_build.as_ref(), Some(b));
        }
    }

    #[test]
    fn paced_unlocked_poll_preserves_last_sample_and_final_failure() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        add(&mut q, dir.path(), "other", "https://private.example");
        let q = Mutex::new(q);
        let down = DownSet::default();
        let mut calls = 0;
        for now in [120, 121, 180, 240] {
            refresh(&q, now, &down, |entry, t, _| {
                assert!(q.try_lock().is_ok());
                assert_eq!(t.instance, entry.instance);
                assert_eq!(t.package, "renamed");
                calls += 1;
                (now == 120).then(|| {
                    rows(&[
                        "scheduled",
                        "building",
                        "succeeded",
                        "failed",
                        "disabled",
                        "excluded",
                    ])
                })
            });
        }
        assert_eq!(calls, 4);
        let mut q = lock_queue(&q);
        for entry in q.entries() {
            let b = entry.obs_build.as_ref().unwrap();
            assert_eq!(b.observed_at, 120);
            assert!(b.incomplete);
            assert_eq!(b.url.is_some(), entry.instance == "public");
            assert_eq!(
                b.counts,
                Counts {
                    pending: 1,
                    running: 1,
                    succeeded: 1,
                    failed: 1,
                    unknown: 2
                }
            );
        }
        let entry = q.find_for("factory-name", "public").unwrap().clone();
        write(&spawn, 250, 'a', Some(rows(&["failed"])));
        finish(&mut q, &entry, 260, &live());
        let after = q.find_for("factory-name", "public").unwrap();
        assert_eq!(after.obs_build.as_ref().unwrap().counts.failed, 2);
        assert_eq!(after.gate_stamp, entry.gate_stamp);
    }

    #[test]
    fn delayed_success_before_marker_cannot_replace_first_inspection() {
        check_delayed_success(false);
    }

    #[test]
    fn delayed_success_before_marker_cannot_replace_inspection_after_prior_success() {
        check_delayed_success(true);
    }

    fn check_delayed_success(with_prior: bool) {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        let down = DownSet::default();
        if with_prior {
            refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
        }
        write(&spawn, 180, 'a', None);
        assert!(refresh(&q, 190, &down, |_, _, revision| {
            assert_eq!(revision, "a".repeat(32));
            write(&spawn, 170, 'a', Some(rows(&["succeeded"])));
            Some(rows(&["failed"]))
        }));
        let expected = lock_queue(&q).entries()[0].obs_build.clone().unwrap();
        assert_eq!((expected.counts.failed, expected.counts.succeeded), (1, 0));
        assert_eq!((expected.submitted_at, expected.observed_at), (180, 190));
        assert!(expected.rows[0].revision_bound && !expected.incomplete);
        assert!(!refresh(&q, 250, &down, |_, _, _| panic!()));
        let mut q = lock_queue(&q);
        let entry = q.entries()[0].clone();
        assert_eq!(entry.obs_build.as_ref(), Some(&expected));
        finish(&mut q, &entry, 251, &live());
        assert_eq!(q.entries()[0].obs_build.as_ref(), Some(&expected));
    }

    #[test]
    fn down_obs_cannot_lose_a_submission_on_refresh_or_completion() {
        use crate::sources::registry::{ForgePoll, PollOutcome};
        let down = DownSet::from_outcomes(&[ForgePoll {
            forge: ForgeKind::Obs,
            instance: "public".into(),
            outcome: PollOutcome::SkippedDown {
                reason: "offline".into(),
            },
        }]);
        for completing in [false, true] {
            for prior in [Some("succeeded"), Some("unknown"), None] {
                for revision in ['b', 'a'] {
                    let dir = test_tempdir().unwrap();
                    let mut q = tmp_queue(dir.path());
                    let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
                    let q = Mutex::new(q);
                    if let Some(state) = prior {
                        refresh(&q, 120, &DownSet::default(), |_, _, _| Some(rows(&[state])));
                    }
                    write(&spawn, 180, revision, None);
                    let changed = refresh(&q, 180, &down, |_, _, _| panic!());
                    check_skipped_marker(&q, &spawn, completing, prior);
                    assert!(changed);
                }
            }
        }
    }

    fn check_skipped_marker(
        q: &Mutex<Queue>,
        spawn: &SpawnRecord,
        completing: bool,
        prior: Option<&str>,
    ) {
        {
            let mut queue = lock_queue(q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        write(spawn, 170, 'a', Some(rows(&["succeeded"])));
        if completing {
            let mut queue = lock_queue(q);
            let entry = queue.find_for("factory-name", "public").unwrap().clone();
            finish(&mut queue, &entry, 191, &live());
        } else {
            refresh(q, 191, &DownSet::default(), |_, _, _| None);
        }
        let guard = lock_queue(q);
        let stored = guard
            .find_for("factory-name", "public")
            .unwrap()
            .obs_build
            .as_ref();
        if let Some(state) = prior {
            let old = stored.unwrap();
            assert_eq!(old.observed_at, 120);
            assert_eq!(old.revision, "a".repeat(32));
            assert_eq!(old.rows[0].state, state);
            assert!(old.incomplete);
        } else {
            assert!(stored.is_none());
        }
    }

    #[test]
    fn marker_seen_in_cooldown_or_at_completion_survives_reload() {
        for completing in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            write(&spawn, 150, 'a', None);
            if completing {
                let mut queue = lock_queue(&q);
                let entry = queue.entries()[0].clone();
                finish(&mut queue, &entry, 150, &live());
            } else {
                assert!(refresh(&q, 150, &down, |_, _, _| panic!()));
                assert!(!refresh(&q, 151, &down, |_, _, _| panic!()));
            }
            write(&spawn, 140, 'a', Some(rows(&["failed"])));
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            let entry = queue.entries()[0].clone();
            finish(&mut queue, &entry, 160, &live());
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(
                (b.observed_at, b.checked_at, b.submitted_at),
                (120, 120, 110)
            );
            assert!(b.incomplete && b.counts.succeeded == 1);
        }
    }

    #[test]
    fn rechecked_marker_survives_without_evidence_and_resets_on_new_run() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        assert!(refresh(&q, 180, &down, |_, _, _| {
            write(&spawn, 180, 'b', None);
            Some(rows(&["succeeded"]))
        }));
        check_skipped_marker(&q, &spawn, false, None);
        check_skipped_marker(&q, &spawn, true, None);
        write(&spawn, 180, 'a', Some(rows(&["succeeded"])));
        assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
        write(&spawn, 180, 'b', None);
        assert!(refresh(&q, 192, &down, |_, _, revision| {
            assert_eq!(revision, "b".repeat(32));
            Some(rows(&["failed"]))
        }));
        let mut queue = lock_queue(&q);
        assert_eq!(
            queue.entries()[0].obs_build.as_ref().unwrap().counts.failed,
            1
        );
        queue
            .clear_spawn_for("factory-name", "public", &live())
            .unwrap();
        spawn.run_id = "next".into();
        queue
            .record_spawn_for("factory-name", "public", spawn.clone(), &live())
            .unwrap();
        write(&spawn, 170, 'a', Some(rows(&["succeeded"])));
        let entry = queue.entries()[0].clone();
        finish(&mut queue, &entry, 193, &live());
        assert_eq!(
            queue.entries()[0].obs_build.as_ref().unwrap().run_id,
            "next"
        );
    }

    #[test]
    fn marker_only_update_guards_against_an_in_flight_sample() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        refresh(&q, 180, &DownSet::default(), |entry, _, _| {
            write(&spawn, 180, 'b', None);
            finish(&mut lock_queue(&q), entry, 180, &live());
            write(&spawn, 110, 'a', None);
            Some(rows(&["succeeded"]))
        });
        check_skipped_marker(&q, &spawn, false, None);
    }

    #[test]
    fn budget_exhaustion_cannot_lose_a_submission() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            Some(rows(&["succeeded"]))
        });
        for i in 0..MAX_POLLS {
            add(
                &mut lock_queue(&q),
                dir.path(),
                &format!("other{i}"),
                &format!("https://other{i}.example"),
            );
        }
        write(&spawn, 180, 'b', None);
        let mut calls = 0;
        refresh(&q, 180, &DownSet::default(), |entry, _, _| {
            assert_ne!(entry.instance, "public");
            calls += 1;
            Some(rows(&["building"]))
        });
        assert_eq!(calls, MAX_POLLS);
        check_skipped_marker(&q, &spawn, false, Some("succeeded"));
        check_skipped_marker(&q, &spawn, true, Some("succeeded"));
    }

    #[test]
    fn refresh_rejects_delayed_prior_revision_after_marker_change() {
        check_cross_revision_floor(false);
    }

    #[test]
    fn completion_rejects_delayed_prior_revision_after_marker_change() {
        check_cross_revision_floor(true);
    }

    fn check_cross_revision_floor(completing: bool) {
        for (prior, empty) in [(true, false), (false, false), (true, true), (false, true)] {
            let dir = test_tempdir().unwrap();
            let mut q = tmp_queue(dir.path());
            let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(q);
            let down = DownSet::default();
            if prior {
                refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            }
            write(&spawn, 180, 'b', None);
            refresh(&q, 190, &down, |_, _, revision| {
                assert_eq!(revision, "b".repeat(32));
                write(&spawn, 170, 'a', Some(rows(&["succeeded"])));
                (!empty).then(|| rows(&["failed"]))
            });
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
            }
            if completing {
                let mut queue = lock_queue(&q);
                let entry = queue.entries()[0].clone();
                finish(&mut queue, &entry, 191, &live());
            } else {
                refresh(&q, 191, &down, |_, _, _| panic!());
            }
            {
                let queue = lock_queue(&q);
                let b = queue.entries()[0].obs_build.as_ref().unwrap();
                assert_eq!(b.revision, "b".repeat(32));
                assert_eq!((b.submitted_at, b.observed_at), (180, 190));
                assert_eq!(b.incomplete, empty);
                assert_eq!(
                    (b.counts.failed, b.counts.succeeded),
                    (usize::from(!empty), 0)
                );
            }
            write(&spawn, 200, 'c', Some(rows(&["succeeded"])));
            refresh(&q, 201, &down, |_, _, _| panic!());
            let queue = lock_queue(&q);
            let c = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(c.revision, "c".repeat(32));
            assert_eq!((c.observed_at, c.counts.succeeded), (200, 1));
        }
    }

    #[test]
    fn refresh_accepts_late_failure_after_unavailable_job_history() {
        check_unavailable_history(false);
    }

    #[test]
    fn completion_accepts_late_failure_after_unavailable_job_history() {
        check_unavailable_history(true);
    }

    fn check_unavailable_history(completing: bool) {
        let base = "https://api.opensuse.org";
        let http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/home:me:branches:foo/renamed",
                  r#"<directory name="renamed" rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>"#)
            .with("https://api.opensuse.org/build/home:me:branches:foo/_result?package=renamed&multibuild=1",
                  r#"<resultlist state="token">
                  <result project="home:me:branches:foo" repository="standard" arch="arch0" code="published"><status package="renamed" code="succeeded"/></result>
                  </resultlist>"#);
        let client = crate::test_support::test_obs_client(&http);
        for prior in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", base);
            let q = Mutex::new(queue);
            let down = DownSet::default();
            if prior {
                refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            }
            write(&spawn, 180, 'a', None);
            refresh_with_clock(
                &q,
                || 190,
                &down,
                |_, target, revision, next| inspect(base, &client, target, revision, next),
                &live(),
            );
            assert!(
                http.authed_gets()
                    .iter()
                    .any(|url| url.contains("_jobhistory"))
            );
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                let b = queue.entries()[0].obs_build.as_ref().unwrap();
                assert_eq!(
                    (b.checked_at, b.submitted_at, b.counts.unknown),
                    (190, 180, 1)
                );
                assert_eq!(b.rows[0].stale_observed_at, prior.then_some(120));
            }
            assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
            write(&spawn, 179, 'a', Some(rows(&["succeeded"])));
            assert!(!refresh(&q, 192, &down, |_, _, _| panic!()));
            write(&spawn, 185, 'a', Some(rows(&["failed"])));
            if completing {
                let mut queue = lock_queue(&q);
                let entry = queue.entries()[0].clone();
                finish(&mut queue, &entry, 193, &live());
            } else {
                refresh(&q, 193, &down, |_, _, _| panic!());
            }
            let queue = lock_queue(&q);
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(
                (b.observed_at, b.checked_at, b.counts.failed),
                (185, 190, 1)
            );
            assert!(b.rows[0].revision_bound && !b.incomplete);
        }
    }

    #[test]
    fn unknown_poll_preserves_previous_failure_ordering_across_reload() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        refresh(&q, 120, &down, |_, _, _| Some(rows(&["failed"])));
        refresh(&q, 190, &down, |_, _, _| Some(rows(&["unknown"])));
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        for at in [119, 120] {
            write(&spawn, at, 'a', Some(rows(&["succeeded"])));
            assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
        }
        write(&spawn, 121, 'a', Some(rows(&["succeeded"])));
        assert!(refresh(&q, 192, &down, |_, _, _| panic!()));
        let queue = lock_queue(&q);
        let b = queue.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(
            (b.observed_at, b.checked_at, b.counts.succeeded),
            (121, 190, 1)
        );
    }

    #[test]
    fn partial_inspection_orders_by_evidence_even_beyond_retention() {
        for verified in [None, Some(0), Some(MAX_ROWS)] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            write(&spawn, 180, 'a', None);
            refresh(&q, 190, &down, |_, _, _| {
                let mut codes = ["unknown"; MAX_ROWS + 1];
                if let Some(i) = verified {
                    codes[i] = "succeeded";
                }
                Some(rows(&codes))
            });
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
            }
            write(&spawn, 185, 'a', Some(rows(&["failed"])));
            refresh(&q, 191, &down, |_, _, _| panic!());
            let guard = lock_queue(&q);
            let b = guard.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(b.observed_at, if verified == Some(0) { 190 } else { 185 });
            assert_eq!(b.counts.failed, usize::from(verified != Some(0)));
            assert_eq!(b.counts.succeeded, usize::from(verified.is_some()));
            assert!(b.incomplete && b.omitted == 1);
        }
    }

    #[test]
    fn refresh_preserves_failure_order_across_unknown_revision() {
        check_unknown_revision(false);
    }

    #[test]
    fn completion_preserves_failure_order_across_unknown_revision() {
        check_unknown_revision(true);
    }

    fn check_unknown_revision(completing: bool) {
        for codes in [&["unknown"][..], &[]] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 180, &down, |_, _, _| Some(rows(&["failed"])));
            write(&spawn, 190, 'b', Some(rows(codes)));
            refresh(&q, 190, &down, |_, _, _| panic!());
            let saved = {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                queue.entries()[0].obs_build.clone().unwrap()
            };
            assert!(saved.incomplete);
            assert_eq!(saved.submitted_at, 110);
            assert_eq!(saved.revision, "b".repeat(32));
            let evidence = saved.evidence().unwrap();
            assert_eq!(evidence.revision, "a".repeat(32));
            assert!(evidence.failed && evidence.at == 180);
            for at in [170, 180] {
                write(&spawn, at, 'a', Some(rows(&["succeeded"])));
                if completing {
                    let mut queue = lock_queue(&q);
                    let entry = queue.entries()[0].clone();
                    finish(&mut queue, &entry, 191, &live());
                } else {
                    refresh(&q, 191, &down, |_, _, _| panic!());
                }
                assert_eq!(lock_queue(&q).entries()[0].obs_build.as_ref(), Some(&saved));
            }
            write(&spawn, 185, 'a', Some(rows(&["succeeded"])));
            assert!(refresh(&q, 192, &down, |_, _, _| panic!()));
            let guard = lock_queue(&q);
            let b = guard.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!((b.observed_at, b.counts.succeeded), (185, 1));
        }
    }

    #[test]
    fn empty_replacement_during_inspection_retains_verified_history() {
        check_replacement_history(&[]);
    }

    #[test]
    fn unknown_replacement_during_inspection_retains_verified_history() {
        check_replacement_history(&["unknown"]);
    }

    #[test]
    fn deferred_worker_evidence_retains_verified_inspection() {
        for state in ["succeeded", "failed", "building"] {
            for completing in [false, true] {
                for prior in [false, true] {
                    check_replacement_at(&[state], completing, 180, prior);
                }
            }
        }
    }

    #[test]
    fn conflicting_replacement_retains_verified_inspection_in_both_orders() {
        check_replacement_history(&["succeeded", "unknown"]);
        check_replacement_history(&["unknown", "succeeded"]);
    }

    fn one_target(codes: &[&str]) -> Vec<Row> {
        let mut result = rows(codes);
        for row in &mut result {
            row.arch = "arch0".into();
        }
        result
    }

    fn check_replacement_history(codes: &[&str]) {
        for completing in [false, true] {
            for at in [179, 180, 181, 185, 190] {
                check_replacement_at(codes, completing, at, false);
            }
            check_replacement_at(codes, completing, 180, true);
        }
    }

    fn check_replacement_at(codes: &[&str], completing: bool, at: u64, prior: bool) {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        if prior {
            refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
        }
        write(&spawn, 180, 'a', None);
        let clock = std::cell::Cell::new(180);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, revision, _| {
                assert_eq!(revision, "a".repeat(32));
                write(&spawn, at, 'b', Some(one_target(codes)));
                clock.set(190);
                Some(rows(&["failed"]))
            },
            &live(),
        );
        let saved = {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
            queue.entries()[0].obs_build.clone().unwrap()
        };
        assert_eq!(saved.submitted_at, 180);
        assert_eq!(saved.revision, "a".repeat(32));
        assert_eq!((saved.observed_at, saved.counts.failed), (190, 1));
        assert_eq!(saved.incomplete, at == 190);
        for at in [182, 190] {
            write(&spawn, at, 'a', Some(rows(&["succeeded"])));
            if completing {
                let mut queue = lock_queue(&q);
                let entry = queue.entries()[0].clone();
                finish(&mut queue, &entry, 191, &live());
            } else {
                refresh(&q, 191, &down, |_, _, _| panic!());
            }
            assert_eq!(lock_queue(&q).entries()[0].obs_build.as_ref(), Some(&saved));
        }
        let evidence = saved.evidence().unwrap();
        assert_eq!(evidence.revision, "a".repeat(32));
        assert!(evidence.failed && evidence.at == 190);
        write(&spawn, 192, 'b', Some(rows(&["succeeded"])));
        assert!(refresh(&q, 192, &down, |_, _, _| panic!()));
        let guard = lock_queue(&q);
        let b = guard.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!((b.observed_at, b.counts.succeeded), (192, 1));
        assert!(b.prior_evidence.is_none());
    }

    #[test]
    fn duplicate_targets_preserve_verified_failure_in_either_order() {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let target = spawn.build_target.as_ref().unwrap();
        for other in ["succeeded", "unknown", "building", "failed"] {
            for codes in [[other, "failed"], ["failed", other]] {
                let mut duplicates = rows(&codes);
                duplicates[1].arch = duplicates[0].arch.clone();
                let report = read_report(&spawn, target, 120).unwrap();
                let b = sample(report, target, duplicates.into(), 120, 110, None);
                assert_eq!(b.counts.failed, 1, "{codes:?}");
                assert_eq!((b.counts.succeeded, b.counts.unknown, b.omitted), (0, 0, 0));
                assert_eq!(b.rows.len(), 1);
                assert!(b.incomplete && b.rows[0].revision_bound);
                assert_eq!(b.rows[0].state, "failed");
            }
        }
    }

    #[test]
    fn unknown_worker_during_inspection_cannot_hide_verified_failure() {
        for codes in [
            &["unknown"][..],
            &[],
            &["succeeded", "unknown"],
            &["unknown", "succeeded"],
        ] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            write(&spawn, 180, 'a', None);
            let clock = std::cell::Cell::new(180);
            refresh_with_clock(
                &q,
                || clock.get(),
                &down,
                |_, _, revision, next| {
                    assert_eq!(revision, "a".repeat(32));
                    write(&spawn, 185, 'a', Some(one_target(codes)));
                    next.next_job = 3;
                    clock.set(190);
                    Some(rows(&["failed"]))
                },
                &live(),
            );
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
            }
            assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
            let mut queue = lock_queue(&q);
            let entry = queue.entries()[0].clone();
            let b = entry.obs_build.as_ref().unwrap();
            assert_eq!(
                (b.counts.failed, b.observed_at, b.submitted_at),
                (1, 190, 180)
            );
            assert!(b.rows[0].revision_bound && !b.incomplete);
            assert_eq!(b.next_job, 3);
            finish(&mut queue, &entry, 192, &live());
            assert_eq!(queue.entries()[0].obs_build.as_ref(), Some(b));
        }
    }

    #[test]
    fn late_failure_after_empty_worker_report() {
        check_late_worker_failure(None);
    }

    #[test]
    fn late_failure_after_unknown_worker_report() {
        check_late_worker_failure(Some("unknown"));
    }

    #[test]
    fn late_failure_after_verified_worker_report() {
        check_late_worker_failure(Some("succeeded"));
    }

    fn check_late_worker_failure(state: Option<&str>) {
        for completing in [false, true] {
            for prior in [false, true] {
                let dir = test_tempdir().unwrap();
                let mut queue = tmp_queue(dir.path());
                let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                let q = Mutex::new(queue);
                let down = DownSet::default();
                if prior {
                    refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
                }
                write(&spawn, 180, 'a', None);
                refresh(&q, 180, &down, |_, _, _| None);
                write(&spawn, 190, 'a', Some(rows(state.as_slice())));
                refresh(&q, 190, &down, |_, _, _| panic!());
                {
                    let mut queue = lock_queue(&q);
                    queue.save(&live()).unwrap();
                    queue.load().unwrap();
                }
                write(&spawn, 185, 'a', Some(rows(&["failed"])));
                if completing {
                    let mut queue = lock_queue(&q);
                    let entry = queue.entries()[0].clone();
                    finish(&mut queue, &entry, 191, &live());
                } else {
                    refresh(&q, 191, &down, |_, _, _| panic!());
                }
                {
                    let guard = lock_queue(&q);
                    let b = guard.entries()[0].obs_build.as_ref().unwrap();
                    let known = state == Some("succeeded");
                    assert_eq!(
                        b.counts.failed,
                        usize::from(!known),
                        "{state:?}, prior={prior}"
                    );
                    assert_eq!(b.observed_at, if known { 190 } else { 185 });
                    assert_eq!((b.submitted_at, b.checked_at), (180, 190));
                    assert!(b.rows[0].revision_bound && !b.incomplete);
                }
                write(&spawn, 195, 'a', None);
                assert!(refresh(&q, 195, &down, |_, _, _| panic!()));
                write(&spawn, 194, 'a', Some(rows(&["succeeded"])));
                assert!(!refresh(&q, 196, &down, |_, _, _| panic!()));
            }
        }
    }

    #[test]
    fn refresh_accepts_late_failure_after_empty_inspection() {
        check_late_failure(false);
    }

    #[test]
    fn completion_accepts_late_failure_after_empty_inspection() {
        check_late_failure(true);
    }

    fn check_late_failure(completing: bool) {
        for empty in [true, false] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            write(&spawn, 180, 'a', None);
            refresh(&q, 190, &down, |_, _, _| {
                (!empty).then(|| rows(&["succeeded"]))
            });
            {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
            }
            assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
            write(&spawn, 179, 'a', Some(rows(&["succeeded"])));
            assert!(!refresh(&q, 192, &down, |_, _, _| panic!()));
            write(&spawn, 185, 'a', Some(rows(&["failed"])));
            if completing {
                let mut queue = lock_queue(&q);
                let entry = queue.entries()[0].clone();
                finish(&mut queue, &entry, 193, &live());
            } else {
                refresh(&q, 193, &down, |_, _, _| panic!());
            }
            let guard = lock_queue(&q);
            let b = guard.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(b.observed_at, if empty { 185 } else { 190 });
            assert_eq!(b.checked_at, 190);
            assert_eq!(b.counts.failed, usize::from(empty));
            assert!(b.rows[0].revision_bound && !b.incomplete);
        }
    }

    #[test]
    fn empty_inspection_retains_marker_floor_over_older_evidence() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        let down = DownSet::default();
        refresh(&q, 120, &down, |_, _, _| Some(rows(&["failed"])));
        write(&spawn, 180, 'a', None);
        refresh(&q, 190, &down, |_, _, _| {
            write(&spawn, 170, 'a', Some(rows(&["succeeded"])));
            None
        });
        assert!(!refresh(&q, 250, &down, |_, _, _| panic!()));
        let guard = lock_queue(&q);
        let b = guard.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!((b.observed_at, b.submitted_at), (120, 180));
        assert!(b.incomplete && b.counts.failed == 1);
    }

    #[test]
    fn tied_cross_revision_success_waits_for_completion_in_both_arrival_orders() {
        let serial = inspection_then_report(false, &["failed"], 'b', 190, &["succeeded"]);
        assert_eq!(serial.0.revision, "a".repeat(32));
        assert!(serial.0.incomplete && serial.0.counts.failed == 1);
        assert_eq!(serial.1.revision, "b".repeat(32));
        assert_eq!(serial.1.counts.succeeded, 1);
        assert_eq!(
            inspection_then_report(true, &["failed"], 'b', 190, &["succeeded"]),
            serial
        );
    }

    #[test]
    fn building_inspection_rejects_older_cross_revision_success() {
        check_building_inspection(185);
    }

    #[test]
    fn building_inspection_defers_tied_cross_revision_success() {
        check_building_inspection(190);
    }

    fn check_building_inspection(at: u64) {
        let serial = inspection_then_report(false, &["building"], 'b', at, &["succeeded"]);
        assert_eq!(serial.0.revision, "a".repeat(32));
        assert_eq!((serial.0.observed_at, serial.0.counts.running), (190, 1));
        assert_eq!(serial.0.incomplete, at == 190);
        assert_eq!(serial.1.counts.succeeded, usize::from(at == 190));
        assert_eq!(
            inspection_then_report(true, &["building"], 'b', at, &["succeeded"]),
            serial
        );
    }

    #[test]
    fn concurrent_reports_match_serial_ordering_after_reload() {
        for inspected in [
            &["scheduled"][..],
            &["building"],
            &["unknown"],
            &[],
            &["failed"],
            &["succeeded"],
        ] {
            for revision in ['a', 'b'] {
                for at in [179, 180, 185, 190, 191] {
                    for codes in [
                        &["succeeded"][..],
                        &["building"],
                        &["succeeded", "failed"],
                        &["unknown", "succeeded"],
                        &["succeeded", "unknown"],
                        &[],
                    ] {
                        let serial = inspection_then_report(false, inspected, revision, at, codes);
                        let concurrent =
                            inspection_then_report(true, inspected, revision, at, codes);
                        assert_eq!(
                            concurrent, serial,
                            "{inspected:?} vs {revision}@{at} {codes:?}"
                        );
                        if inspected == ["failed"] && (at < 190 || (revision == 'a' && at == 190)) {
                            assert_eq!(serial.0.counts.failed, 1);
                            assert_eq!(serial.1.counts.failed, 1);
                        } else if at > 190 && codes == ["succeeded"] {
                            assert_eq!(serial.0.counts.succeeded, 1);
                            assert_eq!(serial.1.counts.succeeded, 1);
                        }
                    }
                }
            }
        }
    }

    fn inspection_then_report(
        concurrent: bool,
        inspected: &[&str],
        revision: char,
        at: u64,
        codes: &[&str],
    ) -> (Observation, Observation) {
        let dir = test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(queue);
        let down = DownSet::default();
        write(&spawn, 180, 'a', None);
        let publish = || write(&spawn, at, revision, Some(one_target(codes)));
        let clock = std::cell::Cell::new(180);
        refresh_with_clock(
            &q,
            || clock.get(),
            &down,
            |_, _, _, next| {
                if concurrent && at <= 190 {
                    publish();
                }
                next.next_job = 3;
                clock.set(190);
                Some(rows(inspected))
            },
            &live(),
        );
        if !concurrent {
            publish();
            refresh(&q, 191, &down, |_, _, _| panic!());
        }
        {
            let mut queue = lock_queue(&q);
            queue.save(&live()).unwrap();
            queue.load().unwrap();
        }
        if concurrent && at > 190 {
            // A later observation cannot be read until the clock advances.
            publish();
            refresh(&q, 191, &down, |_, _, _| panic!());
        }
        let mut queue = lock_queue(&q);
        let entry = queue.entries()[0].clone();
        finish(&mut queue, &entry, 192, &live());
        (
            entry.obs_build.unwrap(),
            queue.entries()[0].obs_build.clone().unwrap(),
        )
    }

    #[test]
    fn older_worker_success_cannot_replace_verified_inspection() {
        check_concurrent_evidence(185, "succeeded", "failed", "failed");
    }

    #[test]
    fn tied_worker_success_cannot_replace_verified_inspection() {
        check_concurrent_evidence(190, "succeeded", "failed", "failed");
    }

    #[test]
    fn newer_verified_success_wins_but_tied_worker_failure_wins() {
        check_concurrent_evidence(185, "failed", "succeeded", "succeeded");
        check_concurrent_evidence(190, "failed", "succeeded", "failed");
    }

    fn check_concurrent_evidence(at: u64, worker: &str, inspected: &str, expected: &str) {
        for completing in [false, true] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            write(&spawn, 180, 'a', None);
            let clock = std::cell::Cell::new(180);
            refresh_with_clock(
                &q,
                || clock.get(),
                &down,
                |_, _, revision, _| {
                    assert_eq!(revision, "a".repeat(32));
                    write(&spawn, at, 'a', Some(rows(&[worker])));
                    clock.set(190);
                    Some(rows(&[inspected]))
                },
                &live(),
            );
            let saved = {
                let mut queue = lock_queue(&q);
                queue.save(&live()).unwrap();
                queue.load().unwrap();
                queue.entries()[0].obs_build.clone().unwrap()
            };
            assert_eq!(saved.rows[0].state, expected);
            assert!(saved.rows[0].revision_bound && !saved.incomplete);
            assert_eq!((saved.submitted_at, saved.observed_at), (180, 190));
            for time in [191, 192] {
                if time == 192 {
                    write(&spawn, time, 'a', Some(rows(&["succeeded"])));
                }
                if completing {
                    let mut queue = lock_queue(&q);
                    let entry = queue.entries()[0].clone();
                    finish(&mut queue, &entry, time, &live());
                } else {
                    refresh(&q, time, &down, |_, _, _| panic!());
                }
                let guard = lock_queue(&q);
                let b = guard.entries()[0].obs_build.as_ref().unwrap();
                if time == 191 {
                    assert_eq!(b, &saved);
                } else {
                    assert_eq!((b.observed_at, b.counts.succeeded), (192, 1));
                }
            }
        }
    }

    #[test]
    fn worker_result_during_empty_inspection_obeys_prior_evidence_ordering() {
        for (prior, at, replacement, expected) in [
            ("succeeded", 180, "failed", "failed"),
            ("succeeded", 120, "failed", "failed"),
            ("succeeded", 119, "failed", "succeeded"),
            ("failed", 120, "succeeded", "failed"),
            ("failed", 119, "succeeded", "failed"),
        ] {
            let dir = test_tempdir().unwrap();
            let mut q = tmp_queue(dir.path());
            let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(q);
            let down = DownSet::default();
            refresh(&q, 120, &down, |_, _, _| Some(rows(&[prior])));
            if at == 120 {
                write(&spawn, 120, 'a', None);
            }
            let changed = refresh(&q, 180, &down, |_, _, revision| {
                assert_eq!(revision, "a".repeat(32));
                write(&spawn, at, 'a', Some(rows(&[replacement])));
                None
            });
            let guard = lock_queue(&q);
            let b = guard.entries()[0].obs_build.as_ref().unwrap();
            assert_eq!(
                b.rows[0].state, expected,
                "{prior} -> {replacement} at {at}"
            );
            assert!(changed);
            assert_eq!(b.checked_at, 180);
            assert_eq!(b.observed_at, at.max(120));
            assert_eq!(b.counts.failed, usize::from(expected == "failed"));
            assert!(b.rows[0].revision_bound);
            assert_eq!(b.stale(180), expected == prior);
        }
    }

    #[test]
    fn marker_change_during_inspection_only_invalidates_the_original_sample() {
        for marker_at in [110, 180] {
            check_marker_change(marker_at);
        }
    }

    fn check_marker_change(marker_at: u64) {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        let down = DownSet::default();
        refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
        let mut expected = lock_queue(&q).entries()[0].obs_build.clone().unwrap();
        assert!(!expected.stale(180));
        write(&spawn, marker_at, 'a', None);
        assert!(refresh(&q, 180, &down, |_, _, revision| {
            assert_eq!(revision, expected.revision);
            write(&spawn, 180, 'b', None);
            Some(rows(&["failed"]))
        }));
        expected.incomplete = true;
        assert_eq!(
            lock_queue(&q).entries()[0].obs_build.as_ref(),
            Some(&expected)
        );
        refresh(&q, 181, &down, |_, _, revision| {
            assert_eq!(revision, "b".repeat(32));
            Some(rows(&["failed"]))
        });
        let guard = lock_queue(&q);
        let b = guard.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!(b.revision, "b".repeat(32));
        assert_eq!(b.counts.failed, 1);
        assert!(!b.stale(181));
    }

    #[test]
    fn refresh_preserves_newer_cross_revision_result_seen_during_inspection() {
        check_newer_result(false);
    }

    #[test]
    fn completion_preserves_newer_cross_revision_result_seen_during_inspection() {
        check_newer_result(true);
    }

    fn check_newer_result(completing: bool) {
        for activity in [false, true] {
            for prior in [true, false] {
                let dir = test_tempdir().unwrap();
                let mut queue = tmp_queue(dir.path());
                let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
                let q = Mutex::new(queue);
                let down = DownSet::default();
                if prior {
                    refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
                }
                write(&spawn, 180, 'a', None);
                let clock = std::cell::Cell::new(180);
                refresh_with_clock(
                    &q,
                    || clock.get(),
                    &down,
                    |_, _, revision, _| {
                        assert_eq!(revision, "a".repeat(32));
                        write(&spawn, 185, 'b', Some(rows(&["failed"])));
                        clock.set(190);
                        activity.then(|| rows(&["building"]))
                    },
                    &live(),
                );
                let mut saved = {
                    let mut queue = lock_queue(&q);
                    queue.save(&live()).unwrap();
                    queue.load().unwrap();
                    queue.entries()[0].obs_build.clone()
                };
                write(&spawn, 182, 'a', Some(rows(&["succeeded"])));
                if completing {
                    let mut queue = lock_queue(&q);
                    let entry = queue.entries()[0].clone();
                    finish(&mut queue, &entry, 191, &live());
                } else {
                    refresh(&q, 191, &down, |_, _, _| panic!());
                }
                let guard = lock_queue(&q);
                let b = guard.entries()[0].obs_build.as_ref().unwrap();
                if activity {
                    assert_eq!(b.revision, "a".repeat(32));
                    assert_eq!((b.observed_at, b.counts.running), (190, 1));
                    assert!(!b.rows[0].revision_bound);
                    saved.as_mut().unwrap().rows[0].last_verified = Some(TargetResult {
                        at: 182,
                        failed: false,
                    });
                } else {
                    assert_eq!(b.revision, "b".repeat(32));
                    assert_eq!((b.observed_at, b.counts.failed), (185, 1));
                    assert!(b.rows[0].revision_bound);
                }
                assert!(!b.stale(191));
                assert_eq!(saved.as_ref(), Some(b));
            }
        }
    }

    #[test]
    fn completion_settles_marker_tie_only_without_newer_inspection() {
        for inspected_at in [180, 190] {
            let dir = test_tempdir().unwrap();
            let mut queue = tmp_queue(dir.path());
            let spawn = add(&mut queue, dir.path(), "public", "https://api.opensuse.org");
            let q = Mutex::new(queue);
            let down = DownSet::default();
            refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
            write(&spawn, 180, 'a', None);
            refresh(&q, inspected_at, &down, |_, _, _| {
                write(&spawn, 180, 'b', Some(rows(&["failed"])));
                Some(rows(&["succeeded"]))
            });
            assert!(!refresh(&q, 191, &down, |_, _, _| panic!()));
            let mut queue = lock_queue(&q);
            let entry = queue.entries()[0].clone();
            let old = entry.obs_build.as_ref().unwrap();
            assert_eq!(old.observed_at, inspected_at);
            assert_eq!(old.incomplete, inspected_at == 180);
            finish(&mut queue, &entry, 192, &live());
            let b = queue.entries()[0].obs_build.as_ref().unwrap();
            if inspected_at == 180 {
                assert_eq!(b.revision, "b".repeat(32));
                assert_eq!((b.observed_at, b.counts.failed), (180, 1));
            } else {
                assert_eq!(b, old);
            }
        }
    }

    #[test]
    fn changed_report_cannot_overwrite_a_concurrent_observation_or_run() {
        for replace_run in [false, true] {
            for (revision, at, state) in [
                ('a', 180, Some("succeeded")),
                ('a', 185, Some("unknown")),
                ('b', 180, None),
                ('c', 170, Some("succeeded")),
                ('d', 185, Some("succeeded")),
            ] {
                let dir = test_tempdir().unwrap();
                let mut q = tmp_queue(dir.path());
                let mut spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
                let q = Mutex::new(q);
                let down = DownSet::default();
                refresh(&q, 120, &down, |_, _, _| Some(rows(&["succeeded"])));
                write(&spawn, 180, 'a', None);
                refresh(&q, 190, &down, |entry, _, _| {
                    let original = spawn.clone();
                    let mut queue = lock_queue(&q);
                    if replace_run {
                        queue
                            .clear_spawn_for("factory-name", "public", &live())
                            .unwrap();
                        spawn.run_id = "replacement".into();
                        queue
                            .record_spawn_for("factory-name", "public", spawn.clone(), &live())
                            .unwrap();
                    } else {
                        write(&spawn, 180, 'b', Some(rows(&["failed"])));
                        finish(&mut queue, entry, 180, &live());
                    }
                    let result = state.map(|state| rows(&[state]));
                    write(&original, at, revision, result);
                    Some(rows(&["succeeded"]))
                });
                let guard = lock_queue(&q);
                let entry = &guard.entries()[0];
                assert_eq!(entry.spawn_record.as_ref(), Some(&spawn));
                if replace_run {
                    assert!(entry.obs_build.is_none());
                } else {
                    let b = entry.obs_build.as_ref().unwrap();
                    assert_eq!(b.revision, "b".repeat(32));
                    assert_eq!(b.counts.failed, 1);
                    assert!(!b.stale(180));
                }
            }
        }
    }

    #[test]
    fn reordered_revision_and_replaced_run_cannot_publish() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        let mut spawn = add(&mut q, dir.path(), "public", "https://api.opensuse.org");
        let q = Mutex::new(q);
        let down = DownSet::default();
        write(&spawn, 150, 'b', Some(rows(&["failed"])));
        refresh(&q, 160, &down, |_, _, _| panic!());
        write(&spawn, 120, 'a', Some(rows(&["succeeded"])));
        refresh(&q, 180, &down, |_, _, _| panic!());
        assert_eq!(
            lock_queue(&q).entries()[0]
                .obs_build
                .as_ref()
                .unwrap()
                .counts
                .failed,
            1
        );
        write(&spawn, 210, 'c', None);
        refresh(&q, 250, &down, |_, _, _| {
            let mut queue = lock_queue(&q);
            queue
                .clear_spawn_for("factory-name", "public", &live())
                .unwrap();
            spawn.run_id = "retry".into();
            queue
                .record_spawn_for("factory-name", "public", spawn.clone(), &live())
                .unwrap();
            Some(rows(&["succeeded"]))
        });
        assert!(lock_queue(&q).entries()[0].obs_build.is_none());
    }

    #[test]
    fn bounded_polls_count_failures_beyond_retention() {
        let dir = test_tempdir().unwrap();
        let mut q = tmp_queue(dir.path());
        for i in 0..10 {
            add(
                &mut q,
                dir.path(),
                &format!("obs{i}"),
                &format!("https://obs{i}.example"),
            );
        }
        let q = Mutex::new(q);
        let mut calls = 0;
        refresh(&q, 120, &DownSet::default(), |_, _, _| {
            calls += 1;
            let mut states = vec!["succeeded"; MAX_ROWS];
            states.push("failed");
            Some(rows(&states))
        });
        assert_eq!(calls, MAX_POLLS);
        let q = lock_queue(&q);
        let b = q.entries()[0].obs_build.as_ref().unwrap();
        assert_eq!((b.rows.len(), b.omitted, b.counts.failed), (MAX_ROWS, 1, 1));
        let loaded: QueueEntry =
            serde_json::from_value(serde_json::to_value(&q.entries()[0]).unwrap()).unwrap();
        assert_eq!(loaded.obs_build.as_ref(), Some(b));
    }
}
