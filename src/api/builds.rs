//! Read-only OBS views shared by JSON routes and the standalone dashboard.
use super::QueueEntry;
pub use crate::obs_build::{Counts, Observation, Row};

pub fn observation(entry: &QueueEntry) -> Option<&Observation> {
    Observation::for_entry(entry)
}

pub fn package_url(entry: &QueueEntry) -> Option<&str> {
    observation(entry)?
        .package_url()
        .filter(|_| Observation::public_link_allowed(entry.spawn_record.as_ref()))
}

/// The internal build summary. It does not serialize: the
/// one wire shape is `ObsBuildSummaryDto`, reached through
/// the `From` conversion below.
#[derive(Debug, Clone)]
pub struct Summary {
    run_id: String,
    instance: String,
    project: String,
    package: String,
    pub unbound_progress: bool,
    pub revision: String,
    observed_at: u64,
    pub counts: Counts,
    pub age_secs: u64,
    pub stale: bool,
    pub incomplete: bool,
    omitted: usize,
}

impl From<Summary> for crate::api_dto::ObsBuildSummaryDto {
    /// The destructure is exhaustive: a new summary field
    /// breaks this conversion until the DTO carries it.
    fn from(summary: Summary) -> Self {
        let Summary {
            run_id,
            instance,
            project,
            package,
            unbound_progress,
            revision,
            observed_at,
            counts,
            age_secs,
            stale,
            incomplete,
            omitted,
        } = summary;
        Self {
            run_id,
            instance,
            project,
            package,
            unbound_progress,
            revision,
            observed_at,
            counts,
            age_secs,
            stale,
            incomplete,
            omitted,
        }
    }
}

pub fn summary(entry: &QueueEntry, now: u64) -> Option<Summary> {
    let b = Observation::for_entry(entry)?;
    let incomplete = b.incomplete || b.observed_at > now || b.counts == Counts::default();
    Some(Summary {
        run_id: b.run_id.clone(),
        instance: b.instance.clone(),
        project: b.project.clone(),
        package: b.package.clone(),
        unbound_progress: b.counts.running > 0 || b.counts.pending > 0,
        revision: b.revision.clone(),
        observed_at: b.observed_at,
        counts: b.counts.clone(),
        age_secs: now.saturating_sub(b.observed_at),
        stale: incomplete || b.stale(now),
        incomplete,
        omitted: b.omitted,
    })
}
