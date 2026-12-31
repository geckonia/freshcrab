use super::*;

/// The instance label a filing keys on: an unlabeled entry,
/// record or decision filed on the default instance, so ""
/// and "default" are one instance. Every (instance, id) key
/// — the daily cap, the activity count, the forward filed
/// decision dedup — normalizes through here, both sides, so
/// a legacy empty label is the default instance's filing and
/// never a wildcard matching any instance.
pub(crate) fn instance_key(instance: &str) -> &str {
    if instance.is_empty() {
        "default"
    } else {
        instance
    }
}

/// Whether a filed id counts against the daily SR cap: an OBS
/// submit request id. A Gitea pull-request handle is not an SR,
/// under any prefix case: the prefix parses through
/// `ForgeKind::Gitea::strip_handle_prefix`, the one handle-prefix
/// rule, so a capitalised legacy `Gitea:` filing never consumes
/// OBS SR cap. Shared with the activity view's `srs_filed`, so
/// the display and the cap can never disagree about what an SR
/// is.
pub(crate) fn is_obs_sr_id(id: &str) -> bool {
    crate::sources::ForgeKind::Gitea
        .strip_handle_prefix(id)
        .is_none()
}

/// One SR-filed leg in [from, to): an OBS SR id whose filed
/// timestamp parses and falls in the window. The activity display
/// reads it for both its legs (entry + record), so the display
/// never restates the leg rule. The cap count (`srs_filed_on_day`)
/// keeps its own `filed_on_day`: an unparsable timestamp counts
/// toward the cap (fail-closed for a rate limit) while the display
/// drops it — that difference is deliberate, not a second spelling
/// of the leg.
pub(crate) fn sr_filed_in_range(id: &str, filed_at: Option<&str>, from: u64, to: u64) -> bool {
    is_obs_sr_id(id)
        && filed_at.is_some_and(|at| at.parse::<u64>().is_ok_and(|ts| ts_in_range(ts, from, to)))
}

/// Whether an epoch-seconds timestamp falls on the given UTC day.
/// An unparsable timestamp counts toward the cap (fail-closed for
/// a rate limit). Only program-written epoch seconds ever occur
/// here, so an unparsable value means a hand-edited or corrupt row
/// — and a row carrying a filed id most plausibly is a filing, so
/// assuming it was filed on the queried day is the safe direction
/// for a limit. A refreshed entry has its sr_id cleared (and its
/// `filed_at` with it), so a stale id cannot be miscounted.
/// True when an epoch-seconds wait still holds: set and either
/// unparsable or in the future. An unreadable timestamp waits
/// (fail-closed): a corrupt value must not read as due, the way
/// `cooldown_active` already treats an unreadable cooldown as
/// still active. The submitter's retry backoff, cooldown and
/// forward-retry waits all read through this one helper.
pub fn still_waiting(until: Option<&str>, now: u64) -> bool {
    match until {
        None => false,
        Some(until) => until.parse::<u64>().map_or(true, |until| until > now),
    }
}

/// True when a wait timestamp is set but unreadable: the value is
/// present and does not parse as epoch seconds. A live wait (a
/// parseable future timestamp) is false, and no wait at all is
/// false — only the corrupt case reads true. The companion of
/// `still_waiting`: the wait still holds (fail-closed), but the
/// caller can tell the hold is a corrupt value, not a live one,
/// and warn loudly instead of waiting silently forever.
pub fn unreadable_wait(until: Option<&str>) -> bool {
    matches!(until, Some(until) if until.parse::<u64>().is_err())
}

pub(crate) fn filed_on_day(ts: &str, day: u64) -> bool {
    ts.parse::<u64>().map_or(true, |t| is_on_day(t, day))
}

/// True when the epoch-seconds timestamp `ts` falls in the
/// half-open window `[from, to)`. The one window test: the
/// activity list filter, the activity stats, and
/// `sr_filed_in_range` all read it, so a boundary change lands
/// once.
pub fn ts_in_range(ts: u64, from: u64, to: u64) -> bool {
    ts >= from && ts < to
}

/// True when the epoch-seconds timestamp `ts` falls on UTC day `day`
/// (a day number from `day_of_epoch`): the day-window primitive
/// `filed_on_day` reads for SR filings. The observer keeps civil
/// dates for its month/day keys.
pub fn is_on_day(ts: u64, day: u64) -> bool {
    day_of_epoch(ts) == day
}

/// True when the stored epoch-seconds timestamp `at` falls in the
/// UTC day containing `now`, or later: a future-dated timestamp
/// counts as today's, like an unparsable one — a corrupt value
/// must not escape the cap (fail-closed). The window is the same
/// lower bound the two review-queue call sites read before the
/// one-predicate refactor (`ts >= day_start`); the predicate keeps
/// the single `now` read, so the window cannot straddle a
/// midnight boundary.
pub fn is_today(at: &str, now: u64) -> bool {
    at.parse::<u64>()
        .map_or(true, |ts| day_of_epoch(ts) >= day_of_epoch(now))
}

/// Seconds in a UTC day: the one day length every day-window
/// computation derives from.
pub const DAY_SECS: u64 = 86_400;

/// The UTC day number for an epoch-seconds timestamp (seconds / 86400).
/// Days are UTC days; the daily SR cap counts SRs filed on the current
/// UTC day.
pub fn day_of_epoch(secs: u64) -> u64 {
    secs / DAY_SECS
}

/// The start (00:00 UTC) of the day an epoch timestamp falls on:
/// derived from the one `day_of_epoch` primitive so a window
/// change lands once.
pub fn day_start(ts: u64) -> u64 {
    day_of_epoch(ts) * DAY_SECS
}

/// A UTC day as `YYYY-MM-DD`, the day key for the per-day table
/// and the `day` list filter. Built from the observer's civil
/// conversion, the one civil-date implementation in the crate —
/// the web UI's private `day_key`/`parse_day` pair is gone; this
/// is the shared home.
pub fn day_key(ts: u64) -> String {
    let (year, month, day) = crate::observer::civil_from_days(day_of_epoch(ts) as i64);
    crate::observer::day_key_from_civil(year, month, day)
}

/// Parse a `YYYY-MM-DD` date as the start of that UTC day, or
/// None when malformed or not a real date (a bad month, a day past
/// the month's end, a year outside 0-9999).
pub fn parse_day(value: &str) -> Option<u64> {
    // The date comes from the `time` crate: month/day validity
    // and leap years are its parser's job, not a hand-rolled
    // split. The shape is checked first — `Date::parse` accepts
    // a trailing time, and an unpadded month/day never was
    // `YYYY-MM-DD` — and pre-1970 days still read as no day.
    // The shape check pins the calendar-date form: the parser
    // also accepts ISO week dates, and `2026-W01-1` is ten bytes
    // that resolve to 2025-12-29, which is not a `YYYY-MM-DD`
    // day.
    let bytes = value.as_bytes();
    let is_calendar_date = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if !is_calendar_date {
        return None;
    }
    let date =
        time::Date::parse(value, &time::format_description::well_known::Iso8601::DATE).ok()?;
    let days = date.to_julian_day() - crate::observer::UNIX_EPOCH_JULIAN_DAY;
    if days < 0 {
        return None;
    }
    Some(days as u64 * DAY_SECS)
}

/// Parse a stored timestamp as epoch seconds: epoch
/// spellings parse directly, ISO `YYYY-MM-DDTHH:MM:SS[.fff]Z`
/// instants convert through the `time` crate (calendar and
/// clock validity are its parser's job, beside `parse_day`).
/// Anything else — offsets, week dates, leap seconds,
/// impossible dates, pre-1970 — is None: stored timestamps
/// are epoch or UTC `Z`, and a shape outside that is corrupt,
/// not a second spelling to honour.
pub fn parse_instant(value: &str) -> Option<u64> {
    if let Ok(secs) = value.parse::<u64>() {
        return Some(secs);
    }
    let bytes = value.as_bytes();
    // Shape first, as `parse_day` does: the ISO parser also
    // accepts offsets and week dates, which stored UTC
    // timestamps never carry.
    let clock_shape = bytes.len() >= 20
        && bytes[10] == b'T'
        && bytes[bytes.len() - 1] == b'Z'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && [11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| bytes[i].is_ascii_digit())
        && (bytes.len() == 20
            || (bytes[19] == b'.'
                && bytes[20..bytes.len() - 1]
                    .iter()
                    .all(|b| b.is_ascii_digit())
                && bytes.len() > 21));
    if !clock_shape || parse_day(&value[..10]).is_none() {
        return None;
    }
    // A leap second is a real ISO instant the stored form
    // never carries; the parser would fold it, so refuse.
    if &value[17..19] == "60" {
        return None;
    }
    let parsed = time::OffsetDateTime::parse(
        value,
        &time::format_description::well_known::Iso8601::DEFAULT,
    )
    .ok()?;
    u64::try_from(parsed.unix_timestamp()).ok()
}

/// The current UTC day number.
pub(crate) fn today_day() -> u64 {
    // From `now_epoch`, so a pinned test clock pins the day
    // too instead of reading the clock a second time.
    now_epoch() / DAY_SECS
}

/// Unique temp path for tests, built from pid + thread id + a
/// process-wide counter + the clock, so parallel tests can never share
/// a file: the counter (not just the clock) keeps paths unique even
/// when two tests share a nanosecond. The `prefix` labels the file
/// (`queue`, `poll-<name>`).
#[cfg(test)]
pub(crate) fn unique_tmp_path(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-{prefix}-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}
