//! Hard rate limiting for the Repology API client.
//!
//! Repology's terms (https://repology.org/api, verified 2026-12-16):
//! bulk clients must identify with a custom User-Agent and must not
//! do more than one request per second; miscomplying clients are
//! blocked. Third-party client configs report a block after ~1000
//! requests/day; the official terms state no daily number, so the
//! daily cap here is our own safety margin, not a published limit.
//!
//! Per-instance pacing in `RepologyCollector` cannot work: the
//! sequential collection path builds a fresh collector per
//! package, so a per-instance `Cell<Instant>` pace would never
//! engage across packages, and nothing would cap the day or
//! survive a restart. The limiter
//! here sits in the client path every Repology request goes through
//! (`RepologyClient::get_project`), and its state is shared: the
//! Watcher owns one limiter and every per-package collector clones
//! the same handle, so no caller can pace around it by constructing
//! a fresh collector.
//!
//! Enforcement, in order, on every request:
//! 1. Blocked: a 429 marks the API blocked for the rest of the UTC
//!    day; further calls fail fast without touching the network.
//! 2. Daily cap: at most `DAILY_CAP` requests per UTC day, counted
//!    in a file beside the queue file so the count survives restarts.
//!    The reservation is serialized across processes by an exclusive
//!    flock on a lock file beside the counter: the counter is re-read
//!    fresh under the lock, checked, incremented and written back,
//!    so two processes can never overwrite each other's counts. A
//!    reservation that cannot be saved fails the request instead of
//!    counting it in memory only — an unsaved count is a cap that
//!    fails open. An unreadable counter file is rejected, not reset
//!    to zero: a corrupt file fails the reservation instead of
//!    granting a fresh day. A 429 block recorded in memory is
//!    preserved across reservations even when its disk write
//!    failed, so a failed block write can never resume traffic
//!    in this process for the rest of the day.
//! 3. Spacing and concurrency: at most one request per
//!    `MIN_INTERVAL`, slept in the caller, and at most one request
//!    in flight. The mutex is held across the sleep, so no two
//!    requests start within `MIN_INTERVAL`; the flight permit is
//!    held across the request itself and its response handling, so
//!    a request lasting over a second cannot overlap another before
//!    its 429 is recorded.
//!
//! A call that passes all three counts before it is sent: a 429
//! still burned a request.

use crate::http::HttpError;
use fs2::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Minimum interval between Repology requests: the 1 request/second
/// the API terms require.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Requests per UTC day, well under the ~1000/day block threshold
/// third-party client configs report. The official terms state no
/// daily number; this cap is our own margin, not a published limit.
pub const DAILY_CAP: u32 = 500;

/// File beside the queue file carrying the daily count and the
/// 429 block, so both survive a restart.
const COUNTER_FILE: &str = "repology-limiter.json";

/// Lock file beside the counter: an exclusive flock on it serializes
/// the on-disk reservation across processes.
const LOCK_FILE: &str = "repology-limiter.lock";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct CounterFile {
    day: String,
    count: u32,
    blocked_day: Option<String>,
}

/// UTC date (`YYYY-MM-DD`) for a `SystemTime`: days since the epoch
/// converted with the crate's one civil-date conversion
/// (`crate::observer::civil_from_days`, backed by the `time` crate),
/// so no second implementation can drift from it.
pub(crate) fn utc_today() -> String {
    utc_date_string(SystemTime::now())
}

pub(crate) fn utc_date_string(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let (year, month, day) = crate::observer::civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

#[derive(Debug)]
struct LimiterState {
    min_interval: Duration,
    daily_cap: u32,
    state_dir: Option<PathBuf>,
    last_request: Option<Instant>,
    day: String,
    count: u32,
    blocked_day: Option<String>,
}

/// Read the persisted counter, distinguishing a missing file
/// (first run — start at zero) from an unreadable one: a read
/// error other than `NotFound`, or malformed JSON, is rejected
/// instead of treated as zero. A corrupt counter must fail the
/// reservation closed, never silently reset the day's count —
/// and never clobber a current-day 429 block with a zeroed disk
/// value.
fn read_counter(dir: &Path) -> Result<Option<CounterFile>, HttpError> {
    let body = match std::fs::read_to_string(dir.join(COUNTER_FILE)) {
        Ok(body) => body,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(HttpError::RateLimited(format!(
                "repology daily count could not be read: {e}"
            )));
        }
    };
    serde_json::from_str(&body)
        .map(Some)
        .map_err(|e| HttpError::RateLimited(format!("repology daily count is malformed: {e}")))
}

/// Persist the counter atomically via the shared private atomic write:
/// a unique tmp file, fsync, rename over the target. A failure
/// here fails the reservation — the caller must not count a
/// request it could not save.
fn write_counter(dir: &Path, counter: &CounterFile) -> Result<(), HttpError> {
    let body = serde_json::to_string(counter).map_err(|e| {
        HttpError::RateLimited(format!("repology daily count could not be saved: {e}"))
    })?;
    crate::atomic::atomic_write_private(&dir.join(COUNTER_FILE), &body).map_err(|e| {
        HttpError::RateLimited(format!("repology daily count could not be saved: {e}"))
    })
}

impl LimiterState {
    fn new(min_interval: Duration, daily_cap: u32, state_dir: Option<PathBuf>) -> Self {
        let today = utc_today();
        let mut state = LimiterState {
            min_interval,
            daily_cap,
            state_dir,
            last_request: None,
            day: today.clone(),
            count: 0,
            blocked_day: None,
        };
        // Load the persisted count when the dir is known and the
        // file parses: a missing file starts at zero for today.
        // An unreadable file is left unloaded — the first
        // reservation re-reads it under the lock and rejects the
        // request instead of counting against a silently reset day.
        if let Some(dir) = &state.state_dir
            && let Ok(Some(counter)) = read_counter(dir)
            && counter.day == today
        {
            state.count = counter.count;
            state.blocked_day = counter.blocked_day;
        }
        state
    }

    fn rollover(&mut self, today: &str) {
        if self.day != today {
            self.day = today.to_string();
            self.count = 0;
            self.blocked_day = None;
        }
    }

    /// Block and cap checks against the current in-memory mirror
    /// (refreshed from disk under the lock when a state dir is set).
    fn check(&self) -> Result<(), HttpError> {
        if self.blocked_day.as_deref() == Some(self.day.as_str()) {
            return Err(HttpError::RateLimited(
                "repology API blocked for the rest of today after a 403/429".to_string(),
            ));
        }
        if self.count >= self.daily_cap {
            return Err(HttpError::RateLimited(format!(
                "repology daily request cap reached ({} requests today)",
                self.daily_cap
            )));
        }
        Ok(())
    }

    /// Reserve one request against the persisted daily count. When
    /// a state dir is configured the reservation is serialized
    /// across processes: the counter is re-read fresh under an
    /// exclusive flock, checked, incremented and written back, so
    /// two processes can never overwrite each other's counts. Any
    /// failure to save the reservation fails the request — an
    /// unsaved count is a cap that fails open. An unreadable
    /// counter fails the request too — only a missing file starts
    /// at zero — and a current-day block recorded in memory is
    /// preserved over the disk value. Without a state dir the
    /// count lives in memory only.
    fn reserve(&mut self) -> Result<(), HttpError> {
        let today = utc_today();
        let Some(dir) = self.state_dir.clone() else {
            self.rollover(&today);
            self.check()?;
            self.count += 1;
            return Ok(());
        };
        // The lock file is never written, only locked, and is
        // created `0600`.
        let lock_file = crate::atomic::open_lock_file(&dir.join(LOCK_FILE)).map_err(|e| {
            HttpError::RateLimited(format!("repology daily count could not be reserved: {e}"))
        })?;
        lock_file.lock_exclusive().map_err(|e| {
            HttpError::RateLimited(format!("repology daily count could not be reserved: {e}"))
        })?;
        // Unreadable state is rejected, not reset: only a missing
        // file starts at zero. A malformed counter fails the
        // reservation closed instead of granting a fresh day.
        let mut counter = match read_counter(&dir)? {
            Some(counter) => counter,
            None => CounterFile {
                day: today.clone(),
                count: 0,
                blocked_day: None,
            },
        };
        if counter.day != today {
            counter.day = today.clone();
            counter.count = 0;
            counter.blocked_day = None;
        }
        // A current-day block recorded in memory survives a failed
        // disk write: the disk value must never clobber it, or a
        // failed block write followed by a successful reservation
        // would resume API traffic the same day.
        if self.blocked_day.as_deref() == Some(today.as_str()) {
            counter.blocked_day = Some(today.clone());
        }
        // The disk is authoritative across processes: mirror it
        // before checking, so a count another process reserved
        // since this limiter loaded is honoured.
        self.day = counter.day.clone();
        self.count = counter.count;
        self.blocked_day = counter.blocked_day.clone();
        self.check()?;
        counter.count += 1;
        write_counter(&dir, &counter)?;
        self.count = counter.count;
        Ok(())
        // `lock_file` drops here, releasing the flock.
    }

    /// Pass the gate, then count the request: block, cap, spacing.
    fn acquire(&mut self) -> Result<(), HttpError> {
        self.reserve()?;
        if let Some(last) = self.last_request {
            let elapsed = last.elapsed();
            if elapsed < self.min_interval {
                std::thread::sleep(self.min_interval - elapsed);
            }
        }
        self.last_request = Some(Instant::now());
        Ok(())
    }

    fn record_rate_limited(&mut self) {
        let today = utc_today();
        if self.day != today {
            self.day = today.clone();
            self.count = 0;
        }
        self.blocked_day = Some(today.clone());
        let Some(dir) = self.state_dir.clone() else {
            return;
        };
        // Serialize with concurrent reservations: re-read under
        // the same lock and write the disk count back, so recording
        // the block never clobbers another process's reservations.
        // A write failure leaves the in-memory block in place for
        // this process; the request already failed with the 429,
        // so there is nothing to fail closed here.
        let Ok(lock_file) = crate::atomic::open_lock_file(&dir.join(LOCK_FILE)) else {
            return;
        };
        if lock_file.lock_exclusive().is_err() {
            return;
        }
        // Unreadable state is rejected, not reset: writing a
        // zeroed counter over a malformed file would clobber
        // another process's reservations. A missing file starts
        // at zero — the block is what matters here. The
        // in-memory block stays set either way.
        let mut counter = match read_counter(&dir) {
            Ok(Some(counter)) => counter,
            Ok(None) => CounterFile {
                day: today.clone(),
                count: 0,
                blocked_day: None,
            },
            Err(_) => return,
        };
        if counter.day != today {
            counter.day = today.clone();
            counter.count = 0;
        }
        counter.blocked_day = Some(today);
        if write_counter(&dir, &counter).is_ok() {
            self.count = counter.count;
        }
    }
}

/// One request in flight: hold it from the limiter's `acquire`
/// until the response has been handled (including recording a
/// 429). Dropping it releases the next request.
pub struct Permit<'a> {
    _flight: MutexGuard<'a, ()>,
}

/// Shared handle to one limiter: cloning the handle shares the
/// state, so every `RepologyCollector` built from the same handle
/// paces through the same count, block, and last-request instant.
#[derive(Debug, Clone)]
pub struct RepologyLimiter {
    state: Arc<Mutex<LimiterState>>,
    flight: Arc<Mutex<()>>,
}

impl RepologyLimiter {
    pub fn new(min_interval: Duration, daily_cap: u32, state_dir: Option<PathBuf>) -> Self {
        RepologyLimiter {
            state: Arc::new(Mutex::new(LimiterState::new(
                min_interval,
                daily_cap,
                state_dir,
            ))),
            flight: Arc::new(Mutex::new(())),
        }
    }

    /// The production handle: 1 request/second, `DAILY_CAP` per day.
    pub fn production(state_dir: Option<PathBuf>) -> Self {
        Self::new(MIN_INTERVAL, DAILY_CAP, state_dir)
    }

    /// Lock the flight mutex, tolerating poison: the permit is
    /// held across the request, so a collector panicking on a
    /// garbage answer poisons it while the collector boundary
    /// degrades that package to Lost. The guarded value is
    /// `()`, so recovering it loses nothing — refusing would
    /// turn every later Repology read in the sweep Lost.
    fn lock_flight(&self) -> MutexGuard<'_, ()> {
        self.flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lock the limiter state, tolerating poison the same way:
    /// the state is plain values, a reservation re-reads the
    /// persisted counter under the flock before checking, and
    /// an in-memory 429 block survives in the recovered state,
    /// so recovery cannot resume blocked traffic or reset the
    /// daily count.
    fn lock_state(&self) -> MutexGuard<'_, LimiterState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Acquire a permit for one request: the block, cap and spacing
    /// checks pass, the request is counted, and the returned permit
    /// is held across the request and its response handling — at
    /// most one request is in flight per limiter, so a request
    /// lasting over a second cannot overlap another before its 429
    /// is recorded. Dropping the permit before the response is
    /// handled breaks that guarantee.
    pub fn acquire(&self) -> Result<Permit<'_>, HttpError> {
        let flight = self.lock_flight();
        self.lock_state().acquire()?;
        Ok(Permit { _flight: flight })
    }

    pub fn record_rate_limited(&self) {
        self.lock_state().record_rate_limited();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_panic_while_holding_permit_recovers() {
        let limiter = RepologyLimiter::new(Duration::ZERO, 10, None);
        let held = limiter.clone();
        let panicked = std::panic::catch_unwind(move || {
            let _permit = held.acquire().unwrap();
            panic!("garbage answer");
        });
        assert!(panicked.is_err());
        // Next package: the flight mutex poison must not turn
        // every later Repology read Lost for the rest of the sweep.
        assert!(
            limiter.acquire().is_ok(),
            "limiter poisoned by panicking request"
        );
        limiter.record_rate_limited();
    }

    #[test]
    fn limiter_state_poison_recovers_and_block_survives() {
        // Poison the state guard itself (the permit test only
        // poisons flight): a panic while holding lock_state.
        let limiter = RepologyLimiter::new(Duration::ZERO, 10, None);
        // The 429 block exists before the poison: recovery
        // must not resume blocked traffic.
        limiter.record_rate_limited();
        let held = limiter.clone();
        let panicked = std::panic::catch_unwind(move || {
            let _state = held.lock_state();
            panic!("garbage answer");
        });
        assert!(panicked.is_err());
        assert!(
            matches!(limiter.acquire(), Err(HttpError::RateLimited(_))),
            "rate-limit block lost after state poison"
        );
    }

    fn utc_date_at(secs: u64) -> String {
        utc_date_string(UNIX_EPOCH + Duration::from_secs(secs))
    }

    #[test]
    fn utc_date_known_dates() {
        assert_eq!(utc_date_at(0), "1970-01-01");
        assert_eq!(utc_date_at(1_797_379_200), "2026-12-16");
        assert_eq!(utc_date_at(1_709_164_800), "2024-02-29");
        assert_eq!(utc_date_at(1_893_456_000), "2030-01-01");
    }

    #[test]
    fn acquire_enforces_spacing() {
        let limiter = RepologyLimiter::new(Duration::from_millis(100), 500, None);
        let start = Instant::now();
        limiter.acquire().unwrap();
        limiter.acquire().unwrap();
        // The second request waits for the interval (the first is free).
        assert!(start.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn zero_interval_does_not_pace() {
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, None);
        let start = Instant::now();
        limiter.acquire().unwrap();
        limiter.acquire().unwrap();
        // Well under the 1s MIN_INTERVAL pacing this guards
        // against, with room for a scheduling pause on a slow
        // runner: 50ms was inside one pause.
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn acquire_refuses_at_cap() {
        let limiter = RepologyLimiter::new(Duration::ZERO, 2, None);
        assert!(limiter.acquire().is_ok());
        assert!(limiter.acquire().is_ok());
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn blocked_day_refuses_without_network() {
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, None);
        limiter.record_rate_limited();
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn counter_survives_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let limiter = RepologyLimiter::new(Duration::ZERO, 3, Some(path.clone()));
        assert!(limiter.acquire().is_ok());
        assert!(limiter.acquire().is_ok());
        drop(limiter);
        // A fresh limiter on the same dir reads the persisted count.
        let limiter = RepologyLimiter::new(Duration::ZERO, 3, Some(path));
        assert!(limiter.acquire().is_ok());
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[cfg(unix)]
    #[test]
    fn limiter_creates_its_lock_file_private() {
        use std::os::unix::fs::PermissionsExt as _;
        for record_only in [false, true] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(dir.path().to_path_buf()));
            if record_only {
                limiter.record_rate_limited();
            } else {
                assert!(limiter.acquire().is_ok());
            }
            assert_eq!(
                std::fs::metadata(dir.path().join(LOCK_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "record_only={record_only}"
            );
        }
    }

    #[test]
    fn corrupt_counter_file_rejects_reservations() {
        // The CR: an unreadable counter was treated as zero, so a
        // corrupt file silently reset the day's count. A corrupt
        // counter fails the reservation closed instead.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::write(dir.path().join(COUNTER_FILE), "not json at all").unwrap();
        let limiter = RepologyLimiter::new(Duration::ZERO, 1, Some(dir.path().to_path_buf()));
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
        // The rejection is per-read, not permanent poison: once
        // the file is gone, reservations proceed from zero.
        std::fs::remove_file(dir.path().join(COUNTER_FILE)).unwrap();
        assert!(limiter.acquire().is_ok());
    }

    #[test]
    fn corrupt_counter_is_not_clobbered_by_block_record() {
        // The control for the reject: recording a 429 over a
        // corrupt counter must not write a zeroed counter over
        // it and clobber another process's count.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::write(dir.path().join(COUNTER_FILE), "not json at all").unwrap();
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(dir.path().to_path_buf()));
        limiter.record_rate_limited();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(COUNTER_FILE)).unwrap(),
            "not json at all"
        );
        // The in-memory block still stands for this process.
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn block_survives_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(path.clone()));
        limiter.record_rate_limited();
        drop(limiter);
        // A fresh limiter on the same dir reads the persisted block.
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(path));
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn transient_block_write_failure_preserves_local_block() {
        // The CR: a failed block write followed by a successful
        // reservation resumed API traffic the same day — the disk
        // value (no block) overwrote the in-memory block. While
        // the state dir is read-only the block cannot be
        // persisted; once it is writable again the next
        // reservation must still refuse on the preserved block.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(path.clone()));
        assert!(limiter.acquire().is_ok());
        // Clearing read-only with set_readonly(false) is refused
        // by clippy (permissions_set_readonly_false: it would make
        // the dir world-writable), so the original permissions are
        // captured up front and restored verbatim.
        let original = std::fs::metadata(&path).unwrap().permissions();
        let mut perms = original.clone();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();
        limiter.record_rate_limited();
        std::fs::set_permissions(&path, original).unwrap();
        // The disk has no block (the write failed), but the local
        // block is preserved: the next reservation refuses.
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
        // The failed write did not clobber the disk count either.
        let counter: CounterFile =
            serde_json::from_str(&std::fs::read_to_string(path.join(COUNTER_FILE)).unwrap())
                .unwrap();
        assert_eq!(counter.count, 1);
        assert_eq!(counter.blocked_day, None);
    }

    #[test]
    fn cloned_handles_share_state() {
        let limiter = RepologyLimiter::new(Duration::from_millis(100), 500, None);
        let shared = limiter.clone();
        let start = Instant::now();
        limiter.acquire().unwrap();
        shared.acquire().unwrap();
        // The clone paces through the same last-request instant.
        assert!(start.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn permit_holds_concurrency_one_across_threads() {
        // Releasing the mutex before the request would let a
        // second request overlap a stalled first one. A held
        // permit must block the next acquire
        // until it is dropped.
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, None);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            // The release receiver moves into the thread: a
            // `&Receiver` is not `Send`, so the closure cannot
            // borrow it.
            let first = s.spawn({
                let limiter = limiter.clone();
                move || {
                    let _permit = limiter.acquire().unwrap();
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                }
            });
            // Wait until the first acquire holds the permit.
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let second = s.spawn(|| {
                let _permit = limiter.acquire().unwrap();
            });
            std::thread::sleep(Duration::from_millis(300));
            // The second acquire is still waiting on the permit.
            assert!(!second.is_finished());
            drop(release_tx);
            first.join().unwrap();
            second.join().unwrap();
        });
    }

    #[test]
    fn persist_failure_fails_closed() {
        // The CR: a write/rename error silently dropped the count
        // and the cap failed open. The counter path is a directory
        // here, so the atomic write cannot rename over it: the
        // reservation must fail instead of counting in memory only.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::create_dir(dir.path().join(COUNTER_FILE)).unwrap();
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(dir.path().to_path_buf()));
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
        // A second attempt fails the same way: nothing was counted.
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn missing_state_dir_fails_closed() {
        // A state dir that does not exist cannot hold the lock
        // file, so no reservation can be saved: fail the request
        // rather than counting it in memory only.
        let dir = crate::test_support::test_tempdir().unwrap();
        let missing = dir.path().join("no-such-dir");
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, Some(missing));
        assert!(matches!(limiter.acquire(), Err(HttpError::RateLimited(_))));
    }

    #[test]
    fn separate_limiters_share_one_cap() {
        // Two limiter instances on one state dir are two processes:
        // each loads its own in-memory count, so only the serialized
        // on-disk reservation can keep the total under the cap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let first = RepologyLimiter::new(Duration::ZERO, 3, Some(path.clone()));
        let second = RepologyLimiter::new(Duration::ZERO, 3, Some(path));
        let ok = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::scope(|s| {
            for limiter in [&first, &second] {
                let ok = ok.clone();
                s.spawn(move || {
                    for _ in 0..5 {
                        if limiter.acquire().is_ok() {
                            ok.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        assert_eq!(ok.load(std::sync::atomic::Ordering::SeqCst), 3);
    }
}
