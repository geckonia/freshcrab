//! Bounded name resolution and TCP connect.
//!
//! `ToSocketAddrs` (getaddrinfo) has no timeout: a hung
//! resolver blocks its thread indefinitely, and a caller that
//! resolves inline holds whatever slot, lock, or request it
//! was serving for that long. Resolution therefore runs on a
//! detached thread and the caller waits only until its
//! deadline or stop flag, whichever comes first; on timeout
//! the caller fails closed and releases its slot even though
//! the resolver thread may linger inside getaddrinfo. Lingering
//! threads are themselves bounded: at most
//! `MAX_RESOLVER_THREADS` resolver threads exist process-wide,
//! counted from spawn until the resolver actually returns, so
//! a permanently hung resolver plus a caller churning retries
//! cannot grow threads without bound — past the cap,
//! resolution fails closed immediately instead of spawning.
//! The cap is process-wide, so that refusal is cross-run: a
//! hung resolver churned by one run can deny resolution to
//! every other run in the daemon until its threads return
//! (never, if getaddrinfo never returns). That denial is
//! the accepted trade-off for bounding the thread leak; the
//! cap is sized so healthy slow DNS at default concurrency
//! never reaches it.
//!
//! Connect attempts likewise share one total budget: each
//! attempt gets only the time left until the caller's
//! deadline, never a fresh per-address timeout, so N resolved
//! addresses cannot hold a caller for N timeouts.

use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The most resolver threads (including abandoned ones still
/// inside getaddrinfo) this process carries at once. Sized
/// for the whole daemon, not one run: default concurrency
/// is 3 runs and each run's egress proxy holds up to 64
/// connection slots (192 slots total), so 256 covers every
/// slot resolving at once plus headroom for abandoned
/// threads still lingering while their replacements start.
/// Healthy slow DNS at default concurrency therefore never
/// sees the cap. Above default concurrency, or when a hung
/// resolver is churned across runs, the cap can still fill:
/// past it, resolution fails closed for every run in the
/// process until threads return — the cross-run denial
/// trade-off for bounding the lingering-thread leak when a
/// resolver hangs forever.
const MAX_RESOLVER_THREADS: usize = 256;

// The cap must cover the default multi-run slot total
// above; a smaller cap refuses healthy slow DNS at default
// concurrency.
const _: () = assert!(MAX_RESOLVER_THREADS >= 3 * 64);

/// How often a bounded wait re-checks the stop flag.
const POLL: Duration = Duration::from_millis(100);

static RESOLVER_THREADS: AtomicUsize = AtomicUsize::new(0);

/// One counted resolver thread: the count drops only when the
/// resolver actually returns, so an abandoned thread keeps
/// counting against the cap for as long as it lingers.
struct ResolverThreadGuard;

impl Drop for ResolverThreadGuard {
    fn drop(&mut self) {
        RESOLVER_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn claim_resolver_thread(cap: usize) -> Option<ResolverThreadGuard> {
    let mut current = RESOLVER_THREADS.load(Ordering::SeqCst);
    loop {
        if current >= cap {
            return None;
        }
        match RESOLVER_THREADS.compare_exchange_weak(
            current,
            current + 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Some(ResolverThreadGuard),
            Err(actual) => current = actual,
        }
    }
}

/// Run `resolve` on a detached, counted thread and wait for
/// its answer only until `deadline` or `stop`. A timeout, a
/// stop, a full resolver-thread cap, a failed spawn, and a
/// panicking resolver all fail closed with an error; the
/// caller never blocks past its bound. `what` names the
/// target for the error text.
pub fn resolve_bounded<T, F>(
    what: &str,
    deadline: Instant,
    stop: &AtomicBool,
    resolve: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    resolve_bounded_with_cap(what, deadline, stop, MAX_RESOLVER_THREADS, resolve)
}

/// `resolve_bounded` with the thread cap named by the
/// caller, so the cap refusal is pinnable in tests without
/// filling the process-global counter.
fn resolve_bounded_with_cap<T, F>(
    what: &str,
    deadline: Instant,
    stop: &AtomicBool,
    cap: usize,
    resolve: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
        return Err(format!("resolving {what} exceeded its time bound"));
    }
    let Some(guard) = claim_resolver_thread(cap) else {
        return Err(format!(
            "resolving {what} refused: too many resolver threads are already outstanding"
        ));
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("bounded-resolve".to_string())
        .spawn(move || {
            let _guard = guard;
            // The receiver may already be gone (timeout or
            // stop): the answer is dropped, never delivered
            // late to a caller that has moved on.
            let _ = sender.send(resolve());
        });
    if spawned.is_err() {
        return Err(format!(
            "resolving {what} refused: cannot spawn a resolver thread"
        ));
    }
    loop {
        let now = Instant::now();
        if stop.load(Ordering::SeqCst) || now >= deadline {
            return Err(format!("resolving {what} exceeded its time bound"));
        }
        let wait = deadline.saturating_duration_since(now).min(POLL);
        match receiver.recv_timeout(wait) {
            Ok(answer) => return answer,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("resolving {what} failed: the resolver thread died"));
            }
        }
    }
}

/// Connect to the first reachable address in `addrs`, with
/// every attempt drawing down the one budget ending at
/// `deadline`: an attempt's timeout is the time left, the
/// stop flag is re-checked between attempts, and no attempt
/// starts once the budget is spent. A single attempt already
/// in flight is bounded by the timeout it was given (the
/// time left when it started), so the whole loop returns by
/// the deadline even if the stop flag lands mid-attempt —
/// but such an attempt can still succeed after the stop
/// lands, so a caller that must not deliver after a stop
/// re-checks its stop/deadline after this returns `Ok`,
/// before writing anything.
pub fn connect_bounded<F>(
    addrs: &[SocketAddr],
    deadline: Instant,
    stop: &AtomicBool,
    connector: F,
) -> std::io::Result<TcpStream>
where
    F: Fn(SocketAddr, Duration) -> std::io::Result<TcpStream>,
{
    let mut last_err = None;
    for addr in addrs {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match connector(*addr, remaining) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connect exceeded its total time bound",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn hanging_resolver_times_out_at_the_deadline() {
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let answer: Result<Vec<SocketAddr>, String> = resolve_bounded(
            "hung.example.com",
            started + Duration::from_millis(300),
            &stop,
            || {
                std::thread::sleep(Duration::from_secs(3));
                Ok(Vec::new())
            },
        );
        assert!(answer.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "caller waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn stop_releases_a_hanging_resolver_wait() {
        let stop = Arc::new(AtomicBool::new(false));
        let flip = Arc::clone(&stop);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            flip.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let answer: Result<Vec<SocketAddr>, String> = resolve_bounded(
            "hung.example.com",
            started + Duration::from_secs(30),
            &stop,
            || {
                std::thread::sleep(Duration::from_secs(3));
                Ok(Vec::new())
            },
        );
        assert!(answer.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "caller waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn fast_resolver_answer_passes_through() {
        let stop = AtomicBool::new(false);
        let answer = resolve_bounded(
            "api.example.com",
            Instant::now() + Duration::from_secs(5),
            &stop,
            || Ok(vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]),
        )
        .unwrap();
        assert_eq!(answer.len(), 1);
    }

    #[test]
    fn connect_attempts_exhaust_one_total_budget() {
        // Each fake attempt burns 120ms and fails; with a
        // 300ms total budget the loop must stop starting
        // attempts once the budget is spent instead of trying
        // all six addresses at a fresh timeout each.
        let addrs: Vec<SocketAddr> = (34..40)
            .map(|last| format!("93.184.216.{last}:443").parse().unwrap())
            .collect();
        let timeouts = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&timeouts);
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let result = connect_bounded(
            &addrs,
            started + Duration::from_millis(300),
            &stop,
            move |_, timeout| {
                recorded.lock().unwrap().push(timeout);
                std::thread::sleep(Duration::from_millis(120));
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connect timed out",
                ))
            },
        );
        assert!(result.is_err());
        let timeouts = timeouts.lock().unwrap().clone();
        assert!(
            timeouts.len() < addrs.len(),
            "attempts must stop at the budget: {timeouts:?}"
        );
        assert!(timeouts[0] <= Duration::from_millis(300));
        for pair in timeouts.windows(2) {
            assert!(pair[1] < pair[0], "timeouts draw down: {timeouts:?}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "loop took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn resolver_thread_cap_refusal_fails_closed_without_spawning() {
        // A zero cap is always full, whatever the
        // process-global counter holds under parallel tests:
        // resolution refuses immediately and the resolver
        // never runs.
        let stop = AtomicBool::new(false);
        let ran = Arc::new(AtomicBool::new(false));
        let ran_flag = Arc::clone(&ran);
        let answer: Result<Vec<SocketAddr>, String> = resolve_bounded_with_cap(
            "capped.example.com",
            Instant::now() + Duration::from_secs(5),
            &stop,
            0,
            move || {
                ran_flag.store(true, Ordering::SeqCst);
                Ok(Vec::new())
            },
        );
        let err = answer.unwrap_err();
        assert!(
            err.contains("too many resolver threads"),
            "cap refusal must name the cap: {err}"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "a refused resolution must not spawn the resolver"
        );
    }

    #[test]
    fn connect_stop_between_attempts_starts_no_further_attempt() {
        // The stop flag lands while the first attempt is in
        // flight and that attempt fails: no second attempt may
        // start, however many addresses remain.
        let addrs: Vec<SocketAddr> = (34..38)
            .map(|last| format!("93.184.216.{last}:443").parse().unwrap())
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let flip = Arc::clone(&stop);
        let attempts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let result = connect_bounded(
            &addrs,
            Instant::now() + Duration::from_secs(30),
            &stop,
            move |_, _| {
                counted.fetch_add(1, Ordering::SeqCst);
                flip.store(true, Ordering::SeqCst);
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            },
        );
        assert!(result.is_err());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "stop between attempts must start no further attempt"
        );
    }
}
