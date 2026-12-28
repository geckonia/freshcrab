//! Public worker reports. One datagram is one complete token, never a console line.
use crate::queue::{QueueEntry, now_unix};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const SOCKET: &str = ".steps";
const LOSS_SOCKET: &str = ".steps-loss";
const DRAIN_BATCH: usize = 256;
const FINAL_BATCH: usize = 1024;
const MAX_RUNS: usize = 32;
// Even pretty-printed, each event is under 512 bytes (only static strings and u64s).
const MAX_EVENTS: usize = 256;
// The longest `sockaddr_un` address, including the trailing NUL:
// Linux allows 108 bytes, macOS 104. A longer address fails the
// bind, so a direct bind must check first.
#[cfg(not(target_os = "linux"))]
const MAX_SUN_PATH: usize = 104;
// The largest datagram the platform accepts: macOS caps AF_UNIX
// datagrams at 2,048 bytes, so the 8,192-byte oversized fixture
// never reaches the receiver there — the send itself fails first.
#[cfg(all(test, target_os = "macos"))]
const OVERSIZED_DATAGRAM: usize = 2048;
#[cfg(all(test, not(target_os = "macos")))]
const OVERSIZED_DATAGRAM: usize = 8192;
// The OS error for a full datagram queue on macOS (ENOBUFS):
// Linux reports WouldBlock there instead.
#[cfg(all(test, target_os = "macos"))]
const QUEUE_FULL_OS_ERROR: i32 = 55;
const TTL: Duration = Duration::from_secs(3600);

fn token(bytes: &[u8]) -> Option<&'static str> {
    Some(match bytes {
        b"branch" => "branch",
        b"bump" => "bump",
        b"build" => "build",
        b"validate" => "validate",
        b"file" => "file",
        b"heartbeat" => "heartbeat",
        _ => return None,
    })
}

/// A report is an observation of worker intent, not confirmation of a queue write.
pub fn report(step: Option<&str>) {
    if std::env::var_os("FRESHCRAB_STEP_REPORTS").as_deref() == Some("1".as_ref()) {
        // Podman sets HOME to the mounted per-run directory.
        if let Some(home) = std::env::var_os("HOME") {
            send(Path::new(&home), step);
        }
    }
}

#[doc(hidden)]
pub fn send(dir: &Path, step: Option<&str>) {
    let Some(step) = token(step.unwrap_or("heartbeat").as_bytes()) else {
        return;
    };
    if let Ok(socket) = UnixDatagram::unbound()
        && socket.set_nonblocking(true).is_ok()
        && socket.send_to(step.as_bytes(), dir.join(SOCKET)).is_err()
    {
        // A full step queue cannot accept its own loss marker.
        let _ = socket.send_to(b"!", dir.join(LOSS_SOCKET));
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Event {
    pub seq: u64,
    pub time: u64,
    pub step: &'static str,
    pub severity: &'static str,
    pub message: &'static str,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Sample {
    pub events: VecDeque<Event>,
    pub last: u64,
    pub stopped: bool,
    pub unavailable: bool,
    pub lost: bool,
    pub finished_for: Option<(String, String, String)>,
}

impl Sample {
    fn push(&mut self, step: &'static str) {
        self.last += 1;
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(Event {
            seq: self.last,
            time: now_unix(),
            step,
            severity: "info",
            message: if step == "heartbeat" {
                "Worker checked in"
            } else {
                "Worker reported step"
            },
        });
    }
}

pub(crate) struct ReportSockets {
    steps: UnixDatagram,
    loss: UnixDatagram,
}

#[cfg(test)]
impl ReportSockets {
    pub(crate) fn test(steps: UnixDatagram) -> Self {
        let loss = UnixDatagram::unbound().unwrap();
        loss.set_nonblocking(true).unwrap();
        Self { steps, loss }
    }
}

struct Run {
    id: String,
    socket: Option<ReportSockets>,
    updated: Instant,
    sample: Arc<Sample>,
}

impl Run {
    fn drain(&mut self, terminal: bool) {
        let Some(socket) = &self.socket else { return };
        let last = self.sample.last;
        drain_steps(&mut self.sample, terminal, |buf| socket.steps.recv(buf));
        if !self.sample.lost && socket.loss.recv(&mut [0]).is_ok() {
            Arc::make_mut(&mut self.sample).lost = true;
        }
        if last != self.sample.last {
            self.updated = Instant::now();
        }
    }
}

fn drain_steps(
    sample: &mut Arc<Sample>,
    terminal: bool,
    mut recv: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
) {
    // Longer than every accepted token: truncation cannot yield a valid prefix.
    let mut bytes = [0; 16];
    let limit = if terminal { FINAL_BATCH } else { DRAIN_BATCH };
    for _ in 0..limit {
        let n = match recv(&mut bytes) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(_) => {
                Arc::make_mut(sample).lost = true;
                return;
            }
        };
        if let Some(step) = token(&bytes[..n]) {
            Arc::make_mut(sample).push(step);
        }
    }
    // A live writer must not monopolize the registry lock at shutdown.
    if terminal && !matches!(recv(&mut bytes), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    {
        Arc::make_mut(sample).lost = true;
    }
}

static RUNS: Mutex<VecDeque<Run>> = Mutex::new(VecDeque::new());

fn maintain(runs: &mut VecDeque<Run>, now: Instant) {
    runs.retain_mut(|run| {
        if now.saturating_duration_since(run.updated) >= TTL {
            if run.socket.is_none() {
                return false;
            }
            if !run.sample.events.is_empty() {
                Arc::make_mut(&mut run.sample).events.clear();
            }
        }
        run.drain(false);
        true
    });
}

fn reserve(runs: &mut VecDeque<Run>) -> bool {
    if runs.iter().filter(|r| !r.sample.unavailable).count() >= MAX_RUNS {
        let Some(index) = runs
            .iter()
            .position(|r| !r.sample.unavailable && r.sample.finished_for.is_some())
        else {
            return false;
        };
        runs.remove(index);
    }
    true
}

fn ensure_drain(started: &Mutex<bool>, spawn: impl FnOnce() -> bool) -> bool {
    let Ok(mut running) = started.lock() else {
        return false;
    };
    if !*running {
        *running = spawn();
    }
    *running
}

/// Log once per process that step reporting is unavailable: the
/// daemon otherwise degrades silently, and an operator cannot tell
/// a worker with no reports from an idle one. Bounded to one line
/// so a run of long-workdir launches does not fill the log.
fn warn_step_reports_unavailable(dir: &Path) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!(
            "worker reports unavailable for {}: step reporting is disabled for this run (the socket address is too long or the bind failed); the worker runs without step reports",
            dir.display()
        );
    }
}

pub(crate) fn bind(dir: &Path) -> Option<ReportSockets> {
    static STARTED: Mutex<bool> = Mutex::new(false);
    if !ensure_drain(&STARTED, || {
        std::thread::Builder::new()
            .name("worker-reports".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(Duration::from_millis(100));
                    let Ok(mut runs) = RUNS.lock() else { return };
                    maintain(&mut runs, Instant::now());
                }
            })
            .is_ok()
    }) {
        return None;
    }
    {
        let runs = RUNS.lock().ok()?;
        if runs
            .iter()
            .filter(|r| !r.sample.unavailable && r.sample.finished_for.is_none())
            .count()
            >= MAX_RUNS
        {
            return None;
        }
    }
    // The host workdir can exceed sockaddr_un even though /work is short.
    #[cfg(target_os = "linux")]
    let directory = std::fs::File::open(dir).ok()?;
    let bind_one = |name| {
        // Linux routes through /proc/self/fd so long workdirs still
        // bind; macOS has no procfs, so bind directly in the
        // directory — but only when the address fits sockaddr_un,
        // or the bind fails and the run is reported unavailable.
        #[cfg(target_os = "linux")]
        let path = format!("/proc/self/fd/{}/{name}", directory.as_raw_fd());
        #[cfg(not(target_os = "linux"))]
        let path = {
            let direct = dir.join(name);
            if direct.as_os_str().as_encoded_bytes().len() >= MAX_SUN_PATH {
                return None;
            }
            direct
        };
        let socket = UnixDatagram::bind(&path).ok()?;
        if socket.set_nonblocking(true).is_err() {
            let _ = std::fs::remove_file(&path);
            return None;
        }
        Some(socket)
    };
    let Some(steps) = bind_one(SOCKET) else {
        warn_step_reports_unavailable(dir);
        return None;
    };
    let Some(loss) = bind_one(LOSS_SOCKET) else {
        let _ = std::fs::remove_file(dir.join(SOCKET));
        warn_step_reports_unavailable(dir);
        return None;
    };
    Some(ReportSockets { steps, loss })
}

pub(crate) fn register(id: &str, socket: ReportSockets) -> bool {
    let Ok(mut runs) = RUNS.lock() else {
        return false;
    };
    if !reserve(&mut runs) {
        return false;
    }
    runs.push_back(Run {
        id: id.into(),
        socket: Some(socket),
        updated: Instant::now(),
        sample: Arc::default(),
    });
    true
}

#[doc(hidden)]
pub fn listen(dir: &Path, id: &str) -> bool {
    bind(dir).is_some_and(|socket| register(id, socket))
}

pub(crate) fn unlink(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(SOCKET));
    let _ = std::fs::remove_file(dir.join(LOSS_SOCKET));
}

#[doc(hidden)]
pub fn abandon(id: &str) {
    if let Ok(mut runs) = RUNS.lock() {
        runs.retain(|run| run.id != id);
    }
}

fn close(run: &mut Run, now: Instant) {
    if !run.sample.stopped {
        run.drain(true);
        run.socket = None;
        Arc::make_mut(&mut run.sample).stopped = true;
    }
    // Filing may stay cap-held for hours after the container exits.
    run.updated = now;
}

#[doc(hidden)]
pub fn stopped(id: &str) {
    let Ok(mut runs) = RUNS.lock() else { return };
    if let Some(run) = runs.iter_mut().find(|r| r.id == id) {
        close(run, Instant::now());
    } else if !id.is_empty()
        && id.len() <= 96
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        // Even after restart or capacity refusal, a confirmed exit ends polling.
        if runs.iter().filter(|r| r.sample.unavailable).count() >= MAX_RUNS
            && let Some(index) = runs.iter().position(|r| r.sample.unavailable)
        {
            runs.remove(index);
        }
        runs.push_back(Run {
            id: id.into(),
            socket: None,
            updated: Instant::now(),
            sample: Arc::new(Sample {
                stopped: true,
                unavailable: true,
                ..Sample::default()
            }),
        });
    }
}

type Identity = (String, String, String);
pub(crate) type Parked = HashMap<String, Option<Identity>>;

fn identity(entry: &QueueEntry) -> Option<Identity> {
    (entry.package.len() + entry.instance.len() + entry.created_at.len() <= 1024).then(|| {
        (
            entry.package.clone(),
            entry.instance.clone(),
            entry.created_at.clone(),
        )
    })
}

// Only previously parked runs are candidates: a new launch may not yet
// have a queue record, and a provisional clear may still roll back. A
// run is parked when its log receiver is tracked or its worker broker
// is registered: the two register independently, and either one left
// behind by a merged-away record must retire with it. Every record
// naming a run is a candidate — the spawn record and each
// dispatch-intent/orphan run beside it: a wrong-run outcome registers
// the broker under the actual run while only an intent names it, so
// a spawn-only candidate set would never retire it.
pub(crate) fn parked(entries: &[QueueEntry]) -> Parked {
    let tracked = samples();
    entries
        .iter()
        .flat_map(|entry| {
            entry
                .spawn_record
                .iter()
                .map(|spawn| spawn.run_id.clone())
                .chain(
                    entry
                        .dispatch_intents()
                        .into_iter()
                        .map(|intent| intent.run_id),
                )
                .filter(|id| {
                    tracked
                        .iter()
                        .any(|(key, s)| key == id && s.finished_for.is_none())
                        || crate::worker_broker::registered(id)
                        || crate::worker_egress::registered(id)
                })
                .map(|id| (id, identity(entry)))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Retire the parked runs no record stands for anymore.
/// Returns the runs whose broker abandon was unconfirmed:
/// the caller keeps them in its retry set, because no
/// later capture names a run no record stands for — the
/// next save or reload reconciles them again.
pub(crate) fn reconcile(mut before: Parked, entries: &[QueueEntry]) -> Parked {
    // A run still standing in any record — spawn or
    // dispatch-intent/orphan — keeps its broker and receiver:
    // clearing only the duplicate half of a same-run pair, or
    // merging the run from one record kind to the other,
    // retires nothing while the run itself stands.
    for entry in entries {
        if let Some(spawn) = &entry.spawn_record {
            before.remove(&spawn.run_id);
        }
        for intent in entry.dispatch_intents() {
            before.remove(&intent.run_id);
        }
    }
    // The removal is confirmed (a successful save or a reload):
    // a run absent now was cleared or replaced in another
    // process and never passed through this process's clear
    // funnels, so its broker stops here — a cleared run
    // authorizes no further OBS operation.
    // Only a quiesced run retires its log receiver: an
    // unconfirmed abandon keeps the receiver (and the
    // broker registry entry) and returns the run for the
    // caller's retry set, so the next reconcile retries
    // the same run instead of retiring beside a mutation
    // still landing.
    let mut unconfirmed = Parked::new();
    before.retain(|id, identity| {
        // Nonblocking: reconcile runs on the save/reload
        // path, and a blocking abandon would add the
        // quiesce bound per stuck run to every save. An
        // unconfirmed run keeps its receiver and registry
        // entry in the retry set until a later reconcile
        // confirms quiescence.
        let quiesced = crate::worker_broker::try_abandon(id);
        if !quiesced {
            eprintln!(
                "broker operation for cleared run {id} still in flight; keeping its log receiver for the retry"
            );
            unconfirmed.insert(id.clone(), identity.clone());
        }
        crate::worker_egress::abandon(id);
        quiesced
    });
    if !before.is_empty()
        && let Ok(mut runs) = RUNS.lock()
    {
        retire_removed(&mut runs, before, Instant::now());
    }
    unconfirmed
}

fn retire_removed(runs: &mut VecDeque<Run>, mut removed: Parked, now: Instant) {
    runs.retain_mut(|run| match removed.remove(&run.id) {
        None => true,
        Some(None) => false,
        Some(Some(key)) => {
            close(run, now);
            Arc::make_mut(&mut run.sample).finished_for = Some(key);
            true
        }
    });
}

pub(crate) fn finish(entry: &QueueEntry, id: &str) {
    let Some(key) = identity(entry) else {
        abandon(id);
        return;
    };
    let Ok(mut runs) = RUNS.lock() else { return };
    let Some(run) = runs.iter_mut().find(|r| r.id == id) else {
        return;
    };
    close(run, Instant::now());
    Arc::make_mut(&mut run.sample).finished_for = Some(key);
}

pub(crate) type Samples = Vec<(String, Arc<Sample>)>;

#[cfg(test)]
pub(crate) fn publish_test(id: &str, sample: Sample) {
    let mut runs = RUNS.lock().unwrap();
    assert!(reserve(&mut runs));
    runs.push_back(Run {
        id: id.into(),
        socket: None,
        updated: Instant::now(),
        sample: Arc::new(sample),
    });
}

pub(crate) fn samples() -> Samples {
    RUNS.lock()
        .map(|runs| {
            runs.iter()
                .rev()
                .filter(|r| r.socket.is_some() || r.updated.elapsed() < TTL)
                .map(|r| (r.id.clone(), r.sample.clone()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_step_socket_signals_loss_out_of_band() {
        let dir = crate::test_support::ShortWorkdir::new("log");
        let sockets = bind(dir.path()).unwrap();
        let path = dir.path().join(SOCKET);
        // The queue is private until registration. No drain thread can race this send.
        let mut accepted = 0;
        for _ in 0..FINAL_BATCH {
            let sender = UnixDatagram::unbound().unwrap();
            sender.set_nonblocking(true).unwrap();
            match sender.send_to(b"build", &path) {
                Ok(_) => accepted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                // macOS reports a full datagram queue as ENOBUFS
                // where Linux reports WouldBlock: either means the
                // queue stopped accepting, which is what this loop
                // is probing for.
                #[cfg(target_os = "macos")]
                Err(e) if e.raw_os_error() == Some(QUEUE_FULL_OS_ERROR) => break,
                Err(e) => panic!("{e}"),
            }
        }
        send(dir.path(), Some("validate --secret"));
        assert_eq!(
            sockets.loss.recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        send(dir.path(), Some("validate"));
        let mut run = Run {
            id: "pressure".into(),
            socket: Some(sockets),
            updated: Instant::now(),
            sample: Arc::default(),
        };
        close(&mut run, Instant::now());
        assert!(run.sample.lost);
        assert_eq!(run.sample.last, accepted);
        assert!(run.sample.events.iter().all(|e| e.step == "build"));
    }

    #[test]
    fn terminal_burst_keeps_the_last_step() {
        // Independent of the host's socket queue and send-buffer limits.
        let mut sample = Arc::new(Sample::default());
        let mut burst = std::iter::repeat_n("build", MAX_EVENTS).chain(["validate"]);
        drain_steps(&mut sample, true, |buf| {
            let step = burst.next().ok_or(std::io::ErrorKind::WouldBlock)?;
            buf[..step.len()].copy_from_slice(step.as_bytes());
            Ok(step.len())
        });
        assert_eq!(sample.events.back().unwrap().step, "validate");
        assert_eq!(sample.events.len(), MAX_EVENTS);
        assert_eq!(sample.events.front().unwrap().seq, 2);
        assert!(!sample.lost);
    }

    #[test]
    fn terminal_drain_is_bounded_even_for_invalid_datagrams() {
        for extra in [0, 1] {
            let mut sample = Arc::new(Sample::default());
            let mut reads = 0;
            drain_steps(&mut sample, true, |buf| {
                reads += 1;
                assert!(reads <= FINAL_BATCH + 1);
                if reads > FINAL_BATCH + extra {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                buf.copy_from_slice(b"build --secret!!");
                Ok(buf.len())
            });
            assert_eq!(sample.lost, extra != 0);
            assert!(sample.events.is_empty());
        }
    }

    #[test]
    fn drain_start_retries_failure_then_starts_only_once() {
        let started = Mutex::new(false);
        assert!(!ensure_drain(&started, || false));
        assert!(ensure_drain(&started, || true));
        assert!(ensure_drain(&started, || panic!("duplicate drain thread")));
    }

    #[test]
    fn finish_discards_an_unaddressable_run() {
        let id = "unaddressable-run";
        let entry = QueueEntry::new(
            &"x".repeat(1025),
            "1",
            "2",
            "repology",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        assert!(register(id, ReportSockets::test(receiver)));
        stopped(id);
        finish(&entry, id);
        assert!(sender.send(b"build").is_err());
        assert!(!samples().iter().any(|(key, _)| key == id));
    }

    #[test]
    fn parked_stop_confirmations_and_final_routing_renew_retention() {
        let start = Instant::now();
        let mut sample = Sample::default();
        sample.push("build");
        let mut runs = VecDeque::from([Run {
            id: "parked".into(),
            socket: None,
            updated: start,
            sample: Arc::new(sample),
        }]);
        close(&mut runs[0], start);
        close(&mut runs[0], start + TTL / 2);
        maintain(&mut runs, start + TTL);
        assert_eq!(runs.len(), 1, "last confirmation is only half a TTL old");
        let routed = start + TTL;
        retire_removed(
            &mut runs,
            Parked::from([("parked".into(), Some(Default::default()))]),
            routed,
        );
        maintain(&mut runs, routed + (TTL - Duration::from_secs(1)));
        assert_eq!(runs[0].sample.events[0].step, "build");
        assert!(runs[0].sample.finished_for.is_some());
        maintain(&mut runs, routed + TTL);
        assert!(runs.is_empty());
    }

    #[test]
    fn capacity_refuses_to_displace_live_receivers_and_idle_streams_resume() {
        let start = Instant::now();
        let mut runs = VecDeque::new();
        let mut writers = Vec::new();
        for i in 0..MAX_RUNS {
            let (socket, writer) = UnixDatagram::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            writers.push(writer);
            let mut sample = Sample::default();
            sample.push("branch");
            runs.push_back(Run {
                id: i.to_string(),
                socket: Some(ReportSockets::test(socket)),
                updated: start,
                sample: Arc::new(sample),
            });
        }
        assert!(!reserve(&mut runs));
        let expiry = start + TTL;
        maintain(&mut runs, expiry);
        assert!(runs.iter().all(|r| r.sample.events.is_empty()));
        for writer in &writers {
            writer.send(b"build").unwrap();
        }
        maintain(&mut runs, expiry);
        assert_eq!(runs.len(), MAX_RUNS);
        assert!(runs.iter().all(|r| r.sample.events[0].seq == 2));
        retire_removed(
            &mut runs,
            Parked::from([("3".into(), Some(Default::default()))]),
            expiry,
        );
        assert!(runs[3].socket.is_none());
        assert!(runs[3].sample.stopped);
        assert_eq!(runs[3].sample.events[0].seq, 2);
        assert!(reserve(&mut runs));
        assert_eq!(runs.len(), MAX_RUNS - 1);
        assert!(runs.iter().all(|run| run.socket.is_some()));
    }

    #[test]
    fn datagrams_are_complete_reports_and_survive_mount_removal() {
        let dir = crate::test_support::ShortWorkdir::new("log");
        let path = dir.path().join(SOCKET);
        let socket = UnixDatagram::bind(&path).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut run = Run {
            id: "run".into(),
            socket: Some(ReportSockets::test(socket)),
            updated: Instant::now(),
            sample: Arc::default(),
        };
        let hostile = UnixDatagram::unbound().unwrap();
        for bytes in [
            b"bu".as_slice(),
            b"ild",
            b"\xff",
            b"file\nbranch",
            b"<script>secret",
            &vec![b'x'; OVERSIZED_DATAGRAM],
        ] {
            hostile.send_to(bytes, &path).unwrap();
            run.drain(false);
        }
        send(dir.path(), Some("build --token private"));
        send(dir.path(), Some("branch"));
        send(dir.path(), Some("bump"));
        run.drain(false);
        let held = run.sample.clone();
        send(dir.path(), Some("build"));
        send(dir.path(), Some("validate"));
        send(dir.path(), Some("file"));
        drop(dir);
        run.drain(false);
        assert_eq!(held.events.len(), 2);
        assert_eq!(
            run.sample.events.iter().map(|e| e.step).collect::<Vec<_>>(),
            ["branch", "bump", "build", "validate", "file"]
        );
        let raw = serde_json::to_string(&run.sample.events).unwrap();
        assert!(!raw.contains("private") && !raw.contains("secret"));
        for _ in 0..1000 {
            Arc::make_mut(&mut run.sample).push("build");
        }
        assert_eq!(run.sample.events.len(), MAX_EVENTS);
        assert_eq!(run.sample.events.front().unwrap().seq, 750);
        assert_eq!(run.sample.events.back().unwrap().seq, 1005);
        assert!(serde_json::to_vec_pretty(&run.sample.events).unwrap().len() < 256 * 1024);
    }
}
