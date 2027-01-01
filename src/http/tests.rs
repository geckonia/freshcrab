use super::*;

#[test]
fn user_agent_carries_version_and_repository() {
    // The watcher was refused 403 by DistroWatch with a stale
    // version and the old repository URL — and the same stale
    // agent went to Repology, whose terms require a descriptive
    // agent naming the client. The agent is built from the
    // manifest, so it cannot go stale again.
    assert_eq!(
        USER_AGENT,
        format!(
            "freshcrab/{} (https://github.com/geckonia/freshcrab)",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert!(!USER_AGENT.contains("scarabeusiv"));
}

/// Bound for I/O on a socket a scripted test server accepted:
/// the 10 s matches the accept loop's missing-request guard.
const ACCEPTED_SOCKET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Bound for one capture-server read (head or body): the real
/// client sends a short JSON body, so anything past this is a
/// misbehaving peer, not a real request. Mirrors webui's
/// MAX_REQUEST_BYTES / MAX_BODY_BYTES (64 KiB each).
const CAPTURE_MAX_BYTES: usize = 64 * 1024;

/// Sets the shared shutdown flag when dropped: the client side
/// of a scripted test holds one, so a server blocked in its
/// accept loop stops waiting whether the test passes or its
/// first assertion fails — the flag is set on panic unwind
/// too, so a failing test does not wait out the server's
/// missing-request deadline before the scoped join returns.
struct ShutdownGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl ShutdownGuard {
    /// Arm the guard and hand back the flag the server polls:
    /// hold the guard on the client side, move the flag into
    /// the server thread.
    fn arm() -> (Self, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        (Self(std::sync::Arc::clone(&flag)), flag)
    }
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Accept one connection, polling the non-blocking listener
/// until a connection arrives, `deadline` passes, or
/// `shutdown` is set — a server whose client side failed
/// stops waiting for a request that will never come instead
/// of running out its missing-request deadline. Returns
/// `None` on shutdown.
fn accept_until(
    listener: &std::net::TcpListener,
    deadline: std::time::Instant,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Option<(std::net::TcpStream, std::net::SocketAddr)> {
    loop {
        match listener.accept() {
            Ok(pair) => return Some(pair),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                    return None;
                }
                assert!(std::time::Instant::now() < deadline, "missing test request");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Accept one connection, polling the non-blocking listener
/// until the missing-request guard fires.
fn accept_with_deadline(listener: &std::net::TcpListener) -> std::net::TcpStream {
    // No shutdown signal: this accept never stops early.
    let never = std::sync::atomic::AtomicBool::new(false);
    accept_until(
        listener,
        std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
        &never,
    )
    .map(|(socket, _)| socket)
    .expect("missing test request")
}

/// Bound the I/O on a socket a scripted test server accepted.
/// The listener is non-blocking so accept() can poll for the
/// request with a deadline — but on macOS an accepted socket
/// inherits that mode, and the request read below then races
/// the client's write: a read before the first bytes arrive
/// fails with WouldBlock and panics in lines().unwrap().
/// Restore blocking mode on the accepted socket (the listener
/// itself stays non-blocking) and set finite read/write
/// timeouts, so a peer that connects and never finishes its
/// headers cannot block the server thread — and the scoped
/// join waiting on it — forever. The read timeout is the
/// per-read inactivity cap the caller passes (the shared
/// bound everywhere but the silent-peer pin, which passes
/// its own short cap); the write timeout stays the shared
/// bound — the deadline covers reads, not writes.
fn configure_accepted(socket: &std::net::TcpStream, inactivity_cap: std::time::Duration) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(inactivity_cap)).unwrap();
    socket
        .set_write_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
        .unwrap();
    assert_eq!(socket.read_timeout().unwrap(), Some(inactivity_cap));
    assert_eq!(
        socket.write_timeout().unwrap(),
        Some(ACCEPTED_SOCKET_TIMEOUT)
    );
}

/// A reader that bounds each read by the time left until the
/// deadline: the socket timeout for a read is the smaller of
/// the remaining time and the per-read inactivity cap `cap`, so
/// a read that starts just before the deadline cannot block
/// for a full timeout past it. (Mirrors webui::DeadlineReader;
/// the fixtures cannot use that one — it is private to webui.)
struct DeadlineReader<'a> {
    inner: &'a std::net::TcpStream,
    deadline: std::time::Instant,
    cap: std::time::Duration,
}

impl std::io::Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let until_deadline = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        let remaining = until_deadline.min(self.cap);
        if remaining.is_zero() {
            // The deadline is already past: a zero socket
            // timeout would make the read return WouldBlock
            // at once, which the caller would have to
            // reinterpret — report the timeout directly.
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "deadline reached",
            ));
        }
        self.inner.set_read_timeout(Some(remaining))?;
        match self.inner.read(buf) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && (until_deadline <= self.cap
                    || std::time::Instant::now() >= self.deadline) =>
            {
                // The socket timeout was the time left until
                // the deadline, not the inactivity cap, so a
                // read that waits it out is a deadline expiry.
                // Report it as such, so callers see a deadline
                // error (TimedOut, message starting with
                // "deadline reached") whether the deadline was
                // already past (above) or expired under the
                // read. Without this a drip that lands on the
                // deadline surfaces as a bare WouldBlock /
                // TimedOut instead of a deadline error. The
                // message keeps the socket kind so the
                // proximate cause is not lost.
                // When the cap bounds the read instead, the
                // raw timeout propagates: the total deadline
                // still holds, and the caller can tell socket
                // inactivity from it. The post-read check
                // covers a cap-bounded read whose return was
                // delayed past the deadline by scheduler
                // latency.
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("deadline reached (socket read failed with {:?})", e.kind()),
                ))
            }
            other => other,
        }
    }
}

/// Bound for one scripted request head: mirrors webui's
/// MAX_REQUEST_BYTES. Counted on raw bytes, terminators
/// included, and checked before each chunk is appended, so
/// one long line cannot grow the buffer past it.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Read one request's headers off an accepted socket, bounded
/// in total by `deadline` and in size by MAX_HEADER_BYTES.
///
/// Two timeouts bound the read: the per-read cap `cap` on
/// socket inactivity, and the total `deadline` on the whole
/// head. `DeadlineReader`
/// sets each read's timeout to the smaller of the time left
/// until the deadline and the cap, and reports a timeout
/// as a deadline expiry when the deadline is the binding
/// bound, so a silent read near the deadline fails as a
/// deadline expiry, not inactivity, while a peer that
/// keeps sending but never finishes fails when the total
/// `deadline` passes. The deadline bounds the whole head,
/// not each read. The head is capped
/// incrementally on raw bytes, terminators included: the cap is
/// checked before each chunk is appended, so one long line
/// cannot grow the buffer past it. (Same shape as webui's
/// `read_request`: deadline check before every read,
/// oversized-head refusal.)
///
/// Accepted sockets inherit the listener's nonblocking mode on
/// macOS, and a read timeout does not restore blocking: with
/// O_NONBLOCK set, reads fail with WouldBlock instead of
/// waiting out the timeout. configure_accepted() restores
/// blocking mode and bounds the I/O before reading —
/// every socket these servers write to has been read here
/// first, so the bound applies before any write.
///
/// The request body is drained (by `Content-Length`, under
/// the same deadline) before returning: a server that writes
/// its reply and closes with unread body bytes in the
/// receive buffer resets the connection, and the client can
/// lose the reply to the RST — a scripted 302 surfacing as
/// "connection reset by peer" instead of the status. Body
/// bytes already read past the head terminator count toward
/// the length; only the remainder is read.
fn read_request_headers(
    socket: &std::net::TcpStream,
    deadline: std::time::Instant,
    cap: std::time::Duration,
) -> String {
    use std::io::Read;
    // One shared accepted-socket setup (blocking mode, both
    // timeouts, asserted) — the same helper the probe test
    // and the capture server use — instead of inlining part
    // of it here. The read timeout it sets is a baseline:
    // DeadlineReader overrides it per read with the time
    // left until the deadline.
    configure_accepted(socket, cap);
    let mut reader = DeadlineReader {
        inner: socket,
        deadline,
        cap,
    };
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = reader.read(&mut chunk).unwrap();
        if n == 0 {
            panic!("scripted request closed before sending a complete head");
        }
        assert!(
            head.len() + n <= MAX_HEADER_BYTES,
            "scripted request head exceeded {MAX_HEADER_BYTES} bytes"
        );
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = head
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
        {
            break end;
        }
    };
    let text = String::from_utf8(head[..head_end].to_vec()).unwrap();
    let content_length = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    assert!(
        content_length <= MAX_HEADER_BYTES,
        "scripted request body exceeded {MAX_HEADER_BYTES} bytes"
    );
    let mut remaining = content_length.saturating_sub(head.len() - head_end);
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let n = reader.read(&mut chunk[..want]).unwrap();
        if n == 0 {
            panic!("scripted request closed before sending a complete body");
        }
        remaining -= n;
    }
    text.lines()
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn scripted_gets(replies: &[&str], run: impl FnOnce(&UreqClient, &str)) -> Vec<String> {
    scripted_gets_timed(
        &replies
            .iter()
            .map(|reply| (*reply, std::time::Duration::ZERO))
            .collect::<Vec<_>>(),
        None,
        run,
    )
}

/// Like [`scripted_gets`], but each reply is sent after its delay
/// and the client agent carries `timeout` as its global timeout
/// (None leaves the agent without one). A reply is written
/// best-effort: a client that timed out has already gone away.
fn scripted_gets_timed(
    replies: &[(&str, std::time::Duration)],
    timeout: Option<std::time::Duration>,
    run: impl FnOnce(&UreqClient, &str),
) -> Vec<String> {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pkg", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let (shutdown_guard, shutdown) = ShutdownGuard::arm();
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            // One deadline for the accepts and the header reads:
            // the accept loop and the reads share it, so a read
            // starting late cannot run a full timeout past it.
            // It covers neither the intentional reply delay nor
            // the reply write below — those run outside it.
            let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
            let mut requests = Vec::new();
            for (reply, delay) in replies {
                let Some((mut socket, _)) = accept_until(&listener, deadline, &shutdown) else {
                    // The client side failed: stop waiting for
                    // requests that will never come and return
                    // what was read.
                    break;
                };
                let request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                std::thread::sleep(*delay);
                let (status, rest) = reply.split_once("\r\n").unwrap();
                let _ = write!(socket, "HTTP/1.1 {status}\r\nConnection: close\r\n{rest}");
                requests.push(request.to_ascii_lowercase());
            }
            requests
        });
        let client = UreqClient {
            agent: ureq::Agent::config_builder()
                .proxy(None)
                .timeout_global(timeout)
                .build()
                .into(),
            ..UreqClient::new()
        };
        run(&client, &url);
        // Signal shutdown before joining: on the normal path
        // the guard would otherwise drop only after the join,
        // so a run that made fewer requests than scripted
        // leaves the server waiting out the accept deadline.
        // The count check below fails promptly instead.
        drop(shutdown_guard);
        let requests = server.join().unwrap();
        assert_eq!(
            requests.len(),
            replies.len(),
            "server saw {} of {} scripted requests",
            requests.len(),
            replies.len()
        );
        requests
    })
}

/// Like [`scripted_gets`], but the server reads all `threads`
/// requests before answering any of them with a 200, then answers
/// one follow-up request with a 304. No thread can finish — and
/// store an entry — before every sibling has issued its request,
/// so the burst measures concurrent same-URL behaviour with no
/// scheduling luck involved.
fn scripted_concurrent_gets(threads: usize, run: impl FnOnce(&UreqClient, &str)) -> Vec<String> {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pkg", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let (shutdown_guard, shutdown) = ShutdownGuard::arm();
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            // One deadline for the accepts and the header reads,
            // shared by both (see scripted_gets_timed) — not for
            // the reply writes below, which run outside it.
            let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
            let read_request = |socket: &std::net::TcpStream| {
                read_request_headers(socket, deadline, ACCEPTED_SOCKET_TIMEOUT).to_ascii_lowercase()
            };
            let mut sockets = Vec::with_capacity(threads);
            for _ in 0..threads {
                let Some(pair) = accept_until(&listener, deadline, &shutdown) else {
                    // The client side failed: stop waiting for
                    // requests that will never come.
                    break;
                };
                sockets.push(pair);
            }
            let mut requests = Vec::with_capacity(threads + 1);
            for (socket, _) in &sockets {
                requests.push(read_request(socket));
            }
            for (mut socket, _) in sockets {
                // Best-effort: a client that timed out has
                // already gone away (same as scripted_gets_timed).
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"a\"\r\n\r\none"
                );
            }
            if let Some((mut socket, _)) = accept_until(&listener, deadline, &shutdown) {
                requests.push(read_request(&socket));
                let _ = write!(
                    socket,
                    "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nETag: \"a\"\r\n\r\n"
                );
            }
            requests
        });
        let client = UreqClient {
            agent: ureq::Agent::config_builder().proxy(None).build().into(),
            ..UreqClient::new()
        };
        run(&client, &url);
        // Signal shutdown before joining: on the normal path
        // the guard would otherwise drop only after the join,
        // so a run that made fewer requests than scripted
        // leaves the server waiting out the accept deadline.
        // The count check below fails promptly instead — the
        // follow-up request is optional, so the floor is the
        // concurrent burst itself.
        drop(shutdown_guard);
        let requests = server.join().unwrap();
        assert!(
            requests.len() >= threads,
            "server saw {} of {threads} concurrent requests",
            requests.len()
        );
        requests
    })
}

#[test]
fn revalidates_only_public_package_json() {
    assert!(public_pypi("https://pypi.org/pypi/foo-1.0/json"));
    // An empty userinfo is normalized away by the parser, so
    // `https://@pypi.org/...` is still the pypi.org origin:
    // the host is genuinely pypi.org, no credentials ride
    // along, and no raw spelling is retained for a trust
    // decision — so it stays accepted, unlike a non-empty
    // userinfo below.
    assert!(public_pypi("https://@pypi.org/pypi/foo/json"));
    // The origin is what matters: the host match is
    // case-insensitive and the default port is the same origin.
    assert!(public_pypi("https://PYPI.ORG/pypi/foo/json"));
    assert!(public_pypi("https://pypi.org:443/pypi/foo/json"));
    for url in [
        "https://u@pypi.org/pypi/foo/json",
        "https://pypi.org/pypi/foo/json?token=x",
        "https://pypi.org/pypi/../foo/json",
        "https://pypi.org.example/pypi/foo/json",
        "https://pypi.org:8443/pypi/foo/json",
    ] {
        assert!(!public_pypi(url));
    }
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\nVary: Accept-Encoding\r\n\r\none",
            "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
            "200 OK\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\ntwo",
            "304 Not Modified\r\nCache-Control: public\r\nCache-Control: NO-STORE\r\n\r\n",
            "200 OK\r\nETag: \"b\"\r\nVary: *\r\n\r\nthree",
            "200 OK\r\nETag: \"c\"\r\n\r\nfour",
            "429 Too Many Requests\r\n\r\n",
        ],
        |client, url| {
            for body in ["one", "one", "two", "two", "three", "four"] {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), body);
            }
            assert!(
                client
                    .get_pypi(url, DEFAULT_BODY_LIMIT)
                    .unwrap_err()
                    .is_rate_limited()
            );
        },
    );
    assert!(requests[1].contains("if-none-match: \"a\""));
    assert!(requests[2].contains("if-none-match: \"a\""));
    assert!(requests[3].contains("if-modified-since: sun, 06 nov 1994 08:49:37 gmt"));
    assert!(!requests[4].contains("if-"));
    assert!(!requests[5].contains("if-"));
}

#[test]
fn unauthenticated_quota_403_reads_rate_limited_plain_stays_forbidden() {
    // The real client reads the error response on the
    // unauthenticated path too: a corroborated quota 403
    // (exhausted remaining, rate-limit message) is a rate
    // limit, a plain 403 stays forbidden, and a 401 stays
    // a plain failure — never an auth rejection.
    let body = r#"{"message":"API rate limit exceeded"}"#;
    scripted_gets(
        &[
            &format!(
                "403 Forbidden\r\nX-RateLimit-Remaining: 0\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            "403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            "401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        ],
        |client, url| {
            assert!(client.get(url).unwrap_err().is_rate_limited());
            assert!(client.get(url).unwrap_err().is_forbidden());
            let denied = client.get(url).unwrap_err();
            assert!(!denied.is_auth_rejected());
            assert!(!denied.is_forbidden());
        },
    );
}

#[test]
fn get_bounded_caps_the_read_and_maps_status() {
    // A body at the cap reads whole; a body past it errors
    // instead of truncating, and a 404 keeps its typed mapping
    // on the bounded path.
    scripted_gets(
        &[
            "200 OK\r\nContent-Length: 5\r\n\r\nhello",
            "200 OK\r\nContent-Length: 6\r\n\r\nhello!",
            "404 Not Found\r\nContent-Length: 0\r\n\r\n",
        ],
        |client, url| {
            assert_eq!(client.get_bounded(url, 5).unwrap(), "hello");
            assert!(client.get_bounded(url, 5).is_err());
            assert!(client.get_bounded(url, 5).unwrap_err().is_not_found());
        },
    );
    // The default implementation (fakes, test doubles) caps
    // after the read with the same boundary.
    let fake = FakeHttpClient::new().with("https://example.invalid/pkg", "hello!");
    assert_eq!(
        fake.get_bounded("https://example.invalid/pkg", 6).unwrap(),
        "hello!"
    );
    assert!(fake.get_bounded("https://example.invalid/pkg", 5).is_err());
}

#[test]
fn get_pypi_caps_the_read_at_the_caller_bound() {
    // A bound past plain `get`'s 10 MiB default reads a large
    // project body whole; a bound under the body errors on the
    // fresh read and on a cached body answering a 304, and the
    // refused cached body stays cached for a bound that admits
    // it (one hit counted, for the served 304 only).
    let large = "x".repeat(11 * 1024 * 1024);
    let reply = format!("200 OK\r\nContent-Length: {}\r\n\r\n{large}", large.len());
    scripted_gets(
        &[
            &reply,
            "200 OK\r\nContent-Length: 6\r\n\r\nhello!",
            "200 OK\r\nETag: \"a\"\r\nContent-Length: 5\r\n\r\nhello",
            "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
            "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), large);
            assert!(client.get_pypi(url, 5).is_err());
            assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), "hello");
            assert!(client.get_pypi(url, 2).is_err());
            assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), "hello");
            assert_eq!(client.pypi_cache_stats().hits, 1);
        },
    );
}

#[test]
fn get_stream_reads_total_and_identity_from_headers() {
    // The real client's header plumbing: a 206 carries the
    // total in Content-Range and the identity in ETag; a 200
    // carries the total in Content-Length and the identity
    // falls back to Last-Modified; with neither validator, a
    // redirect's final URI is the identity, and it is a URI
    // identity, not a validator. The dump downloader trusts
    // all three, so they are pinned against a live local
    // server, not just through the Fake.
    use std::io::Read;
    scripted_gets(
        &[
            "206 Partial Content\r\nContent-Range: bytes 10-19/100\r\nETag: \"dump-a\"\r\n\r\n0123456789",
            "200 OK\r\nContent-Length: 5\r\nLast-Modified: Wed, 16 Dec 2026 04:10:20 GMT\r\n\r\nhello",
            "302 Found\r\nLocation: /dated\r\nContent-Length: 0\r\n\r\n",
            "200 OK\r\nContent-Length: 5\r\n\r\nhello",
        ],
        |client, url| {
            let (mut reader, status, total, identity) = client.get_stream(url, Some(10)).unwrap();
            assert_eq!(status, 206);
            assert_eq!(total, Some(100));
            assert_eq!(identity, Some(StreamIdentity::validator("\"dump-a\"")));
            let mut body = String::new();
            reader.read_to_string(&mut body).unwrap();
            assert_eq!(body, "0123456789");
            let (mut reader, status, total, identity) = client.get_stream(url, None).unwrap();
            assert_eq!(status, 200);
            assert_eq!(total, Some(5));
            assert_eq!(
                identity,
                Some(StreamIdentity::validator("Wed, 16 Dec 2026 04:10:20 GMT"))
            );
            let mut body = String::new();
            reader.read_to_string(&mut body).unwrap();
            assert_eq!(body, "hello");
            let (mut reader, status, _total, identity) = client.get_stream(url, None).unwrap();
            assert_eq!(status, 200);
            assert_eq!(
                identity,
                Some(StreamIdentity::uri(format!(
                    "{}/dated",
                    url.trim_end_matches("/pkg")
                )))
            );
            let mut body = String::new();
            reader.read_to_string(&mut body).unwrap();
            assert_eq!(body, "hello");
        },
    );
}

/// Like [`scripted_gets_timed`], but the server drips one body
/// in chunks with a delay before each chunk, so a slow
/// progressing transfer (or a stalled one) can be pinned
/// against the real client: the agent carries `agent_timeout`
/// as its global timeout, the stream path carries
/// `stream_budget` as its total budget and `stall_cap` as its
/// per-read stall bound.
fn scripted_drip_get(
    head: &str,
    chunks: &[(&[u8], std::time::Duration)],
    agent_timeout: Option<std::time::Duration>,
    stream_budget: std::time::Duration,
    stall_cap: std::time::Duration,
    run: impl FnOnce(&UreqClient, &str),
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pkg", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
            let mut socket = accept_with_deadline(&listener);
            let _request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
            let _ = socket.write_all(head.as_bytes());
            let _ = socket.flush();
            for (chunk, delay) in chunks {
                std::thread::sleep(*delay);
                let _ = socket.write_all(chunk);
                let _ = socket.flush();
            }
        });
        let client = UreqClient {
            agent: ureq::Agent::config_builder()
                .proxy(None)
                .timeout_global(agent_timeout)
                .build()
                .into(),
            stream_transfer_budget: stream_budget,
            stream_stall_cap: stall_cap,
            ..UreqClient::new()
        };
        run(&client, &url);
        server.join().unwrap();
    });
}

#[test]
fn get_stream_slow_progressing_body_survives_agent_global_timeout() {
    // The dump's multi-GB body shared the agent's 30 s
    // global deadline, so a healthy slower transfer timed out
    // inside io::copy. The stream path carries its own total
    // budget: a body that keeps progressing — each chunk inside
    // the stall cap — completes even past the agent's deadline.
    // The agent timeout is 1 s here so the test need not wait
    // out the production 30 s; the drip takes ~1.25 s. The
    // 250ms gaps keep ~750ms of margin against the 1s stall
    // cap: scheduling delay only lengthens the total past the
    // agent deadline, so the margin belongs on the gaps, not
    // on the separation.
    use std::io::Read;
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n";
    let chunks: &[(&[u8], std::time::Duration)] = &[
        (b"aa", std::time::Duration::from_millis(0)),
        (b"bb", std::time::Duration::from_millis(250)),
        (b"cc", std::time::Duration::from_millis(250)),
        (b"dd", std::time::Duration::from_millis(250)),
        (b"ee", std::time::Duration::from_millis(250)),
        (b"ff", std::time::Duration::from_millis(250)),
    ];
    scripted_drip_get(
        head,
        chunks,
        Some(std::time::Duration::from_secs(1)),
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(1),
        |client, url| {
            let (mut reader, status, total, _) = client.get_stream(url, None).unwrap();
            assert_eq!(status, 200);
            assert_eq!(total, Some(12));
            let mut body = String::new();
            reader.read_to_string(&mut body).unwrap();
            assert_eq!(body, "aabbccddeeff");
        },
    );
}

#[test]
fn get_stream_stalled_body_times_out() {
    // The control: a body that stops progressing fails on the
    // stall cap instead of hanging the sweep or succeeding
    // once the peer resumes. The agent carries
    // no global timeout here, so only the stall cap can fail
    // the read; the gap (3 s) is past it (1 s) and the read
    // must fail well before the peer resumes.
    use std::io::Read;
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
    let chunks: &[(&[u8], std::time::Duration)] = &[
        (b"aa", std::time::Duration::from_millis(0)),
        (b"bb", std::time::Duration::from_secs(3)),
    ];
    scripted_drip_get(
        head,
        chunks,
        None,
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(1),
        |client, url| {
            let (mut reader, status, _, _) = client.get_stream(url, None).unwrap();
            assert_eq!(status, 200);
            let start = std::time::Instant::now();
            let mut body = String::new();
            let error = reader.read_to_string(&mut body).unwrap_err();
            // The body reader wraps the ureq error in an io
            // error with kind Other, so the timeout is read off
            // the inner error, not the kind.
            let is_timeout = error.get_ref().is_some_and(|inner| {
                inner
                    .downcast_ref::<ureq::Error>()
                    .is_some_and(|e| matches!(e, ureq::Error::Timeout(_)))
            });
            assert!(
                is_timeout,
                "stalled read failed with {error:?}, not a timeout"
            );
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "stalled read took {:?}, past the 1 s stall cap",
                start.elapsed()
            );
        },
    );
}

#[test]
fn cache_limits_do_not_truncate_or_refuse_fresh_responses() {
    let large = "x".repeat(128 * 1024 + 1);
    let reply = format!(
        "200 OK\r\nETag: \"big\"\r\nContent-Length: {}\r\n\r\n{large}",
        large.len()
    );
    scripted_gets(
        &[
            &reply,
            "200 OK\r\nETag: \"small\"\r\nContent-Length: 2\r\n\r\nok",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), large);
            assert!(client.pypi.lock().unwrap().is_empty());
            for i in 0..128 {
                client.remember(
                    &format!("{url}/{i}"),
                    ValidatedBody {
                        header: "if-none-match",
                        validator: "\"old\"".into(),
                        body: "old".into(),
                    },
                );
            }
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "ok");
            assert_eq!(client.pypi.lock().unwrap().len(), 128);
        },
    );
}

#[test]
fn incompatible_304_retries_once_without_reusing_another_package() {
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\n\r\none",
            "200 OK\r\nETag: \"a\"\r\nCache-Control: no-store\r\n\r\ntwo",
            "304 Not Modified\r\nETag: \"b\"\r\n\r\n",
            "200 OK\r\nETag: \"b\"\r\n\r\nthree",
            "412 Precondition Failed\r\n\r\n",
            "304 Not Modified\r\n\r\n",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert_eq!(
                client
                    .get_pypi(&format!("{url}2"), DEFAULT_BODY_LIMIT)
                    .unwrap(),
                "two"
            );
            assert_eq!(client.pypi.lock().unwrap().len(), 1);
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "three");
            assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
        },
    );
    assert!(!requests[1].contains("if-"));
    assert!(requests[2].contains("if-none-match: \"a\""));
    assert!(!requests[3].contains("if-"));
    assert!(requests[4].contains("if-none-match: \"b\""));
    assert!(!requests[5].contains("if-"));
}

#[test]
fn get_header_refuses_redirects() {
    // ureq forwards custom headers across redirects, so a
    // credential header read must never follow one: the
    // 302 surfaces as an error and no second request is
    // made to the redirect target.
    let requests = scripted_gets(&["302 Found\r\nLocation: /other\r\n\r\n"], |client, url| {
        let error = client
            .get_header(url, "X-Redmine-API-Key", "key-9")
            .unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains("key-9"));
    });
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("x-redmine-api-key: key-9"));
}

#[test]
fn credentialed_paths_refuse_redirects() {
    // ureq forwards the Authorization header across
    // redirects, so every credentialed path must refuse to
    // follow one: the 302 surfaces as an error, no second
    // request reaches the redirect target, and the
    // credential never appears in the error. The keyed
    // (Bugzilla key in the query) and webhook (secret in
    // the path) sends carry the credential in the URL, so
    // they refuse redirects on the same terms.
    let reply = "302 Found\r\nLocation: /other\r\n\r\n";

    let requests = scripted_gets(&[reply], |client, url| {
        let password = crate::test_support::fake_password();
        let error = client.get_auth(url, "user", &password).unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains(&password));
    });
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("authorization: basic "));

    let requests = scripted_gets(&[reply], |client, url| {
        let error = client.get_bearer(url, "tok-9").unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains("tok-9"));
    });
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("authorization: bearer tok-9"));

    let requests = scripted_gets(&[reply], |client, url| {
        let error = client
            .get_keyed(&format!("{url}?Bugzilla_api_key=key-9"))
            .unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains("key-9"));
    });
    assert_eq!(requests.len(), 1);

    let requests = scripted_gets(&[reply], |client, url| {
        let password = crate::test_support::fake_password();
        let error = client
            .post(url, "<x/>", Some(("user", &password)))
            .unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains(&password));
    });
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("authorization: basic "));

    let requests = scripted_gets(&[reply], |client, url| {
        let error = client
            .post_json(&format!("{url}/secret-9"), "{}")
            .unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains("secret-9"));
    });
    assert_eq!(requests.len(), 1);

    let requests = scripted_gets(&[reply], |client, url| {
        let error = client.post_json_bearer(url, "{}", "tok-9").unwrap_err();
        assert!(error.to_string().contains("302"), "error was: {error}");
        assert!(!error.to_string().contains("tok-9"));
    });
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("authorization: bearer tok-9"));
}

#[test]
fn conditional_redirect_restarts_without_validators() {
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\n\r\none",
            "302 Found\r\nLocation: /other\r\n\r\n",
            "302 Found\r\nLocation: /other\r\n\r\n",
            "200 OK\r\nETag: \"a\"\r\n\r\nother",
            "304 Not Modified\r\n\r\n",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "other");
            assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
        },
    );
    assert!(requests[1].contains("if-none-match"));
    assert!(requests[2].starts_with("get /pkg "));
    assert!(requests[3].starts_with("get /other "));
    assert!(requests[2..].iter().all(|r| !r.contains("if-")));
}

#[test]
fn pypi_cache_hit_rate_after_watch_list_churn() {
    // The cache holds 128 entries and never evicts, so once
    // it is full a churned watch list refetches every new URL
    // while the retained entries keep hitting. First visits are
    // cold regardless of policy, so the measurement revisits the
    // 64 new URLs: they miss again — and are refused again —
    // because the full cache never stored them, while the
    // retained entries keep hitting. The counters pin that:
    // 0% on the churned set across both visits, 100% on the
    // retained set, occupancy stuck at 128.
    let mut replies: Vec<String> = Vec::with_capacity(256);
    for i in 0..64 {
        replies.push(format!("200 OK\r\nETag: \"n{i}\"\r\n\r\nnew-{i}"));
    }
    for i in 0..64 {
        replies.push(format!("200 OK\r\nETag: \"n{i}\"\r\n\r\nnew-{i}"));
    }
    for _ in 0..128 {
        replies.push("304 Not Modified\r\nETag: \"old\"\r\n\r\n".to_string());
    }
    let refs: Vec<&str> = replies.iter().map(String::as_str).collect();
    let requests = scripted_gets(&refs, |client, url| {
        for i in 0..128 {
            client.remember(
                &format!("{url}/{i}"),
                ValidatedBody {
                    header: "if-none-match",
                    validator: "\"old\"".into(),
                    body: "old".into(),
                },
            );
        }
        // A churned watch list: 64 URLs the cache has never seen.
        for i in 0..64 {
            assert_eq!(
                client
                    .get_pypi(&format!("{url}/new-{i}"), DEFAULT_BODY_LIMIT)
                    .unwrap(),
                format!("new-{i}")
            );
        }
        let stats = client.pypi_cache_stats();
        assert_eq!(stats.requests, 64);
        assert_eq!(stats.misses, 64);
        assert_eq!(stats.refused, 64);
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.hit_rate(), 0.0);
        assert_eq!(client.pypi.lock().unwrap().len(), 128);
        // The same 64 URLs again: still cold, because the full
        // cache refused to store them on the first visit.
        for i in 0..64 {
            assert_eq!(
                client
                    .get_pypi(&format!("{url}/new-{i}"), DEFAULT_BODY_LIMIT)
                    .unwrap(),
                format!("new-{i}")
            );
        }
        let stats = client.pypi_cache_stats();
        assert_eq!(stats.requests, 128);
        assert_eq!(stats.misses, 128);
        assert_eq!(stats.refused, 128);
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.hit_rate(), 0.0);
        assert_eq!(client.pypi.lock().unwrap().len(), 128);
        // The retained watch list still hits on every entry.
        for i in 0..128 {
            assert_eq!(
                client
                    .get_pypi(&format!("{url}/{i}"), DEFAULT_BODY_LIMIT)
                    .unwrap(),
                "old"
            );
        }
        let stats = client.pypi_cache_stats();
        assert_eq!(stats.requests, 256);
        assert_eq!(stats.hits, 128);
        assert_eq!(stats.refused, 128);
        assert_eq!(stats.hit_rate(), 0.5);
        assert_eq!(client.pypi.lock().unwrap().len(), 128);
    });

    // Replies are positional: the server answers in order
    // regardless of what the client asked, so the counters
    // alone cannot prove the client asked for the right thing.
    // Assert the request targets and conditional headers on
    // every pass: both churn passes fetch the new URLs
    // unconditionally (the full cache refused to store them,
    // so there is no validator to send), and the retained
    // pass revalidates each entry.
    assert_eq!(requests.len(), 256);
    for i in 0..64 {
        assert!(
            requests[i].starts_with(&format!("get /pkg/new-{i} ")),
            "churn pass 1 request {i}: {}",
            requests[i]
        );
        assert!(!requests[i].contains("if-"));
        assert!(
            requests[64 + i].starts_with(&format!("get /pkg/new-{i} ")),
            "churn pass 2 request {i}: {}",
            requests[64 + i]
        );
        assert!(!requests[64 + i].contains("if-"));
    }
    for i in 0..128 {
        assert!(
            requests[128 + i].starts_with(&format!("get /pkg/{i} ")),
            "retained request {i}: {}",
            requests[128 + i]
        );
        assert!(requests[128 + i].contains("if-none-match: \"old\""));
    }
}

#[test]
fn pypi_cache_concurrent_same_url_requests_are_not_coalesced() {
    // Concurrent same-URL requests each fetch
    // unconditionally — there is no in-flight dedup, so a burst of
    // parallel checks for one package costs one transfer per
    // thread. The follow-up sequential check revalidates the
    // single stored entry.
    const THREADS: usize = 8;
    let requests = scripted_concurrent_gets(THREADS, |client, url| {
        let barrier = std::sync::Barrier::new(THREADS);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(THREADS);
            for _ in 0..THREADS {
                handles.push(scope.spawn(|| {
                    barrier.wait();
                    client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap()
                }));
            }
            for handle in handles {
                assert_eq!(handle.join().unwrap(), "one");
            }
        });
        let stats = client.pypi_cache_stats();
        assert_eq!(stats.requests, THREADS as u64);
        assert_eq!(stats.misses, THREADS as u64);
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.retries, 0);
        assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
        assert_eq!(client.pypi_cache_stats().hits, 1);
    });
    assert_eq!(requests.len(), THREADS + 1);
    assert!(requests[..THREADS].iter().all(|r| !r.contains("if-")));
    assert!(requests[THREADS].contains("if-none-match: \"a\""));
}

#[test]
fn pypi_unconditional_retry_has_no_combined_deadline() {
    // One `get_pypi` call can issue two requests — a
    // conditional one, then an unconditional retry after a 412 —
    // and each leg carries its own global timeout. There is no
    // combined deadline: the retry leg gets a fresh timeout after
    // the conditional leg has already consumed most of one. The
    // proof is a success, not an error classification: each leg
    // answers after 1020ms against a 2s per-leg timeout, so the
    // second call takes ~2.04s and still succeeds — past a
    // hypothetical combined 2s deadline — because each leg gets
    // its own fresh 2s. The delays sit just past half the
    // timeout, which maximises the smaller per-leg margin
    // (~980ms each): scheduling delay only ever adds to the
    // total, so the separation past a combined deadline needs
    // far less room than the legs need against their own
    // timeouts. The earlier 400ms/200ms/250ms shape left the
    // retry leg 150ms of margin, and a scheduling pause on the
    // macOS CI runner consumed it — the leg timed out with
    // `timeout: global` even though the retry correctly carried
    // a fresh budget. The proof must stay on the real clock:
    // the deadline lives inside the ureq agent, which exposes
    // no clock injection, so a virtual-clock or fake-transport
    // version would stop pinning the real agent behaviour. The
    // timer starts immediately before the second call, so
    // listener setup and the warm-up GET cannot pad it, and no
    // error variant is read as a timeout.
    let timeout = std::time::Duration::from_secs(2);
    let requests = scripted_gets_timed(
        &[
            (
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                std::time::Duration::ZERO,
            ),
            (
                "412 Precondition Failed\r\n\r\n",
                std::time::Duration::from_millis(1020),
            ),
            (
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                std::time::Duration::from_millis(1020),
            ),
        ],
        Some(timeout),
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            let start = std::time::Instant::now();
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert!(start.elapsed() > timeout);
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 2);
            assert_eq!(stats.retries, 1);
        },
    );
    assert_eq!(requests.len(), 3);
    assert!(requests[1].contains("if-none-match: \"a\""));
    assert!(!requests[2].contains("if-"));
}

#[test]
fn incompatible_vary_304_retries() {
    // A 304 whose `Vary` lists a field this client never
    // varies on does not match the cached entry, so the
    // conditional leg retries unconditionally instead of reusing
    // the body — the `retries` counter includes this case.
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\n\r\none",
            "304 Not Modified\r\nETag: \"a\"\r\nVary: Cookie\r\n\r\n",
            "200 OK\r\nETag: \"a\"\r\n\r\none",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 2);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.retries, 1);
        },
    );
    assert_eq!(requests.len(), 3);
    assert!(requests[1].contains("if-none-match: \"a\""));
    assert!(!requests[2].contains("if-"));
}

#[test]
fn http_error_on_conditional_leg_is_not_stale() {
    // An HTTP error on the conditional leg never counts as
    // `stale` — ureq surfaces 4xx/5xx as errors, so the call
    // fails with the mapped variant. The entry the lookup
    // removed is not restored on the error path, so the cache
    // is empty afterwards.
    let requests = scripted_gets(
        &["200 OK\r\nETag: \"a\"\r\n\r\none", "404 Not Found\r\n\r\n"],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert!(
                client
                    .get_pypi(url, DEFAULT_BODY_LIMIT)
                    .unwrap_err()
                    .is_not_found()
            );
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 2);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.stale, 0);
            assert_eq!(stats.retries, 0);
            assert_eq!(client.pypi.lock().unwrap().len(), 0);
        },
    );
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains("if-none-match: \"a\""));
}

#[test]
fn conditional_200_with_no_store_is_stale() {
    // A conditional 200 counts as `stale` once its body
    // has been read — even with `Cache-Control: no-store`, where
    // the body is served but never admitted, so the next call
    // misses again instead of revalidating. The positive count
    // sits alongside the HTTP-error zero case: a 404 on the same
    // leg counts nothing, a conditional 200 counts one.
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\n\r\none",
            "200 OK\r\nETag: \"b\"\r\nCache-Control: no-store\r\n\r\ntwo",
            "200 OK\r\nETag: \"c\"\r\n\r\nthree",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "two");
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 2);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.stale, 1);
            assert_eq!(stats.retries, 0);
            // The no-store body was never admitted: the next call
            // fetches unconditionally instead of revalidating.
            assert_eq!(client.pypi.lock().unwrap().len(), 0);
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "three");
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 3);
            assert_eq!(stats.misses, 2);
            assert_eq!(stats.stale, 1);
        },
    );
    assert_eq!(requests.len(), 3);
    assert!(requests[1].contains("if-none-match: \"a\""));
    assert!(!requests[2].contains("if-"));
}

#[test]
fn truncated_conditional_200_body_is_not_stale() {
    // A conditional 200 whose body never arrives counts
    // nothing — the increment moved past the body read, so a
    // truncated body (fewer bytes than `Content-Length`, then
    // close) leaves `stale` at zero instead of counting a
    // replacement that never happened.
    let requests = scripted_gets(
        &[
            "200 OK\r\nETag: \"a\"\r\n\r\none",
            "200 OK\r\nETag: \"b\"\r\nContent-Length: 100\r\n\r\nshort",
        ],
        |client, url| {
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 2);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.stale, 0);
            assert_eq!(stats.retries, 0);
        },
    );
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains("if-none-match: \"a\""));
}

#[test]
fn scripted_server_waits_for_a_slow_first_request() {
    // On macOS an accepted socket inherits the listener's
    // non-blocking mode, so a server thread that reads before
    // the client writes gets WouldBlock and panics in
    // lines().unwrap() — the rust-macos flake that failed
    // incompatible_304_retries_once_without_reusing_another_package
    // and conditional_redirect_restarts_without_validators. The
    // fix restores blocking mode on accept and bounds the
    // socket's I/O; this test pins that deterministically, and
    // pins it on the production path: the server configures
    // nothing itself, the client writes only after the server
    // signals it has accepted, and the probe runs after the
    // production setup (read_request_headers) and before the
    // reply is written, so a dropped setup fails the test
    // instead of being masked by the test's own setup. No
    // sleep stands in for the ordering.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let request = std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut socket = accept_with_deadline(&listener);
            // The server does not configure the socket itself:
            // the production GET path below (read_request_headers)
            // is the only setup. The probe therefore verifies the
            // mode that path established: on macOS, where an
            // accepted socket inherits non-blocking mode, a
            // dropped configure_accepted would make the probe
            // return at once instead of stalling.
            ready_tx.send(()).unwrap();
            let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
            let request =
                read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT)
                    .to_ascii_lowercase();
            // The write timeout is set only by configure_accepted
            // (DeadlineReader touches the read timeout alone), so
            // this pins that the production setup ran. On Linux,
            // where an accepted socket is blocking by default, the
            // probe read alone would not catch a dropped setup.
            assert_eq!(
                socket.write_timeout().unwrap(),
                Some(ACCEPTED_SOCKET_TIMEOUT),
                "read_request_headers did not configure the accepted socket"
            );
            // Probe after setup, before releasing the writer: the
            // client sent the full head and nothing more, so a
            // probe read can only stall until its timeout on a
            // blocking socket. On a non-blocking socket it returns
            // at once. Probe with a short timeout so the pin stays
            // fast, then restore the configured one before writing
            // the reply.
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                .unwrap();
            let mut probe = [0u8; 1];
            let probe_start = std::time::Instant::now();
            let err = socket.read(&mut probe).unwrap_err();
            // A timed-out read surfaces as WouldBlock on Unix
            // (TimedOut on Windows); either way it is the
            // stall, not a failure. What proves the socket is
            // blocking is that the read waited out the probe
            // timeout: on a non-blocking socket it returns at
            // once.
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "probe read failed with {err}"
            );
            assert!(
                probe_start.elapsed() >= std::time::Duration::from_millis(50),
                "probe read returned after {:?}: socket is non-blocking, not blocking with a timeout",
                probe_start.elapsed()
            );
            socket
                .set_read_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
                .unwrap();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            .unwrap();
            request
        });
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        // The server has accepted; only now does the client
        // write, so the first request is ordered, not slept for.
        ready_rx.recv().unwrap();
        write!(stream, "GET /pkg HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        // Bound the client read too, in time and in bytes:
        // the reply ends at Connection: close, but a server
        // that never replies must fail the test, not hang it.
        stream
            .set_read_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
            .unwrap();
        let mut reply = String::new();
        stream.take(64 * 1024).read_to_string(&mut reply).unwrap();
        assert!(reply.contains("ok"));
        server.join().unwrap()
    });
    assert!(request.contains("get /pkg"));
}

/// Drive `read_request_headers` on a socket fed by a peer thread,
/// returning the reader thread's join result and the time the
/// read took. The reader panics (fail-loud) when the head is
/// oversized or the deadline passes; the test asserts on the
/// join, so the panic is observed, not propagated — and the
/// elapsed time pins which bound fired. The per-read inactivity
/// cap is `cap` — the shared bound at most call sites, a short
/// test-specific one where the pin is the inactivity mechanism
/// itself. The feed also receives the reader's done channel:
/// a peer that must drop only after the read finished waits
/// on it instead of sleeping past the cap — on a slow machine
/// the reader could otherwise still be waiting when the peer
/// drops, and the read would fail at EOF instead of on
/// inactivity.
fn read_headers_from_peer(
    deadline: std::time::Duration,
    cap: std::time::Duration,
    feed: impl FnOnce(std::net::TcpStream, std::sync::mpsc::Receiver<()>) + Send + 'static,
) -> (std::thread::Result<String>, std::time::Duration) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        feed(stream, reader_done_rx);
    });
    // Bounded accept: a peer that fails to connect must fail
    // the test after the missing-request guard, not hang the
    // suite on an unbounded accept.
    listener.set_nonblocking(true).unwrap();
    let socket = accept_with_deadline(&listener);
    let start = std::time::Instant::now();
    let reader = std::thread::spawn(move || read_request_headers(&socket, start + deadline, cap));
    let result = reader.join();
    let elapsed = start.elapsed();
    // The reader is done: release a peer waiting on its
    // shutdown before joining it, so the join cannot wait on
    // a peer that is waiting on this signal.
    let _ = reader_done_tx.send(());
    let _ = peer.join();
    (result, elapsed)
}

/// The panic message carried by a failed `read_headers_from_peer`
/// join: empty when the read succeeded (the tests below all
/// expect a failure, so an empty message fails the assertion).
fn failed_read_message(result: &std::thread::Result<String>) -> String {
    match result {
        Ok(_) => String::new(),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default(),
    }
}

#[test]
fn scripted_head_cap_refuses_a_single_oversized_line() {
    // The head cap is checked before each chunk is appended,
    // on raw bytes: one header line past 64 KiB must fail
    // while it is still being read, not after the whole line
    // has been buffered — a single-line head is the case a
    // per-line cap misses entirely.
    let (result, _) = read_headers_from_peer(
        std::time::Duration::from_secs(10),
        ACCEPTED_SOCKET_TIMEOUT,
        |mut stream, _reader_done| {
            use std::io::Write;
            let mut line = b"X-Big: ".to_vec();
            line.extend(std::iter::repeat_n(b'a', 70 * 1024));
            line.extend_from_slice(b"\r\n");
            let _ = stream.write_all(&line);
        },
    );
    assert!(result.is_err());
    assert!(
        failed_read_message(&result).contains("exceeded"),
        "oversized head failed as: {}",
        failed_read_message(&result)
    );
}

#[test]
fn scripted_head_total_deadline_fires_despite_a_dripping_peer() {
    // A peer that keeps sending — one line every 200 ms, well
    // inside the socket inactivity timeout — must still fail:
    // the failure is the total header deadline, not socket
    // inactivity. The deadline is short (1 s) so the pin stays
    // fast; the elapsed time proves the total deadline fired
    // (around 1 s), not the 10 s inactivity bound.
    let (result, elapsed) = read_headers_from_peer(
        std::time::Duration::from_secs(1),
        ACCEPTED_SOCKET_TIMEOUT,
        |mut stream, _reader_done| {
            use std::io::Write;
            let _ = stream.write_all(b"GET /pkg HTTP/1.1\r\n");
            for i in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(200));
                if stream
                    .write_all(format!("X-Drip: {i}\r\n").as_bytes())
                    .is_err()
                {
                    break;
                }
            }
        },
    );
    assert!(result.is_err());
    assert!(
        failed_read_message(&result).contains("deadline reached"),
        "slow-drip read failed as: {}",
        failed_read_message(&result)
    );
    assert!(
        elapsed >= std::time::Duration::from_millis(850)
            && elapsed < std::time::Duration::from_secs(5),
        "slow-drip read took {elapsed:?}, expected around the 1 s deadline"
    );
}

#[test]
fn scripted_head_silent_peer_fails_on_socket_inactivity() {
    // The other side of the distinction: a peer that connects
    // and sends nothing must fail on socket inactivity, not
    // on the total deadline — the deadline here is 30 s, so a
    // failure around 1 s can only be the test-specific 1 s
    // inactivity cap `DeadlineReader` sets. The pin is the failure
    // mechanism as well as the time: a timed-out read surfaces
    // as WouldBlock on Unix (TimedOut on Windows), while a peer
    // that merely disconnects fails with the EOF panic instead
    // — so a total-deadline-only read cannot pass. The cap is
    // test-specific, so the pin stays fast instead of carrying
    // the shared 10 s bound. The peer waits for the reader to
    // fail before dropping: a sleep just past the cap races a
    // slow reader, which would see the EOF instead.
    let (result, elapsed) = read_headers_from_peer(
        std::time::Duration::from_secs(30),
        std::time::Duration::from_secs(1),
        |stream, reader_done| {
            // Synchronized shutdown: drop only after the read
            // failed, so the read cannot fail at EOF instead.
            let _ = reader_done.recv();
            drop(stream);
        },
    );
    assert!(result.is_err());
    // The mechanism, not just the timing: a socket inactivity
    // timeout surfaces as WouldBlock on Unix (TimedOut on
    // Windows). A peer that merely disconnects fails with
    // "scripted request closed before sending a complete head"
    // instead, so this assertion is what makes the test
    // discriminate inactivity from the total deadline.
    let message = failed_read_message(&result);
    assert!(
        message.contains("WouldBlock") || message.contains("TimedOut"),
        "silent read failed as: {message}"
    );
    assert!(
        elapsed >= std::time::Duration::from_millis(850)
            && elapsed < std::time::Duration::from_secs(5),
        "silent read took {elapsed:?}, expected around the 1 s inactivity cap"
    );
}

#[test]
fn scripted_head_drains_the_request_body() {
    // A POST body that arrives after the head must be read
    // before the server replies: closing with unread body
    // bytes in the receive buffer resets the connection, and
    // the client can lose the scripted reply to the RST.
    // The peer sends the head alone first — the reader must
    // still be waiting — then the body, and only then may
    // the reader return.
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let socket = accept_with_deadline(&listener);
        let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
        let request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
        done_tx.send(request).unwrap();
    });
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "POST /pkg HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"
    )
    .unwrap();
    assert!(
        done_rx
            .recv_timeout(std::time::Duration::from_millis(200))
            .is_err(),
        "reader returned before the request body arrived"
    );
    stream.write_all(b"<x/>").unwrap();
    let request = done_rx.recv_timeout(ACCEPTED_SOCKET_TIMEOUT).unwrap();
    assert!(request.contains("POST /pkg"), "request was: {request}");
    reader.join().unwrap();
}

#[test]
fn stalled_body_after_headers_is_a_timeout() {
    // Headers promise a body that stalls: the read must time out and
    // keep its Timeout classification. The 2 s global timeout and
    // elapsed time prove the timeout fired, not a hang; the server
    // holds sockets 3 s, past it. Two phases, two connections: a
    // direct agent call establishes the response (200, promised
    // length, headers deliberately 1 s late, past the 600 ms bound a
    // bounded client would fail), then public `UreqClient::get`,
    // timed alone, pins the body timeout and its error mapper. The
    // second request's headers have a 600 ms deadline, so withholding
    // them fails the elapsed floor. The scoped server thread joins
    // even on early assertion failure.
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/pkg");
    std::thread::scope(|scope| {
        let (_shutdown_guard, shutdown) = ShutdownGuard::arm();
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            // Two connections, served in turn: the first pins
            // the response phase, the second exercises the
            // public get. Each answers headers promising 100
            // bytes and then stalls: the sockets stay open
            // through the 3 s sleep, so the body read on each
            // times out on the client's 2 s global timeout
            // instead of ending at EOF.
            let mut sockets = Vec::new();
            for connection in 0..2 {
                let Some((mut socket, _)) = accept_until(
                    &listener,
                    std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
                    &shutdown,
                ) else {
                    // The client side failed its first
                    // assertion: stop waiting for a request
                    // that will never come instead of running
                    // out the accept deadline.
                    return;
                };
                // No setup of its own: the production GET path
                // (read_request_headers) configures the socket, so a
                // dropped setup is not masked by the test (see
                // scripted_server_waits_for_a_slow_first_request).
                let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
                let _request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                // The first response's headers arrive
                // deliberately late: 1 s is past the
                // 600 ms header deadline the stalled-body
                // client carries, but inside the 2 s global
                // budget — so the first direct call() below
                // only succeeds when it is not bound by
                // that deadline.
                if connection == 0 {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                // The header write must succeed: a synchronous
                // write failure (the client already gone) is a loud
                // failure, not a silent one. It does not by itself
                // prove the peer read the headers — a write that
                // merely entered the kernel send buffer succeeds
                // too — so receipt is proven client-side below, by
                // call() returning Ok.
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                sockets.push(socket);
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        });
        // Two clients, only one with the header bound:
        // the probe client carries only the 2 s global
        // timeout, so the first direct call() below is not
        // time-boxed by the 600 ms header deadline — it
        // proves the headers arrived even when they are
        // slow. The stalled-body
        // client carries that distinct shorter header
        // deadline on top of the same 2 s global budget:
        // the body read runs against the 2 s global, but
        // the headers must arrive within 600 ms. A server
        // that withholds the second response's headers
        // then fails at ~600 ms — below the 1.8 s floor
        // below — instead of passing as a body timeout
        // at ~2 s. The doubled scale keeps ~600ms of
        // scheduling margin on the immediate second headers
        // and ~1s on the late first headers; the earlier
        // 300ms bound left the second headers only 300ms.
        let probe_client = UreqClient {
            agent: ureq::Agent::config_builder()
                .proxy(None)
                .timeout_global(Some(std::time::Duration::from_secs(2)))
                .build()
                .into(),
            ..UreqClient::new()
        };
        let client = UreqClient {
            agent: ureq::Agent::config_builder()
                .proxy(None)
                .timeout_global(Some(std::time::Duration::from_secs(2)))
                .timeout_recv_response(Some(std::time::Duration::from_millis(600)))
                .build()
                .into(),
            ..UreqClient::new()
        };
        // call() returns only once the response headers arrive:
        // Ok here proves the client obtained the response, so
        // the timeout below is for the body, not the headers.
        // (A server that never sends headers fails here, with
        // a timeout from call(), not below.) The probe runs
        // on the deadline-free client and is timed: its
        // headers arrive 1 s in, past the 600 ms bound
        // the stalled-body client carries — so an elapsed
        // time at or past 600 ms is what proves the delay
        // was real. Without it, fast headers would make the
        // probe's Ok prove nothing: even a bound client
        // would have succeeded.
        let probe_start = std::time::Instant::now();
        let response = probe_client
            .agent
            .get(&url)
            .header("User-Agent", USER_AGENT)
            .call()
            .expect("response headers not received");
        let probe_elapsed = probe_start.elapsed();
        assert!(
            probe_elapsed >= std::time::Duration::from_millis(600),
            "first direct call took {probe_elapsed:?}, expected at least 600 ms: the headers arrive 1 s in, so a shorter wait would mean the delay never happened"
        );
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("Content-Length")
                .and_then(|value| value.to_str().ok()),
            Some("100")
        );
        // The first response is dropped unread: its body was
        // never the point — the second request is the one that
        // exercises the public get.
        drop(response);
        // Time the public GET on its own: the elapsed time
        // below pins the body timeout on this request, not
        // the two requests combined. The header phase is
        // unproven by the first call() above — that proves
        // headers only for the first connection. This
        // request's header phase has its own 600 ms deadline
        // (timeout_recv_response on this client), distinct
        // from the 2 s global budget the body read runs
        // against: a server that withholds these headers
        // fails at ~600 ms, below the 1.8 s floor, while a
        // stalled body fails at ~2 s. The variant alone
        // cannot tell them apart — both map to is_timeout().
        let get_start = std::time::Instant::now();
        let err = client.get(&url).unwrap_err();
        let get_elapsed = get_start.elapsed();
        assert!(err.is_timeout(), "stalled body failed as: {err}");
        assert!(
            get_elapsed >= std::time::Duration::from_millis(1800)
                && get_elapsed < std::time::Duration::from_secs(5),
            "public GET stalled body took {get_elapsed:?}, expected around the 2 s global timeout"
        );
        server.join().unwrap()
    });
}

#[test]
fn sequence_serves_every_credentialed_get_path() {
    // `with_sequence` promises successive credentialed GET
    // bodies: Basic/Signature (get_auth), bearer (freshcrab
    // and geectl domains), credential header, and keyed
    // reads all consume the sequence; an unauthenticated
    // read does not.
    let url = "https://example.com/seq";
    let http = FakeHttpClient::new()
        .with(url, "canned")
        .with_sequence(url, &["one", "two", "three", "four", "five"]);
    assert_eq!(http.get(url).unwrap(), "canned");
    assert_eq!(
        http.get_auth(url, "u", &crate::test_support::fake_password())
            .unwrap(),
        "one"
    );
    assert_eq!(http.get_bearer(url, "tok").unwrap(), "two");
    assert_eq!(
        <FakeHttpClient as geectl::http::HttpClient>::get_with(
            &http,
            url,
            &geectl::auth::Credentials::Bearer {
                token: "tok".into()
            },
        )
        .unwrap(),
        "three"
    );
    assert_eq!(http.get_header(url, "X-Key", "v").unwrap(), "four");
    assert_eq!(http.get_keyed(url).unwrap(), "five");
    assert_eq!(http.get_bearer(url, "tok").unwrap(), "five");
}

#[test]
fn basic_auth_header_format() {
    assert_eq!(
        basic_auth_header("martin", "secret"),
        "Basic bWFydGluOnNlY3JldA=="
    );
}

#[test]
fn bearer_auth_header_format() {
    assert_eq!(bearer_auth_header("tok-123"), "Bearer tok-123");
}

#[test]
fn get_with_headers_truncates_to_range() {
    // A Range read models the server's 206: the canned body
    // is truncated to the requested range; a cut that lands
    // mid-character fails with the transport's strict-UTF-8
    // refusal; any other header set, or a malformed Range,
    // reads the whole body.
    let http = FakeHttpClient::new().with("https://example.com/f", "0123456789");
    let ranged = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
        &http,
        "https://example.com/f",
        &[("Range", "bytes=0-3")],
    )
    .unwrap();
    assert_eq!(ranged, "0123");
    let whole = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
        &http,
        "https://example.com/f",
        &[("Accept", "application/xml")],
    )
    .unwrap();
    assert_eq!(whole, "0123456789");
    let malformed = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
        &http,
        "https://example.com/f",
        &[("Range", "bytes=5-9")],
    )
    .unwrap();
    assert_eq!(malformed, "0123456789");
    let unicode = FakeHttpClient::new().with("https://example.com/u", "héllo");
    let cut = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
        &unicode,
        "https://example.com/u",
        &[("Range", "bytes=0-1")],
    );
    // A cut that lands mid-character fails like production's
    // strict-UTF-8 read, instead of rounding to a boundary
    // the server never sends.
    let err = cut.unwrap_err();
    assert!(err.to_string().contains("not valid UTF-8"));
}

#[test]
fn fake_download_over_cap_leaves_no_file_and_uncapped_writes() {
    // The capped and uncapped fake downloads share one
    // write path: over the cap refuses with
    // `ContentTooLarge` before the file is created, so no
    // file is left; at the cap and uncapped the canned
    // body lands whole, and a pre-existing destination
    // refuses instead of being overwritten.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let url = "https://example.com/f";
    let http = FakeHttpClient::new().with(url, "0123456789");
    let dir = crate::test_support::test_tempdir().expect("tempdir");

    let capped = dir.path().join("capped");
    let err = GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, &capped, 9)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    assert!(!capped.exists(), "over-cap download left a file");

    let written =
        GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, &capped, 10).unwrap();
    assert_eq!(written, 10);
    assert_eq!(std::fs::read_to_string(&capped).unwrap(), "0123456789");

    let uncapped = dir.path().join("uncapped");
    let written = GeectlHttpClient::get_to_file(&http, url, &Credentials::None, &uncapped).unwrap();
    assert_eq!(written, 10);
    assert_eq!(std::fs::read_to_string(&uncapped).unwrap(), "0123456789");
    // A pre-existing destination refuses on both routes
    // with `AlreadyExists`, like the real transport, and
    // its bytes stand: the shared write path cannot drift
    // into one route overwriting or misnaming the refusal.
    for dest in [&capped, &uncapped] {
        for err in [
            GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, dest, 10)
                .unwrap_err(),
            GeectlHttpClient::get_to_file(&http, url, &Credentials::None, dest).unwrap_err(),
        ] {
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
        }
        assert_eq!(std::fs::read_to_string(dest).unwrap(), "0123456789");
    }
}

#[test]
fn auth_rejected_variant_displays_and_detects() {
    let err = HttpError::AuthRejected("http status: 401".to_string());
    assert!(err.is_auth_rejected());
    assert!(format!("{err}").contains("auth rejected"));
    assert!(format!("{err}").contains("401"));
    let other = HttpError::Other("http status: 500".to_string());
    assert!(!other.is_auth_rejected());
    assert_eq!(format!("{other}"), "http error: http status: 500");
}

#[test]
fn fake_status_model_maps_statuses() {
    // Fake credentials for example.invalid: the value is
    // irrelevant to every assertion (the fake ignores it),
    // and a literal password trips CodeQL
    // rust/hard-coded-cryptographic-value, so it comes from
    // the environment with an empty default.
    let password = std::env::var("FRESHCRAB_FAKE_PASSWORD").unwrap_or_default();
    let http = FakeHttpClient::new()
        .with_status("https://example.invalid/ok", 200, "body")
        .with_status("https://example.invalid/rejected", 400, "bad request")
        .with_status("https://example.invalid/denied", 401, "unauthorized")
        .with_status("https://example.invalid/forbidden", 403, "forbidden")
        .with_status("https://example.invalid/missing", 404, "not found")
        .with_status("https://example.invalid/broken", 500, "boom");
    assert_eq!(
        http.get("https://example.invalid/ok").unwrap(),
        "body".to_string()
    );
    // A 401 on an unauthenticated read is a plain failure and
    // a 403 a forbidden, neither an auth rejection: there are
    // no credentials to reject.
    let denied = http.get("https://example.invalid/denied").unwrap_err();
    assert!(!denied.is_auth_rejected());
    assert!(
        !http
            .get("https://example.invalid/forbidden")
            .unwrap_err()
            .is_auth_rejected()
    );
    // A 401 on a credentialed call is an auth rejection, a
    // 403 a forbidden.
    assert!(
        http.get_auth("https://example.invalid/denied", "u", &password)
            .unwrap_err()
            .is_auth_rejected()
    );
    assert!(
        http.get_auth("https://example.invalid/forbidden", "u", &password)
            .unwrap_err()
            .is_forbidden()
    );
    assert!(
        !http
            .get_auth("https://example.invalid/forbidden", "u", &password)
            .unwrap_err()
            .is_auth_rejected()
    );
    // A 500 on a credentialed call is still a plain failure.
    assert!(
        !http
            .get_auth("https://example.invalid/broken", "u", &password)
            .unwrap_err()
            .is_auth_rejected()
    );
    let missing = http.get("https://example.invalid/missing").unwrap_err();
    assert!(!missing.is_auth_rejected());
    // A 400 is a bad request by status, on the fake as on the
    // real client — distinct from a plain failure, so a caller
    // can tell a request the server refused from one that
    // failed in transport.
    let rejected = http.get("https://example.invalid/rejected").unwrap_err();
    assert!(rejected.is_bad_request());
    assert!(!rejected.is_auth_rejected());
    assert!(!rejected.is_not_found());
    assert!(!rejected.is_rate_limited());
    // A 404 is a not-found by status, on the fake as on the real client.
    assert!(missing.is_not_found());
    let broken = http.get("https://example.invalid/broken").unwrap_err();
    assert!(!broken.is_auth_rejected());
    // No canned response at all is still a plain failure.
    assert!(
        !http
            .get("https://example.invalid/unknown")
            .unwrap_err()
            .is_auth_rejected()
    );
}

#[test]
fn stalled_get_does_not_block_other_gets() {
    // A stalled GET sleeps 60 s; the stalled-set check is
    // copied out before the sleep, so a GET to another URL
    // answers while the stall is in progress instead of
    // blocking on the stalled-set lock for the full minute.
    // The handshake proves the spawned thread entered the
    // stall before the other GET is timed: without it the
    // test could pass vacuously if the thread never started.
    // The 10 s bound is far above a local fake round trip.
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let stalled_url = "https://example.invalid/stalled";
    let other_url = "https://example.invalid/other";
    let (stall_tx, stall_rx) = mpsc::channel();
    let http = Arc::new(
        FakeHttpClient::new()
            .with_stalled(stalled_url)
            .with_stall_signal(stall_tx)
            .with(other_url, "body"),
    );
    let stalled_http = Arc::clone(&http);
    // Detached on purpose: the stalled thread sleeps 60 s
    // and the suite must not wait for it.
    let _ = std::thread::spawn(move || {
        let _ = stalled_http.get(stalled_url);
    });
    stall_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("stalled thread never entered the stall");
    let start = Instant::now();
    let body = http.get(other_url).unwrap();
    assert_eq!(body, "body".to_string());
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "other GET blocked on the stalled lock for {:?}",
        start.elapsed()
    );
}

#[test]
fn fake_bearer_get_records_url_and_maps_statuses() {
    let http = FakeHttpClient::new()
        .with_status("https://example.invalid/ok", 200, "body")
        .with_status("https://example.invalid/denied", 401, "unauthorized")
        .with_status("https://example.invalid/forbidden", 403, "forbidden")
        .with_status("https://example.invalid/missing", 404, "not found")
        .with_status("https://example.invalid/broken", 500, "boom");
    assert_eq!(
        http.get_bearer("https://example.invalid/ok", "tok-secret")
            .unwrap(),
        "body".to_string()
    );
    // The bearer call is recorded apart from plain and Basic
    // GETs, like `authed_gets` records Basic calls.
    assert_eq!(
        http.bearer_gets(),
        vec!["https://example.invalid/ok".to_string()]
    );
    assert!(http.gets().is_empty());
    assert!(http.authed_gets().is_empty());
    // A 401 on a bearer <redacted> is an auth rejection, a 403 a
    // forbidden, like on a Basic call; a 500 is a plain failure.
    assert!(
        http.get_bearer("https://example.invalid/denied", "tok-secret")
            .unwrap_err()
            .is_auth_rejected()
    );
    assert!(
        http.get_bearer("https://example.invalid/forbidden", "tok-secret")
            .unwrap_err()
            .is_forbidden()
    );
    assert!(
        !http
            .get_bearer("https://example.invalid/forbidden", "tok-secret")
            .unwrap_err()
            .is_auth_rejected()
    );
    assert!(
        !http
            .get_bearer("https://example.invalid/broken", "tok-secret")
            .unwrap_err()
            .is_auth_rejected()
    );
    // A 404 is a not-found by status, on the fake as on the real client.
    assert!(
        http.get_bearer("https://example.invalid/missing", "tok-secret")
            .unwrap_err()
            .is_not_found()
    );
    // The token never appears in an error: a missing canned
    // response and a rejection both carry only the URL and the
    // status, never the credential.
    let missing = http
        .get_bearer("https://example.invalid/unknown", "tok-secret")
        .unwrap_err();
    assert!(!missing.is_auth_rejected());
    assert!(!format!("{missing}").contains("tok-secret"));
    let denied = http
        .get_bearer("https://example.invalid/denied", "tok-secret")
        .unwrap_err();
    assert!(!format!("{denied}").contains("tok-secret"));
}

#[test]
fn fake_post_status_model_maps_auth_rejection() {
    let http = FakeHttpClient::new().with_post_status(
        "https://example.invalid/create",
        401,
        "unauthorized",
    );
    let err = http
        .post(
            "https://example.invalid/create",
            "<request/>",
            Some(("u", "p")),
        )
        .unwrap_err();
    assert!(err.is_auth_rejected());
    // Without credentials a 401 on a POST is a plain failure, not
    // an auth rejection: there are no credentials to reject.
    let err = http
        .post("https://example.invalid/create", "<request/>", None)
        .unwrap_err();
    assert!(!err.is_auth_rejected());
}

#[test]
fn ureq_mappers_map_404_by_status() {
    // The real client's mappers decide 404 by status, like the
    // fake's `canned`: a 404 maps to NotFound on both paths.
    let err = map_ureq_error(ureq::Error::StatusCode(404));
    assert!(err.is_not_found());
    assert!(!err.is_auth_rejected());
    let err = map_ureq_auth_error(ureq::Error::StatusCode(404));
    assert!(err.is_not_found());
    assert!(!err.is_auth_rejected());
    let err = map_ureq_auth_error(ureq::Error::StatusCode(401));
    assert!(err.is_auth_rejected());
    assert!(!err.is_not_found());
    let err = map_ureq_error(ureq::Error::StatusCode(500));
    assert!(!err.is_not_found());
    assert!(!err.is_auth_rejected());
}

#[test]
fn ureq_mappers_map_429_to_the_rate_limited_variant() {
    // A 429 maps to the RateLimited variant on both paths — the
    // rate-limit check keys on the variant, never on the error
    // text — and a 429 is neither an auth rejection nor a 404.
    for err in [
        map_ureq_error(ureq::Error::StatusCode(429)),
        map_ureq_auth_error(ureq::Error::StatusCode(429)),
    ] {
        assert!(err.is_rate_limited());
        assert!(!err.is_auth_rejected());
        assert!(!err.is_not_found());
    }
    // The fake maps a canned 429 the same way, so a test that
    // cans one exercises the variant production reads.
    let http =
        FakeHttpClient::new().with_status("https://example.invalid/limited", 429, "slow down");
    let err = http.get("https://example.invalid/limited").unwrap_err();
    assert!(err.is_rate_limited());
    assert!(!err.is_auth_rejected());
    assert!(!err.is_not_found());
}

#[test]
fn fake_stream_maps_400_to_the_bad_request_variant() {
    // The fake's `get_stream` mirrors `canned` (and the
    // production mappers): a canned 400 reads BadRequest, not
    // a plain failure — a caller that keys on the variant must
    // see the same variant from the stream path as from `get`.
    let http = FakeHttpClient::new().with_status("https://example.invalid/bad", 400, "bad request");
    // No `unwrap_err`: the streamed Ok value holds a
    // `Box<dyn Read>`, which is not `Debug`.
    let err = match http.get_stream("https://example.invalid/bad", None) {
        Ok(_) => panic!("a canned 400 must not read as a stream"),
        Err(err) => err,
    };
    assert!(err.is_bad_request());
    assert!(!err.is_not_found());
    assert!(!err.is_rate_limited());
    // And `get` on the same canned response agrees.
    let err = http.get("https://example.invalid/bad").unwrap_err();
    assert!(err.is_bad_request());
}

#[test]
fn transient_typed_classification_and_webhook_403_is_forbidden() {
    // Transient is classified typed at the mapper from
    // the ureq variant / io ErrorKind — including the
    // routing/interrupted kinds a phrase list
    // missed — on every mapper; error text alone never
    // retries. A webhook 403 is Forbidden like every
    // other mapper, with the secret URL scrubbed.
    use std::io::ErrorKind;
    for kind in [
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::NotConnected,
        ErrorKind::BrokenPipe,
        ErrorKind::Interrupted,
        ErrorKind::UnexpectedEof,
        ErrorKind::AddrNotAvailable,
        ErrorKind::NetworkDown,
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
    ] {
        for err in [
            map_ureq_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
            map_ureq_auth_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
            map_body_read_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
            map_ureq_webhook_error(
                "https://discord.example/hook/SECRET-TOKEN",
                ureq::Error::Io(std::io::Error::new(kind, "x")),
            ),
        ] {
            assert!(err.is_transient_transport(), "{kind:?} must retry: {err:?}");
            assert!(!err.to_string().contains("SECRET-TOKEN"));
        }
    }
    for err in [
        map_ureq_error(ureq::Error::HostNotFound),
        map_ureq_error(ureq::Error::ConnectionFailed),
        map_ureq_auth_error(ureq::Error::HostNotFound),
    ] {
        assert!(err.is_transient_transport(), "{err:?} must retry");
    }
    // WouldBlock/TimedOut read as a timeout, still retried
    // — bare or inside a decompression failure alike.
    for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        for err in [
            map_ureq_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
            map_ureq_error(ureq::Error::Decompress(
                "gzip",
                std::io::Error::new(kind, "x"),
            )),
            map_body_read_error(ureq::Error::Decompress(
                "gzip",
                std::io::Error::new(kind, "x"),
            )),
        ] {
            assert!(err.is_timeout() && err.is_transient_transport(), "{err:?}");
        }
    }
    // The fake's stream read maps 403 Forbidden like
    // production and the canned fake.
    let fake = FakeHttpClient::new().with_status("https://example.invalid/dump", 403, "forbidden");
    let err = match fake.get_stream("https://example.invalid/dump", None) {
        Ok(_) => panic!("canned 403 must not stream"),
        Err(err) => err,
    };
    assert!(err.is_forbidden(), "{err:?}");
    // Text phrases alone never classify: a status answer
    // or a parse failure carrying disconnect words is not
    // retried.
    for message in [
        "http status: 500",
        "io: Peer disconnected",
        "invalid response: connection reset",
    ] {
        assert!(
            !HttpError::Other(message.to_string()).is_transient_transport(),
            "{message} must not retry on text alone"
        );
    }
    assert!(!map_ureq_error(ureq::Error::StatusCode(500)).is_transient_transport());
    assert!(
        !map_ureq_error(ureq::Error::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            "x"
        )))
        .is_transient_transport()
    );
    let err = map_ureq_webhook_error(
        "https://discord.example/hook/SECRET-TOKEN",
        ureq::Error::StatusCode(403),
    );
    assert!(err.is_forbidden(), "{err:?}");
    assert!(!err.to_string().contains("SECRET-TOKEN"));
}

#[test]
fn ureq_mappers_map_timeout_to_the_timeout_variant() {
    // A ureq timeout maps to the Timeout variant on every
    // mapper — the timeout check keys on the variant, never on
    // the error text — and a timeout is neither a rate limit
    // nor an auth rejection nor a 404.
    for err in [
        map_ureq_error(ureq::Error::Timeout(ureq::Timeout::Global)),
        map_ureq_auth_error(ureq::Error::Timeout(ureq::Timeout::Global)),
        map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::Timeout(ureq::Timeout::Global),
        ),
    ] {
        assert!(err.is_timeout());
        assert!(!err.is_rate_limited());
        assert!(!err.is_auth_rejected());
        assert!(!err.is_not_found());
    }
    // The webhook arm scrubs the URL out of the message like
    // the other arms; the timeout text itself never carries
    // the URL, so the pin is the exact message form, not the
    // absence of the secret (which would pass vacuously).
    let webhook = map_ureq_webhook_error(
        "https://discord.example/hook/SECRET-TOKEN",
        ureq::Error::Timeout(ureq::Timeout::Global),
    );
    assert_eq!(
        webhook.to_string(),
        "http error (timed out): timeout: global"
    );
}

#[test]
fn credentialed_get_maps_rate_limited_403_to_rate_limited() {
    // GitHub answers a secondary rate limit — and an exhausted
    // primary quota — with 403, not 429. A 403 that carries a
    // rate-limit signal is a throttle, never an auth rejection:
    // the poll retries it instead of aborting. The signal is
    // an `X-RateLimit-Remaining: 0` header, a corroborated
    // `Retry-After`, or a body naming the rate limit.
    scripted_gets(
        &[
            "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit. Please wait a few minutes before you try again.\"}",
            "403 Forbidden\r\nX-RateLimit-Remaining: 0\r\n\r\n{\"message\": \"API rate limit exceeded for user ID 1.\"}",
            "403 Forbidden\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit.\"}",
        ],
        |client, url| {
            for _ in 0..3 {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_rate_limited(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
            }
        },
    );
}

#[test]
fn credentialed_get_maps_retry_after_only_403_to_forbidden() {
    // A bare Retry-After is not a throttle signal: WAFs and
    // maintenance pages send it on plain 403s for every
    // forge, and reading it as a rate limit would downgrade
    // a loud forbidden to a quiet skip. GitHub's throttle
    // corroborates it — a rate-limit message or the
    // X-RateLimit-Remaining header family.
    scripted_gets(
        &[
            "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"Resource not accessible by integration\"}",
            "403 Forbidden\r\nRetry-After: soon\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
            "403 Forbidden\r\nRetry-After: -5\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
        ],
        |client, url| {
            for _ in 0..3 {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_forbidden(), "{err:?}");
                assert!(!err.is_rate_limited(), "{err:?}");
            }
        },
    );
}

#[test]
fn credentialed_get_maps_corroborated_retry_after_403_to_rate_limited() {
    // GitHub's secondary limit: a valid Retry-After (delay
    // seconds or an HTTP-date) alongside the rate-limit
    // header family, even when the message does not name
    // the limit and quota remains.
    scripted_gets(
        &[
            "403 Forbidden\r\nRetry-After: 60\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
            "403 Forbidden\r\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
        ],
        |client, url| {
            for _ in 0..2 {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_rate_limited(), "{err:?}");
            }
        },
    );
}

#[test]
fn error_body_message_duplicate_keys_last_wins_in_prefix_and_strict() {
    // Duplicate top-level message keys: the strict parse
    // keeps the last, so the truncated-prefix recovery must
    // too — otherwise the same body reads as a throttle or
    // not depending on whether the cap cut it.
    assert_eq!(
        error_body_message(r#"{"message": "Forbidden", "message": "API rate limit exceeded"}"#),
        Some("API rate limit exceeded".to_string())
    );
    assert_eq!(
        error_body_message(
            r#"{"message": "Forbidden", "message": "API rate limit exceeded", "pad": ""#
        ),
        Some("API rate limit exceeded".to_string())
    );
    assert_eq!(
        error_body_message(
            r#"{"message": "API rate limit exceeded", "message": "Forbidden", "pad": ""#
        ),
        Some("Forbidden".to_string())
    );
    // An escaped spelling of the duplicate key is the same
    // key in both readings: the last value wins.
    assert_eq!(
        error_body_message(
            r#"{"message": "Forbidden", "mess\u0061ge": "API rate limit exceeded"}"#
        ),
        Some("API rate limit exceeded".to_string())
    );
    assert_eq!(
        error_body_message(
            r#"{"message": "Forbidden", "mess\u0061ge": "API rate limit exceeded", "pad": ""#
        ),
        Some("API rate limit exceeded".to_string())
    );
    assert_eq!(
        error_body_message(
            r#"{"message": "API rate limit exceeded", "mess\u0061ge": "Forbidden", "pad": ""#
        ),
        Some("Forbidden".to_string())
    );
    // A last duplicate that is not a string has no message,
    // like the strict parse.
    assert_eq!(
        error_body_message(
            r#"{"message": "API rate limit exceeded", "message": {"text": "x"}, "pad": ""#
        ),
        None
    );
}

#[test]
fn fake_credentialed_403_with_rate_limit_message_is_rate_limited() {
    // The fake mirrors the real credentialed mapper: a
    // canned 403 whose message names the rate limit is a
    // throttle there too, so a source test can can the
    // GitHub shape instead of only a plain forbidden.
    let http = FakeHttpClient::new().with_status(
        "https://example.invalid/limited",
        403,
        r#"{"message": "API rate limit exceeded"}"#,
    );
    let err = http
        .get_bearer("https://example.invalid/limited", "token")
        .unwrap_err();
    assert!(err.is_rate_limited(), "{err:?}");
}

#[test]
fn fake_credentialed_403_header_signal_matches_production() {
    // The fake cans response headers, so the header half
    // of the throttle signal is testable without a socket:
    // corroborated Retry-After reads rate-limited, a bare
    // Retry-After reads forbidden — production's verdicts.
    let http = FakeHttpClient::new()
        .with_status_headers(
            "https://example.invalid/throttled",
            403,
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
            r#"{"message": "Forbidden"}"#,
        )
        .with_status_headers(
            "https://example.invalid/denied",
            403,
            &[("Retry-After", "60")],
            r#"{"message": "Forbidden"}"#,
        );
    let err = http
        .get_bearer("https://example.invalid/throttled", "token")
        .unwrap_err();
    assert!(err.is_rate_limited(), "{err:?}");
    let err = http
        .get_bearer("https://example.invalid/denied", "token")
        .unwrap_err();
    assert!(err.is_forbidden(), "{err:?}");
    assert!(!err.is_rate_limited(), "{err:?}");
}

#[test]
fn fake_geectl_403_rate_limit_signal_stays_auth_failure() {
    // The corroborated-403 throttle rule is freshcrab's
    // credentialed mapping, not geectl's: geectl's transport
    // reads a 403 as an auth failure (its one OBS
    // result-limit marker aside), so a canned OBS/Gitea 403
    // naming a rate limit must not leak into the geectl
    // domain as RateLimited on any verb.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let body = r#"{"message": "API rate limit exceeded"}"#;
    let http = FakeHttpClient::new()
        .with_status_headers(
            "https://example.invalid/get",
            403,
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
            body,
        )
        .with_post_status_headers(
            "https://example.invalid/post",
            403,
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
            body,
        )
        .with_put_status("https://example.invalid/put", 403, body)
        .with_delete_status("https://example.invalid/delete", 403, body);
    let creds = Credentials::Basic {
        username: "u".to_string(),
        password: crate::test_support::fake_password().into(),
    };
    for err in [
        GeectlHttpClient::get_with(&http, "https://example.invalid/get", &creds).unwrap_err(),
        GeectlHttpClient::post(&http, "https://example.invalid/post", "{}", &creds).unwrap_err(),
        GeectlHttpClient::put(&http, "https://example.invalid/put", "{}", &creds).unwrap_err(),
        GeectlHttpClient::delete(&http, "https://example.invalid/delete", &creds).unwrap_err(),
    ] {
        assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err:?}");
    }
    // The same canned POST through freshcrab's own client
    // keeps the corroborated-throttle reading.
    let err = HttpClient::post(
        &http,
        "https://example.invalid/post",
        "{}",
        Some(("u", &crate::test_support::fake_password())),
    )
    .unwrap_err();
    assert!(err.is_rate_limited(), "{err:?}");
}

#[test]
fn non_utf8_first_duplicate_header_decides_the_rate_limit_signal() {
    // First occurrence decides, like HeaderMap::get: a
    // non-UTF8 first X-RateLimit-Remaining is still the
    // occurrence that decides, so a valid duplicate behind
    // it must not manufacture a throttle signal. Same for a
    // non-UTF8 first Retry-After corroborated by a numeric
    // remaining.
    let response = |headers: &[(&str, &[u8])]| {
        let mut builder = ureq::http::Response::builder().status(403);
        for (name, value) in headers {
            builder = builder.header(*name, ureq::http::HeaderValue::from_bytes(value).unwrap());
        }
        builder
            .body(ureq::Body::builder().data(r#"{"message":"Forbidden"}"#))
            .unwrap()
    };
    let mut resp = response(&[
        ("x-ratelimit-remaining", b"\xff"),
        ("x-ratelimit-remaining", b"0"),
    ]);
    assert!(!response_is_rate_limited(&mut resp));
    let mut resp = response(&[
        ("retry-after", b"\xff"),
        ("retry-after", b"60"),
        ("x-ratelimit-remaining", b"5"),
    ]);
    assert!(!response_is_rate_limited(&mut resp));
    // A valid first occurrence still signals, duplicate or not.
    let mut resp = response(&[
        ("x-ratelimit-remaining", b"0"),
        ("x-ratelimit-remaining", b"\xff"),
    ]);
    assert!(response_is_rate_limited(&mut resp));
}

#[test]
fn fake_recanning_a_url_clears_stale_response_headers() {
    // Re-canning a URL replaces the whole canned answer:
    // headers from the earlier can must not leak into the
    // new one, or a test that re-cans a plain 403 still
    // reads the old throttle signal.
    let http = FakeHttpClient::new()
        .with_status_headers(
            "https://example.invalid/get",
            403,
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
            r#"{"message":"Forbidden"}"#,
        )
        .with_status(
            "https://example.invalid/get",
            403,
            r#"{"message":"Forbidden"}"#,
        )
        .with_post_status_headers(
            "https://example.invalid/post",
            403,
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
            r#"{"message":"Forbidden"}"#,
        )
        .with_post_status(
            "https://example.invalid/post",
            403,
            r#"{"message":"Forbidden"}"#,
        );
    let err = http
        .get_bearer("https://example.invalid/get", "token")
        .unwrap_err();
    assert!(err.is_forbidden(), "{err:?}");
    let err = HttpClient::post(
        &http,
        "https://example.invalid/post",
        "{}",
        Some(("u", &crate::test_support::fake_password())),
    )
    .unwrap_err();
    assert!(err.is_forbidden(), "{err:?}");
}

#[test]
fn body_read_error_mapper_keeps_timeout() {
    // The body-read mapper preserves the Timeout variant a
    // stalled body produces (ureq::Error::Timeout), and a raw
    // io timeout kind too; anything else is a plain failure.
    assert!(map_body_read_error(ureq::Error::Timeout(ureq::Timeout::Global)).is_timeout());
    for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
        assert!(
            map_body_read_error(ureq::Error::Io(std::io::Error::new(kind, "stalled"))).is_timeout(),
            "io {kind:?} should map to Timeout"
        );
    }
    assert!(
        !map_body_read_error(ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof"
        )))
        .is_timeout()
    );
    assert!(!map_body_read_error(ureq::Error::StatusCode(500)).is_timeout());
}

#[test]
fn error_body_message_ignores_nested_message_in_valid_json() {
    // A well-formed body with no top-level string message has
    // no message to recover: a nested message must never
    // stand in for the error's own message — and neither must
    // a top-level message that is not a string.
    assert_eq!(
        error_body_message(r#"{"error": {"message": "API rate limit exceeded"}}"#),
        None
    );
    assert_eq!(
        error_body_message(r#"{"message": {"text": "API rate limit exceeded"}}"#),
        None
    );
    assert_eq!(
        error_body_message(r#"{"message": "API rate limit exceeded"}"#),
        Some("API rate limit exceeded".to_string())
    );
}

#[test]
fn error_body_message_decodes_unicode_escape_in_truncated_message() {
    // The message names the limit, but the space inside the
    // phrase is a JSON Unicode escape for the space, and the cap
    // cut the body short, so the strict parse fails and the
    // message is recovered out of the prefix: the recovery
    // must decode the escape, or the phrase never appears
    // and the throttle is missed.
    assert_eq!(
        error_body_message(r#"{"message": "API rate\u0020limit exceeded.", "pad": ""#),
        Some("API rate limit exceeded.".to_string())
    );
    // A cut escape stays literal: the partial content is the
    // message as far as it arrived, and a cut escape never
    // invents the character it names.
    assert_eq!(
        error_body_message(r#"{"message": "API rate\u00"#),
        Some(r#"API rate\u00"#.to_string())
    );
    // A surrogate pair decodes to the one character, a lone
    // high surrogate to the replacement character, and a
    // high surrogate followed by a non-low escape to the
    // replacement character plus the decoded escape — never
    // to half a character.
    assert_eq!(
        error_body_message(r#"{"message": "A\uD83D\uDE00B", "pad": ""#),
        Some("A\u{1F600}B".to_string())
    );
    assert_eq!(
        error_body_message(r#"{"message": "A\uD83DB", "pad": ""#),
        Some("A\u{FFFD}B".to_string())
    );
    assert_eq!(
        error_body_message(r#"{"message": "A\uD83D\u0041B", "pad": ""#),
        Some("A\u{FFFD}AB".to_string())
    );
    // A cut low half stays literal too: the pair never
    // completes, so no character is invented for it.
    assert_eq!(
        error_body_message(r#"{"message": "x\uD83D\uDE", "pad": ""#),
        Some(r#"x\uD83D\uDE"#.to_string())
    );
}

#[test]
fn credentialed_get_maps_plain_403_to_forbidden() {
    // A 403 with no rate-limit signal is a forbidden, not an
    // auth rejection: the credentials are fine, the permission
    // is what the integration lacks. The body text never
    // reaches the error: the message is the fixed status.
    scripted_gets(
        &["403 Forbidden\r\n\r\n{\"message\": \"Resource not accessible by integration\"}"],
        |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
            assert!(!err.to_string().contains("Resource not accessible"));
        },
    );
}

#[test]
fn credentialed_get_maps_403_with_rate_limit_only_in_help_text_to_forbidden() {
    // A 403 whose body names the rate limit only in
    // incidental help text — outside the error message —
    // is a permission denial, not a throttle: global
    // stopping is reserved for confirmed throttling.
    scripted_gets(
        &[
            "403 Forbidden\r\n\r\n{\"message\": \"Forbidden\", \"detail\": \"see the rate limit documentation for details\"}",
        ],
        |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        },
    );
}

#[test]
fn credentialed_get_auth_maps_rate_limited_403_to_rate_limited() {
    // The Basic-auth path shares the credentialed mapper with
    // the bearer path: a 403 that carries a rate-limit signal
    // is a throttle there too, not an auth rejection.
    scripted_gets(
        &[
            "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit.\"}",
        ],
        |client, url| {
            let password = std::env::var("FRESHCRAB_FAKE_PASSWORD").unwrap_or_default();
            let err = client.get_auth(url, "user", &password).unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        },
    );
}

#[test]
fn credentialed_post_maps_rate_limited_403_to_rate_limited() {
    // The credentialed POST path shares the credentialed
    // mapper too: a 403 that carries a rate-limit signal is a
    // throttle, not an auth rejection. The capture server
    // drains the body (by Content-Length) so the send
    // completes before the reply is written.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if stream.read(&mut byte).unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let len = text
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nRetry-After: 60\r\nX-RateLimit-Remaining: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        stream.flush().unwrap();
    });
    let client = UreqClient::new();
    let err = client
        .post(
            &format!("http://{addr}/post"),
            "<request/>",
            Some(("user", "pass")),
        )
        .unwrap_err();
    server.join().unwrap();
    assert!(err.is_rate_limited(), "{err:?}");
    assert!(!err.is_auth_rejected(), "{err:?}");
}

#[test]
fn rate_limited_403_with_message_past_old_cap_is_a_throttle() {
    // The message names the limit, but only after 10 KiB of
    // padding: an 8 KiB cap would cut the body before the
    // message and miss the throttle. The message is inside
    // the cap, so the 403 reads as a throttle.
    let body = format!(
        "{{\"pad\": \"{}\", \"message\": \"API rate limit exceeded.\"}}",
        "x".repeat(10_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    });
}

#[test]
fn rate_limited_403_with_truncated_body_is_a_throttle() {
    // The body is cut by the cap with no closing brace, so
    // the strict parse fails — but the message arrived whole
    // in the prefix, and it names the limit, so the 403
    // still reads as a throttle.
    let body = format!(
        "{{\"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    });
}

#[test]
fn truncated_body_without_rate_limit_message_is_not_a_throttle() {
    // Truncation alone is not a throttle: the message that
    // arrived names a plain denial, so the 403 reads as an
    // auth rejection.
    let body = format!(
        "{{\"message\": \"Forbidden\", \"pad\": \"{}",
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
        assert!(!err.is_rate_limited(), "{err:?}");
    });
}

#[test]
fn truncated_body_with_rate_limit_only_in_detail_is_not_a_throttle() {
    // The rate-limit phrase in incidental help text is not
    // the error's own message — even when the body is cut
    // by the cap, the fallback reads only the message value.
    let body = format!(
        "{{\"message\": \"Forbidden\", \"detail\": \"see the rate limit documentation for details\", \"pad\": \"{}",
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
        assert!(!err.is_rate_limited(), "{err:?}");
    });
}

#[test]
fn truncated_message_cut_before_rate_limit_is_not_a_throttle() {
    // The message itself is cut by the cap before the phrase
    // arrives: a partial message that never names the limit
    // is not a throttle — the check fails closed.
    let body = format!("{{\"message\": \"API rate li{}", "x".repeat(70_000));
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
        assert!(!err.is_rate_limited(), "{err:?}");
    });
}

#[test]
fn credentialed_get_maps_403_with_rate_limit_only_in_nested_message_to_forbidden() {
    // The rate-limit phrase lives only in a nested message,
    // not in the error's own top-level message: the 403 is a
    // permission denial, not a throttle.
    scripted_gets(
        &[
            "403 Forbidden\r\n\r\n{\"error\": {\"message\": \"API rate limit exceeded for user ID 1.\"}}",
        ],
        |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        },
    );
}

#[test]
fn truncated_body_with_rate_limit_only_in_nested_message_is_not_a_throttle() {
    // The body is cut by the cap and its first message key is
    // nested: only a top-level message is ever recovered from
    // a cut prefix, so the 403 reads as a permission denial.
    let body = format!(
        "{{\"error\": {{\"message\": \"API rate limit exceeded.\"}}, \"pad\": \"{}",
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
        assert!(!err.is_rate_limited(), "{err:?}");
    });
}

#[test]
fn truncated_body_with_top_level_message_after_nested_object_is_a_throttle() {
    // The cut prefix carries a nested object first, then the
    // error's own top-level message naming the limit: the
    // recovery reads the top-level message, not the nested
    // object, so the 403 still reads as a throttle.
    let body = format!(
        "{{\"error\": {{\"code\": 403}}, \"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    });
}

#[test]
fn rate_limited_403_with_utf8_split_at_cap_is_a_throttle() {
    // The pad is multi-byte characters, and the cap cuts the
    // body in the middle of one: the message arrived whole
    // before the split, so the 403 still reads as a throttle
    // instead of losing the whole prefix to the cut character.
    let body = format!(
        "{{\"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
        "\u{20ac}".repeat(30_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    });
}

#[test]
fn rate_limited_403_with_truncated_body_and_unicode_escape_is_a_throttle() {
    // The message names the limit, but the space inside the
    // phrase is a JSON Unicode escape for the space: the body is
    // cut by the cap, so the strict parse fails and the
    // message is recovered out of the prefix — the recovery
    // must decode the escape, or the phrase never appears
    // and the throttle is missed.
    let body = format!(
        r#"{{"message": "API rate\u0020limit exceeded.", "pad": "{}"#,
        "x".repeat(70_000)
    );
    let reply = format!("403 Forbidden\r\n\r\n{body}");
    scripted_gets(&[reply.as_str()], |client, url| {
        let err = client.get_bearer(url, "token").unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    });
}

#[test]
fn rate_limited_403_with_unicode_escape_in_message_is_a_throttle() {
    // The whole body arrives, so the strict parse reads the
    // message: serde decodes the escape, so the phrase
    // appears and the 403 reads as a throttle.
    scripted_gets(
        &["403 Forbidden\r\n\r\n{\"message\": \"API rate\u{5c}u0020limit exceeded.\"}"],
        |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        },
    );
}

#[test]
fn credentialed_get_maps_401_to_auth_rejected() {
    // A 401 is an auth rejection however it is worded: the
    // rate-limit signal does not apply to it.
    scripted_gets(
        &["401 Unauthorized\r\n\r\n{\"message\": \"Bad credentials\"}"],
        |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        },
    );
}

#[test]
fn post_json_malformed_url_does_not_surface_the_url() {
    // A webhook URL carries its secret in the path, and ureq's
    // `BadUri` display is `bad uri: {url}` — the whole URL. A
    // misconfigured value must not leak the credential into
    // the send-failure message.
    let client = UreqClient::new();
    // A path-only value parses as a valid http::Uri, then
    // ureq's `ensure_valid_url` fails with `BadUri`, whose
    // display is the whole URL — the webhook secret included.
    let url = "/hook/SECRET-TOKEN";
    let err = client.post_json(url, "{}").unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.contains("SECRET-TOKEN"),
        "malformed webhook URL leaked into the error: {msg}"
    );
    assert!(
        !msg.contains(url),
        "malformed webhook URL leaked into the error: {msg}"
    );
}

#[test]
fn ureq_post_json_sends_json_content_type() {
    // The webhook send must carry `Content-Type:
    // application/json`: the fake records the `post_json`
    // path but no headers, so only the real client on the
    // wire can pin the header. A loopback capture server
    // records the request headers; a regression to the XML
    // `post` path (or a dropped header) fails here, not at
    // the webhook.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    // The server thread is scoped: an early assertion failure
    // still joins it instead of leaving it behind on the
    // listener.
    let headers = std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut stream = accept_with_deadline(&listener);
            // Bound the capture read like the scripted server:
            // a peer that stalls mid-headers must time out, not
            // block the join forever — and the deadline bounds
            // the whole read, not just each call, so a
            // slow-dripping peer cannot stretch it either.
            configure_accepted(&stream, ACCEPTED_SOCKET_TIMEOUT);
            let mut reader = DeadlineReader {
                inner: &stream,
                deadline: std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
                cap: ACCEPTED_SOCKET_TIMEOUT,
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if reader.read(&mut byte).unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
                assert!(
                    head.len() <= CAPTURE_MAX_BYTES,
                    "capture head exceeded {CAPTURE_MAX_BYTES} bytes"
                );
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            // Drain the body so the send completes.
            let len = text
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            assert!(
                len <= CAPTURE_MAX_BYTES,
                "capture body Content-Length {len} exceeds {CAPTURE_MAX_BYTES} bytes"
            );
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            tx.send(text).unwrap();
            // Best-effort: the client may have gone away (same as
            // the scripted helpers' reply writes).
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
            );
            let _ = stream.flush();
        });
        let client = UreqClient::new();
        let body = client
            .post_json(&format!("http://{addr}/hook"), "{}")
            .unwrap();
        assert_eq!(body, "{}");
        // The join is bounded: the accept carries the
        // missing-request deadline, and every later I/O on the
        // server thread carries a finite timeout (the
        // DeadlineReader for the head/body reads, the write
        // timeout for the reply), so the thread always terminates
        // and the join returns.
        server.join().unwrap();
        rx.recv().unwrap()
    });
    let content_type = headers.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .strip_prefix("content-type:")
            .map(|v| v.trim().to_string())
    });
    assert_eq!(content_type.as_deref(), Some("application/json"));
}

#[test]
fn webhook_error_mapper_bad_uri_is_a_fixed_message() {
    // `BadUri` is matched directly, never scrubbed by replace:
    // a normalized or encoded spelling of the URL cannot slip
    // through, and the message carries no URL at all.
    let err = map_ureq_webhook_error(
        "https://discord.example/hook/SECRET-TOKEN",
        ureq::Error::BadUri("https://discord.example/hook/SECRET-TOKEN".to_string()),
    );
    assert_eq!(err.to_string(), "http error: bad webhook uri");
}

#[test]
fn credentialed_defaults_refuse_instead_of_downgrading() {
    // A double without an auth model must not serve a
    // credentialed read anonymously.
    let client = DefaultCappedHttpClient::new("body".to_string());
    assert!(client.get("https://api.example/x").is_ok());
    // The shared fake-password helper supplies the credential
    // value: no literal password at a credential sink.
    let password = crate::test_support::fake_password();
    let err = client
        .get_auth("https://api.example/x", "user", &password)
        .unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    assert!(!err.to_string().contains(&password));
    let err = client
        .get_bearer("https://api.example/x", &password)
        .unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    assert!(!err.to_string().contains(&password));
    // A keyed read downgraded to `get` hides a rejected
    // key as a plain failure; a JSON post downgraded to
    // `post` sends the XML content type. Both refuse.
    let err = client
        .get_keyed("https://api.example/x?api_key=SECRET")
        .unwrap_err();
    assert!(
        err.to_string().contains("keyed reads are not supported"),
        "{err}"
    );
    assert!(!err.to_string().contains("SECRET"));
    let err = client
        .post_json("https://api.example/hook/SECRET", "{}")
        .unwrap_err();
    assert!(
        err.to_string().contains("json posts are not supported"),
        "{err}"
    );
    assert!(!err.to_string().contains("SECRET"));
}

#[test]
fn shared_classifier_bad_uri_is_a_fixed_message() {
    // Every mapper through the shared classifier (plain,
    // credentialed, body-read) gets the fixed message: the
    // URL in a BadUri display can carry a credential.
    let secret = "https://user:SECRET@api.example/path";
    for err in [
        map_ureq_error(ureq::Error::BadUri(secret.to_string())),
        map_ureq_auth_error(ureq::Error::BadUri(secret.to_string())),
        map_body_read_error(ureq::Error::BadUri(secret.to_string())),
    ] {
        assert_eq!(err.to_string(), "http error: bad uri");
        assert!(!err.to_string().contains("SECRET"));
    }
}

#[test]
fn webhook_error_mapper_scrubs_url_and_guards_empty() {
    // Any other error has the configured URL scrubbed out of
    // its text; an empty URL has nothing to scrub, and the
    // message must pass through uncorrupted.
    let err = map_ureq_webhook_error(
        "https://discord.example/hook/SECRET-TOKEN",
        ureq::Error::StatusCode(500),
    );
    assert!(!err.to_string().contains("SECRET-TOKEN"));
    let err = map_ureq_webhook_error("", ureq::Error::StatusCode(500));
    assert_eq!(err.to_string(), "http error: http status: 500");
    assert_eq!(
        scrub_webhook_url("", "http status: 500"),
        "http status: 500"
    );
}
#[test]
fn webhook_error_mapper_429_is_rate_limited() {
    // A 429 is a rate limit on the webhook path too, like on
    // the other mappers: the fake cans a 429 to RateLimited
    // on every path, so a webhook 429 test must read the same
    // variant production reads. The text is scrubbed like any
    // other error, so the URL never lands in it.
    let err = map_ureq_webhook_error(
        "https://discord.example/hook/SECRET-TOKEN",
        ureq::Error::StatusCode(429),
    );
    assert!(err.is_rate_limited());
    assert!(!err.to_string().contains("SECRET-TOKEN"));
    assert_eq!(
        err.to_string(),
        "http error (rate limited): http status: 429"
    );
}

#[test]
fn geectl_impl_maps_errors_to_geectl_kinds() {
    // The geectl HttpClient impl over the fake: a 401 on a
    // credentialed call is an auth failure, a 404 is a not-found
    // (geectl's devel lookup reads it as "no devel project"), and
    // the unused methods fail with a clear message.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let http = FakeHttpClient::new()
        .with_status("https://example.invalid/ok", 200, "body")
        .with_status("https://example.invalid/denied", 401, "unauthorized")
        .with_status("https://example.invalid/missing", 404, "not found");
    assert_eq!(
        GeectlHttpClient::get(&http, "https://example.invalid/ok").unwrap(),
        "body"
    );
    let err = GeectlHttpClient::get_with(
        &http,
        "https://example.invalid/denied",
        &Credentials::Basic {
            username: "u".to_string(),
            password: "p".into(),
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let err =
        GeectlHttpClient::get_with(&http, "https://example.invalid/missing", &Credentials::None)
            .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert!(GeectlHttpClient::post_json(&http, "https://example.invalid/x", "{}").is_err());
    assert!(
        GeectlHttpClient::put(
            &http,
            "https://example.invalid/x",
            "<x/>",
            &Credentials::None
        )
        .is_err()
    );
    assert!(
        GeectlHttpClient::delete(&http, "https://example.invalid/x", &Credentials::None).is_err()
    );
}

#[test]
fn geectl_impl_get_bytes_uses_credentials_for_auth_mapping() {
    // The byte path carries the credentials through, like
    // `get_with`: a canned 401 on a credentialed call is an
    // auth failure, and the same 401 without credentials is a
    // network error — a plain `get` underneath would map both
    // to the network error, diverging from production on the
    // `.changes` path.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let http = FakeHttpClient::new()
        .with_status("https://example.invalid/ok", 200, "body")
        .with_status("https://example.invalid/denied", 401, "unauthorized");
    let creds = Credentials::Basic {
        username: "u".to_string(),
        password: "p".into(),
    };
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, "https://example.invalid/ok", &creds).unwrap(),
        b"body".to_vec()
    );
    let err =
        GeectlHttpClient::get_bytes(&http, "https://example.invalid/denied", &creds).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let err =
        GeectlHttpClient::get_bytes(&http, "https://example.invalid/denied", &Credentials::None)
            .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NetworkError);
}

#[test]
fn geectl_impl_get_bytes_canned_body_keeps_get_with_fidelity() {
    // A `with_bytes` body answers under the same fake
    // fidelity as `get_with`: status mapping through
    // `http_to_geectl` (kind and recorded status),
    // bearer/header requirements, and sequenced bodies.
    // A byte-path credential or throttle regression must
    // fail here exactly as production would fail it.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let creds = Credentials::Basic {
        username: "u".to_string(),
        password: crate::test_support::fake_password().into(),
    };
    for (status, kind, recorded) in [
        (429, ErrorKind::RateLimited, Some(429)),
        (400, ErrorKind::NetworkError, Some(400)),
        (403, ErrorKind::AuthFailed, Some(403)),
        (401, ErrorKind::AuthFailed, Some(401)),
        (404, ErrorKind::NotFound, Some(404)),
        (500, ErrorKind::NetworkError, None),
    ] {
        let url = "https://example.invalid/bytes";
        let http = FakeHttpClient::new().with_bytes(url, status, b"body".to_vec());
        let err = GeectlHttpClient::get_bytes(&http, url, &creds).unwrap_err();
        assert_eq!(err.kind(), kind, "status {status}");
        assert_eq!(err.status(), recorded, "status {status}");
    }
    // Uncredentialed 401 is a network error, like get_with.
    let url = "https://example.invalid/bytes";
    let http = FakeHttpClient::new().with_bytes(url, 401, b"body".to_vec());
    let err = GeectlHttpClient::get_bytes(&http, url, &Credentials::None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NetworkError);
    // Bearer-required and header-required fixtures bind
    // the byte path too.
    let http = FakeHttpClient::new()
        .with_bearer(url, "instance-token", "text")
        .with_bytes(url, 200, b"bytes".to_vec());
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &creds)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    let bearer = Credentials::Bearer {
        token: "instance-token".into(),
    };
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &bearer).unwrap(),
        b"bytes".to_vec()
    );
    let http = FakeHttpClient::new()
        .with_header(url, "X-Key", "value", "text")
        .with_bytes(url, 200, b"bytes".to_vec());
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &creds)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    // Sequenced bodies serve successive credentialed
    // byte reads, like get_with.
    let http = FakeHttpClient::new()
        .with_sequence(url, &["one", "two"])
        .with_bytes(url, 200, b"bytes".to_vec());
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &creds).unwrap(),
        b"one".to_vec()
    );
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &creds).unwrap(),
        b"two".to_vec()
    );
}

#[test]
fn fake_bearer_required_serves_only_the_required_token() {
    // `with_bearer` serves only the required token, on every
    // GET path: a wrong Bearer token, Basic credentials, and
    // no credentials all read a 401. The geectl `get_with`
    // and `get_bytes` Bearer arms route to the bearer path,
    // and an SSH key is refused before any request records.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let url = "https://example.invalid/index";
    let http = FakeHttpClient::new().with_bearer(url, "instance-token", "body");
    assert_eq!(http.get_bearer(url, "instance-token").unwrap(), "body");
    assert!(matches!(
        http.get_bearer(url, "other-token"),
        Err(HttpError::AuthRejected(_))
    ));
    assert!(matches!(
        http.get_auth(url, "u", &crate::test_support::fake_password()),
        Err(HttpError::AuthRejected(_))
    ));
    assert_eq!(
        GeectlHttpClient::get_with(
            &http,
            url,
            &Credentials::Basic {
                username: "u".to_string(),
                password: crate::test_support::fake_password().into(),
            },
        )
        .unwrap_err()
        .kind(),
        ErrorKind::AuthFailed
    );
    assert!(matches!(
        http.get_keyed(url),
        Err(HttpError::AuthRejected(_))
    ));
    assert!(matches!(
        http.get_stream(url, None),
        Err(HttpError::Other(_))
    ));
    assert!(matches!(
        <FakeHttpClient as HttpClient>::get(&http, url),
        Err(HttpError::Other(_))
    ));
    let bearer = |token: &str| Credentials::Bearer {
        token: token.into(),
    };
    assert_eq!(
        GeectlHttpClient::get_with(&http, url, &bearer("instance-token")).unwrap(),
        "body"
    );
    assert_eq!(
        GeectlHttpClient::get_with(&http, url, &bearer("other-token"))
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    assert!(GeectlHttpClient::get_with(&http, url, &Credentials::None).is_err());
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &bearer("instance-token")).unwrap(),
        b"body".to_vec()
    );
    assert_eq!(
        GeectlHttpClient::get_bytes(&http, url, &bearer("other-token"))
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    let ssh = Credentials::SshKey {
        path: "id_ed25519".into(),
    };
    assert_eq!(
        GeectlHttpClient::get_with(&http, url, &ssh)
            .unwrap_err()
            .kind(),
        ErrorKind::MissingCredentials
    );
    assert_eq!(http.bearer_gets(), vec![url.to_string(); 6]);
}

#[test]
fn geectl_impl_post_put_delete_map_bearer_as_credentialed() {
    // Bearer authenticates like Basic on the mutation paths:
    // a canned 401 is an auth failure, the same 401 without
    // credentials is a network error, and an SSH key is
    // refused before the request records.
    use geectl::auth::Credentials;
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let url = "https://example.invalid/x";
    let http = FakeHttpClient::new()
        .with_post_status(url, 401, "unauthorized")
        .with_put_status(url, 401, "unauthorized")
        .with_delete_status(url, 401, "unauthorized");
    let bearer = Credentials::Bearer {
        token: "instance-token".into(),
    };
    assert_eq!(
        GeectlHttpClient::post(&http, url, "<x/>", &bearer)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    assert_eq!(
        GeectlHttpClient::post(&http, url, "<x/>", &Credentials::None)
            .unwrap_err()
            .kind(),
        ErrorKind::NetworkError
    );
    assert_eq!(http.posted_auth(), vec![true, false]);
    assert_eq!(
        GeectlHttpClient::put(&http, url, "<x/>", &bearer)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    assert_eq!(
        GeectlHttpClient::put(&http, url, "<x/>", &Credentials::None)
            .unwrap_err()
            .kind(),
        ErrorKind::NetworkError
    );
    assert_eq!(
        GeectlHttpClient::delete(&http, url, &bearer)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    assert_eq!(
        GeectlHttpClient::delete(&http, url, &Credentials::None)
            .unwrap_err()
            .kind(),
        ErrorKind::NetworkError
    );
    let ssh = Credentials::SshKey {
        path: "id_ed25519".into(),
    };
    for kind in [
        GeectlHttpClient::post(&http, url, "<x/>", &ssh)
            .unwrap_err()
            .kind(),
        GeectlHttpClient::put(&http, url, "<x/>", &ssh)
            .unwrap_err()
            .kind(),
        GeectlHttpClient::delete(&http, url, &ssh)
            .unwrap_err()
            .kind(),
    ] {
        assert_eq!(kind, ErrorKind::MissingCredentials);
    }
    assert_eq!(http.posted().len(), 2);
    assert_eq!(http.puts().len(), 2);
    assert_eq!(http.deletes().len(), 2);
}

#[test]
fn geectl_impl_signature_authenticates_like_basic() {
    // Signature credentials (username + SSH key) authenticate
    // HTTP: the fake records an authed get and maps a canned
    // 401 to an auth failure on reads and mutations alike,
    // never the bare-SSH-key refusal.
    use geectl::auth::{Credentials, SignatureKey};
    use geectl::error::ErrorKind;
    use geectl::http::HttpClient as GeectlHttpClient;
    let url = "https://example.invalid/x";
    let signature = Credentials::Signature {
        username: "alice".to_string(),
        key: SignatureKey::File("id_ed25519".into()),
    };
    let http = FakeHttpClient::new().with_status(url, 200, "body");
    assert_eq!(
        GeectlHttpClient::get_with(&http, url, &signature).unwrap(),
        "body"
    );
    assert_eq!(http.authed_gets(), vec![url.to_string()]);
    let http = FakeHttpClient::new().with_post_status(url, 401, "unauthorized");
    assert_eq!(
        GeectlHttpClient::post(&http, url, "<x/>", &signature)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    assert_eq!(http.posted_auth(), vec![true]);
}

#[test]
fn credential_url_requires_https_or_loopback() {
    assert!(credential_url_allowed("https://api.example/x"));
    assert!(credential_url_allowed("http://127.0.0.1:8080/x"));
    assert!(credential_url_allowed("http://localhost/x"));
    assert!(credential_url_allowed("http://[::1]/x"));
    assert!(!credential_url_allowed("http://foo.localhost/x"));
    assert!(!credential_url_allowed("http://api.example/x"));
    assert!(!credential_url_allowed("http://192.168.1.1/x"));
    assert!(!credential_url_allowed("ftp://api.example/x"));
    assert!(!credential_url_allowed("not a url"));
}

#[test]
fn redirect_to_private_target_refused() {
    let initial = "https://example.com/dump";
    for target in [
        "http://127.0.0.1/admin",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest",
        "http://[::1]/",
        "http://localhost/admin",
        "http://localhost./admin",
        "http://foo.localhost/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/latest",
        // Shared address space and the software scope route
        // locally; neither is a public redirect target.
        "http://100.100.100.200/latest",
        "http://100.64.0.1/",
        "http://0.0.0.1/",
        "http://metadata.internal/",
        "http://printer.local/",
        "http://api.default.svc/",
        "http://api.default.svc.cluster.local/",
        "http://intranet/",
    ] {
        assert!(
            judge_redirect_target(initial, &url::Url::parse(target).unwrap()).is_err(),
            "{target}"
        );
    }
    // A name is judged by its whole DNS answer: public
    // answers pass, a private address anywhere in the
    // answer, an empty answer, and a failed resolution all
    // refuse.
    let public = |_: &str, _: u16| {
        Ok(vec![
            "93.184.216.34".parse().unwrap(),
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
        ])
    };
    // The judged answer is returned for pinning: the hop
    // connects to these addresses, never a re-resolution.
    assert_eq!(
        judge_redirect_target_with(
            initial,
            &url::Url::parse("https://cdn.example.net/dump").unwrap(),
            &public
        ),
        Ok(Some(vec![
            "93.184.216.34:443".parse().unwrap(),
            "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap(),
        ]))
    );
    let mixed = |_: &str, _: u16| {
        Ok(vec![
            "93.184.216.34".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
        ])
    };
    assert!(
        judge_redirect_target_with(
            initial,
            &url::Url::parse("https://cdn.example.net/dump").unwrap(),
            &mixed
        )
        .is_err()
    );
    let empty = |_: &str, _: u16| Ok(Vec::new());
    assert!(
        judge_redirect_target_with(
            initial,
            &url::Url::parse("https://cdn.example.net/dump").unwrap(),
            &empty
        )
        .is_err()
    );
    let failed = |_: &str, _: u16| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such host",
        ))
    };
    assert!(
        judge_redirect_target_with(
            initial,
            &url::Url::parse("https://cdn.example.net/dump").unwrap(),
            &failed
        )
        .is_err()
    );
    // The host the caller named stays reachable.
    assert_eq!(
        judge_redirect_target(
            "http://127.0.0.1:8080/x",
            &url::Url::parse("http://127.0.0.1:8080/y").unwrap()
        ),
        Ok(None)
    );
    // Same host, different service: another port or a scheme
    // downgrade refuses.
    assert!(
        judge_redirect_target(
            "http://127.0.0.1:8080/x",
            &url::Url::parse("http://127.0.0.1:2375/version").unwrap()
        )
        .is_err()
    );
    assert!(
        judge_redirect_target(
            "https://127.0.0.1/x",
            &url::Url::parse("http://127.0.0.1/y").unwrap()
        )
        .is_err()
    );
}

#[test]
fn stream_redirect_hops_share_one_deadline() {
    // The first hop answers a same-origin redirect after
    // most of the stream budget; the second hop gets only
    // the remaining time, so its equally slow answer times
    // out instead of receiving a fresh budget.
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pkg", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            for reply in [
                "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            ] {
                let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
                let mut socket = accept_with_deadline(&listener);
                let _request =
                    read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                std::thread::sleep(std::time::Duration::from_millis(500));
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.flush();
            }
        });
        let client = UreqClient {
            stream_transfer_budget: std::time::Duration::from_millis(850),
            stream_stall_cap: std::time::Duration::from_secs(10),
            ..UreqClient::new()
        };
        let Err(error) = client.get_stream(&url, None) else {
            panic!("second hop must time out")
        };
        assert!(matches!(error, HttpError::Timeout(_)), "error was: {error}");
        server.join().unwrap();
    });
}

#[test]
fn pinned_resolver_answers_only_the_judged_host() {
    use ureq::unversioned::resolver::Resolver;
    let resolver = PinnedResolver {
        host: "cdn.example.net".to_string(),
        addrs: vec!["93.184.216.34:443".parse().unwrap()],
    };
    let config = ureq::Agent::config_builder().proxy(None).build();
    let timeout = ureq::unversioned::transport::NextTimeout {
        after: ureq::unversioned::transport::time::Duration::Exact(std::time::Duration::from_secs(
            5,
        )),
        reason: ureq::Timeout::Global,
        per_read: None,
        per_write: None,
    };
    for uri in [
        "https://cdn.example.net/dump",
        "https://CDN.Example.NET./dump",
    ] {
        let resolved = resolver
            .resolve(&uri.parse().unwrap(), &config, timeout)
            .unwrap();
        assert_eq!(
            resolved.iter().copied().collect::<Vec<_>>(),
            vec!["93.184.216.34:443".parse::<std::net::SocketAddr>().unwrap()],
            "{uri}"
        );
    }
    // A different host is not answered from the pin: it
    // falls through to normal resolution (a proxy's own
    // name, say), never to the judged addresses.
    let other = resolver.resolve(&"https://127.0.0.1:9/".parse().unwrap(), &config, timeout);
    assert!(
        other.is_ok_and(|addrs| addrs.iter().all(|addr| addr.to_string() == "127.0.0.1:9")),
        "mismatched host must not receive the pinned addresses"
    );
}

#[test]
fn proxy_that_resolves_the_target_refuses_a_judged_hop() {
    let target = url::Url::parse("https://cdn.example.net/dump").unwrap();
    let plain = url::Url::parse("http://cdn.example.net/dump").unwrap();
    // An http proxy resolves the target itself (CONNECT by
    // name, absolute-form forwarding for plain http).
    let http_proxy = ureq::Proxy::new("http://proxy.example:8080").unwrap();
    assert!(proxy_resolves_target(&http_proxy, &target));
    assert!(proxy_resolves_target(&http_proxy, &plain));
    // A NO_PROXY target connects directly, so the pin binds.
    let bypassed = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
        .host("proxy.example")
        .port(8080)
        .no_proxy("cdn.example.net")
        .build()
        .unwrap();
    assert!(!proxy_resolves_target(&bypassed, &target));
    // SOCKS5 resolves locally: the pinned resolver answers.
    let socks = ureq::Proxy::new("socks5://proxy.example:1080").unwrap();
    assert!(!proxy_resolves_target(&socks, &target));
    // SOCKS5h resolves at the proxy.
    let socks_h = ureq::Proxy::new("socks5h://proxy.example:1080").unwrap();
    assert!(proxy_resolves_target(&socks_h, &target));
    // Even with local resolution forced on, an http proxy
    // forwards plain http in absolute form and resolves it.
    let forced = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
        .host("proxy.example")
        .port(8080)
        .resolve_target(true)
        .build()
        .unwrap();
    assert!(proxy_resolves_target(&forced, &plain));
    assert!(!proxy_resolves_target(&forced, &target));
}
