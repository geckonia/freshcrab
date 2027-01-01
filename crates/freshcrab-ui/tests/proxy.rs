//! Standalone-UI behaviour: daemon-down pages, stale cache,
//! the `/api/*` proxy, and mutation auth at the UI edge.

use freshcrab::api::{
    BudgetTake, CycleStatus, DashboardSnapshot, HttpRequest, QueueSnapshot, ScanCache,
    mutation_authorized, state_dto,
};
use freshcrab::config::Config;
use freshcrab::observer::BudgetSnapshot;
use freshcrab::queue::{QueueEntry, UpdateKind};
use freshcrab::review_queue::ReviewRecord;
use freshcrab::target::Target;
use freshcrab_ui::{DaemonUrl, UiServer};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

fn state_json(api_version: u32) -> String {
    state_response(api_version, false)
}

fn state_response(api_version: u32, activity: bool) -> String {
    state_response_with_token(api_version, activity, false)
}

fn state_response_with_token(api_version: u32, activity: bool, token_configured: bool) -> String {
    state_response_with_records(
        api_version,
        activity,
        token_configured,
        Vec::new(),
        Vec::new(),
    )
}

fn dashboard_with_records(
    entries: Vec<QueueEntry>,
    reviews: Vec<ReviewRecord>,
) -> DashboardSnapshot {
    DashboardSnapshot {
        snapshot: Arc::new(QueueSnapshot {
            batches: Vec::new(),
            unknown_items: Vec::new(),
            shadow: false,
            incoming: Vec::new(),
            incoming_total: 0,
            incoming_warnings: Vec::new(),
            incoming_last_poll_unix: 0,
            incoming_arms_scanned: 0,
            check_instance: Some("obs/https/api.opensuse.org".into()),
            update_checks: vec![freshcrab_api::UpdateCheckDto {
                id: 42,
                package: "curl".into(),
                instance: "obs/https/api.opensuse.org".into(),
                label: "Pending · waiting for the planner".into(),
            }],
            outcomes: Default::default(),
            entries,
            reviews,
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            hygiene: Default::default(),
            snapshot_at: 1_700_000_000,
        }),
        budget: Arc::new(BudgetTake {
            snapshot: BudgetSnapshot {
                month: "2026-12".to_string(),
                spent_month: (0, 0),
                month_caps: (None, None),
                spent_today: (0, 0),
                daily_allowances: (None, None),
                reserved: (0, 0),
                pacing: (None, None, 0),
                attribution_today: Vec::new(),
                attribution_month: Vec::new(),
            },
            degraded: None,
            at: 1_700_000_000,
        }),
        cycle: CycleStatus::default(),
        poll: None,
        coverage: None,
        review_classification: None,
        releaser_audit: None,
        tool_metrics: freshcrab::api_dto::ToolMetricsDto::default(),
        efficiency_metrics: freshcrab::api_dto::EfficiencyMetricsDto::default(),
    }
}

fn state_response_with_records(
    api_version: u32,
    activity: bool,
    token_configured: bool,
    entries: Vec<QueueEntry>,
    reviews: Vec<ReviewRecord>,
) -> String {
    let dashboard = dashboard_with_records(entries, reviews);
    let mut dto = state_dto(
        &dashboard,
        &Config::default(),
        None,
        &mut ScanCache::default(),
        None,
        None,
        token_configured,
    );
    dto.api_version = api_version;
    if activity {
        let now = dashboard.snapshot.snapshot_at;
        let day = now - now % 86_400;
        dto.activity = Some(freshcrab::api::activity_stats(
            &dashboard.snapshot,
            day,
            day + 86_400,
            now,
            Default::default(),
        ));
    }
    serde_json::to_string(&dto).unwrap()
}

/// A canned daemon: answers each connection from `routes`
/// (path prefix -> status, content type, body), records the
/// raw requests, and stops after `count` connections.
fn canned_daemon(
    routes: Vec<(&'static str, u16, &'static str, String)>,
    count: usize,
) -> (
    DaemonUrl,
    Arc<Mutex<Vec<String>>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_thread = Arc::clone(&seen);
    let handle = std::thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            seen_thread.lock().unwrap().push(text.clone());
            let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (status, content_type, body) = routes
                .iter()
                .find(|(prefix, ..)| path.starts_with(prefix))
                .map(|(_, status, ct, body)| (*status, *ct, body.clone()))
                .unwrap_or((
                    404,
                    "application/json",
                    "{\"error\":\"nope\"}\n".to_string(),
                ));
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                _ => "Status",
            };
            let allow = if status == 405 { "Allow: POST\r\n" } else { "" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{allow}Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (
        DaemonUrl::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        seen,
        handle,
    )
}

fn get(path: &str) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "GET".to_string(),
        path: path.to_string(),
        query: Vec::new(),
        body: Vec::new(),
        content_type: None,
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Parser-attested loopback shape: local Host, no forwarded
/// headers, loopback peer. Direct requests bypass the parser,
/// so positive loopback-only shapes carry the attestation
/// explicitly, as in auth.rs.
fn trusted(mut req: HttpRequest) -> HttpRequest {
    req.loopback_trusted = true;
    req
}

fn loopback() -> Option<SocketAddr> {
    Some("127.0.0.1:12345".parse().unwrap())
}

#[test]
fn daemon_url_parse_accepts_host_port_and_rejects_paths() {
    assert!(DaemonUrl::parse("http://127.0.0.1:8081").is_ok());
    assert!(DaemonUrl::parse("http://freshcrab:8081/").is_ok());
    assert!(DaemonUrl::parse("http://[::1]:8081").is_ok());
    assert!(DaemonUrl::parse("http://127.0.0.1").is_ok());
    assert!(DaemonUrl::parse("https://127.0.0.1:8081").is_err());
    assert!(DaemonUrl::parse("http://127.0.0.1:8081/api").is_err());
    assert!(DaemonUrl::parse("http://user@127.0.0.1:8081").is_err());
    assert!(DaemonUrl::parse("http://127.0.0.1:99999").is_err());
    assert!(DaemonUrl::parse("127.0.0.1:8081").is_err());
    // The url crate is the grammar: invalid hosts refuse here,
    // valid forms normalize instead of failing later opaque.
    assert_eq!(
        DaemonUrl::parse("http://%31%32%37.0.0.1:8081")
            .unwrap()
            .host,
        "127.0.0.1"
    );
    assert!(DaemonUrl::parse("http://ho_st:8081").is_err());
    assert!(DaemonUrl::parse("http://host:+8081").is_err());
    assert!(DaemonUrl::parse("http://127.0.0.1:0").is_err());
    let shorthand = DaemonUrl::parse("http://127.1:8081").unwrap();
    assert_eq!(shorthand.host, "127.0.0.1");
    assert!(DaemonUrl::parse("HTTP://127.0.0.1:8081").is_ok());
    assert_eq!(DaemonUrl::parse("http://127.0.0.1:80").unwrap().port, 80);
    assert!(DaemonUrl::parse("http://example.com.:8081").is_ok());
    // Non-canonical forms refuse loudly, never remap :80.
    assert!(DaemonUrl::parse("http://127.0.0.1:80 ").is_err());
    assert!(DaemonUrl::parse("http://127.0.0.1:8\t0").is_err());
    assert!(DaemonUrl::parse("http://127.0.0.1:80\\").is_err());
    assert!(DaemonUrl::parse("http:/\\/127.0.0.1:80").is_err());
    assert!(DaemonUrl::parse("http:///127.0.0.1:80").is_err());
    assert!(DaemonUrl::parse("http:////127.0.0.1:80").is_err());
    let v6 = DaemonUrl::parse("http://[::1]:8081").unwrap();
    assert_eq!(v6.display(), "http://[::1]:8081");
}

#[test]
fn daemon_down_without_cache_serves_unreachable_page() {
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 503);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("http://127.0.0.1:1"), "got: {body}");
    assert!(body.contains("unreachable"), "got: {body}");
    // Themed like every other page, theme-color pair included.
    assert!(
        body.contains(freshcrab::api::theme::THEME_CSS),
        "got: {body}"
    );
    assert!(
        body.contains(&freshcrab::api::theme::theme_color_meta()),
        "got: {body}"
    );
    assert_eq!(body.matches("theme-color").count(), 2);
}

#[test]
fn daemon_down_proxy_returns_503_json() {
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/api/queue"), loopback());
    assert_eq!(response.status, 503);
    assert_eq!(response.content_type, "application/json");
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("daemon unreachable"), "got: {body}");
}

#[test]
fn stale_activity_is_only_served_for_the_cached_projection() {
    let (daemon, _, handle) = canned_daemon(
        vec![(
            "/api/state?include=activity&page=2&sample=49%2D2",
            200,
            "application/json",
            state_response(freshcrab_api::API_VERSION, true),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let mut request = get("/activity");
    request.query = vec![
        ("page".into(), "2".into()),
        ("sample".into(), "49-2".into()),
    ];
    assert_eq!(server.handle(&request, loopback()).status, 200);
    handle.join().unwrap();
    let stale = server.handle(&request, loopback());
    assert!(String::from_utf8_lossy(&stale.body).contains("Daemon unreachable at"));
    assert!(String::from_utf8_lossy(&stale.body).contains("id=\"history\""));
    for (key, value) in [("range", "7"), ("from", "2026-01-01"), ("to", "2026-01-02")] {
        request.query.push((key.into(), value.into()));
        assert_eq!(server.handle(&request, loopback()).status, 503);
        request.query.pop();
    }
    request.query[0].1 = "3".into();
    assert_eq!(server.handle(&request, loopback()).status, 503);
    request.query[0].1 = "2".into();
    request.query.pop();
    assert_eq!(server.handle(&request, loopback()).status, 503);
}

#[test]
fn fragment_fetch_does_not_evict_the_activity_cache() {
    // A home tab's liveness fragment fetches plain state
    // in the background; that must not downgrade the
    // activity cache an operator loaded, or the activity
    // page's stale fallback loses its history section
    // when the daemon then dies.
    let (daemon, _, handle) = canned_daemon(
        vec![
            (
                "/api/state?include=activity&page=2&sample=49%2D2",
                200,
                "application/json",
                state_response(freshcrab_api::API_VERSION, true),
            ),
            (
                "/api/state",
                200,
                "application/json",
                state_json(freshcrab_api::API_VERSION),
            ),
        ],
        2,
    );
    let mut server = UiServer::new(daemon);
    let mut request = get("/activity");
    request.query = vec![
        ("page".into(), "2".into()),
        ("sample".into(), "49-2".into()),
    ];
    assert_eq!(server.handle(&request, loopback()).status, 200);
    assert_eq!(
        server
            .handle(&get("/fragments/needs-you"), loopback())
            .status,
        200
    );
    handle.join().unwrap();
    let stale = server.handle(&request, loopback());
    assert_eq!(stale.status, 200);
    let body = String::from_utf8_lossy(&stale.body);
    assert!(body.contains("Daemon unreachable at"), "{body}");
    assert!(body.contains("id=\"history\""), "{body}");
}

#[test]
fn activity_duplicate_keys_forward_only_the_effective_values() {
    // The daemon refuses duplicate query keys, so the page
    // forwards one pair per activity key: the value the
    // activity parser effectively uses. A later valid value
    // wins; a later malformed range/from/to keeps the earlier
    // valid one, while a malformed page/sample clears it.
    let (daemon, seen, handle) = canned_daemon(
        vec![(
            "/api/state?include=activity&range=30&from=2026%2D01%2D01&to=2026%2D01%2D02",
            200,
            "application/json",
            state_response(freshcrab_api::API_VERSION, true),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let mut request = get("/activity");
    request.query = [
        ("range", "7"),
        ("range", "30"),
        ("range", "bogus"),
        ("from", "2026-01-01"),
        ("from", "bogus"),
        ("to", "2026-01-02"),
        ("to", ""),
        ("page", "2"),
        ("page", "bogus"),
        ("sample", "1-2"),
        ("sample", "bogus"),
    ]
    .iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect();
    assert_eq!(server.handle(&request, loopback()).status, 200);
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].starts_with(
            "GET /api/state?include=activity&range=30&from=2026%2D01%2D01&to=2026%2D01%2D02 HTTP/"
        ),
        "{}",
        seen[0]
    );
    drop(seen);

    // A later valid page/sample wins over the earlier one.
    let (daemon, seen, handle) = canned_daemon(
        vec![(
            "/api/state?include=activity&page=2&sample=49%2D2",
            200,
            "application/json",
            state_response(freshcrab_api::API_VERSION, true),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    request.query = [
        ("page", "9"),
        ("page", "2"),
        ("sample", "9-9"),
        ("sample", "49-2"),
    ]
    .iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect();
    assert_eq!(server.handle(&request, loopback()).status, 200);
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].starts_with("GET /api/state?include=activity&page=2&sample=49%2D2 HTTP/"),
        "{}",
        seen[0]
    );
}

#[test]
fn stale_dashboard_can_render_activity_without_history() {
    let (daemon, _, handle) = canned_daemon(
        vec![(
            "/api/state",
            200,
            "application/json",
            state_json(freshcrab_api::API_VERSION),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    assert_eq!(server.handle(&get("/"), loopback()).status, 200);
    handle.join().unwrap();
    let mut request = get("/activity");
    request.query = vec![("range".into(), "7".into())];
    let response = server.handle(&request, loopback());
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("Daemon unreachable at"));
    assert!(body.contains("Run and filing history is unavailable"));
    assert!(!body.contains("id=\"history\""));
    assert!(!body.contains("sample="));
}

#[test]
fn html_renders_from_state_and_stale_cache_after_daemon_dies() {
    let (daemon, _seen, handle) = canned_daemon(
        vec![(
            "/api/state",
            200,
            "application/json",
            state_json(freshcrab_api::API_VERSION),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body).into_owned();
    assert!(body.contains("Needs you"), "got: {body}");
    let mut queue = get("/");
    queue.query = vec![("tab".into(), "queue".into())];
    let response = server.handle(&queue, loopback());
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body).into_owned();
    assert!(body.contains("action=\"/api/update-check\""));
    assert!(body.contains("button.setAttribute('aria-busy', 'true')"));
    assert!(body.contains("button.removeAttribute('aria-busy')"));
    assert!(body.contains("value=\"obs/https/api.opensuse.org\""));
    assert!(body.contains("#42 <strong>curl</strong> · Pending"));
    handle.join().unwrap();
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(
        body.contains("Daemon unreachable at"),
        "stale banner missing: {body}"
    );
    // A stale 404 item page carries the banner too: it must
    // not read as live.
    let mut item = get("/item");
    item.query = vec![
        ("kind".to_string(), "updater".to_string()),
        ("package".to_string(), "nope".to_string()),
    ];
    let response = server.handle(&item, loopback());
    assert_eq!(response.status, 404);
    let body = String::from_utf8_lossy(&response.body);
    assert!(
        body.contains("Daemon unreachable at"),
        "stale banner missing on 404: {body}"
    );
}

#[test]
fn api_version_mismatch_serves_unreachable_page_naming_it() {
    let (daemon, _seen, handle) = canned_daemon(
        vec![("/api/state", 200, "application/json", state_json(99))],
        1,
    );
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 503);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("99"), "got: {body}");
    handle.join().unwrap();
}

#[test]
fn proxy_returns_daemon_status_body_and_content_type_verbatim() {
    let (daemon, seen, handle) = canned_daemon(
        vec![(
            "/api/queue",
            404,
            "application/json",
            "{\"error\":\"nope\"}\n".to_string(),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let mut request = get("/api/queue");
    request.query = vec![("queue".to_string(), "hotfix".to_string())];
    let response = server.handle(&request, loopback());
    assert_eq!(response.status, 404);
    assert_eq!(response.content_type, "application/json");
    assert_eq!(response.body, b"{\"error\":\"nope\"}\n");
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert!(
        seen[0].starts_with("GET /api/queue?queue=hotfix "),
        "got: {}",
        seen[0]
    );
}

#[test]
fn update_check_checks_the_browser_peer_before_proxying() {
    let (daemon, seen, handle) = canned_daemon(
        vec![(
            "/api/update-check",
            202,
            "application/json",
            r#"{"id":42}"#.into(),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let parse = |wire: &str| {
        freshcrab::api::read_request_ui(
            &mut wire.as_bytes(),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            loopback(),
            false,
            &[],
        )
    };
    let body = r#"{"instance":"obs/https/api.opensuse.org","package":"curl","target":"factory"}"#;
    let wire = format!(
        "POST /api/update-check HTTP/1.1\r\nHost: localhost:8080\r\nOrigin: http://localhost:8080\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(matches!(
        parse(&wire.replace(
            "Origin: http://localhost:8080",
            "Origin: https://other.example"
        )),
        Err(freshcrab::api::ParseError::Forbidden(_, message, _))
            if message.contains("cross-origin")
    ));
    let mut request = parse(&wire).unwrap();
    assert!(!request.update_check_v1);
    request.content_type = None;
    assert_eq!(server.handle(&request, loopback()).status, 415);
    request.content_type = Some("application/json".into());
    assert_eq!(server.handle(&request, None).status, 403);
    let remote = Some("192.0.2.1:1234".parse().unwrap());
    assert_eq!(server.handle(&request, remote).status, 403);
    let marked = parse(&wire.replace("Origin:", "Freshcrab-Update-Check: v1\r\nOrigin:")).unwrap();
    assert_eq!(server.handle(&marked, remote).status, 403);
    assert!(seen.lock().unwrap().is_empty());
    let response = server.handle(&request, loopback());
    assert_eq!(response.status, 202);
    assert_eq!(response.body, br#"{"id":42}"#);
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert!(seen[0].starts_with("POST /api/update-check "));
    assert!(parse(&seen[0]).unwrap().update_check_v1);
    assert!(!seen[0].contains("Freshcrab-Worker-Control:"));
    assert_eq!(
        seen[0]
            .lines()
            .filter(|line| *line == "Freshcrab-Update-Check: v1")
            .count(),
        1
    );
    assert!(seen[0].as_bytes().ends_with(&request.body));
    assert!(!seen[0].contains("X-Freshcrab-Scope"));
}

#[test]
fn scope_edge_errors_are_audited_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scope_edge_refusals_and_lost_responses",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("secret"));
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("freshcrab-ui: /api/scope"))
        .collect();
    assert_eq!(
        lines,
        [
            "freshcrab-ui: /api/scope/preview from 127.0.0.1:12345: 415",
            "freshcrab-ui: /api/scope/preview from 127.0.0.1:12345: 503",
            "freshcrab-ui: /api/scope/apply from 127.0.0.1:12345: 415",
            "freshcrab-ui: /api/scope/apply from 127.0.0.1:12345: 503",
        ]
    );
}

#[test]
fn scope_edge_refusals_and_lost_responses() {
    let (daemon, handle) = raw_daemon(vec![String::new(), String::new()]);
    let mut server = UiServer::new(daemon);
    for path in ["/api/scope/preview", "/api/scope/apply"] {
        let mut request = trusted(get(path));
        request.method = "POST".into();
        request.query.push(("opaque".into(), "secret".into()));
        request.body = b"{}".to_vec();
        request.content_type = Some("text/plain".into());
        assert_eq!(server.handle(&request, loopback()).status, 415);
        request.content_type = Some("application/json".into());
        let response = server.handle(&request, loopback());
        assert_eq!(response.status, 503);
        if path.ends_with("/apply") {
            assert!(
                String::from_utf8(response.body)
                    .unwrap()
                    .contains("may have been replaced")
            );
        }
    }
    handle.join().unwrap();
}

#[test]
fn scope_protocol_is_set_only_for_authorized_requests() {
    let (daemon, seen, handle) = canned_daemon(
        vec![("/api/scope", 200, "application/json", "{}".into())],
        3,
    );
    let mut server = UiServer::new(daemon);
    for peer in [None, Some("192.0.2.1:1234".parse().unwrap())] {
        for path in ["/api/scope", "/api/scope/preview", "/api/scope/apply"] {
            for method in ["GET", "HEAD", "OPTIONS", "POST"] {
                let mut request = get(path);
                request.method = method.into();
                assert_eq!(server.handle(&request, peer).status, 403, "{method} {path}");
            }
        }
    }
    assert_eq!(
        server
            .handle(&trusted(get("/api/scope")), loopback())
            .status,
        200
    );
    // A presented credential on the loopback-only scope read
    // fails closed at this edge, like the daemon direct.
    let mut credentialed = get("/api/scope");
    credentialed.authorization = Some("Bearer synthetic-scope-token".into());
    assert_eq!(server.handle(&credentialed, loopback()).status, 403);
    for action in ["preview", "apply"] {
        let wire = format!(
            "POST /api/scope/{action} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Freshcrab-Scope: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let mut request = freshcrab::api::read_request_ui(
            &mut wire.as_bytes(),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            loopback(),
            false,
            &[],
        )
        .unwrap();
        // A presented credential does not open scope at the
        // edge, and fails closed even from loopback, matching
        // the daemon handlers: it is never stripped and
        // laundered through the loopback hop.
        request.authorization = Some("Bearer synthetic-scope-token".into());
        let remote = Some("192.0.2.1:1234".parse().unwrap());
        assert_eq!(server.handle(&request, remote).status, 403);
        assert_eq!(server.handle(&request, loopback()).status, 403);
        request.authorization = None;
        assert_eq!(server.handle(&request, loopback()).status, 200);
    }
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    for post in &seen[..] {
        assert_eq!(post.matches("X-Freshcrab-Scope: 1\r\n").count(), 1);
        assert!(!post.contains("Freshcrab-Update-Check"));
        assert!(!post.contains("Authorization:"), "{post}");
    }
}

#[test]
fn worker_controls_forward_only_the_worker_protocol() {
    for path in ["/api/item/cancel", "/api/item/retry"] {
        let (daemon, seen, handle) =
            canned_daemon(vec![(path, 200, "application/json", "{}".into())], 1);
        let mut server = UiServer::new(daemon);
        let wire = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost:8080\r\nOrigin: http://localhost:8080\r\nFreshcrab-Update-Check: v1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let request = freshcrab::api::read_request_ui(
            &mut wire.as_bytes(),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            loopback(),
            false,
            &[],
        )
        .unwrap();
        assert_eq!(server.handle(&request, None).status, 403);
        assert_eq!(server.handle(&request, loopback()).status, 200);
        handle.join().unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0].matches("Freshcrab-Worker-Control: 1\r\n").count(),
            1
        );
        assert!(!seen[0].contains("Freshcrab-Update-Check:"));
    }
}

#[test]
fn mutation_edge_refuses_non_loopback_and_wrong_content_type() {
    for path in [
        "/api/decide",
        "/api/item/cancel",
        "/api/item/retry",
        "/api/scope/preview",
        "/api/scope/apply",
    ] {
        assert_mutation_edge(path);
    }
}

fn assert_mutation_edge(path: &str) {
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let mut server = UiServer::new(daemon);
    let mut request = trusted(get(path));
    request.method = "POST".to_string();
    request.content_type = Some("application/json".to_string());
    request.body = b"{}".to_vec();
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    let response = server.handle(&request, remote);
    assert_eq!(response.status, 403);
    let response = server.handle(&request, None);
    assert_eq!(response.status, 403);
    request.content_type = Some("text/plain".to_string());
    let response = server.handle(&request, loopback());
    assert_eq!(response.status, 415);
    request.content_type = Some("application/json".to_string());
    let response = server.handle(&request, loopback());
    assert_eq!(response.status, 503);
}

fn basic_header(user: &str, password: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn auth_server(daemon: DaemonUrl, daemon_token: Option<String>) -> UiServer {
    let hash = freshcrab_ui::auth::hash_password(b"correct horse battery").unwrap();
    let auth = freshcrab_ui::auth::UiAuth::new("operator", &hash).unwrap();
    UiServer::new(daemon).with_auth(Some(auth), daemon_token)
}

#[test]
fn browser_bearer_token_is_refused_never_forwarded() {
    // The daemon token lives server-side now: a browser
    // presenting one fails closed at the edge, mutation or
    // read, remote or loopback, and nothing is forwarded
    // (the daemon address is dead; a forwarded request would
    // answer 503, not 403).
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let mut server = UiServer::new(daemon);
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    for peer in [remote, loopback()] {
        let mut request = get("/api/decide");
        request.method = "POST".to_string();
        request.content_type = Some("application/json".to_string());
        request.body = b"{}".to_vec();
        request.authorization = Some("Bearer browser-presented-token".to_string());
        assert_eq!(server.handle(&request, peer).status, 403);
        let mut read = get("/api/queue");
        read.authorization = Some("Bearer browser-presented-token".to_string());
        assert_eq!(server.handle(&read, peer).status, 403);
        // Update-check stays loopback-only either way.
        let mut wake = get("/api/update-check");
        wake.method = "POST".to_string();
        wake.content_type = Some("application/json".to_string());
        wake.body = b"{}".to_vec();
        wake.authorization = Some("Bearer browser-presented-token".to_string());
        assert_eq!(server.handle(&wake, peer).status, 403);
    }
}

#[test]
fn server_side_token_forwarded_on_mutations_and_api_reads() {
    let server_token = "0123456789abcdef0123456789abcdef";
    let (daemon, seen, handle) = canned_daemon(
        vec![
            (
                "/api/state",
                200,
                "application/json",
                state_response_with_token(freshcrab_api::API_VERSION, false, true),
            ),
            ("/api/decide", 200, "application/json", "{}\n".to_string()),
            ("/api/queue", 200, "application/json", "{}\n".to_string()),
        ],
        3,
    );
    let mut server = auth_server(daemon, Some(server_token.to_string()));
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    // Remote mutation by a Basic-authenticated operator: the
    // server-side token is forwarded for the daemon to
    // validate; the browser never sees it.
    let mut request = get("/api/decide");
    request.method = "POST".to_string();
    request.content_type = Some("application/json".to_string());
    request.body = b"{}".to_vec();
    request.authorization = Some(basic_header("operator", "correct horse battery"));
    let response = server.handle(&request, remote);
    assert_eq!(response.status, 200);
    assert!(
        !String::from_utf8_lossy(&response.body).contains(server_token),
        "token leaked in response body"
    );
    assert!(
        response
            .headers
            .iter()
            .all(|(_, value)| !value.contains(server_token)),
        "token leaked in response headers: {:?}",
        response.headers
    );
    // An API read forwards the token: the bridge hop peer
    // is not loopback and daemon reads require it there.
    let mut read = get("/api/queue");
    read.authorization = Some(basic_header("operator", "correct horse battery"));
    assert_eq!(server.handle(&read, remote).status, 200);
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert!(seen[0].starts_with("GET /api/state"), "{}", seen[0]);
    assert!(
        seen[0].contains(&format!("Authorization: Bearer {server_token}")),
        "{}",
        seen[0]
    );
    assert!(
        seen[1].contains(&format!("Authorization: Bearer {server_token}")),
        "{}",
        seen[1]
    );
    assert!(
        seen[2].contains(&format!("Authorization: Bearer {server_token}")),
        "{}",
        seen[2]
    );
    // Combined hops: the forwarded token validates only
    // against the same configured token at the daemon.
    let forwarded = seen[1]
        .lines()
        .find_map(|line| line.strip_prefix("Authorization: "))
        .expect("forwarded authorization");
    let daemon_peer: Option<SocketAddr> = Some("127.0.0.1:12345".parse().unwrap());
    assert!(mutation_authorized(daemon_peer, Some(forwarded), Some(server_token)).is_some());
    assert_eq!(
        mutation_authorized(
            daemon_peer,
            Some(forwarded),
            Some("fedcba9876543210fedcba9876543210")
        ),
        None
    );
    assert_eq!(
        mutation_authorized(daemon_peer, Some(forwarded), None),
        None
    );
}

#[test]
fn server_side_token_refused_when_daemon_does_not_advertise_validation() {
    // A token configured in the UI but not the daemon is a
    // misconfiguration: an older daemon ignores Authorization
    // and trusts its loopback peer, a current one with no
    // token refuses any presented token. Either way the
    // mutation fails closed at this edge, never forwarded.
    let server_token = "0123456789abcdef0123456789abcdef";
    let mut old_state: serde_json::Value =
        serde_json::from_str(&state_json(freshcrab_api::API_VERSION)).unwrap();
    old_state
        .as_object_mut()
        .unwrap()
        .remove("mutation_token_configured");
    for (state, label) in [
        (old_state.to_string(), "old daemon"),
        (state_json(freshcrab_api::API_VERSION), "no daemon token"),
    ] {
        let (daemon, seen, handle) = canned_daemon(
            vec![
                ("/api/state", 200, "application/json", state),
                ("/api/decide", 200, "application/json", "{}\n".to_string()),
            ],
            1,
        );
        let mut server = auth_server(daemon, Some(server_token.to_string()));
        let mut request = get("/api/decide");
        request.method = "POST".to_string();
        request.content_type = Some("application/json".to_string());
        request.body = b"{}".to_vec();
        request.authorization = Some(basic_header("operator", "correct horse battery"));
        let remote = Some("192.168.1.50:12345".parse().unwrap());
        assert_eq!(server.handle(&request, remote).status, 403, "{label}");
        handle.join().unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{label}: {seen:?}");
        assert!(
            seen[0].starts_with("GET /api/state"),
            "{label}: {}",
            seen[0]
        );
        // The capability read presents the token; a daemon
        // without it refuses that read, which the edge maps
        // to the same named mismatch.
        assert!(
            seen[0].contains(&format!("Authorization: Bearer {server_token}")),
            "{label}: {}",
            seen[0]
        );
    }
}

/// Measure the incremental cost the token-capability check
/// pays for loading full daemon state before each presented-
/// token decision: daemon-side DTO construction and
/// serialization, the wire size, and the UI-side version probe
/// plus full DTO parsing, against parsing only the capability
/// fields from the same body. This is the evidence for whether
/// a narrower capability endpoint is worth its mixed-version
/// surface; timings are printed, never asserted.
#[test]
#[ignore = "release timing of full-state capability load"]
fn perf_decision_capability_state_load() {
    #[derive(serde::Deserialize)]
    struct Capability {
        api_version: u32,
        #[serde(default)]
        mutation_token_configured: bool,
    }

    // The shape `fetch_state` probes before the full parse.
    #[derive(serde::Deserialize)]
    struct Probe {
        api_version: u32,
        #[serde(default)]
        daemon_version: Option<String>,
    }

    for records in [100_usize, 1_000, 5_000] {
        let entries = (0..records)
            .map(|i| {
                let mut entry = QueueEntry::new(
                    &format!("package-{i}"),
                    "1.0",
                    "1.1",
                    "test",
                    &Target::Factory,
                    UpdateKind::Routine,
                );
                entry.escalation_reason = Some("needs a human decision".to_string());
                entry
            })
            .collect();
        let reviews = (0..records)
            .map(|i| {
                let mut record = ReviewRecord::new(
                    &format!("obs:{i}"),
                    "default",
                    "obs",
                    "Update package to 1.1",
                    "alice",
                    None,
                );
                record.escalation_reason = Some("needs a human decision".to_string());
                record
            })
            .collect();
        let dashboard = dashboard_with_records(entries, reviews);
        let body = serde_json::to_string(&state_dto(
            &dashboard,
            &Config::default(),
            None,
            &mut ScanCache::default(),
            None,
            None,
            true,
        ))
        .unwrap();
        let state: freshcrab_api::StateDto = serde_json::from_str(&body).unwrap();
        let capability: Capability = serde_json::from_str(&body).unwrap();
        assert_eq!(capability.api_version, freshcrab_api::API_VERSION);
        assert!(capability.mutation_token_configured);
        assert_eq!(state.snapshot.entries.len(), records);
        assert_eq!(state.snapshot.reviews.len(), records);

        let iterations = match records {
            100 => 200,
            1_000 => 50,
            _ => 10,
        };
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            let dto = state_dto(
                &dashboard,
                &Config::default(),
                None,
                &mut ScanCache::default(),
                None,
                None,
                true,
            );
            std::hint::black_box(serde_json::to_string(&dto).unwrap().len());
        }
        let daemon_us = started.elapsed().as_secs_f64() * 1_000_000.0 / iterations as f64;

        let started = std::time::Instant::now();
        for _ in 0..iterations {
            let probe: Probe = serde_json::from_slice(body.as_bytes()).unwrap();
            std::hint::black_box((probe.api_version, probe.daemon_version));
            let parsed: freshcrab_api::StateDto = serde_json::from_slice(body.as_bytes()).unwrap();
            std::hint::black_box(parsed.mutation_token_configured);
        }
        let ui_us = started.elapsed().as_secs_f64() * 1_000_000.0 / iterations as f64;

        let started = std::time::Instant::now();
        for _ in 0..iterations {
            let parsed: Capability = serde_json::from_slice(body.as_bytes()).unwrap();
            std::hint::black_box(parsed.mutation_token_configured);
        }
        let capability_parse_us = started.elapsed().as_secs_f64() * 1_000_000.0 / iterations as f64;

        println!(
            "decision capability state load records_each={records} bytes={} \
             daemon_build_serialize_us={daemon_us:.1} ui_probe_full_parse_us={ui_us:.1} \
             capability_parse_us={capability_parse_us:.1}",
            body.len()
        );
    }
}

#[test]
fn proxy_refuses_truncated_daemon_response() {
    // Daemon claims 100 bytes, sends {} and closes: the proxy
    // must not re-frame that as a complete 200.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}",
            )
            .unwrap();
    });
    let daemon = DaemonUrl::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/api/queue"), loopback());
    assert_eq!(response.status, 503);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("truncated"), "got: {body}");
    handle.join().unwrap();
}

#[test]
fn proxy_refuses_control_characters_in_content_type() {
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let mut server = UiServer::new(daemon);
    let mut request = get("/api/decide");
    request.method = "POST".to_string();
    request.content_type = Some("application/json; x\rInjected: evil".to_string());
    request.body = b"{}".to_vec();
    let response = server.handle(&trusted(request), loopback());
    assert_eq!(response.status, 503);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("control characters"), "got: {body}");
}

/// A daemon that answers each connection with the next raw
/// response verbatim, and stops after the last.
fn raw_daemon(responses: Vec<String>) -> (DaemonUrl, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&raw).contains("\r\n\r\n") {
                    break;
                }
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (
        DaemonUrl::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        handle,
    )
}

fn raw_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn api_version_mismatch_after_successful_load_is_503_not_stale_cache() {
    // A daemon upgrade mid-run: the first load caches state, the
    // second answers a different api_version. The mismatch is a
    // named 503, never the cached HTML under a stale banner.
    let (daemon, handle) = raw_daemon(vec![
        raw_ok(&state_json(freshcrab_api::API_VERSION)),
        raw_ok(&state_json(99)),
    ]);
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 503);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("99"), "got: {body}");
    assert!(body.contains("1700000000"), "got: {body}");
    assert!(!body.contains("last known state"), "got: {body}");
    handle.join().unwrap();
}

#[test]
fn api_version_mismatch_without_daemon_version_is_503_not_stale_cache() {
    // The probe reads api_version alone: a future daemon that
    // renames, drops, or retypes daemon_version (or repeats
    // api_version) must still read as a version mismatch after
    // a successful load, never as unreachable stale HTML. A
    // compatible daemon afterwards renders live again.
    let (daemon, handle) = raw_daemon(vec![
        raw_ok(&state_json(freshcrab_api::API_VERSION)),
        raw_ok(r#"{"api_version":99}"#),
        raw_ok(r#"{"api_version":99,"daemon_version":123}"#),
        raw_ok(r#"{"api_version":99,"api_version":99,"daemon_version":"9.9.9"}"#),
        raw_ok(r#"{"api_version":"99"}"#),
        raw_ok(&state_json(freshcrab_api::API_VERSION)),
    ]);
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    for _ in 0..4 {
        let response = server.handle(&get("/"), loopback());
        assert_eq!(response.status, 503);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("99"), "got: {body}");
        assert!(body.contains("1700000000"), "got: {body}");
        assert!(!body.contains("last known state"), "got: {body}");
    }
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    handle.join().unwrap();
}

#[test]
fn duplicate_api_version_is_503_not_stale_cache() {
    // A repeated api_version is ambiguous, whichever value
    // comes first: parsing into a map collapses the duplicate
    // last-wins, so a mismatch-first body carrying an otherwise
    // valid compatible state must not render live (200). Every
    // duplicate — mismatch first, mismatch second, both
    // compatible, or spelled with a JSON escape — is the named
    // mismatch 503 after a successful load, never stale HTML
    // and never the live page. A compatible daemon afterwards
    // renders live again.
    let compatible = state_json(freshcrab_api::API_VERSION);
    let mismatched = state_json(99);
    let duplicate = |first: &str, rest: &str| format!("{{\"api_version\":{first},{}", &rest[1..]);
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let (daemon, handle) = raw_daemon(vec![
        raw_ok(&compatible),
        raw_ok(&duplicate("99", &compatible)),
        raw_ok(&duplicate(
            &freshcrab_api::API_VERSION.to_string(),
            &mismatched,
        )),
        raw_ok(&duplicate(
            &freshcrab_api::API_VERSION.to_string(),
            &compatible,
        )),
        raw_ok(&format!("{{\"api\\u005fversion\":99,{}", &compatible[1..])),
        // A value nested past serde_json's recursion limit must
        // not mask the verdict as unreachable (stale cache):
        // neither as the duplicate api_version nor as a retyped
        // daemon_version beside a mismatched api_version.
        raw_ok(&duplicate(&deep, &compatible)),
        raw_ok(&format!(
            "{{\"api_version\":99,\"daemon_version\":{deep},{}",
            &compatible[1..]
        )),
        // A lone-surrogate key is valid JSON grammar and must
        // not mask the mismatch either, before or after it.
        raw_ok(&format!("{{\"\\ud800\":1,{}", &mismatched[1..])),
        raw_ok(&format!(
            "{{{},\"\\ud800\":1}}",
            &mismatched[1..mismatched.len() - 1]
        )),
        raw_ok(&compatible),
    ]);
    let mut server = UiServer::new(daemon);
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    for _ in 0..8 {
        let response = server.handle(&get("/"), loopback());
        assert_eq!(response.status, 503);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("1700000000"), "got: {body}");
        assert!(!body.contains("last known state"), "got: {body}");
    }
    let response = server.handle(&get("/"), loopback());
    assert_eq!(response.status, 200);
    handle.join().unwrap();
}

#[test]
fn proxy_rejects_incomplete_or_malformed_daemon_responses() {
    // A missing Content-Type, extra bytes past the declared
    // length, a missing, malformed, or duplicate
    // Content-Length, chunked framing,
    // and a malformed header line are all incomplete or
    // ambiguous: the proxy answers its own 503 JSON, never the
    // daemon's success status with a rewritten length.
    for raw in [
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}extra",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: nope\r\nConnection: close\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nBadHeaderLine\r\nConnection: close\r\n\r\n{}",
    ] {
        let (daemon, handle) = raw_daemon(vec![raw.to_string()]);
        let mut server = UiServer::new(daemon);
        let response = server.handle(&get("/api/queue"), loopback());
        assert_eq!(response.status, 503, "raw: {raw:?}");
        assert_eq!(response.content_type, "application/json");
        handle.join().unwrap();
    }
}

#[test]
fn loopback_only_403_explains_itself_and_mapped_loopback_passes() {
    // A browser reaching the UI through a published container
    // port or a LAN address is a non-loopback peer: scope (and
    // its loopback-only siblings) refuse, but the body must say
    // why and how to reach it instead of a bare "forbidden"
    // the scope page renders as "forbidden Reload…".
    let (daemon, _seen, handle) = canned_daemon(
        vec![("/api/scope", 200, "application/json", "{}".into())],
        3,
    );
    let mut server = UiServer::new(daemon);
    let remote = Some("192.0.2.1:1234".parse().unwrap());
    // Wrong-method requests are gated at the edge too:
    // forwarding one would let the daemon see this process
    // as its loopback peer and answer method advice for a
    // refusal fixing the method cannot cure.
    for (method, path) in [
        ("GET", "/api/scope"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/scope/apply"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("POST", "/api/item/retry"),
        ("GET", "/api/update-check"),
        ("PUT", "/api/item/cancel"),
        ("DELETE", "/api/item/retry"),
        ("GET", "/api/scope/preview"),
    ] {
        let mut request = get(path);
        request.method = method.into();
        request.content_type = Some("application/json".into());
        request.body = b"{}".to_vec();
        let response = server.handle(&request, remote);
        assert_eq!(response.status, 403, "{method} {path}");
        let body = String::from_utf8(response.body).unwrap();
        assert!(
            body.contains("loopback") && body.contains("host-loopback published container port"),
            "{method} {path} 403 must explain the loopback rule, got {body}"
        );
    }
    // A presented credential on a loopback-only route is
    // named as such, not as a topology refusal: the peer is
    // already loopback, so topology advice misleads.
    for (method, path) in [
        ("GET", "/api/scope"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("GET", "/api/update-check"),
        ("PUT", "/api/item/cancel"),
        ("DELETE", "/api/item/retry"),
    ] {
        let mut request = get(path);
        request.method = method.into();
        request.content_type = Some("application/json".into());
        request.body = b"{}".to_vec();
        request.authorization = Some("Bearer dummy".into());
        let response = server.handle(&request, loopback());
        assert_eq!(response.status, 403, "{method} {path}");
        let body = String::from_utf8(response.body).unwrap();
        assert!(
            body.contains("does not accept a browser credential"),
            "{method} {path} credential 403 must name the credential, got {body}"
        );
    }
    // A remote wrong-method request presenting a
    // credential names the credential; it is never
    // forwarded with the credential silently stripped.
    for (method, path) in [
        ("GET", "/api/update-check"),
        ("PUT", "/api/item/cancel"),
        ("DELETE", "/api/item/retry"),
    ] {
        let mut request = get(path);
        request.method = method.into();
        request.authorization = Some("Bearer synthetic-scope-token".into());
        let response = server.handle(&request, remote);
        assert_eq!(response.status, 403, "{method} {path}");
        let body = String::from_utf8(response.body).unwrap();
        assert!(
            body.contains("does not accept a browser credential"),
            "{method} {path} remote credential 403 must name the credential, got {body}"
        );
    }
    // The mapped-loopback predicate, pinned as a table: only
    // the mapped 127/8 form is loopback; mapped private or
    // unspecified peers stay remote.
    for (ip, expected) in [
        ("127.0.0.1", true),
        ("127.0.0.2", true),
        ("127.255.0.1", true),
        ("::1", true),
        ("::ffff:127.0.0.1", true),
        ("::ffff:127.0.0.2", true),
        ("::ffff:192.168.1.1", false),
        ("::ffff:0.0.0.0", false),
        ("192.168.1.1", false),
        ("0.0.0.0", false),
        ("::", false),
        ("10.0.0.1", false),
    ] {
        assert_eq!(
            freshcrab::api::ip_is_loopback(ip.parse().unwrap()),
            expected,
            "{ip}"
        );
    }
    for peer in ["[::ffff:192.168.1.1]:1234", "[::ffff:0.0.0.0]:1234"] {
        let peer = Some(peer.parse().unwrap());
        assert_eq!(server.handle(&get("/api/scope"), peer).status, 403);
    }
    // A dual-stack bind reports IPv4 loopback peers as
    // ::ffff:127.0.0.1; that is loopback, not a remote peer,
    // for reads and for loopback-only mutations alike.
    let mapped = Some("[::ffff:127.0.0.1]:1234".parse().unwrap());
    assert_eq!(
        server.handle(&trusted(get("/api/scope")), mapped).status,
        200
    );
    let mapped_two = Some("[::ffff:127.0.0.2]:1234".parse().unwrap());
    assert_eq!(
        server
            .handle(&trusted(get("/api/scope")), mapped_two)
            .status,
        200
    );
    let mut preview = trusted(get("/api/scope/preview"));
    preview.method = "POST".into();
    preview.content_type = Some("application/json".into());
    preview.body = b"{}".to_vec();
    assert_eq!(server.handle(&preview, mapped).status, 200);
    handle.join().unwrap();
}

#[test]
fn scope_csrf_is_checked_at_the_edge_and_never_forwarded() {
    // Scope preview/apply is loopback-caller-only: a session
    // on a raw loopback peer (the same-host proxy shape) does
    // not open it. The attested loopback caller carries the
    // loopback CSRF token to the UI edge; the daemon hop
    // carries the scope protocol header plus the
    // server-side token attestation. The CSRF token and
    // the cookies never ride along to the daemon.
    let server_token = "0123456789abcdef0123456789abcdef";
    let (daemon, seen, handle) = canned_daemon(
        vec![
            (
                "/api/state",
                200,
                "application/json",
                state_response_with_token(freshcrab_api::API_VERSION, false, true),
            ),
            ("/api/scope/preview", 200, "application/json", "{}".into()),
            ("/api/scope/apply", 200, "application/json", "{}".into()),
        ],
        6,
    );
    let mut server = auth_server(daemon, Some(server_token.to_string()));
    // Log in through the form, then read the CSRF token from
    // the authenticated page chrome, as the scope page does.
    let response = server.handle(&get("/login"), loopback());
    assert_eq!(response.status, 200);
    let html = String::from_utf8_lossy(&response.body).into_owned();
    let login_csrf = html
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("login form carries a CSRF token")
        .to_string();
    let login_cookie = response
        .headers
        .iter()
        .find(|(key, value)| {
            key.eq_ignore_ascii_case("set-cookie") && value.starts_with("freshcrab_login_csrf=")
        })
        .map(|(_, value)| value.split(';').next().unwrap().to_string())
        .expect("login form sets the CSRF cookie");
    let mut post = get("/login");
    post.method = "POST".to_string();
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(login_cookie);
    post.body = format!(
        "username=operator&password={}&csrf_token={}&next=%2F",
        freshcrab::api::encode_query_value("correct horse battery"),
        freshcrab::api::encode_query_value(&login_csrf)
    )
    .into_bytes();
    let response = server.handle(&post, loopback());
    assert_eq!(response.status, 303, "{:?}", response.body);
    let session = response
        .headers
        .iter()
        .find(|(key, value)| {
            key.eq_ignore_ascii_case("set-cookie") && value.starts_with("freshcrab_session=")
        })
        .map(|(_, value)| value.split(';').next().unwrap().to_string())
        .expect("login sets the session cookie");
    let mut page = get("/");
    page.cookie = Some(session.clone());
    let response = server.handle(&page, loopback());
    assert_eq!(response.status, 200, "{:?}", response.body);
    let session_csrf = String::from_utf8_lossy(&response.body)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("authenticated page carries the CSRF meta tag")
        .to_string();
    // Session + session CSRF on a raw loopback peer: refused.
    // Only the parser-attested loopback caller opens scope.
    let mut refused = get("/api/scope/preview");
    refused.method = "POST".to_string();
    refused.content_type = Some("application/json".to_string());
    refused.body = b"{}".to_vec();
    refused.cookie = Some(session.clone());
    refused.csrf_token = Some(session_csrf);
    assert_eq!(server.handle(&refused, loopback()).status, 403);
    // Attested loopback page chrome carries the loopback
    // CSRF token and cookie, session cookie still presented.
    let mut page = trusted(get("/"));
    page.cookie = Some(session.clone());
    let response = server.handle(&page, loopback());
    assert_eq!(response.status, 200, "{:?}", response.body);
    let csrf = String::from_utf8_lossy(&response.body)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("loopback page carries the CSRF meta tag")
        .to_string();
    let loopback_cookie = response
        .headers
        .iter()
        .find(|(key, value)| {
            key.eq_ignore_ascii_case("set-cookie") && value.starts_with("freshcrab_loopback_csrf=")
        })
        .map(|(_, value)| value.split(';').next().unwrap().to_string())
        .expect("loopback page sets the CSRF cookie");
    for path in ["/api/scope/preview", "/api/scope/apply"] {
        let mut request = trusted(get(path));
        request.method = "POST".to_string();
        request.content_type = Some("application/json".to_string());
        request.body = b"{}".to_vec();
        request.cookie = Some(format!("{session}; {loopback_cookie}"));
        request.csrf_token = Some(csrf.clone());
        assert_eq!(server.handle(&request, loopback()).status, 200, "{path}");
    }
    handle.join().unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 6, "{seen:?}");
    for post in seen
        .iter()
        .filter(|post| post.starts_with("POST /api/scope/"))
    {
        assert_eq!(
            post.matches("X-Freshcrab-Scope: 1\r\n").count(),
            1,
            "{post}"
        );
        assert!(!post.contains("X-CSRF-Token"), "{post}");
        assert!(!post.contains(&csrf), "{post}");
        assert!(!post.contains("Cookie:"), "{post}");
        assert!(!post.contains(&session), "{post}");
        assert!(
            post.contains(&format!("Authorization: Bearer {server_token}\r\n")),
            "{post}"
        );
    }
}

#[test]
fn proxied_daemon_405_keeps_its_allow_header() {
    // The daemon's 405 advice crosses the proxy hop: the
    // UI captures the single Allow instead of dropping it.
    let (daemon, _seen, handle) = canned_daemon(
        vec![(
            "/api/priority",
            405,
            "application/json",
            "{\"error\":\"method not allowed, use POST\"}\n".to_string(),
        )],
        1,
    );
    let mut server = UiServer::new(daemon);
    let response = server.handle(&trusted(get("/api/priority")), loopback());
    handle.join().unwrap();
    assert_eq!(response.status, 405);
    let allows: Vec<&str> = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("allow"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(allows, ["POST"]);
}

#[test]
fn liveness_stream_and_fragments_over_real_sockets() {
    // The whole liveness path on real sockets: the home
    // page carries the htmx fragment wiring and strict
    // CSP, the assets serve, the fragment answers alone,
    // and the SSE stream opens with a count event while
    // page loads keep working beside it.
    let (daemon, _seen, _daemon_handle) = canned_daemon(
        vec![(
            "/api/state",
            200,
            "application/json",
            state_json(freshcrab_api::API_VERSION),
        )],
        64,
    );
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::thread::spawn(move || {
        let _ = freshcrab_ui::serve(daemon, "127.0.0.1", port, None, None, Vec::new());
    });
    let raw_get = |path: &str| -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        raw
    };
    // Wait for the listener, then walk the surfaces.
    let mut home = String::new();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            home = raw_get("/");
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(home.starts_with("HTTP/1.1 200"), "{home:.200}");
    assert!(
        home.contains("Content-Security-Policy: default-src 'none'"),
        "{home:.500}"
    );
    assert!(!home.contains("unsafe-inline"), "{home:.500}");
    assert!(
        home.contains("data-hx-get=\"/fragments/needs-you\""),
        "{home}"
    );
    assert!(home.contains("/assets/htmx.min.js?v="), "{home}");
    let asset = raw_get("/assets/islands.js");
    assert!(asset.starts_with("HTTP/1.1 200"), "{asset:.200}");
    assert!(asset.contains("EventSource"), "{asset:.500}");
    let fragment = raw_get("/fragments/trust-strip");
    assert!(fragment.starts_with("HTTP/1.1 200"), "{fragment:.200}");
    assert!(fragment.contains("id=\"trust-strip\""), "{fragment}");
    assert!(!fragment.contains("<html"), "{fragment}");
    // The stream opens with the count event and does not
    // block a concurrent page load.
    let mut events = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    events
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(
        events,
        "GET /events/liveness HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut received = String::new();
    let mut buf = [0u8; 4096];
    while !received.contains("event: liveness") {
        let n = events.read(&mut buf).unwrap();
        assert!(n > 0, "stream closed early: {received}");
        received.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        received.contains("Content-Type: text/event-stream"),
        "{received}"
    );
    assert!(received.contains("data: 0"), "{received}");
    let beside = raw_get("/");
    assert!(beside.starts_with("HTTP/1.1 200"), "{beside:.200}");
    drop(events);
}
