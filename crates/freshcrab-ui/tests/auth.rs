//! Standalone-UI browser auth: the guard over every route,
//! login form and Basic exchange, session cookie flags,
//! CSRF on mutations, logout invalidation, rate limiting,
//! and the loopback no-password behaviour staying unchanged.
//! The daemon address is dead throughout: an authenticated
//! request proves the guard passed by reaching the
//! daemon-unreachable 503, never by rendering state.

use freshcrab::api::{HttpRequest, read_request, read_request_browser_auth};
use freshcrab_ui::auth::{UiAuth, hash_password, validate_bind};
use freshcrab_ui::{DaemonUrl, RawResponse, UiServer};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const PASSWORD: &str = "correct horse battery";

fn auth_server() -> UiServer {
    let hash = hash_password(PASSWORD.as_bytes()).unwrap();
    let auth = UiAuth::new("operator", &hash).unwrap();
    UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap()).with_auth(
        Some(auth),
        Some("0123456789abcdef0123456789abcdef".to_string()),
    )
}

fn request(method: &str, path: &str) -> HttpRequest {
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path, ""),
    };
    HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: freshcrab_ui::query_pairs(query),
        body: Vec::new(),
        content_type: None,
        update_check_v1: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
    }
}

fn loopback() -> Option<SocketAddr> {
    Some("127.0.0.1:12345".parse().unwrap())
}

fn remote() -> Option<SocketAddr> {
    Some("192.168.1.50:12345".parse().unwrap())
}

fn header<'a>(response: &'a RawResponse, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn set_cookies(response: &RawResponse) -> Vec<&str> {
    response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn body(response: &RawResponse) -> String {
    String::from_utf8_lossy(&response.body).into_owned()
}

/// GET /login and pull the CSRF token + cookie pair out of
/// the form, as a browser would carry them into the POST.
fn login_form(server: &mut UiServer, peer: Option<SocketAddr>) -> (String, String) {
    let response = server.handle(&request("GET", "/login"), peer);
    // Sign-in renders in the dashboard theme: the vendored
    // token sheet and theme-color metas inline, no CDN.
    let html_text = body(&response);
    assert!(
        html_text.contains(freshcrab::api::theme::THEME_CSS),
        "{html_text}"
    );
    assert!(
        html_text.contains(&freshcrab::api::theme::theme_color_meta()),
        "{html_text}"
    );
    assert_eq!(html_text.matches("theme-color").count(), 2);
    assert_eq!(response.status, 200, "{}", body(&response));
    let html = body(&response);
    let csrf = html
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("login form carries a CSRF token")
        .to_string();
    let cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_login_csrf="))
        .expect("login form sets the CSRF cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    (csrf, cookie)
}

fn login_post(
    server: &mut UiServer,
    peer: Option<SocketAddr>,
    username: &str,
    password: &str,
) -> RawResponse {
    let (csrf, cookie) = login_form(server, peer);
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(cookie);
    post.body = format!(
        "username={}&password={}&csrf_token={csrf}&next=%2F",
        freshcrab::api::encode_query_value(username),
        freshcrab::api::encode_query_value(password)
    )
    .into_bytes();
    server.handle(&post, peer)
}

/// Log in and return (session cookie pair, CSRF token from
/// the authenticated page chrome).
fn login(server: &mut UiServer, peer: Option<SocketAddr>) -> (String, String) {
    let response = login_post(server, peer, "operator", PASSWORD);
    assert_eq!(response.status, 303, "{}", body(&response));
    assert_eq!(header(&response, "location"), Some("/"));
    let session = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("login sets the session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut page = request("GET", "/");
    page.cookie = Some(session.clone());
    let response = server.handle(&page, peer);
    assert_eq!(response.status, 503, "{}", body(&response));
    let csrf = body(&response)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("authenticated page carries the CSRF meta tag")
        .to_string();
    (session, csrf)
}

fn basic_header(user: &str, password: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

#[test]
fn guard_covers_every_route() {
    let mut server = auth_server();
    // Page reads redirect to login, from any peer.
    for peer in [loopback(), remote(), None] {
        for path in ["/", "/budget", "/item", "/activity", "/scope", "/nope"] {
            let response = server.handle(&request("GET", path), peer);
            assert_eq!(response.status, 303, "GET {path} from {peer:?}");
            let location = header(&response, "location").unwrap();
            assert!(location.starts_with("/login?next="), "{location}");
        }
        // API reads and mutations answer 401 JSON.
        for (method, path) in [
            ("GET", "/api/state"),
            ("GET", "/api/queue"),
            ("GET", "/api/scope"),
            ("GET", "/api/nope"),
            ("POST", "/api/priority"),
            ("POST", "/api/decide"),
            ("POST", "/api/review-decide"),
            ("POST", "/api/update-check"),
            ("POST", "/api/scope/preview"),
            ("POST", "/api/scope/apply"),
            ("POST", "/api/item/cancel"),
            ("POST", "/api/item/retry"),
        ] {
            let mut req = request(method, path);
            req.content_type = Some("application/json".to_string());
            req.body = b"{}".to_vec();
            let response = server.handle(&req, peer);
            assert_eq!(response.status, 401, "{method} {path} from {peer:?}");
            assert_eq!(response.content_type, "application/json");
            assert!(body(&response).contains("authentication required"));
        }
    }
    // The redirect carries the local target, encoded.
    let response = server.handle(&request("GET", "/item?kind=updater&package=curl"), remote());
    let location = header(&response, "location").unwrap();
    assert!(location.contains("next=%2Fitem"), "{location}");
    // A forged session cookie is no session.
    let mut req = request("GET", "/");
    req.cookie = Some("freshcrab_session=forged".to_string());
    assert_eq!(server.handle(&req, remote()).status, 303);
    // Authenticated responses are no-store.
    let (session, _csrf) = login(&mut server, remote());
    let mut req = request("GET", "/api/queue");
    req.cookie = Some(session);
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 503);
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
}

#[test]
fn login_form_session_cookie_flags_and_logout() {
    let mut server = auth_server();
    let response = login_post(&mut server, remote(), "operator", PASSWORD);
    assert_eq!(response.status, 303);
    let session_cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("session cookie")
        .to_string();
    assert!(session_cookie.contains("HttpOnly"), "{session_cookie}");
    assert!(
        session_cookie.contains("SameSite=Strict"),
        "{session_cookie}"
    );
    assert!(session_cookie.contains("Path=/"), "{session_cookie}");
    assert!(session_cookie.contains("Max-Age=43200"), "{session_cookie}");
    // Plain HTTP: no Secure flag, or the cookie never returns.
    assert!(!session_cookie.contains("Secure"), "{session_cookie}");
    // The daemon token is in neither body nor headers.
    assert!(!body(&response).contains("0123456789abcdef"));
    assert!(
        response
            .headers
            .iter()
            .all(|(_, value)| !value.contains("0123456789abcdef"))
    );

    // Behind a TLS proxy the cookie is Secure.
    let (csrf, cookie) = login_form(&mut server, remote());
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(cookie);
    post.forwarded_proto = Some("https".to_string());
    post.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2F",
        freshcrab::api::encode_query_value(PASSWORD)
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(response.status, 303);
    let secure_cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .unwrap()
        .to_string();
    assert!(secure_cookie.contains("Secure"), "{secure_cookie}");

    // Logout needs the CSRF token and invalidates server-side.
    let (session, csrf) = login(&mut server, remote());
    let mut get_logout = request("GET", "/logout");
    get_logout.cookie = Some(session.clone());
    assert_eq!(server.handle(&get_logout, remote()).status, 405);
    let mut no_csrf = request("POST", "/logout");
    no_csrf.cookie = Some(session.clone());
    assert_eq!(server.handle(&no_csrf, remote()).status, 403);
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(session.clone());
    logout.content_type = Some("application/x-www-form-urlencoded".to_string());
    logout.body = format!("csrf_token={csrf}").into_bytes();
    let response = server.handle(&logout, remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/login"));
    let cleared = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .unwrap()
        .to_string();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    // The old session id is dead.
    let mut page = request("GET", "/");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 303);
}

#[test]
fn wrong_password_generic_error_and_login_csrf() {
    let mut server = auth_server();
    for (user, password) in [("operator", "wrong password here"), ("nobody", PASSWORD)] {
        let response = login_post(&mut server, remote(), user, password);
        assert_eq!(response.status, 401, "{user}");
        assert!(
            body(&response).contains("Invalid username or password."),
            "{}",
            body(&response)
        );
        assert!(
            set_cookies(&response)
                .iter()
                .all(|cookie| !cookie.starts_with("freshcrab_session=")),
            "failed login set a session cookie"
        );
    }
    // Missing/forged login CSRF refuses before the password.
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.body = format!(
        "username=operator&password={}&csrf_token=forged&next=%2F",
        freshcrab::api::encode_query_value(PASSWORD)
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(response.status, 403);
    // A stale/forged form is not a credential failure: the
    // message says the form expired or is invalid (a fresh
    // form rides in the response), never that the username
    // or password was wrong.
    assert!(
        body(&response).contains("This sign-in form has expired or is invalid."),
        "{}",
        body(&response)
    );
    assert!(
        !body(&response).contains("Invalid username or password."),
        "{}",
        body(&response)
    );
    // A fresh form rides in the response to retry from.
    assert!(
        body(&response).contains("name=\"csrf_token\""),
        "{}",
        body(&response)
    );
    assert!(
        set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with("freshcrab_login_csrf=")),
        "expired-form response sets no fresh login CSRF cookie"
    );
    // A consumed login CSRF token cannot replay.
    let (csrf, cookie) = login_form(&mut server, remote());
    for expected in [303, 403] {
        let mut post = request("POST", "/login");
        post.content_type = Some("application/x-www-form-urlencoded".to_string());
        post.cookie = Some(cookie.clone());
        post.body = format!(
            "username=operator&password={}&csrf_token={csrf}&next=%2F",
            freshcrab::api::encode_query_value(PASSWORD)
        )
        .into_bytes();
        assert_eq!(server.handle(&post, remote()).status, expected);
    }
}

#[test]
fn session_mutations_require_csrf_and_loopback_only_stays_loopback() {
    let mut server = auth_server();
    let (session, csrf) = login(&mut server, remote());
    let mutation = |path: &str, csrf_header: Option<&str>| {
        let mut req = request("POST", path);
        req.cookie = Some(session.clone());
        req.content_type = Some("application/json".to_string());
        req.body = b"{}".to_vec();
        req.csrf_token = csrf_header.map(str::to_string);
        req
    };
    // Missing and forged CSRF refuse; the real token reaches
    // the (dead) daemon and answers its 503.
    assert_eq!(
        server
            .handle(&mutation("/api/decide", None), remote())
            .status,
        403
    );
    assert_eq!(
        server
            .handle(&mutation("/api/decide", Some("forged")), remote())
            .status,
        403
    );
    assert_eq!(
        server
            .handle(&mutation("/api/decide", Some(&csrf)), remote())
            .status,
        503
    );
    // Loopback-only mutations stay loopback-peer-only even
    // authenticated with CSRF; from loopback they proceed.
    for path in [
        "/api/update-check",
        "/api/scope/preview",
        "/api/scope/apply",
        "/api/item/cancel",
        "/api/item/retry",
    ] {
        assert_eq!(
            server.handle(&mutation(path, Some(&csrf)), remote()).status,
            403,
            "{path} remote"
        );
        assert_eq!(
            server
                .handle(&mutation(path, Some(&csrf)), loopback())
                .status,
            503,
            "{path} loopback"
        );
    }
    // Scope read likewise.
    let mut scope = request("GET", "/api/scope");
    scope.cookie = Some(session.clone());
    assert_eq!(server.handle(&scope, remote()).status, 403);
    assert_eq!(server.handle(&scope, loopback()).status, 503);
}

#[test]
fn basic_auth_exchange_and_per_request() {
    let mut server = auth_server();
    // Challenge route: no credential -> 401 + WWW-Authenticate.
    let response = server.handle(&request("GET", "/login/basic"), remote());
    assert_eq!(response.status, 401);
    assert!(
        header(&response, "www-authenticate")
            .is_some_and(|value| value.starts_with("Basic realm=\"freshcrab\"")),
        "{:?}",
        response.headers
    );
    // Valid Basic at /login/basic and /login exchanges for a
    // session cookie.
    for path in ["/login/basic", "/login"] {
        let mut req = request("GET", path);
        req.authorization = Some(basic_header("operator", PASSWORD));
        let response = server.handle(&req, remote());
        assert_eq!(response.status, 303, "{path}");
        assert!(
            set_cookies(&response)
                .iter()
                .any(|cookie| cookie.starts_with("freshcrab_session=")),
            "{path} set no session cookie"
        );
    }
    // Per-request Basic authorizes reads and mutations
    // without a session or CSRF header.
    let mut read = request("GET", "/api/queue");
    read.authorization = Some(basic_header("operator", PASSWORD));
    assert_eq!(server.handle(&read, remote()).status, 503);
    let mut mutation = request("POST", "/api/decide");
    mutation.authorization = Some(basic_header("operator", PASSWORD));
    mutation.content_type = Some("application/json".to_string());
    mutation.body = b"{}".to_vec();
    // Daemon dead: the token-capability check answers 503.
    assert_eq!(server.handle(&mutation, remote()).status, 503);
    // Wrong Basic and bearer both refuse 401, generically.
    for authorization in [
        basic_header("operator", "wrong password here"),
        basic_header("nobody", PASSWORD),
        "Bearer 0123456789abcdef0123456789abcdef".to_string(),
    ] {
        let mut req = request("GET", "/api/queue");
        req.authorization = Some(authorization);
        let response = server.handle(&req, remote());
        assert_eq!(response.status, 401);
        assert!(body(&response).contains("authentication required"));
    }
}

#[test]
fn login_failures_rate_limit() {
    let mut server = auth_server();
    for _ in 0..5 {
        let response = login_post(&mut server, remote(), "operator", "wrong password here");
        assert_eq!(response.status, 401);
    }
    // Locked: even the correct password answers 429 with
    // Retry-After, unchecked.
    let response = login_post(&mut server, remote(), "operator", PASSWORD);
    assert_eq!(response.status, 429, "{}", body(&response));
    assert!(header(&response, "retry-after").is_some());
    // Basic from the same peer is locked too; another peer
    // still signs in.
    let mut req = request("GET", "/api/queue");
    req.authorization = Some(basic_header("operator", PASSWORD));
    assert_eq!(server.handle(&req, remote()).status, 429);
    assert_eq!(server.handle(&req, loopback()).status, 503);
}

#[test]
fn login_next_target_is_local_only() {
    let mut server = auth_server();
    for next in [
        "//evil.example",
        "https://evil.example",
        "/\\evil",
        "/login",
    ] {
        let (csrf, cookie) = login_form(&mut server, remote());
        let mut post = request("POST", "/login");
        post.content_type = Some("application/x-www-form-urlencoded".to_string());
        post.cookie = Some(cookie);
        post.body = format!(
            "username=operator&password={}&csrf_token={csrf}&next={}",
            freshcrab::api::encode_query_value(PASSWORD),
            freshcrab::api::encode_query_value(next)
        )
        .into_bytes();
        let response = server.handle(&post, remote());
        assert_eq!(response.status, 303, "{next}");
        assert_eq!(header(&response, "location"), Some("/"), "{next}");
    }
    // A local deep link survives.
    let (csrf, cookie) = login_form(&mut server, remote());
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(cookie);
    post.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2Factivity",
        freshcrab::api::encode_query_value(PASSWORD)
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(header(&response, "location"), Some("/activity"));
}

#[test]
fn relogin_rotates_session() {
    let mut server = auth_server();
    let (first, _csrf) = login(&mut server, remote());
    // Signing in again while carrying the first session
    // invalidates it and mints a different id.
    let (csrf, cookie) = login_form(&mut server, remote());
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(format!("{cookie}; {first}"));
    post.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2F",
        freshcrab::api::encode_query_value(PASSWORD)
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(response.status, 303);
    let second = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert_ne!(first, second);
    let mut page = request("GET", "/");
    page.cookie = Some(first);
    assert_eq!(server.handle(&page, remote()).status, 303);
    page.cookie = Some(second);
    assert_eq!(server.handle(&page, remote()).status, 503);
}

#[test]
fn loopback_without_password_unchanged() {
    let mut server = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap());
    // No login wall: the page reaches the dead daemon.
    assert_eq!(server.handle(&request("GET", "/"), loopback()).status, 503);
    assert_eq!(
        server.handle(&request("GET", "/login"), loopback()).status,
        404
    );
    assert_eq!(
        server
            .handle(&request("POST", "/logout"), loopback())
            .status,
        404
    );
    // Loopback mutation proceeds, remote mutation refuses,
    // remote read still proxies (reads were open; the bind
    // rule is what keeps this deployment loopback).
    let mut mutation = request("POST", "/api/decide");
    mutation.content_type = Some("application/json".to_string());
    mutation.body = b"{}".to_vec();
    assert_eq!(server.handle(&mutation, loopback()).status, 503);
    assert_eq!(server.handle(&mutation, remote()).status, 403);
    assert_eq!(
        server
            .handle(&request("GET", "/api/queue"), remote())
            .status,
        503
    );
}

#[test]
fn non_loopback_bind_without_password_refused() {
    assert!(validate_bind("0.0.0.0".parse().unwrap(), None).is_err());
    assert!(validate_bind("127.0.0.1".parse().unwrap(), None).is_ok());
    // serve() refuses before binding, so this returns at once.
    let daemon = DaemonUrl::parse("http://127.0.0.1:1").unwrap();
    let error = freshcrab_ui::serve(daemon, "0.0.0.0", 0, None, None).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("non-loopback"), "{error}");
}

#[test]
fn parser_browser_auth_origin_and_headers() {
    let deadline = Instant::now() + Duration::from_secs(5);
    // TLS reverse proxy shape: loopback peer, public Host,
    // https same-origin. Refused without browser auth,
    // allowed with it; scope stays local either way.
    let wire = "GET / HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nCookie: freshcrab_session=abc\r\nX-CSRF-Token: xyz\r\nX-Forwarded-Proto: https\r\n\r\n";
    assert!(read_request(&mut wire.as_bytes(), deadline, loopback()).is_err());
    let parsed =
        read_request_browser_auth(&mut wire.as_bytes(), deadline, loopback(), true).unwrap();
    assert_eq!(parsed.cookie.as_deref(), Some("freshcrab_session=abc"));
    assert_eq!(parsed.csrf_token.as_deref(), Some("xyz"));
    assert_eq!(parsed.forwarded_proto.as_deref(), Some("https"));
    let scope_wire = "POST /api/scope/apply HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(
        read_request_browser_auth(&mut scope_wire.as_bytes(), deadline, loopback(), true).is_err()
    );
    // Cross-site origin refuses even with browser auth.
    let cross = "POST /api/decide HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(read_request_browser_auth(&mut cross.as_bytes(), deadline, loopback(), true).is_err());
    // Duplicate browser-auth headers are malformed under
    // browser auth, never picked between. Without browser
    // auth (the daemon parse, and the UI with no password)
    // the shared parser ignores Cookie, X-CSRF-Token and
    // X-Forwarded-Proto entirely, as it did before browser
    // auth existed: duplicates parse and nothing is captured.
    for (header, first, second) in [
        ("Cookie", "a=1", "b=2"),
        ("X-CSRF-Token", "one", "two"),
        ("X-Forwarded-Proto", "https", "http"),
    ] {
        let duplicate = format!(
            "GET /api/queue HTTP/1.1\r\nHost: localhost\r\n{header}: {first}\r\n{header}: {second}\r\n\r\n"
        );
        assert!(
            read_request_browser_auth(&mut duplicate.as_bytes(), deadline, loopback(), true)
                .is_err(),
            "duplicate {header} parsed under browser auth"
        );
        let parsed =
            read_request_browser_auth(&mut duplicate.as_bytes(), deadline, loopback(), false)
                .unwrap_or_else(|e| {
                    panic!("duplicate {header} refused without browser auth: {e:?}")
                });
        assert_eq!(parsed.cookie, None, "duplicate {header}");
        assert_eq!(parsed.csrf_token, None, "duplicate {header}");
        assert_eq!(parsed.forwarded_proto, None, "duplicate {header}");
        // A single such header is likewise ignored, not
        // captured, without browser auth.
        let single =
            format!("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n{header}: {first}\r\n\r\n");
        let parsed = read_request_browser_auth(&mut single.as_bytes(), deadline, loopback(), false)
            .unwrap_or_else(|e| panic!("single {header} refused without browser auth: {e:?}"));
        assert_eq!(parsed.cookie, None, "single {header}");
        assert_eq!(parsed.csrf_token, None, "single {header}");
        assert_eq!(parsed.forwarded_proto, None, "single {header}");
    }
    // Case-insensitive duplicates count too under browser auth.
    let duplicate = "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: a=1\r\ncookie: b=2\r\n\r\n";
    assert!(
        read_request_browser_auth(&mut duplicate.as_bytes(), deadline, loopback(), true).is_err()
    );
    assert!(
        read_request_browser_auth(&mut duplicate.as_bytes(), deadline, loopback(), false).is_ok()
    );
    // The plain no-browser-auth entry point agrees.
    let parsed = read_request(&mut duplicate.as_bytes(), deadline, loopback()).unwrap();
    assert_eq!(parsed.cookie, None);
}

#[test]
fn session_takes_precedence_over_authorization() {
    let mut server = auth_server();
    let (session, csrf) = login(&mut server, remote());
    // A live session wins over any Authorization header the
    // request also carries (cached browser Basic is ambient
    // and may be stale): the header is ignored, never
    // verified, so a wrong Basic neither refuses the
    // request nor records a failure toward lockout.
    for authorization in [
        basic_header("operator", PASSWORD),
        basic_header("operator", "wrong password here"),
        basic_header("nobody", PASSWORD),
        "Bearer some-token".to_string(),
    ] {
        let mut req = request("GET", "/api/queue");
        req.cookie = Some(session.clone());
        req.authorization = Some(authorization.clone());
        assert_eq!(
            server.handle(&req, remote()).status,
            503,
            "session + {authorization:?} did not reach the daemon"
        );
    }
    // Repeated wrong Basic alongside the session records no
    // failure: correct Basic alone from the same peer is
    // not locked afterwards.
    for _ in 0..6 {
        let mut req = request("GET", "/api/queue");
        req.cookie = Some(session.clone());
        req.authorization = Some(basic_header("operator", "wrong password here"));
        assert_eq!(server.handle(&req, remote()).status, 503);
    }
    let mut req = request("GET", "/api/queue");
    req.authorization = Some(basic_header("operator", PASSWORD));
    assert_eq!(server.handle(&req, remote()).status, 503);
    // The session CSRF rules still decide mutations when
    // both credentials ride along: valid Basic does not
    // waive the token, and the token alone (with even a
    // wrong Basic beside it) carries the mutation.
    for authorization in [
        basic_header("operator", PASSWORD),
        basic_header("operator", "wrong password here"),
    ] {
        let mut mutation = request("POST", "/api/decide");
        mutation.cookie = Some(session.clone());
        mutation.authorization = Some(authorization);
        mutation.content_type = Some("application/json".to_string());
        mutation.body = b"{}".to_vec();
        assert_eq!(server.handle(&mutation, remote()).status, 403);
        mutation.csrf_token = Some(csrf.clone());
        assert_eq!(server.handle(&mutation, remote()).status, 503);
    }
    // A page served to session + Basic carries the session
    // chrome (CSRF meta), proving the session caller won.
    let mut page = request("GET", "/");
    page.cookie = Some(session.clone());
    page.authorization = Some(basic_header("operator", PASSWORD));
    let response = server.handle(&page, remote());
    assert_eq!(response.status, 503);
    assert!(
        body(&response).contains("<meta name=\"csrf-token\""),
        "{}",
        body(&response)
    );
    // Without a live session the Basic header decides as
    // before: valid Basic authorizes (no CSRF token needed
    // for a mutation), wrong Basic refuses, and a forged
    // session cookie changes neither.
    let mut mutation = request("POST", "/api/decide");
    mutation.cookie = Some("freshcrab_session=forged".to_string());
    mutation.authorization = Some(basic_header("operator", PASSWORD));
    mutation.content_type = Some("application/json".to_string());
    mutation.body = b"{}".to_vec();
    assert_eq!(server.handle(&mutation, remote()).status, 503);
    let mut req = request("GET", "/api/queue");
    req.cookie = Some("freshcrab_session=forged".to_string());
    req.authorization = Some(basic_header("operator", "wrong password here"));
    assert_eq!(server.handle(&req, remote()).status, 401);
    // The sign-in POSTs are the precedence exception: the
    // Basic exchange verifies the credential it presents
    // even beside a live session (rotating it on success),
    // so a wrong Basic there re-challenges and the live
    // session is untouched.
    let mut exchange = request("POST", "/login/basic");
    exchange.cookie = Some(session.clone());
    exchange.authorization = Some(basic_header("operator", "wrong password here"));
    assert_eq!(server.handle(&exchange, remote()).status, 401);
    let mut page = request("GET", "/api/queue");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 503);
}
