//! Standalone-UI browser auth: the guard over every route,
//! login form and Basic exchange, session cookie flags,
//! CSRF on mutations, logout invalidation, rate limiting,
//! and the loopback no-password behaviour staying unchanged.
//! The daemon address is dead throughout: an authenticated
//! request proves the guard passed by reaching the
//! daemon-unreachable 503, never by rendering state.

use freshcrab::api::{HttpRequest, read_request, read_request_ui};
use freshcrab_ui::auth::{DEFAULT_USER, UiAuth, hash_password, validate_bind};
use freshcrab_ui::{DaemonUrl, RawResponse, UiServer};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Per-process generated test credential: no hard-coded
/// password value exists in the tree for a scanner (or a
/// reader) to mistake for a real one.
fn password() -> &'static str {
    static PASSWORD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PASSWORD.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("test-{}-{nanos:x}-credential", std::process::id())
    })
}

fn wrong_password() -> &'static str {
    static WRONG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    WRONG.get_or_init(|| format!("wrong-{}-credential-value", std::process::id()))
}

fn auth_server() -> UiServer {
    let hash = hash_password(password().as_bytes()).unwrap();
    let auth = UiAuth::new("operator", &hash).unwrap();
    let token = format!("test-token-{}-0123456789abcdef", std::process::id());
    UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap())
        .with_auth(Some(auth), Some(token))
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
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

fn trusted(mut req: HttpRequest) -> HttpRequest {
    req.loopback_trusted = true;
    req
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
        html_text.contains(&freshcrab::api::theme::page_head_meta()),
        "{html_text}"
    );
    assert_eq!(html_text.matches("theme-color").count(), 2);
    assert_eq!(
        html_text.matches(freshcrab::api::theme::SKIP_LINK).count(),
        1
    );
    assert!(html_text.contains(r#"<main id="main" tabindex="-1">"#));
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
    let response = login_post(server, peer, "operator", password());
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

fn peer(ip: &str) -> Option<SocketAddr> {
    Some(format!("{ip}:12345").parse().unwrap())
}

/// Exchange valid Basic at POST /login/basic and return the
/// session cookie pair.
fn mint_session(server: &mut UiServer, peer: Option<SocketAddr>) -> String {
    let mut req = request("POST", "/login/basic");
    req.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&req, peer);
    assert_eq!(response.status, 303, "{}", body(&response));
    set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("Basic exchange sets the session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string()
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
    let response = login_post(&mut server, remote(), "operator", password());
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
        freshcrab::api::encode_query_value(password())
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
    assert_eq!(server.handle(&no_csrf, remote()).status, 303);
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
fn loopback_logout_invalidates_presented_session() {
    let mut server = auth_server();
    let (session, _csrf) = login(&mut server, remote());
    let mut page = trusted(request("GET", "/"));
    page.cookie = Some(session.clone());
    let response = server.handle(&page, loopback());
    assert_eq!(response.status, 503);
    assert!(body(&response).contains("/logout"));
    let loopback_csrf = body(&response)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("loopback page carries CSRF meta")
        .to_string();
    let loopback_cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_loopback_csrf="))
        .expect("loopback page sets CSRF cookie")
        .split(";")
        .next()
        .unwrap()
        .to_string();
    let mut logout = trusted(request("POST", "/logout"));
    logout.cookie = Some(format!("{session}; {loopback_cookie}"));
    logout.content_type = Some("application/x-www-form-urlencoded".to_string());
    logout.body = format!("csrf_token={loopback_csrf}").into_bytes();
    let response = server.handle(&logout, loopback());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/"));
    let mut page = request("GET", "/");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 303);
}

#[test]
fn session_binds_to_the_minting_network_prefix() {
    let mut server = auth_server();
    let (session, csrf) = login(&mut server, remote());
    let page = |server: &mut UiServer, peer: Option<SocketAddr>| {
        let mut req = request("GET", "/");
        req.cookie = Some(session.clone());
        server.handle(&req, peer).status
    };
    // Same /24, different host: authenticate passes.
    assert_eq!(page(&mut server, peer("192.168.1.99")), 503);
    // Another /24: refused at authenticate, session kept
    // live for its own network.
    assert_eq!(page(&mut server, peer("192.168.2.50")), 303);
    assert_eq!(page(&mut server, remote()), 503);
    // Login: the foreign-prefix session does not bounce
    // /login to the dashboard; the same-prefix one does.
    let mut req = request("GET", "/login");
    req.cookie = Some(session.clone());
    assert_eq!(server.handle(&req, peer("192.168.2.50")).status, 200);
    let mut req = request("GET", "/login");
    req.cookie = Some(session.clone());
    assert_eq!(server.handle(&req, peer("192.168.1.99")).status, 303);
    // Logout from another prefix, even with the session
    // CSRF token, ends nothing.
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(session.clone());
    logout.content_type = Some("application/x-www-form-urlencoded".to_string());
    logout.body = format!("csrf_token={csrf}").into_bytes();
    let response = server.handle(&logout, peer("192.168.2.50"));
    assert_eq!(header(&response, "location"), Some("/login"));
    assert!(set_cookies(&response).is_empty());
    assert_eq!(page(&mut server, remote()), 503);
    // Logout from the same prefix, different host, ends it.
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(session.clone());
    logout.content_type = Some("application/x-www-form-urlencoded".to_string());
    logout.body = format!("csrf_token={csrf}").into_bytes();
    let response = server.handle(&logout, peer("192.168.1.99"));
    assert_eq!(header(&response, "location"), Some("/login"));
    assert_eq!(page(&mut server, remote()), 303);
}

#[test]
fn duplicate_session_cookie_invalidates_both_values() {
    let mut server = auth_server();
    let live = |server: &mut UiServer, session: &str| {
        let mut page = request("GET", "/");
        page.cookie = Some(session.to_string());
        server.handle(&page, remote()).status
    };

    // Re-login: a request carrying the session cookie twice
    // (two live ids) invalidates both, not neither.
    let first = mint_session(&mut server, remote());
    let second = mint_session(&mut server, remote());
    let (csrf, cookie) = login_form(&mut server, remote());
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(format!("{cookie}; {first}; {second}"));
    post.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2F",
        freshcrab::api::encode_query_value(password())
    )
    .into_bytes();
    assert_eq!(server.handle(&post, remote()).status, 303);
    assert_eq!(
        live(&mut server, &first),
        303,
        "first session survived re-login"
    );
    assert_eq!(
        live(&mut server, &second),
        303,
        "second session survived re-login"
    );

    // Logout with one session's CSRF token invalidates both
    // presented ids.
    let (first, csrf) = login(&mut server, remote());
    let second = mint_session(&mut server, remote());
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(format!("{first}; {second}"));
    logout.content_type = Some("application/x-www-form-urlencoded".to_string());
    logout.body = format!("csrf_token={csrf}").into_bytes();
    let response = server.handle(&logout, remote());
    assert_eq!(response.status, 303);
    assert!(
        set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with("freshcrab_session=")),
        "logout clears the cookie"
    );
    assert_eq!(
        live(&mut server, &first),
        303,
        "first session survived logout"
    );
    assert_eq!(
        live(&mut server, &second),
        303,
        "second session survived logout"
    );

    // A duplicated cookie does not bypass session
    // precedence: live sessions with valid Basic but no
    // CSRF token still refuse (ambient credentials do not
    // log out), and both sessions survive.
    let first = mint_session(&mut server, remote());
    let second = mint_session(&mut server, remote());
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(format!("{first}; {second}"));
    logout.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&logout, remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/"));
    assert!(
        set_cookies(&response).is_empty(),
        "Basic logout set cookies"
    );
    assert_eq!(
        live(&mut server, &first),
        503,
        "ambient Basic logout killed a session"
    );
    assert_eq!(
        live(&mut server, &second),
        503,
        "ambient Basic logout killed a session"
    );

    // No proof of intent: a duplicate-cookie logout clears
    // and invalidates nothing.
    let mut logout = request("POST", "/logout");
    logout.cookie = Some(format!("{first}; {second}"));
    let response = server.handle(&logout, remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/"));
    assert!(
        set_cookies(&response).is_empty(),
        "no-proof logout set cookies"
    );
    assert_eq!(
        live(&mut server, &first),
        503,
        "no-proof logout killed a session"
    );
    assert_eq!(
        live(&mut server, &second),
        503,
        "no-proof logout killed a session"
    );
}

#[test]
fn wrong_password_generic_error_and_login_csrf() {
    let mut server = auth_server();
    for (user, password) in [("operator", wrong_password()), ("nobody", password())] {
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
        freshcrab::api::encode_query_value(password())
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
    // A successful sign-in consumes its login CSRF token:
    // replaying the same form pair cannot mint a second
    // session; a tampered token refuses too.
    let (csrf, cookie) = login_form(&mut server, remote());
    for expected in [303, 403] {
        let mut post = request("POST", "/login");
        post.content_type = Some("application/x-www-form-urlencoded".to_string());
        post.cookie = Some(cookie.clone());
        post.body = format!(
            "username=operator&password={}&csrf_token={csrf}&next=%2F",
            freshcrab::api::encode_query_value(password())
        )
        .into_bytes();
        assert_eq!(server.handle(&post, remote()).status, expected);
    }
    // A tampered token refuses even when cookie and field
    // agree with each other: the signature does not verify.
    let mut tampered = csrf.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(format!("freshcrab_login_csrf={tampered}"));
    post.body = format!(
        "username=operator&password={}&csrf_token={tampered}&next=%2F",
        freshcrab::api::encode_query_value(password())
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(response.status, 403);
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
    // A raw loopback peer presenting the remotely minted
    // session is outside its network prefix, so it does
    // not authenticate at all (401), scope included; only
    // the attested loopback caller is exempt, for logout.
    for path in [
        "/api/update-check",
        "/api/scope/preview",
        "/api/scope/apply",
        "/api/item/cancel",
        "/api/item/retry",
    ] {
        assert_eq!(
            server.handle(&mutation(path, None), loopback()).status,
            401,
            "{path} loopback without CSRF"
        );
        assert_eq!(
            server
                .handle(&mutation(path, Some("forged")), loopback())
                .status,
            401,
            "{path} loopback with forged CSRF"
        );
    }
    // Loopback-only mutations stay loopback-caller-only even
    // authenticated with CSRF from remote (403); the same
    // session on a raw loopback peer is a prefix refusal
    // (401), not an authenticated loopback-only refusal.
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
            401,
            "{path} session on loopback peer"
        );
    }
    // Scope read likewise.
    let mut scope = request("GET", "/api/scope");
    scope.cookie = Some(session.clone());
    assert_eq!(server.handle(&scope, remote()).status, 403);
    assert_eq!(server.handle(&scope, loopback()).status, 401);
}

#[test]
fn basic_auth_exchange_and_per_request() {
    let mut server = auth_server();
    // GET never exchanges Basic for a session: cached browser
    // Basic credentials are ambient, so a cross-site
    // subresource must not mint (or burn an argon2 verify).
    // GET /login/basic serves the prompt page whose form
    // POSTs the exchange; GET /login serves the form.
    for path in ["/login/basic", "/login"] {
        let mut req = request("GET", path);
        req.authorization = Some(basic_header("operator", password()));
        let response = server.handle(&req, remote());
        assert_eq!(response.status, 200, "{path}");
        assert!(
            set_cookies(&response)
                .iter()
                .all(|cookie| !cookie.starts_with("freshcrab_session=")),
            "{path} minted a session on GET"
        );
    }
    let response = server.handle(&request("GET", "/login/basic"), remote());
    assert_eq!(response.status, 200);
    assert!(
        body(&response).contains("method=\"post\" action=\"/login/basic\""),
        "{}",
        body(&response)
    );
    // The Basic prompt page carries the same theme sheet,
    // shared head meta and skip link as the sign-in form.
    assert!(
        body(&response).contains(freshcrab::api::theme::THEME_CSS),
        "{}",
        body(&response)
    );
    assert!(
        body(&response).contains(&freshcrab::api::theme::page_head_meta()),
        "{}",
        body(&response)
    );
    assert_eq!(body(&response).matches("theme-color").count(), 2);
    assert_eq!(
        body(&response)
            .matches(freshcrab::api::theme::SKIP_LINK)
            .count(),
        1
    );
    // POST exchange without a credential answers the Basic
    // challenge; the browser retries the POST with Basic.
    let response = server.handle(&request("POST", "/login/basic"), remote());
    assert_eq!(response.status, 401);
    assert!(
        header(&response, "www-authenticate")
            .is_some_and(|value| value.starts_with("Basic realm=\"freshcrab\"")),
        "{:?}",
        response.headers
    );
    // Valid Basic POSTed to /login/basic exchanges for a
    // session cookie; POST /login is the form route and a
    // Basic header there mints nothing.
    let session = mint_session(&mut server, remote());
    assert!(session.starts_with("freshcrab_session="));
    let mut req = request("POST", "/login");
    req.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 400);
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "POST /login with Basic minted a session"
    );
    // Invalid Basic at the exchange re-challenges, no session.
    let mut req = request("POST", "/login/basic");
    req.authorization = Some(basic_header("operator", wrong_password()));
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 401);
    assert!(header(&response, "www-authenticate").is_some());
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "invalid Basic minted a session"
    );
    // Per-request Basic authorizes reads and mutations
    // without a session or CSRF header.
    let mut read = request("GET", "/api/queue");
    read.authorization = Some(basic_header("operator", password()));
    assert_eq!(server.handle(&read, remote()).status, 503);
    let mut mutation = request("POST", "/api/decide");
    mutation.authorization = Some(basic_header("operator", password()));
    mutation.content_type = Some("application/json".to_string());
    mutation.body = b"{}".to_vec();
    // Daemon dead: the token-capability check answers 503.
    assert_eq!(server.handle(&mutation, remote()).status, 503);
    // Wrong Basic and bearer both refuse 401, generically.
    for authorization in [
        basic_header("operator", wrong_password()),
        basic_header("nobody", password()),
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
        let response = login_post(&mut server, remote(), "operator", wrong_password());
        assert_eq!(response.status, 401);
    }
    // Locked: even the correct password answers 429 with
    // Retry-After, unchecked.
    let response = login_post(&mut server, remote(), "operator", password());
    assert_eq!(response.status, 429, "{}", body(&response));
    assert!(header(&response, "retry-after").is_some());
    // Basic from the same peer is locked too; another peer
    // still signs in.
    let mut req = request("GET", "/api/queue");
    req.authorization = Some(basic_header("operator", password()));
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
            freshcrab::api::encode_query_value(password()),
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
        freshcrab::api::encode_query_value(password())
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
        freshcrab::api::encode_query_value(password())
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
    assert_eq!(
        server.handle(&trusted(mutation.clone()), loopback()).status,
        503
    );
    // Raw loopback peer without parser attestation is the
    // same-host proxy shape: forwarded headers voided it.
    assert_eq!(server.handle(&mutation, loopback()).status, 403);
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
    let error = freshcrab_ui::serve(daemon, "0.0.0.0", 0, None, None, Vec::new()).unwrap_err();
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
    let parsed = read_request_ui(&mut wire.as_bytes(), deadline, loopback(), true, &[]).unwrap();
    assert_eq!(parsed.cookie.as_deref(), Some("freshcrab_session=abc"));
    assert_eq!(parsed.csrf_token.as_deref(), Some("xyz"));
    assert_eq!(parsed.forwarded_proto.as_deref(), Some("https"));
    let scope_wire = "POST /api/scope/apply HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(read_request_ui(&mut scope_wire.as_bytes(), deadline, loopback(), true, &[]).is_err());
    // Cross-site origin refuses even with browser auth.
    let cross = "POST /api/decide HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(read_request_ui(&mut cross.as_bytes(), deadline, loopback(), true, &[]).is_err());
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
            read_request_ui(&mut duplicate.as_bytes(), deadline, loopback(), true, &[]).is_err(),
            "duplicate {header} parsed under browser auth"
        );
        let parsed = read_request_ui(&mut duplicate.as_bytes(), deadline, loopback(), false, &[])
            .unwrap_or_else(|e| panic!("duplicate {header} refused without browser auth: {e:?}"));
        assert_eq!(parsed.cookie, None, "duplicate {header}");
        assert_eq!(parsed.csrf_token, None, "duplicate {header}");
        assert_eq!(parsed.forwarded_proto, None, "duplicate {header}");
        // A single such header is likewise ignored, not
        // captured, without browser auth.
        let single =
            format!("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n{header}: {first}\r\n\r\n");
        let parsed = read_request_ui(&mut single.as_bytes(), deadline, loopback(), false, &[])
            .unwrap_or_else(|e| panic!("single {header} refused without browser auth: {e:?}"));
        assert_eq!(parsed.cookie, None, "single {header}");
        assert_eq!(parsed.csrf_token, None, "single {header}");
        assert_eq!(parsed.forwarded_proto, None, "single {header}");
    }
    // Case-insensitive duplicates count too under browser auth.
    let duplicate = "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: a=1\r\ncookie: b=2\r\n\r\n";
    assert!(read_request_ui(&mut duplicate.as_bytes(), deadline, loopback(), true, &[]).is_err());
    assert!(read_request_ui(&mut duplicate.as_bytes(), deadline, loopback(), false, &[]).is_ok());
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
        basic_header("operator", password()),
        basic_header("operator", wrong_password()),
        basic_header("nobody", password()),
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
        req.authorization = Some(basic_header("operator", wrong_password()));
        assert_eq!(server.handle(&req, remote()).status, 503);
    }
    let mut req = request("GET", "/api/queue");
    req.authorization = Some(basic_header("operator", password()));
    assert_eq!(server.handle(&req, remote()).status, 503);
    // The session CSRF rules still decide mutations when
    // both credentials ride along: valid Basic does not
    // waive the token, and the token alone (with even a
    // wrong Basic beside it) carries the mutation.
    for authorization in [
        basic_header("operator", password()),
        basic_header("operator", wrong_password()),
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
    page.authorization = Some(basic_header("operator", password()));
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
    mutation.authorization = Some(basic_header("operator", password()));
    mutation.content_type = Some("application/json".to_string());
    mutation.body = b"{}".to_vec();
    assert_eq!(server.handle(&mutation, remote()).status, 503);
    let mut req = request("GET", "/api/queue");
    req.cookie = Some("freshcrab_session=forged".to_string());
    req.authorization = Some(basic_header("operator", wrong_password()));
    assert_eq!(server.handle(&req, remote()).status, 401);
    // The sign-in POSTs are the precedence exception: the
    // Basic exchange verifies the credential it presents
    // even beside a live session (rotating it on success),
    // so a wrong Basic there re-challenges and the live
    // session is untouched.
    let mut exchange = request("POST", "/login/basic");
    exchange.cookie = Some(session.clone());
    exchange.authorization = Some(basic_header("operator", wrong_password()));
    assert_eq!(server.handle(&exchange, remote()).status, 401);
    let mut page = request("GET", "/api/queue");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 503);
}

#[test]
fn logout_without_csrf_session_or_basic_clears_nothing() {
    let mut server = auth_server();
    let (session, _csrf) = login(&mut server, remote());
    // Cross-site-shaped POST: SameSite=Strict withholds the
    // session cookie, so no cookie and no credential arrive.
    // The answer must not clear the browser cookie.
    let response = server.handle(&request("POST", "/logout"), remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/login"));
    assert!(
        set_cookies(&response).is_empty(),
        "no-session logout set cookies: {:?}",
        set_cookies(&response)
    );
    // An unknown session cookie clears nothing either.
    let mut req = request("POST", "/logout");
    req.cookie = Some("freshcrab_session=forged".to_string());
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 303);
    assert!(set_cookies(&response).is_empty());
    // The real session is untouched.
    let mut page = request("GET", "/");
    page.cookie = Some(session.clone());
    assert_eq!(server.handle(&page, remote()).status, 503);
    // A live session with valid Basic but no CSRF token
    // still refuses: ambient credentials do not log out.
    let mut req = request("POST", "/logout");
    req.cookie = Some(session.clone());
    req.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/"));
    assert!(set_cookies(&response).is_empty());
    let mut page = request("GET", "/");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 503);
    // Invalid Basic clears nothing.
    let mut req = request("POST", "/logout");
    req.authorization = Some(basic_header("operator", wrong_password()));
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 401);
    assert!(set_cookies(&response).is_empty());
    // Valid Basic with no session cookie is an explicit
    // credential: the cookie clears.
    let mut req = request("POST", "/logout");
    req.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 303);
    let cleared = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("Basic logout clears the session cookie")
        .to_string();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
}

#[test]
fn login_csrf_issuance_cannot_evict_pending_form() {
    let mut server = auth_server();
    let (csrf, cookie) = login_form(&mut server, remote());
    // A burst of login-page loads from other peers must not
    // invalidate the operator's in-flight form token.
    for index in 0..300 {
        let response = server.handle(
            &request("GET", "/login"),
            peer(&format!("198.51.100.{}", index % 250 + 1)),
        );
        assert_eq!(response.status, 200);
    }
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(cookie);
    post.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2F",
        freshcrab::api::encode_query_value(password())
    )
    .into_bytes();
    assert_eq!(server.handle(&post, remote()).status, 303);
}

#[test]
fn session_global_cap_refuses_instead_of_evicting_others() {
    let mut server = auth_server();
    let operator = mint_session(&mut server, peer("192.0.2.1"));
    for index in 2..=64 {
        mint_session(&mut server, peer(&format!("192.0.2.{index}")));
    }
    // The cap is full: a new peer is refused rather than
    // evicting an existing session.
    let mut req = request("POST", "/login/basic");
    req.authorization = Some(basic_header("operator", password()));
    let response = server.handle(&req, peer("198.51.100.1"));
    assert_eq!(response.status, 503, "{}", body(&response));
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "refused mint set a session cookie"
    );
    // The operator session survives.
    let mut page = request("GET", "/");
    page.cookie = Some(operator.clone());
    assert_eq!(server.handle(&page, peer("192.0.2.1")).status, 503);
    // Re-login carrying the old session rotates in place
    // even at the cap: the old session is invalidated first.
    let mut req = request("POST", "/login/basic");
    req.authorization = Some(basic_header("operator", password()));
    req.cookie = Some(operator.clone());
    let response = server.handle(&req, peer("192.0.2.1"));
    assert_eq!(response.status, 303, "{}", body(&response));
    let mut page = request("GET", "/");
    page.cookie = Some(operator);
    assert_eq!(server.handle(&page, peer("192.0.2.1")).status, 303);
}

#[test]
fn session_per_peer_cap_evicts_only_own_oldest() {
    let mut server = auth_server();
    let other = mint_session(&mut server, peer("192.0.2.99"));
    let mut sessions = Vec::new();
    for _ in 0..17 {
        sessions.push(mint_session(&mut server, peer("192.0.2.1")));
    }
    // Past the per-peer cap the peer's own oldest session is
    // evicted; another peer's session is untouched.
    let mut page = request("GET", "/");
    page.cookie = Some(sessions[0].clone());
    assert_eq!(server.handle(&page, peer("192.0.2.1")).status, 303);
    page.cookie = Some(sessions[16].clone());
    assert_eq!(server.handle(&page, peer("192.0.2.1")).status, 503);
    page.cookie = Some(other);
    assert_eq!(server.handle(&page, peer("192.0.2.99")).status, 503);
}

#[test]
fn parser_auth_posts_refuse_cross_site() {
    let deadline = Instant::now() + Duration::from_secs(5);
    for path in ["/login", "/login/basic", "/logout"] {
        // Cross-site and same-site browser POSTs refuse at
        // the parser when browser auth is enabled: the Basic
        // exchange and logout carry no CSRF token of their
        // own, so the origin gate is their CSRF defence.
        for headers in [
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site",
            "Origin: https://sub.dashboard.example\r\nSec-Fetch-Site: same-site",
            "Sec-Fetch-Site: cross-site",
            "Origin: https://evil.example",
        ] {
            let wire = format!(
                "POST {path} HTTP/1.1\r\nHost: dashboard.example\r\n{headers}\r\nContent-Length: 0\r\n\r\n"
            );
            assert!(
                read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_err(),
                "POST {path} with {headers:?} parsed"
            );
        }
        // Same-origin browser POSTs (the TLS shape, which
        // attests its scheme) and headerless clients (curl
        // with Basic) pass.
        for headers in [
            "Origin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https",
            "Sec-Fetch-Site: none",
            "",
        ] {
            let wire = format!(
                "POST {path} HTTP/1.1\r\nHost: dashboard.example\r\n{headers}\r\nContent-Length: 0\r\n\r\n"
            );
            let wire = wire.replace("\r\n\r\nContent-Length", "\r\nContent-Length");
            assert!(
                read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_ok(),
                "POST {path} with {headers:?} refused"
            );
        }
    }
}

#[test]
fn parser_authorization_refuses_cross_site_on_every_route() {
    let deadline = Instant::now() + Duration::from_secs(5);
    // Cached Basic is ambient on every route in its
    // protection space, not only the sign-in routes: a
    // cross-site subresource or form riding it into a read
    // or an unknown route would burn an argon2 verify (or
    // record a failure toward lockout) in authenticate()
    // before the handler answers. With browser auth
    // enabled the parser refuses any Authorization-carrying
    // request whose Origin/Sec-Fetch-Site names another
    // site, whatever the method or path.
    let authorization = basic_header("operator", password());
    let make_wire = |method: &str, path: &str, authorization: Option<&str>, headers: &str| {
        let mut wire = format!("{method} {path} HTTP/1.1\r\nHost: dashboard.example\r\n");
        if let Some(authorization) = authorization {
            wire.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        if !headers.is_empty() {
            wire.push_str(headers);
            wire.push_str("\r\n");
        }
        wire.push_str("Content-Length: 0\r\n\r\n");
        wire
    };
    let routes = [
        ("GET", "/login/x"),
        ("POST", "/login/x"),
        ("GET", "/api/queue"),
        ("HEAD", "/api/queue"),
        ("PUT", "/login/x"),
        ("DELETE", "/api/queue"),
        ("POST", "/unknown"),
        ("GET", "/"),
    ];
    for (method, path) in routes {
        for headers in [
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site",
            "Origin: https://sub.dashboard.example\r\nSec-Fetch-Site: same-site",
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Origin: https://evil.example",
            "Origin: null",
        ] {
            // Origin: null is the webview shape: known reads
            // accept it, the credential check still decides.
            if headers == "Origin: null"
                && matches!(method, "GET" | "HEAD")
                && matches!(path, "/" | "/api/queue")
            {
                continue;
            }
            let wire = make_wire(method, path, Some(&authorization), headers);
            for peer in [remote(), loopback()] {
                assert!(
                    read_request_ui(&mut wire.as_bytes(), deadline, peer, true, &[]).is_err(),
                    "{method} {path} with Authorization and {headers:?} parsed for {peer:?}"
                );
            }
        }
        // Headerless clients, same-origin browser requests,
        // and top-level navigation (Sec-Fetch-Site: none)
        // still pass: the credential check decides.
        for headers in [
            "Origin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https",
            "Origin: https://dashboard.example\r\nX-Forwarded-Proto: https",
            "Sec-Fetch-Site: none",
            "",
        ] {
            let wire = make_wire(method, path, Some(&authorization), headers);
            for peer in [remote(), loopback()] {
                assert!(
                    read_request_ui(&mut wire.as_bytes(), deadline, peer, true, &[]).is_ok(),
                    "{method} {path} with Authorization and {headers:?} refused for {peer:?}"
                );
            }
        }
    }
    // Any Authorization value counts, not only parsable
    // Basic: an unparsable credential records a failure
    // toward lockout in authenticate().
    for authorization in ["Bearer presented", "garbage", "Basic !!!", ""] {
        let wire = make_wire(
            "GET",
            "/api/queue",
            Some(authorization),
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site",
        );
        assert!(
            read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_err(),
            "GET /api/queue with Authorization {authorization:?} cross-site parsed"
        );
    }
    // Duplicate origin headers on an otherwise ungated route
    // are malformed, never picked between.
    for headers in [
        "Origin: https://dashboard.example\r\nOrigin: https://dashboard.example",
        "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: same-origin",
    ] {
        let wire = make_wire("POST", "/login/x", Some(&authorization), headers);
        assert!(
            read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_err(),
            "POST /login/x with Authorization and {headers:?} parsed"
        );
    }
    // No credential, nothing to ride: cross-site reads and
    // unknown routes keep parsing and the handler challenges.
    // The Origin scheme matches the direct plain-HTTP shape,
    // so the scheme pin is not what refuses here.
    for (method, path) in [("GET", "/api/queue"), ("POST", "/login/x")] {
        let wire = make_wire(
            method,
            path,
            None,
            "Origin: http://evil.example\r\nSec-Fetch-Site: cross-site",
        );
        assert!(
            read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_ok(),
            "{method} {path} without Authorization cross-site refused"
        );
        // The daemon parse is unchanged: the LAN read
        // behaviour stands there, public Host included. The
        // no-password UI edge is not the daemon: it refuses
        // the public Host outright (pinned below).
        let wire = make_wire(
            method,
            path,
            Some(&authorization),
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site",
        );
        assert!(
            read_request(&mut wire.as_bytes(), deadline, remote()).is_ok(),
            "{method} {path} with Authorization cross-site refused at the daemon"
        );
    }
}

#[test]
fn parser_no_password_ui_refuses_public_host_headerless() {
    // No password configured: the dashboard is loopback-only
    // in effect, so a same-host reverse proxy must not turn
    // a public client into a loopback peer. A headerless
    // request (no Origin, no Sec-Fetch-Site — the curl shape
    // a proxy forwards) under a public Host refuses at the
    // UI edge on every route, reads and mutations alike;
    // without this the loopback peer alone authorized the
    // mutation and the server-side daemon token rode along.
    let deadline = Instant::now() + Duration::from_secs(5);
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/item?kind=updater&package=curl"),
        ("GET", "/scope"),
        ("GET", "/api/state"),
        ("GET", "/api/queue"),
        ("GET", "/api/scope"),
        ("POST", "/api/priority"),
        ("POST", "/api/decide"),
        ("POST", "/api/review-decide"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("POST", "/api/item/retry"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/scope/apply"),
        ("POST", "/login"),
        ("DELETE", "/api/queue"),
        ("GET", "/unknown"),
    ] {
        for host in [
            "dashboard.example",
            "dashboard.example:443",
            "192.168.1.10:8765",
        ] {
            let wire = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            assert!(
                read_request_ui(&mut wire.as_bytes(), deadline, loopback(), false, &[]).is_err(),
                "{method} {path} headerless under Host {host} parsed without a password"
            );
        }
        // A missing Host names no local authority either.
        let wire = format!(
            "{method} {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert!(
            read_request_ui(&mut wire.as_bytes(), deadline, loopback(), false, &[]).is_err(),
            "{method} {path} with no Host parsed without a password"
        );
    }
    // Local Hosts keep the loopback dashboard working.
    for host in [
        "localhost:8765",
        "127.0.0.1:8765",
        "[::1]:8765",
        "LOCALHOST",
    ] {
        for (method, path) in [("GET", "/"), ("POST", "/api/decide")] {
            let wire = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            assert!(
                read_request_ui(&mut wire.as_bytes(), deadline, loopback(), false, &[]).is_ok(),
                "{method} {path} under local Host {host} refused without a password"
            );
        }
    }
    // With a password the same public-Host headerless shape
    // parses and the sign-in guard decides: the credential
    // is host-bound, so the proxy shape is the deployment.
    for (method, path) in [("GET", "/"), ("POST", "/api/decide")] {
        let wire = format!(
            "{method} {path} HTTP/1.1\r\nHost: dashboard.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert!(
            read_request_ui(&mut wire.as_bytes(), deadline, loopback(), true, &[]).is_ok(),
            "{method} {path} headerless under a public Host refused with a password"
        );
    }
    // The daemon hop is not the UI edge: the UI proxy and the
    // CLI reach the daemon headerless under the daemon's own
    // Host (a container service name, say), the mutation
    // carrying the server-side bearer token. That parse is
    // unchanged, or every proxied mutation would refuse.
    let wire = "POST /api/decide HTTP/1.1\r\nHost: daemon:8081\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(
        read_request(&mut wire.as_bytes(), deadline, loopback()).is_ok(),
        "daemon token hop refused"
    );
    let wire = "GET /api/state HTTP/1.1\r\nHost: daemon:8081\r\n\r\n";
    assert!(
        read_request(&mut wire.as_bytes(), deadline, loopback()).is_ok(),
        "daemon state fetch refused"
    );
}

#[test]
fn parser_public_host_reverse_proxy_limits() {
    // The same-host TLS reverse-proxy shape: the peer is
    // loopback and the Host is public. Same-origin browser
    // requests pass for reads and the decide family (the
    // sign-in guard then decides), but scope, update-check
    // and worker controls keep the local-Host rules, so the
    // browser shape cannot use them through the proxy even
    // signed in. Cross-site and same-site deep links refuse
    // at the parser; typed/bookmarked navigation
    // (Sec-Fetch-Site: none) and same-origin links pass to
    // the guard.
    let deadline = Instant::now() + Duration::from_secs(5);
    let parse = |wire: &str, browser_auth: bool| {
        read_request_ui(
            &mut wire.as_bytes(),
            deadline,
            loopback(),
            browser_auth,
            &[],
        )
    };
    let browser = |method: &str, path: &str| {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        )
    };
    for (method, path) in [
        ("GET", "/scope"),
        ("GET", "/api/scope"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/scope/apply"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("POST", "/api/item/retry"),
    ] {
        let wire = browser(method, path);
        for browser_auth in [true, false] {
            assert!(
                parse(&wire, browser_auth).is_err(),
                "{method} {path} under a public Host parsed (browser_auth={browser_auth})"
            );
        }
    }
    for path in ["/api/priority", "/api/decide", "/api/review-decide"] {
        let wire = browser("POST", path);
        assert!(
            parse(&wire, true).is_ok(),
            "POST {path} same-origin under a public Host refused with browser auth"
        );
    }
    // Deep links through the loopback proxy: a link followed
    // from another site names that site and refuses, with or
    // without browser auth; navigation and same-origin pass.
    for path in ["/", "/item?kind=updater&package=curl", "/api/queue"] {
        for headers in [
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site",
            "Origin: https://evil.example",
        ] {
            let wire =
                format!("GET {path} HTTP/1.1\r\nHost: dashboard.example\r\n{headers}\r\n\r\n");
            for browser_auth in [true, false] {
                assert!(
                    parse(&wire, browser_auth).is_err(),
                    "GET {path} with {headers:?} parsed via loopback proxy (browser_auth={browser_auth})"
                );
            }
        }
        for headers in [
            "Sec-Fetch-Site: none",
            "Origin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https",
        ] {
            let wire =
                format!("GET {path} HTTP/1.1\r\nHost: dashboard.example\r\n{headers}\r\n\r\n");
            assert!(
                parse(&wire, true).is_ok(),
                "GET {path} with {headers:?} refused via loopback proxy"
            );
        }
    }
    // The headerless non-browser shape is unchanged: scope
    // still requires a local Host, while worker control and
    // update-check parse and face the UI edge (loopback peer,
    // sign-in, session CSRF) instead. No mutation check is
    // relaxed for the browser shape above.
    for path in ["/api/scope/preview", "/api/scope/apply"] {
        let wire = format!(
            "POST {path} HTTP/1.1\r\nHost: dashboard.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert!(
            parse(&wire, true).is_err(),
            "POST {path} headerless public Host parsed"
        );
    }
    for path in ["/api/update-check", "/api/item/cancel", "/api/item/retry"] {
        let wire = format!(
            "POST {path} HTTP/1.1\r\nHost: dashboard.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert!(
            parse(&wire, true).is_ok(),
            "POST {path} headerless public Host refused"
        );
    }
}

#[test]
fn parser_browser_auth_loopback_only_refusal_naming() {
    // Under browser password auth the Authorization header
    // is the legitimate Basic sign-in, so a deferred
    // loopback-only refusal must not name it as a credential
    // to remove: a loopback peer keeps the original refusal
    // (the public-Host/origin/protocol cause), and a
    // non-loopback peer gets the topology message. The
    // credential arm is only the daemon parse and the
    // no-password UI, unchanged.
    let deadline = Instant::now() + Duration::from_secs(5);
    let authorization = basic_header("operator", password());
    let routes = [
        ("GET", "/scope"),
        ("GET", "/api/scope"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/scope/apply"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("POST", "/api/item/retry"),
    ];
    for (method, path) in routes {
        let wire = format!(
            "{method} {path} HTTP/1.1\r\nHost: dashboard.example\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\nAuthorization: {authorization}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        // Browser auth, loopback peer (the public-Host proxy
        // shape): refused, but never with the credential
        // message.
        let result = read_request_ui(&mut wire.as_bytes(), deadline, loopback(), true, &[]);
        match result {
            Err(freshcrab::api::ParseError::Forbidden(_, message, _)) => assert!(
                message.contains("requires a loopback connection")
                    && !message.contains("does not accept a browser credential"),
                "{method} {path} browser-auth loopback proxy refusal must name topology: {message}"
            ),
            Err(other) => panic!("{method} {path} loopback proxy refusal was {other:?}"),
            Ok(_) => panic!("{method} {path} under a public Host parsed with browser auth"),
        }
        // Browser auth, remote peer: the topology message
        // names the cause, not the sign-in credential.
        let result = read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]);
        assert!(
            matches!(
                result,
                Err(freshcrab::api::ParseError::Forbidden(_, message, _))
                    if message.contains("requires a loopback connection")
                        && !message.contains("does not accept a browser credential")
            ),
            "{method} {path} browser-auth remote refusal must name the topology: {result:?}"
        );
        // No browser auth (daemon parse / no-password UI):
        // the credential naming is unchanged, loopback or
        // remote.
        for peer in [loopback(), remote()] {
            let result = read_request_ui(&mut wire.as_bytes(), deadline, peer, false, &[]);
            assert!(
                matches!(
                    result,
                    Err(freshcrab::api::ParseError::Forbidden(_, message, _))
                        if message.contains("does not accept a browser credential")
                ),
                "{method} {path} without browser auth must name the credential: {result:?}"
            );
        }
    }
}

#[test]
fn no_password_scope_page_credential_is_named() {
    // With no UI password a presented credential fails
    // closed, and every loopback-only route names that —
    // the `/scope` page included, not only `/api/scope`
    // and the loopback-only mutations.
    let mut server = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap());
    for (method, path) in [
        ("GET", "/scope"),
        ("GET", "/api/scope"),
        ("POST", "/api/scope/preview"),
        ("POST", "/api/scope/apply"),
        ("POST", "/api/update-check"),
        ("POST", "/api/item/cancel"),
        ("POST", "/api/item/retry"),
    ] {
        for peer in [loopback(), remote()] {
            let mut req = request(method, path);
            req.authorization = Some("Bearer presented".to_string());
            let response = server.handle(&req, peer);
            assert_eq!(response.status, 403, "{method} {path}");
            assert!(
                body(&response).contains("does not accept a browser credential"),
                "{method} {path} credential refusal must name the credential: {}",
                body(&response)
            );
        }
    }
    // A non-loopback-only route keeps the bare forbidden.
    let mut req = request("GET", "/");
    req.authorization = Some("Bearer presented".to_string());
    let response = server.handle(&req, loopback());
    assert_eq!(response.status, 403);
    assert!(!body(&response).contains("does not accept a browser credential"));
}

fn run_hash_password(stdin: &[u8]) -> std::process::Output {
    use std::io::Write as _;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_freshcrab-ui"))
        .arg("--hash-password")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn hash_password_reads_stdin_and_prints_a_usable_hash() {
    // One trailing newline (LF or CRLF) is stripped; no
    // trailing newline works too. The printed hash is a
    // single PHC line the default username accepts, and the
    // password itself never prints.
    for stdin in [
        password().as_bytes().to_vec(),
        format!("{}\n", password()).into_bytes(),
        format!("{}\r\n", password()).into_bytes(),
    ] {
        let output = run_hash_password(&stdin);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains(password()), "{stdout}");
        let hash = stdout.trim();
        assert_eq!(stdout, format!("{hash}\n"));
        assert!(hash.starts_with("$argon2id$"), "{hash}");
        assert!(UiAuth::new(DEFAULT_USER, hash).is_ok());
    }
    // The character minimum applies to stdin too: eleven
    // multibyte characters refuse, twelve hash.
    let output = run_hash_password(format!("{}\n", "\u{1f511}".repeat(11)).as_bytes());
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("at least 12 characters"),
        "{output:?}"
    );
    let output = run_hash_password(format!("{}\n", "\u{1f511}".repeat(12)).as_bytes());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    // Only one trailing newline is stripped: a second one,
    // an interior newline, or a bare CR is a control
    // character in the password and refuses.
    for stdin in [
        format!("{}\n\n", password()),
        "correct horse\nbattery staple\n".to_string(),
        format!("{}\r", password()),
        String::new(),
        "short\n".to_string(),
    ] {
        let output = run_hash_password(stdin.as_bytes());
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    // The stdin read is bounded at 64 KiB before the newline
    // strip: 65535 bytes plus the newline hash, 65536 plus
    // the newline refuse as too long.
    let mut stdin = vec![b'a'; 64 * 1024 - 1];
    stdin.push(b'\n');
    let output = run_hash_password(&stdin);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let mut stdin = vec![b'a'; 64 * 1024];
    stdin.push(b'\n');
    let output = run_hash_password(&stdin);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("too long"),
        "{output:?}"
    );
}

#[test]
fn malformed_login_post_renders_fresh_form_not_bare_bad_request() {
    let mut server = auth_server();
    // A login POST whose form cannot be parsed (no
    // form content type, as a scheme/origin-mismatched
    // browser retry produces at the parse layer) answers
    // the sign-in form with guidance and a fresh CSRF
    // cookie, never a bare "bad request" dead end.
    let response = server.handle(&request("POST", "/login"), remote());
    assert_eq!(response.status, 400);
    let html = body(&response);
    assert!(html.contains("Sign in"), "{html}");
    assert!(html.contains("could not be read"), "{html}");
    assert!(
        set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with("freshcrab_login_csrf=")),
        "{:?}",
        response.headers
    );
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "malformed login minted a session"
    );
}

#[test]
fn parse_refused_login_target_renders_fresh_form() {
    let mut server = auth_server();
    let response = server
        .login_bad_request(Some("/login?next=%2F"), remote())
        .expect("login target gets the fresh form");
    assert_eq!(response.status, 400);
    assert!(body(&response).contains("could not be read"));
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    assert_eq!(header(&response, "referrer-policy"), Some("no-referrer"));
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "parse-refused login minted a session"
    );
    assert!(
        set_cookies(&response).iter().any(|cookie| {
            cookie.starts_with("freshcrab_login_csrf=") && !cookie.contains("Secure")
        }),
        "{:?}",
        response.headers
    );
    assert!(
        server
            .login_bad_request(Some("/login/basic"), remote())
            .is_some()
    );
    assert!(
        server
            .login_bad_request(Some("/api/state"), remote())
            .is_none()
    );
    assert!(server.login_bad_request(None, remote()).is_none());
}

#[test]
fn stale_login_csrf_recovers_with_fresh_form_then_signs_in() {
    // Form issued before a restart: token and cookie agree
    // with each other but not with this process's secret.
    let mut before = auth_server();
    let (stale_csrf, stale_cookie) = login_form(&mut before, remote());
    let mut server = auth_server();
    let mut post = request("POST", "/login");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(stale_cookie);
    post.body = format!(
        "username=operator&password={}&csrf_token={stale_csrf}&next=%2F",
        password().replace(' ', "+")
    )
    .into_bytes();
    let response = server.handle(&post, remote());
    assert_eq!(response.status, 403, "{}", body(&response));
    let html = body(&response);
    assert!(html.contains("expired or is invalid"), "{html}");
    assert!(html.contains("Sign in"), "{html}");
    // The re-rendered form carries a fresh token+cookie
    // pair that signs in without another page load.
    let csrf = html
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("fresh form carries a CSRF token")
        .to_string();
    assert_ne!(csrf, stale_csrf);
    let cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_login_csrf="))
        .expect("fresh form sets the CSRF cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut retry = request("POST", "/login");
    retry.content_type = Some("application/x-www-form-urlencoded".to_string());
    retry.cookie = Some(cookie);
    retry.body = format!(
        "username=operator&password={}&csrf_token={csrf}&next=%2F",
        password().replace(' ', "+")
    )
    .into_bytes();
    let response = server.handle(&retry, remote());
    assert_eq!(response.status, 303, "{}", body(&response));
    assert!(
        set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with("freshcrab_session=")),
        "retry minted no session"
    );
}

#[test]
fn stale_logout_csrf_redirects_home_for_fresh_form() {
    let mut server = auth_server();
    let session = mint_session(&mut server, remote());
    let mut post = request("POST", "/logout");
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(session);
    post.body = b"csrf_token=stale".to_vec();
    let response = server.handle(&post, remote());
    // Not a bare forbidden dead end: back to the dashboard,
    // whose fresh page carries the current CSRF token.
    assert_eq!(response.status, 303, "{}", body(&response));
    assert_eq!(header(&response, "location"), Some("/"));
}

#[test]
fn loopback_peer_is_passwordless_but_remote_still_signs_in() {
    let mut server = auth_server();
    // Loopback: no sign-in redirect, guard passes to the
    // dead daemon (503), and /login bounces to the dashboard.
    assert_eq!(
        server
            .handle(&trusted(request("GET", "/")), loopback())
            .status,
        503
    );
    let login = server.handle(&trusted(request("GET", "/login")), loopback());
    assert_eq!(login.status, 303);
    assert_eq!(header(&login, "location"), Some("/"));
    // Remote and unknown peers still sign in.
    for peer in [remote(), None] {
        assert_eq!(server.handle(&request("GET", "/"), peer).status, 303);
    }
}

#[test]
fn parser_accepts_origin_null_login_post() {
    // Webview/sandboxed browsers send Origin: null on the
    // form POST; the login CSRF double-submit in the handler
    // is the proof, so the parser must not refuse it.
    let wire = "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: null\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n";
    let deadline = Instant::now() + Duration::from_secs(60);
    assert!(read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_ok());
}

#[test]
fn parser_loopback_attestation_matrix() {
    let deadline = Instant::now() + Duration::from_secs(60);
    let parse = |wire: &str, peer: Option<SocketAddr>, peers: &[std::net::IpAddr]| {
        read_request_ui(&mut wire.as_bytes(), deadline, peer, true, peers)
    };
    let get = "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
    assert!(parse(get, loopback(), &[]).unwrap().loopback_trusted);
    let bridge: std::net::IpAddr = "10.89.0.5".parse().unwrap();
    assert!(
        parse(get, peer("10.89.0.5"), &[bridge])
            .unwrap()
            .loopback_trusted
    );
    assert!(!parse(get, peer("10.89.0.5"), &[]).unwrap().loopback_trusted);
    assert!(
        !parse(get, peer("10.89.0.6"), &[bridge])
            .unwrap()
            .loopback_trusted
    );
    for name in freshcrab::api::FORWARDED_IDENTITY_HEADERS {
        let header = format!("{name}: 127.0.0.1");
        let wire = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n{header}\r\n\r\n");
        assert!(
            !parse(&wire, loopback(), &[]).unwrap().loopback_trusted,
            "{header}"
        );
    }
    let evil = "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
    assert!(!parse(evil, loopback(), &[]).unwrap().loopback_trusted);
    let cross = "POST /api/decide HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n";
    assert!(parse(cross, loopback(), &[]).is_err());
    let null_csrf = "POST /api/decide HTTP/1.1\r\nHost: example.com\r\nOrigin: null\r\nX-CSRF-Token: abc\r\nContent-Length: 0\r\n\r\n";
    assert!(parse(null_csrf, remote(), &[]).is_ok());
    let null_bare = "POST /api/decide HTTP/1.1\r\nHost: example.com\r\nOrigin: null\r\nContent-Length: 0\r\n\r\n";
    assert!(parse(null_bare, remote(), &[]).is_err());
    let null_basic = "POST /login/basic HTTP/1.1\r\nHost: example.com\r\nOrigin: null\r\nContent-Length: 0\r\n\r\n";
    assert!(parse(null_basic, remote(), &[]).is_err());
    // Session mutation carrying ambient cached Basic plus
    // the CSRF proof: the parser admits it, the handler's
    // session CSRF check decides.
    let ambient = format!(
        "POST /api/decide HTTP/1.1\r\nHost: example.com\r\nOrigin: null\r\nAuthorization: {}\r\nCookie: freshcrab_session=abc\r\nX-CSRF-Token: abc\r\nContent-Length: 0\r\n\r\n",
        basic_header("operator", password())
    );
    assert!(parse(&ambient, remote(), &[]).is_ok());
    // Origin-null read of the item log is a read route.
    let log_read = "GET /api/item/log HTTP/1.1\r\nHost: example.com\r\nOrigin: null\r\nAuthorization: Basic eA==\r\n\r\n";
    assert!(parse(log_read, remote(), &[]).is_ok());
}

#[test]
fn loopback_mutations_require_csrf_and_scope_opens() {
    let mut server = auth_server().with_loopback_peers(vec!["10.89.0.5".parse().unwrap()]);
    let page = server.handle(&trusted(request("GET", "/")), peer("10.89.0.5"));
    assert_eq!(page.status, 503);
    let csrf = body(&page)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("loopback page carries CSRF meta")
        .to_string();
    let cookie = set_cookies(&page)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_loopback_csrf="))
        .expect("loopback page sets CSRF cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(!body(&page).contains("Log out"));
    for path in [
        "/api/priority",
        "/api/decide",
        "/api/scope/preview",
        "/api/update-check",
        "/api/item/cancel",
    ] {
        let mut bare = trusted(request("POST", path));
        bare.content_type = Some("application/json".to_string());
        bare.body = b"{}".to_vec();
        assert_eq!(
            server.handle(&bare, peer("10.89.0.5")).status,
            403,
            "{path} without CSRF"
        );
        let mut forged = bare.clone();
        forged.csrf_token = Some("forged".to_string());
        forged.cookie = Some(cookie.clone());
        assert_eq!(
            server.handle(&forged, peer("10.89.0.5")).status,
            403,
            "{path} forged CSRF"
        );
        let mut ok = bare.clone();
        ok.csrf_token = Some(csrf.clone());
        ok.cookie = Some(cookie.clone());
        assert_eq!(
            server.handle(&ok, peer("10.89.0.5")).status,
            503,
            "{path} with CSRF"
        );
    }
    let scope = server.handle(&trusted(request("GET", "/api/scope")), peer("10.89.0.5"));
    assert_eq!(scope.status, 503);
    let (session, _csrf) = login(&mut server, remote());
    let mut page = request("GET", "/scope");
    page.cookie = Some(session);
    let response = server.handle(&page, remote());
    assert_eq!(response.status, 403);
    assert!(
        body(&response).contains("loopback only"),
        "{}",
        body(&response)
    );
}

#[test]
fn loopback_ignores_ambient_basic_and_forwarded_proto() {
    let mut server = auth_server();
    let mut req = trusted(request("GET", "/"));
    req.authorization = Some(basic_header("operator", &format!("{}-wrong", password())));
    assert_eq!(server.handle(&req, loopback()).status, 503);
    let mut proxied = trusted(request("GET", "/"));
    proxied.forwarded_proto = Some("https".to_string());
    assert_eq!(server.handle(&proxied, loopback()).status, 303);
}

#[test]
fn head_and_hardening_headers() {
    let mut server = auth_server();
    let response = server.handle(&trusted(request("HEAD", "/")), loopback());
    assert_eq!(response.status, 503);
    assert_eq!(header(&response, "x-content-type-options"), Some("nosniff"));
    let response = server.handle(&request("PUT", "/login"), remote());
    assert_eq!(response.status, 405);
    assert_eq!(header(&response, "allow"), Some("GET, HEAD, POST"));
    assert!(body(&response).contains("GET or POST"));
}

#[test]
fn remote_login_submit_matrix() {
    // Non-loopback peer through a TLS reverse proxy shape:
    // forwarded proto voids any loopback attestation, the
    // password is required, and the full submit flow works.
    let mut server = auth_server();
    let deadline = Instant::now() + Duration::from_secs(60);
    let parse = |wire: &str| {
        read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[])
            .expect("remote wire parses")
    };
    let form =
        parse("GET /login HTTP/1.1\r\nHost: dashboard.example\r\nX-Forwarded-Proto: https\r\n\r\n");
    assert!(!form.loopback_trusted);
    let response = server.handle(&form, remote());
    assert_eq!(response.status, 200);
    assert!(!body(&response).contains("not encrypted"));
    let csrf = body(&response)
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("remote login form carries CSRF")
        .to_string();
    let cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_login_csrf="))
        .expect("remote login form sets CSRF cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let submit = |origin: &str, password: &str, csrf: &str, cookie: &str| {
        let body = format!(
            "username=operator&password={}&csrf_token={}&next=%2F",
            freshcrab::api::encode_query_value(password),
            freshcrab::api::encode_query_value(csrf)
        );
        parse(&format!(
            "POST /login HTTP/1.1\r\nHost: dashboard.example\r\nX-Forwarded-Proto: https\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    };
    // Wrong password: generic refusal, no session.
    let response = server.handle(
        &submit(
            "https://dashboard.example",
            &format!("{}-wrong", password()),
            &csrf,
            &cookie,
        ),
        remote(),
    );
    assert_eq!(response.status, 401);
    // Correct password, same-origin https: session minted,
    // Secure cookie under the forwarded-https shape.
    let (csrf, cookie) = login_form(&mut server, remote());
    let response = server.handle(
        &submit("https://dashboard.example", password(), &csrf, &cookie),
        remote(),
    );
    assert_eq!(response.status, 303, "{}", body(&response));
    let session_cookie = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("remote login sets session")
        .to_string();
    assert!(session_cookie.contains("Secure"), "{session_cookie}");
    let session = session_cookie.split(';').next().unwrap().to_string();
    // Session reads the dashboard; scope stays refused.
    let mut page = request("GET", "/");
    page.cookie = Some(session.clone());
    page.forwarded_proto = Some("https".to_string());
    assert_eq!(server.handle(&page, remote()).status, 503);
    let mut scope = request("GET", "/api/scope");
    scope.cookie = Some(session);
    scope.forwarded_proto = Some("https".to_string());
    assert_eq!(server.handle(&scope, remote()).status, 403);
    // Origin: null remote submit (in-app webview) also works.
    let (csrf, cookie) = login_form(&mut server, remote());
    let response = server.handle(&submit("null", password(), &csrf, &cookie), remote());
    assert_eq!(response.status, 303, "{}", body(&response));
    // Cross-origin remote submit refuses at the parser.
    let body = "username=operator&password=x&csrf_token=y";
    let wire = format!(
        "POST /login HTTP/1.1\r\nHost: dashboard.example\r\nX-Forwarded-Proto: https\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(read_request_ui(&mut wire.as_bytes(), deadline, remote(), true, &[]).is_err());
}

#[test]
fn loopback_csrf_token_reused_across_pages_and_scope_page_opens() {
    let mut server = auth_server();
    let page = server.handle(&trusted(request("GET", "/")), loopback());
    let csrf = body(&page)
        .split("<meta name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("loopback page carries CSRF meta")
        .to_string();
    let cookie = set_cookies(&page)
        .into_iter()
        .find(|cookie| cookie.starts_with("freshcrab_loopback_csrf="))
        .expect("loopback page sets CSRF cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    // Second tab presenting the cookie gets the same token.
    let mut second = trusted(request("GET", "/"));
    second.cookie = Some(cookie);
    let page = server.handle(&second, loopback());
    assert!(
        body(&page).contains(&format!("<meta name=\"csrf-token\" content=\"{csrf}\">")),
        "second page must reuse the presented token"
    );
    // Scope page opens for the loopback caller.
    let scope = server.handle(&trusted(request("GET", "/scope")), loopback());
    assert_eq!(scope.status, 503);
}

#[test]
fn method_not_allowed_carries_one_allow_header() {
    // The 405 constructor owns Allow; callers adding their
    // own beside it rendered the header twice (and, on the
    // proxy scope arm, with a body naming the wrong method).
    let mut server = auth_server();
    let (session, _csrf) = login(&mut server, remote());
    for (method, path, allow) in [
        ("DELETE", "/login", "GET, HEAD, POST"),
        ("GET", "/logout", "POST"),
        ("POST", "/", "GET, HEAD"),
        // The /scope page guards name the topology rule for
        // reads; a wrong method hears 405 with Allow first,
        // signed in from a remote peer included.
        ("POST", "/scope", "GET, HEAD"),
    ] {
        let mut req = request(method, path);
        req.cookie = Some(session.clone());
        let response = server.handle(&req, remote());
        assert_eq!(response.status, 405, "{method} {path}: {}", body(&response));
        let allows: Vec<&str> = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("allow"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(allows, [allow], "{method} {path}");
    }
    // HEAD normalizes to GET, so the scope guard still
    // names the topology rule for a remote session.
    let mut req = request("HEAD", "/scope");
    req.cookie = Some(session);
    assert_eq!(server.handle(&req, remote()).status, 403);
    // The token-config guard is a read guard too: an
    // attested bridge caller with no daemon token hears
    // 405 for a wrong method and the config refusal for
    // the read itself.
    let hash = hash_password(password().as_bytes()).unwrap();
    let mut bridge = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap())
        .with_auth(Some(UiAuth::new("operator", &hash).unwrap()), None)
        .with_loopback_peers(vec!["10.89.0.5".parse().unwrap()]);
    let peer: Option<SocketAddr> = Some("10.89.0.5:12345".parse().unwrap());
    let response = bridge.handle(&trusted(request("POST", "/scope")), peer);
    assert_eq!(response.status, 405, "{}", body(&response));
    assert_eq!(header(&response, "allow"), Some("GET, HEAD"));
    let response = bridge.handle(&trusted(request("GET", "/scope")), peer);
    assert_eq!(response.status, 403, "{}", body(&response));
    assert!(
        body(&response).contains("server token mismatch"),
        "{}",
        body(&response)
    );
}

#[test]
fn basic_logout_with_null_origin_clears_nothing() {
    // Origin: null reaches logout only on a CSRF proof. A
    // Basic logout carries none, so a sandboxed cross-site
    // form riding cached Basic cannot end the session; the
    // same Basic logout without the null origin still works.
    let mut server = auth_server();
    let (session, _csrf) = login(&mut server, remote());
    let basic = basic_header("operator", password());
    let mut req = request("POST", "/logout");
    req.origin_null = true;
    req.authorization = Some(basic.clone());
    let response = server.handle(&req, remote());
    assert_eq!(response.status, 303);
    assert_eq!(header(&response, "location"), Some("/"));
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with("freshcrab_session=")),
        "null-origin Basic logout cleared the cookie"
    );
    // The session is still live.
    let mut page = request("GET", "/");
    page.cookie = Some(session);
    assert_eq!(server.handle(&page, remote()).status, 503);
    // Without the null origin the Basic logout ends it.
    let mut req = request("POST", "/logout");
    req.authorization = Some(basic);
    let response = server.handle(&req, remote());
    assert_eq!(header(&response, "location"), Some("/login"));
}

/// Dump the pre-auth and daemon-unreachable pages as
/// rendered HTML for the static accessibility and
/// standards gate (`scripts/ui-a11y.sh`), through the
/// same login harness the auth tests drive: the sign-in
/// form, the Basic prompt page, and the 503 an
/// authenticated request reaches while the daemon is
/// dead. The script asserts the exact file set across
/// both dump suites. Ignored in the normal suite: it
/// writes files and needs `FRESHCRAB_A11Y_DUMP_DIR`
/// naming the output directory.
#[test]
#[ignore = "writes rendered pages to FRESHCRAB_A11Y_DUMP_DIR for scripts/ui-a11y.sh"]
fn a11y_dump_auth_pages() {
    let dir = std::env::var("FRESHCRAB_A11Y_DUMP_DIR")
        .expect("FRESHCRAB_A11Y_DUMP_DIR names the dump directory");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let mut server = auth_server();
    let pages: &[(&str, &str, u16, &[&str])] = &[
        (
            "sign-in",
            "/login",
            200,
            &["Sign in", "name=\"username\"", "name=\"password\""],
        ),
        (
            "sign-in-basic",
            "/login/basic",
            200,
            &["Sign in with the browser Basic prompt"],
        ),
    ];
    for (name, path, status, markers) in pages {
        let response = server.handle(&request("GET", path), remote());
        assert_eq!(response.status, *status, "{path}: {}", body(&response));
        let html = body(&response);
        for marker in *markers {
            assert!(html.contains(marker), "{name} missing {marker:?}: {html}");
        }
        std::fs::write(dir.join(format!("{name}.html")), html).unwrap();
    }
    // Authenticated, the dead daemon answers the
    // unreachable page instead of dashboard state.
    let (session, _csrf) = login(&mut server, remote());
    let mut page = request("GET", "/");
    page.cookie = Some(session);
    let response = server.handle(&page, remote());
    assert_eq!(response.status, 503, "{}", body(&response));
    let html = body(&response);
    assert!(html.contains("Daemon unreachable"), "{html}");
    std::fs::write(dir.join("daemon-unreachable.html"), html).unwrap();
}
