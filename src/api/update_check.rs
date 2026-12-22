use super::*;
use crate::api_dto::{UpdateCheckRequest, UpdateCheckResponse};
use crate::queue::checks::{self, Admission};

pub(super) const PATH: &str = "/api/update-check";

fn reply(status: u16, reason: &'static str, id: Option<u64>, message: &str) -> Response {
    Response {
        status,
        reason,
        ..Response::json(&UpdateCheckResponse {
            id,
            status: message.to_string(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    handle_with(
        request,
        queue,
        published,
        config,
        config_error,
        dry_run_override,
        remote,
        mutation_token,
        checks::current_instance,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_with(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    resolve: impl FnOnce() -> Option<String>,
) -> Response {
    let response = post(
        request,
        queue,
        published,
        config,
        config_error,
        dry_run_override,
        remote,
        mutation_token,
        resolve,
    );
    crate::api::audit_log_outcome(
        format!(
            "freshcrab-api: update check from {remote:?}: {}",
            response.status
        ),
        response.status,
    );
    response
}

#[allow(clippy::too_many_arguments)]
fn post(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    resolve: impl FnOnce() -> Option<String>,
) -> Response {
    // Loopback-only: a loopback peer with no credential, or
    // the UI attesting its validated loopback caller with
    // the server-side token plus the protocol header.
    if let Some(refusal) = loopback_only_attestation_refusal(
        crate::api::attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
        request.update_check_v1,
        UPDATE_CHECK_PROTOCOL_MESSAGE,
        request.method == "POST",
    ) {
        return refusal;
    }
    if request.method != "POST" {
        return Response::method_not_allowed_post(true);
    }
    // A legacy UI proxy forwards from a loopback peer but
    // cannot send the protocol header: name the upgrade,
    // not the topology rule the operator already satisfies.
    if !request.update_check_v1 {
        return Response::forbidden_message(true, UPDATE_CHECK_PROTOCOL_MESSAGE);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        return Response::unsupported_media_type(true);
    }
    let Some(body) = parse_mutation_body::<UpdateCheckRequest>(&request.body) else {
        return Response::bad_request(true);
    };
    if !request.query.is_empty() || !checks::valid(&body.package) {
        return Response::bad_request(true);
    }
    let mut locked = match lock_queue_or_503(queue, "update check") {
        Ok(q) => q,
        Err(response) => return response,
    };
    // The config is the per-request reload the router already
    // clamped to the mode boundary; a failed reload refuses
    // here instead of acting on the last good config.
    if config_error.is_some() {
        return Response::service_unavailable(true, "Cannot verify the current configuration");
    }
    if locked.check_instance.as_ref() != Some(&body.instance)
        || resolve().as_ref() != Some(&body.instance)
        || body.target != "factory"
        || !checks::supported(config)
    {
        return reply(409, "Conflict", None, "Blocked: refresh the Factory target");
    }
    if config.kill_switch
        || config.report_only
        || effective_dry_run(dry_run_override, config.dry_run)
    {
        return reply(
            409,
            "Conflict",
            None,
            "Blocked: paused, report-only or dry-run mode",
        );
    }
    if !config.watched(&body.package) {
        return reply(
            409,
            "Conflict",
            None,
            "Blocked: package outside the configured scope",
        );
    }
    let package = sanitize_for_log(&body.package);
    let instance = sanitize_for_log(&body.instance);
    // The admission outcome rides the outer peer/status
    // line as deferred detail: one combined single-line
    // entry, never a pretty-printed body and never a
    // detail line suppressing the summary.
    let (response, outcome) = match locked.request_check(&body.instance, body.package, now_unix()) {
        Ok(Admission::Queued(id)) => {
            refresh_published_snapshot(published, &locked);
            if let Some(wake) = &locked.check_wake {
                let _ = wake.try_send(());
            }
            (
                reply(202, "Accepted", Some(id), "queued"),
                format!("instance={instance} package={package} outcome=queued id=Some({id})"),
            )
        }
        Ok(Admission::Pending(id)) => (
            reply(200, "OK", Some(id), "already pending"),
            format!("instance={instance} package={package} outcome=already pending id=Some({id})"),
        ),
        Ok(Admission::Limited(id)) => (
            reply(
                429,
                "Too Many Requests",
                id,
                "Blocked: retry in five minutes",
            ),
            format!("instance={instance} package={package} outcome=limited id={id:?}"),
        ),
        Ok(Admission::Changed) => (
            reply(409, "Conflict", None, "Queue changed: retry the check"),
            format!("instance={instance} package={package} outcome=changed"),
        ),
        Err(e) => (
            Response::service_unavailable(true, "Could not save the check"),
            format!(
                "instance={instance} package={package} outcome=save failed: {}",
                sanitize_for_log(&e.to_string())
            ),
        ),
    };
    crate::api::audit_detail(outcome);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    const INSTANCE: &str = "obs/https/api.opensuse.org";
    const BODY: &str =
        r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo"}"#;

    #[test]
    fn update_check_outcomes_audit_once_with_peer_and_status() {
        let output = crate::test_support::run_child_test(
            "api::update_check::tests::update_check_audit_child",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let audit: Vec<_> = stderr
            .lines()
            .filter(|line| line.starts_with("freshcrab-api: update check"))
            .collect();
        // Queued, pending, save failure and blocked: one
        // single-line entry each, peer and status included,
        // operation detail on the same line, no pretty JSON.
        assert_eq!(audit.len(), 4, "{stderr}");
        for (line, status, detail) in [
            (audit[0], ": 202;", "outcome=queued"),
            (audit[1], ": 200;", "outcome=already pending"),
            (audit[2], ": 503;", "outcome=save failed"),
            (audit[3], ": 409", ""),
        ] {
            assert!(
                line.contains("from Some(127.0.0.1:1234)") && line.contains(status),
                "{line}"
            );
            assert!(line.contains(detail), "{line}");
        }
        assert!(audit[0].contains("package=foo") && audit[0].contains("id=Some("));
        assert!(!stderr.contains("\"status\": \"queued\""), "{stderr}");
        assert_eq!(stderr.matches("save failed").count(), 1, "{stderr}");
    }

    #[test]
    fn update_check_audit_child() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: false\nreport_only: false\n").unwrap();
        let loaded = load_config(config.to_str().unwrap()).unwrap();
        let request = HttpRequest {
            update_check_v1: true,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let send = |queue: &Mutex<Queue>| {
            crate::api::audit_request_reset();
            let response = handle_with(
                &request,
                queue,
                &published,
                &loaded,
                None,
                None,
                Some("127.0.0.1:1234".parse().unwrap()),
                None,
                || Some(INSTANCE.into()),
            );
            crate::api::audit_request_end();
            response.status
        };
        assert_eq!(send(&queue), 202);
        assert_eq!(send(&queue), 200);
        // Save failure: the queue store path is a directory.
        let bad = dir.path().join("bad.json");
        let queue = Mutex::new(Queue::open(bad.to_str().unwrap()).unwrap());
        std::fs::create_dir(&bad).unwrap();
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        assert_eq!(send(&queue), 503);
        // Blocked: instance no longer resolves.
        crate::api::audit_request_reset();
        let response = handle_with(
            &request,
            &queue,
            &published,
            &loaded,
            None,
            None,
            Some("127.0.0.1:1234".parse().unwrap()),
            None,
            || Some("obs/https/other.example".into()),
        );
        crate::api::audit_request_end();
        assert_eq!(response.status, 409);
    }

    #[test]
    fn parser_does_not_audit_ambiguous_update_checks() {
        let output = crate::test_support::run_child_test(
            "api::update_check::tests::update_check_rejects_foreign_or_ambiguous_origins",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.matches("refused cross-origin update check").count(),
            0,
            "{stderr}"
        );
        assert!(!stderr.contains("other.example"));
    }

    #[test]
    fn update_check_rejects_foreign_or_ambiguous_origins() {
        for (header, allowed) in [
            ("Origin: http://localhost:8080", true),
            ("Origin: http://localhost:8081", false),
            ("Origin: null", false),
            ("Host: localhost:8080", false),
            (
                "Origin: http://localhost:8080\r\nOrigin: https://other.example",
                false,
            ),
            ("Sec-Fetch-Site: cross-site", false),
            (
                "Sec-Fetch-Site: same-origin\r\nsec-fetch-site: same-origin",
                false,
            ),
        ] {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8080\r\nFreshcrab-Update-Check: v1\r\n{header}\r\n\r\n"
            );
            assert_eq!(parse_request(wire.as_bytes()).is_ok(), allowed);
        }
    }

    #[test]
    fn update_check_authorizes_reloads_and_only_acknowledges_durable_intent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let queue = Mutex::new(Queue::open(path).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let (wake, requests) = std::sync::mpsc::sync_channel(2);
        queue.lock().unwrap().check_wake = Some(wake);
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        let live = "dry_run: false\nreport_only: false\n";
        std::fs::write(&config, live).unwrap();
        let resolved = std::cell::Cell::new(INSTANCE);
        // The router reloads the config per request and clamps
        // it to the shared mode boundary; the closure does the
        // same so the test exercises the boundary, not a fresh
        // load.
        let current = std::cell::RefCell::new(load_config(config.to_str().unwrap()).unwrap());
        let boundary = crate::config::SharedModeBoundary::new(&current.borrow(), None, None);
        let send_with_token = |body: &str, peer: &str, headers: &str, token: Option<&str>| {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8081\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{headers}\r\n{body}",
                body.len()
            );
            let request = match read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                Some(peer.parse().unwrap()),
            ) {
                Ok(request) => request,
                Err(ParseError::Forbidden(_, message, _)) => {
                    return Response::forbidden_message(true, message);
                }
                Err(e) => panic!("unexpected parse error: {e:?}"),
            };
            let config_error = match load_config(config.to_str().unwrap()) {
                Ok(mut reloaded) => {
                    boundary.clamp_reload(&mut reloaded);
                    *current.borrow_mut() = reloaded;
                    None
                }
                Err(e) => Some(e.to_string()),
            };
            post(
                &request,
                &queue,
                &published,
                &current.borrow(),
                config_error.as_deref(),
                None,
                Some(peer.parse().unwrap()),
                token,
                || Some(resolved.get().into()),
            )
        };
        let send_with =
            |body: &str, peer: &str, headers: &str| send_with_token(body, peer, headers, None);
        let local = "127.0.0.1:1234";
        let named = [
            "protocol header",
            "protocol header",
            "protocol header",
            "protocol header",
            "cross-origin",
            "server token mismatch",
        ];
        for (headers, named) in [
            "",
            "Freshcrab-Worker-Control: 1\r\n",
            "Freshcrab-Update-Check: v2\r\n",
            "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\n",
            "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\n",
            "Freshcrab-Update-Check: v1\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n",
        ]
        .into_iter()
        .zip(named)
        {
            let response = send_with(BODY, local, headers);
            assert_eq!(response.status, 403, "{headers:?}");
            assert!(
                response.body.contains(named),
                "{headers:?} 403 must name {named:?}, got {}",
                response.body
            );
        }
        let send = |body: &str, peer: &str| send_with(body, peer, "Freshcrab-Update-Check: v1\r\n");
        resolved.set("obs/https/other.example");
        assert_eq!(send(BODY, local).status, 409);
        assert!(!std::path::Path::new(path).exists());
        resolved.set(INSTANCE);
        let remote = send(BODY, "192.0.2.1:1234");
        assert_eq!(remote.status, 403);
        assert!(
            remote
                .body
                .contains("host-loopback published container port"),
            "remote 403 must name the loopback rule, got {}",
            remote.body
        );
        // A legacy proxy from a remote peer is still the
        // topology refusal first; a presented credential is
        // named as such from any peer.
        let legacy_remote = send_with(BODY, "192.0.2.1:1234", "");
        assert_eq!(legacy_remote.status, 403);
        assert!(
            legacy_remote
                .body
                .contains("host-loopback published container port"),
            "legacy remote 403 must name the loopback rule, got {}",
            legacy_remote.body
        );
        let credentialed_remote = send_with(
            BODY,
            "192.0.2.1:1234",
            "Freshcrab-Update-Check: v1\r\nAuthorization: Bearer dummy\r\n",
        );
        assert_eq!(credentialed_remote.status, 403);
        assert!(
            credentialed_remote.body.contains("server token mismatch"),
            "credentialed 403 must name the credential, got {}",
            credentialed_remote.body
        );
        // Combined failures: a credential-free remote peer
        // hears the topology refusal first, which protocol
        // advice cannot fix. A request carrying a bearer
        // token is the UI proxy hop at this daemon boundary
        // (the daemon accepts that bearer; the handler
        // validates it), so its deferred protocol or
        // cross-origin refusal stands instead of advice to
        // remove Authorization. Header order must not
        // matter: the credential may arrive after the
        // offending protocol or origin header.
        for (headers, peer, named) in [
            (
                "Freshcrab-Update-Check: v2\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v2\r\nAuthorization: Bearer x\r\n",
                local,
                "protocol header",
            ),
            (
                "Authorization: Bearer x\r\nFreshcrab-Update-Check: v2\r\n",
                local,
                "protocol header",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\nAuthorization: Bearer x\r\n",
                local,
                "protocol header",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\nAuthorization: Bearer x\r\n",
                local,
                "cross-origin",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: http://localhost:8081\r\nOrigin: http://localhost:8081\r\nAuthorization: Bearer x\r\n",
                local,
                "cross-origin",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\nAuthorization: Bearer x\r\n",
                "192.0.2.1:1234",
                "cross-origin",
            ),
        ] {
            let response = send_with(BODY, peer, headers);
            assert_eq!(response.status, 403, "{headers:?} from {peer}");
            assert!(
                response.body.contains(named),
                "{headers:?} from {peer} must name {named:?}, got {}",
                response.body
            );
        }
        // Missing protocol header on the configured-token
        // bearer hop, from a loopback peer and from the
        // bridge peer a published container port presents
        // as: the protocol refusal names the upgrade
        // either way, never advice to remove Authorization.
        for peer in [local, "192.0.2.1:1234"] {
            let response = send_with_token(
                BODY,
                peer,
                "Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n",
                Some("0123456789abcdef0123456789abcdef"),
            );
            assert_eq!(response.status, 403, "{peer}");
            assert!(
                response.body.contains("protocol header"),
                "{peer} 403 must name the protocol header, got {}",
                response.body
            );
        }
        assert!(queue.lock().unwrap().update_checks.is_empty());
        assert!(published.load().snapshot.is_none());
        assert!(requests.try_recv().is_err());
        assert!(!std::path::Path::new(path).exists());
        for bad in [
            r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo","package":"foo"}"#,
            r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo","bogus":1}"#,
            r#"["obs/https/api.opensuse.org","factory","foo"]"#,
        ] {
            assert_eq!(send(bad, local).status, 400, "{bad}");
        }
        for bad in [
            "..",
            "prj/foo",
            "https://example.org",
            "foo;ls",
            "foo\",\"force\":\"yes",
        ] {
            assert_eq!(send(&BODY.replace("foo", bad), local).status, 400);
        }
        for bad in [
            BODY.replace("factory", "leap"),
            BODY.replace(INSTANCE, "unknown"),
            BODY.replace(INSTANCE, "obs/default"),
        ] {
            assert_eq!(send(&bad, local).status, 409);
        }
        let guard = queue.lock().unwrap();
        assert_eq!(send(BODY, local).status, 503);
        drop(guard);
        std::fs::create_dir(path).unwrap();
        assert_eq!(send(BODY, local).status, 503);
        assert!(queue.lock().unwrap().update_checks.is_empty());
        std::fs::remove_dir(path).unwrap();
        assert_eq!(send(BODY, local).status, 202);
        let duplicate = send(BODY, local);
        assert_eq!(duplicate.status, 200);
        assert_eq!(requests.try_iter().count(), 1);
        assert_eq!(
            published
                .load()
                .snapshot
                .as_ref()
                .unwrap()
                .update_checks
                .len(),
            1
        );
        let disk = Queue::open_read(path).unwrap();
        assert_eq!(disk.update_checks.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&duplicate.body).unwrap()["id"],
            disk.update_checks[0].id
        );
        // The body update_check.html reads (`id`, `status`)
        // deserializes into its DTO with no extra keys.
        let dto: crate::api_dto::UpdateCheckResponse =
            serde_json::from_str(&duplicate.body).unwrap();
        assert_eq!(dto.id, Some(disk.update_checks[0].id));
        assert_eq!(dto.status, "already pending");
        let value: serde_json::Value = serde_json::from_str(&duplicate.body).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["id", "status"]);
        assert!(disk.entries().is_empty());
        // A broken config refuses with the load error instead
        // of acting on the last good config; restoring the
        // live config resumes (the boundary never moved).
        std::fs::write(&config, "dry_run: maybe\n").unwrap();
        assert_eq!(send(BODY, local).status, 503);
        std::fs::write(&config, live).unwrap();
        assert_eq!(send(BODY, local).status, 200);
        // Safe-mode flips apply on reload; flipping the file
        // back to live does not: the boundary holds until a
        // restart.
        // Non-mode refusals first: once a mode flip ratchets
        // the boundary, every later case would refuse on the
        // mode branch instead of its own.
        for mode in [
            "targets:\n  - factory\n  - factory",
            "exclusions:\n  - foo",
            "dry_run: true",
            "report_only: true",
            "kill_switch: true",
        ] {
            let text = if mode.starts_with("dry") || mode.starts_with("report") {
                mode.to_owned()
            } else {
                format!("{live}{mode}\n")
            };
            std::fs::write(&config, text).unwrap();
            assert_eq!(send(BODY, local).status, 409, "{mode}");
        }
        std::fs::write(&config, live).unwrap();
        let refused = send(BODY, local);
        assert_eq!(refused.status, 409, "flip back to live must be refused");
        assert!(
            refused.body.contains("paused, report-only or dry-run"),
            "{}",
            refused.body
        );
    }
}

#[cfg(test)]
mod attestation_tests {
    use super::*;

    #[test]
    fn update_check_attested_ui_token_opens_remote_peer() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE_FOR_TEST.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: false\nreport_only: false\n").unwrap();
        let loaded = load_config(config.to_str().unwrap()).unwrap();
        let token = "test-token-0123456789abcdef0123456789";
        let remote: SocketAddr = "10.89.0.5:1234".parse().unwrap();
        let request = |authorization: Option<&str>, protocol: bool| HttpRequest {
            update_check_v1: protocol,
            worker_protocol: false,
            authorization: authorization.map(str::to_string),
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY_FOR_TEST.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let send = |request: &HttpRequest, config: &Config, config_error: Option<&str>| {
            post(
                request,
                &queue,
                &published,
                config,
                config_error,
                None,
                Some(remote),
                Some(token),
                || Some(INSTANCE_FOR_TEST.into()),
            )
        };
        // Attested: passes the loopback gate and queues.
        let response = send(
            &request(Some(&format!("Bearer {token}")), true),
            &loaded,
            None,
        );
        assert_eq!(response.status, 202, "{}", response.body);
        // Token without protocol header names the protocol.
        let response = send(
            &request(Some(&format!("Bearer {token}")), false),
            &loaded,
            None,
        );
        assert_eq!(response.status, 403);
        assert!(
            response.body.contains("protocol header"),
            "{}",
            response.body
        );
        // Wrong or absent token stays a topology refusal.
        for authorization in [Some("Bearer wrong-token-0123456789abcdef"), None] {
            let response = send(&request(authorization, true), &loaded, None);
            assert_eq!(response.status, 403, "{authorization:?} {}", response.body);
        }
        // Attestation opens the peer gate only: the clamped
        // config still governs. A safe mode the boundary
        // ratcheted refuses an attested check, and a failed
        // reload refuses it with 503 instead of acting on the
        // last good config.
        let safe = Config {
            dry_run: true,
            ..loaded.clone()
        };
        let response = send(
            &request(Some(&format!("Bearer {token}")), true),
            &safe,
            None,
        );
        assert_eq!(response.status, 409, "{}", response.body);
        assert!(
            response.body.contains("paused, report-only or dry-run"),
            "{}",
            response.body
        );
        let response = send(
            &request(Some(&format!("Bearer {token}")), true),
            &loaded,
            Some("config did not load"),
        );
        assert_eq!(response.status, 503, "{}", response.body);
    }

    const INSTANCE_FOR_TEST: &str = "obs/https/api.opensuse.org";
    const BODY_FOR_TEST: &str =
        r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo"}"#;
}
