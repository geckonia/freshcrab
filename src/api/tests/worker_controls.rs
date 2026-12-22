use super::*;
use crate::queue::{CancelPhase, RunAction, SpawnRecord};

fn fixture() -> (
    Arc<ApiState>,
    crate::test_support::TestTempDir,
    std::path::PathBuf,
) {
    let (mut state, dir, path) = decide_test_state();
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &config,
        "dry_run: false\nreport_only: false\npackages:\n  - stopped\n  - unresolved\n",
    )
    .unwrap();
    let state_mut = Arc::get_mut(&mut state).unwrap();
    state_mut.config_path = config.to_str().unwrap().into();
    // The boundary seeds from the startup config, as in
    // production: this fixture starts live.
    state_mut.mode_boundary =
        SharedModeBoundary::new(&load_config(config.to_str().unwrap()).unwrap(), None, None);
    let dry = DryRun::new(false);
    {
        let mut q = state.queue.lock().unwrap();
        for (instance, status) in [("prior", "done"), ("other", "cancelled")] {
            let mut sibling = test_entry("running", UpdateKind::Routine);
            sibling.instance = instance.into();
            sibling.status = status.into();
            sibling.upstream_version = "1.0".into();
            q.add(sibling, DedupChecks::none(), &dry).unwrap();
        }
        for package in ["running", "stopped", "unconfirmed", "unresolved"] {
            let mut item = test_entry(package, UpdateKind::Routine);
            if package == "unresolved" {
                item.filed_filing = Some(crate::queue::FiledFiling {
                    instance: "api".into(),
                    sr_id: "123".into(),
                    package: package.into(),
                    upstream_version: item.upstream_version.clone(),
                });
                let mut baseline = crate::queue::SubmissionBaseline::default();
                baseline
                    .unresolved_obs
                    .insert(crate::queue::SubmissionBaseline::obs_handle("api", "123"));
                q.set_submission_baseline(baseline, &dry);
            }
            q.add(item, DedupChecks::none(), &dry).unwrap();
            q.set_status_for(package, "", "in_progress", &dry).unwrap();
            q.lock_entry_for(package, "", "fixture", now_unix(), &dry)
                .unwrap();
            q.record_spawn_for(
                package,
                "",
                SpawnRecord::new(package, "fixture", "fixture", dir.path().to_str().unwrap()),
                &dry,
            )
            .unwrap();
        }
        q.save(&dry).unwrap();
        for (package, phase) in [
            ("stopped", CancelPhase::Cancelled),
            ("unresolved", CancelPhase::Cancelled),
            ("unconfirmed", CancelPhase::NeedsReview),
        ] {
            let body = q
                .find(package)
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap();
            assert!(
                q.request_run_action(RunAction::Cancel, &body, &dry)
                    .unwrap()
            );
            let entry = q.find(package).unwrap().clone();
            q.reconcile_cancel(&entry, phase, now_unix(), &dry).unwrap();
            q.save(&dry).unwrap();
        }
        refresh_published_snapshot(&state.published, &q);
    }
    (state, dir, path)
}

#[test]
fn legacy_proxy_cannot_authorize_worker_controls() {
    let (state, _dir, path) = fixture();
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    for (package, route, action) in [
        ("running", run_controls::CANCEL, RunAction::Cancel),
        ("stopped", run_controls::RETRY, RunAction::Retry(1)),
    ] {
        let body = state
            .queue
            .lock()
            .unwrap()
            .find(package)
            .unwrap()
            .run_request(action)
            .unwrap();
        let json = serde_json::to_string(&body).unwrap();
        let post = |headers: &str| {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let request = format!(
                "POST {route}?v=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{headers}\r\n{json}",
                json.len()
            );
            socket.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            response
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };
        let before = std::fs::read(&path).unwrap();
        // The pre-controls UI forwards only host, framing, content type and body.
        assert_eq!(post(""), 403);
        assert_eq!(post("Freshcrab-Update-Check: v1\r\n"), 403);
        assert_eq!(post("Freshcrab-Worker-Control: 0\r\n"), 403);
        assert_eq!(post("Freshcrab-Worker-Control : forged\r\n"), 400);
        let current = "Freshcrab-Worker-Control: 1\r\n";
        assert_eq!(
            post(&format!("{current}freshcrab-worker-control: 1\r\n")),
            400
        );
        assert_eq!(
            post(&format!("{current}Origin: https://other.example\r\n")),
            400
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(post(current), 200);
    }
}

#[test]
fn loopback_only_parse_refusals_name_topology_first_and_preserve_bearer_hop() {
    // Combined failures at parse time, on every
    // loopback-only route and method: a duplicate protocol,
    // host or origin header, a foreign origin, or a
    // non-local Host names the topology refusal when the
    // credential-free peer already refuses the request.
    // Scope reads and wrong-method requests are included:
    // fixing the method or the Host cannot cure a refusal
    // the peer already causes. The loopback request keeps
    // the original 400-class refusal, with or without a
    // bearer token: at this daemon boundary the bearer is
    // the UI attestation the handler validates, so its
    // deferred protocol or origin error stands instead of
    // advice to remove Authorization.
    let loopback: Option<SocketAddr> = Some("127.0.0.1:1234".parse().unwrap());
    let remote: Option<SocketAddr> = Some("192.0.2.1:1234".parse().unwrap());
    for (method, route, host, offending) in [
        (
            "POST",
            "/api/scope/preview",
            "localhost",
            "X-Freshcrab-Scope: 1\r\nX-Freshcrab-Scope: 1\r\n",
        ),
        (
            "POST",
            "/api/scope/apply",
            "localhost",
            "X-Freshcrab-Scope: 1\r\nOrigin: https://other.example\r\n",
        ),
        (
            "POST",
            run_controls::CANCEL,
            "localhost",
            "Origin: http://localhost\r\nOrigin: http://localhost\r\n",
        ),
        (
            "POST",
            run_controls::RETRY,
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        // Scope reads reached by LAN address: the Host is
        // the LAN IP, the exact case the named 403 explains.
        ("GET", "/api/scope", "192.168.1.5:8080", ""),
        ("GET", "/scope", "192.168.1.5:8080", ""),
        ("HEAD", "/api/scope", "192.168.1.5:8080", ""),
        ("GET", "/api/scope", "localhost", "Host: evil.example\r\n"),
        (
            "GET",
            "/api/scope",
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        // Wrong-method requests to loopback-only routes.
        (
            "GET",
            "/api/scope/preview",
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        (
            "PUT",
            "/api/scope/apply",
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        (
            "GET",
            run_controls::CANCEL,
            "localhost",
            "Origin: http://localhost\r\nOrigin: http://localhost\r\n",
        ),
        (
            "PUT",
            run_controls::RETRY,
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        (
            "GET",
            update_check::PATH,
            "localhost",
            "Origin: https://other.example\r\n",
        ),
        (
            "DELETE",
            update_check::PATH,
            "localhost",
            "Origin: http://localhost\r\nOrigin: http://localhost\r\n",
        ),
    ] {
        for (peer, authorization, named) in [
            (remote, "", "host-loopback published container port"),
            (None, "", "host-loopback published container port"),
            (loopback, "Authorization: Bearer x\r\n", ""),
            (loopback, "", ""),
        ] {
            let wire = format!(
                "{method} {route} HTTP/1.1\r\nHost: {host}\r\n{offending}{authorization}\r\n"
            );
            let result = read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                peer,
            );
            if named.is_empty() {
                assert!(
                    matches!(result, Err(ParseError::Malformed(_)))
                        || matches!(
                            &result,
                            Err(ParseError::Forbidden(_, message, _))
                                if route == update_check::PATH
                                    && message.contains("cross-origin update check")
                        ),
                    "{method} {route} {offending:?} loopback keeps the underlying refusal: {result:?}"
                );
            } else {
                assert!(
                    matches!(
                        &result,
                        Err(ParseError::Forbidden(_, message, _)) if message.contains(named)
                    ),
                    "{method} {route} {offending:?} from {peer:?} must name {named:?}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn worker_control_parse_refusals_are_audited_once_per_connection() {
    let output = crate::test_support::run_child_test(
        "api::tests::worker_controls::legacy_proxy_cannot_authorize_worker_controls",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("forged") && !stderr.contains("other.example") && !stderr.contains("?v=1")
    );
    let audit: Vec<_> = stderr
        .lines()
        .filter(|l| l.starts_with("freshcrab-api: /api/item/"))
        .collect();
    assert_eq!(audit.len(), 14, "{stderr}");
    for (group, action) in audit
        .as_chunks::<7>()
        .0
        .iter()
        .zip(["/api/item/cancel", "/api/item/retry"])
    {
        for (index, line) in group[..6].iter().enumerate() {
            let code = if index < 3 { "403" } else { "400" };
            assert!(
                line.contains(action)
                    && (line.ends_with(&format!(": {code}"))
                        || line.ends_with(&format!("status={code}")))
                    && !line.contains("package="),
                "{line}"
            );
        }
        assert!(group[6].ends_with("status=200"));
    }
}

#[test]
fn worker_controls_require_unique_object_fields() {
    let (state, _dir, path) = fixture();
    let mut config = live_config();
    config.report_only = false;
    config.packages.push("stopped".into());
    for (package, route, action) in [
        ("running", run_controls::CANCEL, RunAction::Cancel),
        ("stopped", run_controls::RETRY, RunAction::Retry(1)),
    ] {
        let body = state
            .queue
            .lock()
            .unwrap()
            .find(package)
            .unwrap()
            .run_request(action)
            .unwrap();
        let json = serde_json::to_string(&body).unwrap();
        let array = serde_json::json!([
            body.instance,
            body.package,
            body.expected_run_id,
            body.expected_generation
        ]);
        let before = std::fs::read(&path).unwrap();
        for invalid in [
            format!(r#"{{"package":"{package}",{}"#, &json[1..]),
            format!(r#"{{"bogus":1,{}"#, &json[1..]),
            array.to_string(),
        ] {
            let request = post_decide(route, &invalid);
            assert_eq!(
                route_decide_published_test(&request, &state, &config, None, Some(loopback_addr()))
                    .status,
                400
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(
                state
                    .queue
                    .lock()
                    .unwrap()
                    .find(package)
                    .unwrap()
                    .run_request(action),
                Some(body.clone())
            );
        }
    }
}

#[test]
fn worker_controls_refuse_remote_peers_at_the_daemon() {
    let (state, _dir, _) = fixture();
    let mut config = live_config();
    config.report_only = false;
    config.packages.push("stopped".into());
    for (package, path, action) in [
        ("running", run_controls::CANCEL, RunAction::Cancel),
        ("stopped", run_controls::RETRY, RunAction::Retry(1)),
    ] {
        let body = state
            .queue
            .lock()
            .unwrap()
            .find(package)
            .unwrap()
            .run_request(action)
            .unwrap();
        let request = post_decide(path, &serde_json::to_string(&body).unwrap());
        for peer in [None, Some(remote_addr())] {
            assert_eq!(
                route_decide_published_test(&request, &state, &config, None, peer).status,
                403
            );
        }
    }
}

#[test]
fn retry_view_matches_post_for_live_queue_guards() {
    use crate::queue::{DeclinedFiling, FiledFiling, SubmissionBaseline};
    for reason in ["scope", "unresolved", "declined", "in-flight", "allowed"] {
        let (state, _dir, path) = fixture();
        let mut config = live_config();
        config.report_only = false;
        let mut queue = state.queue.lock().unwrap();
        let mut entry = queue.find("stopped").unwrap().clone();
        entry.filed_filing = Some(FiledFiling {
            instance: "api".into(),
            sr_id: "123".into(),
            package: entry.package.clone(),
            upstream_version: entry.upstream_version.clone(),
        });
        let mut sibling = test_entry("stopped", UpdateKind::Routine);
        sibling.instance = "other".into();
        if reason != "in-flight" {
            sibling.status = "done".into();
        }
        if reason == "declined" {
            sibling.declined_filing = Some(DeclinedFiling {
                sr_id: "456".into(),
                upstream_version: entry.upstream_version.clone(),
                decliner: "test".into(),
                comment: "fix".into(),
            });
        }
        std::fs::write(&path, serde_json::to_vec(&[&entry, &sibling]).unwrap()).unwrap();
        queue.load().unwrap();
        if reason != "scope" {
            queue.retry_scope.insert(entry.package.clone());
        }
        if reason == "unresolved" {
            let mut baseline = SubmissionBaseline::default();
            baseline
                .unresolved_obs
                .insert(SubmissionBaseline::obs_handle("api", "123"));
            queue.set_submission_baseline(baseline, &DryRun::new(false));
        }
        queue.save(&DryRun::new(false)).unwrap();
        refresh_published_snapshot(&state.published, &queue);
        let snapshot = state.read_published().unwrap().snapshot;
        // While the queue is held (a cycle), the control renders
        // from the snapshot approximation unless another entry
        // for the work item is in flight; the live entry-view
        // below matches the POST exactly.
        assert_eq!(
            run_controls::control(&entry, &config, &state.queue, &snapshot).is_some(),
            reason != "in-flight",
            "{reason}"
        );
        drop(queue);
        let route = |request| {
            route_decide_published_test(&request, &state, &config, None, Some(loopback_addr()))
        };
        let response = route(get(&format!(
            "/api/entry-view?package=stopped&instance=&created_at={}",
            entry.created_at
        )));
        assert_eq!(response.status, 200);
        let view: EntryViewDto = serde_json::from_str(&response.body).unwrap();
        let body = entry.run_request(RunAction::Retry(1)).unwrap();
        let post = route(post_decide(
            run_controls::RETRY,
            &serde_json::to_string(&body).unwrap(),
        ));
        assert_eq!(
            post.status,
            if reason == "allowed" { 200 } else { 409 },
            "{reason}"
        );
        assert_eq!(
            view.worker_control.is_some(),
            post.status == 200,
            "{reason}"
        );
    }
}

#[test]
fn retry_renders_during_contention_and_recovers_poisoned_queue() {
    let (state, _dir, _) = fixture();
    let mut config = live_config();
    config.packages.push("stopped".into());
    let snapshot = state.read_published().unwrap().snapshot;
    let held = state.queue.lock().unwrap();
    let entry = held.find("stopped").unwrap().clone();
    // During a cycle the retry control renders from the
    // published snapshot instead of disappearing; the handler
    // re-validates before anything records.
    assert!(run_controls::control(&entry, &config, &state.queue, &snapshot).is_some());
    drop(held);
    let other = Arc::clone(&state);
    assert!(
        std::thread::spawn(move || {
            let _held = other.queue.lock().unwrap();
            panic!("handler panic");
        })
        .join()
        .is_err()
    );
    assert!(run_controls::control(&entry, &config, &state.queue, &snapshot).is_some());
}

#[test]
fn retry_checks_scope_at_post_and_dispatch() {
    let (state, _dir, _) = fixture();
    let mut config = live_config();
    config.report_only = false;
    let entry = state.queue.lock().unwrap().find("stopped").unwrap().clone();
    let body = entry.run_request(RunAction::Retry(1)).unwrap();
    let post = post_decide(run_controls::RETRY, &serde_json::to_string(&body).unwrap());
    let send = |cfg: &Config| {
        route_decide_published_test(&post, &state, cfg, None, Some(loopback_addr())).status
    };
    assert_eq!(send(&config), 409);
    config.packages.push("stopped".into());
    let mut excluded = config.clone();
    excluded.exclusions.push("stopped".into());
    let mut unlisted = config.clone();
    unlisted.packages = vec!["other".into()];
    for cfg in [&excluded, &unlisted] {
        assert_eq!(send(cfg), 409);
        assert!(run_controls::control(&entry, cfg, &state.queue, &canned_snapshot()).is_none());
    }
    assert_eq!(send(&config), 200);
    let mut q = state.queue.lock().unwrap();
    for cfg in [&excluded, &unlisted] {
        assert!(
            !q.pending_prioritized(cfg, now_unix())
                .iter()
                .any(|e| e.package == "stopped")
        );
    }
    assert!(
        q.pending_prioritized(&config, now_unix())
            .iter()
            .any(|e| e.package == "stopped")
    );
    config.packages.clear();
    assert!(
        !q.pending_prioritized(&config, now_unix())
            .iter()
            .any(|e| e.package == "stopped")
    );
    q.retry_scope.insert("stopped".into());
    assert!(
        q.pending_prioritized(&config, now_unix())
            .iter()
            .any(|e| e.package == "stopped")
    );
}

#[test]
fn worker_controls_do_not_acknowledge_unsynced_renames() {
    for (package, path, action, phase) in [
        (
            "running",
            run_controls::CANCEL,
            RunAction::Cancel,
            CancelPhase::Requested,
        ),
        (
            "stopped",
            run_controls::RETRY,
            RunAction::Retry(1),
            CancelPhase::Retried,
        ),
    ] {
        let (state, _dir, store) = fixture();
        let mut config = live_config();
        config.report_only = false;
        config.packages.push("stopped".into());
        let body = state
            .queue
            .lock()
            .unwrap()
            .find(package)
            .unwrap()
            .run_request(action)
            .unwrap();
        crate::atomic::FAIL_DIR_SYNC.replace(Some(store.clone()));
        let response = route_decide_published_test(
            &post_decide(path, &serde_json::to_string(&body).unwrap()),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert!(crate::atomic::FAIL_DIR_SYNC.take().is_none());
        assert_eq!(response.status, 500);
        let disk = Queue::open_read(store.to_str().unwrap()).unwrap();
        assert_eq!(
            disk.find(package)
                .unwrap()
                .cancellation
                .as_ref()
                .unwrap()
                .phase,
            phase
        );
        let mut queue = state.queue.lock().unwrap();
        assert_eq!(queue.entries(), disk.entries());
        crate::atomic::FAIL_DIR_SYNC.replace(Some(store.clone()));
        assert!(queue.confirm_run_sync().is_err());
        queue.confirm_run_sync().unwrap();
        assert_eq!(queue.entries(), disk.entries());
    }
}

#[test]
fn failed_worker_control_stays_out_of_later_publication() {
    for fail_cancel in [false, true] {
        let (state, _dir, path) = fixture();
        let mut config = live_config();
        config.report_only = false;
        config.packages.push("stopped".into());
        let post = |cancel| {
            let (package, path, action) = if cancel {
                ("running", run_controls::CANCEL, RunAction::Cancel)
            } else {
                (
                    "stopped",
                    run_controls::RETRY,
                    RunAction::Retry(config.handoff_max_respawns),
                )
            };
            let body = state
                .queue
                .lock()
                .unwrap()
                .find(package)
                .unwrap()
                .run_request(action)
                .unwrap();
            crate::api::audit_request_reset();
            let response = route_decide_published_test(
                &post_decide(path, &serde_json::to_string(&body).unwrap()),
                &state,
                &config,
                None,
                Some(loopback_addr()),
            );
            crate::api::audit_request_end();
            if response.status == 500 {
                assert_eq!(response.body, Response::internal_error(true).body);
            }
            response.status
        };
        let before = state.read_published().unwrap().snapshot;
        state
            .queue
            .lock()
            .unwrap()
            .add(
                test_entry("dirty", UpdateKind::Routine),
                DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
        let expected = if fail_cancel {
            CancelPhase::Requested
        } else {
            CancelPhase::Retried
        };
        let disk_before = std::fs::read(&path).unwrap();
        let entries_before = state.queue.lock().unwrap().entries().to_vec();
        assert_eq!(
            Queue::with_failed_run_save(&path, expected, || post(fail_cancel)),
            500
        );
        assert_eq!(std::fs::read(&path).unwrap(), disk_before);
        assert_eq!(state.queue.lock().unwrap().entries(), entries_before);
        assert!(Arc::ptr_eq(
            &before,
            &state.read_published().unwrap().snapshot
        ));
        assert_eq!(post(!fail_cancel), 200);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        let published = state.read_published().unwrap();
        assert_eq!(disk.entries(), published.snapshot.entries.as_slice());
        assert!(disk.find("dirty").is_some());
        assert_eq!(disk.find("running").unwrap().cancelling(), !fail_cancel);
        assert_eq!(
            disk.find("stopped").unwrap().status,
            if fail_cancel { "pending" } else { "cancelled" }
        );
    }
}

#[test]
fn worker_controls_audit_every_response_without_unvalidated_identity() {
    let output = crate::test_support::run_child_test(
        "api::tests::worker_controls_check_live_identity_mode_and_contention",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let audit: Vec<_> = stderr
        .lines()
        .filter(|l| l.contains("peer=") && l.contains("status="))
        .collect();
    let statuses = [405, 503, 503, 403, 415, 409, 400, 400, 200, 200, 200, 409];
    assert_eq!(audit.len(), statuses.len(), "{stderr}");
    for (line, status) in audit.iter().zip(statuses) {
        assert!(line.contains(&format!("status={status}")), "{line}");
        assert_eq!(
            line.contains("package=active"),
            matches!(status, 503 | 409 | 200),
            "{line}"
        );
    }
    assert!(audit.last().unwrap().contains("Retry("));
    // The cancel issued while a cycle holds the queue lands
    // on the coordinated disk path and audits as recorded,
    // never as a queue-locked refusal.
    assert!(
        audit[8].contains("status=200") && audit[8].contains("package=active"),
        "{}",
        audit[8]
    );
    assert_eq!(
        stderr.matches("queue locked by a cycle").count(),
        0,
        "{stderr}"
    );
    assert!(!stderr.contains("forged"));
}

#[test]
fn failed_worker_controls_log_queue_errors() {
    let output = crate::test_support::run_child_test(
        "api::tests::worker_controls::failed_worker_control_stays_out_of_later_publication",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for action in ["Cancel", "Retry(1)"] {
        // One combined entry: the queue error rides the
        // outcome line with peer and status, never a
        // standalone detail line consuming the audit slot.
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains(&format!("{action} failed: ")))
            .collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(
            lines[0].contains("peer=") && lines[0].contains("status=500"),
            "{}",
            lines[0]
        );
        assert!(
            !lines[0].starts_with(&format!("freshcrab-api: {action} failed:")),
            "{}",
            lines[0]
        );
    }
}

#[test]
#[ignore = "build freshcrab-ui first; requires Playwright and Chromium"]
fn worker_controls_browser() {
    let (state, _dir, path) = fixture();
    let (_server, port) = spawn_api_on_free_port(state, "127.0.0.1");
    let exe = std::env::current_exe().unwrap();
    let ui = exe
        .ancestors()
        .find(|p| p.ends_with("deps") || p.ends_with("build"))
        .and_then(|p| p.parent())
        .expect("Cargo test profile directory")
        .join("freshcrab-ui");
    assert!(
        std::process::Command::new("python3")
            .arg("tests/worker_controls_browser.py")
            .arg(port.to_string())
            .arg(ui)
            .status()
            .unwrap()
            .success()
    );
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(disk.find_for("running", "").unwrap().cancelling());
    assert_eq!(
        disk.find_for("running", "other").unwrap().status,
        "cancelled"
    );
    assert_eq!(disk.find("stopped").unwrap().status, "pending");
}

#[test]
fn run_control_response_body_deserializes_into_its_dto() {
    let (state, _dir, _path) = fixture();
    let mut config = live_config();
    config.report_only = false;
    let body = state
        .queue
        .lock()
        .unwrap()
        .find("running")
        .unwrap()
        .run_request(RunAction::Cancel)
        .unwrap();
    let request = post_decide(run_controls::CANCEL, &serde_json::to_string(&body).unwrap());
    let response =
        route_decide_published_test(&request, &state, &config, None, Some(loopback_addr()));
    assert_eq!(response.status, 200, "{}", response.body);
    let dto: crate::api_dto::RunControlResponse = serde_json::from_str(&response.body).unwrap();
    assert!(dto.recorded);
    let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        value.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["recorded"]
    );
}
