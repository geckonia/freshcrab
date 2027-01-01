use super::*;

fn scope() -> BrokerScope {
    BrokerScope {
        run_id: "opencode-1".to_string(),
        package: "foo".to_string(),
        arm: BrokerArm::Factory,
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        branch_project: "home:me:branches:foo-2.0".to_string(),
        branch_package: "foo".to_string(),
        gitea_fork: None,
        release_project: None,
        instance_alias: "default".to_string(),
        instance_alias_configured: false,
        instance_is_default: true,
        obs_url: "https://api.opensuse.org".to_string(),
        mode: Some(crate::live_gate::LiveGate::Live),
    }
}

#[test]
fn project_name_rejects_empty_colon_segments() {
    assert!(plain_project_name("devel:languages:python"));
    assert!(!plain_project_name("devel::python"));
    assert!(!plain_project_name(":devel"));
    assert!(!plain_project_name("devel:"));
    assert!(!plain_project_name("devel:.."));
    assert!(plain_package_name("foo"));
}

fn leap_scope(arm: BrokerArm) -> BrokerScope {
    BrokerScope {
        arm,
        devel_project: None,
        devel_package: None,
        gitea_fork: (arm == BrokerArm::LeapGitea).then(|| GiteaForkScope {
            owner: "scarabeus_iv".to_string(),
            repo: "foo".to_string(),
            branch: "foo-leap-16.0".to_string(),
        }),
        release_project: Some("openSUSE:Leap:16.0".to_string()),
        ..scope()
    }
}

fn sle_scope() -> BrokerScope {
    BrokerScope {
        arm: BrokerArm::SleObs,
        devel_project: None,
        devel_package: None,
        gitea_fork: None,
        release_project: Some("SUSE:SLE-15-SP6:Update".to_string()),
        ..scope()
    }
}

struct FakeOps {
    seen: Arc<Mutex<Vec<String>>>,
}

impl BrokerOps for FakeOps {
    fn execute(
        &mut self,
        _scope: &BrokerScope,
        op: &BrokerOp,
    ) -> Result<serde_json::Value, String> {
        self.seen.lock().unwrap().push(op.name().to_string());
        Ok(serde_json::json!({"op": op.name()}))
    }
}

#[test]
fn scope_obs_url_requires_https_except_loopback() {
    let mut s = scope();
    s.obs_url = "http://api.opensuse.org".to_string();
    assert!(s.validate().is_err(), "plain http refused");
    s.obs_url = "http://127.0.0.1:8080".to_string();
    assert!(s.validate().is_ok(), "loopback http allowed");
    s.obs_url = "http://localhost:8080".to_string();
    assert!(s.validate().is_ok());
    s.obs_url = "https://user:secret@api.opensuse.org".to_string();
    assert!(s.validate().is_err(), "userinfo refused");
    s.obs_url = "ftp://api.opensuse.org".to_string();
    assert!(s.validate().is_err());
    s.obs_url = String::new();
    assert!(s.validate().is_ok(), "empty means the default instance");
    // Empty userinfo is still userinfo: the raw authority
    // carries the `@` the parsed username hides.
    s.obs_url = "https://@api.opensuse.org".to_string();
    assert!(s.validate().is_err(), "empty userinfo refused");
    // Hostless and unspecified hosts name no instance.
    for url in [
        "https:///path",
        "https://./",
        "https://0.0.0.0",
        "http://0.0.0.0:8080",
        "https://[::]",
        "http://[::]:8080",
    ] {
        s.obs_url = url.to_string();
        assert!(s.validate().is_err(), "{url} refused");
    }
    // Loopback spellings: bare localhost and literal
    // loopback addresses only. A localhost subdomain is
    // not proof of loopback on every resolver, so it
    // requires https like any other name.
    for url in [
        "http://localhost.:8080",
        "http://127.1:8080",
        "http://[::1]:8080",
        "https://foo.localhost:8080",
    ] {
        s.obs_url = url.to_string();
        assert!(s.validate().is_ok(), "{url} allowed");
    }
    s.obs_url = "http://foo.localhost:8080".to_string();
    assert!(s.validate().is_err(), "subdomain http refused");
    // Malformed authority separators: WHATWG accepts
    // special-scheme URLs without a literal `://`, so the
    // raw-authority userinfo check would read the wrong
    // segment. The explicit delimiter is required.
    for url in [
        "https:/@api.opensuse.org",
        "https:api.opensuse.org",
        "https:/api.opensuse.org",
        "http:/@localhost:8080",
        "https:\\/\\/@api.opensuse.org",
    ] {
        s.obs_url = url.to_string();
        assert!(s.validate().is_err(), "{url} refused");
    }
    // Whitespace/backslash spellings the URL parser would
    // silently normalize away.
    for url in [
        "https://api.opensuse.org\\@evil.example",
        "https://api .opensuse.org",
    ] {
        s.obs_url = url.to_string();
        assert!(s.validate().is_err(), "{url:?} refused");
    }
}

#[test]
fn broker_request_debug_redacts_the_token() {
    let request = BrokerRequest {
        token: "SECRET-TOKEN".to_string(),
        op: BrokerOp::Branch,
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("SECRET-TOKEN"), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
}

#[test]
fn authorize_refuses_out_of_scope_operations() {
    let scope = scope();
    assert!(authorize(&scope, &BrokerOp::Branch).is_ok());
    assert!(authorize(&scope, &BrokerOp::MaintenanceBranch).is_err());
    assert!(authorize(&scope, &BrokerOp::EnsureSpecifiedRepository).is_err());
    assert!(
        authorize(
            &scope,
            &BrokerOp::SourceFiles {
                project: ScopeProject::Release
            }
        )
        .is_err()
    );
    assert!(
        authorize(
            &scope,
            &BrokerOp::BuildLog {
                repository: "..".to_string(),
                arch: "x86_64".to_string(),
                flavor: None,
            }
        )
        .is_err()
    );
    assert!(
        authorize(
            &scope,
            &BrokerOp::Commit {
                message: "  ".to_string()
            }
        )
        .is_err()
    );
}

#[test]
fn auth_failure_latches_the_broker() {
    let cell = std::cell::Cell::new(false);
    let _ = note_obs_auth(
        &cell,
        geectl::error::GeectlError::new(geectl::error::ErrorKind::AuthFailed, "401".to_string()),
    );
    assert!(cell.get());
    let cell = std::cell::Cell::new(false);
    let _ = note_obs_auth(
        &cell,
        geectl::error::GeectlError::new(geectl::error::ErrorKind::NotFound, "missing".to_string()),
    );
    assert!(!cell.get());

    let state = Arc::new(BrokerState::default());
    state.trip_auth_latch();
    let mut ops = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state);
    let err = ops
        .execute(&scope(), &BrokerOp::Branch)
        .expect_err("latched broker refuses locally");
    assert!(err.contains("refusing further OBS operations"), "{err}");
    // The daemon-shared latch refuses a fresh broker
    // sharing the state, without presenting anything.
    let state = Arc::new(BrokerState::default());
    state.trip_auth_latch();
    let mut other = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
    let err = other
        .execute(&scope(), &BrokerOp::PrjconfShow)
        .expect_err("global latch refuses every broker");
    assert!(err.contains("without presenting"), "{err}");
    let snapshot = state.auth_latch_snapshot();
    assert!(state.clear_auth_latch_if_unchanged(snapshot).is_some());
    assert!(!state.auth_latched());
}

#[test]
fn auth_latch_sync_preserves_a_current_rejection() {
    // The sync compare-and-clears a stale latch under
    // one guard: a current-generation rejection that
    // lands after the stale one is reported and stands,
    // never erased by the stale release.
    let state = BrokerState::default();
    assert!(matches!(
        state.sync_auth_latch("gen-b", GenerationStamp::UNPUBLISHED),
        AuthLatchSync::Unlatched { .. }
    ));
    let stamp = state.set_credential_generation("gen-b", None);
    state.trip_auth_latch_for(Some("gen-a"));
    assert!(matches!(
        state.sync_auth_latch("gen-b", stamp),
        AuthLatchSync::StaleReleased { .. }
    ));
    assert!(!state.auth_latched());
    // Stale first, then the current rejection arrives
    // before the sync: the sync sees the current one.
    state.trip_auth_latch_for(Some("gen-a"));
    state.trip_auth_latch_for(Some("gen-b"));
    assert!(matches!(
        state.sync_auth_latch("gen-b", stamp),
        AuthLatchSync::CurrentRejected { .. }
    ));
    assert!(state.auth_latched(), "current rejection erased by sync");
    // A late stale rejection does not overwrite it.
    state.trip_auth_latch_for(Some("gen-a"));
    assert!(matches!(
        state.sync_auth_latch("gen-b", stamp),
        AuthLatchSync::CurrentRejected { .. }
    ));
    assert!(state.auth_latched());
    // An unrecorded generation fails closed.
    let snapshot = state.auth_latch_snapshot();
    assert!(state.clear_auth_latch_if_unchanged(snapshot).is_some());
    state.trip_auth_latch_for(None);
    assert!(matches!(
        state.sync_auth_latch("gen-b", stamp),
        AuthLatchSync::CurrentRejected { .. }
    ));
    assert!(state.auth_latched());
    // A bound rejection beside the unknown latch is
    // fresh evidence: it bumps the epoch, so a clear
    // proved against the pre-rejection snapshot cannot
    // erase the latch, and the latch stays unknown.
    let snapshot = state.auth_latch_snapshot();
    state.trip_auth_latch_for(Some("gen-b"));
    assert!(
        state.clear_auth_latch_if_unchanged(snapshot).is_none(),
        "pre-rejection snapshot cleared fresh bound evidence"
    );
    assert!(matches!(
        state.sync_auth_latch("gen-c", stamp),
        AuthLatchSync::CurrentRejected { .. }
    ));
    assert!(state.auth_latched(), "unknown latch downgraded or cleared");
}

#[test]
fn auth_latch_sync_mirror_reports_the_mirrored_rejection() {
    // The mirror installs a current rejection: over an
    // empty latch and over a stale latch alike, the sync
    // result must describe the final latched state, never
    // an unlatched or released one. A mirror the
    // credential rotated away from installs nothing and
    // the stale release stands.
    let state = BrokerState::default();
    let stamp = state.set_credential_generation("gen-b", None);
    let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-b"));
    assert!(
        matches!(sync, AuthLatchSync::MirroredRejected { .. }),
        "mirror over an empty latch not reported mirrored: {sync:?}"
    );
    assert!(state.auth_latched(), "mirrored rejection not latched");

    let state = BrokerState::default();
    let stamp = state.set_credential_generation("gen-b", None);
    state.trip_auth_latch_for(Some("gen-a"));
    let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-b"));
    assert!(
        matches!(sync, AuthLatchSync::MirroredRejected { .. }),
        "mirror over a stale latch not reported mirrored: {sync:?}"
    );
    assert!(state.auth_latched(), "mirrored rejection not latched");

    let state = BrokerState::default();
    let stamp = state.set_credential_generation("gen-b", None);
    state.trip_auth_latch_for(Some("gen-a"));
    let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-a"));
    assert!(
        matches!(sync, AuthLatchSync::StaleReleased { .. }),
        "rotated-away mirror installed a rejection: {sync:?}"
    );
    assert!(!state.auth_latched());
}

#[test]
fn broker_rejection_binds_the_resolved_credential_generation() {
    // The daemon published gen-a at cycle start; the
    // credential rotated mid-cycle and the broker resolved
    // and presented gen-b. The rejection binds gen-b, the
    // generation actually presented: the boundary sync on
    // the stale cycle fingerprint does not release it as
    // stale, and the next cycle publishing gen-b keeps it
    // latched instead of presenting gen-b again.
    let state = Arc::new(BrokerState::default());
    let stamp_a = state.set_credential_generation("gen-a", Some(Arc::new(|| "gen-b".to_string())));
    let mut ops = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
    let http = crate::http::FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/home:me:branches:foo-2.0/_config",
        401,
        "unauthorized",
    );
    let client = crate::test_support::test_obs_client(&http);
    let config = geectl::config::Config::default();
    let err = ops
        .execute_resolved(
            &scope(),
            &BrokerOp::PrjconfShow,
            &ScopedExecution {
                http: &http,
                client: &client,
                instance_url: "https://api.opensuse.org",
                file_config: &config,
                config: &config,
            },
        )
        .expect_err("401 refuses");
    assert!(err.contains("401"), "{err}");
    assert!(
        state.auth_latched(),
        "resolved gen-b rejection does not refuse later presentations"
    );
    assert!(
        matches!(
            state.sync_auth_latch("gen-a", stamp_a),
            AuthLatchSync::CurrentRejected { .. }
        ),
        "stale cycle fingerprint released the resolved rejection"
    );
    let stamp_b = state.set_credential_generation("gen-b", Some(Arc::new(|| "gen-b".to_string())));
    assert!(
        matches!(
            state.sync_auth_latch("gen-b", stamp_b),
            AuthLatchSync::CurrentRejected { .. }
        ),
        "next cycle released the gen-b latch and re-presents gen-b"
    );
    assert!(state.auth_latched());
}

#[test]
fn broker_recovers_after_credential_rotation_and_drains_noted_rejection() {
    // A rejected generation latches the daemon-shared state;
    // rotating the credential releases it and the same broker
    // presents the new credential. The thread-local noted
    // rejection is drained by the operation that noted it:
    // the broker thread is long-lived, so a stale note must
    // not refuse every later operation through the guard.
    let _ = crate::error::take_auth_rejection();
    let state = Arc::new(BrokerState::default());
    state.set_credential_generation("gen-a", Some(Arc::new(|| "gen-a".to_string())));
    let mut ops = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
    let config = geectl::config::Config::default();
    let http = crate::http::FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/home:me:branches:foo-2.0/_config",
        401,
        "unauthorized",
    );
    let client = crate::test_support::test_obs_client(&http);
    ops.execute_resolved(
        &scope(),
        &BrokerOp::PrjconfShow,
        &ScopedExecution {
            http: &http,
            client: &client,
            instance_url: "https://api.opensuse.org",
            file_config: &config,
            config: &config,
        },
    )
    .expect_err("401 refuses");
    assert!(state.auth_latched());
    assert!(
        !crate::error::auth_rejection_noted(),
        "noted rejection not drained on the broker thread"
    );
    // Same generation: still refused locally, no presentation.
    let err = ops
        .execute(&scope(), &BrokerOp::PrjconfShow)
        .expect_err("latched generation refuses locally");
    assert!(err.contains("without presenting"), "{err}");
    // Rotation releases the latch; the broker recovers.
    state.set_credential_generation("gen-b", Some(Arc::new(|| "gen-b".to_string())));
    assert!(!state.auth_latched(), "rotation did not release the latch");
    let http = crate::http::FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/home:me:branches:foo-2.0/_config",
        200,
        "config-text",
    );
    let client = crate::test_support::test_obs_client(&http);
    let result = ops
        .execute_resolved(
            &scope(),
            &BrokerOp::PrjconfShow,
            &ScopedExecution {
                http: &http,
                client: &client,
                instance_url: "https://api.opensuse.org",
                file_config: &config,
                config: &config,
            },
        )
        .expect("rotated credential is presented and succeeds");
    assert_eq!(result["config"], "config-text");
    assert!(!crate::error::auth_rejection_noted());
}

#[test]
fn gitea_auth_latch_binds_generation_and_refuses_only_gitea_operations() {
    // A rejected Gitea token latches like OBS, bound to the
    // credential generation: Gitea-presenting operations
    // refuse locally instead of re-presenting it, pure OBS
    // operations are unaffected, and rotation releases it.
    let state = Arc::new(BrokerState::default());
    state.set_credential_generation("gen-a", Some(Arc::new(|| "gen-a".to_string())));
    let resolved = state.resolve_credential_generation();
    state.trip_gitea_auth_latch_for_resolved(&resolved);
    assert!(state.gitea_auth_latched());
    assert!(!state.auth_latched(), "Gitea rejection latched OBS");
    let mut ops = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
    let err = ops
        .execute(&scope(), &BrokerOp::Checkout)
        .expect_err("latched Gitea token refuses locally");
    assert!(err.contains("Gitea"), "{err}");
    assert!(
        ops.auth_refusal(&scope(), &BrokerOp::PrjconfShow).is_none(),
        "pure OBS operation refused by the Gitea latch"
    );
    for op in [
        BrokerOp::Commit {
            message: "m".to_string(),
        },
        BrokerOp::GateStampIdentity {
            tree: "tree".to_string(),
        },
    ] {
        assert!(
            ops.auth_refusal(&leap_scope(BrokerArm::LeapGitea), &op)
                .is_some_and(|refusal| refusal.contains("Gitea")),
            "{op:?} not refused by the Gitea latch"
        );
    }
    // The boundary sync reports a Gitea-only rejection as
    // current, so the breaker trips and its probe interval
    // bounds re-presentation; a routine poll clear proved
    // against a pre-rejection snapshot cannot release it.
    let stamp = state.set_credential_generation("gen-a", Some(Arc::new(|| "gen-a".to_string())));
    assert!(
        matches!(
            state.sync_auth_latch("gen-a", stamp),
            AuthLatchSync::CurrentRejected { .. }
        ),
        "Gitea-only rejection read unlatched at sync"
    );
    state.set_credential_generation("gen-b", Some(Arc::new(|| "gen-b".to_string())));
    assert!(
        !state.gitea_auth_latched(),
        "rotation did not release the Gitea latch"
    );
    // A breaker clear after a successful probe also releases
    // it, so recovery is one bounded re-presentation, never
    // a retry loop: it re-latches if still rejected.
    let resolved = state.resolve_credential_generation();
    state.trip_gitea_auth_latch_for_resolved(&resolved);
    assert!(state.gitea_auth_latched());
    let snapshot = state.auth_latch_snapshot();
    assert!(state.clear_auth_latch_if_unchanged(snapshot).is_some());
    assert!(
        !state.gitea_auth_latched(),
        "breaker clear kept the Gitea latch"
    );
}

#[test]
fn transport_auth_failure_latches_gitea_and_obs() {
    // Checkout/commit present both credentials; an auth
    // failure there cannot be attributed to one side, so
    // both latch (fail closed) instead of neither.
    let obs = std::cell::Cell::new(false);
    let gitea = std::cell::Cell::new(false);
    let _ = note_transport_auth(
        &obs,
        &gitea,
        geectl::error::GeectlError::new(geectl::error::ErrorKind::AuthFailed, "401".to_string()),
    );
    assert!(obs.get() && gitea.get());
    let obs = std::cell::Cell::new(false);
    let gitea = std::cell::Cell::new(false);
    let _ = note_gitea_auth(
        &gitea,
        geectl::error::GeectlError::new(
            geectl::error::ErrorKind::MissingCredentials,
            "no token".to_string(),
        ),
    );
    assert!(gitea.get() && !obs.get());
    let gitea = std::cell::Cell::new(false);
    let _ = note_gitea_auth(
        &gitea,
        geectl::error::GeectlError::new(geectl::error::ErrorKind::NotFound, "missing".to_string()),
    );
    assert!(!gitea.get(), "non-auth failure latched");
}

#[test]
fn broker_refuses_non_ssh_credentials_and_latches() {
    // The broker re-resolves the daemon credential per
    // operation: a password pair, an API key, a bare key,
    // a blank-username Signature, or no credential refuses
    // before presentation and latches, exactly like an OBS
    // authentication failure. Only a Signature credential
    // with a username passes, unlatching nothing.
    for credentials in [
        geectl::auth::Credentials::Basic {
            username: "alice".to_string(),
            password: "secret".into(),
        },
        geectl::auth::Credentials::Bearer {
            token: "token".into(),
        },
        geectl::auth::Credentials::SshKey {
            path: "id_ed25519".into(),
        },
        geectl::auth::Credentials::Signature {
            username: "  ".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
        geectl::auth::Credentials::None,
    ] {
        let cell = std::cell::Cell::new(false);
        let err = policy_checked_obs_credentials(credentials, &cell)
            .expect_err("non-SSH credential must refuse at the broker");
        assert!(cell.get(), "refusal latches: {err}");
        assert!(!err.contains("secret"), "{err}");
        assert!(!err.contains("token"), "{err}");
    }
    let cell = std::cell::Cell::new(false);
    let passed = policy_checked_obs_credentials(
        geectl::auth::Credentials::Signature {
            username: "alice".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
        &cell,
    )
    .expect("Signature credential passes");
    assert!(matches!(
        passed,
        geectl::auth::Credentials::Signature { .. }
    ));
    assert!(!cell.get());
}

#[test]
fn broker_serves_only_the_stamped_token() {
    // ShortWorkdir: the broker socket address must fit
    // sockaddr_un however long the checkout path is.
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handle = serve(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::clone(&seen),
        }),
    )
    .unwrap();
    let socket = dir.path().join(BROKER_SOCKET_FILE);
    let result = call_at(&socket, "token-1", &BrokerOp::Branch).unwrap();
    assert_eq!(result["op"], "branch");
    assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_err());
    assert!(
        call_at(&socket, "token-1", &BrokerOp::MaintenanceBranch).is_err(),
        "an out-of-scope operation refuses before the executor"
    );
    assert_eq!(seen.lock().unwrap().as_slice(), ["branch"]);
    // The socket is owner-only, not the umask mode.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    handle.stop();
}

#[test]
fn broker_waits_for_a_request_on_a_nonblocking_accepted_socket() {
    // The listener is nonblocking so the serve loop can poll
    // the stop flag and the deadline. On macOS an accepted
    // socket inherits that mode, so a request read issued
    // before the client's first bytes arrive fails with
    // WouldBlock (EAGAIN) instead of waiting out the read
    // timeout. Simulate the inherited mode directly: a
    // nonblocking server end whose peer writes only after a
    // delay. The broker must wait for the request, execute
    // it, and answer -- never refuse it as unreadable.
    let (server, client) = UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut ops = FakeOps {
        seen: Arc::clone(&seen),
    };
    let serving = BrokerServing::default();
    let state = BrokerState::default();
    let scope = scope();
    std::thread::scope(|threads| {
        threads.spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let request = BrokerRequest {
                token: "token-1".to_string(),
                op: BrokerOp::Branch,
            };
            let _ = writeln!(writer, "{}", serde_json::to_string(&request).unwrap());
        });
        handle_connection(
            server,
            &scope,
            "token-1",
            &mut ops,
            &serving,
            &state,
            Instant::now(),
            Duration::from_secs(30),
        );
    });
    let mut line = String::new();
    BufReader::new(&client).read_line(&mut line).unwrap();
    let response: BrokerResponse = serde_json::from_str(&line).unwrap();
    assert!(response.ok, "broker refused a delayed request: {line}");
    assert_eq!(seen.lock().unwrap().as_slice(), ["branch"]);
}

#[test]
fn safe_gate_refuses_mutating_ops_and_keeps_reads() {
    use crate::live_gate::LiveGate;
    let scope = scope();
    for gate in [LiveGate::KillSwitch, LiveGate::DryRun, LiveGate::ReportOnly] {
        assert!(
            authorize_at(&scope, &BrokerOp::Branch, gate).is_err(),
            "{gate:?}"
        );
        assert!(
            authorize_at(
                &scope,
                &BrokerOp::Commit {
                    message: "x".to_string()
                },
                gate
            )
            .is_err(),
            "{gate:?}"
        );
        assert!(
            authorize_at(&scope, &BrokerOp::PrjconfShow, gate).is_ok(),
            "{gate:?}"
        );
    }
    assert!(authorize_at(&scope, &BrokerOp::Branch, LiveGate::Testing).is_ok());
    assert!(authorize_at(&scope, &BrokerOp::Branch, LiveGate::Live).is_ok());
    // A testing stamp never upgrades under a live gate for
    // filing, but its mutating work stands; a dry stamp
    // refuses mutation even when the current gate is live.
    let mut dry = scope.clone();
    dry.mode = Some(LiveGate::DryRun);
    // The refusal names the effective gate, not the
    // daemon: a dry-run stamp on a live daemon refuses
    // because the effective gate is dry-run.
    let err = authorize_at(&dry, &BrokerOp::Branch, LiveGate::Live)
        .expect_err("dry stamp refuses mutation under a live gate");
    assert!(
        err.contains("effective gate is dry-run"),
        "refusal does not name the effective gate: {err}"
    );
    assert!(
        !err.contains("daemon is in"),
        "refusal charges the daemon with the stamp's gate: {err}"
    );
    let err = authorize_at(&scope, &BrokerOp::Branch, LiveGate::DryRun)
        .expect_err("live stamp refuses mutation under a dry gate");
    assert!(
        err.contains("effective gate is dry-run"),
        "refusal does not name the effective gate: {err}"
    );
}

#[test]
fn gate_flip_binds_a_running_broker() {
    use crate::live_gate::LiveGate;
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::new(BrokerState::new(LiveGate::Live));
    let handle = serve_with_state(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::clone(&seen),
        }),
        Arc::clone(&state),
    )
    .unwrap();
    let socket = dir.path().join(BROKER_SOCKET_FILE);
    assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_ok());
    state.set_gate(LiveGate::KillSwitch);
    assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_err());
    assert!(call_at(&socket, "token-1", &BrokerOp::PrjconfShow).is_ok());
    assert_eq!(seen.lock().unwrap().as_slice(), ["branch", "prjconf-show"]);
    handle.stop();
}

#[test]
fn cycle_reset_never_loosens_a_published_restriction() {
    // The cycle gate and the published restriction are
    // separate: resetting the cycle toward live releases
    // a cycle-forced kill switch, but a restriction an
    // API reload published stands until restart.
    use crate::live_gate::LiveGate;
    let state = BrokerState::new(LiveGate::Live);
    state.tighten_gate(LiveGate::DryRun);
    assert_eq!(state.gate(), LiveGate::DryRun);
    state.set_gate(LiveGate::Live);
    assert_eq!(state.gate(), LiveGate::DryRun);
    state.set_gate(LiveGate::KillSwitch);
    assert_eq!(state.gate(), LiveGate::KillSwitch);
    state.set_gate(LiveGate::Live);
    assert_eq!(state.gate(), LiveGate::DryRun);
}

#[test]
fn trust_restriction_tightens_only_and_binds_the_snapshot() {
    // A published trust flip binds the running cycle:
    // the snapshot token drains under human updater and
    // holds cleanup under audit mutations, a later
    // looser publication never loosens it, and the
    // releaser surface is never restricted here (its
    // operator switch moves it both ways).
    use crate::config::{TrustMode, TrustSettings};
    use crate::live_gate::LiveGate;
    let state = BrokerState::new(LiveGate::Live);
    let snapshot = TrustSettings::default();
    assert_eq!(state.effective_trust(snapshot), snapshot);
    let mut flipped = snapshot;
    flipped.updater = TrustMode::Human;
    flipped.mutations = TrustMode::Audit;
    flipped.review = TrustMode::Human;
    flipped.notify = TrustMode::Human;
    flipped.unknown = TrustMode::Audit;
    flipped.releaser = TrustMode::Human;
    state.tighten(LiveGate::Live, flipped);
    let effective = state.effective_trust(snapshot);
    assert_eq!(effective.updater, TrustMode::Human);
    assert_eq!(effective.mutations, TrustMode::Audit);
    assert_eq!(effective.review, TrustMode::Human);
    assert_eq!(effective.notify, TrustMode::Human);
    assert_eq!(effective.unknown, TrustMode::Audit);
    assert_eq!(
        effective.releaser, snapshot.releaser,
        "releaser keeps its switch mechanism, never the restriction"
    );
    // A looser republication (a stale boundary read)
    // never loosens the restriction.
    state.tighten(LiveGate::Live, TrustSettings::all_agent());
    assert_eq!(state.effective_trust(snapshot), effective);
    // The capability token binds through the same
    // restriction: human updater drains, audit
    // mutations hold cleanup and rebuilds.
    let config = crate::config::Config {
        kill_switch: false,
        report_only: false,
        dry_run: false,
        ..crate::config::Config::default()
    };
    let may_act =
        crate::live_gate::MayAct::resolve(&config, &crate::dry_run::DryRun::new(false), false);
    assert!(may_act.may_file());
    let restricted = state.restrict_may_act(may_act);
    assert!(restricted.drains(), "human updater flip drains");
    assert!(!restricted.may_file(), "human updater flip files nothing");
    assert!(!restricted.may_enforce_cleanup());
    assert!(!restricted.may_trigger_rebuilds());
}

#[test]
fn abandon_waits_for_an_in_flight_operation() {
    struct SlowOps {
        started: Arc<Mutex<bool>>,
    }
    impl BrokerOps for SlowOps {
        fn execute(
            &mut self,
            _scope: &BrokerScope,
            _op: &BrokerOp,
        ) -> Result<serde_json::Value, String> {
            *self.started.lock().unwrap() = true;
            std::thread::sleep(Duration::from_millis(400));
            Ok(serde_json::json!({"op": "branch"}))
        }
    }
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let started = Arc::new(Mutex::new(false));
    let handle = serve(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(SlowOps {
            started: Arc::clone(&started),
        }),
    )
    .unwrap();
    register("opencode-quiesce-1", &handle);
    let socket = dir.path().join(BROKER_SOCKET_FILE);
    let caller = std::thread::spawn(move || call_at(&socket, "token-1", &BrokerOp::Branch));
    while !*started.lock().unwrap() {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(in_flight("opencode-quiesce-1"));
    // A short bound reports unconfirmed while the mutation
    // still executes; the full abandon quiesces.
    assert!(!abandon_with_timeout(
        "opencode-quiesce-1",
        Duration::from_millis(50)
    ));
    assert!(
        in_flight("opencode-quiesce-1"),
        "unconfirmed abandon keeps the entry"
    );
    assert!(
        abandon("opencode-quiesce-1"),
        "retry quiesces the same operation"
    );
    assert!(caller.join().unwrap().is_ok());
    assert!(!in_flight("opencode-quiesce-1"));
}

#[test]
fn begin_counts_first_bails_after_stop_and_guard_releases_on_panic() {
    // Increment first, recheck after: an operation that
    // began before the stop is counted until its guard
    // drops (abandon quiesces on it), one beginning after
    // the stop/generation bump bails uncounted, and a
    // panic through the guard never leaks the count.
    let serving = BrokerServing::default();
    let generation = serving.generation.load(Ordering::SeqCst);
    let guard = serving
        .begin(generation, Instant::now(), Duration::from_secs(30))
        .expect("begins before the stop");
    assert_eq!(serving.in_flight.load(Ordering::SeqCst), 1);
    assert!(!serving.quiesce(Duration::from_millis(20)));
    serving.request_stop();
    assert!(
        serving
            .begin(generation, Instant::now(), Duration::from_secs(30))
            .is_none(),
        "begin after the abandon bump must bail"
    );
    assert_eq!(
        serving.in_flight.load(Ordering::SeqCst),
        1,
        "the bailed begin uncounts itself"
    );
    drop(guard);
    assert!(serving.quiesce(Duration::from_millis(20)));
    let serving = BrokerServing::default();
    let generation = serving.generation.load(Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = serving
            .begin(generation, Instant::now(), Duration::from_secs(30))
            .expect("begins");
        panic!("executor died");
    }));
    assert!(panicked.is_err());
    assert_eq!(serving.in_flight.load(Ordering::SeqCst), 0);
}

#[test]
fn mint_token_is_64_hex_chars_and_unique() {
    let a = mint_token().unwrap();
    let b = mint_token().unwrap();
    assert_eq!(a.len(), 64);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
}

#[test]
fn authorize_decides_branch_operations_from_the_arm() {
    // The Gitea arm carries a release project as its
    // specified-repository baseline and gains no OBS
    // maintenance branch from that presence.
    let gitea = leap_scope(BrokerArm::LeapGitea);
    assert!(authorize(&gitea, &BrokerOp::MaintenanceBranch).is_err());
    assert!(authorize(&gitea, &BrokerOp::Branch).is_err());
    assert!(authorize(&gitea, &BrokerOp::EnsureSpecifiedRepository).is_ok());
    assert!(
        authorize(
            &gitea,
            &BrokerOp::ListRepositories {
                project: ScopeProject::Release
            }
        )
        .is_ok()
    );
    assert!(
        authorize(
            &gitea,
            &BrokerOp::SourceFiles {
                project: ScopeProject::Devel
            }
        )
        .is_err()
    );
    let obs = sle_scope();
    assert!(authorize(&obs, &BrokerOp::MaintenanceBranch).is_ok());
    assert!(authorize(&obs, &BrokerOp::Branch).is_err());
    // A scope whose fields disagree with its arm never
    // validates, so both branch operations can never be
    // authorized together.
    let mut both = scope();
    both.release_project = Some("SUSE:SLE-15-SP6:Update".to_string());
    assert!(both.validate().is_err());
    assert!(authorize(&both, &BrokerOp::Branch).is_err());
    let mut leap_with_devel = leap_scope(BrokerArm::LeapGitea);
    leap_with_devel.devel_project = Some("devel:languages:python".to_string());
    assert!(leap_with_devel.validate().is_err());
}

#[test]
fn gate_stamp_identity_authorizes_only_a_tree_key_and_a_stamped_fork() {
    // The worker names only the tree: a malformed tree
    // refuses before any read, on every arm. The fork is
    // scope state, stamped exactly on the Gitea arm: a
    // Gitea scope without one, and an OBS scope carrying
    // one, never validate.
    let tree = "a".repeat(64);
    for scope in [scope(), sle_scope(), leap_scope(BrokerArm::LeapGitea)] {
        assert!(authorize(&scope, &BrokerOp::GateStampIdentity { tree: tree.clone() }).is_ok());
        assert!(
            authorize(
                &scope,
                &BrokerOp::GateStampIdentity {
                    tree: "not-a-tree".to_string()
                }
            )
            .is_err()
        );
        // The gate key is lowercase hex: an uppercase tree
        // is not a tree key collect would accept.
        assert!(
            authorize(
                &scope,
                &BrokerOp::GateStampIdentity {
                    tree: "A".repeat(64)
                }
            )
            .is_err()
        );
    }
    let mut no_fork = leap_scope(BrokerArm::LeapGitea);
    no_fork.gitea_fork = None;
    assert!(no_fork.validate().is_err());
    let mut obs_fork = scope();
    obs_fork.gitea_fork = Some(GiteaForkScope {
        owner: "scarabeus_iv".to_string(),
        repo: "foo".to_string(),
        branch: "foo-leap-16.0".to_string(),
    });
    assert!(obs_fork.validate().is_err());
    let mut no_branch_package = scope();
    no_branch_package.branch_package = "a/b".to_string();
    assert!(no_branch_package.validate().is_err());
}

#[test]
fn executor_source_files_returns_the_unexpanded_srcmd5() {
    // build-display binds to the unexpanded srcmd5; the
    // broker returns it so workers never parse checkout
    // internals for the committed revision.
    let dir = crate::test_support::test_tempdir().unwrap();
    let srcmd5 = "a".repeat(32);
    let spec_md5 = "f".repeat(32);
    let body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{srcmd5}\"><entry name=\"foo.spec\" md5=\"{spec_md5}\" size=\"100\" mtime=\"1700000000\"/></directory>"
    );
    let base = "https://api.opensuse.org/source/home:me:branches:foo-2.0/foo";
    let http = crate::http::FakeHttpClient::new().with(base, &body);
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let result = execute_broker(
        &mut ops,
        &scope(),
        &http,
        &BrokerOp::SourceFiles {
            project: ScopeProject::Branch,
        },
    )
    .unwrap();
    assert_eq!(result["srcmd5"], srcmd5);
    assert_eq!(result["files"][0]["name"], "foo.spec");
}

#[test]
fn executor_gate_stamp_identity_captures_the_stamped_branch() {
    // The OBS capture reads the stamped branch
    // project/package bracketed daemon-side and returns
    // the leaf's document: the expanded srcmd5 keyed by
    // the branch package, no reason. A tree OBS does not
    // hold returns the unproven document, never an
    // identity.
    let dir = crate::test_support::test_tempdir().unwrap();
    let srcmd5 = "a".repeat(32);
    let spec_md5 = "f".repeat(32);
    let body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{srcmd5}\"><entry name=\"foo.spec\" md5=\"{spec_md5}\" size=\"100\" mtime=\"1700000000\"/></directory>"
    );
    let base = "https://api.opensuse.org/source/home:me:branches:foo-2.0/foo";
    let http = crate::http::FakeHttpClient::new()
        .with(base, &body)
        .with(&format!("{base}?expand=1"), &body);
    let tree = crate::queue::QueueEntry::gate_tree_key(
        &[(("foo.spec".to_string()), spec_md5.clone())]
            .into_iter()
            .collect(),
    );
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let result = execute_broker(
        &mut ops,
        &scope(),
        &http,
        &BrokerOp::GateStampIdentity { tree },
    )
    .unwrap();
    assert_eq!(result["source_revs"]["foo"], srcmd5);
    assert!(result["gitea_head_sha"].is_null());
    assert!(result["reason"].is_null(), "{result}");
    let result = execute_broker(
        &mut ops,
        &scope(),
        &http,
        &BrokerOp::GateStampIdentity {
            tree: "b".repeat(64),
        },
    )
    .unwrap();
    assert!(result["source_revs"].as_object().unwrap().is_empty());
    assert!(
        result["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("does not hold this tree")),
        "{result}"
    );
}

#[test]
fn executor_gate_stamp_identity_gitea_unproven_without_a_token() {
    // The Gitea capture resolves the fork from the scope
    // and the token daemon-side; with no token resolving
    // for the stamped instance it returns the unproven
    // document instead of guessing a head.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = crate::http::FakeHttpClient::new();
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let result = execute_broker(
        &mut ops,
        &leap_scope(BrokerArm::LeapGitea),
        &http,
        &BrokerOp::GateStampIdentity {
            tree: "a".repeat(64),
        },
    )
    .unwrap();
    assert!(result["source_revs"].as_object().unwrap().is_empty());
    assert!(result["gitea_head_sha"].is_null());
    assert!(result["reason"].is_string(), "{result}");
}

#[test]
fn checkout_path_is_the_encoded_geectl_target() {
    // A colon branch project lands under the percent-encoded
    // segment geectl creates, and commit derives the same
    // path from the same helper.
    let ops = GeectlBrokerOps::new(PathBuf::from("/work-host"));
    let path = ops.checkout_path(&scope()).unwrap();
    assert_eq!(
        path,
        PathBuf::from("/work-host/checkout/home%3Ame%3Abranches%3Afoo-2.0/foo")
    );
}

#[test]
fn broker_dirs_refuse_preplanted_symlinks() {
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let outside = crate::test_support::test_tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join(CHECKOUT_DIR)).unwrap();
    assert!(ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).is_err());
    // Serving refuses the spawn over the planted symlink
    // instead of writing through it.
    let served = serve(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::new(Mutex::new(Vec::new())),
        }),
    );
    assert!(served.is_err());
    // A daemon-created directory verifies, and a later
    // symlink swap at a nested component refuses.
    std::fs::remove_file(dir.path().join(CHECKOUT_DIR)).unwrap();
    let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
    std::os::unix::fs::symlink(outside.path(), checkout.join("home%3Ame")).unwrap();
    assert!(verify_contained_dir(dir.path(), &checkout.join("home%3Ame")).is_err());
    let rpms = ensure_broker_dir(dir.path(), Path::new(RPMS_DIR)).unwrap();
    assert!(verify_contained_dir(dir.path(), &rpms).is_ok());
    // A pre-planted symlink at the intermediate encoded
    // project segment refuses the spawn: the daemon
    // creates and verifies that directory too, so a
    // checkout can never write through it outside the
    // workdir.
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
    std::os::unix::fs::symlink(
        outside.path(),
        checkout.join("home%3Ame%3Abranches%3Afoo-2.0"),
    )
    .unwrap();
    let served = serve(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::new(Mutex::new(Vec::new())),
        }),
    );
    assert!(served.is_err());
    assert!(
        !outside.path().join("foo").exists(),
        "nothing written outside"
    );
}

#[test]
fn git_destination_binding_refuses_repointed_origin_and_executable_config() {
    let scmsync = "https://src.opensuse.org/pool/foo.git#factory";
    let good: Vec<(String, String)> = [
        ("core.repositoryformatversion", "0"),
        ("core.bare", "false"),
        ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("branch.factory.remote", "origin"),
        ("branch.factory.merge", "refs/heads/factory"),
        ("geectl.project", "home:me:branches:foo-2.0"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert!(verify_git_destination(&good, Some("factory"), Some(scmsync)).is_ok());
    // Repointed origin: the daemon credential must not push
    // to another repository on the same instance.
    let mut repointed = good.clone();
    repointed[2].1 = "https://src.opensuse.org/pool/other.git".to_string();
    assert!(verify_git_destination(&repointed, Some("factory"), Some(scmsync)).is_err());
    // Repointed upstream branch.
    let mut upstream = good.clone();
    upstream[5].1 = "refs/heads/main".to_string();
    assert!(verify_git_destination(&upstream, Some("factory"), Some(scmsync)).is_err());
    // A second push URL is a second destination.
    let mut pushurl = good.clone();
    pushurl.push((
        "remote.origin.pushurl".to_string(),
        "https://src.opensuse.org/pool/other.git".to_string(),
    ));
    assert!(verify_git_destination(&pushurl, Some("factory"), Some(scmsync)).is_err());
    // Executable config surfaces refuse on either backend.
    for key in [
        "core.fsmonitor",
        "core.sshcommand",
        "core.gitproxy",
        "credential.https://src.opensuse.org.helper",
        "url.https://example.com/.insteadof",
        "include.path",
        "filter.evil.clean",
        "diff.evil.textconv",
        "merge.evil.driver",
    ] {
        let mut entries = good.clone();
        entries.push((key.to_string(), "/tmp/evil".to_string()));
        assert!(
            verify_git_destination(&entries, Some("factory"), Some(scmsync)).is_err(),
            "{key} must refuse"
        );
        assert!(
            verify_git_destination(&entries, None, None).is_err(),
            "{key} must refuse on the OBS backend too"
        );
    }
    // An OBS-native package carries no remote at all.
    assert!(verify_git_destination(&good, None, None).is_err());
    let obs_native: Vec<(String, String)> = good
        .iter()
        .filter(|(key, _)| !key.starts_with("remote.") && !key.starts_with("branch."))
        .cloned()
        .collect();
    assert!(verify_git_destination(&obs_native, None, None).is_ok());
    // Every scmsync shape geectl checkout accepts binds
    // the clone URL and tracked branch it cloned: the
    // query is not part of the origin, and the tracked
    // branch comes from the fragment or the
    // `trackingbranch` query.
    let main_entries: Vec<(String, String)> = [
        ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("branch.main.remote", "origin"),
        ("branch.main.merge", "refs/heads/main"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    for shape in [
        "https://src.opensuse.org/pool/foo.git?trackingbranch=main",
        "https://src.opensuse.org/pool/foo.git?trackingbranch=main#",
        "https://src.opensuse.org/pool/foo.git?trackingbranch=other#main",
        "https://src.opensuse.org/pool/foo.git?subdir=pkg#main",
        "https://src.opensuse.org/pool/foo.git#main",
    ] {
        assert!(
            verify_git_destination(&main_entries, Some("main"), Some(shape)).is_ok(),
            "{shape} must bind origin + upstream main"
        );
    }
    // A query-only scmsync still refuses a repointed
    // upstream: the tracked branch is bound, not the
    // worker's current branch.
    let mut evil = main_entries.clone();
    evil[3].1 = "refs/heads/evil".to_string();
    assert!(
        verify_git_destination(
            &evil,
            Some("main"),
            Some("https://src.opensuse.org/pool/foo.git?trackingbranch=main")
        )
        .is_err()
    );
    // No branch named: nothing binds the push branch, so
    // commit refuses instead of pushing the worker's
    // arbitrary local branch.
    let err = verify_git_destination(
        &main_entries,
        Some("main"),
        Some("https://src.opensuse.org/pool/foo.git"),
    )
    .unwrap_err();
    assert!(err.contains("names no branch"), "{err}");
    // Pins refuse from the derivation, abbreviated,
    // SHA-256 and tracking-branch forms alike: a pinned
    // checkout has no branch to push to.
    for shape in [
        "https://src.opensuse.org/pool/foo.git#e490820".to_string(),
        format!(
            "https://src.opensuse.org/pool/foo.git?trackingbranch=main#{}",
            "a".repeat(40)
        ),
        format!(
            "https://src.opensuse.org/pool/foo.git?trackingbranch=main#{}",
            "b".repeat(64)
        ),
    ] {
        let err = verify_git_destination(&main_entries, Some("main"), Some(&shape)).unwrap_err();
        assert!(err.contains("pins commit"), "{shape}: {err}");
    }
    // An encoded fragment branch binds decoded.
    let feature_entries: Vec<(String, String)> = [
        ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
        ("branch.feature/x.remote", "origin"),
        ("branch.feature/x.merge", "refs/heads/feature/x"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert!(
        verify_git_destination(
            &feature_entries,
            Some("feature/x"),
            Some("https://src.opensuse.org/pool/foo.git#feature%2Fx")
        )
        .is_ok()
    );
}

#[test]
fn git_config_reads_a_real_checkout_and_refuses_alternates() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let checkout = dir.path().join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "--quiet", "-b", "factory"])
        .current_dir(&checkout)
        .output()
        .unwrap();
    assert!(init.status.success());
    for (key, value) in [
        ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
        ("branch.factory.remote", "origin"),
        ("branch.factory.merge", "refs/heads/factory"),
    ] {
        let set = std::process::Command::new("git")
            .args(["config", "--local", key, value])
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert!(set.status.success());
    }
    let entries = git_config_entries(&checkout).unwrap();
    assert_eq!(git_current_branch(&checkout).unwrap(), "factory");
    assert!(
        verify_git_destination(
            &entries,
            Some("factory"),
            Some("https://src.opensuse.org/pool/foo.git#factory")
        )
        .is_ok()
    );
    assert!(verify_git_dir(&checkout).is_ok());
    let info = checkout.join(".git").join("objects").join("info");
    std::fs::create_dir_all(&info).unwrap();
    std::fs::write(info.join("alternates"), "/elsewhere/objects\n").unwrap();
    assert!(verify_git_dir(&checkout).is_err());
}

#[test]
fn git_config_entries_refuses_an_oversized_config() {
    // The config is worker-writable: a planted oversized
    // value refuses at the size bound, which caps the
    // listing read instead of collecting it whole first.
    let dir = crate::test_support::test_tempdir().unwrap();
    let checkout = dir.path().join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "--quiet", "-b", "factory"])
        .current_dir(&checkout)
        .output()
        .unwrap();
    assert!(init.status.success());
    let config = checkout.join(".git").join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!("[user]\n\tname = {}\n", "x".repeat(1_100_000)));
    std::fs::write(&config, text).unwrap();
    let error = git_config_entries(&checkout).unwrap_err();
    assert!(
        error.contains("exceeds the broker size bound"),
        "oversized config refuses at the bound: {error}"
    );
}

#[test]
fn transport_carries_token_and_ssh_key_and_drops_out_of_scope_token() {
    let transport = transport_from_credentials(
        Some(geectl::auth::Credentials::Bearer {
            token: "tok".into(),
        }),
        geectl::auth::Credentials::SshKey {
            path: PathBuf::from("/keys/id"),
        },
        "https://src.opensuse.org".to_string(),
    )
    .unwrap();
    assert!(transport.token.as_ref().is_some_and(|t| *t == "tok"));
    assert_eq!(transport.ssh_key.as_deref(), Some(Path::new("/keys/id")));
    // Key-only is a transport: an SSH origin authenticates
    // with the key where no token is configured.
    let key_only = transport_from_credentials(
        None,
        geectl::auth::Credentials::SshKey {
            path: PathBuf::from("/keys/id"),
        },
        "https://src.opensuse.org".to_string(),
    )
    .unwrap();
    assert!(key_only.token.is_none());
    assert!(key_only.ssh_key.is_some());
    assert!(
        transport_from_credentials(
            None,
            geectl::auth::Credentials::None,
            "https://src.opensuse.org".to_string()
        )
        .is_none()
    );
    assert!(token_covers_clone_url(
        "https://src.opensuse.org",
        "https://src.opensuse.org/pool/foo.git"
    ));
    assert!(!token_covers_clone_url(
        "https://src.opensuse.org",
        "https://forge.example/pool/foo.git"
    ));
    assert!(!token_covers_clone_url(
        "https://src.opensuse.org",
        "http://src.opensuse.org/pool/foo.git"
    ));
}

#[test]
fn plain_transport_scope_is_the_default_instance_only() {
    // Synthesized default and configured default both read
    // the plain scope as fallback; a configured
    // non-default alias never does.
    let mut scope = scope();
    assert!(plain_scope_allowed(&scope));
    scope.instance_alias_configured = true;
    assert!(plain_scope_allowed(&scope), "configured default");
    scope.instance_is_default = false;
    assert!(!plain_scope_allowed(&scope), "configured non-default");
    assert!(scope.validate().is_ok());
    // A non-default scope with no configured alias has no
    // strict scope to resolve and never validates.
    scope.instance_alias_configured = false;
    assert!(scope.validate().is_err());
}

#[test]
fn register_replacement_stops_the_replaced_broker() {
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let first = serve(
        dir.path(),
        scope(),
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::clone(&seen),
        }),
    )
    .unwrap();
    register("opencode-1", &first);
    let socket = dir.path().join(BROKER_SOCKET_FILE);
    assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_ok());
    // A replacement broker for the same run stops the first:
    // its token no longer executes, and abandon stops the
    // replacement.
    let second = serve(
        dir.path(),
        scope(),
        "token-2".to_string(),
        Duration::from_secs(30),
        Box::new(FakeOps {
            seen: Arc::clone(&seen),
        }),
    )
    .unwrap();
    register("opencode-1", &second);
    assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_err());
    assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_ok());
    abandon("opencode-1");
    assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_err());
    assert_eq!(seen.lock().unwrap().as_slice(), ["branch", "branch"]);
}

#[test]
fn register_replacement_keeps_a_busy_replaced_broker_visible() {
    // Replacing a busy broker with an idle one stops the
    // replaced broker, but its in-flight operation still
    // counts: in_flight sees it and try_abandon cannot
    // confirm quiescence until it finishes. Once it
    // finishes, a later registration prunes the stopped
    // entries instead of accumulating them.
    let run = "opencode-replaced-busy-1076";
    let dir = crate::test_support::ShortWorkdir::new("broker");
    let (_busy, socket, token, started, release) = serve_slow_test_broker(dir.path(), run);
    let caller = std::thread::spawn(move || call_at(&socket, token, &BrokerOp::Branch));
    while !started.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let replacement_dir = crate::test_support::ShortWorkdir::new("broker-repl");
    let (_replacement, _socket, _token) = serve_test_broker(replacement_dir.path(), run);
    let busy_visible = in_flight(run);
    let confirmed = try_abandon(run);
    let still_registered = registered(run);
    release.store(true, Ordering::SeqCst);
    assert!(caller.join().unwrap().is_ok());
    assert!(
        busy_visible,
        "replaced broker's in-flight operation invisible"
    );
    assert!(
        !confirmed,
        "try_abandon confirmed beside the replaced broker's operation"
    );
    assert!(still_registered, "busy replaced broker forgotten");
    assert!(try_abandon(run), "quiesced run does not confirm");
    let third_dir = crate::test_support::ShortWorkdir::new("broker-third");
    let (_third, _socket, _token) = serve_test_broker(third_dir.path(), run);
    let entries = BROKERS
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, ..)| id == run)
        .count();
    assert_eq!(entries, 1, "stopped quiescent entries accumulate");
    assert!(abandon(run));
    assert!(!registered(run));
}

/// Canned OBS for the stamped branch package: meta (with
/// an optional scmsync), obsinfo absent, a one-file
/// listing, the spec download, and the commit
/// validate/upload/final/open-requests answers.
fn broker_http(scmsync: Option<&str>) -> crate::http::FakeHttpClient {
    let branch = "home:me:branches:foo-2.0";
    let base = format!("https://api.opensuse.org/source/{branch}/foo");
    let meta = match scmsync {
        Some(url) => {
            format!("<package name=\"foo\" project=\"{branch}\"><scmsync>{url}</scmsync></package>")
        }
        None => format!("<package name=\"foo\" project=\"{branch}\"></package>"),
    };
    let probe = crate::http::FakeHttpClient::new();
    let search_url = {
        let client = crate::test_support::test_obs_client(&probe);
        client.package_requests_search_url(branch, "foo").unwrap()
    };
    crate::http::FakeHttpClient::new()
        .with(&format!("{base}/_meta"), &meta)
        .with_status(&format!("{base}/_scmsync.obsinfo"), 404, "")
        .with(
            &base,
            "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
             <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
             </directory>",
        )
        .with(&format!("{base}/foo.spec?rev=1"), "Name: foo\n")
        .with_post(
            &format!(
                "{base}?cmd=commitfilelist&comment=test&user=test&withvalidate=1"
            ),
            "<directory error=\"missing\" name=\"foo\"><entry md5=\"967c8634c4d3e5d924ab4562b5767f13\" name=\"foo.spec\" /></directory>",
        )
        .with_put(
            &format!("{base}/foo.spec?rev=repository"),
            "<revision rev=\"repository\"><srcmd5>empty</srcmd5></revision>",
        )
        .with_put(
            &format!("{base}/_meta"),
            "<revision rev=\"repository\"><srcmd5>empty</srcmd5></revision>",
        )
        .with_post(
            &format!("{base}?cmd=commitfilelist&comment=test&user=test"),
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"2\" />",
        )
        .with(&search_url, "<collection matches=\"0\" />")
}

fn execute_broker(
    ops: &mut GeectlBrokerOps,
    scope: &BrokerScope,
    http: &crate::http::FakeHttpClient,
    op: &BrokerOp,
) -> Result<serde_json::Value, String> {
    let client = crate::test_support::test_obs_client(http);
    let config = geectl::config::Config::default();
    ops.execute_with_client(
        scope,
        op,
        &ScopedExecution {
            http,
            client: &client,
            instance_url: "https://api.opensuse.org",
            file_config: &config,
            config: &config,
        },
        &std::cell::Cell::new(false),
        &std::cell::Cell::new(false),
    )
}

#[test]
fn executor_checkout_refuses_planted_intermediate_symlink() {
    // The encoded project segment is a pre-planted symlink
    // out of the workdir: checkout refuses before the
    // server read and before any daemon-side write, and
    // nothing lands outside.
    let dir = crate::test_support::test_tempdir().unwrap();
    let outside = crate::test_support::test_tempdir().unwrap();
    let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
    std::os::unix::fs::symlink(
        outside.path(),
        checkout.join("home%3Ame%3Abranches%3Afoo-2.0"),
    )
    .unwrap();
    let http = crate::http::FakeHttpClient::new();
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let err = execute_broker(&mut ops, &scope(), &http, &BrokerOp::Checkout).unwrap_err();
    assert!(err.contains("not a real directory"), "{err}");
    assert!(
        http.authed_gets().is_empty(),
        "no server read before containment"
    );
    assert!(
        !outside.path().join("foo").exists(),
        "nothing written outside"
    );
}

#[test]
fn executor_checkout_and_commit_obs_native() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = broker_http(None);
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let result = execute_broker(&mut ops, &scope(), &http, &BrokerOp::Checkout).unwrap();
    assert_eq!(
        result["path"],
        "/work/checkout/home%3Ame%3Abranches%3Afoo-2.0/foo"
    );
    let checkout = dir
        .path()
        .join("checkout/home%3Ame%3Abranches%3Afoo-2.0/foo");
    assert_eq!(
        std::fs::read_to_string(checkout.join("foo.spec")).unwrap(),
        "Name: foo\n"
    );
    // Edit, stage (the broker commits the index state),
    // and commit through the executor.
    std::fs::write(checkout.join("foo.spec"), "Name: foo\n# comment\n").unwrap();
    let add = std::process::Command::new("git")
        .args(["add", "foo.spec"])
        .current_dir(&checkout)
        .output()
        .unwrap();
    assert!(add.status.success());
    let result = execute_broker(
        &mut ops,
        &scope(),
        &http,
        &BrokerOp::Commit {
            message: "test".to_string(),
        },
    )
    .unwrap();
    assert_eq!(result["files"], serde_json::json!(["foo.spec"]));
}

#[test]
fn executor_download_rpms_and_refuses_planted_destination() {
    let branch = "home:me:branches:foo-2.0";
    let build = format!("https://api.opensuse.org/build/{branch}/standard/x86_64/foo");
    let http = crate::http::FakeHttpClient::new()
        .with(
            &build,
            "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"9\" mtime=\"1617270174\"/><binary filename=\"rpmlint.log\" size=\"3\" mtime=\"1617270174\"/></binarylist>",
        )
        .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "rpm-bytes");
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let op = BrokerOp::DownloadRpms {
        repository: "standard".to_string(),
        arch: "x86_64".to_string(),
    };
    let result = execute_broker(&mut ops, &scope(), &http, &op).unwrap();
    assert_eq!(result["files"], serde_json::json!(["foo-1.0-1.x86_64.rpm"]));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("rpms/foo-1.0-1.x86_64.rpm")).unwrap(),
        "rpm-bytes"
    );
    // A pre-planted destination refuses the whole
    // operation instead of being overwritten or followed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let outside = crate::test_support::test_tempdir().unwrap();
    let rpms = ensure_broker_dir(dir.path(), Path::new(RPMS_DIR)).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("evil.rpm"),
        rpms.join("foo-1.0-1.x86_64.rpm"),
    )
    .unwrap();
    let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    let err = execute_broker(&mut ops, &scope(), &http, &op).unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    assert!(!outside.path().join("evil.rpm").exists());
}

/// A git-backed checkout fixture: a real repository at
/// the derived checkout path, origin and upstream bound
/// to `main` on a loopback clone URL, and the geectl
/// record naming `scmsync`.
fn git_checkout_fixture(
    scmsync: &str,
) -> (
    crate::test_support::TestTempDir,
    GeectlBrokerOps,
    crate::http::FakeHttpClient,
) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let checkout = dir
        .path()
        .join("checkout/home%3Ame%3Abranches%3Afoo-2.0/foo");
    std::fs::create_dir_all(&checkout).unwrap();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    git(&["init", "--quiet", "-b", "main"]);
    std::fs::write(checkout.join("foo.spec"), "Name: foo\n").unwrap();
    git(&["add", "foo.spec"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "base",
    ]);
    let head = git(&["rev-parse", "HEAD"]);
    for (key, value) in [
        ("remote.origin.url", "http://127.0.0.1:9/pool/foo.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("branch.main.remote", "origin"),
        ("branch.main.merge", "refs/heads/main"),
        ("geectl.apiurl", "https://api.opensuse.org"),
        ("geectl.project", "home:me:branches:foo-2.0"),
        ("geectl.package", "foo"),
        ("geectl.backend", "git"),
        ("geectl.base-rev", head.as_str()),
        ("geectl.base-srcmd5", ""),
        ("geectl.scmsync-url", scmsync),
        ("geectl.scmsync-branch", "main"),
        ("geectl.mtimes", ""),
    ] {
        git(&["config", "--local", key, value]);
    }
    let ops = GeectlBrokerOps::new(dir.path().to_path_buf());
    (dir, ops, broker_http(Some(scmsync)))
}

#[test]
fn executor_commit_binds_scmsync_shapes() {
    let commit = BrokerOp::Commit {
        message: "test".to_string(),
    };
    // Query-only scmsync: the binding accepts the origin
    // checkout cloned and upstream main, so the commit
    // reaches geectl's transport gate (an http origin
    // needs a scoped Gitea token) instead of refusing as
    // a repointed origin.
    let (_dir, mut ops, http) =
        git_checkout_fixture("http://127.0.0.1:9/pool/foo.git?trackingbranch=main");
    let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
    assert!(err.contains("Gitea token"), "{err}");
    // No-branch scmsync refuses at the binding: no branch
    // is named to push to.
    let (_dir, mut ops, http) = git_checkout_fixture("http://127.0.0.1:9/pool/foo.git");
    let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
    assert!(err.contains("names no branch"), "{err}");
    // A pinned scmsync refuses at the binding.
    let (_dir, mut ops, http) = git_checkout_fixture(&format!(
        "http://127.0.0.1:9/pool/foo.git?trackingbranch=main#{}",
        "a".repeat(40)
    ));
    let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
    assert!(err.contains("pins commit"), "{err}");
}

#[test]
fn empty_broker_token_refuses_serve_and_call() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let err = call_at(&dir.path().join("sock"), "", &BrokerOp::Checkout).unwrap_err();
    assert!(err.contains("empty"), "{err}");
    // The config allowlist judges alone, before open_for.
    let entries = vec![(
        "filter.evil.clean".to_string(),
        "touch /tmp/pwned".to_string(),
    )];
    assert!(verify_git_config_allowlist(&entries).is_err());
    let entries = vec![("core.bare".to_string(), "false".to_string())];
    assert!(verify_git_config_allowlist(&entries).is_ok());
}

#[test]
fn silent_peer_request_read_times_out_on_its_own_bound() {
    // A peer that connects and sends nothing must not hold
    // the serial broker thread until the run deadline: the
    // dedicated total read bound ends the read.
    let (server, _client) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let serving = BrokerServing {
        stop: AtomicBool::new(false),
        generation: AtomicU64::new(0),
        in_flight: AtomicUsize::new(0),
    };
    let started = Instant::now();
    let result = read_request(
        &server,
        &serving,
        0,
        started,
        Duration::from_secs(3600),
        Duration::from_millis(50),
    );
    assert_eq!(result.unwrap_err(), "broker request read timed out");
    assert_eq!(REQUEST_READ_TIMEOUT, Duration::from_secs(30));
    assert!(started.elapsed() < Duration::from_secs(5));
}
