use super::*;
use crate::queue::DedupChecks;
use crate::target::Target;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn configured_config_reads_the_config_not_a_default() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(
        &path,
        "ui_base_url: https://freshcrab.lab.example\ntrust:\n  notify: audit\n",
    )
    .unwrap();
    let config = configured_config(&path);
    assert_eq!(
        config.ui_base_url.as_deref(),
        Some("https://freshcrab.lab.example")
    );
    assert_eq!(config.trust.notify, crate::config::TrustMode::Audit);
    fs::write(&path, "dry_run: false\n").unwrap();
    assert_eq!(configured_config(&path).ui_base_url, None);
    // An unreadable config fails closed: notify human, never
    // a defaulted agent notifier on the disk fork.
    assert_eq!(
        configured_config(&dir.path().join("missing.yaml"))
            .trust
            .notify,
        crate::config::TrustMode::Human
    );
}

struct Fixture {
    queue: Mutex<Queue>,
    queue_path: String,
    path: String,
    _dir: crate::test_support::TestTempDir,
}

impl Fixture {
    fn new(text: &str) -> Self {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml").to_str().unwrap().to_string();
        fs::write(&path, text).unwrap();
        let queue_path = dir.path().join("queue").to_str().unwrap().to_string();
        let queue = Queue::open(&queue_path).unwrap();
        Self {
            queue: Mutex::new(queue),
            queue_path,
            path,
            _dir: dir,
        }
    }

    fn call(&self, action: &str, body: Value, status: u16) -> Value {
        let request = HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: format!("/api/scope{action}"),
            method: if action.is_empty() { "GET" } else { "POST" }.into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: serde_json::to_vec(&body).unwrap(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let mut replaced = false;
        let response = handle(
            &request,
            &self.path,
            &self.queue,
            &self.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            Some("127.0.0.1:1234".parse().unwrap()),
            &mut replaced,
            true,
            None,
        );
        assert_eq!(response.status, status, "{}", response.body);
        assert_eq!(replaced, action == "/apply" && status == 200);
        assert!(!response.body.contains("secret"));
        serde_json::from_str(&response.body).unwrap()
    }

    fn propose(&self, edit: Value) -> (Value, Value) {
        let current = self.call("", Value::Null, 200);
        let proposal = json!({"revision":current["revision"], "edit":edit});
        let preview = self.call("/preview", proposal.clone(), 200);
        assert_eq!(preview["before"], current);
        (
            json!({"proposal":proposal, "confirmation":preview["confirmation"], "confirm_expansion":true}),
            preview,
        )
    }

    fn defer_forward(&self) {
        let mut record = ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "secret",
            "secret",
            Some(crate::review_queue::ReviewBinding {
                target_repository: "devel:tools/bar".into(),
                ..Default::default()
            }),
        );
        record.verdict_role = "own-change".into();
        record.submitter_retry_after = Some("2099-01-01T00:00:00Z".into());
        self.queue.lock().unwrap().reviews_mut().push(record);
    }

    fn enqueue(&self, name: &str, status: &str) {
        let mut entry = QueueEntry::new(
            name,
            "1",
            "2",
            "fixture",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.status = status.into();
        self.queue
            .lock()
            .unwrap()
            .add(entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
    }
}

const OVERRIDES: &str = r#"home_project: home:secret
packages:
  - foo
  - bar
  - baz
package_overrides:
  foo:
    skip: 'Wait for <em>QA</em> & "release"'
    pin: 9.9
  bar:
    track:
      forge: github
      repo: secret/private
      tag_prefix: secret-tag
    pin: "2.0"
    lockstep_with: baz
"#;

fn api_fixture(f: Fixture) -> (Arc<ApiState>, Config, crate::test_support::TestTempDir) {
    let config = load_config(&f.path).unwrap();
    let observer = Observer::initialize(&config.observer, &f.path, &DryRun::new(true)).unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(f.queue),
        metrics: Arc::new(Metrics::new()),
        observer: Arc::new(Mutex::new(observer)),
        config_path: f.path.clone(),
        queue_path: f.queue_path.clone(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::new(&config, None, None),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        mutation_token: None,
    });
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &state.observer.lock().unwrap(),
        None,
        CycleStatus::default(),
        releaser_audit,
    );
    (state, config, f._dir)
}

fn browser_fixture(f: Fixture) -> (String, crate::test_support::TestTempDir) {
    let (state, config, dir) = api_fixture(f);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || serve(listener, state, config));
    (format!("http://{addr}"), dir)
}

#[test]
#[ignore = "uv run --with playwright cargo test --lib scope_browser -- --ignored"]
fn scope_browser() {
    let f =
        Fixture::new("home_project: home:secret\npackages:\n  - foo\nwatch_all_packages: true\n");
    f.enqueue("bar", "pending");
    f.defer_forward();
    f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("cached".into());
    let path = f.path.clone();
    let (url, _dir) = browser_fixture(f);
    let (overrides, _overrides_dir) = browser_fixture(Fixture::new(OVERRIDES));
    let repo = Fixture::new("packages:\n  - devel:tools/bar\n  - alias-a\n  - shared-other\n");
    repo.defer_forward();
    repo.queue.lock().unwrap().reviews_mut()[0].forward_factory_package = Some("old-alias".into());
    repo.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("alias-a".into());
    let (repository, _repository_dir) = browser_fixture(repo);
    assert!(
        std::process::Command::new("python3")
            .arg("tests/scope_browser.py")
            .arg(url)
            .arg(overrides)
            .arg(repository)
            .status()
            .unwrap()
            .success()
    );
    let saved = load_config(&path).unwrap();
    assert!(saved.packages.is_empty());
    assert_eq!(saved.exclusions, ["bar"]);
    assert_eq!(saved.home_project, "home:secret");
}

#[test]
fn indexed_destinations_match_bound_repository_scope() {
    let other = Config {
        packages: vec!["alias".into(), "foo".into()],
        exclusions: vec!["renamed".into(), "skip".into()],
        ..Config::default()
    };
    for selectors in [
        "",
        "foo",
        "devel/foo",
        "devel/foo alias alias skip",
        "other/foo alias",
    ] {
        for excluded in ["", "foo", "alias skip", "renamed"] {
            let config = Config {
                packages: selectors.split_whitespace().map(String::from).collect(),
                exclusions: excluded.split_whitespace().map(String::from).collect(),
                ..Config::default()
            };
            let mut index = ForwardScope::new(&config, &other);
            let shared = index.split_shared(&mut ForwardScope::new(&other, &config));
            for target in ["devel/foo", "other/foo", "group/sub/foo", "bad//foo", "foo"] {
                for destinations in [
                    ["foo", "foo"],
                    ["alias", "renamed"],
                    ["", "other/foo"],
                    ["new", "skip"],
                ] {
                    // Bound forward work: the involvement scope
                    // (empty list) admits a bound destination
                    // subject to the maintainer check the
                    // preview status names.
                    let scope = config.prepare_scope(crate::sources::ForgeKind::Obs);
                    let allowed = |name: &&str| scope.bound_repository_in_scope(target, Some(name));
                    let expected: BTreeSet<_> = config
                        .packages
                        .iter()
                        .chain(&config.exclusions)
                        .chain(&other.exclusions)
                        .map(String::as_str)
                        .chain(destinations)
                        .filter(allowed)
                        .collect();
                    let known = destinations.iter().any(allowed);
                    let (mut candidates, in_scope, repository) =
                        index.candidates(target, destinations.into_iter(), &shared);
                    if candidates.shared {
                        candidates.names.extend(&shared);
                    }
                    assert_eq!(
                        (candidates.names, in_scope, repository),
                        (
                            expected,
                            known,
                            scope.repository_target_admissible(target)
                                && (config.packages.is_empty()
                                    || config.packages.iter().any(|p| p == target)),
                        ),
                        "{selectors:?} {excluded:?} {target} {destinations:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn refused_scope_posts_are_audited_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "api::scope::tests::legacy_proxy_cannot_preview_or_apply_even_with_valid_json",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let expected: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.split_once("expected: ").map(|(_, audit)| audit))
        .collect();
    let audits: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("freshcrab-api: /api/scope"))
        .collect();
    assert_eq!(expected.len(), 36);
    assert_eq!(audits.len(), expected.len(), "{stderr}");
    for (audit, expected) in audits.iter().zip(&expected) {
        // One combined entry per request: peer and status,
        // plus the verified-replacement detail on apply.
        assert!(
            audit == expected
                || (audit.starts_with(&format!("{expected}; scope "))
                    && audit.contains("replaced and verified")),
            "{audit} != {expected}"
        );
    }
    assert!(!stderr.contains("secret"));
}

#[test]
fn legacy_proxy_cannot_preview_or_apply_even_with_valid_json() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    let (apply, _) = f.propose(json!({"add_exclusion":"foo"}));
    let path = f.path.clone();
    let (state, mut config, _dir) = api_fixture(f);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut post = |action: &str, headers: &[u8], body: &Value, status: u16| {
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let endpoint = format!("/api/scope{action}");
        let body = body.to_string();
        println!(
            "expected: freshcrab-api: {endpoint} from {}: {status}",
            client.local_addr().unwrap()
        );
        let truncated = status == 400 && headers == b"X-Freshcrab-Scope: 1\r\n";
        let length = if status == 413 && headers.len() < MAX_REQUEST_BYTES {
            MAX_BODY_BYTES + 1
        } else {
            body.len() + usize::from(truncated)
        };
        let partial_head = !headers.is_empty() && !headers.ends_with(b"\r\n");
        let mut wire = format!("POST {endpoint}?opaque=secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {length}\r\nContent-Type: application/json\r\n").into_bytes();
        wire.extend_from_slice(headers);
        if !partial_head {
            write!(wire, "\r\n{body}").unwrap();
        }
        client.write_all(&wire).unwrap();
        if truncated || partial_head {
            client.shutdown(std::net::Shutdown::Write).unwrap();
        }
        handle_connection(
            &mut listener.accept().unwrap().0,
            &state,
            &mut FallbackCache::default(),
            &mut config,
            &mut ConfigCache::default(),
            &mut ScanCache::default(),
        );
        let response = std::io::read_to_string(client).unwrap();
        assert!(response.starts_with(&format!("HTTP/1.1 {status} ")),);
    };
    for (action, body) in [
        ("", &apply),
        ("/preview", &apply["proposal"]),
        ("/apply", &apply),
    ] {
        // Method advice before protocol: POST on the read
        // route is 405, preview/apply without the protocol
        // header are the legacy-proxy 403.
        let legacy = if action.is_empty() { 405 } else { 403 };
        post(action, b"", body, legacy);
        post(action, b"X-Freshcrab-Scope: 0\r\n", body, legacy);
        post(
            action,
            b"X-Freshcrab-Scope: 1\r\nOrigin: http://secret.invalid\r\n",
            body,
            400,
        );
        post(
            action,
            b"X-Freshcrab-Scope: 1\r\nX-Freshcrab-Scope: 1\r\n",
            body,
            400,
        );
        post(action, b"X-Freshcrab-Scope: 1\r\n", body, 413);
        post(action, b"X-Freshcrab-Scope: 1\r\nSec-Fetch-Site: same-origin\r\nsEc-FeTcH-SiTe: same-origin\r\n", body, 400);
        post(action, b"X-Freshcrab-Scope: 1\r\n", body, 400);
        post(action, b"X-Partial: secret", body, 400);
        post(
            action,
            b"X-Freshcrab-Scope: 1\r\nX-Bad: secret\xff\r\n",
            body,
            400,
        );
        let mut oversized = b"X-Freshcrab-Scope: 1\r\nX-Pad: secret".to_vec();
        oversized.resize(MAX_REQUEST_BYTES, b'a');
        oversized.extend_from_slice(b"\r\n");
        post(action, &oversized, body, 413);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        post(
            action,
            b"X-Freshcrab-Scope: 1\r\nSec-Fetch-Site: same-origin\r\n",
            body,
            if action.is_empty() { 405 } else { 200 },
        );
    }
    assert_eq!(load_config(&path).unwrap().exclusions, ["foo"]);
    for (endpoint, status) in [
        ("/api/scope", 200),
        ("/api/scope/preview", 405),
        ("/api/scope/apply", 405),
        ("/api/scope", 503),
    ] {
        if status == 503 {
            fs::remove_file(&path).unwrap();
        }
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        if status != 200 {
            println!(
                "expected: freshcrab-api: {endpoint} from {}: {status}",
                client.local_addr().unwrap()
            );
        }
        write!(
            client,
            "GET {endpoint}?opaque=secret HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        handle_connection(
            &mut listener.accept().unwrap().0,
            &state,
            &mut FallbackCache::default(),
            &mut config,
            &mut ConfigCache::default(),
            &mut ScanCache::default(),
        );
        let response = std::io::read_to_string(client).unwrap();
        assert!(response.starts_with(&format!("HTTP/1.1 {status} ")),);
    }
}

type Readback = fn(&Path) -> Result<String, Response>;
thread_local! {
    pub(super) static READBACK: std::cell::Cell<Option<Readback>> = const { std::cell::Cell::new(None) };
}

#[test]
fn readback_failure_audits_the_replacement_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "api::scope::tests::apply_cache_follows_rename_even_if_readback_fails",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains("secret"));
    let changes: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("scope ") && line.contains("replaced"))
        .collect();
    assert_eq!(changes.len(), 1, "{stderr}");
    // The single entry is the final outcome: peer, 503 and
    // replaced-but-not-verified, never a success claim.
    assert!(
        changes[0].starts_with("freshcrab-api: /api/scope/apply from ")
            && changes[0].contains(": 503; scope ")
            && changes[0].contains("replaced but not verified (readback failed)")
            && !changes[0].contains("replaced and verified"),
        "{}",
        changes[0]
    );
    let expected = String::from_utf8(output.stdout).unwrap();
    assert!(
        expected.lines().any(|line| changes[0].contains(line)),
        "{stderr}"
    );
}

#[test]
fn apply_cache_follows_rename_even_if_readback_fails() {
    let f = Fixture::new("home_project: home:secret\npackages:\n  - foo\n");
    let (apply, preview) = f.propose(json!({"add_exclusion":"foo"}));
    let mut cache = ConfigCache::default();
    let mut config = Config::default();
    cache.reload_if_stale(&f.path, &mut config);
    let (state, _, _dir) = api_fixture(f);
    READBACK.set(Some(|_| Err(unavailable())));
    let (status, error) = post_apply(&state, &mut config, &mut cache, &apply);
    assert_eq!(status, 503);
    assert_eq!(
        error,
        "The config file was replaced, but the current scope could not be verified."
    );
    assert_eq!(load_config(&state.config_path).unwrap().exclusions, ["foo"]);
    assert_eq!(config.exclusions, ["foo"]);
    println!(
        "scope {} -> {}: {}",
        apply["proposal"]["revision"].as_str().unwrap(),
        preview["after"]["revision"],
        preview["edit"]
    );
}

#[test]
fn readback_mismatch_audits_the_unverified_replacement_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "api::scope::tests::readback_mismatch_reports_replacement_and_reloads_the_external_change",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains("secret"));
    let changes: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("scope ") && line.contains("replaced"))
        .collect();
    assert_eq!(changes.len(), 1, "{stderr}");
    assert!(
        changes[0].starts_with("freshcrab-api: /api/scope/apply from ")
            && changes[0].contains(": 409; scope ")
            && changes[0]
                .contains("replaced but not verified (contents changed before verification)")
            && !changes[0].contains("replaced and verified"),
        "{}",
        changes[0]
    );
}

#[test]
fn readback_mismatch_reports_replacement_and_reloads_the_external_change() {
    let f = Fixture::new("packages:\n  - foo\n");
    let (apply, _) = f.propose(json!({"add_exclusion":"foo"}));
    let (state, mut config, _dir) = api_fixture(f);
    READBACK.set(Some(|path| {
        assert!(read(path)?.contains("exclusions:"));
        fs::write(path, "home_project: home:secret\npackages:\n  - bar\n").unwrap();
        read(path)
    }));
    let (status, error) = post_apply(&state, &mut config, &mut ConfigCache::default(), &apply);
    assert_eq!(status, 409);
    assert_eq!(
        error,
        "The config file was replaced, but its contents changed before verification."
    );
    assert_eq!(config.packages, ["bar"]);
    assert!(config.exclusions.is_empty());
}

#[test]
fn rejected_apply_does_not_force_cache_reload() {
    let f = Fixture::new("packages:\n  - foo\n");
    let (apply, _) = f.propose(json!({"add_exclusion":"foo"}));
    let mut config = Config::default();
    let mut cache = ConfigCache::default();
    cache.reload_if_stale(&f.path, &mut config);
    let stamp = fs::metadata(&f.path).unwrap().modified().unwrap();
    fs::write(&f.path, "packages:\n  - bar\n").unwrap();
    fs::File::open(&f.path)
        .unwrap()
        .set_modified(stamp)
        .unwrap();
    let (state, _, _dir) = api_fixture(f);
    let (status, error) = post_apply(&state, &mut config, &mut cache, &apply);
    assert_eq!(status, 409);
    assert_eq!(error, "Config or queue changed. Reload and preview again.");
    assert_eq!(config.packages, ["foo"]);
    fs::remove_file(&state.config_path).unwrap();
    for (body, status) in [(json!({}), 400), (apply, 503)] {
        let (actual, error) = post_apply(&state, &mut config, &mut cache, &body);
        assert_eq!(actual, status);
        assert!(!error.contains("replaced"));
        assert_eq!(config.packages, ["foo"]);
        assert!(cache.config_error().is_none());
    }
}

fn post_apply(
    state: &ApiState,
    config: &mut Config,
    cache: &mut ConfigCache,
    apply: &Value,
) -> (u16, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let body = apply.to_string();
    write!(client, "POST /api/scope/apply HTTP/1.1\r\nHost: localhost\r\nX-Freshcrab-Scope: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    handle_connection(
        &mut listener.accept().unwrap().0,
        state,
        &mut FallbackCache::default(),
        config,
        cache,
        &mut ScanCache::default(),
    );
    let response = std::io::read_to_string(client).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body: Value = serde_json::from_str(body).unwrap();
    (status, body["error"].as_str().unwrap().to_owned())
}

#[test]
fn last_package_requires_exact_confirmation_and_reloads() {
    let original = "home_project: home:secret\npackages: # keep\n  - foo # owner\nexclusions:\n  - bar\nwatch_all_packages: true\n";
    let f = Fixture::new(original);
    fs::set_permissions(&f.path, fs::Permissions::from_mode(0o640)).unwrap();
    let mut cache = ConfigCache::default();
    let mut config = Config::default();
    cache.reload_if_stale(&f.path, &mut config);
    assert!(!config.watched("other"));
    let (mut apply, preview) = f.propose(json!({"remove_package":"foo"}));
    assert_eq!(preview["after"]["mode"], "All Factory");
    assert_eq!(preview["expands"], true);
    assert!(!Path::new(&format!("{}.guard.lock", f.path)).exists());
    apply["confirm_expansion"] = json!(false);
    f.call("/apply", apply.clone(), 409);
    apply["confirm_expansion"] = json!(true);
    let mut changed = apply.clone();
    changed["proposal"]["edit"] = json!({"remove_exclusion":"bar"});
    f.call("/apply", changed, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), original);
    let saved = f.call("/apply", apply.clone(), 200);
    assert_eq!(saved, preview["after"]);
    f.call("/apply", apply, 409);
    let stored = fs::read_to_string(&f.path).unwrap();
    assert!(stored.contains("home_project: home:secret\npackages: # keep\n # owner\n"));
    assert_eq!(
        fs::metadata(&f.path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let restarted = load_config(&f.path).unwrap();
    assert!(restarted.watched("other"));
    assert!(!restarted.watched("bar"));
    ConfigCache::default().reload_if_stale(&f.path, &mut config);
    assert_eq!(config, restarted);
}

#[test]
fn override_reasons_are_read_only_and_limited_to_effective_rules() {
    let empty = Fixture::new("# secret\n");
    assert_eq!(
        empty.call("", Value::Null, 200)["override_reasons"],
        json!([])
    );
    let f = Fixture::new(OVERRIDES);
    let expected = json!([
        {"package":"foo", "reasons":["Skipped: Wait for <em>QA</em> & \"release\""]},
        {"package":"bar", "reasons":["Tracks a selected upstream stream", "Maximum version: 2.0", "Updates only with baz"]}
    ]);
    let (apply, preview) = f.propose(json!({"add_package":"extra"}));
    assert_eq!(preview["before"]["override_reasons"], expected);
    assert_eq!(preview["after"]["override_reasons"], expected);
    let mut invalid = apply.clone();
    invalid["proposal"]["edit"] = json!({"package_overrides":{"foo":{"skip":"changed"}}});
    f.call("/preview", invalid["proposal"].clone(), 400);
    f.call("/apply", invalid, 400);
    let mut injected = apply.clone();
    injected["proposal"]["override_reasons"] = json!([]);
    f.call("/apply", injected, 400);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), OVERRIDES);
    assert_eq!(f.call("/apply", apply, 200)["override_reasons"], expected);
    assert_eq!(f.call("", Value::Null, 200)["override_reasons"], expected);
    assert_eq!(
        fs::read_to_string(&f.path).unwrap(),
        OVERRIDES.replace("package_overrides:", "  - 'extra'\npackage_overrides:")
    );
}

#[test]
fn scope_bodies_reject_unknown_and_duplicate_fields() {
    // The strict-parse sibling of decide/priority: unknown and
    // duplicate fields refuse at every level — preview, apply,
    // the nested proposal, and the edit variant object —
    // instead of dropping or last-wins.
    let f = Fixture::new(OVERRIDES);
    let revision = f.call("", Value::Null, 200)["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let raw = |action: &str, body: String| {
        let request = HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: format!("/api/scope{action}"),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: body.into_bytes(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let mut replaced = false;
        let response = handle(
            &request,
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            Some("127.0.0.1:1234".parse().unwrap()),
            &mut replaced,
            true,
            None,
        );
        assert!(!replaced);
        response.status
    };
    for (action, body) in [
        (
            "/preview",
            format!(r#"{{"revision":"{revision}","edit":{{"add_package":"extra"}},"bogus":1}}"#),
        ),
        (
            "/preview",
            format!(
                r#"{{"revision":"{revision}","revision":"{revision}","edit":{{"add_package":"extra"}}}}"#
            ),
        ),
        (
            "/preview",
            format!(r#"{{"revision":"{revision}","edit":{{"add_package":"extra","bogus":1}}}}"#),
        ),
        (
            "/preview",
            format!(
                r#"{{"revision":"{revision}","edit":{{"add_package":"extra","add_package":"extra"}}}}"#
            ),
        ),
        (
            "/preview",
            format!(
                r#"{{"revision":"{revision}","edit":{{"add_package":"extra","remove_package":"foo"}}}}"#
            ),
        ),
        (
            "/apply",
            format!(
                r#"{{"proposal":{{"revision":"{revision}","edit":{{"add_package":"extra"}}}},"confirmation":"x","confirm_expansion":true,"bogus":1}}"#
            ),
        ),
        (
            "/apply",
            format!(
                r#"{{"proposal":{{"revision":"{revision}","edit":{{"add_package":"extra"}}}},"confirmation":"x","confirmation":"x","confirm_expansion":true}}"#
            ),
        ),
        (
            "/apply",
            format!(
                r#"{{"proposal":{{"revision":"{revision}","revision":"{revision}","edit":{{"add_package":"extra"}}}},"confirmation":"x","confirm_expansion":true}}"#
            ),
        ),
    ] {
        assert_eq!(raw(action, body.clone()), 400, "{action} {body}");
    }
    assert_eq!(fs::read_to_string(&f.path).unwrap(), OVERRIDES);
}

#[test]
fn scope_edits_preserve_overrides_and_reject_orphaning_them() {
    let text =
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    skip: waiting for review\n";
    let f = Fixture::new(text);
    let current = f.call("", Value::Null, 200);
    for edit in [
        json!({"remove_package":"foo"}),
        json!({"add_exclusion":"foo"}),
    ] {
        f.call(
            "/preview",
            json!({"revision":current["revision"], "edit":edit}),
            400,
        );
        assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    }
    let (apply, _) = f.propose(json!({"remove_package":"bar"}));
    f.call("/apply", apply, 200);
    assert_eq!(
        fs::read_to_string(&f.path).unwrap(),
        text.replace("  - bar\n", "")
    );
}

#[test]
fn repository_selectors_remain_explicit_and_editable() {
    // A qualified selector config load accepts is explicit in
    // the view and editable through the same entry judge: it
    // removes and re-adds like a bare package entry.
    let f = Fixture::new("packages:\n  - devel:tools/foo\n  - bar\n");
    let (apply, preview) = f.propose(json!({"remove_package":"bar"}));
    assert_eq!(preview["after"]["packages"], json!(["devel:tools/foo"]));
    assert_eq!(preview["after"]["mode"], "Explicit list");
    f.call("/apply", apply, 200);
    let (apply, preview) = f.propose(json!({"remove_package":"devel:tools/foo"}));
    assert_eq!(preview["after"]["packages"], json!([]));
    f.call("/apply", apply, 200);
    assert!(load_config(&f.path).unwrap().packages.is_empty());
    let (apply, _) = f.propose(json!({"add_package":"devel:tools/foo"}));
    f.call("/apply", apply, 200);
    let (apply, _) = f.propose(json!({"add_package":"baz"}));
    f.call("/apply", apply, 200);
    assert!(
        load_config(&f.path)
            .unwrap()
            .watched_repository("devel:tools/foo")
    );
}

#[test]
fn unresolved_alias_exclusions_follow_repository_and_work_selectors() {
    for (selectors, expected) in [
        ("devel:tools/bar", Some(vec!["bar", "foo"])),
        ("devel:tools/bar\n  - baz", Some(vec!["bar", "baz", "foo"])),
        ("other/bar\n  - foo", Some(vec!["foo"])),
        ("foo", Some(vec!["foo"])),
        ("bar", None),
        ("other/bar", None),
        ("other/foo\n  - baz", None),
    ] {
        for removing in [false, true] {
            let exclusions = if removing {
                "exclusions:\n  - foo\n"
            } else {
                ""
            };
            let f = Fixture::new(&format!("packages:\n  - {selectors}\n{exclusions}"));
            let edit = if removing {
                json!({"remove_exclusion":"foo"})
            } else {
                json!({"add_exclusion":"foo"})
            };
            let (stale, _) = f.propose(edit.clone());
            f.defer_forward();
            let (_, preview) = f.propose(edit);
            let Some(names) = &expected else {
                assert_eq!(preview["impact"], json!([]), "{selectors}");
                continue;
            };
            f.call("/apply", stale, 409);
            let row = &preview["impact"][0];
            assert_eq!(row["package"], "bar");
            let (included, excluded) = if removing {
                ("after_candidates", "before_candidates")
            } else {
                ("before_candidates", "after_candidates")
            };
            for (field, expected) in [
                (included, names.clone()),
                (
                    excluded,
                    names.iter().copied().filter(|n| *n != "foo").collect(),
                ),
            ] {
                let mut actual = row[field].as_array().unwrap().clone();
                if row[field.replace("candidates", "shared")] == true {
                    actual.extend_from_slice(preview["shared_candidates"].as_array().unwrap());
                }
                actual.sort_by_key(|v| v.as_str().unwrap().to_owned());
                assert_eq!(actual, expected, "{selectors}");
            }
        }
    }
}

#[test]
fn component_exclusion_is_not_a_forward_alias_candidate() {
    // A spaced bug-component exclusion names no OBS package
    // alias: removing it must not surface it as a candidate
    // name for a deferred forward.
    let f = Fixture::new("packages:\n  - devel:tools/bar\nexclusions:\n  - SUSE Studio\n");
    let edit = json!({"remove_exclusion":"SUSE Studio"});
    let (stale, _) = f.propose(edit.clone());
    f.defer_forward();
    let (_, preview) = f.propose(edit);
    for row in preview["impact"].as_array().unwrap() {
        for field in ["before_candidates", "after_candidates"] {
            assert!(
                !row[field]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name == "SUSE Studio"),
                "{field}: {row}"
            );
        }
    }
    assert!(
        !preview["shared_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| name == "SUSE Studio"),
        "{preview}"
    );
    // No forward impact: the pre-defer proposal still applies.
    f.call("/apply", stale, 200);
    assert!(load_config(&f.path).unwrap().exclusions.is_empty());
}

#[test]
fn routed_fix_preview_does_not_assume_a_factory_name() {
    let f = Fixture::new("packages:\n  - foo\n");
    let edit = json!({"add_exclusion":"foo"});
    let (stale, _) = f.propose(edit.clone());
    crate::review_queue::route_obs_fix(&mut f.queue.lock().unwrap(), "bar");
    let (_, preview) = f.propose(edit);
    let row = &preview["impact"][0];
    assert_eq!(row["package"], "bar");
    assert_eq!(row["before"], "requires OBS mapping check");
    assert_eq!(row["after"], "out of scope");
    f.call("/apply", stale, 409);
}

#[test]
fn jira_record_eligibility_ignores_watch_all_toggle_in_preview() {
    // Empty packages and a configured Jira project: a newly
    // ingested Jira record (no binding or snapshot) stays
    // eligible under its own project list, so toggling the
    // OBS broad flag shows no eligibility change for it in
    // either direction.
    for watch_all in [false, true] {
        let f = Fixture::new(&format!(
            "watch_all_packages: {watch_all}\njira_projects:\n  - FACTORY\n"
        ));
        f.queue
            .lock()
            .unwrap()
            .reviews_mut()
            .push(ReviewRecord::new(
                "jira:FACTORY-1",
                "jira",
                "jira",
                "fix",
                "someone",
                None,
            ));
        let (_, preview) = f.propose(json!({"watch_all_packages": !watch_all}));
        assert_eq!(preview["impact"], json!([]), "{preview}");
    }
}

#[test]
fn redmine_exclusion_preview_names_the_bare_project() {
    // A Redmine record's retained ingest target is the bare
    // project name, with no slash to take a last segment
    // from: adding an exclusion for that project changes
    // its eligibility, and the preview row must name the
    // project instead of an empty package.
    let f = Fixture::new("packages:\n  - gcc\n");
    let mut record = ReviewRecord::new(
        "redmine:101",
        "redmine",
        "redmine",
        "fix widgets",
        "someone",
        None,
    );
    record.ingest_target = "widgets".into();
    f.queue.lock().unwrap().reviews_mut().push(record);
    let (_, preview) = f.propose(json!({"add_exclusion": "widgets"}));
    let row = &preview["impact"][0];
    assert_eq!(row["package"], "widgets", "{preview}");
    assert_eq!(row["before"], "in scope", "{preview}");
    assert_eq!(row["after"], "out of scope", "{preview}");
}

#[test]
fn snapshot_target_names_the_review_preview_row() {
    // A review record whose judged target only its signal
    // snapshot names — no binding, no retained ingest
    // target, a reference naming no target — still labels
    // its preview row with that target's package, never
    // an empty package. A multi-action snapshot labels
    // the per-action target the acting scope judges,
    // never the stale binding it superseded.
    for (snapshot, binding) in [
        (json!({"target_repository": "devel:tools/widgets"}), None),
        (
            json!({
                "target_repository": "devel:tools/stale",
                "action_diffs": [{
                    "source_repository": "home:alice:branches:widgets",
                    "target_repository": "devel:tools/widgets"
                }]
            }),
            Some(crate::review_queue::ReviewBinding {
                target_repository: "devel:tools/stale".into(),
                ..Default::default()
            }),
        ),
    ] {
        let f = Fixture::new("packages:\n  - devel:tools/widgets\n");
        let mut record = ReviewRecord::new(
            "obs:101",
            "default",
            "obs",
            "fix widgets",
            "someone",
            binding,
        );
        record.signal_snapshot = Some(snapshot);
        f.queue.lock().unwrap().reviews_mut().push(record);
        let (apply, preview) = f.propose(json!({"remove_package": "devel:tools/widgets"}));
        let row = &preview["impact"][0];
        assert_eq!(row["package"], "widgets", "{preview}");
        assert_eq!(row["before"], "in scope", "{preview}");
        assert_eq!(row["after"], "out of scope", "{preview}");
        // Retargeting the snapshot to another project
        // naming the same package stales the confirmation:
        // the judged target is part of the confirmed work
        // even when the row label and eligibility stand.
        {
            let mut queue = f.queue.lock().unwrap();
            let record = &mut queue.reviews_mut()[0];
            let snapshot = record.signal_snapshot.as_mut().unwrap();
            if let Some(diffs) = snapshot.get_mut("action_diffs") {
                diffs[0]["target_repository"] = json!("devel:other/widgets");
            } else {
                snapshot["target_repository"] = json!("devel:other/widgets");
            }
        }
        f.call("/apply", apply, 409);
    }
}

#[test]
fn unreadable_snapshot_preview_reports_no_eligibility() {
    // The preview reads the same judged targets as the
    // acting scope: a bound record whose stored snapshot
    // cannot parse is out of scope on both sides of the
    // change, so removing its binding's package shows no
    // eligibility change — never eligibility from the old
    // binding alone. The same binding with no snapshot
    // does change.
    for (snapshot, changes) in [
        (None, true),
        (Some(json!({"target_repository": 42})), false),
    ] {
        let f = Fixture::new("packages:\n  - devel:tools/widgets\n");
        let mut record = ReviewRecord::new(
            "obs:101",
            "default",
            "obs",
            "fix widgets",
            "someone",
            Some(crate::review_queue::ReviewBinding {
                target_repository: "devel:tools/widgets".into(),
                ..Default::default()
            }),
        );
        record.signal_snapshot = snapshot;
        f.queue.lock().unwrap().reviews_mut().push(record);
        let (_, preview) = f.propose(json!({"remove_package": "devel:tools/widgets"}));
        if changes {
            let row = &preview["impact"][0];
            assert_eq!(row["package"], "widgets", "{preview}");
            assert_eq!(row["before"], "in scope", "{preview}");
            assert_eq!(row["after"], "out of scope", "{preview}");
        } else {
            assert_eq!(preview["impact"], json!([]), "{preview}");
        }
    }
}

#[test]
fn no_target_repository_preview_row_names_the_reference() {
    // A repository record naming no judged target — no
    // binding, snapshot, reference target, or retained
    // ingest target — still changes eligibility when the
    // broad opt-in toggles; its impact row names the
    // reference instead of an empty package.
    let f = Fixture::new("jira_projects:\n  - FACTORY\n");
    f.queue
        .lock()
        .unwrap()
        .reviews_mut()
        .push(ReviewRecord::new(
            "obs:101",
            "default",
            "obs",
            "fix widgets",
            "someone",
            None,
        ));
    let (_, preview) = f.propose(json!({"watch_all_packages": true}));
    let row = &preview["impact"][0];
    assert_eq!(row["package"], "obs:101", "{preview}");
    assert_eq!(row["before"], "out of scope", "{preview}");
    assert_eq!(row["after"], "in scope", "{preview}");
}

#[test]
fn unresolved_alias_exclusions_change_open_scope_preview() {
    for watch_all in [false, true] {
        for removing in [false, true] {
            let exclusions = if removing {
                "exclusions:\n  - foo\n"
            } else {
                ""
            };
            let f = Fixture::new(&format!("watch_all_packages: {watch_all}\n{exclusions}"));
            let edit = if removing {
                json!({"remove_exclusion":"foo"})
            } else {
                json!({"add_exclusion":"foo"})
            };
            let (stale, _) = f.propose(edit.clone());
            f.defer_forward();
            let (_, preview) = f.propose(edit);
            let row = &preview["impact"][0];
            assert_eq!(row["package"], "bar");
            assert_eq!(row["before"], row["after"]);
            let (included, excluded) = if removing {
                ("after_candidates", "before_candidates")
            } else {
                ("before_candidates", "after_candidates")
            };
            assert_eq!(row[included], json!(["bar", "foo"]));
            assert_eq!(row[excluded], json!(["bar"]));
            f.call("/apply", stale, 409);
        }
    }
}

#[test]
fn historical_destination_does_not_hide_a_possible_new_alias() {
    for removing in [false, true] {
        let exclusions = if removing {
            "exclusions:\n  - alias-b\n"
        } else {
            ""
        };
        let f = Fixture::new(&format!("watch_all_packages: true\n{exclusions}"));
        let edit = if removing {
            json!({"remove_exclusion":"alias-b"})
        } else {
            json!({"add_exclusion":"alias-b"})
        };
        let (stale, _) = f.propose(edit.clone());
        f.defer_forward();
        f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("alias-a".into());
        let (_, preview) = f.propose(edit);
        let row = &preview["impact"][0];
        assert_eq!(row["last_destination"], "alias-a");
        assert_eq!(row["impact_kind"], "potential");
        assert_eq!(row["before"], row["after"]);
        let included = if removing {
            "after_candidates"
        } else {
            "before_candidates"
        };
        assert_eq!(row[included], json!(["alias-a", "alias-b"]));
        f.call("/apply", stale, 409);
    }
}

#[test]
fn testing_destination_drift_invalidates_confirmation_beside_a_verdict() {
    let f = Fixture::new("watch_all_packages: true\n");
    f.defer_forward();
    {
        let mut queue = f.queue.lock().unwrap();
        let record = &mut queue.reviews_mut()[0];
        record.forward_factory_package = Some("alias-a".into());
        record.testing_factory_package = Some("alias-b".into());
    }
    let edit = json!({"add_exclusion":"alias-c"});
    let (stale, before) = f.propose(edit.clone());
    assert_eq!(before["impact"][0]["impact_kind"], "potential");
    f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("alias-c".into());
    f.call("/apply", stale, 409);
    let (stale, preview) = f.propose(edit);
    let row = &preview["impact"][0];
    assert_eq!(row["impact_kind"], "known");
    assert_eq!(row["verdict_destination"], "alias-a");
    assert_eq!(row["testing_destination"], "alias-c");
    assert_eq!(row["before_candidates"], json!(["alias-a", "alias-c"]));
    assert_eq!(row["after_candidates"], json!(["alias-a"]));
    {
        let mut queue = f.queue.lock().unwrap();
        let record = &mut queue.reviews_mut()[0];
        std::mem::swap(
            &mut record.forward_factory_package,
            &mut record.testing_factory_package,
        );
    }
    f.call("/apply", stale, 409);
}

#[test]
fn excluded_last_selector_changes_maintained_scope_in_both_directions() {
    for expanding in [true, false] {
        let (packages, edit) = if expanding {
            (
                "packages:\n  - alias-a\n",
                json!({"remove_package":"alias-a"}),
            )
        } else {
            ("", json!({"add_package":"alias-a"}))
        };
        let f = Fixture::new(&format!(
            "watch_all_packages: false\n{packages}exclusions:\n  - alias-a\n"
        ));
        let (stale, _) = f.propose(edit.clone());
        f.defer_forward();
        f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("alias-a".into());
        let (_, preview) = f.propose(edit);
        f.call("/apply", stale, 409);
        let row = &preview["impact"][0];
        assert_eq!(row["impact_kind"], "potential");
        assert_eq!(row["before_candidates"], json!([]));
        assert_eq!(row["after_candidates"], json!([]));
        let (explicit, maintained) = if expanding {
            ("before_mode", "after_mode")
        } else {
            ("after_mode", "before_mode")
        };
        assert_eq!(row[explicit], "Explicit list");
        assert_eq!(row[maintained], "Maintained only");
    }
}

#[test]
fn last_selector_changes_possible_forward_destinations_in_both_directions() {
    for expanding in [true, false] {
        let (packages, edit) = if expanding {
            (
                "packages:\n  - alias-a\n",
                json!({"remove_package":"alias-a"}),
            )
        } else {
            ("", json!({"add_package":"alias-a"}))
        };
        let f = Fixture::new(&format!("watch_all_packages: true\n{packages}"));
        let (stale, _) = f.propose(edit.clone());
        f.defer_forward();
        f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("alias-a".into());
        let (_, preview) = f.propose(edit);
        f.call("/apply", stale, 409);
        let row = &preview["impact"][0];
        assert_eq!(row["impact_kind"], "potential");
        assert_eq!(row["before"], row["after"]);
        assert_eq!(row["before_candidates"], json!(["alias-a"]));
        assert_eq!(row["after_candidates"], row["before_candidates"]);
        assert_eq!(row["before_unrestricted"], !expanding);
        assert_eq!(row["after_unrestricted"], expanding);
    }
}

#[test]
fn cached_destination_exclusion_distinguishes_unresolved_from_excluded() {
    for (text, expected) in [
        (
            "watch_all_packages: true\n",
            "requires renamed package check",
        ),
        (
            "watch_all_packages: false\n",
            "requires maintainer and OBS checks",
        ),
        (
            "packages:\n  - devel:tools/bar\n",
            "requires renamed package check",
        ),
        ("packages:\n  - foo\n", "out of scope"),
    ] {
        let f = Fixture::new(text);
        f.defer_forward();
        let edit = json!({"add_exclusion":"foo"});
        let (stale, _) = f.propose(edit.clone());
        f.queue.lock().unwrap().reviews_mut()[0].testing_factory_package = Some("foo".into());
        let (_, preview) = f.propose(edit);
        let row = &preview["impact"][0];
        assert_eq!(row["package"], "bar");
        assert_eq!(row["before_candidates"], json!(["foo"]));
        assert_eq!(row["impact_kind"], "known");
        assert_eq!(row["after_candidates"], json!([]));
        assert_eq!(row["after"], expected, "{text}");
        assert_eq!(row["after_unrestricted"], expected != "out of scope");
        f.call("/apply", stale, 409);
    }
}

#[test]
fn renamed_candidates_change_even_when_the_check_stays_the_same() {
    let f = Fixture::new("packages:\n  - foo\n  - baz\n");
    let edit = json!({"remove_package":"foo"});
    let (stale, _) = f.propose(edit.clone());
    f.defer_forward();
    let (_, preview) = f.propose(edit);
    let row = &preview["impact"][0];
    assert_eq!(row["before"], "requires renamed package check");
    assert_eq!(row["after"], row["before"]);
    assert_eq!(preview["shared_candidates"], json!(["baz"]));
    assert_eq!(row["before_shared"], true);
    assert_eq!(row["after_shared"], true);
    assert_eq!(row["before_candidates"], json!(["foo"]));
    assert_eq!(row["after_candidates"], json!([]));
    f.call("/apply", stale, 409);
}

#[test]
fn preview_includes_deferred_forward_without_matching_queue_entry() {
    let f = Fixture::new("packages:\n  - devel:tools/bar\n");
    f.enqueue("foo", "pending");
    let edit = json!({"add_exclusion":"bar"});
    let (stale, _) = f.propose(edit.clone());
    f.defer_forward();
    let (_, preview) = f.propose(edit);
    assert_eq!(preview["impact"].as_array().unwrap().len(), 1);
    let row = &preview["impact"][0];
    assert_eq!(row["package"], "bar");
    assert_eq!(row["status"], "Factory forward");
    assert_eq!(row["after"], "out of scope");
    f.call("/apply", stale, 409);
}

#[test]
fn coordinated_queue_write_invalidates_apply_without_losing_local_work() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let dry = DryRun::new(false);
    let path = {
        let mut queue = f.queue.lock().unwrap();
        queue.save(&dry).unwrap();
        queue.path().to_owned()
    };
    f.enqueue("local", "pending");
    let edit = json!({"add_exclusion":"foo"});
    let (stale, preview) = f.propose(edit.clone());
    assert_eq!(preview["impact"][0]["status"], "pending");
    let mut cli = Queue::open_read(&path).unwrap();
    cli.claim_entry_for("foo", "", "secret-worker", Some("secret-run"), &dry)
        .unwrap();
    assert!(matches!(
        cli.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    ));
    assert_eq!(
        f.queue.lock().unwrap().find("foo").unwrap().status,
        "pending"
    );
    let persisted = fs::read(&path).unwrap();
    f.call("/apply", stale, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    assert_eq!(fs::read(&path).unwrap(), persisted);
    let original = f.queue.lock().unwrap().entries().to_vec();
    let (_, abandoned) = f.propose(edit.clone());
    assert_eq!(abandoned["impact"][0]["status"], "in_progress");
    {
        let mut queue = f.queue.lock().unwrap();
        assert_eq!(queue.entries(), original);
        assert!(matches!(
            queue.save_if_unmodified(&dry).unwrap(),
            crate::queue::GuardedSave::Changed
        ));
    }
    assert_eq!(fs::read(&path).unwrap(), persisted);
    let (fresh, preview) = f.propose(edit);
    assert_eq!(preview["impact"][0]["status"], "in_progress");
    assert_eq!(preview, abandoned);
    cli.heartbeat_entry(
        "foo",
        Some("building".into()),
        Default::default(),
        crate::queue::now_unix(),
        &dry,
    )
    .unwrap();
    assert!(matches!(
        cli.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    ));
    let persisted = fs::read(&path).unwrap();
    f.call("/apply", fresh, 200);
    assert_eq!(f.queue.lock().unwrap().entries(), original);
    assert_eq!(fs::read(&path).unwrap(), persisted);
}

#[test]
fn fresh_queue_preview_creates_no_files() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let files = || {
        fs::read_dir(f._dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = files();
    let (apply, preview) = f.propose(json!({"add_exclusion":"foo"}));
    assert_eq!(preview["impact"][0]["package"], "foo");
    assert_eq!(files(), before);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.call("/apply", apply, 200);
}

#[test]
fn scope_apply_requires_the_queue_writer_guard() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let (apply, _) = f.propose(json!({"add_exclusion":"foo"}));
    let guard = crate::atomic::guard_lock(Path::new(f.queue.lock().unwrap().path())).unwrap();
    f.call("/apply", apply.clone(), 503);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    drop(guard);
    f.call("/apply", apply, 200);
}

#[test]
fn confirmation_rechecks_active_run_with_identical_impact() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "in_progress");
    let dry = DryRun::new(false);
    let spawn = |run| crate::queue::SpawnRecord::new(run, "container", "worker", "workdir");
    let edit = json!({"add_exclusion":"foo"});
    f.queue
        .lock()
        .unwrap()
        .record_spawn_for("foo", "", spawn("secret-a"), &dry)
        .unwrap();
    let (stale, before) = f.propose(edit.clone());
    {
        let mut queue = f.queue.lock().unwrap();
        queue.clear_spawn_for("foo", "", &dry).unwrap();
        queue
            .record_spawn_for("foo", "", spawn("secret-b"), &dry)
            .unwrap();
    }
    let (fresh, after) = f.propose(edit);
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", stale, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.call("/apply", fresh, 200);
}

#[test]
fn confirmation_rechecks_external_claim_with_identical_impact() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let dry = DryRun::new(false);
    let edit = json!({"add_exclusion":"foo"});
    f.queue
        .lock()
        .unwrap()
        .claim_entry_for("foo", "", "secret-a", Some("run-a"), &dry)
        .unwrap();
    let (stale, before) = f.propose(edit.clone());
    {
        let mut queue = f.queue.lock().unwrap();
        queue.unlock_entry_for("foo", "", &dry).unwrap();
        queue
            .claim_entry_for("foo", "", "secret-b", Some("run-b"), &dry)
            .unwrap();
    }
    let (fresh, after) = f.propose(edit);
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", stale, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.call("/apply", fresh, 200);
}

#[test]
fn cleared_confirmation_cannot_apply_a_previous_proposal() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    let (mut apply, _) = f.propose(json!({"add_exclusion":"foo"}));
    apply["confirmation"] = Value::Null;
    f.call("/apply", apply, 400);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
}

#[test]
fn confirmation_binds_entries_awaiting_a_decision() {
    for status in ["blocked", "escalated"] {
        let text = "packages:\n  - foo\n";
        let f = Fixture::new(text);
        let edit = json!({"add_exclusion":"foo"});
        let (stale, _) = f.propose(edit.clone());
        f.enqueue("foo", status);
        f.call("/apply", stale, 409);
        assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
        let (_, preview) = f.propose(edit);
        let row = &preview["impact"][0];
        assert_eq!(row["package"], "foo");
        assert_eq!(row["status"], status);
        assert_eq!(row["after"], "out of scope");
    }
}

#[test]
fn confirmation_rechecks_decision_revision_with_identical_impact() {
    // The entry re-escalates the same fingerprint with a fresh
    // decision revision between preview and apply: the impact
    // rows are identical, but the question the operator
    // confirmed against changed, so the confirmation must
    // refuse instead of applying over the new question.
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let dry = DryRun::new(false);
    let handoff = crate::queue::HandoffRecord::new(
        crate::queue::HandoffKind::Human,
        "build",
        crate::queue::HandoffProgress::default(),
        vec![],
        "why?",
        "",
        1,
        "worker-1",
        None,
    );
    f.queue
        .lock()
        .unwrap()
        .escalate_with_handoff_for("foo", "", "first reason", Some(handoff), &dry)
        .unwrap();
    let edit = json!({"add_exclusion":"foo"});
    let (stale, before) = f.propose(edit.clone());
    let replacement = crate::queue::HandoffRecord::new(
        crate::queue::HandoffKind::Human,
        "build",
        crate::queue::HandoffProgress::default(),
        vec![],
        "why?",
        "new evidence",
        2,
        "worker-1",
        None,
    );
    f.queue
        .lock()
        .unwrap()
        .escalate_with_handoff_for("foo", "", "first reason", Some(replacement), &dry)
        .unwrap();
    let (fresh, after) = f.propose(edit);
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", stale, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.call("/apply", fresh, 200);
}

#[test]
fn confirmation_rechecks_pending_version_without_exposing_it() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let edit = json!({"add_exclusion":"foo"});
    let (stale, before) = f.propose(edit.clone());
    {
        let dry = DryRun::new(false);
        let mut queue = f.queue.lock().unwrap();
        queue.set_status("foo", "done", &dry).unwrap();
        let next = QueueEntry::new(
            "foo",
            "1",
            "3-secret",
            "fixture",
            &Target::Factory,
            UpdateKind::Routine,
        );
        queue.add(next, DedupChecks::none(), &dry).unwrap();
        assert_eq!(queue.find("foo").unwrap().upstream_version, "3-secret");
    }
    let (fresh, after) = f.propose(edit);
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", stale, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.enqueue("unrelated", "pending");
    f.call("/apply", fresh, 200);
}

#[test]
fn confirmation_rechecks_the_pending_filing_tree() {
    let text = "packages:\n  - foo\n";
    let f = Fixture::new(text);
    f.enqueue("foo", "pending");
    let preview = |tree: &str| {
        let filing = serde_json::from_value(json!({
            "kind":"submit", "source_project":"home:secret", "source_packages":["foo"],
            "target_project":"devel:tools", "description":"secret", "tree":tree
        }))
        .unwrap();
        f.queue
            .lock()
            .unwrap()
            .record_pending_filing("foo", filing, &DryRun::new(false))
            .unwrap();
        f.propose(json!({"add_exclusion":"foo"}))
    };
    let (stale, before) = preview("secret-tree-a");
    let (fresh, after) = preview("secret-tree-b");
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", stale, 409);
    let dry = DryRun::new(false);
    f.queue
        .lock()
        .unwrap()
        .mark_testing_for("foo", "", &dry)
        .unwrap();
    f.call("/apply", fresh, 409);
    let (held, _) = f.propose(json!({"add_exclusion":"foo"}));
    {
        let mut queue = f.queue.lock().unwrap();
        let key = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .unwrap();
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&key, "approve", "secret-reviewer", None, None),
                &dry,
            )
            .unwrap();
    }
    f.call("/apply", held, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    let (fresh, _) = f.propose(json!({"add_exclusion":"foo"}));
    f.call("/apply", fresh, 200);
}

#[test]
fn unrestricted_forward_binds_unlisted_graduation_only_for_eligible_instances() {
    let all = "watch_all_packages: true\nexclusions:\n  - bar\n";
    let admit = json!({"remove_exclusion":"bar"});
    let remove = json!({"remove_package":"foo"});
    for (text, edit, instance, unrestricted, stale) in [
        (
            "watch_all_packages: false\npackages:\n  - foo\n",
            &remove,
            "default",
            true,
            true,
        ),
        (
            "packages:\n  - foo\n  - baz\n",
            &remove,
            "default",
            false,
            false,
        ),
        (
            "packages:\n  - devel:tools/bar\nexclusions:\n  - bar\n",
            &admit,
            "default",
            true,
            true,
        ),
        (all, &admit, "default", true, true),
        (all, &admit, "", true, true),
        (all, &admit, "other", true, false),
        (
            "watch_all_packages: true\nexclusions:\n  - bar\n  - alias\n",
            &admit,
            "default",
            true,
            false,
        ),
    ] {
        let f = Fixture::new(text);
        f.defer_forward();
        let dry = DryRun::new(false);
        let path = {
            let mut queue = f.queue.lock().unwrap();
            let mut entry = QueueEntry::new(
                "alias",
                "1",
                "2",
                "fixture",
                &Target::Factory,
                UpdateKind::Routine,
            );
            entry.instance = instance.into();
            entry.status = "done".into();
            entry.testing_graduation_streak = 1;
            entry.testing = true;
            queue.add(entry, DedupChecks::none(), &dry).unwrap();
            queue.reviews_mut()[0].submitter_retry_after = None;
            queue.save(&dry).unwrap();
            queue.path().to_owned()
        };
        let (apply, before) = f.propose(edit.clone());
        let row = &before["impact"][0];
        assert!(!row.to_string().contains("alias"));
        let key = testing_graduation_fingerprint_for("alias");
        let decision = HandoffDecision::new(&key, "approve", "secret-reviewer", None, None);
        assert!(
            f.queue
                .lock()
                .unwrap()
                .record_graduation_decision("alias", decision, None, &dry)
                .unwrap()
        );
        let disk = fs::read(&path).unwrap();
        f.call("/apply", apply, if stale { 409 } else { 200 });
        assert_eq!(row["after_unrestricted"], unrestricted);
        assert_eq!(fs::read(&path).unwrap(), disk);
        if stale {
            assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
            let (fresh, after) = f.propose(edit.clone());
            assert_eq!(before["impact"], after["impact"]);
            f.call("/apply", fresh, 200);
        }
    }
}

#[test]
fn graduation_without_a_filing_invalidates_forward_confirmation() {
    for source in ["api", "disk", "local", "decline"] {
        let text = "watch_all_packages: true\n";
        let f = Fixture::new(text);
        f.defer_forward();
        let dry = DryRun::new(false);
        let path = {
            let mut queue = f.queue.lock().unwrap();
            let mut entry = QueueEntry::new(
                "alias",
                "1",
                "2",
                "fixture",
                &Target::Factory,
                UpdateKind::Routine,
            );
            entry.testing = true;
            entry.testing_graduation_streak = 1;
            queue.add(entry, DedupChecks::none(), &dry).unwrap();
            let record = &mut queue.reviews_mut()[0];
            record.testing_held = true;
            record.bind_testing_destination("alias");
            record.signal_snapshot = Some(json!({}));
            record.submitter_retry_after = None;
            queue.save(&dry).unwrap();
            if source == "disk" {
                queue.set_status("alias", "done", &dry).unwrap();
            }
            queue.path().to_owned()
        };
        let edit = json!({"add_exclusion":"other"});
        let (stale, before) = f.propose(edit.clone());
        assert_eq!(before["impact"].as_array().unwrap().len(), 1);
        assert_eq!(before["impact"][0]["testing_destination"], "alias");
        let key = testing_graduation_fingerprint_for("alias");
        let decision = HandoffDecision::new(
            &key,
            if source == "decline" {
                "wait"
            } else {
                "approve"
            },
            "secret-reviewer",
            None,
            None,
        );
        match source {
            "api" => {
                let request = HttpRequest {
                    update_check_v1: false,
                    worker_protocol: false,
                    authorization: None,
                    cookie: None,
                    csrf_token: None,
                    forwarded_proto: None,
                    method: "POST".into(), path: "/api/decide".into(), query: vec![],
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&json!({"package":"alias", "fingerprint":key, "decision":"approve", "decided_by":"secret-reviewer"})).unwrap(),
                    loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
                };
                let response = handle_decide(
                    &request,
                    &f.queue,
                    &f.queue_path,
                    &ArcSwap::from_pointee(PublishedState::default()),
                    &Config::default(),
                    Some(false),
                    Some("127.0.0.1:1234".parse().unwrap()),
                    None,
                );
                assert_eq!(response.status, 200, "{}", response.body);
                assert_eq!(
                    serde_json::from_str::<Value>(&response.body).unwrap()["outcome"],
                    "graduated"
                );
            }
            "disk" => {
                let mut cli = Queue::open_read(&path).unwrap();
                assert!(
                    cli.record_graduation_decision("alias", decision, None, &dry)
                        .unwrap()
                );
                assert!(matches!(
                    cli.save_if_unmodified(&dry).unwrap(),
                    crate::queue::GuardedSave::Written
                ));
            }
            _ => {
                f.queue
                    .lock()
                    .unwrap()
                    .record_graduation_decision("alias", decision, None, &dry)
                    .unwrap();
            }
        }
        let persisted = fs::read(&path).unwrap();
        assert_eq!(
            Queue::open_read(&path)
                .unwrap()
                .find("alias")
                .unwrap()
                .testing_graduated,
            matches!(source, "api" | "disk")
        );
        {
            let queue = f.queue.lock().unwrap();
            let entry = queue.find("alias").unwrap();
            assert!(entry.pending_filing.is_none());
            assert_eq!(
                crate::queue::graduation_releases(
                    entry.testing_graduated,
                    queue.reviews()[0].testing_review_declined()
                ),
                matches!(source, "api" | "local")
            );
        }
        f.call("/apply", stale, 409);
        assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
        assert_eq!(fs::read(&path).unwrap(), persisted);
        let (fresh, after) = f.propose(edit);
        assert_eq!(before["impact"], after["impact"]);
        f.call("/apply", fresh, 200);
    }
}

#[test]
fn testing_approval_invalidates_forward_confirmation() {
    for disk_only in [true, false] {
        let text = "packages:\n  - devel:tools/bar\n";
        let f = Fixture::new(text);
        f.defer_forward();
        let dry = DryRun::new(false);
        let (path, key) = {
            let mut queue = f.queue.lock().unwrap();
            let record = &mut queue.reviews_mut()[0];
            record.signal_snapshot = Some(json!({}));
            record.testing_held = true;
            record.bind_testing_destination("bar");
            let key = record.testing_review_fingerprint().unwrap();
            queue.save(&dry).unwrap();
            // Keep the daemon copy dirty so only the persisted identity sees the CLI decision.
            queue.reviews_mut()[0].submitter_retry_after = None;
            (queue.path().to_owned(), key)
        };
        let edit = json!({"add_exclusion":"bar"});
        let (stale, before) = f.propose(edit.clone());
        let approval = HandoffDecision::new(&key, "approve", "secret-reviewer", None, None);
        if disk_only {
            let mut cli = Queue::open_read(&path).unwrap();
            cli.record_handoff_decision("bar", approval, &dry).unwrap();
            assert!(matches!(
                cli.save_if_unmodified(&dry).unwrap(),
                crate::queue::GuardedSave::Written
            ));
            assert!(Queue::open_read(&path).unwrap().reviews()[0].testing_review_approved());
            assert!(!f.queue.lock().unwrap().reviews()[0].testing_review_approved());
        } else {
            let mut queue = f.queue.lock().unwrap();
            queue
                .record_handoff_decision("bar", approval, &dry)
                .unwrap();
            assert!(queue.reviews()[0].testing_review_approved());
        }
        f.call("/apply", stale, 409);
        assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
        let (fresh, after) = f.propose(edit);
        assert_eq!(before["impact"], after["impact"]);
        f.call("/apply", fresh, 200);
    }
}

#[test]
fn testing_hold_invalidates_forward_confirmation() {
    let f = Fixture::new("packages:\n  - devel:tools/bar\n");
    f.defer_forward();
    let (stale, _) = f.propose(json!({"add_exclusion":"bar"}));
    f.queue.lock().unwrap().reviews_mut()[0].testing_mapping_hold = true;
    f.call("/apply", stale, 409);
}

#[test]
fn large_scope_preview_shares_forward_candidates() {
    use std::fmt::Write as _;
    let mut text = String::from("packages:\n");
    for i in 0..2000 {
        writeln!(text, "  - representative-package-name-{i:05}").unwrap();
    }
    let f = Fixture::new(&text);
    f.defer_forward();
    let dry = DryRun::new(false);
    {
        let mut queue = f.queue.lock().unwrap();
        for i in 1..512 {
            let mut record = queue.reviews()[0].clone();
            record.reference = format!("obs:{}", 1000 + i);
            queue.reviews_mut().push(record);
        }
        queue.save(&dry).unwrap();
    }
    let proposal = json!({
        "revision":fingerprint(text.as_bytes()),
        "edit":{"add_exclusion":"representative-package-name-00001"}
    });
    let request = HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "POST".into(),
        path: "/api/scope/preview".into(),
        query: vec![],
        content_type: Some("application/json".into()),
        body: serde_json::to_vec(&proposal).unwrap(),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    };
    let start = Instant::now();
    let response = handle(
        &request,
        &f.path,
        &f.queue,
        &f.queue_path,
        &ArcSwap::from_pointee(PublishedState::default()),
        Some("127.0.0.1:1234".parse().unwrap()),
        &mut false,
        true,
        None,
    );
    assert_eq!(response.status, 200);
    eprintln!("{} bytes in {:?}", response.body.len(), start.elapsed());
    assert!(response.body.len() < 1024 * 1024);
    let preview: Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(preview["impact"].as_array().unwrap().len(), 512);
    assert_eq!(preview["shared_candidates"].as_array().unwrap().len(), 1999);
}

#[test]
fn confirmation_rechecks_forward_reference_and_binding_with_identical_impact() {
    let text = "packages:\n  - devel:tools/bar\n";
    let f = Fixture::new(text);
    f.defer_forward();
    f.queue.lock().unwrap().reviews_mut()[0].forward_factory_package = Some("bar".into());
    let edit = json!({"add_exclusion":"bar"});
    let (original, before) = f.propose(edit.clone());
    assert_eq!(before["impact"][0]["verdict_destination"], "bar");
    f.queue.lock().unwrap().reviews_mut()[0].reference = "obs:43".into();
    let (replacement, after) = f.propose(edit.clone());
    assert_eq!(before["impact"], after["impact"]);
    f.call("/apply", original, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    f.queue.lock().unwrap().reviews_mut()[0]
        .binding
        .as_mut()
        .unwrap()
        .source_commit = Some("secret-head".into());
    let (fresh, rebound) = f.propose(edit);
    assert_eq!(after["impact"], rebound["impact"]);
    f.call("/apply", replacement, 409);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
    // Cooldown state is part of the confirmed identity: work
    // dispatching or clearing between preview and apply stales
    // the confirmation.
    f.queue.lock().unwrap().reviews_mut()[0].submitter_retry_after = None;
    f.call("/apply", fresh, 409);
    let (fresh, _) = f.propose(json!({"add_exclusion":"bar"}));
    f.call("/apply", fresh, 200);
}

#[test]
fn maintained_and_explicit_transitions_both_require_expansion_confirmation() {
    for (text, edit) in [
        ("watch_all_packages: false\n", json!({"add_package":"foo"})),
        ("packages:\n  - foo\n", json!({"remove_package":"foo"})),
    ] {
        let f = Fixture::new(text);
        let (mut apply, preview) = f.propose(edit);
        assert_eq!(preview["expands"], true);
        apply["confirm_expansion"] = json!(false);
        f.call("/apply", apply.clone(), 409);
        assert_eq!(fs::read_to_string(&f.path).unwrap(), text);
        apply["confirm_expansion"] = json!(true);
        f.call("/apply", apply, 200);
    }
}

#[test]
fn maintained_transition_and_impact_are_rechecked() {
    let f = Fixture::new("packages:\n  - foo\n");
    f.enqueue("bar", "in_progress");
    let (apply, preview) = f.propose(json!({"remove_package":"foo"}));
    assert_eq!(preview["after"]["mode"], "Maintained only");
    assert_eq!(preview["impact"][0]["status"], "in_progress");
    assert_eq!(preview["impact"][0]["after"], "requires maintainer check");
    f.enqueue("foo", "pending");
    f.call("/apply", apply, 409);
    let (apply, preview) = f.propose(json!({"add_exclusion":"foo"}));
    assert_eq!(preview["impact"][0]["after"], "out of scope");
    f.call("/apply", apply, 200);
    let queue = f.queue.lock().unwrap();
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "in_progress");
}

#[test]
fn priority_writer_external_drift_and_read_only_fail_closed() {
    let f = Fixture::new("# secret\n");
    let (apply, _) = f.propose(json!({"watch_all_packages":true}));
    let path = Path::new(&f.path);
    let lock = crate::atomic::guard_lock(path).unwrap();
    assert!(set_priority_override(path, "foo", Priority::Security).is_err());
    f.call("/apply", apply.clone(), 503);
    drop(lock);
    set_priority_override(path, "foo", Priority::Security).unwrap();
    f.call("/apply", apply, 409);
    assert_eq!(
        load_config(&f.path).unwrap().priority_override("foo"),
        Some(Priority::Security)
    );
    let (apply, _) = f.propose(json!({"watch_all_packages":true}));
    let old = fs::read_to_string(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
    f.call("/apply", apply.clone(), 503);
    assert_eq!(fs::read_to_string(path).unwrap(), old);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let external = "packages:\npackages:\n  - secret\n";
    fs::write(path, external).unwrap();
    f.call("/apply", apply, 409);
    f.call("", Value::Null, 503);
    assert!(replace_config(path, &old, "").is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), external);
}

#[test]
fn scope_get_requires_a_loopback_peer() {
    let f = Fixture::new("packages:\n  - foo\n");
    let request = parse_request(b"GET /api/scope HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    for peer in [None, Some("192.0.2.1:1234".parse().unwrap())] {
        let response = handle(
            &request,
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            peer,
            &mut false,
            false,
            None,
        );
        assert_eq!(response.status, 403);
        assert!(!response.body.contains("foo"));
    }
    f.call("", Value::Null, 200);
}

#[test]
fn scope_browser_bearer_token_does_not_open_scope() {
    // Scope is loopback-only: a presented bearer token is
    // refused even on a loopback peer, never laundered by the
    // UI proxy hop, and never opens scope to a remote peer.
    let f = Fixture::new("packages:\n  - foo\n");
    let mut request = parse_request(b"GET /api/scope HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    request.authorization = Some("Bearer 0123456789abcdef0123456789abcdef".into());
    for peer in [
        Some("127.0.0.1:1234".parse().unwrap()),
        Some("192.0.2.1:1234".parse().unwrap()),
        None,
    ] {
        for action in ["", "/preview", "/apply"] {
            request.path = format!("/api/scope{action}");
            let response = handle(
                &request,
                &f.path,
                &f.queue,
                &f.queue_path,
                &ArcSwap::from_pointee(PublishedState::default()),
                peer,
                &mut false,
                false,
                None,
            );
            assert_eq!(response.status, 403, "{action} {peer:?}");
            assert!(!response.body.contains("foo"));
        }
    }
}

#[test]
fn scope_protocol_refusal_yields_to_topology_and_credential() {
    // Combined failures: a remote peer or a presented
    // credential is named before the protocol-header
    // upgrade advice, which cannot fix either refusal.
    // Only the loopback, credential-free legacy proxy
    // hears about the missing header.
    let f = Fixture::new("packages:\n  - foo\n");
    let loopback = Some("127.0.0.1:1234".parse().unwrap());
    let remote = Some("192.0.2.1:1234".parse().unwrap());
    for action in ["", "/preview", "/apply"] {
        for (peer, authorization, named) in [
            (remote, None, "host-loopback published container port"),
            (None, None, "host-loopback published container port"),
            (loopback, Some("Bearer x"), "server token mismatch"),
            (remote, Some("Bearer x"), "server token mismatch"),
            (loopback, None, "protocol header"),
        ] {
            let request = HttpRequest {
                update_check_v1: false,
                worker_protocol: false,
                authorization: authorization.map(str::to_string),
                path: format!("/api/scope{action}"),
                method: "POST".into(),
                query: vec![],
                content_type: Some("application/json".into()),
                body: b"{}".to_vec(),
                cookie: None,
                csrf_token: None,
                forwarded_proto: None,
                loopback_trusted: false,
                forwarded_present: false,
                origin_null: false,
            };
            let response = handle(
                &request,
                &f.path,
                &f.queue,
                &f.queue_path,
                &ArcSwap::from_pointee(PublishedState::default()),
                peer,
                &mut false,
                false,
                None,
            );
            // Method before protocol: POST on the read route
            // from the loopback legacy proxy is 405; every
            // topology/credential refusal still outranks it.
            if action.is_empty() && named == "protocol header" {
                assert_eq!(response.status, 405, "{action} {peer:?}");
                continue;
            }
            assert_eq!(response.status, 403, "{action} {peer:?} {authorization:?}");
            assert!(
                response.body.contains(named),
                "{action} {peer:?} {authorization:?} must name {named:?}, got {}",
                response.body
            );
            assert!(!response.body.contains("foo"));
        }
    }
}

#[test]
fn scope_posts_require_local_browser_origins() {
    for path in ["/api/scope", "/api/scope/preview", "/api/scope/apply"] {
        for (host, allowed) in [
            ("localhost:8080", true),
            ("127.0.0.1:8080", true),
            ("[::1]:8080", true),
            ("other.example:8080", false),
            ("192.0.2.1:8080", false),
        ] {
            let raw = format!(
                "POST {path}?q HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            );
            assert_eq!(
                parse_request(raw.as_bytes()).is_ok(),
                allowed,
                "{path} {host}"
            );
        }
    }
}

#[test]
fn strict_browser_posts_only() {
    for header in [
        "Origin: https://elsewhere",
        "Origin: null",
        "Sec-Fetch-Site: cross-site",
        "Origin: http://localhost\r\nOrigin: http://localhost",
    ] {
        let raw = format!("POST /api/scope/apply HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n");
        assert!(parse_request(raw.as_bytes()).is_err());
    }
    let f = Fixture::new("");
    let mut request = parse_request(
        b"POST /api/scope/preview HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n\r\n",
    )
    .unwrap();
    let remote = Some("127.0.0.1:1234".parse().unwrap());
    let mut replaced = false;
    assert_eq!(
        handle(
            &request,
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            None,
            &mut replaced,
            false,
            None
        )
        .status,
        403
    );
    let peer = Some("192.0.2.1:1234".parse().unwrap());
    for action in ["", "/preview", "/apply"] {
        request.path = format!("/api/scope{action}");
        assert_eq!(
            handle(
                &request,
                &f.path,
                &f.queue,
                &f.queue_path,
                &ArcSwap::from_pointee(PublishedState::default()),
                peer,
                &mut replaced,
                false,
                None
            )
            .status,
            403
        );
    }
    assert_eq!(
        handle(
            &request,
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            remote,
            &mut replaced,
            true,
            None
        )
        .status,
        415
    );
    request.method = "GET".into();
    assert_eq!(
        handle(
            &request,
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            remote,
            &mut replaced,
            false,
            None
        )
        .status,
        405
    );
    assert!(!replaced);
    f.call(
        "/preview",
        json!({"revision":"bad","edit":{"add_package":"foo"},"other":"secret"}),
        400,
    );
    let (apply, _) = f.propose(json!({"watch_all_packages":true}));
    // During a cycle the apply lands from the coordinated disk
    // view instead of refusing for the cycle's whole length;
    // the running cycle finishes on its starting config.
    let _busy = f.queue.lock().unwrap();
    f.call("/apply", apply, 200);
    assert!(
        fs::read_to_string(&f.path)
            .unwrap()
            .contains("watch_all_packages")
    );
}

#[test]
fn scope_change_refuses_positional_json() {
    let f = Fixture::new("packages:\n  - foo\n");
    for (action, body) in [
        ("/preview", json!(["revision", {"add_package": "bar"}])),
        (
            "/apply",
            json!([{"revision": "x", "edit": {"add_package": "bar"}}, "c", true]),
        ),
        (
            "/apply",
            json!({"proposal": ["x", {"add_package": "bar"}], "confirmation": "c", "confirm_expansion": true}),
        ),
    ] {
        f.call(action, body, 400);
    }
}

#[test]
fn preview_binds_entry_and_forward_state_and_surfaces_escalated_forwards() {
    // Entry attempts/sr_id/action_intent moving between preview
    // and apply stales the confirmation.
    let f = Fixture::new("packages:\n  - foo\n  - bar\n");
    f.enqueue("foo", "pending");
    let (apply, preview) = f.propose(json!({"remove_package": "foo"}));
    assert_eq!(preview["impact"].as_array().unwrap().len(), 1);
    {
        f.queue.lock().unwrap().save(&DryRun::new(false)).unwrap();
        let path = f.queue.lock().unwrap().path().to_string();
        let mut disk: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        disk["entries"][0]["attempts"] = json!(1);
        fs::write(&path, serde_json::to_string(&disk).unwrap()).unwrap();
    }
    f.call("/apply", apply, 409);

    let f = Fixture::new("packages:\n  - foo\n  - bar\n");
    f.enqueue("foo", "pending");
    let (apply, _) = f.propose(json!({"remove_package": "foo"}));
    {
        f.queue.lock().unwrap().save(&DryRun::new(false)).unwrap();
        let path = f.queue.lock().unwrap().path().to_string();
        let mut disk: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        disk["entries"][0]["sr_id"] = json!("123");
        fs::write(&path, serde_json::to_string(&disk).unwrap()).unwrap();
    }
    f.call("/apply", apply, 409);

    // Escalated own-change forward appears in the preview when
    // widening would make it forward-eligible, and its status
    // is bound into the confirmation.
    let f = Fixture::new("packages:\n  - baz\n");
    f.defer_forward();
    f.queue.lock().unwrap().reviews_mut()[0].status = "escalated".into();
    let (apply, preview) = f.propose(json!({"add_package": "bar"}));
    assert!(
        preview["impact"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["status"] == "Factory forward"),
        "{preview}"
    );
    f.queue.lock().unwrap().reviews_mut()[0].status = "open".into();
    f.call("/apply", apply, 409);
}

#[test]
fn preview_surfaces_contributor_review_records_leaving_scope() {
    let f = Fixture::new("packages:\n  - foo\n  - bar\n");
    f.enqueue("foo", "pending");
    let mut record = ReviewRecord::new(
        "obs:42",
        "default",
        "obs",
        "contributor",
        "title",
        Some(crate::review_queue::ReviewBinding {
            target_repository: "devel:tools/foo".into(),
            ..Default::default()
        }),
    );
    record.verdict_role = "contributor".into();
    record.status = "open".into();
    f.queue.lock().unwrap().reviews_mut().push(record);
    let (_, preview) = f.propose(json!({"remove_package": "foo"}));
    assert!(
        preview["impact"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["status"] == "Review record"
                && row["before"] == "in scope"
                && row["after"] == "out of scope"),
        "{preview}"
    );
}

#[test]
fn scope_bodies_deserialize_into_their_dtos() {
    use crate::api_dto::{ScopeEditDto, ScopeImpactRowDto, ScopePreviewDto, ScopeViewDto};
    fn keys(value: &Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }
    // Every edit variant's external key, pinned as a literal:
    // a rename on the DTO cannot pass by round-tripping.
    for (edit, key) in [
        (ScopeEditDto::AddPackage("foo".into()), "add_package"),
        (ScopeEditDto::RemovePackage("foo".into()), "remove_package"),
        (ScopeEditDto::AddExclusion("foo".into()), "add_exclusion"),
        (
            ScopeEditDto::RemoveExclusion("foo".into()),
            "remove_exclusion",
        ),
        (ScopeEditDto::WatchAllPackages(true), "watch_all_packages"),
    ] {
        let value = serde_json::to_value(&edit).unwrap();
        assert_eq!(keys(&value), [key], "{value}");
    }
    // Override rows carry exactly package + reasons.
    let f = Fixture::new(OVERRIDES);
    let current = f.call("", Value::Null, 200);
    let rows = current["override_reasons"].as_array().unwrap();
    assert!(!rows.is_empty(), "{current}");
    for row in rows {
        assert_eq!(keys(row), ["package", "reasons"], "{row}");
    }
    // Entry and contributor-review impact rows in one preview.
    let f = Fixture::new("packages:\n  - foo\n  - bar\n");
    f.enqueue("foo", "pending");
    let mut record = ReviewRecord::new(
        "obs:42",
        "default",
        "obs",
        "contributor",
        "title",
        Some(crate::review_queue::ReviewBinding {
            target_repository: "devel:tools/foo".into(),
            ..Default::default()
        }),
    );
    record.verdict_role = "contributor".into();
    record.status = "open".into();
    f.queue.lock().unwrap().reviews_mut().push(record);
    let current = f.call("", Value::Null, 200);
    let view: ScopeViewDto = serde_json::from_value(current.clone()).unwrap();
    assert_eq!(view.mode, "Explicit list");
    assert_eq!(view.packages, ["foo", "bar"]);
    assert_eq!(
        keys(&current),
        [
            "exclusions",
            "mode",
            "override_reasons",
            "packages",
            "resolved_scope_packages",
            "revision",
            "watch_all_packages"
        ]
    );
    let (apply, preview) = f.propose(json!({"remove_package": "foo"}));
    // Nested shapes pinned as literals, not via the DTOs.
    for side in ["before", "after"] {
        assert_eq!(
            keys(&preview[side]),
            [
                "exclusions",
                "mode",
                "override_reasons",
                "packages",
                "resolved_scope_packages",
                "revision",
                "watch_all_packages"
            ],
            "{preview}"
        );
    }
    assert_eq!(keys(&preview["edit"]), ["remove_package"], "{preview}");
    assert_eq!(preview["edit"]["remove_package"], "foo");
    let dto: ScopePreviewDto = serde_json::from_value(preview.clone()).unwrap();
    assert!(dto.confirmation.is_some());
    assert_eq!(dto.before, view);
    assert_eq!(
        keys(&preview),
        [
            "after",
            "before",
            "confirmation",
            "edit",
            "expands",
            "impact",
            "shared_candidates"
        ]
    );
    assert!(dto.impact.iter().any(|row| matches!(
        row,
        ScopeImpactRowDto::Entry(row) if !row.pending_filing && row.package == "foo"
    )));
    assert!(dto.impact.iter().any(|row| matches!(
        row,
        ScopeImpactRowDto::Review(row) if row.status.as_str() == "Review record"
    )));
    for row in preview["impact"].as_array().unwrap() {
        let expected: &[&str] = if row["status"] == "Review record" {
            &["after", "before", "instance", "package", "status"]
        } else {
            &[
                "after",
                "before",
                "instance",
                "package",
                "pending_filing",
                "status",
            ]
        };
        assert_eq!(keys(row), expected, "{row}");
    }
    let saved = f.call("/apply", apply, 200);
    let saved_dto: ScopeViewDto = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(saved_dto, dto.after);
    assert_eq!(
        keys(&saved),
        [
            "exclusions",
            "mode",
            "override_reasons",
            "packages",
            "resolved_scope_packages",
            "revision",
            "watch_all_packages"
        ]
    );

    // The Factory-forward impact row: every field scope.html reads.
    let f = Fixture::new("packages:\n  - devel:tools/bar\n");
    f.enqueue("foo", "pending");
    f.defer_forward();
    let (_, preview) = f.propose(json!({"add_exclusion": "bar"}));
    let dto: ScopePreviewDto = serde_json::from_value(preview.clone()).unwrap();
    assert!(dto.impact.iter().any(|row| matches!(
        row,
        ScopeImpactRowDto::Forward(row) if row.status.as_str() == "Factory forward"
    )));
    let row = preview["impact"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["status"] == "Factory forward")
        .unwrap();
    assert_eq!(
        keys(row),
        [
            "after",
            "after_candidates",
            "after_mode",
            "after_shared",
            "after_unrestricted",
            "before",
            "before_candidates",
            "before_mode",
            "before_shared",
            "before_unrestricted",
            "impact_kind",
            "instance",
            "last_destination",
            "package",
            "status",
            "testing_destination",
            "verdict_destination"
        ]
    );
}

#[test]
fn confirmation_id_matches_legacy_value_form_with_nonempty_persisted_impact() {
    use crate::api_dto::{
        FactoryForwardStatusDto, ReviewRecordStatusDto, ScopeEditDto, ScopeEntryImpactRowDto,
        ScopeEntryStatusDto, ScopeForwardImpactRowDto, ScopeImpactKindDto, ScopeImpactRowDto,
        ScopePreviewDto, ScopeReviewImpactRowDto, ScopeViewDto,
    };
    use std::collections::BTreeSet;
    let view = |revision: &str, packages: &[&str]| ScopeViewDto {
        revision: revision.into(),
        mode: "Explicit list".into(),
        packages: packages.iter().map(|name| name.to_string()).collect(),
        exclusions: vec![],
        watch_all_packages: false,
        override_reasons: vec![],
        resolved_scope_packages: None,
    };
    let rows = vec![
        ScopeImpactRowDto::Entry(ScopeEntryImpactRowDto {
            package: "foo".into(),
            instance: "default".into(),
            status: ScopeEntryStatusDto::Pending,
            pending_filing: true,
            before: "in scope".into(),
            after: "out of scope".into(),
        }),
        ScopeImpactRowDto::Forward(ScopeForwardImpactRowDto {
            package: "bar".into(),
            instance: "default".into(),
            status: FactoryForwardStatusDto,
            before: "requires OBS mapping check".into(),
            after: "out of scope".into(),
            last_destination: Some("bar".into()),
            impact_kind: ScopeImpactKindDto::Known,
            verdict_destination: Some("bar".into()),
            testing_destination: None,
            before_mode: "Explicit list".into(),
            after_mode: "Explicit list".into(),
            before_unrestricted: false,
            after_unrestricted: true,
            before_shared: true,
            after_shared: false,
            before_candidates: BTreeSet::from(["bar".to_string()]),
            after_candidates: BTreeSet::new(),
        }),
        ScopeImpactRowDto::Review(ScopeReviewImpactRowDto {
            package: "baz".into(),
            instance: "default".into(),
            status: ReviewRecordStatusDto,
            before: "in scope".into(),
            after: "out of scope".into(),
        }),
    ];
    let legacy_rows = json!([
        {"package":"foo","instance":"default","status":"pending","pending_filing":true,"before":"in scope","after":"out of scope"},
        {"package":"bar","instance":"default","status":"Factory forward","before":"requires OBS mapping check","after":"out of scope","last_destination":"bar","impact_kind":"known","verdict_destination":"bar","testing_destination":null,"before_mode":"Explicit list","after_mode":"Explicit list","before_unrestricted":false,"after_unrestricted":true,"before_shared":true,"after_shared":false,"before_candidates":["bar"],"after_candidates":[]},
        {"package":"baz","instance":"default","status":"Review record","before":"in scope","after":"out of scope"}
    ]);
    let preview = ScopePreviewDto {
        before: view("before-revision", &["foo", "bar"]),
        after: view("after-revision", &["bar"]),
        edit: ScopeEditDto::RemovePackage("foo".into()),
        expands: false,
        impact: rows.clone(),
        shared_candidates: BTreeSet::from(["shared".to_string()]),
        confirmation: None,
    };
    let legacy_preview = json!({
        "before":{"revision":"before-revision","mode":"Explicit list","packages":["foo","bar"],"exclusions":[],"watch_all_packages":false,"override_reasons":[]},
        "after":{"revision":"after-revision","mode":"Explicit list","packages":["bar"],"exclusions":[],"watch_all_packages":false,"override_reasons":[]},
        "edit":{"remove_package":"foo"},
        "expands":false,
        "impact":legacy_rows.clone(),
        "shared_candidates":["shared"]
    });
    let identities = vec![json!(["merged", null])];
    let persisted_identities = vec![json!(["persisted", true])];
    let expected = fingerprint(
        &serde_json::to_vec(&(
            &legacy_preview,
            identities.clone(),
            [3u8; 32],
            (legacy_rows, persisted_identities.clone(), [9u8; 32]),
        ))
        .unwrap(),
    );
    assert_eq!(
        confirmation_id(
            &preview,
            identities.clone(),
            [3u8; 32],
            (rows.clone(), persisted_identities.clone(), [9u8; 32])
        ),
        expected
    );
    // A sweep landing between preview and apply changes only
    // the resolved scope size: the confirmation binds the
    // same id with the size present, changed, or absent, so
    // the apply is not staled by display-only evidence.
    let mut swept = preview.clone();
    swept.before.resolved_scope_packages = Some(7);
    swept.after.resolved_scope_packages = Some(9);
    assert_eq!(
        confirmation_id(
            &swept,
            identities,
            [3u8; 32],
            (rows, persisted_identities, [9u8; 32])
        ),
        expected
    );
}

#[test]
fn preview_refuses_an_impacted_entry_with_an_unknown_status() {
    // The entry row's status is the typed entry vocabulary:
    // an impacted entry outside it fails the preview closed
    // instead of dropping the row from the confirmation.
    let f = Fixture::new("packages:\n  - foo\n");
    // The refusal names the entry and its unknown status, but
    // the status is store-controlled: sanitized and bounded,
    // so it cannot forge a log line or flood the response.
    f.enqueue("foo", &format!("mystery\nforged{}", "x".repeat(2000)));
    let current = f.call("", Value::Null, 200);
    let refused = f.call(
        "/preview",
        json!({"revision": current["revision"], "edit": {"remove_package": "foo"}}),
        503,
    );
    let error = refused["error"].as_str().unwrap();
    assert!(error.contains("foo"), "{error}");
    assert!(error.contains("mystery"), "{error}");
    assert!(!error.chars().any(|c| c.is_control()), "{error}");
    assert!(error.chars().count() < 512, "{}", error.chars().count());
}

#[test]
fn scope_read_refuses_duplicate_query_keys() {
    let f = Fixture::new("packages:\n  - foo\n");
    let request = HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        path: "/api/scope".into(),
        method: "GET".into(),
        query: vec![("page".into(), "1".into()), ("page".into(), "2".into())],
        content_type: None,
        body: Vec::new(),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    };
    let mut replaced = false;
    let response = handle(
        &request,
        &f.path,
        &f.queue,
        &f.queue_path,
        &ArcSwap::from_pointee(PublishedState::default()),
        Some("127.0.0.1:1234".parse().unwrap()),
        &mut replaced,
        true,
        None,
    );
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(!replaced);
}

#[test]
fn scope_attested_ui_token_opens_remote_peer() {
    let f = Fixture::new("packages:\n  - devel:tools/bar\n");
    let remote: SocketAddr = "10.89.0.5:1234".parse().unwrap();
    let get = |authorization: Option<&str>| HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: authorization.map(str::to_string),
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        path: "/api/scope".into(),
        method: "GET".into(),
        query: vec![],
        content_type: None,
        body: Vec::new(),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    };
    let token = "test-token-0123456789abcdef0123456789";
    // Valid token + protocol header: the UI attestation.
    let mut replaced = false;
    let response = handle(
        &get(Some(&format!("Bearer {token}"))),
        &f.path,
        &f.queue,
        &f.queue_path,
        &ArcSwap::from_pointee(PublishedState::default()),
        Some(remote),
        &mut replaced,
        true,
        Some(token),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    // Valid token without the protocol header names it.
    let response = handle(
        &get(Some(&format!("Bearer {token}"))),
        &f.path,
        &f.queue,
        &f.queue_path,
        &ArcSwap::from_pointee(PublishedState::default()),
        Some(remote),
        &mut replaced,
        false,
        Some(token),
    );
    assert_eq!(response.status, 403);
    assert!(
        response.body.contains("protocol header"),
        "{}",
        response.body
    );
    // Wrong token and no token stay topology refusals.
    for authorization in [Some("Bearer wrong-token-0123456789abcdef"), None] {
        let response = handle(
            &get(authorization),
            &f.path,
            &f.queue,
            &f.queue_path,
            &ArcSwap::from_pointee(PublishedState::default()),
            Some(remote),
            &mut replaced,
            true,
            Some(token),
        );
        assert_eq!(response.status, 403, "{authorization:?}");
        assert!(response.body.contains("loopback"), "{}", response.body);
    }
    assert!(!replaced);
}

#[test]
fn scope_daemon_hop_bridge_shape_parses() {
    // The UI proxy hop: bridge peer, daemon's own Host, no
    // Origin, server-side token plus protocol header. The
    // parser must pass it to the handler attestation.
    let peer: SocketAddr = "10.89.0.77:1234".parse().unwrap();
    for wire in [
        "GET /api/scope HTTP/1.1\r\nHost: freshcrab:8081\r\nX-Freshcrab-Scope: 1\r\nAuthorization: Bearer test-token\r\n\r\n",
        "POST /api/scope/preview HTTP/1.1\r\nHost: freshcrab:8081\r\nX-Freshcrab-Scope: 1\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let request = read_request(
            &mut wire.as_bytes(),
            Instant::now() + Duration::from_secs(5),
            Some(peer),
        )
        .expect("daemon scope hop parses");
        assert!(request.authorization.is_some());
    }
}

#[test]
fn scope_daemon_hop_shape_negatives_refuse() {
    let peer: SocketAddr = "10.89.0.77:1234".parse().unwrap();
    for wire in [
        // No protocol header.
        "GET /api/scope HTTP/1.1\r\nHost: freshcrab:8081\r\nAuthorization: Bearer test-token\r\n\r\n",
        // No credential.
        "GET /api/scope HTTP/1.1\r\nHost: freshcrab:8081\r\nX-Freshcrab-Scope: 1\r\n\r\n",
        // Browser Origin present: not the headerless hop.
        "GET /api/scope HTTP/1.1\r\nHost: freshcrab:8081\r\nX-Freshcrab-Scope: 1\r\nAuthorization: Bearer test-token\r\nOrigin: http://freshcrab:8081\r\n\r\n",
        // Fetch metadata present.
        "POST /api/scope/preview HTTP/1.1\r\nHost: freshcrab:8081\r\nX-Freshcrab-Scope: 1\r\nAuthorization: Bearer test-token\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        assert!(
            read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                Some(peer),
            )
            .is_err(),
            "{wire}"
        );
    }
}

#[test]
fn scope_edits_judge_entries_as_config_load_does() {
    // A qualified package entry config load accepts must be
    // addable and removable through the scope edit judge; a
    // qualified exclusion config load refuses must be refused
    // here too, while a bare exclusion still edits.
    let text = "packages:\n  - foo\n";
    let before = load_config_text(text).unwrap();
    let (updated, after, _) = edited(
        text,
        &before,
        &crate::api_dto::ScopeEditDto::AddPackage("devel:foo/foo".into()),
    )
    .expect("qualified package add");
    assert_eq!(after.packages, ["foo", "devel:foo/foo"]);
    let (_, after, _) = edited(
        &updated,
        &after,
        &crate::api_dto::ScopeEditDto::RemovePackage("devel:foo/foo".into()),
    )
    .expect("qualified package remove");
    assert_eq!(after.packages, ["foo"]);
    assert!(
        edited(
            text,
            &before,
            &crate::api_dto::ScopeEditDto::AddExclusion("foo/bar".into()),
        )
        .is_none(),
        "qualified exclusion refused"
    );
    assert!(
        edited(
            text,
            &before,
            &crate::api_dto::ScopeEditDto::AddExclusion("foo:bar".into()),
        )
        .is_none(),
        "project-shaped exclusion refused"
    );
    let (_, after, _) = edited(
        text,
        &before,
        &crate::api_dto::ScopeEditDto::AddExclusion("gcc".into()),
    )
    .expect("bare exclusion add");
    assert_eq!(after.exclusions, ["gcc"]);
    // A single bug component/product exclusion with spaces edits
    // through the same judge config load reads, add and remove.
    let (updated, after, _) = edited(
        text,
        &before,
        &crate::api_dto::ScopeEditDto::AddExclusion("SUSE Studio".into()),
    )
    .expect("component exclusion add");
    assert_eq!(after.exclusions, ["SUSE Studio"]);
    assert!(!after.watched_bug("Some Product/SUSE Studio"));
    let (_, after, _) = edited(
        &updated,
        &after,
        &crate::api_dto::ScopeEditDto::RemoveExclusion("SUSE Studio".into()),
    )
    .expect("component exclusion remove");
    assert!(after.exclusions.is_empty());
    // A qualified package leaf that is project-shaped is refused
    // here exactly as config load refuses it.
    assert!(
        edited(
            text,
            &before,
            &crate::api_dto::ScopeEditDto::AddPackage("devel:foo/devel:bar".into()),
        )
        .is_none(),
        "project-shaped qualified leaf refused"
    );
    // A project-shaped bare package entry and punctuation-only
    // entries name nothing config load accepts, so the edit
    // judge refuses them too.
    for edit in [
        crate::api_dto::ScopeEditDto::AddPackage("devel:foo".into()),
        crate::api_dto::ScopeEditDto::AddPackage("---".into()),
        crate::api_dto::ScopeEditDto::AddExclusion("---".into()),
        crate::api_dto::ScopeEditDto::AddExclusion("...".into()),
    ] {
        assert!(edited(text, &before, &edit).is_none(), "{edit:?} refused");
    }
}
