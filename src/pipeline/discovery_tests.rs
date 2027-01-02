use super::*;
use crate::discovery::{CoverageVerdict, PackageCoverage, SourceState};
use crate::http::FakeHttpClient;
use crate::queue::UpdateKind;
use crate::review_queue::{Instance, InstanceScan, ReviewRecord};
use crate::target::Target;
use geectl::auth::Credentials;

#[test]
fn update_check_cannot_follow_a_changed_obs_default_across_restart() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let original = checks::instance_key("https://old.example/").unwrap();
    let new_base = "https://new.example";
    let current = checks::instance_key(new_base).unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue
        .request_check(&original, "foo".into(), 1, &DryRun::new(false))
        .unwrap();
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    assert_eq!(queue.update_checks[0].instance, original);
    assert!(
        crate::daemon::verified_check_instance(true, "https://old.example", || Some(
            current.clone()
        ))
        .is_none()
    );
    queue.check_instance =
        crate::daemon::verified_check_instance(true, new_base, || Some(current.clone()));
    assert!(matches!(
        queue
            .request_check(&current, "foo".into(), 2, &DryRun::new(false))
            .unwrap(),
        checks::Admission::Queued(2)
    ));
    queue
        .request_check(&current, "bar".into(), 3, &DryRun::new(false))
        .unwrap();
    let fake = FakeHttpClient::new()
        .with(
            "https://new.example/source/openSUSE:Factory/foo/foo.spec",
            "Version: 2.0\n",
        )
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo":"fedora_41","version":"2.0","status":"newest"}]"#,
        );
    let obs = crate::test_support::test_obs_client_with_base(&fake, new_base);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let config = Config {
        report_only: false,
        packages: vec!["foo".into(), "bar".into()],
        ..Config::default()
    };
    discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::Requested,
        None,
        None,
        &[],
    )
    .unwrap();
    let disk = Queue::open_read(path).unwrap();
    assert_eq!(disk.update_checks[0].outcome, Outcome::InstanceChanged);
    assert_eq!(disk.update_checks[1].outcome, Outcome::Current);
    assert_eq!(disk.update_checks[2].outcome, Outcome::Pending);
    assert!(disk.entries().is_empty());
    assert!(!fake.gets().iter().any(|url| url.contains("bar")));
}

#[test]
fn dry_requested_check_consumes_into_shadow_and_leaves_live_untouched() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let live_path = dir.path().join("queue.json");
    let live = live_path.to_str().unwrap();
    let dry = DryRun::new(true);
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let mut queue = Queue::open_for_mode(live, &dry).unwrap();
    assert!(queue.is_shadow());
    queue
        .request_check(&instance, "foo".into(), 1, &dry)
        .unwrap();
    queue.check_instance = Some(instance);
    let fake = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Version: 2.0\n",
        )
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo":"fedora_41","version":"2.0","status":"newest"}]"#,
        );
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &dry);
    let config = Config {
        report_only: false,
        packages: vec!["foo".into()],
        ..Config::default()
    };
    discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &dry,
        Sweep::Requested,
        None,
        None,
        &[],
    )
    .unwrap();
    assert!(!live_path.exists(), "live store must not be created");
    let disk = Queue::open_read(&format!("{live}.dry-run")).unwrap();
    assert_eq!(disk.update_checks[0].outcome, Outcome::Current);
}

#[test]
fn dry_outcomes_reconcile_persists_to_shadow_only() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let live_path = dir.path().join("queue.json");
    let live = live_path.to_str().unwrap();
    let dry = DryRun::new(true);
    let mut queue = Queue::open_for_mode(live, &dry).unwrap();
    queue.outcomes.submitted(
        "foo",
        "default",
        "1400001",
        now_unix(),
        geectl::obs::OBS_API_BASE,
    );
    queue.save(&dry).unwrap();
    let gateway = crate::test_support::FakeObsGateway::new();
    let mut save_failed = false;
    reconcile_outcomes(&mut queue, &gateway, &dry, &mut save_failed).unwrap();
    assert!(!save_failed);
    assert_eq!(
        queue.outcomes.obs_submits[0].state,
        crate::outcomes::Filing::Unknown
    );
    assert!(!live_path.exists(), "live store must not be created");
    let disk = Queue::open_read(&format!("{live}.dry-run")).unwrap();
    assert_eq!(
        disk.outcomes.obs_submits[0].state,
        crate::outcomes::Filing::Unknown,
        "reconciled outcome persisted to shadow"
    );
}

#[test]
fn empty_cli_membership_neither_broadens_dispatch_nor_consumes_immediate_checks() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    queue
        .request_check(&instance, "foo".into(), 1, &DryRun::new(false))
        .unwrap();
    queue.check_instance = Some(instance);
    let config = Config {
        watch_all_packages: true,
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let fake = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&fake, factory, None, &live);
    for sweep in [Sweep::OneShot, Sweep::Scheduled, Sweep::Requested] {
        let discovery = discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            Some(&[]),
            &live,
            sweep,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            discovery.maintained,
            crate::queue::OwnedEntryMembership::Explicit(BTreeSet::new())
        );
        assert!(discovery.entries.is_empty());
        assert_eq!(queue.update_checks[0].outcome, Outcome::Pending);
    }
    assert!(fake.gets().is_empty() && fake.authed_gets().is_empty());
}

#[test]
fn leap_discovery_queues_embargoed_entry_held() {
    // Admission carries the embargo verdict: the queued
    // entry is held, carries no CVE id, and no Factory
    // entry is created for it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let fake = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let leap_cves = vec![crate::config::LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: true,
    }];
    let watcher = Watcher::new(&fake, factory, None, &live)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(leap_cves.clone());
    let config = Config {
        report_only: false,
        packages: vec!["foo".into()],
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        leap_cves,
        testing: true,
        ..Config::default()
    };
    let discovery = discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::OneShot,
        None,
        None,
        &[],
    )
    .unwrap();
    assert_eq!(discovery.entries.len(), 1);
    assert_eq!(queue.entries().len(), 1);
    let queued = &queue.entries()[0];
    assert!(queued.embargoed);
    assert!(queued.cves.is_empty());
    assert_eq!(queued.kind, UpdateKind::Security);
    assert!(queued.testing);
    assert!(
        !queue
            .entries()
            .iter()
            .any(|entry| entry.target == Target::Factory)
    );
    assert!(
        queue
            .pending_prioritized(&config, crate::queue::now_unix())
            .is_empty()
    );
}

#[test]
fn leap_only_empty_packages_spends_no_factory_scope_reads() {
    // A Leap-only pass with no explicit package list bounds
    // its sweep by the listed Leap packages and the
    // maintained Leap set: it resolves no Factory
    // maintainer scope and fetches no Factory package list,
    // with or without `watch_all_packages` (the broad flag
    // names Factory, which this config does not target).
    for watch_all_packages in [false, true] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let fake = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            );
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let live = DryRun::new(false);
        let leap_cves = vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: true,
        }];
        let watcher = Watcher::new(&fake, factory, None, &live)
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(leap_cves.clone())
            .with_leap_scope_bound(crate::watcher::LeapScopeBound::Maintained {
                exclusions: Vec::new(),
            });
        let config = Config {
            report_only: false,
            packages: Vec::new(),
            watch_all_packages,
            targets: vec![Target::Leap {
                version: "16.0".to_string(),
            }],
            leap_cves,
            testing: true,
            ..Config::default()
        };
        let discovery = discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            Sweep::OneShot,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            discovery.maintained,
            crate::queue::OwnedEntryMembership::Unbounded
        );
        assert_eq!(discovery.entries.len(), 1);
        assert!(queue.entries()[0].embargoed);
        let reads: Vec<String> = fake.gets().into_iter().chain(fake.authed_gets()).collect();
        assert!(
            !reads.iter().any(|url| url.contains("search/package")
                || url.contains("group?login")
                || url.contains("_maintainership")
                || url.ends_with("source/openSUSE:Factory")),
            "Factory scope reads spent: {reads:?}"
        );
    }
}

#[test]
fn leap_discovery_queues_security_entry_with_cves() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let fake = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let leap_cves = vec![crate::config::LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: false,
    }];
    let watcher = Watcher::new(&fake, factory, None, &live)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(leap_cves.clone());
    let config = Config {
        report_only: false,
        packages: vec!["foo".into()],
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        leap_cves,
        testing: true,
        ..Config::default()
    };
    let discovery = discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::OneShot,
        None,
        None,
        &[],
    )
    .unwrap();
    assert_eq!(discovery.entries.len(), 1);
    let queued = &queue.entries()[0];
    assert_eq!(
        queued.target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
    assert_eq!(queued.kind, UpdateKind::Security);
    assert_eq!(queued.cves, vec!["CVE-2026-12345".to_string()]);
    assert!(queued.testing, "Leap entry admitted marked testing");
    assert_eq!(queued.factory_version, "1.9");
    assert_eq!(queued.upstream_version, "2.0");
    // No Factory dedup reads: the devel and open-SR checks
    // never present for a Leap entry.
    assert!(
        !fake
            .authed_gets()
            .iter()
            .any(|url| url.contains("devel") || url.contains("search")),
        "{:?}",
        fake.authed_gets()
    );
}

#[test]
fn leap_discovery_queues_beside_factory_entry() {
    // Queue entries are keyed by (target, package,
    // instance): a Factory entry left from a previous run
    // stands, and the Leap security entry queues beside
    // it instead of refreshing into it or being skipped.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &DryRun::new(false),
        )
        .unwrap();
    let fake = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let leap_cves = vec![crate::config::LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: false,
    }];
    let watcher = Watcher::new(&fake, factory, None, &live)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(leap_cves.clone());
    let config = Config {
        report_only: false,
        packages: vec!["foo".into()],
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        leap_cves,
        testing: true,
        ..Config::default()
    };
    discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::OneShot,
        None,
        None,
        &[],
    )
    .unwrap();
    assert_eq!(queue.entries().len(), 2);
    let factory = queue
        .entries()
        .iter()
        .find(|entry| entry.target == Target::Factory)
        .unwrap();
    assert!(factory.cves.is_empty());
    assert_eq!(factory.kind, UpdateKind::Routine);
    let leap = queue
        .entries()
        .iter()
        .find(|entry| entry.target.is_leap())
        .unwrap();
    assert_eq!(leap.kind, UpdateKind::Security);
    assert_eq!(leap.cves, vec!["CVE-2026-12345".to_string()]);
    assert!(leap.testing);
}

#[test]
fn leap_discovery_queues_past_terminal_factory_entry() {
    // A terminal Factory entry is finished work, not a
    // cross-target block: the Leap entry queues beside it
    // instead of being skipped forever — at the same
    // upstream version too: cancelling the Factory update
    // does not park the Leap security entry. Graduation
    // earned filing Factory does not carry across: the
    // Leap entry starts its testing streak over, and
    // discovery admits it marked testing so it holds even
    // in a non-testing run (a Leap entry left across a
    // restart onto Factory must not file live).
    for status in ["done", "cancelled"] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut factory_entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        factory_entry.testing_graduated = true;
        factory_entry.testing_graduation_streak = 3;
        queue
            .add(factory_entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
        queue
            .set_status("foo", status, &DryRun::new(false))
            .unwrap();
        let fake = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            );
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let live = DryRun::new(false);
        let leap_cves = vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }];
        let watcher = Watcher::new(&fake, factory, None, &live)
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(leap_cves.clone());
        let config = Config {
            report_only: false,
            packages: vec!["foo".into()],
            targets: vec![Target::Leap {
                version: "16.0".to_string(),
            }],
            leap_cves,
            testing: true,
            ..Config::default()
        };
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            Sweep::OneShot,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(queue.entries().len(), 2, "status {status}");
        let terminal = queue
            .entries()
            .iter()
            .find(|entry| entry.target == Target::Factory)
            .unwrap();
        assert_eq!(terminal.status, status, "status {status}");
        let queued = queue
            .entries()
            .iter()
            .find(|entry| entry.target.is_leap())
            .unwrap();
        assert_eq!(
            queued.target,
            Target::Leap {
                version: "16.0".to_string()
            },
            "status {status}"
        );
        assert_eq!(queued.kind, UpdateKind::Security, "status {status}");
        assert_eq!(queued.status, "pending", "status {status}");
        assert_eq!(
            queued.cves,
            vec!["CVE-2026-12345".to_string()],
            "status {status}"
        );
        assert!(!queued.testing_graduated, "status {status}");
        assert_eq!(queued.testing_graduation_streak, 0, "status {status}");
        // Admitted marked testing, so the hold applies
        // whatever run files it.
        assert!(queued.testing, "status {status}");
        assert!(queued.testing_hold_applies(true), "status {status}");
        assert!(queued.testing_hold_applies(false), "status {status}");
    }
}

#[test]
fn requested_check_ignores_foreign_target_sr() {
    // The requested-sweep filed shortcut is target-bound:
    // a Leap SR at the same version does not report a
    // Factory request as filed. The Factory entry queues
    // beside the Leap entry whatever its status; the Leap
    // entry stands untouched.
    for status in ["blocked", "done"] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut leap_entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "16.0".to_string(),
            },
            UpdateKind::Security,
        )
        .with_cves(vec!["CVE-2026-12345".to_string()]);
        leap_entry.sr_id = Some("1400001".to_string());
        queue
            .add(leap_entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
        queue
            .set_status("foo", status, &DryRun::new(false))
            .unwrap();
        let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
        queue.check_instance = Some(instance.clone());
        queue
            .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
            .unwrap();
        let fake = recovery_http(false);
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let live = DryRun::new(false);
        let watcher = Watcher::new(&fake, factory, None, &live);
        let config = Config {
            report_only: false,
            packages: vec!["foo".into()],
            ..Config::default()
        };
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            Sweep::Requested,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            queue.update_checks[0].outcome,
            Outcome::Queued,
            "status {status}"
        );
        assert_eq!(queue.entries().len(), 2, "status {status}");
        let leap = queue
            .entries()
            .iter()
            .find(|entry| entry.target.is_leap())
            .unwrap();
        assert_eq!(leap.status, status, "status {status}");
        let factory = queue
            .entries()
            .iter()
            .find(|entry| entry.target == Target::Factory)
            .unwrap();
        assert_eq!(factory.status, "pending", "status {status}");
    }
}

#[test]
fn update_check_waits_through_scheduled_last_good_config_fallback() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let url = geectl::obs::OBS_API_BASE;
    let resolve = || checks::instance_key(url);
    queue
        .request_check(&resolve().unwrap(), "foo".into(), 1, &DryRun::new(false))
        .unwrap();
    let config_path = dir.path().join("config.yaml");
    let config = Config {
        report_only: false,
        packages: vec!["other".into()],
        exclusions: vec!["other".into()],
        ..Config::default()
    };
    let fake = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&fake, factory, None, &live);
    for (text, expected) in [
        ("targets: invalid", Outcome::Pending),
        (
            "report_only: false\npackages:\n  - other\nexclusions:\n  - other\n",
            Outcome::OutsideScope,
        ),
    ] {
        std::fs::write(&config_path, text).unwrap();
        let loaded = crate::config::load_config(config_path.to_str().unwrap()).is_ok();
        queue.check_instance = crate::daemon::verified_check_instance(loaded, url, resolve);
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            Sweep::Scheduled,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            Queue::open_read(path).unwrap().update_checks[0].outcome,
            expected
        );
    }
}

#[test]
fn update_check_scope_failure_after_restart_finishes_pending_requests() {
    let live = DryRun::new(false);
    let config = Config {
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let fake = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    for scheduled in [true, false] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
        let mut queue = Queue::open(path).unwrap();
        for package in ["foo", "bar"] {
            queue
                .request_check(&instance, package.into(), 5, &DryRun::new(false))
                .unwrap();
        }
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        queue.check_instance = Some(instance.clone());
        assert!(matches!(
            queue
                .request_check(&instance, "foo".into(), 6, &DryRun::new(false))
                .unwrap(),
            checks::Admission::Pending(1)
        ));
        let error = if scheduled {
            let mut observer = Observer::initialize(&config.observer, path, &live).unwrap();
            run_pipeline_once(
                &geectl_http,
                &fake,
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                None,
                "",
                &live,
                &Testing::new(false),
                Some(&mut observer),
                Sweep::Scheduled,
                DownSet::default(),
                &Metrics::new(),
                &[],
            )
            .unwrap_err()
        } else {
            discover_updates(
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                None,
                &live,
                Sweep::Requested,
                None,
                None,
                &[],
            )
            .unwrap_err()
        };
        assert_eq!(error, MAINTAINED_PACKAGES_LOOKUP_FAILED);
        let disk = Queue::open_read(path).unwrap();
        assert!(disk.entries().is_empty());
        assert_eq!(disk.update_checks.len(), 2);
        assert_eq!(disk.update_checks[0].outcome, Outcome::ScopeFailed);
        assert_eq!(
            disk.update_checks[1].outcome,
            if scheduled {
                Outcome::ScopeFailed
            } else {
                Outcome::Pending
            }
        );
    }
}

#[test]
fn update_check_watch_all_requires_factory_listing() {
    check_factory_listing(500, "unavailable", Outcome::ScopeFailed);
}

#[test]
fn update_check_watch_all_rejects_unlisted_spec() {
    check_factory_listing(
        200,
        r#"<directory><entry name="aaa"/></directory>"#,
        Outcome::OutsideScope,
    );
}

#[test]
fn update_check_watch_all_narrows_factory_listing() {
    check_factory_listing(
        200,
        r#"<directory><entry name="aaa"/><entry name="foo"/></directory>"#,
        Outcome::Queued,
    );
}

fn check_factory_listing(status: u16, body: &str, expected: Outcome) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue
        .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
        .unwrap();
    queue.check_instance = Some(instance);
    let config = Config {
        watch_all_packages: true,
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let listing = "https://api.opensuse.org/source/openSUSE:Factory";
    let fake = recovery_http(false).with_status(listing, status, body);
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let result = discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::Requested,
        None,
        None,
        &[],
    );
    drop(queue);
    let disk = Queue::open_read(path).unwrap();
    assert_eq!(disk.update_checks[0].outcome, expected);
    assert_eq!(result.is_err(), expected == Outcome::ScopeFailed);
    assert_eq!(disk.in_flight("foo"), expected == Outcome::Queued);
    assert!(disk.find("aaa").is_none());
    let mut gets = fake.gets();
    gets.extend(fake.authed_gets());
    assert_eq!(gets.iter().filter(|url| *url == listing).count(), 1);
    assert!(!gets.iter().any(|url| url.ends_with("/aaa.spec")));
    assert_eq!(
        gets.iter().any(|url| url.ends_with("/foo.spec")),
        expected == Outcome::Queued
    );
}

#[test]
fn update_check_preserves_worker_intent_across_guarded_writes() {
    use crate::queue::{CancelPhase, DeclinedFiling, RunAction, SpawnRecord};
    let dry = DryRun::new(false);
    let config = Config {
        packages: vec!["foo".into()],
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let fake = recovery_http(false);
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &dry);
    for phase in [
        CancelPhase::Requested,
        CancelPhase::Cancelled,
        CancelPhase::Retried,
    ] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        queue.check_instance = Some(instance.clone());
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
        queue
            .transition_to_working_for("foo", "", "worker", None, now_unix(), &dry)
            .unwrap();
        queue
            .record_spawn_for("foo", "", SpawnRecord::new("run", "id", "name", "."), &dry)
            .unwrap();
        queue.save(&dry).unwrap();
        let cancel = queue
            .find("foo")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap();
        Queue::open_read(path)
            .unwrap()
            .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
            .unwrap();
        assert!(
            queue
                .request_run_action(RunAction::Cancel, &cancel, &dry)
                .unwrap()
        );
        if phase != CancelPhase::Requested {
            let entry = queue.find("foo").unwrap().clone();
            queue
                .reconcile_cancel(&entry, CancelPhase::Cancelled, now_unix(), &dry)
                .unwrap();
            queue.save(&dry).unwrap();
        }
        if phase == CancelPhase::Retried {
            let retry = RunAction::Retry(1);
            let body = queue.find("foo").unwrap().run_request(retry).unwrap();
            assert!(queue.request_run_action(retry, &body, &dry).unwrap());
        }
        let before = queue.find("foo").unwrap().clone();
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &dry,
            Sweep::Requested,
            None,
            None,
            &[],
        )
        .unwrap();
        let disk = Queue::open_read(path).unwrap();
        let after = disk.find("foo").unwrap();
        assert_eq!(after.status, before.status);
        assert_eq!(after.cancellation, before.cancellation);
        assert_eq!(after.spawn_record, before.spawn_record);
        assert_eq!(
            disk.update_checks[0].outcome,
            if phase == CancelPhase::Cancelled {
                Outcome::Deferred
            } else {
                Outcome::InFlight
            }
        );
        let mut declined = after.clone();
        declined.declined_filing = Some(DeclinedFiling {
            sr_id: "42".into(),
            upstream_version: "2.0".into(),
            decliner: "test".into(),
            comment: "fix".into(),
        });
        assert_eq!(
            declined.parks_decline("foo", "", "2.0", UpdateKind::Routine, &Target::Factory),
            phase == CancelPhase::Retried
        );
    }
}

#[test]
fn update_check_prior_filing_guard_only_restricts_requested_wakes() {
    let live = DryRun::new(false);
    let config = Config {
        packages: vec!["foo".into()],
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    for filed in ["2.0", "2.1"] {
        for (sweep, pending) in [
            (Sweep::Scheduled, false),
            (Sweep::Scheduled, true),
            (Sweep::Requested, true),
        ] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let path = path.to_str().unwrap();
            let mut queue = Queue::open(path).unwrap();
            queue
                .add(
                    QueueEntry::new(
                        "foo",
                        "1.9",
                        filed,
                        "repology",
                        &Target::Factory,
                        UpdateKind::Routine,
                    ),
                    DedupChecks::none(),
                    &live,
                )
                .unwrap();
            queue.mark_filed("foo", "42", &live).unwrap();
            queue.save(&live).unwrap();
            if pending {
                queue
                    .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
                    .unwrap();
            }
            queue.check_instance = Some(instance.clone());
            let fake = recovery_http(false);
            let obs = crate::test_support::test_obs_client(&fake);
            let factory = FactoryClient::new(&obs);
            let watcher = Watcher::new(&fake, factory, None, &live);
            discover_updates(
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                None,
                &live,
                sweep,
                None,
                None,
                &[],
            )
            .unwrap();
            let disk = Queue::open_read(path).unwrap();
            let entry = disk.find("foo").unwrap();
            assert_eq!(entry.filed_filing.as_ref().unwrap().upstream_version, filed);
            if sweep == Sweep::Requested {
                assert_eq!(entry.status, "done");
                assert_eq!(entry.sr_id.as_deref(), Some("42"));
                assert_eq!(disk.update_checks[0].outcome, Outcome::Filed);
            } else {
                assert_eq!(entry.status, "pending", "filed={filed}, check={pending}");
                assert_eq!(entry.upstream_version, "2.0");
                assert!(entry.sr_id.is_none());
                if pending {
                    assert_eq!(disk.update_checks[0].outcome, Outcome::Queued);
                }
            }
        }
    }
}

#[test]
fn update_check_requested_git_scope_failure_is_package_specific() {
    check_git_scope_failure(Sweep::Requested, false);
}

#[test]
fn update_check_scheduled_git_scope_failure_is_package_specific() {
    check_git_scope_failure(Sweep::Scheduled, false);
}

#[test]
fn update_check_requested_git_index_failure_leaves_membership_unknown() {
    check_git_scope_failure(Sweep::Requested, true);
}

#[test]
fn update_check_scheduled_git_index_failure_leaves_membership_unknown() {
    check_git_scope_failure(Sweep::Scheduled, true);
}

fn git_scope_http(index_failed: bool, status: u16) -> FakeHttpClient {
    recovery_http(false)
        .with("https://api.opensuse.org/group?login=test", "<directory></directory>")
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
            r#"<collection matches="3"><package name="current" project="devel:current"><title>Current</title></package><package name="broken" project="devel:broken"><title>Broken</title></package><package name="skipped" project="devel:bar"><title>Skipped</title></package></collection>"#,
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/skipped/_meta",
            r#"<package name="skipped" project="devel:bar"><person userid="test" role="maintainer"/></package>"#,
        )
        .with(
            "https://api.opensuse.org/source/devel:current/current/_meta",
            r#"<package name="current" project="devel:current"><person userid="test" role="maintainer"/></package>"#,
        )
        .with(
            "https://api.opensuse.org/source/devel:broken/broken/_meta",
            r#"<package name="broken" project="devel:broken"><person userid="test" role="maintainer"/></package>"#,
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            r#"<directory><entry name="bar"/><entry name="excluded"/><entry name="other"/><entry name="current"/><entry name="broken"/><entry name="skipped"/></directory>"#,
        )
        .with_status(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            if index_failed { 500 } else { 200 },
            "bar devel:bar\nexcluded devel:bar\nskipped devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            r#"<project name="devel:bar"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>"#,
        )
        .with_status(
            "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
            status,
            "private failure detail",
        )
}

#[test]
fn update_check_partial_scope_auth_finishes_only_affected_request() {
    check_early_auth("bar", Outcome::ScopeFailed, Sweep::Requested, false);
    check_early_auth("bar", Outcome::ScopeFailed, Sweep::Scheduled, false);
}

#[test]
fn update_check_watcher_auth_finishes_only_affected_request() {
    check_early_auth("broken", Outcome::Failed, Sweep::Requested, false);
    check_early_auth("broken", Outcome::Failed, Sweep::Scheduled, false);
}

#[test]
fn update_check_early_auth_survives_failed_save() {
    check_early_auth("bar", Outcome::Pending, Sweep::Requested, true);
    check_early_auth("broken", Outcome::Pending, Sweep::Scheduled, true);
}

fn check_early_auth(package: &str, expected: Outcome, sweep: Sweep, fail_save: bool) {
    let http = git_scope_http(false, 401).with_status(
        "https://api.opensuse.org/source/openSUSE:Factory/broken/broken.spec",
        401,
        "private failure detail",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = geectl::gitea::GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "fixture".into(),
        },
    )
    .unwrap();
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&http, factory, None, &live);
    let mut config = Config {
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    if package == "broken" {
        config.packages = vec!["broken".into(), "current".into()];
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue.check_instance = Some(instance.clone());
    let mut packages = [package, "current"];
    if sweep == Sweep::Scheduled {
        packages.reverse();
    }
    let affected = usize::from(sweep == Sweep::Scheduled);
    for pkg in packages {
        queue
            .request_check(&instance, pkg.into(), 5, &DryRun::new(false))
            .unwrap();
    }
    let guard = fail_save.then(|| crate::atomic::guard_lock(path.as_ref()).unwrap());
    let error = discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        sweep,
        Some(&gitea),
        None,
        &[],
    )
    .unwrap_err();
    drop(guard);
    assert!(
        crate::error::auth_rejection_reason(&error).is_some(),
        "{error}"
    );
    assert!(!crate::error::auth_rejection_noted());
    assert_eq!(queue.update_checks[affected].outcome, expected);
    let authed = http.authed_gets();
    let gets = http.bearer_gets();
    if package == "bar" {
        assert!(
            gets.last().unwrap().ends_with("/_maintainership.json"),
            "{gets:?}"
        );
        assert!(!authed.iter().any(|url| url.ends_with(".spec")));
    } else {
        assert!(
            authed.last().unwrap().ends_with("/broken.spec"),
            "{authed:?}"
        );
        assert!(gets.is_empty());
    }
    assert!(http.posted().is_empty());
    drop(queue);
    let mut disk = Queue::open(path).unwrap();
    assert!(disk.entries().is_empty());
    assert_eq!(disk.update_checks[affected].outcome, expected);
    assert_eq!(disk.update_checks[1 - affected].outcome, Outcome::Pending);
    assert!(disk.update_checks[1 - affected].completed_at.is_none());
    assert!(
        !std::fs::read_to_string(path)
            .unwrap()
            .contains("private failure detail")
    );
    if fail_save {
        assert!(disk.update_checks[affected].completed_at.is_none());
    } else {
        let at = disk.update_checks[affected].completed_at.unwrap();
        assert!(matches!(
            disk.request_check(&instance, package.into(), at + 1, &DryRun::new(false))
                .unwrap(),
            checks::Admission::Limited(_)
        ));
        assert!(matches!(
            disk.request_check(&instance, package.into(), at + 300, &DryRun::new(false))
                .unwrap(),
            checks::Admission::Queued(_)
        ));
    }
}

fn check_git_scope_failure(sweep: Sweep, index_failed: bool) {
    let http = git_scope_http(index_failed, 500);
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = geectl::gitea::GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "fixture".into(),
        },
    )
    .unwrap();
    let factory = FactoryClient::new(&obs);
    let live = DryRun::new(false);
    let watcher = Watcher::new(&http, factory, None, &live);
    let config = Config {
        exclusions: vec!["excluded".into()],
        report_only: false,
        dry_run: false,
        ..crate::config::load_config_text(
            "package_overrides:\n  skipped:\n    skip: disabled\n  bar:\n    skip: disabled\n",
        )
        .unwrap()
    };
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let mut queue = Queue::open(path).unwrap();
    let packages = [
        "bar", "excluded", "other", "missing", "current", "broken", "skipped",
    ];
    for pkg in packages {
        queue
            .request_check(&instance, pkg.into(), 5, &DryRun::new(false))
            .unwrap();
    }
    queue.check_instance = Some(instance.clone());
    for _ in 0..if sweep == Sweep::Requested {
        packages.len()
    } else {
        1
    } {
        let UpdateDiscovery { coverage, .. } = discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            sweep,
            Some(&gitea),
            None,
            &[],
        )
        .unwrap();
        let CoverageVerdict::Partial { lost, undetermined } = coverage.verdict else {
            panic!("expected partial Git coverage");
        };
        assert!(lost.iter().any(|source| source == "git-maintainership"));
        assert_eq!(undetermined.iter().any(|pkg| pkg == "bar"), !index_failed);
        assert_eq!(
            undetermined.iter().any(|pkg| pkg == "skipped"),
            !index_failed
        );
    }
    drop(queue);
    let mut disk = Queue::open(path).unwrap();
    assert!(disk.entries().is_empty());
    assert_eq!(disk.update_checks[0].outcome, Outcome::ScopeFailed);
    assert_eq!(disk.update_checks[1].outcome, Outcome::OutsideScope);
    assert_eq!(
        disk.update_checks[2].outcome,
        if index_failed {
            Outcome::ScopeFailed
        } else {
            Outcome::OutsideScope
        }
    );
    assert_eq!(disk.update_checks[3].outcome, Outcome::OutsideScope);
    assert_eq!(disk.update_checks[4].outcome, Outcome::Current);
    assert_eq!(disk.update_checks[5].outcome, Outcome::Failed);
    assert_eq!(disk.update_checks[6].outcome, Outcome::Overridden);
    let at = disk.update_checks[0].completed_at.unwrap();
    assert!(matches!(
        disk.request_check(&instance, "bar".into(), at + 299, &DryRun::new(false))
            .unwrap(),
        checks::Admission::Limited(Some(1))
    ));
    assert!(matches!(
        disk.request_check(&instance, "bar".into(), at + 300, &DryRun::new(false))
            .unwrap(),
        checks::Admission::Queued(8)
    ));
}

#[test]
fn update_check_failed_save_discards_only_discovery_escalations() {
    check_escalation_recovery(false);
}

#[test]
fn update_check_auth_failed_save_discards_only_discovery_escalations() {
    check_escalation_recovery(true);
}

#[test]
fn update_check_scheduled_decline_survives_failed_save_and_restart() {
    check_scheduled_decline(false, false);
}

#[test]
fn update_check_requested_decline_preserves_tagged_siblings_until_poll() {
    check_scheduled_decline(true, false);
}

#[test]
fn update_check_late_decline_waits_for_scheduled_poll() {
    check_scheduled_decline(false, true);
}

#[test]
fn update_check_late_decline_isolates_blocked_siblings() {
    check_scheduled_decline(true, true);
}

fn check_scheduled_decline(tagged: bool, late: bool) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let live = DryRun::new(false);
    let mut queue = Queue::open(path).unwrap();
    let tag = if tagged { "obs:api" } else { "" };
    queue.set_submission_baseline(
        SubmissionBaseline {
            updated_at: "2026-12-02T00:00:00Z".into(),
            ..Default::default()
        },
        &live,
    );
    for (instance, alias) in [("obs:other", "other"), (tag, "api")] {
        if !tagged && alias == "other" {
            continue;
        }
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = instance.into();
        queue
            .add(entry.clone(), DedupChecks::none(), &live)
            .unwrap();
        queue
            .mark_filed_for("foo", instance, "1400001", alias, "foo", &live)
            .unwrap();
        if late {
            queue
                .add(entry, DedupChecks::none(), &live)
                .unwrap()
                .unwrap();
            queue
                .set_status_for("foo", instance, "blocked", &live)
                .unwrap();
            let refreshed = queue.find_for("foo", instance).unwrap();
            assert!(refreshed.sr_id.is_none());
            assert_eq!(refreshed.filed_filing.as_ref().unwrap().instance, alias);
        }
    }
    let fake = recovery_http(false).with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        r#"<request id="1400001" creator="freshcrab"><action type="submit"><source package="foo" project="home:freshcrab"/><target package="foo" project="devel:foo"/></action><state name="declined" when="2010-12-27T01:36:29" who="carol"><comment>fix the spec</comment></state></request>"#,
    );
    let obs = crate::test_support::test_obs_client(&fake);
    let identities = InstanceIdentities::from([("api".into(), (Some("freshcrab".into()), None))]);
    let instances = std::collections::HashMap::from([(
        "api".into(),
        (
            geectl::obs::OBS_API_BASE.into(),
            crate::test_support::test_obs_client(&fake),
        ),
    )]);
    assert!(!run_delta_watch(
        &mut queue,
        &identities,
        &Default::default(),
        &Default::default(),
        &instances,
        &live
    ));
    let old = queue.find_for("foo", tag).unwrap().clone();
    assert_eq!(old.status, if late { "blocked" } else { "done" });
    assert_eq!(old.declined_filing.as_ref().unwrap().decliner, "carol");
    let sibling = queue.find_for("foo", "obs:other").cloned();
    queue.save(&live).unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    queue
        .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
        .unwrap();
    drop(queue);

    let client = std::sync::Arc::new(crate::notify::tests::FlakyHttpClient::new(0));
    let notifier = crate::notify::Notifier::with_urls(
        Some("https://discord.example/hook".into()),
        None,
        client.clone(),
    );
    let reopen = || {
        let mut queue = Queue::open(path).unwrap();
        queue.check_instance = Some(instance.clone());
        queue.set_notifier(notifier.clone());
        queue
    };
    let config = Config {
        packages: vec!["foo".into()],
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let run = |q: &mut Queue, sweep| {
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            q,
            None,
            &live,
            sweep,
            None,
            None,
            &[],
        )
    };
    let mut queue = reopen();
    if tagged || late {
        run(&mut queue, Sweep::Requested).unwrap();
        queue.save_and_flush(&live).unwrap();
        let disk = Queue::open_read(path).unwrap();
        let checked = disk.find_for("foo", tag).unwrap();
        assert_eq!(checked.status, old.status);
        assert_eq!(checked.events, old.events);
        assert_eq!(checked.filed_filing, old.filed_filing);
        assert_eq!(checked.declined_filing, old.declined_filing);
        assert!(checked.escalation_pending.is_none());
        assert_eq!(disk.find_for("foo", "obs:other"), sibling.as_ref());
        assert_eq!(disk.update_checks[0].outcome, Outcome::Filed);
        if !late {
            assert_eq!(checked, &old);
            let later = queue.update_checks[0].completed_at.unwrap() + 301;
            queue
                .request_check(&instance, "foo".into(), later, &DryRun::new(false))
                .unwrap();
        }
    } else {
        let guard = crate::atomic::guard_lock(path.as_ref()).unwrap();
        run(&mut queue, Sweep::Scheduled).unwrap_err();
        drop(guard);
        queue.save_and_flush(&live).unwrap();
        assert_eq!(queue.find_for("foo", tag).unwrap(), &old);
    }
    assert!(client.posted().is_empty());
    drop(queue);
    let mut queue = reopen();
    assert_eq!(
        queue.update_checks.last().unwrap().outcome,
        if late {
            Outcome::Filed
        } else {
            Outcome::Pending
        }
    );
    for _ in 0..2 {
        run(&mut queue, Sweep::Scheduled).unwrap();
        queue.save_and_flush(&live).unwrap();
        let disk = Queue::open_read(path).unwrap();
        let entry = disk.find_for("foo", tag).unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.sr_id, old.sr_id);
        assert_eq!(entry.filed_at, old.filed_at);
        assert_eq!(entry.filed_filing, old.filed_filing);
        assert_eq!(entry.declined_filing, old.declined_filing);
        assert_eq!(
            entry
                .events
                .iter()
                .filter(|e| e.event == "escalated")
                .count(),
            1
        );
        assert!(
            entry
                .events
                .last()
                .unwrap()
                .blocker
                .as_ref()
                .unwrap()
                .contains("1400001 declined by carol")
        );
        assert_eq!(disk.find_for("foo", "obs:other"), sibling.as_ref());
        assert_eq!(client.posted().len(), 1);
        assert!(client.posted()[0].1.contains("1400001"));
        assert_eq!(
            disk.update_checks.last().unwrap().outcome,
            if late {
                Outcome::Filed
            } else {
                Outcome::Escalated
            }
        );
    }
}

fn alias_instance(alias: &str, url: &str, devel_token: Option<&str>) -> Instance {
    Instance {
        alias: alias.to_string(),
        alias_configured: true,
        url: url.to_string(),
        obs_credentials: Some(Credentials::Signature {
            username: "test".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        }),
        gitea_credentials: devel_token.map(|token| Credentials::Bearer {
            token: token.into(),
        }),
        obs_descriptor: None,
        gitea_descriptor: None,
        devel_gitea_credentials: devel_token.map(|token| Credentials::Bearer {
            token: token.into(),
        }),
        obs_error: None,
        gitea_error: None,
    }
}

#[test]
fn filing_client_presents_alias_only_devel_token_on_both_discovery_paths() {
    // The devel token exists only as the filing alias's
    // recorded credentials: scheduled and requested
    // discovery both select the filing client and queue
    // the candidate instead of skipping it fail-closed.
    // The decoy instance's token must never be presented.
    let index_url =
        "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages";
    for sweep in [Sweep::Scheduled, Sweep::Requested] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
        if sweep == Sweep::Requested {
            queue.check_instance = Some(instance.clone());
            queue
                .request_check(&instance, "foo".into(), 1, &DryRun::new(false))
                .unwrap();
        }
        let fake = recovery_http(false)
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                r#"<package name="foo" project="openSUSE:Factory"></package>"#,
            )
            .with_bearer(index_url, "alias-token", "foo devel:tools\n")
            .with(
                "https://api.opensuse.org/source/devel:tools/foo/foo.spec",
                "Version: 1.9\n",
            );
        let scan = InstanceScan {
            instances: vec![
                alias_instance("other", "https://api.example.invalid", Some("decoy-token")),
                alias_instance("prod", geectl::obs::OBS_API_BASE, Some("alias-token")),
            ],
            unscannable: Vec::new(),
        };
        let client = filing_obs_client_from_scan(&fake, &scan, geectl::obs::OBS_API_BASE)
            .expect("filing instance has an OBS arm");
        let factory = FactoryClient::new(&client);
        let live = DryRun::new(false);
        let watcher = Watcher::new(&fake, factory, None, &live);
        let config = Config {
            packages: vec!["foo".into()],
            report_only: false,
            dry_run: false,
            ..Config::default()
        };
        discover_updates(
            &client,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &live,
            sweep,
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(
            queue.in_flight("foo"),
            "candidate queued, not skipped fail-closed"
        );
        assert!(
            fake.bearer_gets().iter().any(|url| url == index_url),
            "devel index read presented the alias token: {:?}",
            fake.bearer_gets()
        );
        if sweep == Sweep::Requested {
            assert_eq!(queue.update_checks[0].outcome, Outcome::Queued);
        }
    }
}

#[test]
fn filing_client_selection_none_without_an_obs_arm() {
    // No eligible filing client: selection is None and the
    // caller falls back to its default client, whose devel
    // dedup fails closed without an eligible token (the
    // queue-level skip both credential kinds pin).
    let fake = FakeHttpClient::new();
    let mut instance = alias_instance("prod", geectl::obs::OBS_API_BASE, Some("alias-token"));
    instance.obs_credentials = None;
    let scan = InstanceScan {
        instances: vec![instance],
        unscannable: Vec::new(),
    };
    assert!(filing_obs_client_from_scan(&fake, &scan, geectl::obs::OBS_API_BASE).is_none());
    let scan = InstanceScan::default();
    assert!(filing_obs_client_from_scan(&fake, &scan, geectl::obs::OBS_API_BASE).is_none());
}

#[test]
fn maintenance_gitea_selection_refuses_a_duplicate_buildable_alias() {
    // Two buildable Gitea instances carrying the named
    // alias, in different cases on different URLs, are
    // ambiguous: selection refuses instead of filing to
    // whichever enumerates first. One buildable match
    // still selects.
    let fake = FakeHttpClient::new();
    let scan = InstanceScan {
        instances: vec![
            alias_instance("pool", "https://gitea.example.com", Some("token-a")),
            alias_instance("POOL", "https://gitea.example.org", Some("token-b")),
        ],
        unscannable: Vec::new(),
    };
    let selection = select_maintenance_gitea_client(&scan, &fake, Some("Pool"));
    assert!(selection.client.is_none());
    assert!(
        selection
            .error
            .as_deref()
            .is_some_and(|error| error.contains("refusing to pick one")),
        "{:?}",
        selection.error
    );
    let scan = InstanceScan {
        instances: vec![alias_instance(
            "pool",
            "https://gitea.example.com",
            Some("token-a"),
        )],
        unscannable: Vec::new(),
    };
    let selection = select_maintenance_gitea_client(&scan, &fake, Some("POOL"));
    assert_eq!(
        selection.client.map(|(alias, _)| alias).as_deref(),
        Some("pool")
    );
    assert!(selection.error.is_none());
}

pub(super) fn recovery_http(auth: bool) -> FakeHttpClient {
    let mut fake = FakeHttpClient::new();
    for pkg in ["aaa", "bbb", "ccc", "current", "foo"] {
        let probe = FakeHttpClient::new();
        let _ = crate::test_support::test_obs_client(&probe).has_open_sr(pkg);
        let status = if auth && pkg == "bbb" { 401 } else { 200 };
        let spec = format!("https://api.opensuse.org/source/openSUSE:Factory/{pkg}/{pkg}.spec");
        let repology = format!("https://repology.org/api/v1/project/{pkg}");
        fake = fake
            .with_status(&probe.authed_gets().pop().unwrap(), status, r#"<collection matches="0"/>"#)
            .with(&spec, if pkg == "current" { "Version: 2.0\n" } else { "Version: 1.9\n" })
            .with(&repology, r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#);
    }
    fake
}

fn check_escalation_recovery(auth: bool) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let live = DryRun::new(false);
    let mut queue = Queue::open(path).unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    queue.check_instance = Some(instance.clone());
    queue
        .request_check(&instance, "bbb".into(), 5, &DryRun::new(false))
        .unwrap();
    let client = std::sync::Arc::new(crate::notify::tests::FlakyHttpClient::new(1));
    let notifier = crate::notify::Notifier::with_urls(
        Some("https://discord.example/hook".into()),
        None,
        client.clone(),
    );
    queue.set_notifier(notifier.clone());
    for pkg in ["aaa", "retry", "unrelated"] {
        queue
            .add(
                QueueEntry::new(
                    pkg,
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.mark_filed("aaa", "1400001", &live).unwrap();
    assert!(
        queue
            .record_declined_filing("aaa", "", "1400001", "carol", "fix the spec", &live)
            .unwrap()
    );
    queue.escalate("retry", "retry this", &live).unwrap();
    queue.save_and_flush(&live).unwrap();
    assert!(client.posted().is_empty());
    // The retry's backoff has elapsed by the recovery flush.
    notifier.make_retries_due();
    queue.escalate("unrelated", "keep this", &live).unwrap();
    assert_eq!(notifier.pending_len(), 1);

    let config = Config {
        packages: vec!["aaa".into(), "bbb".into()],
        report_only: false,
        dry_run: false,
        ..Config::default()
    };
    let fake = recovery_http(auth);
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let run = |q: &mut Queue| {
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            q,
            None,
            &live,
            Sweep::Scheduled,
            None,
            None,
            &[],
        )
    };
    let guard = crate::atomic::guard_lock(path.as_ref()).unwrap();
    let error = run(&mut queue).unwrap_err();
    drop(guard);
    assert_eq!(error.starts_with("OBS authentication rejected"), auth);
    queue.save_and_flush(&live).unwrap();
    let disk = Queue::open_read(path).unwrap();
    assert_eq!(disk.find("aaa").unwrap().status, "done");
    assert_eq!(disk.update_checks[0].outcome, Outcome::Pending);
    let delivered = client.posted();
    assert_eq!(delivered.len(), 2, "{delivered:?}");
    assert!(
        delivered
            .iter()
            .any(|(_, body)| body.contains("retry this"))
    );
    assert!(delivered.iter().any(|(_, body)| body.contains("keep this")));

    assert_eq!(run(&mut queue).is_err(), auth);
    assert_eq!(
        Queue::open_read(path).unwrap().find("aaa").unwrap().status,
        "escalated"
    );
    assert_eq!(notifier.pending_len(), 1);
    queue.save_and_flush(&live).unwrap();
    queue.save_and_flush(&live).unwrap();
    let delivered = client.posted();
    assert_eq!(delivered.len(), 3);
    assert!(delivered[2].1.contains("1400001"));
}

#[test]
fn update_check_failed_save_rolls_back_discovery_before_retry() {
    check_discovery_recovery(false, true);
}

#[test]
fn update_check_auth_failure_commits_only_processed_requests() {
    if std::env::var_os("FRESHCRAB_TEST_AUTH_BATCH").is_some() {
        check_discovery_recovery(true, false);
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "pipeline::discovery_tests::update_check_auth_failure_commits_only_processed_requests",
            "--nocapture",
        ])
        .env("FRESHCRAB_TEST_AUTH_BATCH", "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let (batch, _) = stderr
        .split_once("OBS authentication rejected")
        .expect("auth error before retry");
    for diagnostic in [
        "updater discovery: override skip for skipped:",
        "updater discovery: coverage Partial",
        "updater discovery: WARNING: source anitya lost for aaa, bbb, ccc, current:",
    ] {
        assert_eq!(
            batch.matches(diagnostic).count(),
            1,
            "{diagnostic}: {batch}"
        );
    }
    check_discovery_recovery(true, true);
}

fn check_discovery_recovery(auth: bool, fail_save: bool) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let live = DryRun::new(false);
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    let config = crate::config::load_config_text(
        "report_only: false\ndry_run: false\npackages:\n  - aaa\n  - bbb\n  - ccc\n  - current\n  - skipped\nexclusions:\n  - excluded\npackage_overrides:\n  skipped:\n    skip: disabled\n",
    )
    .unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue.check_instance = Some(instance.clone());
    let fake = recovery_http(auth);
    for pkg in ["aaa", "bbb", "ccc", "current"] {
        queue
            .request_check(&instance, pkg.into(), 5, &DryRun::new(false))
            .unwrap();
    }
    queue
        .add(
            QueueEntry::new(
                "dirty",
                "1",
                "2",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    if auth {
        for pkg in ["bbb", "ccc", "current"] {
            queue
                .add(
                    QueueEntry::new(
                        pkg,
                        "1",
                        "1.5",
                        "repology",
                        &Target::Factory,
                        UpdateKind::Routine,
                    ),
                    DedupChecks::none(),
                    &live,
                )
                .unwrap();
            queue.mark_filed(pkg, "42", &live).unwrap();
        }
    }
    for pkg in ["excluded", "skipped"] {
        queue
            .request_check(&instance, pkg.into(), 5, &DryRun::new(false))
            .unwrap();
    }
    Queue::open_read(path)
        .unwrap()
        .request_check(&instance, "other".into(), 6, &DryRun::new(false))
        .unwrap();
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &live);
    let run = |q: &mut Queue, sweep| {
        discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            q,
            None,
            &live,
            sweep,
            None,
            None,
            &[],
        )
    };
    let guard = fail_save.then(|| crate::atomic::guard_lock(path.as_ref()).unwrap());
    let error = run(
        &mut queue,
        if auth {
            Sweep::Scheduled
        } else {
            Sweep::Requested
        },
    )
    .unwrap_err();
    drop(guard);
    if auth {
        assert!(error.starts_with("OBS authentication rejected"), "{error}");
        eprintln!("{error}");
    }
    if fail_save {
        assert!(queue.find("aaa").is_none());
        assert!(queue.find("dirty").is_some());
        queue.save(&live).unwrap();
        let disk = Queue::open_read(path).unwrap();
        assert!(disk.find("aaa").is_none());
        if auth {
            assert!(disk.find("bbb").unwrap().source_states.is_empty());
        }
        assert!(
            disk.update_checks
                .iter()
                .all(|c| c.outcome == Outcome::Pending)
        );
        run(&mut queue, Sweep::Requested).unwrap();
    }
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    queue.check_instance = Some(instance);
    assert_eq!(queue.update_checks.len(), 7);
    assert!(queue.find("dirty").is_some());
    assert_eq!(queue.update_checks[0].outcome, Outcome::Queued);
    assert!(
        queue
            .find("aaa")
            .unwrap()
            .source_states
            .contains_key("repology")
    );
    assert!(!queue.in_flight("bbb") && !queue.in_flight("ccc"));
    if auth {
        assert!(queue.find("ccc").unwrap().source_states.is_empty());
        assert_eq!(queue.find("ccc").unwrap().sr_id.as_deref(), Some("42"));
    }
    if auth && !fail_save {
        assert_eq!(queue.update_checks[1].outcome, Outcome::AuthRejected);
        assert_eq!(
            queue.update_checks[1].outcome.label(),
            "Failed · OBS authentication rejected"
        );
        assert_eq!(queue.update_checks[3].outcome, Outcome::Current);
        assert_eq!(queue.update_checks[4].outcome, Outcome::OutsideScope);
        assert_eq!(queue.update_checks[5].outcome, Outcome::Overridden);
        assert!(
            queue
                .find("current")
                .unwrap()
                .source_states
                .contains_key("repology")
        );
        assert!(
            queue.update_checks[3..6]
                .iter()
                .all(|c| c.completed_at.is_some())
        );
    } else {
        assert_eq!(queue.update_checks[1].outcome, Outcome::Pending);
        if auth {
            run(&mut queue, Sweep::Requested).unwrap_err();
        } else {
            run(&mut queue, Sweep::Requested).unwrap();
        }
    }
    assert_eq!(queue.update_checks[2].outcome, Outcome::Pending);
    run(&mut queue, Sweep::Requested).unwrap();
    let disk = Queue::open_read(path).unwrap();
    assert_eq!(disk.update_checks[0].outcome, Outcome::Queued);
    assert_eq!(
        disk.update_checks[1].outcome,
        if auth {
            Outcome::AuthRejected
        } else {
            Outcome::Queued
        }
    );
    assert_eq!(disk.update_checks[2].outcome, Outcome::Queued);
    assert_eq!(disk.update_checks[6].outcome, Outcome::Pending);
}

#[test]
fn update_check_duplicate_scheduled_package_keeps_first_outcome() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let instance = checks::instance_key(geectl::obs::OBS_API_BASE).unwrap();
    queue
        .request_check(&instance, "foo".into(), 5, &DryRun::new(false))
        .unwrap();
    queue.check_instance = Some(instance);
    let config = crate::config::load_config_text(
        "report_only: false\ndry_run: false\npackages:\n  - foo\n  - foo\n",
    )
    .unwrap();
    let live = DryRun::new(false);
    let probe = FakeHttpClient::new();
    let _ = crate::test_support::test_obs_client(&probe).has_open_sr("foo");
    let fake = FakeHttpClient::new()
        .with(&probe.authed_gets().pop().unwrap(), r#"<collection matches="0"/>"#)
        .with("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", r#"<package name="foo" project="openSUSE:Factory"/>"#)
        .with("https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec", "Version: 1.9\n")
        .with("https://repology.org/api/v1/project/foo",r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#);
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&fake, factory, None, &live);
    discover_updates(
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        &live,
        Sweep::Scheduled,
        None,
        None,
        &[],
    )
    .unwrap();
    let disk = Queue::open_read(path).unwrap();
    assert_eq!(disk.entries().len(), 1);
    assert_eq!(disk.update_checks[0].outcome, Outcome::Queued);
}

#[test]
fn update_check_rechecks_scope_after_restart_and_shares_scheduled_discovery() {
    let dry = DryRun::new(false);
    for (case, expected) in [
        ("excluded", Outcome::OutsideScope),
        ("no-gitea-client", Outcome::ScopeFailed),
        ("skip: disabled", Outcome::Overridden),
        ("track:\n      registry: pypi", Outcome::Failed),
        ("pin: 1.9", Outcome::Overridden),
        ("track:\n      tag_prefix: foo-v", Outcome::Overridden),
        ("lockstep_with: bar", Outcome::Overridden),
        ("no-stable", Outcome::Current),
        ("current", Outcome::Current),
        ("pending", Outcome::InFlight),
        ("declined", Outcome::Filed),
        ("tagged", Outcome::Filed),
        ("open", Outcome::InFlight),
        ("scheduled", Outcome::Queued),
        ("wake", Outcome::Queued),
    ] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        queue
            .request_check(
                "obs/https/api.opensuse.org",
                "foo".into(),
                5,
                &DryRun::new(false),
            )
            .unwrap();
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        queue.check_instance = Some("obs/https/api.opensuse.org".into());
        let mut filed_at = None;
        if matches!(case, "declined" | "pending" | "tagged") {
            let mut old = QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            );
            if case == "tagged" {
                old.instance = "obs:work".into();
            }
            queue.add(old, DedupChecks::none(), &dry).unwrap();
            if case == "declined" {
                queue.mark_filed("foo", "42", &dry).unwrap();
            } else if case == "tagged" {
                queue
                    .mark_filed_for("foo", "obs:work", "42", "obs:work", "foo", &dry)
                    .unwrap();
                filed_at = queue.entries()[0].filed_at.clone();
                assert!(filed_at.is_some());
            }
        }
        let mut config = Config {
            report_only: false,
            dry_run: false,
            ..Config::default()
        };
        if case != "no-gitea-client" {
            config.packages.push("foo".into());
        }
        if case == "excluded" {
            config.exclusions.push("foo".into());
        }
        if matches!(expected, Outcome::Overridden | Outcome::Failed) {
            config = crate::config::load_config_text(&format!(
                "report_only: false\ndry_run: false\npackages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    {case}\n"
            )).unwrap();
        }
        let probe = FakeHttpClient::new();
        let client = crate::test_support::test_obs_client(&probe);
        let _ = client.has_open_sr("foo");
        let sr = probe.authed_gets().pop().unwrap();
        let submissions = if case == "open" {
            r#"<collection matches="1"><request id="10"><action type="submit"><source project="home:test" package="foo"/><target project="devel" package="foo"/></action><state name="new"/></request></collection>"#
        } else {
            r#"<collection matches="0"/>"#
        };
        let fake = FakeHttpClient::new()
            .with("https://api.opensuse.org/group?login=test", "<directory></directory>")
            .with("https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0", "<collection matches=\"0\"></collection>")
            .with("https://api.opensuse.org/source/openSUSE:Factory", r#"<directory><entry name="foo"/></directory>"#)
            .with(&sr, submissions)
            .with("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", r#"<package name="foo" project="openSUSE:Factory"/>"#)
            .with("https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",r#"{"items":[]}"#)
            .with("https://distrowatch.com/table.php?distribution=opensuse","<table><tr><td>bar</td><td>1.0</td></tr></table>")
            .with("https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec", match case {
                "current" => "Version: 2.0\n",
                "no-stable" | "track:\n      registry: pypi" => "Name: foo\nVersion: 1.9\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n",
                _ => "Version: 1.9\n",
            })
            .with("https://repology.org/api/v1/project/foo",r#"[{"repo":"fedora_41","version":"2.0","status":"newest"},{"repo":"debian_12","version":"2.0","status":"newest"}]"#);
        let fake = if case == "no-stable" {
            fake.with(
                "https://pypi.org/pypi/foo/json",
                r#"{"info":{"name":"foo","version":"2.0rc1"},"releases":{"2.0rc1":[{"upload_time_iso_8601":"2024-06-01T00:00:00Z"}]}}"#,
            )
        } else {
            fake
        };
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let watcher = Watcher::new(&fake, factory, None, &dry);
        let sweep = if case == "scheduled" {
            Sweep::Scheduled
        } else {
            Sweep::Requested
        };
        let result = discover_updates(
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            None,
            &dry,
            sweep,
            None,
            None,
            &[],
        );
        assert!(result.is_ok(), "{case}: {:?}", result.err());
        if case == "no-gitea-client" {
            assert_eq!(
                result.as_ref().unwrap().maintained,
                crate::queue::OwnedEntryMembership::Maintained(BTreeSet::new())
            );
        }
        if case == "no-stable" {
            let coverage = result.unwrap().coverage;
            assert!(coverage.notes.iter().any(|note| {
                note.package == "foo"
                    && note.override_applied == crate::watcher::OverrideKind::Registry
            }));
        }
        let disk = Queue::open_read(path).unwrap();
        if case == "skip: disabled" {
            assert!(
                !fake
                    .authed_gets()
                    .iter()
                    .any(|url| url.ends_with("/foo.spec"))
            );
        }
        if case == "tagged" {
            let entry = disk.find_for("foo", "obs:work").unwrap();
            assert_eq!(entry.status, "done");
            assert_eq!(entry.sr_id.as_deref(), Some("42"));
            assert_eq!(entry.filed_at, filed_at);
        }
        assert_eq!(
            disk.update_checks[0].outcome,
            expected,
            "{case}: {:?}",
            fake.gets()
        );
        assert_eq!(
            disk.in_flight("foo"),
            expected == Outcome::Queued || case == "pending",
            "{case}"
        );
        if expected == Outcome::Queued {
            if case == "wake" {
                let states = &disk.find("foo").unwrap().source_states;
                assert_eq!(states, &queue.find("foo").unwrap().source_states);
                assert!(states.contains_key("repology"));
            }
            discover_updates(
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                None,
                &dry,
                Sweep::Scheduled,
                None,
                None,
                &[],
            )
            .unwrap();
            assert_eq!(queue.entries().len(), 1);
        }
        assert!(fake.posted().is_empty());
    }
}

fn tmp_path() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-pipeline-discovery-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

/// A scan with one instance that has no credentials on either
/// arm (skipped: no acting identity) and one unscannable
/// instance: neither can produce buckets this run.
fn unscannable_scan() -> InstanceScan {
    InstanceScan {
        instances: vec![Instance {
            alias: "api".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }],
        unscannable: vec![crate::review_queue::UnscannableInstance::new(
            "other",
            "",
            None,
            "no OBS credentials and no Gitea token configured for this instance",
        )],
    }
}

#[test]
fn skipped_instances_are_recorded_as_unknown_not_dropped() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    // No acting identity on any arm: the map still names
    // the instance, with nothing resolved.
    assert_eq!(identities.get("api"), Some(&(None, None)));
    // The fresh record is returned for the dispatch gate,
    // whether or not the run persisted it.
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 2);
    // The record is stored, with an explicit unknown entry per
    // skipped instance — not the previous run's buckets, and
    // not a dropped instance the gate would read as empty.
    let record = queue.reviewer_discovery().expect("discovery record stored");
    assert_eq!(record.instances.len(), 2);
    for instance in &record.instances {
        assert!(!instance.is_complete(), "{} reads complete", instance.alias);
        assert!(instance.bucket_a.is_empty());
        assert!(instance.bucket_b.is_empty());
        assert!(instance.bucket_c.is_empty());
        assert!(instance.bucket_github.is_empty());
        assert!(instance.bucket_gitlab.is_empty());
        assert!(!instance.unknown_items.is_empty());
        assert!(matches!(instance.obs_leg, LegOutcome::Unknown(_)));
        assert!(matches!(instance.gitea_leg, LegOutcome::Unknown(_)));
        assert!(matches!(instance.github_leg, LegOutcome::Unknown(_)));
        assert!(matches!(instance.gitlab_leg, LegOutcome::Unknown(_)));
    }
    // The counterfactual: without the unknown entries the run
    // records nothing, and the gate keeps reading the previous
    // run's stored record as if it were current.
    assert!(
        record
            .instances
            .iter()
            .any(|instance| instance.alias == "api")
    );
    assert!(
        record
            .instances
            .iter()
            .any(|instance| instance.alias == "other")
    );
}

/// A previous discovery record naming one complete instance
/// with a bucketed row, for the removed-instance
/// carry-forward tests.
fn previous_record_with(alias: &str) -> ReviewerDiscoveryRecord {
    ReviewerDiscoveryRecord {
        recorded_at: "2026-12-10T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: alias.to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            github_leg: LegOutcome::Known,
            gitlab_leg: LegOutcome::Known,
            bucket_a: vec![ReviewerDiscoveryBucketItem {
                reference: "obs:42".to_string(),
                package: "foo".to_string(),
            }],
            ..Default::default()
        }],
        unresolved_devel_packages: Vec::new(),
    }
}

#[test]
fn removed_instance_is_carried_forward_as_unknown_not_dropped() {
    // An instance the previous run recorded but this scan no
    // longer contains was removed from the config: the fresh
    // record carries it as UNKNOWN — empty buckets, incomplete,
    // the removal named in every leg — so the gate reads its
    // absence as "unread", never as "nothing pending", and its
    // last-known buckets are discarded, never carried.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.record_reviewer_discovery(previous_record_with("gone"), &dry_run);
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:42",
        "gone",
        "obs",
        "Some title",
        "author",
        None,
    ));
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    let gone = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "gone")
        .expect("removed instance carried forward in the record");
    assert!(!gone.is_complete(), "removed instance reads complete");
    assert!(gone.bucket_a.is_empty(), "last-known buckets discarded");
    assert!(gone.bucket_b.is_empty());
    assert!(gone.bucket_c.is_empty());
    assert!(gone.bucket_github.is_empty());
    assert!(gone.bucket_gitlab.is_empty());
    assert!(!gone.unknown_items.is_empty());
    assert!(matches!(gone.obs_leg, LegOutcome::Unknown(_)));
    assert!(matches!(gone.gitea_leg, LegOutcome::Unknown(_)));
    assert!(matches!(gone.github_leg, LegOutcome::Unknown(_)));
    assert!(matches!(gone.gitlab_leg, LegOutcome::Unknown(_)));
    assert!(
        gone.obs_leg.to_string().contains("removed from the config"),
        "removal named in the leg: {}",
        gone.obs_leg
    );
    // The counterfactual: without the carried entry the run
    // records nothing for the removed instance, and the gate
    // keeps reading the previous run's stored buckets as if
    // they were current.
    let record = queue.reviewer_discovery().expect("discovery record stored");
    assert!(
        record
            .instances
            .iter()
            .any(|instance| instance.alias == "gone")
    );
}

#[test]
fn removed_instance_entry_goes_away_when_no_records_remain() {
    // The UNKNOWN entry guards orphaned records: once the
    // operator clears the last record for the instance, the
    // entry goes with it instead of failing the gate closed
    // forever for an instance with nothing left to guard.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.record_reviewer_discovery(previous_record_with("gone"), &dry_run);
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    assert!(
        fresh
            .instances
            .iter()
            .all(|instance| instance.alias != "gone"),
        "no records left, so no UNKNOWN entry for the removed instance"
    );
}

#[test]
fn unscannable_reason_is_stripped_in_the_persisted_record() {
    // A hostile unscannable alias/reason must not forge lines
    // in the persisted discovery record: the legs, items, and
    // warnings read stripped, while the stored alias key stays
    // as-is.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let http = FakeHttpClient::new();
    let scan = InstanceScan {
        instances: Vec::new(),
        unscannable: vec![crate::review_queue::UnscannableInstance::new(
            "other\ninjected",
            "",
            None,
            "no creds\nforged line",
        )],
    };
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        scan,
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    // No production instance in the scan: the record also
    // carries the synthetic filing instance (see
    // `discovery_record_carries_the_staging_default_not_a_synthetic_production`).
    assert_eq!(fresh.instances.len(), 2);
    let instance = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "other\ninjected")
        .expect("unscannable instance in the record");
    let production = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "production")
        .expect("synthetic production instance in the record");
    assert!(!production.is_complete());
    assert!(matches!(production.obs_leg, LegOutcome::Unknown(_)));
    assert!(matches!(production.gitea_leg, LegOutcome::Unknown(_)));
    assert!(matches!(production.github_leg, LegOutcome::Unknown(_)));
    assert!(matches!(production.gitlab_leg, LegOutcome::Unknown(_)));
    assert!(!production.obs_leg.to_string().contains('\n'));
    assert!(!production.gitea_leg.to_string().contains('\n'));
    assert!(!production.github_leg.to_string().contains('\n'));
    assert!(!production.gitlab_leg.to_string().contains('\n'));
    assert!(!instance.obs_leg.to_string().contains('\n'));
    assert!(!instance.gitea_leg.to_string().contains('\n'));
    assert!(!instance.github_leg.to_string().contains('\n'));
    assert!(!instance.gitlab_leg.to_string().contains('\n'));
    assert!(instance.obs_leg.to_string().contains("no credsforged line"));
    assert!(
        instance
            .unknown_items
            .iter()
            .all(|item| !item.render().contains('\n'))
    );
    assert!(
        instance
            .warnings
            .iter()
            .all(|warning| !warning.contains('\n'))
    );
}

/// A dry call on the live store persists no fresh record,
/// so the gate cannot read it from that store: the run
/// returns it, and the live store holds nothing. (Dry on
/// the shadow persists the shadow copy.)
#[test]
fn dry_run_returns_the_fresh_record_for_gate_use() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "dry-run discovery save succeeds");
    assert!(queue.reviewer_discovery().is_none());
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 2);
    assert!(
        fresh
            .instances
            .iter()
            .all(|instance| !instance.is_complete())
    );
}

#[test]
fn discovery_record_carries_the_staging_default_not_a_synthetic_production() {
    // A custom `obs_url` points the default instance at
    // staging, and the pipeline files there too: the record
    // carries the staging default's real legs, and no
    // synthetic unknown production instance — the gate reads
    // the staging buckets as the filing's own state, not as
    // a production filing it never saw.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let http = FakeHttpClient::new()
        .with(
            "https://staging.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://staging.opensuse.org/group",
            "<directory count=\"0\"></directory>",
        )
        .with(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeusiv\"}",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            "[]",
        );
    let scan = InstanceScan {
        instances: vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://staging.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "scarabeusiv".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(Credentials::Bearer {
                    token: "test-token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
        ],
        unscannable: Vec::new(),
    };
    let ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        scan,
        "https://staging.opensuse.org",
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    // The staging OBS identity and the Gitea identity merge
    // under the default alias, as in the production config.
    assert_eq!(
        identities.get("default"),
        Some(&(
            Some("scarabeusiv".to_string()),
            Some("scarabeusiv".to_string())
        ))
    );
    let fresh = fresh.expect("fresh discovery record returned");
    // The staging instance reads Known on both legs, and the
    // record carries no synthetic production instance: the
    // pipeline files to the staging default, so its real legs
    // ARE the filing's state — a phantom production leg would
    // fail every package closed on state the filing never
    // needed.
    assert_eq!(fresh.instances.len(), 1);
    let staging = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "default")
        .expect("staging instance in the record");
    assert_eq!(staging.obs_leg, LegOutcome::Known);
    assert_eq!(staging.gitea_leg, LegOutcome::Known);
    assert!(staging.is_complete());
    assert!(
        fresh
            .instances
            .iter()
            .all(|instance| instance.alias != "production"),
        "no synthetic production instance in the record"
    );
}

/// The gate reads this run's fresh record when discovery
/// produced one, and nothing when it did not: a stale stored
/// record is never presented as current after a total
/// discovery failure — the gate fails closed on None instead.
#[test]
fn duplicate_default_aliases_merge_into_one_discovery_record() {
    // The default scan yields two entries both aliased
    // `default` (OBS default + Gitea default URLs, dedup by
    // URL only): they merge into one discovery record
    // carrying both legs, the identities merge instead of
    // overwriting, and the gate sees one complete record —
    // not two UNKNOWN-legged records that fail every package
    // closed in the default dual-forge config.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/group",
            "<directory count=\"0\"></directory>",
        )
        .with(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeusiv\"}",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            "[]",
        );
    let scan = InstanceScan {
        instances: vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "scarabeusiv".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
        ],
        unscannable: Vec::new(),
    };
    let ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        scan,
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    // The OBS identity survives the merge: without it the
    // second entry overwrote the first and the map read
    // (None, Some(..)) — the OBS identity lost.
    assert_eq!(
        identities.get("default"),
        Some(&(
            Some("scarabeusiv".to_string()),
            Some("scarabeusiv".to_string())
        ))
    );
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 1);
    let instance = &fresh.instances[0];
    assert_eq!(instance.alias, "default");
    assert_eq!(instance.obs_leg, LegOutcome::Known);
    assert_eq!(instance.gitea_leg, LegOutcome::Known);
    assert!(instance.is_complete());
}

/// The geectl HTTP fake for a default dual-forge scan: the OBS
/// search finds nothing, the Gitea identity read and search
/// find nothing. The OBS/Gitea legs read Known on it.
fn geectl_http_empty() -> FakeHttpClient {
    FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/group",
            "<directory count=\"0\"></directory>",
        )
        .with(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeusiv\"}",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            "[]",
        )
}

/// A scan with the default OBS and Gitea instances merged under
/// the `default` alias, as in the production config.
fn default_dual_scan() -> InstanceScan {
    InstanceScan {
        instances: vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "scarabeusiv".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
        ],
        unscannable: Vec::new(),
    }
}

/// Queue `packages` as pending entries, so the discovery scope
/// covers them: a row is in scope when its target package is
/// one of these names.
fn queue_pending(queue: &mut Queue, packages: &[&str]) {
    let dry_run = DryRun::new(false);
    for package in packages {
        queue
            .add(
                QueueEntry::new(
                    package,
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
    }
}

/// The forge HTTP fake for the GitHub/GitLab arms: the identity
/// reads name `octocat`, the GitHub list carries a direct ask,
/// a team ask and the identity's own item in `geckonia/freshcrab`
/// plus an out-of-scope direct ask in `geckonia/geectl`, and
/// the GitLab list carries a direct reviewer ask, an assignee
/// ask and the identity's own item in `group/project`.
fn forge_http_with_rows() -> FakeHttpClient {
    FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            r#"[
                {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []},
                {"number": 13, "state": "open", "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": "reviewers"}]},
                {"number": 14, "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": []}
            ]"#,
        )
        .with(
            "https://api.github.com/repos/geckonia/geectl/pulls?state=open&per_page=51",
            r#"[
                {"number": 21, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
            ]"#,
        )
        .with(
            "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat",
            "{\"state\": \"active\"}",
        )
        .with(
            "https://gitlab.example.com/api/v4/user",
            "{\"username\": \"octocat\"}",
        )
        .with(
            "https://gitlab.example.com/api/v4/merge_requests?state=opened&scope=all&per_page=51",
            r#"[
                {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [{"username": "octocat"}], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
                {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [{"username": "octocat"}], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}},
                {"iid": 9, "project_id": 42, "title": "third", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [{"username": "carol"}], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}
            ]"#,
        )
}

#[test]
fn discovery_poll_reads_no_detail() {
    // Reviewer discovery classifies rows off the list alone:
    // the poll it drives must fetch no review or check-run
    // URL, so the enrichment page budget is untouched — and
    // the rows still carry the listing's asks.
    let http = FakeHttpClient::new()
        .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            r#"[
        {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": [{"slug": "reviewers"}]},
        {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
    ]"#,
        );
    let source = GitHubSource::new(
        &http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("tok-secret".to_string()),
    );
    let polled = poll_forge_rows(
        Some(&source),
        PollScope {
            repositories: vec!["geckonia/freshcrab".to_string()],
            limit: None,
            admit_none: false,
        },
    )
    .unwrap();
    assert!(!polled.truncated);
    let rows = polled.rows.expect("poll rows");
    assert_eq!(rows.len(), 2);
    let first = rows
        .iter()
        .find(|row| row.reference.ends_with("#12"))
        .unwrap();
    assert_eq!(first.asked_direct, vec!["carol".to_string()]);
    assert_eq!(first.asked_teams, vec!["reviewers".to_string()]);
    assert!(
        http.bearer_gets()
            .iter()
            .all(|url| !url.contains("/reviews") && !url.contains("/check-runs")),
        "discovery poll spent detail budget: {:?}",
        http.bearer_gets()
    );
}

#[test]
fn github_discovery_source_reads_the_per_host_token() {
    // A second host reads its own variable, never the plain
    // token — the plain token serves the default host only.
    // The host also reads its own repo list: the default list
    // never serves a second host.
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "github".to_string(),
            instance: "ghe.example.com".to_string(),
        }],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        github_repos_by_host: [(
            "ghe.example.com".to_string(),
            vec!["geckonia/freshcrab".to_string()],
        )]
        .into_iter()
        .collect(),
        ..Config::default()
    };
    let read = |name: &str| {
        [("GITHUB_TOKEN_GHE_EXAMPLE_COM", "per-host-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(source.is_configured());
    // Only the plain token set: the second host carries no
    // token, so the source builds unconfigured.
    let read = |name: &str| {
        [("GITHUB_TOKEN", "plain-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(!source.is_configured());
}

#[test]
fn github_discovery_source_reads_the_per_host_repo_list() {
    // A second host reads its own suffixed list, never the
    // default list; a host with no list builds unconfigured,
    // even when the default list is set.
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "github".to_string(),
            instance: "ghe.example.com".to_string(),
        }],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        github_repos_by_host: [(
            "ghe.example.com".to_string(),
            vec!["geckonia/other".to_string()],
        )]
        .into_iter()
        .collect(),
        ..Config::default()
    };
    let read = |name: &str| {
        [("GITHUB_TOKEN_GHE_EXAMPLE_COM", "per-host-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(source.is_configured());
    assert_eq!(source.repos(), ["geckonia/other"]);
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "github".to_string(),
            instance: "ghe.example.com".to_string(),
        }],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        ..Config::default()
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(!source.is_configured());
}

#[test]
fn github_discovery_source_reads_the_plain_token_on_the_default_host() {
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "github".to_string(),
            instance: "github.com".to_string(),
        }],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        ..Config::default()
    };
    let read = |name: &str| {
        [("GITHUB_TOKEN", "plain-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(source.is_configured());
}

#[test]
fn gitlab_discovery_source_reads_the_per_host_token() {
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "gitlab".to_string(),
            instance: "gitlab.example.org".to_string(),
        }],
        ..Config::default()
    };
    let read = |name: &str| {
        [("GITLAB_TOKEN_GITLAB_EXAMPLE_ORG", "per-host-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = gitlab_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(source.is_configured());
    let read = |name: &str| {
        [("GITLAB_TOKEN", "plain-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = gitlab_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(!source.is_configured());
}

#[test]
fn gitlab_discovery_source_reads_the_plain_token_on_the_default_host() {
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![crate::config::ForgeEntry {
            forge: "gitlab".to_string(),
            instance: "gitlab.com".to_string(),
        }],
        ..Config::default()
    };
    let read = |name: &str| {
        [("GITLAB_TOKEN", "plain-token")]
            .iter()
            .find(|(var, _)| *var == name)
            .map(|(_, value)| value.to_string())
    };
    let sources = gitlab_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    let source = &sources[0];
    assert!(source.is_configured());
}

#[test]
fn gitlab_discovery_sources_dedupe_a_host_spelled_twice() {
    // Same host spelled twice (gitlab:GITLAB.EXAMPLE.ORG plus
    // gitlab:gitlab.example.org/): one source, first spelling
    // wins, as for GitHub above.
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![
            crate::config::ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "GITLAB.EXAMPLE.ORG".to_string(),
            },
            crate::config::ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "gitlab.example.org/".to_string(),
            },
        ],
        ..Config::default()
    };
    let read = |name: &str| match name {
        "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG" => Some("per-host-token".to_string()),
        _ => None,
    };
    let sources = gitlab_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    assert!(sources[0].is_configured());
    assert_eq!(sources[0].host(), "gitlab.example.org");
}

#[test]
fn github_discovery_sources_build_one_source_per_configured_host() {
    // Two `github` forges entries build two sources, each on
    // its own host's token and repo list — the first-entry-only
    // source is gone.
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![
            crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "github.com".to_string(),
            },
            crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "ghe.example.com".to_string(),
            },
        ],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        github_repos_by_host: [(
            "ghe.example.com".to_string(),
            vec!["geckonia/other".to_string()],
        )]
        .into_iter()
        .collect(),
        ..Config::default()
    };
    let read = |name: &str| match name {
        "GITHUB_TOKEN" => Some("plain-token".to_string()),
        "GITHUB_TOKEN_GHE_EXAMPLE_COM" => Some("per-host-token".to_string()),
        _ => None,
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 2);
    assert!(sources[0].is_configured());
    assert_eq!(sources[0].host(), "github.com");
    assert_eq!(sources[0].repos(), ["geckonia/freshcrab"]);
    assert!(sources[1].is_configured());
    assert_eq!(sources[1].host(), "ghe.example.com");
    assert_eq!(sources[1].repos(), ["geckonia/other"]);
}

#[test]
fn github_discovery_sources_dedupe_a_host_spelled_twice() {
    // The config layer allows the same host spelled twice
    // (github:GHE.EXAMPLE.COM plus github:ghe.example.com/):
    // discovery polls the host once, first spelling wins, so a
    // doubled entry never spends the shared detail budget twice.
    let http = FakeHttpClient::new();
    let config = Config {
        forges: vec![
            crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "GHE.EXAMPLE.COM".to_string(),
            },
            crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "ghe.example.com/".to_string(),
            },
        ],
        github_repos: vec!["geckonia/freshcrab".to_string()],
        github_repos_by_host: [(
            "ghe.example.com".to_string(),
            vec!["geckonia/other".to_string()],
        )]
        .into_iter()
        .collect(),
        ..Config::default()
    };
    let read = |name: &str| match name {
        "GITHUB_TOKEN_GHE_EXAMPLE_COM" => Some("per-host-token".to_string()),
        _ => None,
    };
    let sources = github_discovery_sources_with(&http, &config, &read);
    assert_eq!(sources.len(), 1);
    assert!(sources[0].is_configured());
    assert_eq!(sources[0].host(), "ghe.example.com");
    assert_eq!(sources[0].repos(), ["geckonia/other"]);
}

#[test]
fn discovery_github_hosts_bucket_independently() {
    // Two GitHub hosts, each with its own rows and identity:
    // each host's rows bucket on that host only, the per-host
    // maps carry both legs, and the single fields stay the
    // default host's legs and buckets.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "other"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let forge_http = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://ghe.example.com/api/v3/user",
            "{\"login\": \"enterprise-user\"}",
        )
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            r#"[
                {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []},
                {"number": 14, "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": []}
            ]"#,
        )
        .with(
            "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
            r#"[
                {"number": 5, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "enterprise-user"}], "requested_teams": []},
                {"number": 6, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
            ]"#,
        );
    let github_default = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let github_enterprise = GitHubSource::new(
        &forge_http,
        "ghe.example.com",
        &["geckonia/other".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_default, github_enterprise],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 1);
    let instance = &fresh.instances[0];
    assert_eq!(instance.github_leg, LegOutcome::Known);
    assert!(instance.is_complete());
    // The single fields stay the default host's: the direct
    // ask on github.com buckets there, and the enterprise
    // host's rows never land on them.
    assert_eq!(instance.bucket_github.len(), 1);
    assert_eq!(
        instance.bucket_github[0].reference,
        "github:geckonia/freshcrab#12"
    );
    // Each host's leg and buckets land on the per-host maps.
    assert_eq!(
        instance.github_legs.get("github.com"),
        Some(&LegOutcome::Known)
    );
    assert_eq!(
        instance.github_legs.get("ghe.example.com"),
        Some(&LegOutcome::Known)
    );
    assert_eq!(
        instance
            .bucket_github_by_host
            .get("github.com")
            .map(|items| items.len()),
        Some(1)
    );
    assert_eq!(
        instance
            .bucket_github_by_host
            .get("ghe.example.com")
            .map(|items| items
                .iter()
                .map(|item| item.reference.clone())
                .collect::<Vec<_>>()),
        Some(vec!["github:geckonia/other#5".to_string()])
    );
    // The ask to the wrong identity for its host never
    // buckets anywhere: the octocat ask on the enterprise
    // host is not the enterprise identity's.
    assert!(
        !instance
            .bucket_github_by_host
            .values()
            .flatten()
            .any(|item| item.reference == "github:geckonia/other#6")
    );
    // The identity's own item drops on its own host.
    assert!(
        !instance
            .bucket_github_by_host
            .values()
            .flatten()
            .any(|item| item.reference == "github:geckonia/freshcrab#14")
    );
}

#[test]
fn discovery_secondary_github_poll_failure_fails_the_gate() {
    // A secondary host's poll failure must fail the gate: the
    // primary host's leg stays Known, but the run is
    // incomplete, and per-host discovery must not let a
    // secondary host's outage pass as complete. Any GitHub
    // failure fails its leg.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "other"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let forge_http = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://ghe.example.com/api/v3/user",
            "{\"login\": \"enterprise-user\"}",
        )
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            r#"[
                {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
            ]"#,
        )
        .with_status(
            "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
            500,
            "server error",
        );
    let github_default = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let github_enterprise = GitHubSource::new(
        &forge_http,
        "ghe.example.com",
        &["geckonia/other".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_default, github_enterprise],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    let instance = &fresh.instances[0];
    // The primary host's leg stays Known; the secondary
    // host's leg reads UNKNOWN from the failed poll.
    assert_eq!(instance.github_leg, LegOutcome::Known);
    assert!(
        instance
            .github_legs
            .get("ghe.example.com")
            .is_some_and(|leg| matches!(leg, LegOutcome::Unknown(_))),
        "secondary leg: {:?}",
        instance.github_legs.get("ghe.example.com")
    );
    assert!(!instance.is_complete());
    assert!(
        instance
            .warnings
            .iter()
            .any(|warning| warning.contains("UNKNOWN")),
        "warnings: {:?}",
        instance.warnings
    );
}

#[test]
fn discovery_secondary_github_truncation_fails_the_gate() {
    // A secondary host's truncated poll must fail the gate:
    // the primary host's leg stays Known, but the run is
    // incomplete — the secondary host's list may omit open
    // items, so "nothing pending" cannot be read from it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "other"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let pulls: Vec<String> = (1..=51)
        .map(|number| {
            format!(
                r#"{{"number": {number}, "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [{{"login": "enterprise-user"}}], "requested_teams": []}}"#
            )
        })
        .collect();
    let forge_http = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://ghe.example.com/api/v3/user",
            "{\"login\": \"enterprise-user\"}",
        )
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            r#"[
                {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
            ]"#,
        )
        .with(
            "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
            &format!("[{}]", pulls.join(",")),
        );
    let github_default = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let github_enterprise = GitHubSource::new(
        &forge_http,
        "ghe.example.com",
        &["geckonia/other".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_default, github_enterprise],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    let instance = &fresh.instances[0];
    // The primary host's leg stays Known; the secondary
    // host's leg reads Truncated from the capped poll.
    assert_eq!(instance.github_leg, LegOutcome::Known);
    assert_eq!(
        instance.github_legs.get("ghe.example.com"),
        Some(&LegOutcome::Truncated { shown: 50 })
    );
    assert!(!instance.is_complete());
    // The truncation warning names the host it came from:
    // the primary host's poll was fine, so a host-less
    // warning could not say which leg truncated.
    assert!(
        instance
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("ghe.example.com"))
    );
}

#[test]
fn discovery_detail_budget_spans_github_hosts() {
    // The detail budget is one budget for the deployment, not
    // one per host: the first host's team re-verifications
    // spend from the same counter the second host reads, so
    // the second host's rows go UNKNOWN once the budget is
    // gone instead of each host getting a fresh budget. Two
    // queued packages set the floor budget at 400 lookups
    // (50 rows x 8); the first host spends 201, the second
    // host's 201st check lands past it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "other"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let teams_a: Vec<String> = (0..201)
        .map(|i| format!("{{\"slug\": \"team-a-{i}\"}}"))
        .collect();
    let teams_b: Vec<String> = (0..201)
        .map(|i| format!("{{\"slug\": \"team-b-{i}\"}}"))
        .collect();
    let rows_a = format!(
        r#"[{{"number": 30, "state": "open", "user": {{"login": "alice"}}, "assignees": [], "requested_reviewers": [], "requested_teams": [{}]}}]"#,
        teams_a.join(",")
    );
    let rows_b = format!(
        r#"[{{"number": 31, "state": "open", "user": {{"login": "alice"}}, "assignees": [], "requested_reviewers": [], "requested_teams": [{}]}}]"#,
        teams_b.join(",")
    );
    let mut forge_http = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://ghe.example.com/api/v3/user",
            "{\"login\": \"octocat\"}",
        )
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            &rows_a,
        )
        .with(
            "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
            &rows_b,
        );
    for i in 0..201 {
        forge_http = forge_http.with(
            &format!("https://api.github.com/orgs/geckonia/teams/team-a-{i}/memberships/octocat"),
            "{\"state\": \"pending\"}",
        );
        forge_http = forge_http.with(
            &format!(
                "https://ghe.example.com/api/v3/orgs/geckonia/teams/team-b-{i}/memberships/octocat"
            ),
            "{\"state\": \"pending\"}",
        );
    }
    let github_default = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let github_enterprise = GitHubSource::new(
        &forge_http,
        "ghe.example.com",
        &["geckonia/other".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_default, github_enterprise],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    let instance = &fresh.instances[0];
    // Both legs are known — the budget cut hits items, never
    // the legs — but the run is incomplete: the second host's
    // row went UNKNOWN on the shared budget.
    assert_eq!(instance.github_leg, LegOutcome::Known);
    assert_eq!(
        instance.github_legs.get("github.com"),
        Some(&LegOutcome::Known)
    );
    assert_eq!(
        instance.github_legs.get("ghe.example.com"),
        Some(&LegOutcome::Known)
    );
    assert!(!instance.is_complete());
    assert_eq!(instance.unknown_items.len(), 1);
    assert!(
        instance.unknown_items[0]
            .render()
            .starts_with("github:ghe.example.com:geckonia/other#31: detail budget reached")
    );
    // The first host's row spent its 201 checks inside the
    // budget and reads no unknown item of its own.
    assert!(!instance.unknown_items.iter().any(|item| {
        item.render()
            .starts_with("github:github.com:geckonia/freshcrab#30")
    }));
}

#[test]
fn listed_unknown_snapshot_predates_the_run_and_github_reclassification_prunes() {
    // The gate's listed set is the list as of BEFORE this run's
    // discovery: a fresh unknown fails once and is exempt from
    // the next run on. And a per-host seen set that never
    // reaches the group's discovery would leave its listed
    // unknowns unprunable: a GitHub row reclassified on a
    // fresh read must leave the list. Run 1's unknown is a
    // stably unverifiable team ask (no slug): a transient read
    // failure never lists, so it could not seed the listing
    // run 2 prunes.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    // Run 1's row asks a team with no slug: stably
    // unverifiable, so the unknown lists. Run 2's row asks
    // the real team and the membership read succeeds, so
    // the row buckets and the listing prunes.
    let rows_run1 = r#"[{"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": ""}]}]"#;
    let rows_run2 = r#"[{"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": "reviewers"}]}]"#;
    let key = "default:github:github.com:geckonia/freshcrab#12".to_string();
    // Run 1: the team ask carries no slug, so the row
    // reads UNKNOWN for a stable reason and lists.
    let forge_http_run1 = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            rows_run1,
        );
    let github_run1 = GitHubSource::new(
        &forge_http_run1,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        listed_before,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_run1],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    assert!(
        !listed_before.contains(&("default".to_string(), key.clone())),
        "the snapshot predates the run: a fresh unknown is not listed yet"
    );
    assert_eq!(fresh.instances[0].unknown_items.len(), 1);
    assert!(fresh.instances[0].unknown_items[0].render().starts_with(
        "github:github.com:geckonia/freshcrab#12: team review carries no team slug: membership cannot be verified"
    ));
    assert_eq!(queue.unknown_items().len(), 1);
    assert_eq!(queue.unknown_items()[0].key, key);
    // Run 2: the membership read succeeds, so the row buckets
    // and the listing prunes.
    let forge_http_run2 = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            rows_run2,
        )
        .with(
            "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat",
            "{\"state\": \"active\"}",
        );
    let github_run2 = GitHubSource::new(
        &forge_http_run2,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        listed_before,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github_run2],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    assert!(
        listed_before.contains(&("default".to_string(), key.clone())),
        "the run-2 snapshot carries the run-1 listing"
    );
    assert!(
        queue.unknown_items().is_empty(),
        "the reclassified row leaves the list"
    );
    let fresh = fresh.expect("fresh discovery record returned");
    assert!(fresh.instances[0].unknown_items.is_empty());
    assert_eq!(fresh.instances[0].bucket_github.len(), 1);
    assert_eq!(
        fresh.instances[0].bucket_github[0].reference,
        "github:geckonia/freshcrab#12"
    );
}

#[test]
fn discovery_gitlab_hosts_bucket_independently() {
    // Two GitLab hosts, each with its own identity: each
    // host's rows bucket on that host only. The default
    // host's leg and buckets stay on the single fields,
    // while the per-host maps carry both legs.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["project"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let forge_http = FakeHttpClient::new()
        .with(
            "https://gitlab.com/api/v4/user",
            "{\"username\": \"alice\"}",
        )
        .with(
            "https://gitlab.example.org/api/v4/user",
            "{\"username\": \"bob\"}",
        )
        .with(
            "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=51",
            r#"[
                {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "carol"}, "assignees": [], "reviewers": [{"username": "alice"}], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
                {"iid": 9, "project_id": 42, "title": "own item", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [{"username": "carol"}], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}
            ]"#,
        )
        .with(
            "https://gitlab.example.org/api/v4/merge_requests?state=opened&scope=all&per_page=51",
            r#"[
                {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [{"username": "bob"}], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}
            ]"#,
        );
    let gitlab_first = GitLabSource::new(&forge_http, "gitlab.com", Some("test-token".to_string()));
    let gitlab_second = GitLabSource::new(
        &forge_http,
        "gitlab.example.org",
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[gitlab_first, gitlab_second],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    let instance = &fresh.instances[0];
    assert_eq!(instance.gitlab_leg, LegOutcome::Known);
    assert!(instance.is_complete());
    // The single fields stay the default host's buckets.
    assert_eq!(instance.bucket_gitlab.len(), 1);
    assert_eq!(
        instance.bucket_gitlab[0].reference,
        "gitlab:group/project!7"
    );
    assert_eq!(
        instance.gitlab_legs.get("gitlab.com"),
        Some(&LegOutcome::Known)
    );
    assert_eq!(
        instance.gitlab_legs.get("gitlab.example.org"),
        Some(&LegOutcome::Known)
    );
    assert_eq!(
        instance
            .bucket_gitlab_by_host
            .get("gitlab.com")
            .map(|items| items
                .iter()
                .map(|item| item.reference.clone())
                .collect::<Vec<_>>()),
        Some(vec!["gitlab:group/project!7".to_string()])
    );
    assert_eq!(
        instance
            .bucket_gitlab_by_host
            .get("gitlab.example.org")
            .map(|items| items
                .iter()
                .map(|item| item.reference.clone())
                .collect::<Vec<_>>()),
        Some(vec!["gitlab:group/project!8".to_string()])
    );
}

#[test]
fn github_and_gitlab_arms_run_alongside_obs_and_gitea() {
    // The GitHub/GitLab arms run in the same per-alias record
    // as the OBS/Gitea arms, with per-leg identity from the
    // sources' identity reads (`octocat` on both forges) and
    // the queued packages as their scope.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "project"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let forge_http = forge_http_with_rows();
    let github = GitHubSource::new(
        &forge_http,
        "github.com",
        &[
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string(),
        ],
        Some("test-token".to_string()),
    );
    let gitlab = GitLabSource::new(
        &forge_http,
        "gitlab.example.com",
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github],
        &[gitlab],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    assert_eq!(
        identities.get("default"),
        Some(&(
            Some("scarabeusiv".to_string()),
            Some("scarabeusiv".to_string())
        ))
    );
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 1);
    let instance = &fresh.instances[0];
    assert_eq!(instance.alias, "default");
    assert_eq!(instance.user, "scarabeusiv");
    assert_eq!(instance.obs_leg, LegOutcome::Known);
    assert_eq!(instance.gitea_leg, LegOutcome::Known);
    assert_eq!(instance.github_leg, LegOutcome::Known);
    assert_eq!(instance.gitlab_leg, LegOutcome::Known);
    assert!(instance.is_complete());
    assert!(instance.unknown_items.is_empty());
    assert!(instance.warnings.is_empty());
    assert!(instance.bucket_a.is_empty());
    assert!(instance.bucket_b.is_empty());
    assert!(instance.bucket_c.is_empty());
    // The direct ask and the team ask (re-verified through
    // membership) bucket; the identity's own item drops, and
    // the out-of-scope `geectl` ask drops on scope.
    assert_eq!(instance.bucket_github.len(), 2);
    assert_eq!(
        instance
            .bucket_github
            .iter()
            .map(|item| item.reference.clone())
            .collect::<Vec<_>>(),
        vec![
            "github:geckonia/freshcrab#12".to_string(),
            "github:geckonia/freshcrab#13".to_string(),
        ]
    );
    assert!(
        instance
            .bucket_github
            .iter()
            .all(|item| item.package == "freshcrab")
    );
    // The out-of-scope `geectl` repo was never read: the
    // packages scope is hoisted to the poll, so its list was
    // not requested at all — the ask drops before fetch, not
    // in the classifier.
    assert!(
        !forge_http
            .bearer_gets()
            .iter()
            .any(|url| url.contains("geckonia/geectl"))
    );
    // The direct reviewer ask and the assignee ask bucket;
    // the identity's own item drops.
    assert_eq!(instance.bucket_gitlab.len(), 2);
    assert_eq!(
        instance
            .bucket_gitlab
            .iter()
            .map(|item| item.reference.clone())
            .collect::<Vec<_>>(),
        vec![
            "gitlab:group/project!7".to_string(),
            "gitlab:group/project!8".to_string(),
        ]
    );
    assert!(
        instance
            .bucket_gitlab
            .iter()
            .all(|item| item.package == "project")
    );
    // The record is stored with the new legs and buckets.
    let record = queue.reviewer_discovery().expect("discovery record stored");
    assert_eq!(record.instances[0].bucket_github.len(), 2);
    assert_eq!(record.instances[0].bucket_gitlab.len(), 2);
}

#[test]
fn github_leg_without_identity_reads_unknown_and_gitlab_stays_known() {
    // A listed GitHub forge without a token has no identity:
    // its leg reads UNKNOWN, never an empty list — and the run
    // is incomplete, so the gate fails closed on it. A forge
    // with no source at all is not an arm of this deployment:
    // its leg stays at the default Known.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let forge_http = FakeHttpClient::new();
    let github = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        None,
    );
    let ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    assert_eq!(
        identities.get("default"),
        Some(&(
            Some("scarabeusiv".to_string()),
            Some("scarabeusiv".to_string())
        ))
    );
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 1);
    let instance = &fresh.instances[0];
    assert_eq!(instance.obs_leg, LegOutcome::Known);
    assert_eq!(instance.gitea_leg, LegOutcome::Known);
    assert!(matches!(instance.github_leg, LegOutcome::Unknown(_)));
    assert_eq!(instance.gitlab_leg, LegOutcome::Known);
    assert!(!instance.is_complete());
    assert!(instance.bucket_github.is_empty());
    assert!(instance.bucket_gitlab.is_empty());
    assert!(
        instance
            .warnings
            .iter()
            .any(|warning| warning.contains("GitHub"))
    );
}

#[test]
fn github_poll_truncation_reads_truncated_not_known() {
    // More open pull requests than the row cap: the poll
    // truncates, so the leg reads Truncated — never a complete
    // list the poll never saw — and the run is incomplete.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab"]);
    let dry_run = DryRun::new(false);
    let http = geectl_http_empty();
    let pulls: Vec<String> = (1..=51)
        .map(|number| {
            format!(
                r#"{{"number": {number}, "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [{{"login": "octocat"}}], "requested_teams": []}}"#
            )
        })
        .collect();
    let forge_http = FakeHttpClient::new()
        .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
            &format!("[{}]", pulls.join(",")),
        );
    let github = GitHubSource::new(
        &forge_http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("test-token".to_string()),
    );
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github],
        &[],
        &mut queue,
        &dry_run,
        default_dual_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 1);
    let instance = &fresh.instances[0];
    assert_eq!(instance.github_leg, LegOutcome::Truncated { shown: 50 });
    assert_eq!(instance.gitlab_leg, LegOutcome::Known);
    assert!(!instance.is_complete());
    assert_eq!(instance.bucket_github.len(), 50);
    assert!(
        instance
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("github.com"))
    );
}

#[test]
fn github_and_gitlab_arms_run_in_every_alias_group() {
    // Instance grouping is by alias: the single-instance
    // GitHub/GitLab arms run in every alias group, so each
    // group's record carries their legs and buckets, while
    // the OBS/Gitea legs stay per-group.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue_pending(&mut queue, &["freshcrab", "project"]);
    let dry_run = DryRun::new(false);
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/group",
            "<directory count=\"0\"></directory>",
        )
        .with(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeusiv\"}",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            "[]",
        )
        .with(
            "https://gitea.example.com/api/v1/user",
            "{\"login\": \"scarabeusiv\"}",
        )
        .with(
            "https://gitea.example.com/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            "[]",
        );
    let forge_http = forge_http_with_rows();
    let github = GitHubSource::new(
        &forge_http,
        "github.com",
        &[
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string(),
        ],
        Some("test-token".to_string()),
    );
    let gitlab = GitLabSource::new(
        &forge_http,
        "gitlab.example.com",
        Some("test-token".to_string()),
    );
    let scan = InstanceScan {
        instances: vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "scarabeusiv".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "other".to_string(),
                alias_configured: false,
                url: "https://gitea.example.com".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
        ],
        unscannable: Vec::new(),
    };
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[github],
        &[gitlab],
        &mut queue,
        &dry_run,
        scan,
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healthy-path discovery save succeeds");
    let fresh = fresh.expect("fresh discovery record returned");
    assert_eq!(fresh.instances.len(), 2);
    for instance in &fresh.instances {
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert_eq!(instance.gitlab_leg, LegOutcome::Known);
        assert_eq!(instance.bucket_github.len(), 2);
        assert_eq!(instance.bucket_gitlab.len(), 2);
    }
    let default = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "default")
        .expect("default instance in the record");
    assert_eq!(default.obs_leg, LegOutcome::Known);
    assert_eq!(default.gitea_leg, LegOutcome::Known);
    assert!(default.is_complete());
    let other = fresh
        .instances
        .iter()
        .find(|instance| instance.alias == "other")
        .expect("other instance in the record");
    // The other group has no OBS arm, so its OBS leg reads
    // UNKNOWN and the group is incomplete — while its
    // GitHub/GitLab arms still ran.
    assert!(matches!(other.obs_leg, LegOutcome::Unknown(_)));
    assert_eq!(other.gitea_leg, LegOutcome::Known);
    assert!(!other.is_complete());
}

#[test]
fn discovery_for_gate_uses_only_the_fresh_record() {
    let fresh = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-03T00:00:00Z".to_string(),
        instances: Vec::new(),
    };
    assert_eq!(
        discovery_for_gate(Some(fresh.clone())).unwrap().recorded_at,
        "2026-12-03T00:00:00Z"
    );
    assert!(discovery_for_gate(None).is_none());
}

#[test]
fn unknown_discovery_instance_records_the_skip_warning() {
    // An unscannable instance is recorded explicitly: every
    // leg UNKNOWN with the reason, the unknown item carrying
    // it, and the warning naming the skipped instance — the
    // record must never read as a clean scan with nothing
    // pending. The alias stays as-is (it is the stored key);
    // only the rendered warning strips it, so a hostile alias
    // cannot forge lines in the persisted record.
    let instance = unknown_discovery_instance("api\nx", "scan failed");
    assert_eq!(instance.alias, "api\nx");
    assert_eq!(instance.user, "");
    for leg in [
        &instance.obs_leg,
        &instance.gitea_leg,
        &instance.github_leg,
        &instance.gitlab_leg,
    ] {
        assert_eq!(leg, &LegOutcome::Unknown("scan failed".to_string()));
    }
    assert_eq!(instance.unknown_items.len(), 1);
    assert_eq!(instance.unknown_items[0].handle, "");
    assert_eq!(instance.unknown_items[0].reason, "scan failed");
    assert_eq!(
        instance.warnings,
        vec!["reviewer discovery: apix skipped: scan failed".to_string()]
    );
}

#[test]
fn coverage_states_record_for_every_covered_entry() {
    let _clock = crate::observer::PinnedToday::pin();
    // The filing date lives in `filed_at`, which no store
    // write touches, so the sweep records states for every
    // entry it covers — including a `done` one — without
    // re-dating its filing. No caller-side status guard skips
    // `done` entries here.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // foo filed its SR yesterday: `done` with an id and an old
    // stamp. bar is still pending.
    queue.mark_filed("foo", "1400001", &dry_run).unwrap();
    queue.save(&dry_run).unwrap();
    drop(queue);
    let yesterday = (now_unix() - 86400).to_string();
    let yesterday_day = yesterday.parse::<u64>().unwrap() / 86_400;
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    for entry in value["entries"].as_array_mut().expect("entries array") {
        if entry["package"] == "foo" {
            entry["updated_at"] = serde_json::Value::String(yesterday.clone());
            entry["filed_at"] = serde_json::Value::String(yesterday.clone());
        }
    }
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    let mut queue = Queue::open(&path).unwrap();
    assert_eq!(queue.find("foo").unwrap().status, "done");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    // Yesterday's filing counts for yesterday, not today.
    assert_eq!(queue.srs_filed_today(), 0);
    assert_eq!(queue.srs_filed_on_day(yesterday_day), 1);
    let coverage = WatchCoverage {
        checked: 2,
        scope_packages: 2,
        packages: vec![
            PackageCoverage {
                target: crate::target::Target::Factory,
                package: "foo".to_string(),
                sources: vec![("repology".to_string(), SourceState::Ok)],
                lost: Vec::new(),
            },
            PackageCoverage {
                target: crate::target::Target::Factory,
                package: "bar".to_string(),
                sources: vec![("repology".to_string(), SourceState::Ok)],
                lost: Vec::new(),
            },
        ],
        warnings: Vec::new(),
        failed: Vec::new(),
        verdict: CoverageVerdict::Complete,
        notes: Vec::new(),
        csaf: Vec::new(),
        maintained_scope: Vec::new(),
        csaf_discovery: None,
    };
    record_coverage_states(&mut queue, &coverage, &dry_run);
    // The done entry records the sweep's states like any other
    // covered entry, and its filing stays filed yesterday: the
    // state write bumps `updated_at` but never `filed_at`.
    assert_eq!(
        queue.find("foo").unwrap().source_states.get("repology"),
        Some(&SourceState::Ok)
    );
    assert_eq!(queue.srs_filed_today(), 0);
    assert_eq!(queue.srs_filed_on_day(yesterday_day), 1);
    // The pending entry records the sweep's states.
    assert_eq!(
        queue.find("bar").unwrap().source_states.get("repology"),
        Some(&SourceState::Ok)
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn queued_package_set_covers_factory_and_devel_names() {
    // The discovery scope is the Factory name of every pending
    // entry plus its devel package name: a contributor item
    // for a renamed devel package targets the devel name, so
    // a Factory-only set would drop it. `bar` has no devel
    // project, so it contributes only its Factory name.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
            404,
            "not found",
        );
    let scan = InstanceScan {
        instances: vec![Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: Some(Credentials::Signature {
                username: "scarabeusiv".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }],
        unscannable: Vec::new(),
    };
    let QueuedPackageScope {
        names: set,
        unresolved,
        ..
    } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
    assert!(unresolved.is_empty());
    assert_eq!(
        set,
        [
            "bar".to_string(),
            "foo".to_string(),
            "foo-renamed".to_string()
        ]
        .into_iter()
        .collect()
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn queued_package_set_covers_in_progress_entries() {
    // An entry stranded in in_progress is reset to pending by
    // the dispatcher after discovery and dispatched in the same
    // run, so its packages must already be in the scope set:
    // a scope built from pending() alone would drop its
    // contributor rows.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue.set_status("foo", "in_progress", &dry_run).unwrap();
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
    );
    let scan = InstanceScan {
        instances: vec![Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: Some(Credentials::Signature {
                username: "scarabeusiv".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }],
        unscannable: Vec::new(),
    };
    let QueuedPackageScope {
        names: set,
        unresolved,
        ..
    } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
    assert!(unresolved.is_empty());
    assert_eq!(
        set,
        ["foo".to_string(), "foo-renamed".to_string()]
            .into_iter()
            .collect()
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn queued_package_set_keeps_the_set_and_lists_the_failed_package() {
    // A devel lookup that fails (not a 404 — a real error)
    // leaves that package's devel name unknown, so the set
    // keeps the Factory name and lists the package as
    // unresolved: the gate fails only that package closed
    // instead of discarding the whole scope and running
    // unscoped over every queued package.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let http = FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        500,
        "boom",
    );
    let scan = InstanceScan {
        instances: vec![Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: Some(Credentials::Signature {
                username: "scarabeusiv".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }],
        unscannable: Vec::new(),
    };
    let QueuedPackageScope {
        names: set,
        unresolved,
        ..
    } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
    assert_eq!(set, ["foo".to_string()].into_iter().collect());
    assert_eq!(unresolved, vec!["foo".to_string()]);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn queued_package_set_uses_the_named_alias_shadowing_the_default_url() {
    // Enumeration dedups by URL keeping the named alias, so
    // when a named alias shadows the production URL there is
    // no entry with alias "default" carrying OBS credentials
    // — an alias-only lookup would leave every package
    // unresolved. The match is by production URL, so the
    // shadowing instance resolves the devel name.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
    );
    let scan = InstanceScan {
        instances: vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
            Instance {
                alias: "api".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "scarabeusiv".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            },
        ],
        unscannable: Vec::new(),
    };
    let QueuedPackageScope {
        names: set,
        unresolved,
        ..
    } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
    assert!(unresolved.is_empty());
    assert_eq!(
        set,
        ["foo".to_string(), "foo-renamed".to_string()]
            .into_iter()
            .collect()
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reviewer_discovery_save_failure_is_reported() {
    // A failed discovery save leaves the fresh record in
    // memory only: the flag rides the return to the cycle-end
    // save, so the flush shortcut cannot drop it on the next
    // cycle's reload. Break the save by turning the queue
    // path into a directory, as the daemon rescue tests do.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.save(&dry_run).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(save_failed, "failed discovery save is reported");
    assert!(
        fresh.is_some(),
        "fresh record returned despite the failed save"
    );
    assert!(
        queue.reviewer_discovery().is_some(),
        "fresh record stays in memory after the failed save"
    );
    // The path heals: the next run saves cleanly and the
    // reload keeps the record — the rescue save the flag
    // forces lands the mutation instead of dropping it.
    std::fs::remove_dir(&path).unwrap();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh: _fresh,
        save_failed,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &[],
    );
    assert!(!save_failed, "healed-path discovery save succeeds");
    queue.load().unwrap();
    assert!(
        queue.reviewer_discovery().is_some(),
        "rescue save lands the record for the next cycle"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reviewer_discovery_record_carries_the_review_queues_unresolved_devel_names() {
    // The review queue resolves the same devel names against
    // the same filing instance for admission: a package it
    // could not resolve is unresolved for the gate even when
    // this path's own read succeeded, so the record carries
    // the union of both paths' unresolved names. The scan
    // here carries no OBS credentials, so this path leaves
    // `foo` unresolved too — the union is both names, sorted.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue.save(&dry_run).unwrap();
    let http = FakeHttpClient::new();
    let ReviewerDiscoveryRun {
        identities: _identities,
        fresh,
        save_failed: _save_failed,
        listed_before: _listed_before,
        ..
    } = run_reviewer_discovery_with(
        &http,
        &[],
        &[],
        &mut queue,
        &dry_run,
        unscannable_scan(),
        geectl::obs::OBS_API_BASE,
        &["bar".to_string()],
    );
    let record = fresh.expect("a fresh record is returned");
    assert_eq!(
        record.unresolved_devel_packages,
        vec!["bar".to_string(), "foo".to_string()]
    );
    assert_eq!(
        queue
            .reviewer_discovery()
            .expect("the record is stored")
            .unresolved_devel_packages,
        vec!["bar".to_string(), "foo".to_string()]
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}
