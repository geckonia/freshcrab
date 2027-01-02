use super::*;

#[test]
fn mode_boundary_namespace_writes_are_gate_and_namespace_aware() {
    // Background writers (the Repology prefetch) check
    // the boundary itself: dry over shadow and
    // live/report-only/testing over live may write;
    // dry over live, live over shadow, and the kill
    // switch over either pause.
    let boundary = |dry_run, report_only, kill_switch, testing| {
        SharedModeBoundary::new(
            &Config {
                dry_run,
                report_only,
                kill_switch,
                testing,
                ..Config::default()
            },
            None,
            None,
        )
    };
    assert!(boundary(false, false, false, false).allows_namespace_writes(false));
    assert!(!boundary(false, false, false, false).allows_namespace_writes(true));
    assert!(boundary(true, false, false, false).allows_namespace_writes(true));
    assert!(!boundary(true, false, false, false).allows_namespace_writes(false));
    assert!(boundary(false, true, false, false).allows_namespace_writes(false));
    assert!(boundary(false, false, false, true).allows_namespace_writes(false));
    assert!(!boundary(false, false, true, false).allows_namespace_writes(false));
    assert!(!boundary(true, false, true, false).allows_namespace_writes(true));
}

#[test]
fn mode_boundary_refuses_every_away_from_safe_flip() {
    let mut boundary = ModeBoundary::new(
        &Config {
            dry_run: true,
            report_only: true,
            kill_switch: true,
            testing: true,
            ..Config::default()
        },
        None,
        None,
    );
    let mut reloaded = Config {
        dry_run: false,
        report_only: false,
        kill_switch: false,
        testing: false,
        review_comment_stage: true,
        review_request_changes_stage: true,
        review_accept_stage: true,
        review_follow_up_stage: true,
        releaser_mode: ReleaserMode::DryRun,
        concurrency: 9,
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        ..Config::default()
    };
    let refused = boundary.clamp_reload(&mut reloaded);
    assert_eq!(
        refused,
        [
            "dry_run",
            "report_only",
            "kill_switch",
            "testing",
            "review_comment_stage",
            "review_request_changes_stage",
            "review_accept_stage",
            "review_follow_up_stage",
            "releaser_mode",
            "targets",
        ]
    );
    // The startup target list stands: a reload cannot
    // switch the filing target mid-run.
    assert_eq!(reloaded.targets, vec![Target::Factory]);
    assert!(reloaded.dry_run && reloaded.report_only);
    assert!(reloaded.kill_switch && reloaded.testing);
    assert!(!reloaded.review_comment_stage);
    assert!(!reloaded.review_request_changes_stage);
    assert!(!reloaded.review_accept_stage);
    assert!(!reloaded.review_follow_up_stage);
    assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
    // Non-mode fields reload as written.
    assert_eq!(reloaded.concurrency, 9);
}

#[test]
fn mode_boundary_holds_the_leap_scope() {
    // The Leap scope is part of the startup verdict: a
    // reload emptying packages or leap_cves (or naming
    // others) is refused, so the bounded Leap sweep cannot
    // become the maintained-only or watch-all Factory scope
    // mid-run. Changing it takes a restart.
    let leap_cve = LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: false,
    };
    let startup = Config {
        testing: true,
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        packages: vec!["foo".to_string()],
        leap_cves: vec![leap_cve.clone()],
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&startup, None, None);
    let mut reloaded = Config {
        testing: true,
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        packages: Vec::new(),
        leap_cves: Vec::new(),
        exclusions: vec!["foo".to_string(), "bar".to_string()],
        watch_all_packages: true,
        ..Config::default()
    };
    let refused = boundary.clamp_reload(&mut reloaded);
    assert_eq!(refused, ["leap_cves", "packages", "exclusions"]);
    assert_eq!(reloaded.packages, vec!["foo".to_string()]);
    assert_eq!(reloaded.leap_cves, vec![leap_cve]);
    // The exclusion naming the listed Leap package is
    // refused (the startup gate rejects that combination);
    // other exclusions reload as written, and the Leap
    // package stays watched.
    assert_eq!(reloaded.exclusions, vec!["bar".to_string()]);
    assert!(reloaded.watched("foo"));
    // A Factory startup holds the (empty) CVE list the same
    // way: a reload cannot arm Leap CVEs the factory target
    // would never read, to fire on a later restart's gate.
    let mut boundary = ModeBoundary::new(&Config::default(), None, None);
    let mut reloaded = Config {
        leap_cves: vec![LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }],
        ..Config::default()
    };
    assert_eq!(boundary.clamp_reload(&mut reloaded), ["leap_cves"]);
    assert!(reloaded.leap_cves.is_empty());
    // Factory packages still reload as written.
    let mut reloaded = Config {
        packages: vec!["bar".to_string()],
        ..Config::default()
    };
    assert!(boundary.clamp_reload(&mut reloaded).is_empty());
    assert_eq!(reloaded.packages, vec!["bar".to_string()]);
}

#[test]
fn mode_boundary_allows_toward_safe_flips_and_ratchets() {
    let live = Config {
        dry_run: false,
        report_only: false,
        kill_switch: false,
        testing: false,
        review_comment_stage: true,
        review_request_changes_stage: true,
        review_accept_stage: true,
        review_follow_up_stage: true,
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&live, None, None);
    let mut reloaded = Config {
        dry_run: true,
        report_only: true,
        kill_switch: true,
        testing: true,
        ..Config::default()
    };
    assert!(boundary.clamp_reload(&mut reloaded).is_empty());
    assert!(reloaded.dry_run && reloaded.report_only);
    assert!(reloaded.kill_switch && reloaded.testing);
    assert!(!reloaded.review_comment_stage);
    // The ratchet: the safe reload is now the boundary, so a
    // flip back is refused even though startup was live.
    let mut back = live;
    let refused = boundary.clamp_reload(&mut back);
    assert!(back.dry_run && back.report_only && back.kill_switch);
    assert!(!refused.is_empty());
}

#[test]
fn mode_label_names_the_most_restrictive_mode() {
    let live = Config {
        dry_run: false,
        report_only: false,
        ..Config::default()
    };
    assert_eq!(live.mode_label(false, false), "live");
    assert_eq!(live.mode_label(true, false), "dry-run");
    // The testing override labels testing even when the
    // config field is off, and suppresses it when on.
    assert_eq!(live.mode_label(false, true), "testing");
    let report = Config {
        report_only: true,
        ..live.clone()
    };
    assert_eq!(report.mode_label(false, false), "report-only");
    assert_eq!(report.mode_label(true, false), "dry-run");
    let testing = Config {
        testing: true,
        ..live.clone()
    };
    assert_eq!(testing.mode_label(false, true), "testing");
    assert_eq!(testing.mode_label(false, false), "live");
    let killed = Config {
        kill_switch: true,
        ..live
    };
    assert_eq!(killed.mode_label(false, false), "kill-switch");
    assert_eq!(killed.mode_label(true, true), "kill-switch");
    // The label is the enum's label, never a second
    // spelling: the API serves the enum, text surfaces
    // serve `mode_label`, and they agree by construction.
    assert_eq!(killed.operating_mode(true, true), OperatingMode::KillSwitch);
    assert_eq!(
        report.operating_mode(false, false),
        OperatingMode::ReportOnly
    );
}

#[test]
fn operating_mode_matches_the_live_gate_for_every_combination() {
    // The API config view and the dispatch/collect gate
    // resolve the same mode: for every kill/report/dry/
    // testing combination the served mode is the gate's
    // mode, label included.
    for kill_switch in [false, true] {
        for report_only in [false, true] {
            for dry_run in [false, true] {
                for testing in [false, true] {
                    let config = Config {
                        kill_switch,
                        report_only,
                        ..Config::default()
                    };
                    let gate = crate::live_gate::LiveGate::resolve(
                        &config,
                        &crate::dry_run::DryRun::new(dry_run),
                        testing,
                    );
                    assert_eq!(
                        config.mode_label(dry_run, testing),
                        gate.as_str(),
                        "kill={kill_switch} report={report_only} dry={dry_run} testing={testing}"
                    );
                }
            }
        }
    }
}

#[test]
fn refused_log_line_decides_without_printing() {
    // The decision (new set or already logged) is made
    // under the shared lock; the line is returned for
    // the caller to print after dropping the guard, so
    // a blocked stderr cannot stall the other holder.
    let live = Config {
        dry_run: false,
        report_only: false,
        testing: false,
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&live, None, None);
    let line = refused_log_line(&mut boundary, &["dry_run", "testing"], true)
        .expect("first refused set logs");
    assert!(line.contains("dry_run, testing"), "{line}");
    assert!(refused_log_line(&mut boundary, &["dry_run", "testing"], true).is_none());
    assert!(refused_log_line(&mut boundary, &[], true).is_none());
    assert!(refused_log_line(&mut boundary, &["dry_run", "testing"], true).is_some());
}

#[test]
fn shared_mode_boundary_ratchets_across_holders() {
    // One ratchet for the daemon loop and the API thread:
    // a safe window one holder observes binds the other,
    // however the file flips in between.
    let live = Config {
        dry_run: false,
        report_only: false,
        ..Config::default()
    };
    let daemon_side = SharedModeBoundary::new(&live, None, None);
    let api_side = daemon_side.clone();
    let mut safe = Config {
        dry_run: true,
        report_only: true,
        kill_switch: true,
        testing: true,
        ..live.clone()
    };
    assert!(
        daemon_side
            .clamp_reload(daemon_side.releaser_switch_generation(), &mut safe)
            .is_empty()
    );
    let mut back = live.clone();
    let refused = api_side.clamp_reload(api_side.releaser_switch_generation(), &mut back);
    assert!(back.dry_run && back.report_only);
    assert!(back.kill_switch && back.testing);
    assert_eq!(
        refused,
        ["dry_run", "report_only", "kill_switch", "testing"]
    );
    // Enforcing a cached live config holds it too, with
    // no reload in between.
    let mut cached = live;
    api_side.enforce(&mut cached);
    assert!(cached.dry_run && cached.report_only && cached.kill_switch);
}

#[test]
fn mode_boundary_seeds_and_pins_the_startup_overrides() {
    // --testing over a config that says no testing: the
    // boundary holds testing from startup.
    let config = Config {
        dry_run: false,
        report_only: false,
        testing: false,
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&config, None, Some(true));
    let mut reloaded = config.clone();
    assert_eq!(boundary.clamp_reload(&mut reloaded), ["testing"]);
    assert!(reloaded.testing);
    // --no-testing over a config that says testing, and
    // --live over a config that says dry-run: the
    // overrides pin their side, so file flips neither
    // refuse nor ratchet.
    let config = Config {
        dry_run: true,
        report_only: false,
        testing: true,
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&config, Some(false), Some(false));
    let mut reloaded = config.clone();
    assert!(boundary.clamp_reload(&mut reloaded).is_empty());
    let mut flipped = Config {
        dry_run: false,
        testing: false,
        ..config
    };
    assert!(boundary.clamp_reload(&mut flipped).is_empty());
    assert!(!flipped.dry_run && !flipped.testing);
}

#[test]
fn mode_boundary_logs_each_refused_set_once() {
    // The tracker is in the boundary, so both holders
    // share it: the same refused set notes once, a
    // changed set notes again, and an empty set re-arms.
    let live = Config {
        dry_run: false,
        report_only: false,
        testing: false,
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&live, None, Some(true));
    // --testing over testing: false is the startup
    // choice, pre-logged: the first reload holding that
    // mismatch does not log a refusal.
    assert!(!boundary.note_refused(&["testing"], true));
    assert!(boundary.note_refused(&["dry_run", "testing"], true));
    assert!(!boundary.note_refused(&["dry_run", "testing"], true));
    // A cached-config enforce between fresh loads
    // refuses nothing and must not re-arm: the same
    // refusal on the next fresh load stays quiet.
    assert!(!boundary.note_refused(&[], false));
    assert!(!boundary.note_refused(&["dry_run", "testing"], true));
    // A fresh load with nothing refused re-arms.
    assert!(!boundary.note_refused(&[], true));
    assert!(boundary.note_refused(&["dry_run", "testing"], true));
}

#[test]
fn valid_model_name_rejects_the_forbidden_characters() {
    // The one character rule: whitespace, `:` and `=` are
    // out; everything else — including the empty name, whose
    // rejection is the caller's decision — passes.
    assert!(valid_model_name("claude-opus-4-5"));
    assert!(valid_model_name("gpt-5.1"));
    assert!(valid_model_name(""));
    for bad in [
        "has space",
        "has\ttab",
        "has:colon",
        "has=equals",
        "a b:c=d",
    ] {
        assert!(!valid_model_name(bad), "{bad:?} must be invalid");
    }
}

#[test]
fn all_three_model_name_checks_reject_the_same_bad_name() {
    // The one character rule, read at all three sites: the
    // same bad name is rejected at the price entry, the
    // observer model, and the agent model alike. A site that
    // re-spelled the rule (or forgot one of the three
    // characters) lets its bad name through here.
    // A `=` in the name cannot reach the price site's model
    // check: the entry splits on the first `=`, so it lands in
    // the price part and fails as a decimal first. The `=`
    // character is covered at the other two sites and by the
    // predicate test.
    for bad in ["has space", "has:colon"] {
        let err =
            load_config_text(&format!("observer:\n  prices:\n    - \"{bad}=1:2\"\n")).unwrap_err();
        assert!(
            err.0.contains("invalid observer price model"),
            "unexpected error: {err}"
        );
    }
    for bad in ["has space", "has:colon", "has=equals"] {
        let err =
            load_config_text(&format!("observer:\n  action_unit_model: \"{bad}\"\n")).unwrap_err();
        assert!(err.0.contains("invalid model"), "unexpected error: {err}");
        let err = load_config_text(&format!("agent:\n  model: \"{bad}\"\n")).unwrap_err();
        assert!(
            err.0.contains("agent model: invalid model"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn unknown_keys_are_rejected_in_every_section() {
    // The one unknown-keys rule, read by the top-level
    // validator and all three section validators: an unknown
    // key fails in each section with that section's label.
    // A validator that re-spelled the rule lets its key
    // through here.
    for (text, label) in [
        ("bogus: 1\n", "unknown config keys: <redacted>"),
        (
            "observer:\n  bogus: 1\n",
            "unknown observer keys: <redacted>",
        ),
        ("planner:\n  bogus: 1\n", "unknown planner keys: <redacted>"),
        ("agent:\n  bogus: 1\n", "unknown agent keys: <redacted>"),
    ] {
        let err = load_config_text(text).unwrap_err();
        assert!(err.0.contains(label), "unexpected error: {err}");
    }
}

#[test]
fn section_int_bounds_are_shared_between_planner_and_agent() {
    // The one section-int rule: both section integers reject
    // 0 with `>= 1` and a non-integer with `expected an
    // integer`, each under its own label. The agent case
    // carries a valid model, price, image and workdir so the
    // validator reaches the max_run_secs check.
    let err = load_config_text("planner:\n  poll_interval_seconds: 0\n").unwrap_err();
    assert!(
        err.0.contains("poll_interval_seconds: must be >= 1, got 0"),
        "unexpected error: {err}"
    );
    let err = load_config_text("planner:\n  poll_interval_seconds: fast\n").unwrap_err();
    assert!(
        err.0.contains("poll_interval_seconds: expected an integer"),
        "unexpected error: {err}"
    );
    let agent_prefix = "observer:\n  prices:\n    - \"test-model=1:2\"\nagent:\n  model: test-model\n  container_image: img\n  workdir_root: /tmp/wd\n  egress_allowlist:\n    - api.example.com\n";
    let err = load_config_text(&format!("{agent_prefix}  max_run_secs: 0\n")).unwrap_err();
    assert!(
        err.0.contains("agent max_run_secs: must be >= 1, got 0"),
        "unexpected error: {err}"
    );
    let err = load_config_text(&format!("{agent_prefix}  max_run_secs: fast\n")).unwrap_err();
    assert!(
        err.0.contains("agent max_run_secs: expected an integer"),
        "unexpected error: {err}"
    );
}

#[test]
fn section_string_type_errors_carry_the_section_prefix() {
    // The one section-string rule: a non-string value fails
    // with the section prefix at the observer and agent
    // sites alike.
    let err = load_config_text("observer:\n  budget_file: 5\n").unwrap_err();
    assert!(
        err.0.contains("observer budget_file: expected a string"),
        "unexpected error: {err}"
    );
    let err = load_config_text("agent:\n  model: 5\n").unwrap_err();
    assert!(
        err.0.contains("agent model: expected a string"),
        "unexpected error: {err}"
    );
}

#[test]
fn empty_config_uses_defaults() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg, Config::default());
}

#[test]
fn full_config() {
    let cfg = load_config_text("packages: [foo]\n");
    // Inline flow lists are NOT in the subset.
    assert!(cfg.is_err());
    let cfg = load_config_text(
        "packages:\n  - foo\n  - bar\nexclusions:\n  - gcc\n  - qemu\nconcurrency: 5\ndaily_sr_cap: 20\nkill_switch: true\nreport_only: false\n",
    )
    .unwrap();
    assert_eq!(cfg.packages, vec!["foo", "bar"]);
    assert_eq!(cfg.exclusions, vec!["gcc", "qemu"]);
    assert_eq!(cfg.concurrency, 5);
    assert_eq!(cfg.daily_sr_cap, Some(20));
    assert!(cfg.kill_switch);
    assert!(!cfg.report_only);
    assert!(!cfg.watch_all_packages);
}

#[test]
fn watch_all_packages_defaults_off_and_parses() {
    assert!(!load_config_text("").unwrap().watch_all_packages);
    assert!(
        load_config_text("watch_all_packages: true\n")
            .unwrap()
            .watch_all_packages
    );
    assert!(
        !load_config_text("watch_all_packages: false\n")
            .unwrap()
            .watch_all_packages
    );
}

#[test]
fn targets_default_is_factory() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.targets, vec![Target::Factory]);
}

#[test]
fn targets_parse() {
    let cfg = load_config_text("targets:\n  - factory\n").unwrap();
    assert_eq!(cfg.targets, vec![Target::Factory]);

    // A Leap target parses beside Factory; the startup
    // gate refuses this pair only because no leap_cves
    // or packages bound the Leap sweep, and a maintained
    // Leap release is implemented.
    let cfg = load_config_text("targets:\n  - factory\n  - leap-16.0\n").unwrap();
    assert_eq!(
        cfg.targets,
        vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string()
            }
        ]
    );
    assert!(cfg.targets[1].is_implemented());
    assert!(cfg.validate_targets(true).is_err());
}

#[test]
fn targets_rejected() {
    assert!(load_config_text("targets: factory\n").is_err());
    assert!(load_config_text("targets:\n").is_err());
    assert!(load_config_text("targets:\n  - sles\n").is_err());
}

#[test]
fn leap_cves_parse_and_normalize() {
    let cfg = load_config_text(
        "targets:\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:cve-2026-12345\n  - foo:CVE-2026-12345\n  - foo:CVE-2026-99999\n",
    )
    .unwrap();
    assert_eq!(
        cfg.leap_cves,
        vec![
            LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: false,
            },
        ]
    );
    assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets);
    // Testing mode is the gate: without it the Leap
    // target refuses.
    let err = cfg.validate_targets(false).unwrap_err();
    assert!(err.contains("testing mode only"), "{err}");
}

#[test]
fn leap_cves_embargoed_marking() {
    let cfg = load_config_text(
        "targets:\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345:embargoed\n  - foo:CVE-2026-99999\n",
    )
    .unwrap();
    assert_eq!(cfg.leap_cves.len(), 2);
    assert!(cfg.leap_cves[0].embargoed);
    assert!(!cfg.leap_cves[1].embargoed);
    // The same CVE with both markings is unjudgeable: it
    // refuses, never defaults to public, and the error names
    // neither the package nor the CVE.
    let err =
        load_config_text("leap_cves:\n  - foo:CVE-2026-12345\n  - foo:CVE-2026-12345:embargoed\n")
            .unwrap_err();
    assert!(!err.0.contains("CVE-2026-12345"), "{err}");
    assert!(!err.0.contains("foo"), "{err}");
    // An unknown suffix (a mistyped marking) refuses the
    // same way, redacted.
    let err = load_config_text("leap_cves:\n  - foo:CVE-2026-12345:embargod\n").unwrap_err();
    assert!(!err.0.contains("CVE-2026-12345"), "{err}");
    assert!(!err.0.contains("foo"), "{err}");
}

#[test]
fn leap_cves_rejected() {
    for text in [
        "leap_cves:\n  - foo\n",
        "leap_cves:\n  - foo:not-a-cve\n",
        "leap_cves:\n  - ---:CVE-2026-12345\n",
        "leap_cves: foo:CVE-2026-12345\n",
    ] {
        assert!(load_config_text(text).is_err(), "{text}");
    }
}

#[test]
fn validate_targets_bounds() {
    // Factory with listed CVEs: the list would never read.
    let cfg = load_config_text("packages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n").unwrap();
    assert!(cfg.validate_targets(true).is_err());
    // Leap with no listed CVE, an explicit list missing
    // the listed package, and an end-of-life release
    // (15.6, alone, beside a git-maintained release, or
    // with an explicit list) each refuse.
    for text in [
        "targets:\n  - leap-16.0\npackages:\n  - foo\n",
        "targets:\n  - leap-15.6\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-15.6\n  - leap-16.0\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-16.0\npackages:\n  - bar\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-15.6\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-15.5\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        // An excluded leap_cves package would never queue.
        "targets:\n  - leap-16.0\npackages:\n  - foo\nexclusions:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        assert!(cfg.validate_targets(true).is_err(), "{text}");
    }
    // Plain Factory validates with no testing.
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.validate_targets(false).unwrap(), vec![Target::Factory]);
    // No explicit list on git-maintained Leap releases:
    // the maintained set bounds the Leap sweep, so the
    // startup gate accepts it in testing mode — Leap
    // alone, beside Factory, and two Leap 16.x releases.
    for text in [
        "targets:\n  - leap-16.0\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - factory\n  - leap-16.1\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-16.0\n  - leap-16.1\nleap_cves:\n  - foo:CVE-2026-12345\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets, "{text}");
        assert!(cfg.validate_targets(false).is_err(), "{text}");
    }
    // An excluded listed package refuses on the
    // maintained bound too: it would never queue.
    let cfg = load_config_text(
        "targets:\n  - leap-16.0\nexclusions:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
    )
    .unwrap();
    assert!(cfg.validate_targets(true).is_err());
}

#[test]
fn validate_targets_allows_several_targets_in_testing() {
    // Factory beside Leap, and two Leap releases, run
    // together in testing mode with the bounded scope.
    for text in [
        "targets:\n  - factory\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
        "targets:\n  - leap-16.0\n  - leap-16.1\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        assert_eq!(cfg.validate_targets(true).unwrap(), cfg.targets, "{text}");
        // Any Leap target keeps the whole run in testing.
        assert!(cfg.validate_targets(false).is_err(), "{text}");
    }
    // A duplicated target sweeps the same work twice.
    let cfg = load_config_text("targets:\n  - factory\n  - factory\n").unwrap();
    let err = cfg.validate_targets(true).unwrap_err();
    assert!(err.contains("listed twice"), "{err}");
    let cfg = load_config_text(
        "targets:\n  - leap-16.0\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
    )
    .unwrap();
    assert!(cfg.validate_targets(true).is_err());
}

#[test]
fn unknown_key_rejected() {
    assert!(load_config_text("bogus_key: 1\n").is_err());
}

#[test]
fn packages_must_be_a_list() {
    assert!(load_config_text("packages: foo\n").is_err());
}

#[test]
fn packages_dot_segment_rejected() {
    // A dot segment would reach the collectors verbatim and
    // request a different resource than the one named.
    assert!(load_config_text("packages:\n  - .\n").is_err());
    assert!(load_config_text("packages:\n  - ..\n").is_err());
    // A qualified repository entry loads: the review queue
    // matches it against full repositories.
    let cfg = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
    assert_eq!(cfg.packages, vec!["devel:foo/foo"]);
    // Malformed qualified forms are rejected, not passed through.
    assert!(load_config_text("packages:\n  - /foo\n").is_err());
    assert!(load_config_text("packages:\n  - foo/\n").is_err());
    // A nested path loads: it names a repository in a nested
    // group, like the two-segment form.
    let cfg = load_config_text("packages:\n  - a/b/c\n").unwrap();
    assert_eq!(cfg.packages, vec!["a/b/c"]);
    // A project-shaped bare entry is neither a bare package
    // name nor a qualified repository: it matches nothing
    // watched() or watched_repository() reads, so it fails
    // the load instead of silently watching nothing. Quoted,
    // so the entry reaches the packages judge itself.
    let err = load_config_text("packages:\n  - \"devel:foo\"\n").unwrap_err();
    assert!(err.to_string().contains("packages"), "{err}");
    // A punctuation-only bare entry names no package either.
    assert!(load_config_text("packages:\n  - ---\n").is_err());
    assert!(load_config_text("packages:\n  - ...\n").is_err());
    // The qualified leaf is a package/repository name, never
    // a project-shaped one: a colon-bearing project segment
    // loads, a colon-bearing leaf (or a punctuation-only
    // segment anywhere) names nothing the watch reads.
    assert!(load_config_text("packages:\n  - devel:foo/devel:bar\n").is_err());
    assert!(load_config_text("packages:\n  - group/sub/devel:bar\n").is_err());
    assert!(load_config_text("packages:\n  - devel:foo/---\n").is_err());
    assert!(load_config_text("packages:\n  - ---/foo\n").is_err());
    assert!(load_config_text("packages:\n  - group/---/foo\n").is_err());
    assert!(load_config_text("packages:\n  - devel:foo:bar/foo\n").is_ok());
    assert!(load_config_text("packages:\n  - group/subgroup/project\n").is_ok());
}

#[test]
fn concurrency_must_be_positive_int() {
    assert!(load_config_text("concurrency: 0\n").is_err());
    assert!(load_config_text("concurrency: -1\n").is_err());
    assert!(load_config_text("concurrency: three\n").is_err());
    assert!(load_config_text("concurrency: true\n").is_err());
    // A leading `+` fails the config-integer check (Rust's parser would
    // accept it; the subset rejects it).
    assert!(load_config_text("concurrency: +3\n").is_err());
}

#[test]
fn testing_key_defaults_off_and_loads() {
    let cfg = load_config_text("").unwrap();
    assert!(!cfg.testing);
    let cfg = load_config_text("testing: true\n").unwrap();
    assert!(cfg.testing);
    let cfg = load_config_text("testing: false\n").unwrap();
    assert!(!cfg.testing);
}

#[test]
fn testing_graduate_after_defaults_unset_and_loads() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.testing_graduate_after, None);
    let cfg = load_config_text("testing_graduate_after: 3\n").unwrap();
    assert_eq!(cfg.testing_graduate_after, Some(3));
    // 0 counts as unset, like the observer caps.
    let cfg = load_config_text("testing_graduate_after: 0\n").unwrap();
    assert_eq!(cfg.testing_graduate_after, None);
    assert!(load_config_text("testing_graduate_after: -1\n").is_err());
    assert!(load_config_text("testing_graduate_after: three\n").is_err());
    // Above u32::MAX refuses the load instead of wrapping
    // through the `as u32` cast (cf. review_action_caps).
    let cfg = load_config_text("testing_graduate_after: 4294967295\n").unwrap();
    assert_eq!(cfg.testing_graduate_after, Some(u32::MAX));
    assert!(load_config_text("testing_graduate_after: 4294967296\n").is_err());
}

#[test]
fn daily_sr_cap_must_be_non_negative_int() {
    assert!(load_config_text("daily_sr_cap: -1\n").is_err());
    let cfg = load_config_text("daily_sr_cap: 0\n").unwrap();
    assert_eq!(cfg.daily_sr_cap, None);
}

#[test]
fn daily_sr_cap_zero_is_unlimited() {
    // 0 means unlimited (None), like the observer caps; absent
    // means the default 10; a positive value is the cap.
    assert_eq!(
        load_config_text("daily_sr_cap: 0\n").unwrap().daily_sr_cap,
        None
    );
    assert_eq!(load_config_text("").unwrap().daily_sr_cap, Some(10));
    assert_eq!(
        load_config_text("daily_sr_cap: 20\n").unwrap().daily_sr_cap,
        Some(20)
    );
}

#[test]
fn batch_min_size_defaults_to_eight_and_validates() {
    assert_eq!(load_config_text("").unwrap().batch_min_size, 8);
    assert_eq!(Config::default().batch_min_size, 8);
    assert_eq!(
        load_config_text("batch_min_size: 8\n")
            .unwrap()
            .batch_min_size,
        8
    );
    assert_eq!(
        load_config_text("batch_min_size: 0\n")
            .unwrap()
            .batch_min_size,
        0
    );
    assert!(load_config_text("batch_min_size: 1\n").is_err());
    assert!(load_config_text("batch_min_size: -1\n").is_err());
    assert!(load_config_text("batch_min_size: many\n").is_err());
}

#[test]
fn review_action_caps_zero_is_unlimited() {
    // An explicit 0 means unlimited for that cap; the caps
    // left absent keep their defaults.
    let cfg = load_config_text("max_review_actions_per_run: 0\nmax_comment_actions_per_day: 0\n")
        .unwrap();
    assert_eq!(cfg.max_review_actions_per_run, None);
    assert_eq!(cfg.max_comment_actions_per_day, None);
    assert_eq!(
        cfg.max_review_actions_per_day,
        Some(DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY)
    );
}

#[test]
fn review_action_caps_default_to_current_constants() {
    // The totals, per-kind caps and canary size default to
    // the constants the budget used before config carried
    // them.
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.max_review_actions_per_run, Some(25));
    assert_eq!(cfg.max_review_actions_per_day, Some(100));
    assert_eq!(cfg.max_comment_actions_per_run, Some(15));
    assert_eq!(cfg.max_comment_actions_per_day, Some(60));
    assert_eq!(cfg.max_request_changes_actions_per_run, Some(10));
    assert_eq!(cfg.max_request_changes_actions_per_day, Some(40));
    assert_eq!(cfg.max_follow_up_actions_per_run, Some(5));
    assert_eq!(cfg.max_follow_up_actions_per_day, Some(20));
    assert_eq!(cfg.max_accept_actions_per_run, Some(15));
    assert_eq!(cfg.max_accept_actions_per_day, Some(60));
    assert_eq!(cfg.review_canary_size, 3);
}

#[test]
fn review_action_caps_parse() {
    let cfg = load_config_text(
        "max_review_actions_per_run: 1\nmax_review_actions_per_day: 2\nmax_comment_actions_per_run: 3\nmax_comment_actions_per_day: 4\nmax_request_changes_actions_per_run: 5\nmax_request_changes_actions_per_day: 6\nmax_follow_up_actions_per_run: 7\nmax_follow_up_actions_per_day: 8\nmax_accept_actions_per_run: 9\nmax_accept_actions_per_day: 10\nreview_canary_size: 11\n",
    )
    .unwrap();
    assert_eq!(cfg.max_review_actions_per_run, Some(1));
    assert_eq!(cfg.max_review_actions_per_day, Some(2));
    assert_eq!(cfg.max_comment_actions_per_run, Some(3));
    assert_eq!(cfg.max_comment_actions_per_day, Some(4));
    assert_eq!(cfg.max_request_changes_actions_per_run, Some(5));
    assert_eq!(cfg.max_request_changes_actions_per_day, Some(6));
    assert_eq!(cfg.max_follow_up_actions_per_run, Some(7));
    assert_eq!(cfg.max_follow_up_actions_per_day, Some(8));
    assert_eq!(cfg.max_accept_actions_per_run, Some(9));
    assert_eq!(cfg.max_accept_actions_per_day, Some(10));
    assert_eq!(cfg.review_canary_size, 11);
}

#[test]
fn review_action_caps_must_be_non_negative_int() {
    // Mirror `daily_sr_cap_must_be_non_negative_int`: a
    // negative value refuses the run, zero loads.
    for key in [
        "max_review_actions_per_run",
        "max_review_actions_per_day",
        "max_comment_actions_per_run",
        "max_comment_actions_per_day",
        "max_request_changes_actions_per_run",
        "max_request_changes_actions_per_day",
        "max_follow_up_actions_per_run",
        "max_follow_up_actions_per_day",
        "review_canary_size",
    ] {
        assert!(
            load_config_text(&format!("{key}: -1\n")).is_err(),
            "{key} must reject -1"
        );
        assert!(
            load_config_text(&format!("{key}: 0\n")).is_ok(),
            "{key} must accept 0"
        );
    }
}

#[test]
fn review_action_caps_overflow_rejected() {
    // Above u32::MAX refuses the load instead of wrapping
    // through the `as u32` cast; u32::MAX itself loads.
    for key in [
        "max_review_actions_per_run",
        "max_review_actions_per_day",
        "max_comment_actions_per_run",
        "max_comment_actions_per_day",
        "max_request_changes_actions_per_run",
        "max_request_changes_actions_per_day",
        "max_follow_up_actions_per_run",
        "max_follow_up_actions_per_day",
        "review_canary_size",
    ] {
        assert!(
            load_config_text(&format!("{key}: 4294967296\n")).is_err(),
            "{key} must reject 4294967296"
        );
    }
    let cfg = load_config_text("max_review_actions_per_run: 4294967295\n").unwrap();
    assert_eq!(cfg.max_review_actions_per_run, Some(u32::MAX));
}

#[test]
fn config_int_upper_bounds_rejected() {
    // The upper bound is load-bearing: callers cast the result
    // to u32, so a value above it would wrap silently (`as`
    // truncates) instead of failing the load. The lower bounds
    // are pinned by `concurrency_must_be_positive_int` and
    // `daily_sr_cap_must_be_non_negative_int` above.
    assert!(load_config_text("concurrency: 4294967296\n").is_err());
    assert!(load_config_text("daily_sr_cap: 4294967296\n").is_err());
    assert!(load_config_text("cleanup_interval_hours: 4294967296\n").is_err());
    assert!(load_config_text("cleanup_usage_items_threshold: 4294967296\n").is_err());
    // At the bound is fine.
    let cfg = load_config_text("concurrency: 4294967295\n").unwrap();
    assert_eq!(cfg.concurrency, u32::MAX);
}

#[test]
fn handoff_max_respawns_defaults_to_one_respawn() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.handoff_max_respawns, 1);
    let cfg = load_config_text("handoff_max_respawns: 0\n").unwrap();
    assert_eq!(cfg.handoff_max_respawns, 0);
    let cfg = load_config_text("handoff_max_respawns: 3\n").unwrap();
    assert_eq!(cfg.handoff_max_respawns, 3);
    assert!(load_config_text("handoff_max_respawns: -1\n").is_err());
    assert!(load_config_text("handoff_max_respawns: 4294967296\n").is_err());
}

#[test]
fn llm_outage_packages_defaults_to_three_packages() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.llm_outage_packages, 3);
    let cfg = load_config_text("llm_outage_packages: 1\n").unwrap();
    assert_eq!(cfg.llm_outage_packages, 1);
    let cfg = load_config_text("llm_outage_packages: 5\n").unwrap();
    assert_eq!(cfg.llm_outage_packages, 5);
    assert!(load_config_text("llm_outage_packages: 0\n").is_err());
    assert!(load_config_text("llm_outage_packages: 4294967296\n").is_err());
}

#[test]
fn kill_switch_must_be_bool() {
    assert!(load_config_text("kill_switch: yes\n").is_err());
}

#[test]
fn ui_bind_and_port_default_to_loopback() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.ui_bind, "127.0.0.1");
    assert_eq!(cfg.ui_port, 8080);
    let cfg = Config::default();
    assert_eq!(cfg.ui_bind, "127.0.0.1");
    assert_eq!(cfg.ui_port, 8080);
}

#[test]
fn ui_bind_and_port_parse() {
    let cfg = load_config_text("ui_bind: 0.0.0.0\nui_port: 9000\n").unwrap();
    assert_eq!(cfg.ui_bind, "0.0.0.0");
    assert_eq!(cfg.ui_port, 9000);
    let cfg = load_config_text("ui_bind: ::1\n").unwrap();
    assert_eq!(cfg.ui_bind, "::1");
}

#[test]
fn legacy_ui_keys_are_deprecated_and_ignored() {
    let cfg = load_config_text("").unwrap();
    assert!(cfg.deprecated_ui_keys.is_empty());
    assert_eq!(cfg.legacy_ui_warning(), None);

    // The exact upgrade shape from the split review: the
    // legacy dashboard port equals the daemon API default. The
    // legacy key is accepted for migration, but it does not
    // describe a second daemon listener.
    let cfg = load_config_text("ui_port: 8081\n").unwrap();
    assert_eq!(cfg.ui_port, 8081);
    assert_eq!(cfg.api_bind, "127.0.0.1");
    assert_eq!(cfg.api_port, 8081);
    assert_eq!(cfg.deprecated_ui_keys, ["ui_port"]);
    let warning = cfg.legacy_ui_warning().unwrap();
    assert!(warning.contains("ui_port: 8081"), "{warning}");
    assert!(warning.contains("deprecated and ignored"), "{warning}");
    assert!(warning.contains("freshcrab-ui"), "{warning}");
    assert!(warning.contains("--bind/--port"), "{warning}");

    // The live shape: an off-loopback dashboard bind from
    // before the split keeps loading and warns once.
    let cfg = load_config_text("ui_bind: 0.0.0.0\n").unwrap();
    assert_eq!(cfg.deprecated_ui_keys, ["ui_bind"]);
    assert!(cfg.legacy_ui_warning().is_some());

    // Presence matters, not whether the values differ from
    // the defaults: an explicit legacy pair still warns.
    let cfg = load_config_text("ui_bind: 127.0.0.1\nui_port: 8080\n").unwrap();
    assert_eq!(cfg.deprecated_ui_keys, ["ui_bind", "ui_port"]);
    let warning = cfg.legacy_ui_warning().unwrap();
    assert!(warning.contains("ui_bind: 127.0.0.1"), "{warning}");
    assert!(warning.contains("ui_port: 8080"), "{warning}");
}

#[test]
fn ui_base_url_defaults_to_no_ui_line() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.ui_base_url, None);
    let cfg = Config::default();
    assert_eq!(cfg.ui_base_url, None);
}

#[test]
fn ui_base_url_parses_and_strips_trailing_slash() {
    let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example\n").unwrap();
    assert_eq!(
        cfg.ui_base_url.as_deref(),
        Some("https://freshcrab.lab.example")
    );
    let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example/\n").unwrap();
    assert_eq!(
        cfg.ui_base_url.as_deref(),
        Some("https://freshcrab.lab.example")
    );
    // A repeated trailing slash strips too:
    // one strip_suffix left "https://host/", which rendered
    // the link with a double slash.
    let cfg = load_config_text("ui_base_url: https://freshcrab.lab.example//\n").unwrap();
    assert_eq!(
        cfg.ui_base_url.as_deref(),
        Some("https://freshcrab.lab.example")
    );
    let cfg = load_config_text("ui_base_url: http://host:8080\n").unwrap();
    assert_eq!(cfg.ui_base_url.as_deref(), Some("http://host:8080"));
    // The scheme check is case-insensitive: an
    // uppercase scheme is a usable base, stored as written.
    let cfg = load_config_text("ui_base_url: HTTPS://freshcrab.lab.example\n").unwrap();
    assert_eq!(
        cfg.ui_base_url.as_deref(),
        Some("HTTPS://freshcrab.lab.example")
    );
    // Empty is unset, like an absent key.
    let cfg = load_config_text("ui_base_url: ''\n").unwrap();
    assert_eq!(cfg.ui_base_url, None);
}

#[test]
fn ui_base_url_rejects_non_http_and_embedded_junk() {
    assert!(load_config_text("ui_base_url: ftp://host.example\n").is_err());
    assert!(load_config_text("ui_base_url: host.example\n").is_err());
    assert!(load_config_text("ui_base_url: https://\n").is_err());
    // An empty authority is no host at all:
    // `https:///evil` would link a path, not a host.
    assert!(load_config_text("ui_base_url: https:///evil\n").is_err());
    assert!(load_config_text("ui_base_url: http:///evil\n").is_err());
    assert!(load_config_text("ui_base_url: HTTPS://\n").is_err());
    assert!(load_config_text("ui_base_url: 'https://host.example/a b'\n").is_err());
    assert!(load_config_text("ui_base_url: 'https://host.example/?x=1'\n").is_err());
    assert!(load_config_text("ui_base_url: 'https://host.example/#frag'\n").is_err());
    // Userinfo and quote/angle characters are rejected to match
    // `is_http_base`: a `user@` authority
    // names a host it only pretends to, and `"<`>` would break
    // (or inject lines into) the link line.
    assert!(load_config_text("ui_base_url: https://user@host.example\n").is_err());
    assert!(load_config_text("ui_base_url: https://user:pass@host.example\n").is_err());
    // A password-only userinfo has an empty username: only
    // the raw at-sign check rejects it.
    assert!(load_config_text("ui_base_url: https://:pass@host.example\n").is_err());
    // The validation error never echoes the credential.
    let err = load_config_text("ui_base_url: SECRETmarker1234567890\n").unwrap_err();
    assert!(
        !err.to_string().contains("SECRETmarker1234567890"),
        "got: {err}"
    );
    let err = load_config_text("ui_base_url: https://user:SECRET@host.example\n")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SECRET"), "{err}");
    let err = load_config_text("jira_base_url: https://user:SECRET@host.example\n")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SECRET"), "{err}");
    let err = load_config_text("forges:\n  - github:http://user:SECRET@host.example\n")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SECRET"), "{err}");
    // Malformed lines never echo the whole line or item:
    // the syntax pre-pass redacts like the validators.
    // Every validator that echoes a value is in the matrix:
    // a credential-shaped spelling in any field errors
    // without the credential reaching the message.
    for text in [
        "ui_base_url:https://user:SECRET@host.example\n",
        "SECRETTOKEN\n",
        "packages:\n  - user:SECRET@host.example\n",
        "bad key SECRET: value\n",
        "package_overrides:\n  vim: SECRET\n",
        "home_project: https://user:SECRET@host.example\n",
        // Unknown keys, every section and nesting level.
        // A token-shaped key without URL punctuation (plain
        // alphanumeric/underscore) must not echo either.
        "SECRET_token_1234567890abcdef: 1\n",
        "observer:\n  SECRET_token_1234567890abcdef: 1\n",
        "planner:\n  SECRET_token_1234567890abcdef: 1\n",
        "agent:\n  SECRET_token_1234567890abcdef: 1\n",
        "package_overrides:\n  foo:\n    SECRET_token_1234567890abcdef: 1\n",
        "package_overrides:\n  foo:\n    track:\n      SECRET_token_1234567890abcdef: 1\n",
        "user@SECRET.example: 1\n",
        "observer:\n  user@SECRET.example: 1\n",
        "planner:\n  user@SECRET.example: 1\n",
        "agent:\n  user@SECRET.example: 1\n",
        "package_overrides:\n  foo:\n    user@SECRET.example: 1\n",
        "package_overrides:\n  foo:\n    track:\n      user@SECRET.example: 1\n",
        // Duplicate keys, pre-pass.
        "user@SECRET.example: 1\nuser@SECRET.example: 2\n",
        "package_overrides:\n  user@SECRET.example:\n    pin: 1\n  user@SECRET.example:\n    pin: 2\n",
        // Targets.
        "targets:\n  - 'https://user:SECRET@host.example'\n",
        // jira_search: every rejection branch.
        "jira_search: 'x\\SECRET'\n",
        "jira_search: 'SECRET)'\n",
        "jira_search: '(SECRET'\n",
        "jira_search: \"'SECRET\"\n",
        // Assignees.
        "bugzilla_assignees:\n  - 'user:SECRET@host@evil.example'\n",
        "jira_assignees:\n  - 'user@SECRET.example'\n",
        "redmine_assignees:\n  - 'user:SECRET@host.example'\n",
        // Observer price and model.
        "observer:\n  prices:\n    - 'https://user:SECRET@host.example'\n",
        "observer:\n  prices:\n    - 'user:SECRET=1:2'\n",
        "observer:\n  prices:\n    - 'model=SECRET'\n",
        "observer:\n  prices:\n    - 'user@SECRET.example=1:2'\n    - 'user@SECRET.example=1:2'\n",
        "observer:\n  action_unit_model: 'user:SECRET'\n",
        "observer:\n  action_unit_model: 'user@SECRET.example'\n  action_unit_estimate_input_tokens: 1\n",
        // Agent backend, agent, model, grader_prefix.
        "agent:\n  backend: 'https://user:SECRET@host.example'\n",
        "agent:\n  agent: 'a SECRET'\n",
        "agent:\n  model: 'user:SECRET'\n",
        "agent:\n  model: 'user@SECRET.example'\n",
        "agent:\n  backend: external\n  grader_prefix: 'user:SECRET'\n",
        // tag_regex pattern and the regex error behind it.
        "package_overrides:\n  foo:\n    track:\n      tag_regex: '(SECRET'\n",
        "package_overrides:\n  foo:\n    track:\n      tag_regex: 'token:SECRET('\n",
        // A YAML parse failure past the pre-pass.
        "packages:\n  - \"SECRET\n",
    ] {
        let err = load_config_text(text).unwrap_err().to_string();
        assert!(!err.contains("SECRET"), "{text:?} -> {err}");
    }
    // The priority handle is operator text too.
    let err = set_priority_override(
        std::path::Path::new("unused"),
        "a SECRET",
        Priority::Security,
    )
    .unwrap_err()
    .to_string();
    assert!(!err.contains("SECRET"), "{err}");
    // An empty userinfo is normalized away by the parser:
    // `https://@host` keeps the `@` in the stored spelling.
    assert!(load_config_text("ui_base_url: https://@host.example\n").is_err());
    // A backslash before `@` in the raw authority is a path
    // separator to the parser, not part of the host.
    assert!(load_config_text("ui_base_url: https://host.example\\@evil.example\n").is_err());
    // A backslash anywhere is rejected, not only before `@`:
    // in the path, and trailing after the host.
    assert!(load_config_text("ui_base_url: https://host.example/a\\b\n").is_err());
    assert!(load_config_text("ui_base_url: https://host.example\\\n").is_err());
    assert!(load_config_text("ui_base_url: https://host.example/<x>\n").is_err());
    assert!(load_config_text("ui_base_url: 'https://host.example/\"q\"'\n").is_err());
    // A non-numeric port is not a host: the `url` crate
    // rejects it; a hand split would accept it.
    assert!(load_config_text("ui_base_url: https://host.example:abc\n").is_err());
    // An empty host with a port: the raw authority is
    // non-empty, so only the parse rejects it.
    assert!(load_config_text("ui_base_url: https://:8080\n").is_err());
    // A `://` in the path is not a scheme delimiter: the
    // retained raw prefix check rejects it before the
    // authority split ever runs.
    assert!(load_config_text("ui_base_url: https:example.org/path://other\n").is_err());
}

#[test]
fn ui_base_url_accepts_at_in_path() {
    // The `@` check is scoped to the authority only: a path
    // segment may carry `@`. A future
    // over-broadening to `base.contains('@')` must fail here.
    let cfg = load_config_text("ui_base_url: https://host.example/@user\n").unwrap();
    assert_eq!(
        cfg.ui_base_url.as_deref(),
        Some("https://host.example/@user")
    );
}

#[test]
fn api_bind_and_port_default_and_parse() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.api_bind, "127.0.0.1");
    assert_eq!(cfg.api_port, 8081);
    let cfg = load_config_text("api_bind: 0.0.0.0\napi_port: 9001\n").unwrap();
    assert_eq!(cfg.api_bind, "0.0.0.0");
    assert_eq!(cfg.api_port, 9001);
    // api_port: 0 disables the API listener (headless).
    let cfg = load_config_text("api_port: 0\n").unwrap();
    assert_eq!(cfg.api_port, 0);
    assert!(load_config_text("api_bind: localhost\n").is_err());
    assert!(load_config_text("api_port: 65536\n").is_err());
}

#[test]
fn ui_bind_rejects_hostnames_and_port_bounds() {
    assert!(load_config_text("ui_bind: localhost\n").is_err());
    assert!(load_config_text("ui_bind: 999.1.1.1\n").is_err());
    assert!(load_config_text("ui_port: 0\n").is_err());
    assert!(load_config_text("ui_port: 65536\n").is_err());
    assert!(load_config_text("ui_port: notaport\n").is_err());
}

#[test]
fn review_stages_default_off() {
    let cfg = load_config_text("").unwrap();
    assert!(!cfg.review_comment_stage);
    assert!(!cfg.review_request_changes_stage);
    assert!(!cfg.review_accept_stage);
    assert!(!cfg.review_follow_up_stage);
    let cfg = load_config_text(
        "review_comment_stage: true\nreview_request_changes_stage: true\nreview_accept_stage: true\nreview_follow_up_stage: true\n",
    )
    .unwrap();
    assert!(cfg.review_comment_stage);
    assert!(cfg.review_request_changes_stage);
    assert!(cfg.review_accept_stage);
    assert!(cfg.review_follow_up_stage);
    assert!(load_config_text("review_comment_stage: yes\n").is_err());
}

#[test]
fn incoming_poll_defaults_on_and_github_queue_scope_validates() {
    // Escalate-only is safe on: the poll defaults on and
    // only an explicit false turns it off.
    let cfg = load_config_text("").unwrap();
    assert!(cfg.incoming_poll);
    assert!(cfg.github_queue_orgs.is_empty());
    assert!(cfg.github_queue_repos.is_empty());
    let cfg = load_config_text(
        "incoming_poll: false\ngithub_queue_orgs:\n  - geckonia\ngithub_queue_repos:\n  - owner/spec-cleaner\n",
    )
    .unwrap();
    assert!(!cfg.incoming_poll);
    assert_eq!(cfg.github_queue_orgs, ["geckonia"]);
    assert_eq!(cfg.github_queue_repos, ["owner/spec-cleaner"]);
    // A qualified entry in the org list and a bare entry
    // in the repo list each name the wrong scope: both
    // fail at load instead of polling nothing.
    assert!(load_config_text("github_queue_orgs:\n  - geckonia/freshcrab\n").is_err());
    assert!(load_config_text("github_queue_repos:\n  - spec-cleaner\n").is_err());
    // An explicit null is not an empty list: it errors like
    // every other list key instead of silently watching no
    // queue.
    for text in [
        "github_queue_orgs: null\n",
        "github_queue_orgs: ~\n",
        "github_queue_repos: null\n",
        "github_queue_repos: ~\n",
        "leap_cves: null\n",
        "build_cycle_allowlist: null\n",
    ] {
        let err = load_config_text(text).unwrap_err();
        assert!(err.0.contains("explicit null"), "{text}: {err}");
    }
}

#[test]
fn watch_scope_warning_names_exclusion_when_qualified_entries_all_excluded() {
    // The entry is qualified; the exclusion is the cause.
    // The warning must not claim a bare-only list or advise
    // qualifying an already-qualified entry.
    let cfg = load_config_text("packages:\n  - devel:foo/foo\nexclusions:\n  - foo\n").unwrap();
    let warning = cfg.watch_scope_warning().expect("all-excluded list warns");
    assert!(warning.contains("watches nothing"), "{warning}");
    assert!(warning.contains("excluded"), "{warning}");
    assert!(warning.contains("devel:foo/foo"), "{warning}");
    assert!(!warning.contains("only bare"), "{warning}");
}

#[test]
fn github_queue_scope_is_per_host() {
    // Queue owners/repos scope per host like github_repos:
    // the base lists serve the default host only, a second
    // host reads only its suffixed keys, and nothing leaks
    // across hosts.
    let cfg = load_config_text(
        "forges:\n  - github\n  - github:ghe.example.com\ngithub_queue_orgs:\n  - geckonia\ngithub_queue_repos:\n  - owner/spec-cleaner\ngithub_queue_orgs_GHE_EXAMPLE_COM:\n  - ghe-org\ngithub_queue_repos_GHE_EXAMPLE_COM:\n  - ghe-org/widgets\n",
    )
    .unwrap();
    assert_eq!(cfg.github_queue_orgs_for_host("github.com"), ["geckonia"]);
    assert_eq!(
        cfg.github_queue_repos_for_host("https://GitHub.COM/"),
        ["owner/spec-cleaner"]
    );
    assert_eq!(
        cfg.github_queue_orgs_for_host("ghe.example.com"),
        ["ghe-org"]
    );
    assert_eq!(
        cfg.github_queue_repos_for_host("ghe.example.com"),
        ["ghe-org/widgets"]
    );
    // No suffixed key: the second host searches no
    // configured queue, even with base lists set.
    let cfg = load_config_text(
        "forges:\n  - github\n  - github:ghe.example.com\ngithub_queue_orgs:\n  - geckonia\n",
    )
    .unwrap();
    assert!(cfg.github_queue_orgs_for_host("ghe.example.com").is_empty());
    // A suffixed key for an unconfigured host, for the
    // default host, or with a bad entry fails at load; an
    // explicit null errors like the base keys.
    for text in [
        "forges:\n  - github\ngithub_queue_orgs_GHE_EXAMPLE_COM:\n  - ghe-org\n",
        "forges:\n  - github\ngithub_queue_orgs_GITHUB_COM:\n  - geckonia\n",
        "forges:\n  - github:ghe.example.com\ngithub_queue_orgs_GHE_EXAMPLE_COM:\n  - ghe-org/widgets\n",
        "forges:\n  - github:ghe.example.com\ngithub_queue_repos_GHE_EXAMPLE_COM:\n  - widgets\n",
        "forges:\n  - github:ghe.example.com\ngithub_queue_orgs_GHE_EXAMPLE_COM: null\n",
        "forges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM: null\n",
    ] {
        assert!(load_config_text(text).is_err(), "{text}");
    }
}

#[test]
fn watch_scope_warning_names_bare_only_watch_list() {
    // Bare names are update scope and admit no repository:
    // the warning says the review queue watches nothing.
    let cfg = load_config_text("packages:\n  - foo\n  - bar\n").unwrap();
    let warning = cfg.watch_scope_warning().expect("bare-only list warns");
    assert!(warning.contains("watches nothing"), "{warning}");
    assert!(warning.contains("foo"), "{warning}");
    // A qualified entry and the broad default each watch
    // something: no warning.
    let cfg = load_config_text("packages:\n  - foo\n  - devel:foo/foo\n").unwrap();
    assert_eq!(cfg.watch_scope_warning(), None);
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.watch_scope_warning(), None);
    // watch_all_packages broadens the update poll only
    // for an empty list: beside a bare-only list the
    // review queue still watches nothing and warns.
    let cfg = load_config_text("packages:\n  - foo\nwatch_all_packages: true\n").unwrap();
    assert!(cfg.watch_scope_warning().is_some());
    let cfg = load_config_text("watch_all_packages: true\n").unwrap();
    assert_eq!(cfg.watch_scope_warning(), None);
    // A configured GitHub repo/org watches beside the bare
    // package list: the warning must not claim the review
    // queue watches nothing.
    for text in [
        "packages:\n  - foo\nforges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n",
        "packages:\n  - foo\nforges:\n  - github\ngithub_queue_orgs:\n  - geckonia\n",
        "packages:\n  - foo\nforges:\n  - github\ngithub_queue_repos:\n  - geckonia/freshcrab\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(!warning.contains("watches nothing"), "{text}: {warning}");
        assert!(warning.contains("GitHub"), "{text}: {warning}");
    }
    // The GitHub watch is per configured host: a list for a
    // host no `forges:` entry builds polls nothing, so it
    // never scopes the warning. Only the enterprise host
    // configured, with only the default host's base lists
    // set, still watches nothing; the enterprise host's own
    // suffixed lists watch, and a default-host entry beside
    // it makes the base lists watch again.
    for text in [
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_repos:\n  - org/repo\n",
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_queue_orgs:\n  - org\n",
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_queue_repos:\n  - org/repo\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(warning.contains("watches nothing"), "{text}: {warning}");
        assert!(!warning.contains("GitHub"), "{text}: {warning}");
    }
    for text in [
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM:\n  - org/repo\n",
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_queue_orgs_GHE_EXAMPLE_COM:\n  - org\n",
        "packages:\n  - foo\nforges:\n  - github:ghe.example.com\ngithub_queue_repos_GHE_EXAMPLE_COM:\n  - org/repo\n",
        "packages:\n  - foo\nforges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - org/repo\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(!warning.contains("watches nothing"), "{text}: {warning}");
        assert!(warning.contains("GitHub"), "{text}: {warning}");
    }
    // A configured Bugzilla/Jira/Redmine watch beside the
    // bare list likewise means the queue does not watch
    // nothing: the warning scopes itself to repositories
    // and names the tracker watch that still applies.
    for (text, name) in [
        (
            "packages:\n  - foo\nforges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n",
            "Bugzilla",
        ),
        (
            "packages:\n  - foo\nforges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n",
            "Jira",
        ),
        (
            "packages:\n  - foo\nforges:\n  - redmine\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n",
            "Redmine",
        ),
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(!warning.contains("watches nothing"), "{text}: {warning}");
        assert!(warning.contains(name), "{text}: {warning}");
        // The warning reads selection fields only, never
        // credentials or source health, so it names a
        // configured selection instead of claiming the
        // tracker actively watches.
        assert!(warning.contains("selection"), "{text}: {warning}");
        assert!(!warning.contains("still watches"), "{text}: {warning}");
    }
    // A partial tracker selection polls nothing, so it
    // never scopes the warning: each tracker needs its
    // full selection before it counts as a watch.
    for text in [
        "packages:\n  - foo\nforges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\n",
        "packages:\n  - foo\nforges:\n  - jira\njira_projects:\n  - FACTORY\n",
        "packages:\n  - foo\nforges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\n",
        "packages:\n  - foo\nforges:\n  - redmine\nredmine_assignees:\n  - '7'\n",
        "packages:\n  - foo\nforges:\n  - redmine\nredmine_base_url: https://progress.example.org\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(warning.contains("watches nothing"), "{text}: {warning}");
    }
    // A retained selection with no `forges:` entry builds
    // no source and polls nothing, so it never scopes the
    // warning either, however complete the selection is.
    for text in [
        "packages:\n  - foo\ngithub_repos:\n  - geckonia/freshcrab\n",
        "packages:\n  - foo\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n",
        "packages:\n  - foo\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n",
        "packages:\n  - foo\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let warning = cfg.watch_scope_warning().expect("bare list still warns");
        assert!(warning.contains("watches nothing"), "{text}: {warning}");
    }
    // The all-excluded warning scopes the same way beside
    // a configured tracker watch.
    let cfg = load_config_text(
        "packages:\n  - devel:foo/foo\nexclusions:\n  - foo\nforges:\n  - redmine\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n",
    )
    .unwrap();
    let warning = cfg.watch_scope_warning().expect("all-excluded list warns");
    assert!(!warning.contains("watches nothing"), "{warning}");
    assert!(warning.contains("Redmine"), "{warning}");
}

#[test]
fn downgrade_overrides_parse_and_validate() {
    // Credential-shaped operator text in the new config
    // surfaces redacts in diagnostics, never echoes raw.
    for text in [
        "downgrade_overrides:\n  - bogus https://user:secretpass@example.com/x\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - https://user:secretpass@example.com/x.bin\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - https://user:secretpass@example.com/libfoo.so.1\n",
    ] {
        let err = load_config_text(text).unwrap_err();
        assert!(!err.to_string().contains("secretpass"), "{err}");
    }
    let cfg = load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad upstream release\n  - bar@devel:languages:python 1:1.0-<CI_CNT>.<B_CNT> over 2:9.9-0 by ondrej -- coordinated epoch removal\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides.len(), 2);
    assert_eq!(cfg.downgrade_overrides[0].package, "foo");
    assert_eq!(
        cfg.downgrade_overrides[0].target_project,
        "openSUSE:Factory"
    );
    assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-0");
    assert_eq!(cfg.downgrade_overrides[0].target_evr, "2.0-0");
    assert_eq!(cfg.downgrade_overrides[0].decided_by, "tom");
    assert_eq!(cfg.downgrade_overrides[0].reason, "bad upstream release");
    assert_eq!(
        cfg.downgrade_overrides[1].filed_evr,
        "1:1.0-<CI_CNT>.<B_CNT>"
    );
    // Absent/malformed releases and a zero epoch spell
    // the canonical printing; the epoch-bump sibling
    // (newer epoch, older version) records too.
    let cfg = load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0 over 2.0-0 by tom -- absent release\n  - bar@openSUSE:Factory 1.0-%(echo1) over 2.0-0 by tom -- malformed release\n  - baz@openSUSE:Factory 0:1.0-0 over 2.0-0 by tom -- zero epoch\n  - qux@openSUSE:Factory 1:1.0-0 over 2.0-0 by tom -- epoch bump, version back\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0");
    assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1.0-%(echo1)");
    assert_eq!(cfg.downgrade_overrides[2].filed_evr, "1.0-0");
    assert_eq!(cfg.downgrade_overrides[3].filed_evr, "1:1.0-0");
    let cfg = load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-%(echo-1) over 2.0-0 by tom -- dash macro\n  - bar@openSUSE:Factory 01:1.0-0 over 2:9.9-0 by tom -- leading zero epoch\n  - baz@openSUSE:Factory 1.0-? over 2.0-0 by tom -- ambiguous release\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-%(echo-1)");
    assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1:1.0-0");
    assert_eq!(cfg.downgrade_overrides[2].filed_evr, "1.0-?");
    // A literal all-`?` release escapes with one extra
    // `?`: `1.0-??` records a literal `Release: ?` and
    // `1.0-???` a literal `Release: ??`, never the
    // ambiguous spelling above.
    let cfg = load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-?? over 2.0-0 by tom -- literal qmark\n  - bar@openSUSE:Factory 1.0-??? over 2.0-0 by tom -- literal two qmarks\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].filed_evr, "1.0-??");
    assert_eq!(cfg.downgrade_overrides[1].filed_evr, "1.0-???");
    // An unquoted ` #` in the reason fails load instead
    // of truncating the audit record; quoted, the full
    // reason loads. A glued `#` is not a comment.
    assert!(load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad #1234 release\n",
    )
    .is_err());
    let cfg = load_config_text(
        "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad #1234 release\"\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].reason, "bad #1234 release");
    let cfg = load_config_text(
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad#1234 release\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].reason, "bad#1234 release");
    // A quoted entry with trailing text after the closing
    // quote truncates the same way: YAML reads the rest as
    // a comment. Both quote forms refuse; a hash inside
    // the quotes (above) and an escaped quote before it
    // load whole.
    for bad in [
        "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad\" #1234 release\n",
        "downgrade_overrides:\n  - 'foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad' #1234 release\n",
        "downgrade_overrides:\n  - \"foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad\" trailing\n",
    ] {
        assert!(load_config_text(bad).is_err(), "{bad}");
    }
    let cfg = load_config_text(
        "downgrade_overrides:\n  - 'foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- it''s bad #1234'\n",
    )
    .unwrap();
    assert_eq!(cfg.downgrade_overrides[0].reason, "it's bad #1234");
    // No audit record, no override: reason and decider are
    // required, and an entry naming no downgrade, a
    // malformed EVR, or the same downgrade twice fails
    // load instead of sitting armed or never applying.
    for bad in [
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 -- bad release\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory 2.0-0 over 1.0-0 by tom -- not a downgrade\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory 2.0-0 over 2.0-0 by tom -- equal\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory x/y over 2.0-0 by tom -- malformed\n",
        "downgrade_overrides:\n  - foo 1.0-0 over 2.0-0 by tom -- no target\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- one\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- duplicate\n",
        "downgrade_overrides: null\n",
        "downgrade_overrides: ~\n",
        "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by !!! -- bad decider\n",
        "downgrade_overrides:\n  - foo@.. 1.0-0 over 2.0-0 by tom -- bad target\n",
    ] {
        assert!(load_config_text(bad).is_err(), "{bad}");
    }
}

#[test]
fn comments_and_blank_lines_ignored() {
    let cfg = load_config_text("# a comment\n\npackages:\n  - foo # trailing comment\n").unwrap();
    assert_eq!(cfg.packages, vec!["foo"]);
}

#[test]
fn tabs_rejected() {
    assert!(load_config_text("packages:\n\t- foo\n").is_err());
}

#[test]
fn duplicate_key_rejected() {
    assert!(load_config_text("concurrency: 3\nconcurrency: 4\n").is_err());
}

#[test]
fn exclusions_must_be_bare_package_or_single_component_names() {
    // A qualified or project-shaped exclusion is refused:
    // on the package and bug paths it matches nothing, so
    // it would silently never exclude there.
    for entry in [
        "foo/bar",
        "\"foo:bar\"",
        "devel:foo/foo",
        "''",
        "..",
        "---",
        "...",
        "+",
        "\"foo  bar\"",
        "\" foo\"",
        "\"foo \"",
        "\"--- ---\"",
        "KDE (Plasma",
        "KDE Plasma)",
        "KDE ((Plasma))",
    ] {
        let err = load_config_text(&format!("exclusions:\n  - {entry}\n")).unwrap_err();
        assert!(err.to_string().contains("exclusions"), "{entry}: {err}");
    }
    // A credential-shaped entry is refused without echoing
    // the credential into the load error, like every other
    // validator value echo.
    let err =
        load_config_text("exclusions:\n  - \"https://user:SECRET@host.example\"\n").unwrap_err();
    assert!(!err.to_string().contains("SECRET"), "{err}");
    assert!(err.to_string().contains("https://host.example"), "{err}");
    let err = load_config_text("exclusions:\n  - \"label:SECRET\"\n").unwrap_err();
    assert!(!err.to_string().contains("SECRET"), "{err}");
    assert!(err.to_string().contains("<redacted>"), "{err}");
    let cfg = load_config_text("exclusions:\n  - gcc\n  - gcc-c++\n").unwrap();
    assert_eq!(cfg.exclusions, ["gcc", "gcc-c++"]);
    // A single bug component or product-only target may carry
    // spaces: the exclusion names it exactly and still
    // excludes the corresponding bugs.
    let cfg = load_config_text("exclusions:\n  - openSUSE Tumbleweed\n  - SUSE Studio\n").unwrap();
    assert_eq!(cfg.exclusions, ["openSUSE Tumbleweed", "SUSE Studio"]);
    assert!(!cfg.watched_bug("openSUSE Tumbleweed"));
    assert!(!cfg.watched_bug("Some Product/SUSE Studio"));
    assert!(cfg.watched_bug("Some Product/other"));
    // A parenthesised component word is a component name too.
    let cfg = load_config_text("exclusions:\n  - KDE Workspace (Plasma)\n").unwrap();
    assert!(!cfg.watched_bug("Some Product/KDE Workspace (Plasma)"));
    // The same bare-name judge reads the package overrides:
    // a project-shaped override or lockstep partner can
    // never name the bare package it would apply to.
    assert!(load_config_text("package_overrides:\n  \"foo:bar\":\n    pin: 1.0\n").is_err());
    assert!(
        load_config_text(
            "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: \"foo:bar\"\n"
        )
        .is_err()
    );
}

#[test]
fn watched() {
    let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
    assert!(cfg.watched("foo"));
    assert!(!cfg.watched("gcc"));

    let cfg = load_config_text("packages:\n  - foo\n  - bar\nexclusions:\n  - bar\n").unwrap();
    assert!(cfg.watched("foo"));
    assert!(!cfg.watched("bar"));
    assert!(!cfg.watched("baz"));

    // Exclusion beats the package list.
    let cfg = load_config_text("packages:\n  - gcc\nexclusions:\n  - gcc\n").unwrap();
    assert!(!cfg.watched("gcc"));
}

#[test]
fn watched_repository() {
    // The explicit broad opt-in: any repository that names
    // a package is in scope.
    let cfg = load_config_text("watch_all_packages: true\nexclusions:\n  - gcc\n").unwrap();
    assert!(cfg.watched_repository("devel:foo/foo"));
    assert!(cfg.watched_repository("home:alice/foo"));
    assert!(!cfg.watched_repository("devel:gcc/gcc"));
    // A project-only target names no package.
    assert!(!cfg.watched_repository("openSUSE:Factory"));
    // A leading slash names no project, and an empty segment
    // names no package.
    assert!(!cfg.watched_repository("/foo"));
    assert!(!cfg.watched_repository("a/b/"));
    assert!(!cfg.watched_repository("a//b"));
    // A GitLab nested-group path names its project: the
    // package is the last segment, so the exclusions still
    // match on it.
    assert!(cfg.watched_repository("group/subgroup/project"));
    assert!(!cfg.watched_repository("group/subgroup/gcc"));

    // A non-empty watch list matches qualified repositories
    // only: the same basename in another project is out.
    let cfg = load_config_text("packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\n").unwrap();
    assert!(cfg.watched_repository("devel:foo/foo"));
    assert!(!cfg.watched_repository("home:alice/foo"));
    assert!(!cfg.watched_repository("devel:bar/bar"));
    // A nested-group path matches only on its full path.
    assert!(!cfg.watched_repository("group/subgroup/project"));
    // A bare entry matches no repository.
    let cfg = load_config_text("packages:\n  - foo\n").unwrap();
    assert!(!cfg.watched_repository("devel:foo/foo"));
}

#[test]
fn empty_packages_admits_no_repository_without_watch_all() {
    // Empty `packages` is the maintained/involvement scope,
    // never all of Factory: repository admission (queue
    // ingest, review discovery) fails closed until the
    // operator explicitly opts into the broad sweep.
    let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
    assert!(!cfg.watched_repository("devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Gitea, "owner/foo"));
    // GitHub polls only its configured repos, so its admission
    // is exclusions-only: involvement is the configured list,
    // not the OBS package list. GitLab polls globally, so the
    // shared watch scope is its filter: an empty list admits
    // no GitLab project either.
    assert!(cfg.admits_target(ForgeKind::GitHub, "geckonia/freshcrab"));
    assert!(!cfg.admits_target(ForgeKind::GitHub, "geckonia/gcc"));
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/project"));
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/sub/project"));
    // The explicit opt-in restores the broad sweep.
    let cfg = load_config_text("watch_all_packages: true\nexclusions:\n  - gcc\n").unwrap();
    assert!(cfg.watched_repository("devel:foo/foo"));
    assert!(cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:gcc/gcc"));
    assert!(cfg.admits_target(ForgeKind::GitLab, "group/project"));
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/gcc"));
}

#[test]
fn watch_all_packages_without_factory_target_fails_load() {
    let err = load_config_text(
        "targets:\n  - leap-16.0\nleap_cves:\n  - curl:CVE-2026-12345\nwatch_all_packages: true\n",
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("needs a factory target; remove it or add factory to targets"),
        "{err}"
    );
    // Beside a non-empty package list the flag is inert — it
    // scans nothing — so the factory requirement does not bind.
    let cfg = load_config_text(
        "packages:\n  - foo\ntargets:\n  - leap-16.0\nleap_cves:\n  - curl:CVE-2026-12345\nwatch_all_packages: true\n",
    )
    .unwrap();
    assert!(cfg.watch_all_packages);
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:bar/bar"));
}

#[test]
fn watched_bug_applies_exclusions_only() {
    // The package list never filters bugs: a bug target is a
    // `product/component`, never an OBS `project/package`, so
    // only the exclusions list applies, on the component name.
    let cfg = load_config_text("packages:\n  - openSUSE:Factory/somepkg\nexclusions:\n  - gcc\n")
        .unwrap();
    assert!(cfg.watched_bug("openSUSE Tumbleweed/foo"));
    assert!(!cfg.watched_bug("openSUSE Tumbleweed/gcc"));
    // A product-only target names the product as its last
    // segment; an empty target names nothing.
    assert!(cfg.watched_bug("openSUSE Tumbleweed"));
    assert!(!cfg.watched_bug(""));
}

#[test]
fn watched_jira_project_admits_listed_keys_only() {
    // A Jira target is a bare project key, never an OBS
    // `project/package`: the package list cannot name it, so
    // only the configured `jira_projects` list admits it —
    // even with `packages:` non-empty, when the shared
    // repository check would drop every Jira issue.
    let cfg =
        load_config_text("packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\n").unwrap();
    assert!(cfg.watched_jira_project("FACTORY"));
    assert!(!cfg.watched_jira_project("OTHER"));
    assert!(!cfg.watched_jira_project(""));
    // An empty list admits nothing: Jira is off unless keys
    // are configured, whatever the package list says.
    let cfg = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
    assert!(!cfg.watched_jira_project("FACTORY"));
}

#[test]
fn admits_target_folds_gitea_case_only() {
    // GitHub/Gitea/GitLab identity folds case, admission
    // included; OBS project names stay exact, and a
    // folded exclusion still excludes on a folding forge.
    let cfg = load_config_text("packages:\n  - opensuse/foo\n").unwrap();
    assert!(cfg.admits_target(ForgeKind::Gitea, "openSUSE/foo"));
    assert!(cfg.admits_target(ForgeKind::GitHub, "openSUSE/foo"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "openSUSE/foo"));
    let cfg = load_config_text("packages:\n  - group/sub/project\n").unwrap();
    assert!(cfg.admits_target(ForgeKind::GitLab, "Group/Sub/Project"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "Group/Sub/Project"));
    let cfg = load_config_text("packages:\n  - openSUSE/foo\nexclusions:\n  - FOO\n").unwrap();
    assert!(!cfg.admits_target(ForgeKind::Gitea, "openSUSE/foo"));
    assert!(!cfg.admits_target(ForgeKind::GitHub, "openSUSE/foo"));
    // Broad opt-in: a folded exclusion excludes on a
    // folding forge and stays exact on OBS. Without the
    // opt-in the OBS arm admits nothing by name.
    let cfg = load_config_text("watch_all_packages: true\nexclusions:\n  - FOO\n").unwrap();
    assert!(!cfg.admits_target(ForgeKind::GitHub, "owner/foo"));
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/foo"));
    assert!(cfg.admits_target(ForgeKind::Obs, "devel:bar/foo"));
    let cfg = load_config_text("exclusions:\n  - FOO\n").unwrap();
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:bar/foo"));
}

#[test]
fn priority_override_folds_folding_forge_handles() {
    // A priority override spelled in another case names
    // the same GitHub/Gitea/GitLab item; OBS and bare
    // package handles stay exact. The load dedup and the
    // upsert read the same fold, so a case-variant entry
    // is one override, replaced in place.
    let cfg = load_config_text(
        "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n  - github:Owner/Repo#2:hotfix\n  - Vim:routine\n",
    )
    .unwrap();
    assert_eq!(
        cfg.priority_override("gitea:opensuse/foo#1"),
        Some(Priority::Security)
    );
    assert_eq!(
        cfg.priority_override("github:owner/repo#2"),
        Some(Priority::Hotfix)
    );
    assert_eq!(cfg.priority_override("vim"), None);
    let cfg = load_config_text(
        "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n  - gitea:opensuse/foo#1:routine\n",
    )
    .unwrap();
    assert_eq!(cfg.priority_overrides.len(), 1);
    assert_eq!(
        cfg.priority_override("gitea:OPENSUSE/FOO#1"),
        Some(Priority::Security)
    );
    let updated = upsert_priority_override(
        "priority_overrides:\n  - gitea:openSUSE/Foo#1:security\n",
        "gitea:opensuse/foo#1",
        Priority::Routine,
    );
    assert_eq!(
        updated,
        "priority_overrides:\n  - gitea:opensuse/foo#1:routine\n"
    );
}

#[test]
fn prepared_priority_overrides_first_wins_and_folds() {
    let cfg = Config {
        priority_overrides: vec![
            PriorityOverride {
                handle: "gitea:OpenSUSE/Foo#1".to_string(),
                priority: Priority::Security,
            },
            PriorityOverride {
                handle: "gitea:opensuse/foo#1".to_string(),
                priority: Priority::Routine,
            },
            PriorityOverride {
                handle: "obs:42".to_string(),
                priority: Priority::Hotfix,
            },
        ],
        ..Default::default()
    };
    let prepared = cfg.prepare_priority_overrides();
    // First configured override for an identity wins; a
    // folding-forge handle in another case names it; OBS
    // stays exact.
    assert_eq!(
        prepared.get("gitea:opensuse/FOO#1"),
        Some(Priority::Security)
    );
    assert_eq!(prepared.get("obs:42"), Some(Priority::Hotfix));
    // The forge prefix canonicalizes; the OBS id stays exact.
    assert_eq!(prepared.get("OBS:42"), Some(Priority::Hotfix));
    assert_eq!(prepared.get("obs:43"), None);
    assert_eq!(
        prepared.effective_with_override("other", Priority::Routine),
        (Priority::Routine, false)
    );
}

#[test]
fn prepared_watch_scope_reads_packages_and_exclusions() {
    let cfg =
        load_config_text("packages:\n  - Owner/Repo\n  - bare\nexclusions:\n  - GCC\n").unwrap();
    let github = cfg.prepare_scope(ForgeKind::GitHub);
    assert!(github.repository_in_scope("owner/repo", None));
    assert!(github.repository_in_scope("other/thing", Some("bare")));
    assert!(!github.repository_in_scope("owner/gcc", None));
    assert!(github.excludes_name("gcc"));
    let obs = cfg.prepare_scope(ForgeKind::Obs);
    assert!(!obs.repository_in_scope("owner/repo", None));
    assert!(obs.watched("bare"));
    assert!(!obs.excludes_name("gcc"));
}

#[test]
fn admits_target_dispatches_per_forge() {
    // The one per-forge scope rule: Jira admits only its
    // configured keys, Bugwarden/GitHub/Redmine only the
    // exclusions (their configured lists are the scope),
    // OBS/Gitea/GitLab the shared watch scope — the poll scope
    // and the ingest filter both read this, so the dispatch is
    // pinned here, not in either half.
    let cfg = load_config_text(
        "packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\njira_projects:\n  - FACTORY\n",
    )
    .unwrap();
    assert!(cfg.admits_target(ForgeKind::Jira, "FACTORY"));
    assert!(!cfg.admits_target(ForgeKind::Jira, "OTHER"));
    assert!(!cfg.admits_target(ForgeKind::Jira, ""));
    assert!(cfg.admits_target(ForgeKind::Redmine, "openSUSE Factory"));
    assert!(!cfg.admits_target(ForgeKind::Redmine, "gcc"));
    assert!(!cfg.admits_target(ForgeKind::Redmine, ""));
    // The whole project name decides, never the last
    // segment: a project named with a slash is excluded
    // only by its full name.
    assert!(cfg.admits_target(ForgeKind::Redmine, "Foo/gcc"));
    assert!(cfg.admits_target(ForgeKind::Redmine, "Foo/"));
    assert!(cfg.admits_target(ForgeKind::Bugwarden, "openSUSE Tumbleweed/foo"));
    assert!(!cfg.admits_target(ForgeKind::Bugwarden, "openSUSE Tumbleweed/gcc"));
    assert!(cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "home:alice/foo"));
    // GitHub admission is exclusions-only: the configured
    // repos are the scope, never the OBS package list.
    assert!(cfg.admits_target(ForgeKind::GitHub, "owner/repo"));
    assert!(!cfg.admits_target(ForgeKind::GitHub, "owner/gcc"));
    // GitLab admission is the shared watch scope: the
    // qualified entry admits, another project does not.
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/project"));
    let cfg_gitlab = load_config_text("packages:\n  - group/sub/project\n").unwrap();
    assert!(cfg_gitlab.admits_target(ForgeKind::GitLab, "group/sub/project"));
    assert!(!cfg_gitlab.admits_target(ForgeKind::GitLab, "group/other/project"));
    // The involvement scope: with no `packages:` list and no
    // broad opt-in, OBS/Gitea/GitLab admit no repository by name.
    let cfg = load_config_text("exclusions:\n  - gcc\njira_projects:\n  - FACTORY\n").unwrap();
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Gitea, "owner/foo"));
    assert!(!cfg.admits_target(ForgeKind::GitLab, "group/project"));
    // The explicit broad opt-in admits any repository that
    // names an unexcluded package.
    let cfg = load_config_text(
        "watch_all_packages: true\nexclusions:\n  - gcc\njira_projects:\n  - FACTORY\n",
    )
    .unwrap();
    assert!(cfg.admits_target(ForgeKind::Obs, "devel:foo/foo"));
    assert!(!cfg.admits_target(ForgeKind::Obs, "devel:gcc/gcc"));
    assert!(cfg.admits_target(ForgeKind::Jira, "FACTORY"));
    assert!(!cfg.admits_target(ForgeKind::Jira, "OTHER"));
}

#[test]
fn packages_accept_nested_paths() {
    // A nested GitLab path narrows the watch to one
    // repository, like a two-segment path: the broad default
    // watches it, so the load must too.
    let cfg = load_config_text("packages:\n  - group/subgroup/project\n").unwrap();
    assert!(cfg.watched_repository("group/subgroup/project"));
    assert!(!cfg.watched_repository("group/other/project"));
    // A four-segment path loads the same way.
    load_config_text("packages:\n  - a/b/c/d\n").unwrap();
    // An empty segment names no repository, so it still fails
    // at load, as before.
    assert!(load_config_text("packages:\n  - group//project\n").is_err());
    assert!(load_config_text("packages:\n  - group/project/\n").is_err());
    assert!(load_config_text("packages:\n  - /group/project\n").is_err());
    // A dot segment still fails at load.
    assert!(load_config_text("packages:\n  - group/./project\n").is_err());
    // The OBS forms are unchanged: a two-segment entry and a
    // bare name still load.
    load_config_text("packages:\n  - devel:foo/foo\n  - foo\n").unwrap();
}

#[test]
fn forges_accept_a_second_github_or_gitlab_host() {
    // One host per entry, any number of entries: each host
    // polls with its own token, so a second host loads.
    let cfg =
        load_config_text("forges:\n  - github:github.com\n  - github:ghe.example.com\n").unwrap();
    assert_eq!(cfg.forges.len(), 2);
    load_config_text("forges:\n  - gitlab:gitlab.com\n  - gitlab:gitlab.example.com\n").unwrap();
    // The same host under two spellings is one host, not two.
    let cfg = load_config_text("forges:\n  - github\n  - github:github.com\n").unwrap();
    assert_eq!(cfg.forges.len(), 2);
    // A trailing slash is the same spelling, not a second host.
    load_config_text("forges:\n  - github\n  - github:github.com/\n").unwrap();
    // Case and the cloud API host are the same host too.
    load_config_text("forges:\n  - github:GitHub.COM\n  - github:api.github.com\n").unwrap();
    // An `http://` label is rejected with its own message, not
    // the colon message.
    let err = load_config_text("forges:\n  - github:http://ghe.example.com\n").unwrap_err();
    assert!(
        err.to_string().contains("http:// labels are not accepted"),
        "unexpected error: {err}"
    );
    // A respelled second host loads too: it is a second host,
    // not a second spelling of the first.
    load_config_text("forges:\n  - github:ghe.example.com/\n  - github:other.example.com\n")
        .unwrap();
    // One host per forge each is fine.
    load_config_text("forges:\n  - github:ghe.example.com\n  - gitlab:gitlab.example.com\n")
        .unwrap();
    // OBS and Gitea stay multi-instance.
    load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:other.example.com\n").unwrap();
}

#[test]
fn forges_reject_userinfo_and_path_labels() {
    // A label is a bare host: a `user@` label would send the
    // bearer token to the host after the `@`, and a `/` or `\`
    // builds a path under a host the label only pretends to
    // name. The same rule covers every forge that takes an
    // instance label.
    for entry in [
        "github:api.github.com@evil.example",
        "gitlab:gitlab.example.com@evil.example",
        "obs:api.opensuse.org@evil.example",
        "github:ghe.example.com/evil",
        "github:ghe.example.com\\evil",
    ] {
        assert!(
            load_config_text(&format!("forges:\n  - {entry}\n")).is_err(),
            "{entry} must not load"
        );
    }
    // The normalizer's own tolerance stays: a trailing slash
    // and the API suffix spell the same host.
    load_config_text("forges:\n  - github:github.com//api/v3\n").unwrap();
}

#[test]
fn repo_config_loads() {
    // The repo config.yaml lives next to the crate root; the test
    // runs with the crate root as the working directory.
    let cfg = load_config("config.yaml").unwrap();
    assert!(cfg.packages.is_empty());
    assert!(cfg.exclusions.iter().any(|i| i == "gcc"));
    assert!(cfg.exclusions.iter().any(|i| i == "qemu"));
    assert!(cfg.exclusions.iter().any(|i| i == "kernel"));
    assert_eq!(cfg.targets, vec![Target::Factory]);
    assert!(cfg.report_only);
    assert!(!cfg.kill_switch);
    // The shipped example carries the confirmed
    // initial search; the assignees stay empty — addresses are
    // deployment config, seeded with the operator account only.
    assert_eq!(cfg.bugzilla_search, "product:openSUSE Tumbleweed");
    assert!(cfg.bugzilla_assignees.is_empty());
}

#[test]
fn forge_keys_default_off() {
    let cfg = load_config_text("").unwrap();
    assert!(cfg.forges.is_empty());
    assert_eq!(cfg.bugzilla_search, "");
    assert_eq!(cfg.bugzilla_assignees, Vec::<String>::new());
    assert_eq!(cfg.cleanup_interval_hours, 168);
    assert_eq!(cfg.cleanup_usage_items_threshold, 0);
    assert_eq!(cfg.cleanup_usage_bytes_threshold, 0);
}

#[test]
fn forge_keys_parse() {
    let cfg = load_config_text(
        "forges:\n  - obs\n  - gitea\n  - bugwarden\n  - github\n  - gitlab\n  - jira\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n  - bob@example.com\ncleanup_interval_hours: 168\ncleanup_usage_items_threshold: 5000\ncleanup_usage_bytes_threshold: 104857600\n",
    )
    .unwrap();
    assert_eq!(
        cfg.forges,
        vec![
            ForgeEntry {
                forge: "obs".to_string(),
                instance: "obs".to_string(),
            },
            ForgeEntry {
                forge: "gitea".to_string(),
                instance: "gitea".to_string(),
            },
            ForgeEntry {
                forge: "bugwarden".to_string(),
                instance: "bugwarden".to_string(),
            },
            ForgeEntry {
                forge: "github".to_string(),
                instance: "github".to_string(),
            },
            ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "gitlab".to_string(),
            },
            ForgeEntry {
                forge: "jira".to_string(),
                instance: "jira".to_string(),
            },
        ]
    );
    assert_eq!(cfg.bugzilla_search, "product:openSUSE Tumbleweed");
    assert_eq!(
        cfg.bugzilla_assignees,
        vec![
            "alice@example.com".to_string(),
            "bob@example.com".to_string()
        ]
    );
    assert_eq!(cfg.cleanup_interval_hours, 168);
    assert_eq!(cfg.cleanup_usage_items_threshold, 5000);
    assert_eq!(cfg.cleanup_usage_bytes_threshold, 104857600);
}

#[test]
fn forge_keys_rejected() {
    assert!(load_config_text("forges:\n  - bitbucket\n").is_err());
    assert!(load_config_text("forges: obs\n").is_err());
    assert!(load_config_text("bugzilla_search: 42\n").is_err());
    assert!(load_config_text("bugzilla_assignees: alice@example.com\n").is_err());
    assert!(load_config_text("bugzilla_assignees:\n  - not-an-email\n").is_err());
    assert!(load_config_text("cleanup_interval_hours: -1\n").is_err());
    assert!(load_config_text("cleanup_usage_items_threshold: -1\n").is_err());
    assert!(load_config_text("cleanup_usage_bytes_threshold: -1\n").is_err());
    assert!(load_config_text("cleanup_interval_hours: three\n").is_err());
}

#[test]
fn bugzilla_assignees_trimmed_and_rejected() {
    // A padded entry is stored trimmed: the poll matches
    // `assigned_to` case-insensitively with no trim of its own.
    let cfg = load_config_text("bugzilla_assignees:\n  - ' alice@example.com '\n").unwrap();
    assert_eq!(
        cfg.bugzilla_assignees,
        vec!["alice@example.com".to_string()]
    );
    assert!(load_config_text("bugzilla_assignees:\n  - '@'\n").is_err());
    assert!(load_config_text("bugzilla_assignees:\n  - 'a@b@c'\n").is_err());
    assert!(load_config_text("bugzilla_assignees:\n  - 'a@@b'\n").is_err());
    assert!(load_config_text("bugzilla_assignees:\n  - '   '\n").is_err());
    assert!(load_config_text("bugzilla_assignees:\n  - alice\n").is_err());
}

#[test]
fn jira_keys_default_off() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.jira_search, "");
    assert_eq!(cfg.jira_assignees, Vec::<String>::new());
    assert_eq!(cfg.jira_projects, Vec::<String>::new());
    assert_eq!(cfg.jira_base_url, "");
}

#[test]
fn redmine_keys_default_off() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.redmine_assignees, Vec::<u64>::new());
    assert_eq!(cfg.redmine_base_url, "");
}

#[test]
fn redmine_keys_parse() {
    let cfg = load_config_text(
        "forges:\n  - redmine\nredmine_assignees:\n  - '7'\n  - ' 9 '\n  - '7'\nredmine_base_url: https://progress.example.org/\n",
    )
    .unwrap();
    assert_eq!(
        cfg.forges,
        vec![ForgeEntry {
            forge: "redmine".to_string(),
            instance: "redmine".to_string(),
        }]
    );
    // Trimmed, parsed to ids, duplicates dropped first-seen.
    assert_eq!(cfg.redmine_assignees, vec![7, 9]);
    assert_eq!(cfg.redmine_base_url, "https://progress.example.org");
}

#[test]
fn redmine_keys_rejected() {
    // A login or email can never match an assigned_to_id.
    assert!(load_config_text("redmine_assignees:\n  - alice\n").is_err());
    assert!(load_config_text("redmine_assignees:\n  - 'alice@example.com'\n").is_err());
    assert!(load_config_text("redmine_assignees:\n  - '0'\n").is_err());
    assert!(load_config_text("redmine_assignees:\n  - '-1'\n").is_err());
    assert!(load_config_text("redmine_assignees:\n  - '7.5'\n").is_err());
    // An unquoted integer is not a string list entry.
    assert!(load_config_text("redmine_assignees:\n  - 7\n").is_err());
    // The API key never travels over plain http, and the base
    // is a bare host so the issue-list path joins cleanly.
    assert!(load_config_text("redmine_base_url: http://progress.example.org\n").is_err());
    assert!(load_config_text("redmine_base_url: https://progress.example.org/redmine\n").is_err());
    assert!(load_config_text("redmine_base_url: https://user@progress.example.org\n").is_err());
    // Redmine takes no instance label, like Jira.
    assert!(load_config_text("forges:\n  - redmine:progress.example.org\n").is_err());
    assert!(load_config_text("redmine_base_url: https://progress_example.org\n").is_err());
}

#[test]
fn jira_keys_parse() {
    let cfg = load_config_text(
        "jira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\n  - 5b10ac8d82e05b22cc7d4ef5\njira_projects:\n  - FACTORY\n  - OBS42\njira_base_url: https://example.atlassian.net\n",
    )
    .unwrap();
    assert_eq!(cfg.jira_search, "issuetype = Bug");
    assert_eq!(
        cfg.jira_assignees,
        vec![
            "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0".to_string(),
            "5b10ac8d82e05b22cc7d4ef5".to_string()
        ]
    );
    assert_eq!(
        cfg.jira_projects,
        vec!["FACTORY".to_string(), "OBS42".to_string()]
    );
    assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
    // The built JQL shape is exact.
    assert_eq!(
        build_jira_jql(&cfg.jira_search, &cfg.jira_projects, &cfg.jira_assignees),
        "(issuetype = Bug) AND project IN (FACTORY, OBS42) AND statusCategory != Done AND assignee IN (\"557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\", \"5b10ac8d82e05b22cc7d4ef5\")"
    );
}

#[test]
fn jira_assignees_trimmed_and_rejected() {
    // A padded entry is stored trimmed: the poll matches the
    // accountId exactly with no trim of its own.
    let cfg = load_config_text("jira_assignees:\n  - ' 5b10ac8d82e05b22cc7d4ef5 '\n").unwrap();
    assert_eq!(
        cfg.jira_assignees,
        vec!["5b10ac8d82e05b22cc7d4ef5".to_string()]
    );
    assert!(load_config_text("jira_assignees:\n  - ''\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - '   '\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - 'alice@example.com'\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - '5b10 ac8d'\n").is_err());
    // JQL metacharacters fail at load: a comma would split the
    // IN list, parens would break the containment, and a quote
    // or backslash would break out of the quoted literal.
    assert!(load_config_text("jira_assignees:\n  - 'a,b'\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - 'a(b)'\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - 'a)b'\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - 'a\"b'\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - \"a'b\"\n").is_err());
    assert!(load_config_text("jira_assignees:\n  - \"a\\\\b\"\n").is_err());
    // A colon stays allowed: accountIds carry one.
    let cfg = load_config_text("jira_assignees:\n  - 557058:f14b7e17\n").unwrap();
    assert_eq!(cfg.jira_assignees, vec!["557058:f14b7e17".to_string()]);
}

#[test]
fn jira_assignees_are_quoted_in_built_jql() {
    // The builder quotes every assignee as a JQL string
    // literal, so even a value that bypasses load-time
    // validation cannot split the IN list or break out of it.
    assert_eq!(
        build_jira_jql("", &[], &["557058:f14b7e17".to_string()]),
        "statusCategory != Done AND assignee IN (\"557058:f14b7e17\")"
    );
    assert_eq!(
        build_jira_jql("", &[], &["a\"b\\c".to_string()]),
        "statusCategory != Done AND assignee IN (\"a\\\"b\\\\c\")"
    );
}

#[test]
fn jql_quote_escapes_control_characters() {
    // A control character inside a quoted literal must be
    // escaped, not emitted raw: Jira rejects a raw newline (or
    // any other control character) inside a JQL string literal
    // at poll time. JQL's valid escapes are \t, \n, \r and
    // \uXXXX.
    assert_eq!(
        build_jira_jql("", &[], &["a\nb\tc\x01d".to_string()]),
        "statusCategory != Done AND assignee IN (\"a\\nb\\tc\\u0001d\")"
    );
}

#[test]
fn jira_projects_rejected() {
    assert!(load_config_text("jira_projects:\n  - factory\n").is_err());
    assert!(load_config_text("jira_projects:\n  - 'FACTORY-1'\n").is_err());
    assert!(load_config_text("jira_projects:\n  - ''\n").is_err());
    assert!(load_config_text("jira_projects:\n  - 'FACTORY PROJ'\n").is_err());
    // A Jira Cloud key is at least two characters and starts
    // with an uppercase letter: digit-leading and single
    // characters can never match a real project.
    assert!(load_config_text("jira_projects:\n  - '42'\n").is_err());
    assert!(load_config_text("jira_projects:\n  - '4FACTORY'\n").is_err());
    assert!(load_config_text("jira_projects:\n  - 'A'\n").is_err());
}

#[test]
fn jira_search_trimmed_to_empty() {
    // A whitespace-only base is empty, not configured: the
    // poll gates on is_empty(), so a blank base must not
    // count as one.
    let cfg = load_config_text("jira_search: '   '\n").unwrap();
    assert_eq!(cfg.jira_search, "");
    let cfg = load_config_text("jira_search: ' issuetype = Bug '\n").unwrap();
    assert_eq!(cfg.jira_search, "issuetype = Bug");
}

#[test]
fn jira_search_rejects_unbalanced_parens() {
    // The builder wraps the base in parens: an unbalanced
    // paren would break out of that containment and widen the
    // query (X) OR (Y turns the appended clauses into one arm
    // of the OR), so it fails at load.
    assert!(load_config_text("jira_search: 'X) OR (Y'\n").is_err());
    assert!(load_config_text("jira_search: '(issuetype = Bug'\n").is_err());
    assert!(load_config_text("jira_search: 'issuetype = Bug)'\n").is_err());
    assert!(load_config_text("jira_search: '((a = 1)'\n").is_err());
    // Balanced parens stay fine, including inside a string
    // literal, where they are literal, not structure.
    let cfg = load_config_text("jira_search: '(a = 1) OR (b = 2)'\n").unwrap();
    assert_eq!(cfg.jira_search, "(a = 1) OR (b = 2)");
    let cfg = load_config_text("jira_search: 'summary ~ \"foo (\"'\n").unwrap();
    assert_eq!(cfg.jira_search, "summary ~ \"foo (\"");
    // An unterminated string literal fails at load too: the
    // built JQL would not parse at Jira.
    assert!(load_config_text("jira_search: 'summary ~ \"foo'\n").is_err());
    assert!(load_config_text("jira_search: \"summary ~ 'foo\"\n").is_err());
}

#[test]
fn jira_search_rejects_backslash_outside_literal() {
    // JQL allows a backslash escape only inside a quoted
    // string: a backslash outside a literal — trailing, or
    // escaping a paren — fails at Jira poll time, so it fails
    // at load instead.
    assert!(load_config_text("jira_search: 'issuetype = Bug\\'\n").is_err());
    assert!(load_config_text("jira_search: 'a = b\\)'\n").is_err());
    assert!(load_config_text("jira_search: '\\'\n").is_err());
    // A backslash inside a string literal stays fine: it
    // escapes the next character there, including the quote
    // itself.
    let cfg = load_config_text("jira_search: 'summary ~ \"a\\nb\"'\n").unwrap();
    assert_eq!(cfg.jira_search, "summary ~ \"a\\nb\"");
    let cfg = load_config_text("jira_search: 'summary ~ \"foo\\\\\"'\n").unwrap();
    assert_eq!(cfg.jira_search, "summary ~ \"foo\\\\\"");
    let cfg = load_config_text("jira_search: 'summary ~ \"foo\\\"bar\"'\n").unwrap();
    assert_eq!(cfg.jira_search, "summary ~ \"foo\\\"bar\"");
}

#[test]
fn jira_base_url_rejected() {
    assert!(load_config_text("jira_base_url: http://example.atlassian.net\n").is_err());
    assert!(load_config_text("jira_base_url: example.atlassian.net\n").is_err());
    assert!(load_config_text("jira_base_url: https://\n").is_err());
    assert!(load_config_text("jira_base_url: 'https://example.atlassian.net/a b'\n").is_err());
    // A path, query, or fragment after the host is not a bare
    // host: the search path is joined onto the stored value.
    assert!(load_config_text("jira_base_url: https://example.atlassian.net/jira\n").is_err());
    assert!(load_config_text("jira_base_url: 'https://example.atlassian.net?x=1'\n").is_err());
    // Userinfo, a port, a backslash, and %-encoding are not a bare host.
    assert!(load_config_text("jira_base_url: https://user:pass@example.atlassian.net\n").is_err());
    assert!(load_config_text("jira_base_url: https://example.atlassian.net:8443\n").is_err());
    assert!(load_config_text("jira_base_url: 'https://example.atlassian.net\\jira'\n").is_err());
    // A %-encoded host is not a bare host either.
    assert!(load_config_text("jira_base_url: https://example%2Ecom\n").is_err());
    // Whitespace inside the host is rejected too.
    assert!(load_config_text("jira_base_url: 'https://exa mple.atlassian.net'\n").is_err());
    // A trailing slash is stripped, not rejected.
    let cfg = load_config_text("jira_base_url: https://example.atlassian.net/\n").unwrap();
    assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
    // The scheme is case-insensitive; the stored scheme is
    // lowercase, the host kept as typed.
    let cfg = load_config_text("jira_base_url: HTTPS://example.atlassian.net\n").unwrap();
    assert_eq!(cfg.jira_base_url, "https://example.atlassian.net");
}

#[test]
fn jira_built_jql_length_bound() {
    // At the bound exactly: the base fills what the fixed
    // clauses leave. One byte more fails at load. The framing
    // is the bytes around a one-byte base, so the arithmetic
    // holds whatever the clauses render as.
    let framing = build_jira_jql("x", &[], &[]).len() - 1;
    let at_bound = "x".repeat(MAX_JIRA_BUILT_JQL_BYTES - framing);
    assert!(load_config_text(&format!("jira_search: {at_bound}\n")).is_ok());
    let over_bound = "x".repeat(MAX_JIRA_BUILT_JQL_BYTES - framing + 1);
    assert!(load_config_text(&format!("jira_search: {over_bound}\n")).is_err());
    // The lists count toward the bound too.
    let many = "a".repeat(MAX_JIRA_BUILT_JQL_BYTES);
    assert!(load_config_text(&format!("jira_assignees:\n  - {many}\n")).is_err());
    // The bound counts bytes, not characters: a base of
    // two-byte characters whose character count is far under
    // the bound still fails once its bytes cross it.
    let multibyte_at = "\u{e9}".repeat((MAX_JIRA_BUILT_JQL_BYTES - framing) / 2);
    assert!(load_config_text(&format!("jira_search: {multibyte_at}\n")).is_ok());
    let multibyte_over = "\u{e9}".repeat((MAX_JIRA_BUILT_JQL_BYTES - framing) / 2 + 1);
    assert!(load_config_text(&format!("jira_search: {multibyte_over}\n")).is_err());
}

#[test]
fn jira_built_jql_empty_inputs() {
    // Empty inputs build valid JQL: a clause with nothing to
    // select is omitted, not rendered as `()` or `IN ()`.
    assert_eq!(build_jira_jql("", &[], &[]), "statusCategory != Done");
    assert_eq!(
        build_jira_jql("", &["FACTORY".to_string()], &[]),
        "project IN (FACTORY) AND statusCategory != Done"
    );
    assert_eq!(
        build_jira_jql("", &[], &["5b10ac8d82e05b22cc7d4ef5".to_string()]),
        "statusCategory != Done AND assignee IN (\"5b10ac8d82e05b22cc7d4ef5\")"
    );
    assert_eq!(
        build_jira_jql("issuetype = Bug", &[], &[]),
        "(issuetype = Bug) AND statusCategory != Done"
    );
}

#[test]
fn maintenance_gitea_host_loads_and_rejects_whitespace() {
    let config = load_config_text("maintenance_gitea_host: pool-gitea\n").unwrap();
    assert_eq!(config.maintenance_gitea_host, "pool-gitea");
    assert!(
        load_config_text("maintenance_gitea_host: ''\n")
            .unwrap()
            .maintenance_gitea_host
            .is_empty()
    );
    assert!(load_config_text("maintenance_gitea_host: 'has space'\n").is_err());
}

#[test]
fn github_repos_validated() {
    // A padded entry is stored trimmed, and a duplicate is
    // dropped, first-seen wins: a doubled repo never
    // double-polls.
    let cfg = load_config_text(
        "github_repos:\n  - geckonia/freshcrab\n  - ' geckonia/geectl '\n  - geckonia/freshcrab\n",
    )
    .unwrap();
    assert_eq!(
        cfg.github_repos,
        vec![
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string()
        ]
    );
    assert!(load_config_text("github_repos:\n  - just-a-name\n").is_err());
    assert!(load_config_text("github_repos:\n  - owner/repo?per_page=1\n").is_err());
    assert!(load_config_text("github_repos:\n  - ../repo\n").is_err());
    assert!(load_config_text("github_repos:\n  - owner/..\n").is_err());
    assert!(load_config_text("github_repos:\n  - owner/\n").is_err());
    assert!(load_config_text("github_repos:\n  - /repo\n").is_err());
    assert!(load_config_text("github_repos:\n  - a/b/c\n").is_err());
    assert!(load_config_text("github_repos:\n  - 'a b/c'\n").is_err());
    assert!(load_config_text("github_repos: geckonia/freshcrab\n").is_err());
}

#[test]
fn github_repos_per_host() {
    // A second host reads its own suffixed list; the default
    // host still reads `github_repos`; a host with no list
    // polls nothing.
    let cfg = load_config_text(
        "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n  - ' geckonia/geectl '\n  - geckonia/other\n",
    )
    .unwrap();
    assert_eq!(
        cfg.github_repos_for_host("github.com"),
        vec!["geckonia/freshcrab".to_string()]
    );
    // An unnormalized default-host spelling still reads
    // `github_repos`.
    assert_eq!(
        cfg.github_repos_for_host("https://GitHub.COM/"),
        vec!["geckonia/freshcrab".to_string()]
    );
    // One host spelled twice (case, trailing slash) is one
    // host, not a collision: the list loads and serves the
    // normalized host.
    let same_host = load_config_text(
        "forges:\n  - github:GHE.EXAMPLE.COM\n  - github:ghe.example.com/\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n",
    )
    .unwrap();
    assert_eq!(
        same_host.github_repos_for_host("ghe.example.com"),
        vec!["geckonia/other".to_string()]
    );
    // A padded entry is stored trimmed, and a duplicate is
    // dropped, first-seen wins — the same rule as the single
    // list.
    assert_eq!(
        cfg.github_repos_for_host("ghe.example.com"),
        vec!["geckonia/other".to_string(), "geckonia/geectl".to_string()]
    );
    // A repo listed for host A is never returned for host B.
    assert!(
        !cfg.github_repos_for_host("ghe.example.com")
            .iter()
            .any(|i| i == "geckonia/freshcrab")
    );
    // A host with no list polls nothing, even when the default
    // list is set: the default list never leaks to a second host.
    let cfg = load_config_text(
        "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\n",
    )
    .unwrap();
    assert!(cfg.github_repos_for_host("ghe.example.com").is_empty());
    // An Enterprise owner named like a github.com top-level
    // route is a real owner on that host: the route list
    // names github.com paths, not explicit repositories.
    let cfg = load_config_text(
        "forges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM:\n  - mobile/foo\n",
    )
    .unwrap();
    assert_eq!(
        cfg.github_repos_for_host("ghe.example.com"),
        vec!["mobile/foo".to_string()]
    );
}

#[test]
fn host_suffix_credential_collision_rejected_at_load() {
    // `ghe.example.com` and `ghe-example.com` spell one
    // credential variable: one host's token would be
    // presented to the other, so the config fails at load.
    // The GitLab pair is the same rule.
    for text in [
        "forges:\n  - github:ghe.example.com\n  - github:ghe-example.com\n",
        "forges:\n  - gitlab:gl.example.com\n  - gitlab:gl-example.com\n",
    ] {
        let err = load_config_text(text).unwrap_err();
        assert!(
            err.to_string().contains("credential variable"),
            "{text}: {err}"
        );
    }
    // A punctuation-bearing host segment is refused
    // without echoing it in any spelling: the derived
    // credential variable uppercases the host through
    // `host_suffix`, and the colliding host spells the
    // same segment with a hyphen, so the complete
    // message carries no marker case-insensitively.
    let err = load_config_text(
        "forges:\n  - github:a;SECRETmarker.example.com\n  - github:a-SECRETmarker.example.com\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("credential variable"), "{err}");
    assert!(
        !err.to_string()
            .to_ascii_lowercase()
            .contains("secretmarker"),
        "{err}"
    );
    assert!(err.to_string().contains("<redacted>"), "{err}");
    // The github_repos key collision is the same derived
    // suffix: neither host nor the key echoes the marker.
    let entries = vec![
        ForgeEntry {
            forge: "github".to_string(),
            instance: "a;SECRETmarker.example.com".to_string(),
        },
        ForgeEntry {
            forge: "github".to_string(),
            instance: "a-SECRETmarker.example.com".to_string(),
        },
    ];
    let err = validate_github_repos_by_host(&yaml_serde::Mapping::new(), &entries).unwrap_err();
    assert!(err.to_string().contains("github_repos key"), "{err}");
    assert!(
        !err.to_string()
            .to_ascii_lowercase()
            .contains("secretmarker"),
        "{err}"
    );
    // A per-host list error names its key only when the
    // host itself may echo: a punctuation-bearing host
    // keeps the derived suffix out of the message.
    let err = load_config_text(
        "forges:\n  - github:a;SECRETmarker.example.com\ngithub_repos_A_SECRETMARKER_EXAMPLE_COM:\n  - not-a-repo\n",
    )
    .unwrap_err();
    assert!(
        !err.to_string()
            .to_ascii_lowercase()
            .contains("secretmarker"),
        "{err}"
    );
    assert!(err.to_string().contains("github_repos_<redacted>"), "{err}");
    // The list-shape errors name the same key: scalar,
    // non-string and empty entries keep the suffix out too.
    for value in ["not-a-list", "\n  - 3", "\n  - ''"] {
        let err = load_config_text(&format!(
            "forges:\n  - github:a;SECRETmarker.example.com\ngithub_repos_A_SECRETMARKER_EXAMPLE_COM: {value}\n"
        ))
        .unwrap_err();
        assert!(
            !err.to_string()
                .to_ascii_lowercase()
                .contains("secretmarker"),
            "{value}: {err}"
        );
        assert!(err.to_string().contains("github_repos_<redacted>"), "{err}");
    }
    // The same host spelled twice is one host, not a
    // collision.
    assert!(
        load_config_text("forges:\n  - github:GHE.EXAMPLE.COM\n  - github:ghe.example.com\n")
            .is_ok()
    );
}

#[test]
fn github_repos_per_host_rejects() {
    // A suffixed key for a host the forges list does not
    // configure fails: the list would silently poll nothing.
    assert!(
        load_config_text(
            "forges:\n  - github\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n"
        )
        .is_err()
    );
    // A suffixed key for the default host fails: the default
    // host reads `github_repos`.
    assert!(
        load_config_text("forges:\n  - github\ngithub_repos_GITHUB_COM:\n  - geckonia/other\n")
            .is_err()
    );
    // An invalid entry in a per-host list fails, naming the key.
    let err = load_config_text(
        "forges:\n  - github:ghe.example.com\ngithub_repos_GHE_EXAMPLE_COM:\n  - not-a-repo\n",
    )
    .unwrap_err();
    assert!(
        err.0.contains("github_repos_GHE_EXAMPLE_COM"),
        "unexpected error: {}",
        err.0
    );
    // Two hosts spelling to one key fail: the key could not
    // serve both lists.
    assert!(
        load_config_text(
            "forges:\n  - github:a-b.example.com\n  - github:a.b-example.com\ngithub_repos_A_B_EXAMPLE_COM:\n  - geckonia/other\n"
        )
        .is_err()
    );
    // Any other unknown key still fails: the forges list is
    // present, so the failure is the unknown key, not the
    // missing forges list.
    let err =
        load_config_text("forges:\n  - github\ngithub_repos_FOO: geckonia/other\n").unwrap_err();
    assert!(
        err.0.contains("names no configured GitHub host"),
        "unexpected error: {}",
        err.0
    );
}

#[test]
fn forge_instances_parse_and_duplicates_drop() {
    // An entry may carry the instance after a colon, and the
    // queue handle keys on it.
    let cfg = load_config_text("forges:\n  - obs:api.opensuse.org\n  - gitea:src.opensuse.org\n")
        .unwrap();
    assert_eq!(
        cfg.forges,
        vec![
            ForgeEntry {
                forge: "obs".to_string(),
                instance: "api.opensuse.org".to_string(),
            },
            ForgeEntry {
                forge: "gitea".to_string(),
                instance: "src.opensuse.org".to_string(),
            },
        ]
    );
    // A doubled entry polls once: duplicates drop at load.
    let cfg = load_config_text("forges:\n  - obs\n  - obs\n").unwrap();
    assert_eq!(cfg.forges.len(), 1);
    let cfg =
        load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:api.opensuse.org\n").unwrap();
    assert_eq!(cfg.forges.len(), 1);
    // Two instances of one forge are two entries, not a duplicate.
    let cfg = load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:staging.opensuse.org\n")
        .unwrap();
    assert_eq!(cfg.forges.len(), 2);
    // A bad instance fails at load: empty, a second colon, or
    // whitespace; an instance on a forge that takes none does too.
    assert!(load_config_text("forges:\n  - obs:\n").is_err());
    assert!(load_config_text("forges:\n  - obs:a:b\n").is_err());
    assert!(load_config_text("forges:\n  - obs:a b\n").is_err());
    assert!(load_config_text("forges:\n  - bugwarden:x\n").is_err());
    assert!(load_config_text("forges:\n  - jira:x\n").is_err());
    // GitHub and GitLab take a host label; the others that take
    // none still fail.
    let cfg =
        load_config_text("forges:\n  - github:gh.example.com\n  - gitlab:gitlab.example.com\n")
            .unwrap();
    assert_eq!(
        cfg.forges,
        vec![
            ForgeEntry {
                forge: "github".to_string(),
                instance: "gh.example.com".to_string(),
            },
            ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "gitlab.example.com".to_string(),
            },
        ]
    );
}

#[test]
fn home_project_parses() {
    // Default: empty (derive from the acting OBS login).
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.home_project, "");
    let cfg = load_config_text("home_project: home:scarabeus_iv\n").unwrap();
    assert_eq!(cfg.home_project, "home:scarabeus_iv");
    // Not a string: rejected.
    assert!(load_config_text("home_project: 42\n").is_err());
    // Whitespace-only (quoted) is treated as unset.
    assert_eq!(
        load_config_text("home_project: \"   \"\n")
            .unwrap()
            .home_project,
        ""
    );
    // Surrounding whitespace is trimmed.
    assert_eq!(
        load_config_text("home_project:   home:scarabeus_iv  \n")
            .unwrap()
            .home_project,
        "home:scarabeus_iv"
    );
    // A second colon, a missing name, a missing home: prefix, or a
    // name with a space all fail at config load, not at the API.
    assert!(load_config_text("home_project: home:foo:bar\n").is_err());
    assert!(load_config_text("home_project: home:\n").is_err());
    let err = load_config_text("home_project: scarabeus_iv\n").unwrap_err();
    assert!(
        format!("{err}").contains("derive it from the acting OBS login"),
        "{err}"
    );
    assert!(load_config_text("home_project: home:foo bar\n").is_err());
}

#[test]
fn build_cycle_allowlist_parses_and_rejects_dead_entries() {
    // Absent: no cycle is pre-approved.
    assert!(
        load_config_text("concurrency: 4\n")
            .unwrap()
            .build_cycle_allowlist
            .is_empty()
    );
    // One entry names a whole intentional cycle, members
    // stored sorted; a single member names a self-cycle.
    let cfg = load_config_text("build_cycle_allowlist:\n  - glibc, gcc\n  - rust\n").unwrap();
    assert_eq!(
        cfg.build_cycle_allowlist,
        vec![
            vec!["gcc".to_string(), "glibc".to_string()],
            vec!["rust".to_string()],
        ]
    );
    // A credential pasted as a member never echoes in the
    // load error, like every other validator echo.
    let err = load_config_text(
        "build_cycle_allowlist:\n  - 'gcc, https://user:SECRETVALUE@host.example/x'\n",
    )
    .unwrap_err();
    assert!(!err.to_string().contains("SECRETVALUE"), "{err}");
    for bad in [
        // Empty member, trailing comma, duplicate member.
        "build_cycle_allowlist:\n  - gcc,,glibc\n",
        "build_cycle_allowlist:\n  - gcc,\n",
        "build_cycle_allowlist:\n  - gcc, gcc\n",
        // Not an exact package name: glob, path, project form.
        "build_cycle_allowlist:\n  - \"gcc*\"\n",
        "build_cycle_allowlist:\n  - devel/gcc\n",
        "build_cycle_allowlist:\n  - devel:gcc\n",
        // Duplicate entry (same set, other order) is dead.
        "build_cycle_allowlist:\n  - gcc, glibc\n  - glibc, gcc\n",
        // An entry contained in another exempts nothing the
        // larger entry does not: dead, rejected at load.
        "build_cycle_allowlist:\n  - gcc, glibc\n  - gcc\n",
        // Not a list of strings.
        "build_cycle_allowlist: gcc\n",
        "build_cycle_allowlist:\n  - 123\n",
    ] {
        assert!(load_config_text(bad).is_err(), "{bad}");
    }
}

#[test]
fn hygiene_projects_rejects_dot_segments() {
    // A dot segment is rejected at config load, before any
    // run or OBS call: `hygiene_projects: [".."]` never
    // reaches the first OBS call.
    assert!(load_config_text("hygiene_projects:\n  - ..\n").is_err());
    assert!(load_config_text("hygiene_projects:\n  - .\n").is_err());
    // A punctuation-only name or an empty colon part names
    // no project either.
    assert!(load_config_text("hygiene_projects:\n  - ---\n").is_err());
    assert!(load_config_text("hygiene_projects:\n  - \"devel:\"\n").is_err());
    assert!(load_config_text("hygiene_projects:\n  - \"devel::foo\"\n").is_err());
    // A dotted project name is fine.
    let cfg = load_config_text("hygiene_projects:\n  - devel:languages:python3.11\n").unwrap();
    assert_eq!(cfg.hygiene_projects, vec!["devel:languages:python3.11"]);
}

#[test]
fn observer_defaults_to_unlimited() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.observer, ObserverSettings::default());
    assert!(cfg.observer.token_cap.is_none());
    assert!(cfg.observer.money_cap_micros.is_none());
    assert!(cfg.observer.model_prices.is_empty());
    assert!(cfg.observer.budget_file.is_empty());
}

#[test]
fn observer_section_parses() {
    let cfg = load_config_text(
        "observer:\n  token_cap: 1000000\n  money_cap_micros: 5000000\n  budget_file: /tmp/budget.json\n  prices:\n    - test-model=1.25:10.00\n    - other=0.15:0.60\n",
    )
    .unwrap();
    assert_eq!(cfg.observer.token_cap, Some(1_000_000));
    assert_eq!(cfg.observer.money_cap_micros, Some(5_000_000));
    assert_eq!(cfg.observer.budget_file, "/tmp/budget.json");
    assert_eq!(
        cfg.observer.model_prices["test-model"],
        ModelPrice {
            input_per_million_micros: 1_250_000,
            output_per_million_micros: 10_000_000,
        }
    );
    assert_eq!(
        cfg.observer.model_prices["other"],
        ModelPrice {
            input_per_million_micros: 150_000,
            output_per_million_micros: 600_000,
        }
    );
}

#[test]
fn observer_action_unit_estimate_parses() {
    // Absent: no model, no estimate.
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.observer.action_unit_model, "");
    assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 0);
    assert_eq!(cfg.observer.action_unit_estimate_output_tokens, 0);
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n  action_unit_estimate_input_tokens: 1000\n  action_unit_estimate_output_tokens: 500\n",
    )
    .unwrap();
    assert_eq!(cfg.observer.action_unit_model, "test-model");
    assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 1000);
    assert_eq!(cfg.observer.action_unit_estimate_output_tokens, 500);
    // A model with no estimate is fine: reservations are taken
    // with a zero estimate.
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n",
    )
    .unwrap();
    assert_eq!(cfg.observer.action_unit_model, "test-model");
    assert_eq!(cfg.observer.action_unit_estimate_input_tokens, 0);
}

#[test]
fn observer_action_unit_estimate_rejected() {
    // A nonzero estimate with no model: the spend cannot be
    // accounted.
    assert!(load_config_text("observer:\n  action_unit_estimate_input_tokens: 1000\n").is_err());
    assert!(load_config_text("observer:\n  action_unit_estimate_output_tokens: 500\n").is_err());
    // A nonzero estimate for an unpriced model.
    assert!(
        load_config_text(
            "observer:\n  action_unit_model: unpriced\n  action_unit_estimate_input_tokens: 1000\n"
        )
        .is_err()
    );
    // Wrong types and shapes.
    assert!(load_config_text("observer:\n  action_unit_model: 42\n").is_err());
    assert!(load_config_text("observer:\n  action_unit_model: \"has space\"\n").is_err());
    assert!(load_config_text("observer:\n  action_unit_estimate_input_tokens: -1\n").is_err());
    assert!(load_config_text("observer:\n  action_unit_estimate_output_tokens: many\n").is_err());
}

#[test]
fn observer_zero_cap_is_unlimited() {
    let cfg = load_config_text("observer:\n  token_cap: 0\n  money_cap_micros: 0\n").unwrap();
    assert!(cfg.observer.token_cap.is_none());
    assert!(cfg.observer.money_cap_micros.is_none());
}

#[test]
fn observer_section_rejected() {
    // Not a section.
    assert!(load_config_text("observer: 5\n").is_err());
    // Unknown subkey.
    assert!(load_config_text("observer:\n  bogus: 1\n").is_err());
    // Wrong types.
    assert!(load_config_text("observer:\n  token_cap: lots\n").is_err());
    assert!(load_config_text("observer:\n  token_cap: -1\n").is_err());
    assert!(load_config_text("observer:\n  budget_file: 42\n").is_err());
    assert!(load_config_text("observer:\n  prices: test-model=1.00:2.00\n").is_err());
    // Bad price entries.
    assert!(load_config_text("observer:\n  prices:\n    - test-model=1.00\n").is_err());
    assert!(load_config_text("observer:\n  prices:\n    - test-model=1.2345678:2.00\n").is_err());
    assert!(load_config_text("observer:\n  prices:\n    - test-model=-1.00:2.00\n").is_err());
    // Duplicate model.
    assert!(
        load_config_text(
            "observer:\n  prices:\n    - test-model=1.00:2.00\n    - test-model=1.00:2.00\n"
        )
        .is_err()
    );
    // Duplicate subkey.
    assert!(load_config_text("observer:\n  token_cap: 1\n  token_cap: 2\n").is_err());
}

#[test]
fn planner_defaults_to_ten_minutes() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.planner, PlannerSettings::default());
    assert_eq!(cfg.planner.poll_interval_seconds, 600);
}

#[test]
fn planner_section_parses() {
    let cfg = load_config_text("planner:\n  poll_interval_seconds: 60\n").unwrap();
    assert_eq!(cfg.planner.poll_interval_seconds, 60);
    // An empty section means the default.
    let cfg = load_config_text("planner:\n").unwrap();
    assert_eq!(cfg.planner.poll_interval_seconds, 600);
}

#[test]
fn planner_section_rejected() {
    // Not a section.
    assert!(load_config_text("planner: 5\n").is_err());
    // Unknown subkey.
    assert!(load_config_text("planner:\n  bogus: 1\n").is_err());
    // A zero interval would spin the loop with no pause.
    assert!(load_config_text("planner:\n  poll_interval_seconds: 0\n").is_err());
    assert!(load_config_text("planner:\n  poll_interval_seconds: -1\n").is_err());
    // Wrong type.
    assert!(load_config_text("planner:\n  poll_interval_seconds: often\n").is_err());
    // Duplicate subkey.
    assert!(
        load_config_text("planner:\n  poll_interval_seconds: 60\n  poll_interval_seconds: 120\n")
            .is_err()
    );
}

#[test]
fn agent_absent_by_default() {
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.agent, None);
    assert!(!cfg.agent_configured());
    // Dry-run passes without agent config; live refuses.
    assert!(cfg.require_agent_for_live(false).is_ok());
    assert!(cfg.require_agent_for_live(true).is_err());
}

#[test]
fn agent_section_parses() {
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    let agent = cfg.agent.clone().unwrap();
    assert_eq!(agent.command, "opencode");
    assert_eq!(agent.model, "test-model");
    assert_eq!(agent.container_image, "localhost/freshcrab-worker:latest");
    assert_eq!(agent.workdir_root, "/srv/freshcrab/runs");
    assert_eq!(agent.max_run_secs, 6 * 60 * 60);
    assert_eq!(agent.muse_claim_window_secs, 20 * 60);
    assert_eq!(agent.external_claim_window_secs, 20 * 60);
    assert_eq!(agent.claim_window_secs(AgentBackend::Muse), 20 * 60);
    assert_eq!(agent.claim_window_secs(AgentBackend::External), 20 * 60);
    assert!(cfg.agent_configured());
    assert!(cfg.require_agent_for_live(true).is_ok());
    // Command and backstop override.
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  command: opencode\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: 3600\n",
    )
    .unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().max_run_secs, 3600);
    // Claim windows override per backend.
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  muse_claim_window_secs: 300\n  external_claim_window_secs: 1800\n",
    )
    .unwrap();
    let agent = cfg.agent.as_ref().unwrap();
    assert_eq!(agent.muse_claim_window_secs, 300);
    assert_eq!(agent.external_claim_window_secs, 1800);
    assert_eq!(agent.claim_window_secs(AgentBackend::Muse), 300);
    assert_eq!(agent.claim_window_secs(AgentBackend::External), 1800);
    // A zero window is rejected at load, not late in the check.
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  muse_claim_window_secs: 0\n",
    )
    .is_err());
    // An empty section means not configured.
    let cfg = load_config_text("agent:\n").unwrap();
    assert_eq!(cfg.agent, None);
}

#[test]
fn agent_egress_allowlist_required_for_container_backends() {
    let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n";
    // opencode (the default) and auto refuse an absent or
    // empty allowlist: the worker and daemon-grader
    // containers have no network and the proxy is their
    // only egress.
    for text in [
        base.to_string(),
        format!("{base}  egress_allowlist:\n"),
        base.replace("agent:\n", "agent:\n  backend: auto\n"),
    ] {
        let err = load_config_text(&text).unwrap_err();
        assert!(err.to_string().contains("agent egress_allowlist: required"));
        assert!(
            err.to_string()
                .contains("auto (the worker and daemon-grader containers"),
            "single-spaced error: {err}"
        );
    }
    // Entries parse, normalize, and dedupe.
    let cfg = load_config_text(&format!(
        "{base}  egress_allowlist:\n    - api.anthropic.com\n    - '*.Example.com'\n    - downloads.example.org:80\n    - API.anthropic.com.\n"
    ))
    .unwrap();
    let rendered: Vec<String> = cfg
        .agent
        .as_ref()
        .unwrap()
        .egress_allowlist
        .iter()
        .map(|entry| entry.to_string())
        .collect();
    assert_eq!(
        rendered,
        vec![
            "api.anthropic.com",
            "*.example.com",
            "downloads.example.org:80"
        ]
    );
    // A bad entry fails at load on any backend, handover
    // included; a handover backend needs no list at all.
    // A credential pasted as an entry never echoes in the
    // load error, like every other validator echo.
    for bad in [
        "https://user:SECRETVALUE@api.example.com/x",
        "api.example.com:SECRETVALUE",
    ] {
        let err =
            load_config_text(&format!("{base}  egress_allowlist:\n    - '{bad}'\n")).unwrap_err();
        assert!(!err.to_string().contains("SECRETVALUE"), "{err}");
    }
    for bad in [
        "localhost",
        "127.0.0.1",
        "https://example.com",
        "example.com:0",
    ] {
        let err =
            load_config_text(&format!("{base}  egress_allowlist:\n    - '{bad}'\n")).unwrap_err();
        assert!(err.to_string().contains("agent egress_allowlist"), "{bad}");
    }
    assert!(
        load_config_text(
            "agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n"
        )
        .is_ok()
    );
    let err = load_config_text("agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n  egress_allowlist:\n    - localhost\n")
        .unwrap_err();
    assert!(err.to_string().contains("agent egress_allowlist"));
    // A non-list value fails as a list error.
    assert!(load_config_text(&format!("{base}  egress_allowlist: api.example.com\n")).is_err());
}

#[test]
fn agent_handover_fallback_fields_require_egress_allowlist() {
    // A handover backend carrying a valid model, image, and
    // workdir configured the opencode fallback before the
    // allowlist existed; without one that fallback is gone,
    // so load refuses instead of silently selecting the
    // dry-run executor on a watcher outage.
    for backend in ["muse", "external"] {
        let grader = if backend == "external" {
            "  grader_prefix: skill-changes-review\n"
        } else {
            ""
        };
        for allowlist in ["", "  egress_allowlist:\n"] {
            let err = load_config_text(&format!(
                "agent:\n  backend: {backend}\n{grader}  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n{allowlist}"
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains("agent egress_allowlist: required"),
                "{backend}: {err}"
            );
            assert!(
                err.to_string().contains("opencode fallback"),
                "{backend}: {err}"
            );
        }
        // Priced: the fallback fields also configure the
        // daemon grader under the default opencode command.
        let cfg = load_config_text(&format!(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n{grader}  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        ))
        .unwrap();
        assert!(cfg.agent.as_ref().unwrap().opencode_configured());
    }
    // Handover-only setups stay valid: no fallback fields,
    // partial fields, and a model shape that never selected
    // the fallback all load without a list.
    for text in [
        "agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n",
        "agent:\n  backend: external\n  container_image: localhost/freshcrab-worker:latest\n  grader_prefix: skill-changes-review\n",
        "agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n  model: test-model\n",
        "agent:\n  backend: muse\n  model: 'test model'\n  container_image: img\n  workdir_root: /srv/freshcrab/runs\n",
        "agent:\n  backend: muse\n  model: '   '\n  container_image: img\n  workdir_root: /srv/freshcrab/runs\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        assert!(!cfg.agent.as_ref().unwrap().opencode_configured(), "{text}");
    }
}

#[test]
fn agent_backend_defaults_to_opencode() {
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Opencode);
}

#[test]
fn agent_blank_values_trimmed_or_rejected() {
    let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
    // A whitespace-only command reads as empty and means the default.
    let cfg = load_config_text(&base.replace("agent:\n", "agent:\n  command: '   '\n")).unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().command, "opencode");
    // A whitespace-only image or workdir is rejected at load,
    // not late in the spawner.
    assert!(
        load_config_text(&base.replace(
            "container_image: localhost/freshcrab-worker:latest",
            "container_image: '   '",
        ))
        .is_err()
    );
    assert!(
        load_config_text(
            &base.replace("workdir_root: /srv/freshcrab/runs", "workdir_root: '   '",)
        )
        .is_err()
    );
    // Padded values are stored trimmed.
    let cfg = load_config_text(&base.replace(
        "container_image: localhost/freshcrab-worker:latest",
        "container_image: '  localhost/freshcrab-worker:latest  '",
    ))
    .unwrap();
    assert_eq!(
        cfg.agent.as_ref().unwrap().container_image,
        "localhost/freshcrab-worker:latest"
    );
}

#[test]
fn agent_whitespace_only_model_is_not_opencode_configured() {
    // A whitespace-only model in a `muse` section is stored
    // verbatim (the Muse backend needs no model, so load does
    // not reject it), but it must not select the opencode
    // fallback: the spawner gates on trim().is_empty() and
    // would fail fast there instead of refusing cleanly.
    let blank = " ".repeat(3);
    let cfg = load_config_text(&format!(
        "agent:\n  backend: muse\n  model: '{blank}'\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    ))
    .unwrap();
    let agent = cfg.agent.as_ref().unwrap();
    assert_eq!(agent.model, blank);
    assert!(!agent.opencode_configured());
}

#[test]
fn agent_unpriceable_model_shape_is_not_opencode_configured() {
    // Under `muse` the model passes load unvalidated, so a
    // muse-configured model with the load-time shape
    // violation (whitespace, `:`, `=`) must not select the
    // opencode fallback: the spawner would die on it instead
    // of refusing cleanly.
    for model in ["test model", "a:b", "a=b"] {
        let cfg = load_config_text(&format!(
            "agent:\n  backend: muse\n  model: '{model}'\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
        ))
        .unwrap();
        let agent = cfg.agent.as_ref().unwrap();
        assert_eq!(agent.model, model);
        assert!(
            !agent.opencode_configured(),
            "model {model:?} must not select the opencode fallback"
        );
    }
    // A well-shaped priced model still selects the fallback.
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    assert!(cfg.agent.as_ref().unwrap().opencode_configured());
}

#[test]
fn grader_configured_requires_the_opencode_command() {
    // The grader spec drives opencode CLI flags on the
    // configured command: a handover command with the
    // container fields set must not spawn as a grader.
    let base = "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
    // The grader meters a nonzero estimate at the agent
    // model's price even under a handover backend; both
    // estimates zero needs no price (pinned in
    // `grader_price_required_only_for_a_nonzero_estimate`).
    let unpriced = "agent:\n  backend: muse\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
    let cfg = load_config_text(unpriced).unwrap();
    assert!(cfg.agent.as_ref().unwrap().grader_configured());
    let cfg = load_config_text(base).unwrap();
    assert!(
        cfg.agent.as_ref().unwrap().grader_configured(),
        "default command is opencode"
    );
    for command in ["/usr/local/bin/opencode", "opencode"] {
        let cfg = load_config_text(&format!("{base}  command: {command}\n")).unwrap();
        assert!(cfg.agent.as_ref().unwrap().grader_configured(), "{command}");
    }
    for command in ["muse", "external-watcher", "opencode run"] {
        let cfg = load_config_text(&format!("{base}  command: '{command}'\n")).unwrap();
        let agent = cfg.agent.as_ref().unwrap();
        assert!(agent.opencode_configured(), "{command}");
        assert!(!agent.grader_configured(), "{command}");
    }
}

#[test]
fn container_backend_wrapper_command_fails_at_load() {
    // A container backend requires the daemon grader, and
    // the grader drives the opencode CLI on the configured
    // command: a wrapper loads no longer, instead of
    // selecting the unavailable grader on every fresh
    // grade. A path ending in opencode is the same
    // command and loads.
    for backend in ["opencode", "auto"] {
        let base = format!(
            "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        );
        for command in [
            "opencode-wrapper",
            "/usr/local/bin/opencode-wrapper",
            "opencode run",
        ] {
            let err = load_config_text(&format!("{base}  command: '{command}'\n")).unwrap_err();
            assert!(
                err.to_string().contains("daemon grader"),
                "{backend} {command}: {err}"
            );
        }
        let cfg = load_config_text(&format!("{base}  command: /usr/local/bin/opencode\n")).unwrap();
        assert!(
            cfg.agent.as_ref().unwrap().grader_configured(),
            "{backend}: a path ending in opencode grades"
        );
    }
}

#[test]
fn grader_price_required_only_for_a_nonzero_estimate() {
    // Both action-unit estimates zero: `check_grader`
    // reserves nothing and recording needs no price, so a
    // handover config whose grader model is unpriced
    // loads and the grader still configures.
    let zero = "agent:\n  backend: muse\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
    let cfg = load_config_text(zero).unwrap();
    assert!(cfg.agent.as_ref().unwrap().grader_configured());
    // A nonzero estimate (either side) reserves and
    // meters at the grader model's price: unpriced fails
    // at load even though the action-unit model itself
    // is priced.
    for estimate in [
        "  action_unit_estimate_input_tokens: 10\n",
        "  action_unit_estimate_output_tokens: 10\n",
    ] {
        let nonzero = format!(
            "observer:\n  prices:\n    - action-model=1.00:2.00\n  action_unit_model: action-model\n{estimate}agent:\n  backend: muse\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        );
        let err = load_config_text(&nonzero).unwrap_err();
        assert!(err.to_string().contains("daemon grader model"), "{err}");
    }
    // The opencode backend's own price requirement is
    // independent of the estimate: zero estimates do not
    // waive it.
    let opencode = "agent:\n  model: grader-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n";
    let err = load_config_text(opencode).unwrap_err();
    assert!(
        err.to_string()
            .contains("no price configured for model \"grader-model\""),
        "{err}"
    );
}

#[test]
fn agent_backend_auto_requires_opencode_fields() {
    // `auto` needs the opencode path available as a fallback:
    // a bare `backend: auto` section is rejected at load,
    // like a bare opencode section.
    let err = load_config_text("agent:\n  backend: auto\n").unwrap_err();
    assert!(err.to_string().contains("agent model"), "{err}");
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: auto\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    let agent = cfg.agent.clone().unwrap();
    assert_eq!(agent.backend, AgentBackend::Auto);
    assert!(agent.opencode_configured());
    assert!(cfg.require_agent_for_live(true).is_ok());
    // A Muse section with only the container image leaves the
    // fallback unavailable by construction.
    let cfg = load_config_text(
        "agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n",
    )
    .unwrap();
    assert!(!cfg.agent.as_ref().unwrap().opencode_configured());
}

#[test]
fn agent_backend_muse_needs_an_image_but_no_model() {
    // The Muse backend prices nothing and needs no workdir,
    // but the daemon cleans specs in the container image:
    // a bare `backend: muse` section refuses at load, and
    // image-only is a complete handover-only config (no
    // opencode fallback, no egress requirement).
    let err = load_config_text("agent:\n  backend: muse\n").unwrap_err();
    assert!(err.to_string().contains("agent container_image"), "{err}");
    let cfg = load_config_text(
        "agent:\n  backend: muse\n  container_image: localhost/freshcrab-worker:latest\n",
    )
    .unwrap();
    let agent = cfg.agent.clone().unwrap();
    assert_eq!(agent.backend, AgentBackend::Muse);
    assert_eq!(agent.model, "");
    assert_eq!(agent.container_image, "localhost/freshcrab-worker:latest");
    assert!(!agent.opencode_configured());
    assert_eq!(agent.workdir_root, "");
    assert_eq!(agent.max_run_secs, 6 * 60 * 60);
    assert!(cfg.require_agent_for_live(true).is_ok());
    // An explicit opencode is the same as the default.
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: opencode\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Opencode);
    // auto needs the opencode path available, like opencode.
    assert!(load_config_text("agent:\n  backend: auto\n").is_err());
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: auto\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n",
    )
    .unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::Auto);
    // Unknown backend, wrong type.
    assert!(load_config_text("agent:\n  backend: carrier-pigeon\n").is_err());
    assert!(load_config_text("agent:\n  backend: 7\n").is_err());
}

#[test]
fn agent_backend_external_needs_a_grader_prefix_and_an_image() {
    // The external backend spawns no worker container and
    // prices nothing, like Muse — but the daemon cleans
    // specs in the container image and it needs the
    // review-agent identity, so a bare `backend: external`
    // section fails at load (image first), and image-only
    // fails naming the grader prefix, instead of handing
    // over a run no grader is bound to.
    let err = load_config_text("agent:\n  backend: external\n").unwrap_err();
    assert!(err.to_string().contains("agent container_image"), "{err}");
    let err = load_config_text(
        "agent:\n  backend: external\n  container_image: localhost/freshcrab-worker:latest\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("grader_prefix"), "{err}");
    let cfg =
        load_config_text("agent:\n  backend: external\n  container_image: localhost/freshcrab-worker:latest\n  grader_prefix: skill-changes-review\n")
            .unwrap();
    let agent = cfg.agent.clone().unwrap();
    assert_eq!(agent.backend, AgentBackend::External);
    assert_eq!(agent.model, "");
    assert_eq!(agent.container_image, "localhost/freshcrab-worker:latest");
    assert_eq!(agent.workdir_root, "");
    assert_eq!(agent.grader_prefix.as_deref(), Some("skill-changes-review"));
    assert!(!agent.opencode_configured());
    assert!(cfg.require_agent_for_live(true).is_ok());
}

#[test]
fn agent_backend_external_rejects_an_unrenderable_grader_prefix() {
    // A prefix that cannot render as `{prefix}:{run_id}`
    // fails at load: blank, whitespace, or a `:` in it.
    for prefix in ["", "   ", "has space", "has:colon"] {
        let err = load_config_text(&format!(
            "agent:\n  backend: external\n  container_image: localhost/freshcrab-worker:latest\n  grader_prefix: '{prefix}'\n",
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("grader_prefix"),
            "prefix {prefix:?}: {err}"
        );
    }
}

#[test]
fn agent_backend_external_spelling() {
    // The config spelling round-trips: `external` parses,
    // and `as_str` spells it back.
    assert_eq!(AgentBackend::External.as_str(), "external");
    let cfg =
        load_config_text("agent:\n  backend: external\n  container_image: localhost/freshcrab-worker:latest\n  grader_prefix: skill-changes-review\n")
            .unwrap();
    assert_eq!(cfg.agent.as_ref().unwrap().backend, AgentBackend::External);
}

#[test]
fn absolute_path_keeps_absolute_and_resolves_relative() {
    // The handover file carries the daemon's config and
    // queue paths for a watcher whose cwd is not the
    // daemon's, so they must be absolute. An absolute path
    // passes through; a relative one resolves against the
    // current directory.
    assert_eq!(
        crate::absolute_path("/srv/freshcrab/config.yaml")
            .to_str()
            .unwrap(),
        "/srv/freshcrab/config.yaml"
    );
    assert_eq!(
        crate::absolute_path("config.yaml"),
        std::env::current_dir().unwrap().join("config.yaml")
    );
    // An empty input stays empty: it is not resolved
    // against the working directory, so the caller's
    // absolute check refuses it instead of handing out the
    // cwd as the config or queue path.
    assert!(crate::absolute_path("").as_os_str().is_empty());
}

#[test]
fn agent_section_rejected() {
    // Not a section.
    assert!(load_config_text("agent: opencode\n").is_err());
    // Unknown subkey.
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  bogus: 1\n"
    )
    .is_err());
    // A present section needs a model, an image, and a workdir.
    assert!(load_config_text(
        "agent:\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
    )
    .is_err());
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
    )
    .is_err());
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n"
    )
    .is_err());
    // The model must have a price entry, or the spend cannot be
    // accounted — the same fail-fast rule as the observer's
    // action-unit model.
    assert!(load_config_text(
        "agent:\n  model: unpriced-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
    )
    .is_err());
    // A model name with whitespace cannot be priced.
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: \"test model\"\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
    )
    .is_err());
    // A zero backstop would kill every run at once.
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: 0\n"
    )
    .is_err());
    // Wrong type.
    assert!(load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n  max_run_secs: soon\n"
    )
    .is_err());
}

#[test]
fn indented_key_outside_observer_rejected() {
    assert!(load_config_text("packages:\n  - foo\n  stray: 1\n").is_err());
}

#[test]
fn priority_overrides_parse() {
    let cfg = load_config_text(
        "priority_overrides:\n  - vim:security\n  - obs:123:hotfix\n  - gitea:owner/repo#1:routine\n",
    )
    .unwrap();
    assert_eq!(
        cfg.priority_overrides,
        vec![
            PriorityOverride {
                handle: "vim".to_string(),
                priority: Priority::Security,
            },
            PriorityOverride {
                handle: "obs:123".to_string(),
                priority: Priority::Hotfix,
            },
            PriorityOverride {
                handle: "gitea:owner/repo#1".to_string(),
                priority: Priority::Routine,
            },
        ]
    );
    // A duplicate handle is dropped, first-seen wins.
    let cfg = load_config_text("priority_overrides:\n  - vim:security\n  - vim:routine\n").unwrap();
    assert_eq!(cfg.priority_overrides.len(), 1);
    assert_eq!(cfg.priority_overrides[0].priority, Priority::Security);
    // A bad priority word, a missing colon, and a handle with
    // whitespace all fail at load.
    assert!(load_config_text("priority_overrides:\n  - vim:urgent\n").is_err());
    assert!(load_config_text("priority_overrides:\n  - vim\n").is_err());
    assert!(load_config_text("priority_overrides:\n  - my pkg:security\n").is_err());
    // Empty list is the default.
    assert!(load_config_text("").unwrap().priority_overrides.is_empty());
}

#[test]
fn package_overrides_parse() {
    let cfg = load_config_text(
        "packages:\n  - foo\n  - bar\n  - ffmpeg-4\n  - rust\n  - requests\n  - qux\n  - skipped\n  - both\npackage_overrides:\n  foo:\n    pin: 4.7.1\n  bar:\n    lockstep_with: foo\n  ffmpeg-4:\n    pin: 4.7\n  rust:\n    track:\n      forge: github\n      repo: rust-lang/rust\n      tag_prefix: rust-v\n  requests:\n    track:\n      registry: pypi\n  qux:\n    track:\n      tag_regex: ^qux-v\n  skipped:\n    skip: deliberately pinned upstream\n  both:\n    skip: skip wins over the pin\n    pin: 1.0\n",
    )
    .unwrap();
    assert_eq!(
        cfg.package_overrides,
        vec![
            PackageOverride {
                package: "foo".to_string(),
                track: None,
                pin: Some("4.7.1".to_string()),
                lockstep_with: None,
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "bar".to_string(),
                track: None,
                pin: None,
                lockstep_with: Some("foo".to_string()),
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "ffmpeg-4".to_string(),
                track: None,
                pin: Some("4.7".to_string()),
                lockstep_with: None,
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "rust".to_string(),
                track: Some(Track {
                    registry: None,
                    forge: Some("github".to_string()),
                    repo: Some("rust-lang/rust".to_string()),
                    tag_prefix: Some("rust-v".to_string()),
                    tag_regex: None,
                }),
                pin: None,
                lockstep_with: None,
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "requests".to_string(),
                track: Some(Track {
                    registry: Some("pypi".to_string()),
                    forge: None,
                    repo: None,
                    tag_prefix: None,
                    tag_regex: None,
                }),
                pin: None,
                lockstep_with: None,
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "qux".to_string(),
                track: Some(Track {
                    registry: None,
                    forge: None,
                    repo: None,
                    tag_prefix: None,
                    tag_regex: Some("^qux-v".to_string()),
                }),
                pin: None,
                lockstep_with: None,
                skip: None,
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "skipped".to_string(),
                track: None,
                pin: None,
                lockstep_with: None,
                skip: Some("deliberately pinned upstream".to_string()),
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
            PackageOverride {
                package: "both".to_string(),
                track: None,
                pin: Some("1.0".to_string()),
                lockstep_with: None,
                skip: Some("skip wins over the pin".to_string()),
                source_binaries_allow: Vec::new(),
                soname_removal_allow: Vec::new(),
            },
        ]
    );
    // A bare `4.7` pin parses as a YAML float and still loads.
    assert_eq!(
        cfg.package_override("ffmpeg-4").unwrap().pin.as_deref(),
        Some("4.7")
    );
    assert!(cfg.package_override("missing").is_none());
    // With no watch list, any valid lockstep partner loads: the
    // load cannot know the Factory list, so the sweep notes at
    // runtime when the partner has no surviving entry.
    let cfg = load_config_text("package_overrides:\n  foo:\n    lockstep_with: baz\n").unwrap();
    assert_eq!(
        cfg.package_overrides[0].lockstep_with.as_deref(),
        Some("baz")
    );
    // Empty section is the default.
    assert!(load_config_text("").unwrap().package_overrides.is_empty());
}

#[test]
fn package_overrides_in_the_middle_of_the_config_loads() {
    // The section must not swallow top-level keys after it:
    // the section state resets on an indent-0 line, so
    // `package_overrides:` anywhere but last still loads,
    // including the runbook example (which puts
    // `concurrency:` after the section).
    // The runbook's own shape: packages, exclusions, the
    // section, then top-level keys.
    let cfg = load_config_text(
        "packages:\n  - foo\n  - bar\n  - ffmpeg-4\nexclusions:\n  - gcc\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  ffmpeg-4:\n    pin: 4.7.1\nconcurrency: 4\ndaily_sr_cap: 20\n",
    )
    .unwrap();
    assert_eq!(cfg.concurrency, 4);
    assert_eq!(cfg.daily_sr_cap, Some(20));
    assert_eq!(cfg.package_overrides.len(), 2);
    assert_eq!(
        cfg.packages,
        vec!["foo".to_string(), "bar".to_string(), "ffmpeg-4".to_string()]
    );
}

#[test]
fn package_overrides_followed_by_a_top_level_list_loads() {
    // Same stale-state class as the key case, via the
    // list-item branch: a top-level list after the section
    // must parse as a list, not error as a section item. The
    // items sit at indent 0, so the section state has to reset
    // before the list-item branch runs.
    let cfg =
        load_config_text("package_overrides:\n  foo:\n    pin: 1.0\npackages:\n- foo\n- bar\n")
            .unwrap();
    assert_eq!(cfg.packages, vec!["foo".to_string(), "bar".to_string()]);
    assert_eq!(cfg.package_overrides.len(), 1);
}

#[test]
fn runbook_example_config_loads() {
    // The runbook's worked example is a whole config with
    // `package_overrides:` in the middle and top-level keys
    // after it: it must load as a whole, not just parse. The
    // example's packages list names every overridden package,
    // so the watch-list membership check passes too.
    let runbook = include_str!("../../docs/runbook.md");
    let start = runbook.find("```yaml").expect("runbook example block") + "```yaml".len();
    let rest = &runbook[start..];
    let end = rest.find("\n```").expect("runbook example block end");
    let cfg = load_config_text(rest[..end].trim_start_matches('\n')).unwrap();
    assert_eq!(cfg.concurrency, 4);
    assert_eq!(cfg.package_overrides.len(), 8);
}

#[test]
fn soname_removal_allow_parses_and_rejects() {
    // The allowlist alone is a valid override, combines
    // with other fields in either order, and the section
    // keeps parsing after the list (next package,
    // top-level key). Entries are exact judged sonames,
    // qualifiers kept.
    let cfg = load_config_text(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n      - libbar.so.3(V1)(64bit)\n    pin: 1.0\n  bar:\n    pin: 2.0\n    soname_removal_allow:\n      - libbaz.so()(32bit)\nconcurrency: 4\n",
    )
    .unwrap();
    assert_eq!(
        cfg.package_override("foo").unwrap().soname_removal_allow,
        vec![
            "libfoo.so.1()(64bit)".to_string(),
            "libbar.so.3(V1)(64bit)".to_string()
        ]
    );
    assert_eq!(
        cfg.package_override("bar").unwrap().soname_removal_allow,
        vec!["libbaz.so()(32bit)".to_string()]
    );
    assert_eq!(cfg.concurrency, 4);
    // The list composes with a `track:` map in either
    // order, and comments/blank lines inside it load.
    for text in [
        "package_overrides:\n  foo:\n    track:\n      registry: pypi\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      # gone upstream\n      - libfoo.so.1()(64bit)\n\n    track:\n      registry: pypi\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let entry = cfg.package_override("foo").unwrap();
        assert_eq!(
            entry.soname_removal_allow,
            vec!["libfoo.so.1()(64bit)".to_string()]
        );
        assert!(entry.track.is_some());
    }
    // Malformed, duplicate and dead entries fail load: an
    // entry the judge never sees (a bare devel symlink
    // name, a path, a glob, a non-numeric suffix) would
    // exempt nothing and must not load silently.
    for text in [
        "package_overrides:\n  foo:\n    soname_removal_allow:\n    pin: 1.0\n",
        "package_overrides:\n  foo:\n    soname_removal_allow: libfoo.so.1()(64bit)\n",
        "package_overrides:\n  foo:\n    soname_removal_allow: null\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.1()(64bit)\n      - libfoo.so.1()(64bit)\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"libfoo.so.*\"\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"/usr/lib64/libfoo.so.1\"\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - libfoo.so.txt\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"libfoo.so.1 (64bit)\"\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - \"\"\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      - 123\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n      libfoo.so.1: 1\n",
        "package_overrides:\n  foo:\n    soname_removal_allow:\n    - libfoo.so.1()(64bit)\n",
    ] {
        assert!(load_config_text(text).is_err(), "{text:?} must not load");
    }
}

#[test]
fn package_overrides_rejects_unwatched_package() {
    // A typo'd override name loads fine and silently never
    // applies when the watch list names packages: it must
    // fail load, like a lockstep partner outside the list.
    assert!(
        load_config_text("packages:\n  - ffmpeg-4\npackage_overrides:\n  ffmpeg4:\n    pin: 1.0\n")
            .is_err()
    );
    // With no watch list the load cannot know the Factory
    // list, so any valid name passes.
    assert!(load_config_text("package_overrides:\n  ffmpeg4:\n    pin: 1.0\n").is_ok());
}

#[test]
fn package_overrides_rejects_excluded_package() {
    // An override on an excluded package would load fine and
    // silently never apply (watched() is false for exclusions,
    // and the pipeline filters by it before check_packages) —
    // the same failure mode the lockstep-partner check already
    // rejects. Symmetric with the partner check.
    let err = load_config_text(
        "exclusions:\n  - foo\npackage_overrides:\n  foo:\n    track:\n      registry: pypi\n",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("excluded"),
        "error names the exclusion: {err}"
    );
}

#[test]
fn unquoted_trailing_zero_pin_loses_spelling() {
    // A bare `4.70` parses as a YAML float, not a string: the
    // spelling is lost at parse time (yaml_serde keeps only
    // the f64), so the pin reads "4.7". Quote pins like 4.70.
    // The queue-time note names the effective pin, so the loss
    // is visible, not silent.
    let cfg = load_config_text("package_overrides:\n  foo:\n    pin: 4.70\n").unwrap();
    assert_eq!(
        cfg.package_override("foo").unwrap().pin.as_deref(),
        Some("4.7")
    );
}

#[test]
fn package_overrides_rejects_unknown_keys() {
    // Unknown override key.
    assert!(load_config_text("package_overrides:\n  foo:\n    bogus: 1\n").is_err());
    // Unknown track key.
    assert!(load_config_text("package_overrides:\n  foo:\n    track:\n      bogus: x\n").is_err());
    // A near-miss top-level key is still the allowlist's job.
    assert!(load_config_text("package_override:\n  foo:\n    pin: 1.0\n").is_err());
}

#[test]
fn source_binaries_allow_parses_and_rejects() {
    // The allowlist alone is a valid override, combines with
    // other fields in either order, and the section keeps
    // parsing after the list (next package, top-level key).
    let cfg = load_config_text(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware.bin\n      - blob.fw\n    pin: 1.0\n  bar:\n    pin: 2.0\n    source_binaries_allow:\n      - only.mo\nconcurrency: 4\n",
    )
    .unwrap();
    assert_eq!(
        cfg.package_override("foo").unwrap().source_binaries_allow,
        vec!["firmware.bin".to_string(), "blob.fw".to_string()]
    );
    assert_eq!(
        cfg.package_override("bar").unwrap().source_binaries_allow,
        vec!["only.mo".to_string()]
    );
    assert_eq!(cfg.concurrency, 4);
    // The list composes with a `track:` map in either
    // order, and comments/blank lines inside it load.
    for text in [
        "package_overrides:\n  foo:\n    track:\n      registry: pypi\n    source_binaries_allow:\n      - firmware.bin\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      # shipped blob\n      - firmware.bin\n\n    track:\n      registry: pypi\n",
    ] {
        let cfg = load_config_text(text).unwrap();
        let entry = cfg.package_override("foo").unwrap();
        assert_eq!(
            entry.source_binaries_allow,
            vec!["firmware.bin".to_string()]
        );
        assert!(entry.track.is_some());
    }
    // A colon in an exact file name is a name, not a mapping.
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware:blob.bin\n"
        )
        .is_ok()
    );
    // Empty list, scalar value, duplicates, paths, globs,
    // empty/blank names, and non-string items all fail load.
    for text in [
        "package_overrides:\n  foo:\n    source_binaries_allow:\n    pin: 1.0\n",
        "package_overrides:\n  foo:\n    source_binaries_allow: firmware.bin\n",
        "package_overrides:\n  foo:\n    source_binaries_allow: null\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - firmware.bin\n      - firmware.bin\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - sub/firmware.bin\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"sub\\\\firmware.bin\"\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"firmware\\n.bin\"\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"*.bin\"\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - \"\"\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - 123\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      firmware.bin: 1\n",
        "package_overrides:\n  foo:\n    source_binaries_allow:\n    - firmware.bin\n",
    ] {
        assert!(load_config_text(text).is_err(), "{text:?} must fail load");
    }
    // Dead entries fail load too: listing metadata the scan
    // never judges, the service-generated form (the leg
    // matches the plain name), and names that are not
    // prebuilt binary artifacts at all exempt nothing.
    for name in [
        "_link",
        "_aggregate",
        "_service",
        "_service:download_files:firmware.bin",
        "_service:download_files:_link",
        "foo.spec",
        "foo-2.0.tar.gz",
        "firmware.hex",
        "notes.txt",
    ] {
        let text =
            format!("package_overrides:\n  foo:\n    source_binaries_allow:\n      - {name}\n");
        assert!(load_config_text(&text).is_err(), "{name:?} must fail load");
    }
    // The generated form points at the plain name to list.
    let err = load_config_text(
        "package_overrides:\n  foo:\n    source_binaries_allow:\n      - _service:download_files:firmware.bin\n",
    )
    .unwrap_err();
    assert!(
        err.0.contains("plain file name") && err.0.contains("firmware.bin"),
        "{err}"
    );
    // A generated metadata/non-artifact name is dead in
    // plain form too: the diagnostic says remove it, never
    // recommends listing a name validation then rejects.
    for name in [
        "_service:download_files:_link",
        "_service:download_files:notes.txt",
    ] {
        let text =
            format!("package_overrides:\n  foo:\n    source_binaries_allow:\n      - {name}\n");
        let err = load_config_text(&text).unwrap_err();
        assert!(
            err.0.contains("remove the entry") && !err.0.contains("list the plain"),
            "{name}: {err}"
        );
    }
    // A misindented allowlist item names the required
    // indentation, for both allowlist fields.
    for field in ["source_binaries_allow", "soname_removal_allow"] {
        let text = format!("package_overrides:\n  foo:\n    {field}:\n    - firmware.bin\n");
        let err = load_config_text(&text).unwrap_err();
        assert!(
            err.0.contains("allowlist items must be indented 6 spaces"),
            "{field}: {err}"
        );
    }
}

#[test]
fn package_overrides_rejects_malformed() {
    // An override that names no field.
    assert!(load_config_text("package_overrides:\n  foo:\n").is_err());
    // A track that names no field.
    assert!(load_config_text("package_overrides:\n  foo:\n    track:\n").is_err());
    // An empty skip reason.
    assert!(load_config_text("package_overrides:\n  foo:\n    skip: \"\"\n").is_err());
    // A bad regex.
    assert!(
        load_config_text("package_overrides:\n  foo:\n    track:\n      tag_regex: \"[\"\n")
            .is_err()
    );
    // An unknown registry.
    assert!(
        load_config_text("package_overrides:\n  foo:\n    track:\n      registry: bogus\n")
            .is_err()
    );
    // An unknown forge.
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: gitlab\n      repo: owner/repo\n"
        )
        .is_err()
    );
    // A forge without a repo, and a repo without a forge.
    assert!(
        load_config_text("package_overrides:\n  foo:\n    track:\n      forge: github\n").is_err()
    );
    assert!(
        load_config_text("package_overrides:\n  foo:\n    track:\n      repo: owner/repo\n")
            .is_err()
    );
    // A bad repo shape.
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: not-a-repo\n"
        )
        .is_err()
    );
    // Repo segments the releases checker would reject fail
    // load too: the same grammar, enforced at config load —
    // a `?` would rewrite the checker's request URL, a
    // dot-only segment names no repository, `!` is not a
    // repository-name character.
    assert!(load_config_text(
        "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/repo?per_page=1\n"
    )
    .is_err());
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: ../repo\n"
        )
        .is_err()
    );
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/..\n"
        )
        .is_err()
    );
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: owner/repo!\n"
        )
        .is_err()
    );
    // tag_prefix and tag_regex are alternatives.
    assert!(load_config_text(
        "package_overrides:\n  foo:\n    track:\n      tag_prefix: foo-v\n      tag_regex: ^foo-v\n"
    )
    .is_err());
    // A subdirectory track is known but unsupported.
    assert!(
        load_config_text(
            "package_overrides:\n  foo:\n    track:\n      subdirectory: crates/foo\n"
        )
        .is_err()
    );
    // A package cannot lockstep with itself.
    assert!(
        load_config_text(
            "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: foo\n"
        )
        .is_err()
    );
    // A lockstep partner outside the watch list.
    assert!(
        load_config_text(
            "packages:\n  - foo\npackage_overrides:\n  foo:\n    lockstep_with: baz\n"
        )
        .is_err()
    );
    // A lockstep partner that is excluded.
    assert!(load_config_text(
        "packages:\n  - foo\n  - bar\nexclusions:\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n"
    )
    .is_err());
    // A lockstep partner that is skipped.
    assert!(load_config_text(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  bar:\n    skip: never bump\n"
    )
    .is_err());
    // A pin with whitespace is not a version.
    assert!(load_config_text("package_overrides:\n  foo:\n    pin: \"4.7 beta\"\n").is_err());
    // A package entry must be a mapping, not a scalar.
    assert!(load_config_text("package_overrides:\n  foo: bar\n").is_err());
    // A duplicate package, and a duplicate field.
    assert!(
        load_config_text("package_overrides:\n  foo:\n    pin: 1.0\n  foo:\n    pin: 2.0\n")
            .is_err()
    );
    assert!(load_config_text("package_overrides:\n  foo:\n    pin: 1.0\n    pin: 2.0\n").is_err());
    // A field at package depth is a package key with a value.
    assert!(load_config_text("package_overrides:\n  pin: 1.0\n").is_err());
    // List items are not mappings.
    assert!(load_config_text("package_overrides:\n  - foo\n").is_err());
}

#[test]
fn effective_priority_with_override_reads_the_override_once() {
    let cfg = load_config_text("priority_overrides:\n  - vim:security\n").unwrap();
    assert_eq!(
        cfg.effective_priority_with_override("vim", Priority::Routine),
        (Priority::Security, true)
    );
    assert_eq!(
        cfg.effective_priority_with_override("other", Priority::Routine),
        (Priority::Routine, false)
    );
}

#[test]
fn set_priority_override_stores_and_reads_back() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "").unwrap();
    let stored = set_priority_override(&path, "vim", Priority::Security).unwrap();
    assert_eq!(stored, Priority::Security);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("priority_overrides:"), "config was: {text}");
    assert!(text.contains("vim:security"), "config was: {text}");
    assert_eq!(
        load_config_text(&text).unwrap().priority_override("vim"),
        Some(Priority::Security)
    );
}

#[test]
fn set_priority_override_refuses_a_whitespace_handle_without_touching_the_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "concurrency: 3\n").unwrap();
    assert!(set_priority_override(&path, "my pkg", Priority::Security).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "concurrency: 3\n");
}

#[test]
fn set_priority_override_refuses_an_invalid_result_without_touching_the_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "priority_overrides:\n  - vim:urgent\n").unwrap();
    assert!(set_priority_override(&path, "kernel", Priority::Hotfix).is_err());
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("vim:urgent")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn replace_config_refuses_to_drop_extended_attributes() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "packages: []\n").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    rustix::fs::fsetxattr(
        &file,
        "user.freshcrab_test",
        b"kept",
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    drop(file);
    let err = replace_config(&path, "packages: []\n", "packages: [foo]\n").unwrap_err();
    assert!(err.to_string().contains("extended attributes"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "packages: []\n");
}

#[cfg(target_os = "macos")]
#[test]
fn config_writer_refuses_native_and_inherited_acls() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    replace_config(&path, "# original", "# plain").unwrap();
    let add_acl = |path: &std::path::Path, rule: &str| {
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", rule])
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
    };
    add_acl(&path, "everyone allow read");
    assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "# plain");

    let plain = dir.path().join("plain.yaml");
    fs::write(&plain, "# plain").unwrap();
    add_acl(dir.path(), "everyone allow read,file_inherit");
    assert!(replace_config(&plain, "# plain", "# changed").is_err());
    assert_eq!(fs::read_to_string(plain).unwrap(), "# plain");
}

#[test]
fn kauth_filesec_word_check_covers_empty_flags_and_malformed() {
    use super::validate::kauth_filesec::is_empty;
    // Eleven header words (magic, GUIDs, count, flags), then
    // six words per entry; only magic/count/flags are read.
    let buffer = |entries: u32, flags: u32| {
        let mut words = vec![0_u32; 11 + entries as usize * 6];
        words[0] = 0x012c_c16d;
        words[9] = entries;
        words[10] = flags;
        words
    };
    assert!(is_empty(&buffer(0, 0)).unwrap());
    // Flags alone refuse: unknown bits must not pass as plain.
    assert!(!is_empty(&buffer(0, 1)).unwrap());
    assert!(!is_empty(&buffer(0, 0x8000_0000)).unwrap());
    assert!(!is_empty(&buffer(1, 0)).unwrap());
    // The 128-entry cap itself is a well-formed buffer.
    assert!(!is_empty(&buffer(128, 0)).unwrap());
    for malformed in [
        buffer(129, 0),
        Vec::new(),
        buffer(0, 0)[..10].to_vec(),
        buffer(1, 0)[..11].to_vec(),
        [buffer(0, 0), vec![0_u32; 6]].concat(),
    ] {
        let err = is_empty(&malformed).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    }
    let mut bad_magic = buffer(0, 0);
    bad_magic[0] = 0;
    let err = is_empty(&bad_magic).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
}

#[test]
fn unsafe_code_allow_stays_confined_to_the_macos_acl_module() {
    // `deny` would let any module opt out with a local allow;
    // pin the single exception so a second one fails here.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert_eq!(manifest.matches("unsafe_code = \"deny\"").count(), 1);
    // Also catch combined lint lists naming the lint second,
    // including rustfmt-wrapped lists: scan whitespace-squashed
    // text so line breaks inside the list cannot hide it.
    let needles = [
        concat!("allow(", "unsafe"),
        concat!("expect(", "unsafe"),
        concat!(",", "unsafe_code"),
    ];
    let mut hits = Vec::new();
    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let squashed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                let count: usize = needles.iter().map(|n| squashed.matches(n).count()).sum();
                if count > 0 {
                    hits.push((path.strip_prefix(root).unwrap().to_path_buf(), count));
                }
            }
        }
    }
    hits.sort();
    assert_eq!(
        hits,
        [(std::path::PathBuf::from("src/config/validate.rs"), 1)]
    );
    // The one allow must sit on the macOS ACL module itself,
    // not widened onto a parent module in the same file.
    let validate = std::fs::read_to_string(root.join("src/config/validate.rs")).unwrap();
    let lines: Vec<&str> = validate.lines().collect();
    let allow_at = lines
        .iter()
        .position(|line| needles.iter().any(|n| line.contains(n)))
        .unwrap();
    assert_eq!(
        lines.get(allow_at + 1).map(|line| line.trim()),
        Some("mod macos_acl {")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn config_writer_refuses_extended_access_acl() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    let file = fs::File::open(&path).unwrap();
    // Linux POSIX ACL v2: owner rw, named user r, owning group none, mask r, other none.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 6u16, u32::MAX),
        (2, 4, 65534),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    rustix::fs::fsetxattr(
        &file,
        "system.posix_acl_access",
        &acl,
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "# original");
    assert_eq!(
        rustix::fs::fgetxattr_query(fs::File::open(&path).unwrap(), "system.posix_acl_access")
            .unwrap(),
        acl.len()
    );
    // Only the replacement inherits this ACL; the existing file is plain.
    let plain = dir.path().join("plain.yaml");
    fs::write(&plain, "# plain").unwrap();
    rustix::fs::fsetxattr(
        fs::File::open(dir.path()).unwrap(),
        "system.posix_acl_default",
        &acl,
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    assert!(replace_config(&plain, "# plain", "# changed").is_err());
    assert_eq!(fs::read_to_string(plain).unwrap(), "# plain");
}

#[test]
fn config_fifo_is_rejected_without_waiting_for_a_peer() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    assert!(
        std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(
            load_config(path.to_str().unwrap()).is_err()
                && set_priority_override(&path, "vim", Priority::Security).is_err()
                && replace_config(&path, "", "# new").is_err(),
        )
        .unwrap();
    });
    assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
}

#[test]
fn symlinked_config_loads_but_editors_refuse_it() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let link = dir.path().join("link.yaml");
    fs::write(&path, "packages:\n  - foo\n").unwrap();
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(
        load_config(link.to_str().unwrap()).unwrap().packages,
        ["foo"]
    );
    assert!(read_editable_config(&link).is_err());
    assert!(set_priority_override(&link, "foo", Priority::Security).is_err());
    assert!(link.is_symlink());
    assert_eq!(fs::read_to_string(path).unwrap(), "packages:\n  - foo\n");
}

#[test]
fn config_replacement_preserves_setgid() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o2640)).unwrap();
    replace_config(&path, "# original", "# new").unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o7777,
        0o2640
    );
}

#[test]
fn config_replacement_rejects_stripped_setgid() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o640))
        .unwrap();
    assert!(
        persist_checked_config(&file, &tmp, &path, 0o2640, |tmp, path| {
            crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
        })
        .is_err()
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "# original");
    assert!(!tmp.try_exists().unwrap());
}

#[test]
fn config_replacement_rejects_hardlinked_scratch_and_removes_only_its_name() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let link = dir.path().join("other");
    fs::write(&path, "# original").unwrap();
    let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
    fs::hard_link(&tmp, &link).unwrap();
    let err = persist_checked_config(&file, &tmp, &path, 0o600, |tmp, path| {
        crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
    })
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(fs::read_to_string(path).unwrap(), "# original");
    assert_eq!(fs::read_to_string(link).unwrap(), "# checked");
    assert!(!tmp.try_exists().unwrap());
}

#[test]
fn config_replacement_rejects_swapped_scratch_path() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    let (tmp, file) = crate::atomic::write_private_tmp_file(&path, "# checked").unwrap();
    fs::remove_file(&tmp).unwrap();
    fs::write(&tmp, "# other").unwrap();
    assert!(
        persist_checked_config(&file, &tmp, &path, 0o600, |tmp, path| {
            crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
        })
        .is_err()
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "# original");
    assert_eq!(fs::read_to_string(tmp).unwrap(), "# other");
}

#[test]
fn failed_config_rename_preserves_original_and_cleans_scratch() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    fs::write(&path, "# original").unwrap();
    assert!(
        replace_config_with(&path, "# original", "# new", |tmp, path| {
            assert_eq!(fs::read_to_string(tmp).unwrap(), "# new");
            crate::atomic::rename_tmp_file(tmp, &path.join("not-a-directory")).map(|_| ())
        })
        .is_err()
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "# original");
    assert_eq!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path()).unwrap(),
        ["config.yaml"]
    );
}

#[test]
fn set_priority_override_refuses_a_missing_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("missing.yaml");
    assert!(set_priority_override(&path, "vim", Priority::Security).is_err());
    assert!(!path.exists());
}

#[test]
fn override_line_handle_names_nothing_for_a_whitespace_handle() {
    // The matcher and the validator agree: a line naming a
    // whitespace handle is not an override entry, so the upsert
    // never replaces it in place.
    assert_eq!(override_line_handle("  - \"foo bar:routine\""), None);
    assert_eq!(override_line_handle("  - foo:routine"), Some("foo"));
    assert_eq!(override_line_handle("  - obs:123:hotfix"), Some("obs:123"));
}

#[test]
fn effective_priority_override_wins() {
    let cfg = load_config_text("priority_overrides:\n  - vim:security\n").unwrap();
    assert_eq!(
        cfg.effective_priority("vim", Priority::Routine),
        Priority::Security
    );
    assert_eq!(
        cfg.effective_priority("other", Priority::Routine),
        Priority::Routine
    );
    assert_eq!(cfg.priority_override("vim"), Some(Priority::Security));
    assert_eq!(cfg.priority_override("other"), None);
}

#[test]
fn upsert_priority_override_text() {
    // No list yet: the list is appended at the end of the file.
    let out = upsert_priority_override("", "vim", Priority::Security);
    assert_eq!(out, "priority_overrides:\n  - vim:security\n");
    assert!(load_config_text(&out).is_ok());
    // An existing list gains the entry after its last item,
    // and other keys are untouched.
    let out = upsert_priority_override(
        "concurrency: 3\npriority_overrides:\n  - kernel:hotfix\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "concurrency: 3\npriority_overrides:\n  - kernel:hotfix\n  - vim:security\n"
    );
    assert!(load_config_text(&out).is_ok());
    // Replacing the entry for a handle already listed.
    let out = upsert_priority_override(
        "priority_overrides:\n  - vim:routine\n  - kernel:hotfix\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:\n  - vim:security\n  - kernel:hotfix\n"
    );
    assert!(load_config_text(&out).is_ok());
    // A list followed by another key: the entry goes before
    // the next key, not at the end of the file.
    let out = upsert_priority_override(
        "priority_overrides:\n  - kernel:hotfix\nconcurrency: 3\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:\n  - kernel:hotfix\n  - vim:security\nconcurrency: 3\n"
    );
    assert!(load_config_text(&out).is_ok());
    // A review-ref handle (colons inside) round-trips.
    let out = upsert_priority_override("", "obs:123", Priority::Hotfix);
    assert_eq!(out, "priority_overrides:\n  - obs:123:hotfix\n");
    assert!(load_config_text(&out).is_ok());
    // A hand-written item at another indentation is replaced
    // in place, keeping its indent, not duplicated.
    let out = upsert_priority_override(
        "priority_overrides:\n    - vim:routine\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides:\n    - vim:security\n");
    assert_eq!(
        load_config_text(&out).unwrap().priority_override("vim"),
        Some(Priority::Security)
    );
    // A later duplicate for the handle is dropped with the replace.
    let out = upsert_priority_override(
        "priority_overrides:\n  - vim:routine\n  - kernel:hotfix\n  - vim:hotfix\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:\n  - vim:security\n  - kernel:hotfix\n"
    );
    assert!(load_config_text(&out).is_ok());
    // A 0-indent item is replaced in place too: the list
    // runs past it to the next top-level key.
    let out = upsert_priority_override(
        "priority_overrides:\n- vim:routine\nconcurrency: 3\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides:\n- vim:security\nconcurrency: 3\n");
    assert_eq!(
        load_config_text(&out).unwrap().priority_override("vim"),
        Some(Priority::Security)
    );
    // A handle that prefixes another handle is never confused
    // with it: `gitea` does not replace the
    // `gitea:owner/repo#1` entry.
    let out = upsert_priority_override(
        "priority_overrides:\n  - gitea:owner/repo#1:routine\n",
        "gitea",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:\n  - gitea:owner/repo#1:routine\n  - gitea:security\n"
    );
    let config = load_config_text(&out).unwrap();
    assert_eq!(config.priority_override("gitea"), Some(Priority::Security));
    assert_eq!(
        config.priority_override("gitea:owner/repo#1"),
        Some(Priority::Routine)
    );
    // A header carrying a trailing comment is still found:
    // the upsert replaces in place instead of appending a
    // second list.
    let out = upsert_priority_override(
        "priority_overrides:  # per-package priorities\n  - vim:routine\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:  # per-package priorities\n  - vim:security\n"
    );
    assert!(load_config_text(&out).is_ok());
    // A quoted entry names the same handle: the loader
    // unquotes list items, so the upsert must too.
    let out = upsert_priority_override(
        "priority_overrides:\n  - \"vim:routine\"\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides:\n  - vim:security\n");
    assert_eq!(
        load_config_text(&out).unwrap().priority_override("vim"),
        Some(Priority::Security)
    );
    let out = upsert_priority_override(
        "priority_overrides:\n  - 'vim:routine'\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides:\n  - vim:security\n");
    assert!(load_config_text(&out).is_ok());
    // A 0-indent comment line inside the list does not end
    // it: items below the comment still belong to the list.
    let out = upsert_priority_override(
        "priority_overrides:\n  - kernel:hotfix\n# keep vim low\n  - vim:routine\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "priority_overrides:\n  - kernel:hotfix\n# keep vim low\n  - vim:security\n"
    );
    assert!(load_config_text(&out).is_ok());
    // A space before the colon is still the list header:
    // the loader splits on the first colon and trims the key.
    let out = upsert_priority_override(
        "priority_overrides :\n  - vim:routine\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides :\n  - vim:security\n");
    assert!(load_config_text(&out).is_ok());
    // An indented `priority_overrides:` is an `observer:`
    // subkey, not the top-level list: the upsert leaves it
    // alone and appends the top-level list. (The fixture
    // itself fails load — `priority_overrides` is not an
    // observer key — so only the text is asserted here.)
    let out = upsert_priority_override(
        "observer:\n  priority_overrides:\n    - vim:routine\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(
        out,
        "observer:\n  priority_overrides:\n    - vim:routine\n\npriority_overrides:\n  - vim:security\n"
    );
    // A trailing comment on the replaced entry is kept.
    let out = upsert_priority_override(
        "priority_overrides:\n  - vim:routine  # pinned low\n",
        "vim",
        Priority::Security,
    );
    assert_eq!(out, "priority_overrides:\n  - vim:security  # pinned low\n");
    assert!(load_config_text(&out).is_ok());
}

/// Inputs outside the subset are rejected: the pre-pass and
/// the parser together refuse them.
#[test]
fn subset_rejects_yaml_beyond_the_subset() {
    // Inline flow syntax is not in the subset (runbook).
    assert!(load_config_text("packages: [foo, bar]\n").is_err());
    assert!(load_config_text("observer: {token_cap: 1}\n").is_err());
    // A `+` sign is not an integer in the subset.
    assert!(load_config_text("concurrency: +3\n").is_err());
    // YAML 1.1 booleans are not booleans here.
    assert!(load_config_text("kill_switch: True\n").is_err());
    assert!(load_config_text("kill_switch: TRUE\n").is_err());
    assert!(load_config_text("kill_switch: False\n").is_err());
    // Non-decimal integers are not integers here.
    assert!(load_config_text("concurrency: 0x10\n").is_err());
    assert!(load_config_text("concurrency: 0o17\n").is_err());
    assert!(load_config_text("concurrency: 0b101\n").is_err());
    assert!(load_config_text("concurrency: -0x10\n").is_err());
    // Anchors, aliases, tags and block scalars are not in the subset.
    assert!(load_config_text("concurrency: &a 3\n").is_err());
    assert!(load_config_text("packages:\n  - &a foo\n  - *a\n").is_err());
    assert!(load_config_text("concurrency: !foo 3\n").is_err());
    assert!(load_config_text("home_project: |\n  home:foo\n").is_err());
    // Document markers are not in the subset.
    assert!(load_config_text("---\nconcurrency: 3\n").is_err());
    assert!(load_config_text("concurrency: 3\n...\n").is_err());
    // Quoted keys are not in the subset (the parser reads the
    // quotes as part of the key, so the key is unknown).
    assert!(load_config_text("\"concurrency\": 3\n").is_err());
    // An indented line outside a section is not a continuation:
    // a plain scalar does not fold onto the next line.
    assert!(load_config_text("bugzilla_search: product:openSUSE\n  Tumbleweed\n").is_err());
    // A bare null is not an integer here.
    assert!(load_config_text("concurrency: null\n").is_err());
    // A list entry must be a string, not a number.
    assert!(load_config_text("packages:\n  - 42\n").is_err());
}

/// Continuations and misplaced list items are rejected: a
/// plain scalar never folds onto the next line.
#[test]
fn subset_rejects_continuations_and_misplaced_items() {
    // A plain scalar does not fold onto the next line, inside a
    // section or at the top level.
    assert!(load_config_text("observer:\n  budget_file: foo\n    bar\n").is_err());
    assert!(load_config_text("bugzilla_search: foo\n  - bar\n").is_err());
    // A list item needs a preceding `key:` with no value.
    assert!(load_config_text("- foo\n").is_err());
    assert!(load_config_text("concurrency: 3\n  - foo\n").is_err());
    assert!(load_config_text("observer:\n  - foo\n").is_err());
    // A bare list marker is not an item.
    assert!(load_config_text("packages:\n  -\n").is_err());
    // A line without `key: value` is not a continuation.
    assert!(load_config_text("concurrency: 3\n  Tumbleweed\n").is_err());
}

/// An explicit null is not an empty value: a list/section key
/// with `null` fails, while a bare `key:` still means empty.
#[test]
fn subset_explicit_null_is_not_empty() {
    assert!(load_config_text("packages: null\n").is_err());
    assert!(load_config_text("packages: ~\n").is_err());
    assert!(load_config_text("observer: null\n").is_err());
    assert!(load_config_text("planner: null\n").is_err());
    assert!(load_config_text("observer:\n  prices: null\n").is_err());
    assert!(load_config_text("targets: null\n").is_err());
    // The Jira list keys are covered too: an explicit null
    // must fail, not fall through to a silent empty.
    assert!(load_config_text("jira_assignees: null\n").is_err());
    assert!(load_config_text("jira_projects: null\n").is_err());
    assert!(load_config_text("jira_projects: ~\n").is_err());
    let cfg = load_config_text("packages:\n").unwrap();
    assert!(cfg.packages.is_empty());
    let cfg = load_config_text("observer:\n").unwrap();
    assert_eq!(cfg.observer, ObserverSettings::default());
    // `prices:` with no entries is an empty price list.
    let cfg = load_config_text("observer:\n  prices:\n").unwrap();
    assert!(cfg.observer.model_prices.is_empty());
}

/// Inert YAML is not in the subset: an anchor line on its own
/// and a byte-order mark both fail.
#[test]
fn subset_rejects_inert_yaml() {
    assert!(load_config_text("&a\nconcurrency: 3\n").is_err());
    assert!(load_config_text("\u{feff}concurrency: 3\n").is_err());
}

/// A complex key is rejected. yaml_serde parses a sequence key
/// into a value key, so the rejection comes from the unknown-key
/// check rendering it as a placeholder; the contract is the
/// rejection, not the name.
#[test]
fn subset_complex_keys_are_rejected() {
    assert!(load_config_text("[foo]: 1\n").is_err());
}

/// Scalar keys render as their plain spelling and fail the
/// unknown-key check at the top level; under `package_overrides:`
/// the same spelling is the package name, as it was when mapping
/// keys were strings.
#[test]
fn subset_scalar_keys_render_as_plain_spelling() {
    for text in ["123: 1\n", "true: 1\n", "1.5: 1\n", "~: 1\n", "null: 1\n"] {
        let err = load_config_text(text).unwrap_err();
        assert!(
            err.to_string().contains("unknown config keys"),
            "{text:?} got: {err}"
        );
    }
    let cfg = load_config_text("package_overrides:\n  123:\n    skip: held back\n").unwrap();
    assert_eq!(
        cfg.package_override("123").unwrap().skip.as_deref(),
        Some("held back")
    );
    let cfg = load_config_text("package_overrides:\n  true:\n    skip: held back\n").unwrap();
    assert_eq!(
        cfg.package_override("true").unwrap().skip.as_deref(),
        Some("held back")
    );
    // A complex key under package_overrides is not a package name.
    assert!(load_config_text("package_overrides:\n  [foo]:\n    skip: held back\n").is_err());
}

/// Merge keys are not applied: `<<` is an unknown key, never a
/// silent splice of the nested mapping into the config.
#[test]
fn subset_merge_keys_are_not_applied() {
    assert!(load_config_text("<<:\n  concurrency: 3\n").is_err());
    assert!(load_config_text("observer:\n  <<:\n    token_cap: 3\n").is_err());
}

/// Number spellings the subset reads as strings stay strings, and
/// non-integer numbers never satisfy an integer field.
#[test]
fn subset_number_spellings_keep_their_types() {
    let cfg = load_config_text("bugzilla_search: 1_000\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "1_000");
    let cfg = load_config_text("bugzilla_search: 2027-01-02\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "2027-01-02");
    for spelling in ["1_000", "1.0", "1e3", ".inf", "-.inf", ".nan"] {
        assert!(
            load_config_text(&format!("concurrency: {spelling}\n")).is_err(),
            "concurrency: {spelling} must not load as an integer"
        );
    }
}

/// A parse failure surfaces only its location, in line/column
/// form; the parser message (which can echo config text) never
/// rides along.
#[test]
fn subset_parse_errors_name_only_the_location() {
    let err = load_config_text("concurrency: 99999999999999999999999\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("YAML parse error at line 1, column 14"),
        "got: {err}"
    );
    // Tab indentation is refused by the pre-pass, with its line.
    let err = load_config_text("observer:\n\ttoken_cap: 3\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("line 2: tabs are not allowed for indentation"),
        "got: {err}"
    );
}

/// CRLF line endings load the same as LF.
#[test]
fn subset_crlf_loads() {
    let cfg = load_config_text("concurrency: 3\r\npackages:\r\n  - foo\r\n").unwrap();
    assert_eq!(cfg.concurrency, 3);
    assert_eq!(cfg.packages, vec!["foo".to_string()]);
}

/// Refused numeric spellings are named in the diagnostic:
/// each branch has already proven the raw is sign+digits
/// or a non-decimal integer, so no credential can ride
/// there and the operator sees the spelling to fix.
#[test]
fn subset_refused_numeric_spellings_are_named() {
    for spelling in ["+3", "0x1F", "0o17", "0b101"] {
        let err = load_config_text(&format!("bugzilla_search: {spelling}\n")).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("unsupported value syntax: \"{spelling}\"")),
            "got: {err}"
        );
    }
}

/// Leading-zero integers are refused by the pre-pass in every
/// position: YAML would read `010` as a string, so string
/// fields and list items would silently load it without the
/// refusal.
#[test]
fn subset_rejects_leading_zero_integers() {
    // Shape-proven refused spellings are named, like the
    // boolean literals: sign+digits carries no credential
    // and redacting it hides the spelling to fix.
    for spelling in ["010", "-010"] {
        let err = load_config_text(&format!("bugzilla_search: {spelling}\n")).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("leading-zero integer \"{spelling}\"")),
            "got: {err}"
        );
    }
    assert!(load_config_text("concurrency: 010\n").is_err());
    assert!(load_config_text("concurrency: -010\n").is_err());
    assert!(load_config_text("bugzilla_search: 010\n").is_err());
    assert!(load_config_text("packages:\n  - 010\n").is_err());
    // A lone `0` and a scalar that merely starts with `0` are untouched.
    assert!(load_config_text("concurrency: 10\n").is_ok());
    assert!(load_config_text("daily_sr_cap: 0\n").is_ok());
    assert!(load_config_text("concurrency: 0.5\n").is_err());
    assert!(load_config_text("bugzilla_search: 010abc\n").is_ok());
}

/// Anchors, aliases and tags on keys escape the value checks, so
/// the pre-pass refuses them on the key itself.
#[test]
fn subset_rejects_anchors_and_tags_on_keys() {
    assert!(load_config_text("&a packages:\n  - foo\n").is_err());
    assert!(load_config_text("!tag packages:\n  - foo\n").is_err());
    assert!(load_config_text("*a packages:\n  - foo\n").is_err());
}

/// An empty key is named as such instead of surfacing as an
/// unknown key `"null"`.
#[test]
fn subset_rejects_empty_key() {
    let err = load_config_text(": value\n").unwrap_err();
    assert!(err.to_string().contains("empty key"), "got: {err}");
}

/// An unbalanced quote is a parse error, never a literal
/// string.
#[test]
fn subset_rejects_unbalanced_quotes() {
    assert!(load_config_text("bugzilla_search: \"abc\n").is_err());
    assert!(load_config_text("bugzilla_search: 'abc\n").is_err());
}

/// YAML 1.1 booleans are rejected even
/// for string fields — the library reads them as booleans, so the
/// pre-pass refuses them and a string field must quote them.
/// (Without the branch, `True` would load as a boolean, so
/// `kill_switch: True` would be accepted and
/// `bugzilla_search: True` would fail with `expected a
/// string` — the opposite of the subset rule.)
#[test]
fn subset_yaml11_booleans_must_be_quoted_for_strings() {
    // Every refused spelling is named in the diagnostic:
    // the four are known literals, never redacted away.
    for literal in ["True", "TRUE", "False", "FALSE"] {
        let err = load_config_text(&format!("bugzilla_search: {literal}\n")).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("unsupported boolean \"{literal}\"")),
            "got: {err}"
        );
    }
    // Quoted, it loads as a string.
    let cfg = load_config_text("bugzilla_search: \"True\"\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "True");
    // Boolean fields take only lowercase true/false.
    assert!(load_config_text("kill_switch: True\n").is_err());
    let cfg = load_config_text("kill_switch: true\n").unwrap();
    assert!(cfg.kill_switch);
}

/// An unquoted `: ` inside a value fails fast
/// with a line number instead of failing the whole document in
/// the library with a generic error.
#[test]
fn subset_colon_space_in_value_fails_with_line() {
    let err = load_config_text("home_project: foo: bar\n").unwrap_err();
    assert!(err.to_string().contains("line 1"), "got: {err}");
    let err = load_config_text("concurrency: 3\nbugzilla_search: a: b\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    // Quoted values may contain `: `.
    let cfg = load_config_text("bugzilla_search: \"a: b\"\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "a: b");
}

/// Document markers with trailing content and
/// `%` directives are rejected in the pre-pass.
#[test]
fn subset_inline_markers_and_directives_rejected() {
    assert!(load_config_text("--- concurrency: 3\n").is_err());
    assert!(load_config_text("concurrency: 3\n... trailing\n").is_err());
    assert!(load_config_text("%TAG ! tag:example\nconcurrency: 3\n").is_err());
    assert!(load_config_text("%YAML 1.2\nconcurrency: 3\n").is_err());
}

/// Duplicate keys and spaced keys fail with a
/// line number, at the top level and inside sections.
#[test]
fn subset_duplicate_and_spaced_keys_fail_with_line() {
    let err = load_config_text("concurrency: 3\nconcurrency: 4\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("line 2: duplicate key concurrency"),
        "got: {err}"
    );
    // A top-level key repeated after a section is still a duplicate.
    let err = load_config_text("concurrency: 3\nobserver:\n  token_cap: 1\nconcurrency: 4\n")
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("line 4: duplicate key concurrency"),
        "got: {err}"
    );
    let err = load_config_text("observer:\n  token_cap: 1\n  token_cap: 2\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("line 3: duplicate key token_cap (first defined on line 2)"),
        "got: {err}"
    );
    // A repeated package name is not a snake_case key: the
    // diagnostic names the package entry and both lines
    // instead of echoing the name as "<redacted>".
    let err =
        load_config_text("package_overrides:\n  ffmpeg-4:\n    pin: 1\n  ffmpeg-4:\n    pin: 2\n")
            .unwrap_err();
    assert!(
        err.to_string()
            .contains("line 4: duplicate package_overrides entry (first defined on line 2)"),
        "got: {err}"
    );
    assert!(!err.to_string().contains("<redacted>"), "got: {err}");
    // A repeated per-host key: host_suffix uppercases the
    // host, so the key is not snake_case either. The
    // diagnostic identifies the per-host setting and both
    // lines, keeping the suffix redacted — for every
    // per-host family, and for a lowercase suffix too,
    // which must not echo verbatim as a snake_case key.
    for prefix in ["github_repos_", "github_queue_orgs_", "github_queue_repos_"] {
        for suffix in ["GHE_EXAMPLE_COM", "secretmarker"] {
            let err = load_config_text(&format!(
                "{prefix}{suffix}:\n  - owner/repo\n{prefix}{suffix}:\n  - owner/other\n"
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains(&format!(
                    "line 3: duplicate key {prefix}<redacted> (first defined on line 1)"
                )),
                "got: {err}"
            );
            assert!(!err.to_string().contains(suffix), "got: {err}");
            // An explicit null names the family the same way.
            let err = load_config_text(&format!("{prefix}{suffix}: null\n")).unwrap_err();
            assert!(
                err.to_string().contains(&format!(
                    "line 1: {prefix}<redacted>: explicit null is not allowed here"
                )),
                "got: {err}"
            );
            assert!(!err.to_string().contains(suffix), "got: {err}");
            // A no-space-after-colon line and a list item
            // in key position name the family the same way.
            let err = load_config_text(&format!("{prefix}{suffix}:value\n")).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("{prefix}<redacted>:<redacted>")),
                "got: {err}"
            );
            assert!(!err.to_string().contains(suffix), "got: {err}");
            let err =
                load_config_text(&format!("packages:\n  - {prefix}{suffix}:value\n")).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("{prefix}<redacted>:<redacted>")),
                "got: {err}"
            );
            assert!(!err.to_string().contains(suffix), "got: {err}");
            // A trailing-colon scalar in list-item and
            // value position names the family the same way.
            for text in [
                format!("packages:\n  - {prefix}{suffix}:\n"),
                format!("ui_bind: {prefix}{suffix}:\n"),
            ] {
                let err = load_config_text(&text).unwrap_err();
                assert!(
                    err.to_string()
                        .contains(&format!("{prefix}<redacted>:<redacted>")),
                    "got: {err}"
                );
                assert!(!err.to_string().contains(suffix), "got: {err}");
            }
            // Label-position diagnostics redact the suffix
            // too: a bare entry and a colon entry in
            // priority_overrides.
            for text in [
                format!("priority_overrides:\n  - {prefix}{suffix}\n"),
                format!("priority_overrides:\n  - {prefix}{suffix}:badword\n"),
            ] {
                let err = load_config_text(&text).unwrap_err();
                assert!(
                    err.to_string().contains(&format!("{prefix}<redacted>")),
                    "got: {err}"
                );
                assert!(!err.to_string().contains(suffix), "got: {err}");
            }
        }
    }
    // Every duplicate diagnostic in the pre-pass locates
    // the pair: section, override-field and track-field
    // duplicates carry the first definition line too.
    let err = load_config_text("package_overrides:\n  foo:\n    pin: 1\n    pin: 2\n").unwrap_err();
    assert!(
        err.to_string().contains(
            "line 4: duplicate package_overrides field \"pin\" (first defined on line 3)"
        ),
        "got: {err}"
    );
    let err = load_config_text(
        "package_overrides:\n  foo:\n    track:\n      registry: pypi\n      registry: npm\n",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains(
            "line 5: duplicate package_overrides track field \"registry\" (first defined on line 4)"
        ),
        "got: {err}"
    );
    let err = load_config_text("my key: 3\n").unwrap_err();
    assert!(
        err.to_string().contains("line 1: invalid key"),
        "got: {err}"
    );
    let err = load_config_text("observer:\n  my key: 3\n").unwrap_err();
    assert!(
        err.to_string().contains("line 2: invalid key"),
        "got: {err}"
    );
}

/// The `+` guard only rejects valid integer
/// spellings; `+3abc` is a string.
#[test]
fn subset_plus_guard_only_rejects_integers() {
    assert!(load_config_text("concurrency: +3\n").is_err());
    let cfg = load_config_text("bugzilla_search: +3abc\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "+3abc");
    let cfg = load_config_text("packages:\n  - +3abc\n").unwrap();
    assert_eq!(cfg.packages, vec!["+3abc".to_string()]);
    // `+`-signed non-decimal integers must fail
    // like their unsigned forms — the library resolves them.
    assert!(load_config_text("concurrency: +0x10\n").is_err());
    assert!(load_config_text("concurrency: +0o17\n").is_err());
    assert!(load_config_text("concurrency: +0b101\n").is_err());
}

/// A trailing `:` in an unquoted value
/// fails fast with a line number, like an unquoted `: ` does.
#[test]
fn subset_trailing_colon_in_value_fails_with_line() {
    let err = load_config_text("home_project: foo:\n").unwrap_err();
    assert!(err.to_string().contains("line 1"), "got: {err}");
}

/// A `key:value`
/// line with no space after the colon is not a mapping in YAML,
/// so the pre-pass fails it fast with the line number instead of
/// leaving it to the library.
#[test]
fn subset_colon_without_space_fails_with_line() {
    let err = load_config_text("concurrency:3\n").unwrap_err();
    assert!(err.to_string().contains("line 1"), "got: {err}");
    let err = load_config_text("bugzilla_search:foo\n").unwrap_err();
    assert!(err.to_string().contains("line 1"), "got: {err}");
    // The review's example: a `bar:baz` line inside a section.
    let err = load_config_text("observer:\n  budget_file: foo\n  bar:baz\n").unwrap_err();
    assert!(err.to_string().contains("line 3"), "got: {err}");
    // A colon without a space inside the value is still fine.
    let cfg = load_config_text("bugzilla_search: product:openSUSE\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "product:openSUSE");
    let cfg = load_config_text("bugzilla_search: \"a:b\"\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "a:b");
}

/// The non-decimal guard only
/// rejects genuinely numeric spellings; invalid ones are plain
/// strings in YAML and load as such.
#[test]
fn subset_non_decimal_guard_only_rejects_valid_spellings() {
    let cfg = load_config_text("bugzilla_search: 0xZZ\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0xZZ");
    let cfg = load_config_text("bugzilla_search: 0o89\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0o89");
    let cfg = load_config_text("bugzilla_search: 0b102\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0b102");
    let cfg = load_config_text("bugzilla_search: 0xG\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0xG");
    // Underscores are not digits in YAML 1.2 — the library reads
    // these as strings, so the guard lets them through.
    let cfg = load_config_text("bugzilla_search: 0x1_2\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0x1_2");
    let cfg = load_config_text("bugzilla_search: 0x1_\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0x1_");
    let cfg = load_config_text("bugzilla_search: 0x_1\n").unwrap();
    assert_eq!(cfg.bugzilla_search, "0x_1");
    // ...and in a numeric field they fall through to validate.
    let err = load_config_text("concurrency: 0x1_2\n").unwrap_err();
    assert!(
        err.to_string().contains("expected an integer"),
        "got: {err}"
    );
    let cfg = load_config_text("packages:\n  - 0xZZ\n").unwrap();
    assert_eq!(cfg.packages, vec!["0xZZ".to_string()]);
    // Valid spellings are still refused, signed or not.
    assert!(load_config_text("concurrency: 0x10\n").is_err());
    assert!(load_config_text("concurrency: 0X1f\n").is_err());
    assert!(load_config_text("concurrency: 0o17\n").is_err());
    assert!(load_config_text("concurrency: 0b101\n").is_err());
    assert!(load_config_text("concurrency: -0x10\n").is_err());
    assert!(load_config_text("concurrency: +0x10\n").is_err());
}

/// A bare `targets:` parses as Null and must get the
/// precise must-list error, not the generic expected-a-list.
#[test]
fn targets_bare_null_gets_must_list_error() {
    let err = load_config_text("targets:\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("targets: must list at least one target"),
        "got: {err}"
    );
}

/// The empty-sequence arm of `require_targets` is
/// unreachable via `load_config_text` — the pre-pass refuses the
/// flow brackets — so pin the refusal instead of the arm.
#[test]
fn targets_empty_sequence_unreachable_via_load() {
    let err = load_config_text("targets: []\n").unwrap_err();
    assert!(err.to_string().contains("line 1"), "got: {err}");
}

/// A `key:value` shape inside a list item fails fast for
/// lists whose entries cannot contain a colon, while lists whose
/// entries legitimately contain one are untouched.
#[test]
fn subset_list_item_colon_fails_fast_for_colon_free_lists() {
    // Example: a package name with a colon.
    let err = load_config_text("packages:\n  - foo:bar\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    let err = load_config_text("targets:\n  - foo:bar\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    let err = load_config_text("exclusions:\n  - foo:bar\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    let err = load_config_text("bugzilla_assignees:\n  - alice:foo@example.com\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    // A Jira project key cannot contain a colon, so a `:` in a
    // jira_projects item is the same mistyped mapping.
    // The pre-pass names it, not the project-key validator
    // below: without the guard the load still fails, but with
    // the key-shape message instead of the line-numbered typo.
    let err = load_config_text("jira_projects:\n  - FACTORY:FOO\n").unwrap_err();
    assert!(err.to_string().contains("line 2"), "got: {err}");
    assert!(err.to_string().contains("is not a mapping"), "got: {err}");
    // An accountId legitimately contains a colon, so
    // jira_assignees stays out of the guard.
    let cfg = load_config_text("jira_assignees:\n  - 557058:f14b7e17\n").unwrap();
    assert_eq!(cfg.jira_assignees, vec!["557058:f14b7e17".to_string()]);
    // A quoted item is literal: it passes the pre-pass, and
    // the packages judge then refuses it as a project-shaped
    // bare entry (not the line-numbered typo message).
    let err = load_config_text("packages:\n  - \"foo:bar\"\n").unwrap_err();
    assert!(
        err.to_string().contains("invalid packages entry"),
        "got: {err}"
    );
    // Colon-bearing lists are untouched.
    let cfg = load_config_text("forges:\n  - obs:instance\n").unwrap();
    assert_eq!(cfg.forges.len(), 1);
    let cfg = load_config_text("hygiene_projects:\n  - home:foo\n").unwrap();
    assert_eq!(cfg.hygiene_projects, vec!["home:foo".to_string()]);
    let cfg = load_config_text("priority_overrides:\n  - obs:123:security\n").unwrap();
    assert_eq!(cfg.priority_overrides.len(), 1);
    let cfg = load_config_text(
        "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n",
    )
    .unwrap();
    assert!(cfg.observer.model_prices.contains_key("test-model"));
}

#[test]
fn set_releaser_mode_persists_and_refuses_invalid_untouched() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        "dry_run: true\nreleaser_mode: disabled # keep me\npackages:\n  - vim\n",
    )
    .unwrap();
    assert_eq!(
        set_releaser_mode(&path, ReleaserMode::DryRun).unwrap(),
        ReleaserMode::DryRun
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("releaser_mode: dry-run # keep me"), "{text}");
    assert!(text.contains("packages:\n  - vim\n"), "{text}");
    assert_eq!(
        load_config(path.to_str().unwrap()).unwrap().releaser_mode,
        ReleaserMode::DryRun
    );
    // Absent key appends; other lines stand.
    std::fs::write(&path, "dry_run: true\n").unwrap();
    set_releaser_mode(&path, ReleaserMode::Live).unwrap();
    assert_eq!(
        load_config(path.to_str().unwrap()).unwrap().releaser_mode,
        ReleaserMode::Live
    );
    // An invalid existing config refuses without touching the file.
    std::fs::write(&path, "releaser_mode: bogus\n").unwrap();
    assert!(set_releaser_mode(&path, ReleaserMode::Disabled).is_err());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "releaser_mode: bogus\n"
    );
}

#[test]
fn operator_switch_is_the_only_boundary_lift_and_needs_live_confirm() {
    let boundary = SharedModeBoundary::new(&Config::default(), None, None);
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
    // A file-edit reload still cannot lift the mode.
    let mut reloaded = Config {
        releaser_mode: ReleaserMode::Live,
        ..Config::default()
    };
    assert_eq!(
        boundary.clamp_reload(boundary.releaser_switch_generation(), &mut reloaded),
        ["releaser_mode"]
    );
    assert_eq!(reloaded.releaser_mode, ReleaserMode::Disabled);
    // Stale expected mode refuses before persisting.
    let persisted = std::cell::Cell::new(false);
    let stale = boundary.operator_switch_releaser_mode(
        ReleaserMode::Live,
        ReleaserMode::DryRun,
        false,
        || {
            persisted.set(true);
            Ok(())
        },
    );
    assert!(matches!(
        stale,
        Err(ReleaserModeSwitchError::Stale {
            current: ReleaserMode::Disabled
        })
    ));
    assert!(!persisted.get());
    // Toward live without the exact confirm refuses; boundary stands.
    let unconfirmed = boundary.operator_switch_releaser_mode(
        ReleaserMode::Disabled,
        ReleaserMode::Live,
        false,
        || Ok(()),
    );
    assert!(matches!(
        unconfirmed,
        Err(ReleaserModeSwitchError::ConfirmRequired { .. })
    ));
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
    // Dry-run needs no confirm; live with confirm switches.
    assert_eq!(
        boundary
            .operator_switch_releaser_mode(
                ReleaserMode::Disabled,
                ReleaserMode::DryRun,
                false,
                || Ok(()),
            )
            .unwrap(),
        ReleaserMode::Disabled
    );
    assert_eq!(boundary.releaser_mode(), ReleaserMode::DryRun);
    boundary
        .operator_switch_releaser_mode(ReleaserMode::DryRun, ReleaserMode::Live, true, || Ok(()))
        .unwrap();
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Live);
    // Toward safer always allowed, no confirm.
    boundary
        .operator_switch_releaser_mode(ReleaserMode::Live, ReleaserMode::Disabled, false, || Ok(()))
        .unwrap();
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
    // A persist failure leaves the boundary where it was.
    let failed = boundary.operator_switch_releaser_mode(
        ReleaserMode::Disabled,
        ReleaserMode::DryRun,
        false,
        || Err("disk full".to_string()),
    );
    assert!(matches!(
        failed,
        Err(ReleaserModeSwitchError::Persist {
            current: ReleaserMode::Disabled,
            ..
        })
    ));
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
}

#[test]
fn stale_snapshot_cannot_undo_operator_switch() {
    // The daemon reads the config file, then the operator
    // switch persists dry-run and moves the boundary, then
    // the pending clamp of the pre-switch snapshot lands:
    // it must not ratchet the boundary back to disabled.
    let boundary = SharedModeBoundary::new(&Config::default(), None, None);
    // The generation is captured before the snapshot read,
    // as every production reload path does.
    let snapshot_generation = boundary.releaser_switch_generation();
    let mut snapshot = Config::default();
    boundary
        .operator_switch_releaser_mode(ReleaserMode::Disabled, ReleaserMode::DryRun, false, || {
            Ok(())
        })
        .unwrap();
    boundary.clamp_reload(snapshot_generation, &mut snapshot);
    assert_eq!(boundary.releaser_mode(), ReleaserMode::DryRun);
    assert_eq!(snapshot.releaser_mode, ReleaserMode::DryRun);
    // A fresh snapshot read after the switch still reloads
    // as written: a file edit toward disabled stands and
    // ratchets, so re-enabling after it refuses.
    let fresh_generation = boundary.releaser_switch_generation();
    let mut fresh = Config::default();
    boundary.clamp_reload(fresh_generation, &mut fresh);
    assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
    assert_eq!(fresh.releaser_mode, ReleaserMode::Disabled);
}

#[test]
fn trust_defaults_preserve_current_behaviour() {
    let config = load_config_text("packages:\n  - vim\n").unwrap();
    assert_eq!(config.trust, TrustSettings::default());
    assert_eq!(config.trust.updater, TrustMode::Agent);
    assert_eq!(config.trust.review, TrustMode::Agent);
    assert_eq!(config.trust.notify, TrustMode::Agent);
    assert_eq!(config.trust.unknown, TrustMode::Agent);
    assert_eq!(config.trust.mutations, TrustMode::Agent);
    assert_eq!(config.trust.incoming, TrustMode::Human);
    assert_eq!(config.trust.decide, TrustMode::Human);
    assert_eq!(config.trust.releaser, TrustMode::Human);
    assert_eq!(config.releaser_mode, ReleaserMode::Disabled);
}

#[test]
fn trust_section_parses_each_surface() {
    let config = load_config_text(
        "trust:\n  updater: audit\n  review: human\n  notify: audit\n  incoming: audit\n  decide: audit\n  unknown: human\n  mutations: audit\n",
    )
    .unwrap();
    assert_eq!(config.trust.updater, TrustMode::Audit);
    assert_eq!(config.trust.review, TrustMode::Human);
    assert_eq!(config.trust.notify, TrustMode::Audit);
    assert_eq!(config.trust.incoming, TrustMode::Audit);
    assert_eq!(config.trust.decide, TrustMode::Audit);
    assert_eq!(config.trust.unknown, TrustMode::Human);
    assert_eq!(config.trust.mutations, TrustMode::Audit);
}

#[test]
fn trust_unknown_value_surface_and_agent_refusals_fail_load() {
    for text in [
        "trust:\n  review: sometimes\n",
        "trust:\n  bogus: audit\n",
        "trust:\n  incoming: agent\n",
        "trust:\n  decide: agent\n",
        "trust: audit\n",
        "trust:\n  review:\n",
    ] {
        assert!(load_config_text(text).is_err(), "{text}");
    }
    let err = load_config_text("trust:\n  incoming: agent\n").unwrap_err();
    assert!(err.0.contains("escalate-only"), "{err}");
    let err = load_config_text("trust:\n  decide: agent\n").unwrap_err();
    assert!(err.0.contains("human-only"), "{err}");
    // A per-host key spelling pasted as the value redacts
    // like every other config diagnostic; a plain typo
    // still names itself.
    let err = load_config_text("trust:\n  review: github_repos_SECRET\n").unwrap_err();
    assert!(err.0.contains("github_repos_<redacted>"), "{err}");
    assert!(!err.0.contains("SECRET"), "{err}");
    let err = load_config_text("trust:\n  review: sometimes\n").unwrap_err();
    assert!(err.0.contains("sometimes"), "{err}");
}

#[test]
fn trust_releaser_mirrors_releaser_mode() {
    let config = load_config_text("trust:\n  releaser: audit\n").unwrap();
    assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
    assert_eq!(config.trust.releaser, TrustMode::Audit);
    let config = load_config_text("releaser_mode: live\n").unwrap();
    assert_eq!(config.trust.releaser, TrustMode::Agent);
    let config = load_config_text("releaser_mode: dry-run\ntrust:\n  releaser: audit\n").unwrap();
    assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
    assert!(load_config_text("releaser_mode: live\ntrust:\n  releaser: human\n").is_err());
    // The operator switch upsert moves both spellings.
    let text = upsert_releaser_mode(
        "trust:\n  releaser: human # keep\n  review: audit\n",
        ReleaserMode::DryRun,
    );
    let config = load_config_text(&text).unwrap();
    assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
    assert!(text.contains("releaser: audit # keep"), "{text}");
    // A blank or column-zero comment between `trust:` and
    // its indented `releaser:` does not end the section:
    // the saved config reloads with both spellings moved.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        "trust:\n\n# releaser below\n  releaser: human\n  review: audit\n",
    )
    .unwrap();
    set_releaser_mode(&path, ReleaserMode::DryRun).unwrap();
    let config = load_config(path.to_str().unwrap()).unwrap();
    assert_eq!(config.releaser_mode, ReleaserMode::DryRun);
    assert_eq!(config.trust.releaser, TrustMode::Audit);
    assert_eq!(config.trust.review, TrustMode::Audit);
}

#[test]
fn trust_reload_ratchets_toward_human_only() {
    let startup = Config {
        trust: TrustSettings {
            review: TrustMode::Audit,
            ..TrustSettings::default()
        },
        ..Config::default()
    };
    let mut boundary = ModeBoundary::new(&startup, None, None);
    let mut reloaded = Config::default();
    let refused = boundary.clamp_reload(&mut reloaded);
    assert_eq!(refused, ["trust.review"]);
    assert_eq!(reloaded.trust.review, TrustMode::Audit);
    // Toward human stands and ratchets: audit cannot come
    // back on a later reload.
    let mut reloaded = Config {
        trust: TrustSettings {
            review: TrustMode::Human,
            ..TrustSettings::default()
        },
        ..Config::default()
    };
    assert!(boundary.clamp_reload(&mut reloaded).is_empty());
    let mut reloaded = Config {
        trust: TrustSettings {
            review: TrustMode::Audit,
            ..TrustSettings::default()
        },
        ..Config::default()
    };
    assert_eq!(boundary.clamp_reload(&mut reloaded), ["trust.review"]);
    assert_eq!(reloaded.trust.review, TrustMode::Human);
}
