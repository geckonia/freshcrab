//! Integration tests for config loading and validation.

use freshcrab::config::{load_config, load_config_text};
use freshcrab::target::Target;

#[test]
fn repo_config_loads_with_broad_defaults() {
    let cfg = load_config("config.yaml").unwrap();
    // Broad defaults: no package list, gcc/qemu/kernel excluded.
    assert!(cfg.packages.is_empty());
    assert!(cfg.exclusions.contains(&"gcc".to_string()));
    assert!(cfg.exclusions.contains(&"qemu".to_string()));
    assert!(cfg.exclusions.contains(&"kernel".to_string()));
    assert!(cfg.report_only);
    assert!(!cfg.kill_switch);
    // Dry-run is the default.
    assert!(cfg.dry_run);
    // Only Factory is an implemented target.
    assert_eq!(cfg.targets, vec![Target::Factory]);
}

#[test]
fn targets_parse_and_gate() {
    // Default: Factory only.
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.targets, vec![Target::Factory]);

    // A Leap target parses but is planned (see
    // docs/leap-and-cve.md).
    let cfg = load_config_text("targets:\n  - leap-16.0\n").unwrap();
    assert_eq!(
        cfg.targets,
        vec![Target::Leap {
            version: "16.0".to_string()
        }]
    );
    assert!(!cfg.targets[0].is_implemented());

    assert!(load_config_text("targets:\n  - sles\n").is_err());
    assert!(load_config_text("targets: factory\n").is_err());
}

#[test]
fn package_overrides_parse_and_reject() {
    let cfg = load_config_text(
        "package_overrides:\n  foo:\n    pin: 1.9\n  bar:\n    skip: deliberately pinned\n",
    )
    .unwrap();
    assert_eq!(cfg.package_overrides.len(), 2);
    assert_eq!(
        cfg.package_override("foo").unwrap().pin.as_deref(),
        Some("1.9")
    );
    assert_eq!(
        cfg.package_override("bar").unwrap().skip.as_deref(),
        Some("deliberately pinned")
    );
    assert!(load_config_text("package_overrides:\n  foo:\n    bogus: 1\n").is_err());
}

#[test]
fn dry_run_flag_parses() {
    let cfg = load_config_text("dry_run: false\n").unwrap();
    assert!(!cfg.dry_run);
    let cfg = load_config_text("dry_run: true\n").unwrap();
    assert!(cfg.dry_run);
    assert!(load_config_text("dry_run: yes\n").is_err());
}

#[test]
fn invalid_config_is_rejected() {
    assert!(load_config_text("bogus_key: 1\n").is_err());
    assert!(load_config_text("concurrency: 0\n").is_err());
    assert!(load_config_text("packages: [foo]\n").is_err());
}

#[test]
fn hygiene_projects_parse() {
    // Default: no projects configured.
    let cfg = load_config_text("").unwrap();
    assert!(cfg.hygiene_projects.is_empty());

    let cfg =
        load_config_text("hygiene_projects:\n  - devel:languages:python\n  - home:bob\n").unwrap();
    assert_eq!(
        cfg.hygiene_projects,
        vec!["devel:languages:python".to_string(), "home:bob".to_string()]
    );

    // A scalar is not a list.
    assert!(load_config_text("hygiene_projects: devel:languages:python\n").is_err());
    // A name with a space is not a valid OBS project name.
    assert!(load_config_text("hygiene_projects:\n  - bad name\n").is_err());
}

#[test]
fn exclusions_win_over_package_list() {
    let cfg = load_config_text("packages:\n  - gcc\nexclusions:\n  - gcc\n").unwrap();
    assert!(!cfg.watched("gcc"));
}

#[test]
fn int_values_above_u32_max_are_rejected_not_wrapped() {
    // `require_int` used to check only the lower bound: a value
    // above u32::MAX wrapped silently through the `as u32` cast
    // (4294967296 became 0). The upper bound fails the load.
    assert!(load_config_text("concurrency: 4294967296\n").is_err());
    assert!(load_config_text("daily_sr_cap: 4294967296\n").is_err());
    assert!(load_config_text("max_review_actions_per_run: 4294967296\n").is_err());
    assert!(load_config_text("max_review_actions_per_day: 4294967296\n").is_err());
    assert!(load_config_text("max_comment_actions_per_run: 4294967296\n").is_err());
    assert!(load_config_text("max_comment_actions_per_day: 4294967296\n").is_err());
    assert!(load_config_text("max_request_changes_actions_per_run: 4294967296\n").is_err());
    assert!(load_config_text("max_request_changes_actions_per_day: 4294967296\n").is_err());
    assert!(load_config_text("max_follow_up_actions_per_run: 4294967296\n").is_err());
    assert!(load_config_text("max_follow_up_actions_per_day: 4294967296\n").is_err());
    assert!(load_config_text("review_canary_size: 4294967296\n").is_err());
    assert!(load_config_text("cleanup_interval_hours: 4294967296\n").is_err());
    assert!(load_config_text("cleanup_usage_items_threshold: 4294967296\n").is_err());
    // u32::MAX itself still loads, at the full width.
    let cfg = load_config_text("concurrency: 4294967295\n").unwrap();
    assert_eq!(cfg.concurrency, u32::MAX);
}
