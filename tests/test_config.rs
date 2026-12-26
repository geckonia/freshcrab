//! Integration tests for config loading and validation.

use freshcrab::config::{load_config, load_config_text};
use freshcrab::target::Target;

#[test]
fn repo_config_loads_with_broad_defaults() {
    let cfg = load_config("config.yaml").unwrap();
    // Broad defaults: no package list, gcc/qemu/kernel excluded.
    assert!(cfg.packages.is_empty());
    assert!(cfg.exclusions.iter().any(|i| i == "gcc"));
    assert!(cfg.exclusions.iter().any(|i| i == "qemu"));
    assert!(cfg.exclusions.iter().any(|i| i == "kernel"));
    assert!(cfg.report_only);
    assert!(!cfg.kill_switch);
    // Dry-run is the default.
    assert!(cfg.dry_run);
    // Only Factory is an implemented target.
    assert_eq!(cfg.targets, vec![Target::Factory]);
}

#[test]
fn compose_config_loads_with_bridge_api_bind() {
    // The compose reference deployment ships its own config
    // example; it must stay loadable by the real schema, with
    // the bridge-network API bind the UI container reaches.
    let cfg = load_config("contrib/compose/config/config.yaml").unwrap();
    assert_eq!(cfg.api_bind, "0.0.0.0");
    assert_eq!(cfg.api_port, 8081);
    assert!(cfg.report_only);
    assert!(cfg.dry_run);
    assert_eq!(cfg.targets, vec![Target::Factory]);
}

#[test]
fn compose_obs_username_is_plain_env_not_a_secret_file() {
    // geectl reads the OBS username only as the plain
    // GEECTL_OBS_USERNAME variable; there is no
    // GEECTL_OBS_USERNAME_FILE reader, so a compose secret for
    // it leaves the daemon with a key and no username and
    // it refuses to start. The username is not secret: it rides
    // daemon.env, and only the SSH key is a secret file.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    // No environment assignment and no secret mount for the
    // username; naming the absent reader in a comment is fine.
    assert!(
        !compose
            .lines()
            .any(|line| line.trim_start().starts_with("GEECTL_OBS_USERNAME_FILE:"))
    );
    assert!(!compose.contains("obs_username"));
    assert!(compose.contains("GEECTL_OBS_SSH_KEY: /run/secrets/obs_ssh_key"));
    assert!(!compose.contains("GEECTL_OBS_PASSWORD"));
    assert!(!compose.contains("GEECTL_OBS_APIKEY"));
    let daemon_env = std::fs::read_to_string("contrib/compose/daemon.env.example").unwrap();
    assert!(
        daemon_env
            .lines()
            .any(|line| line == "GEECTL_OBS_USERNAME=")
    );
}

#[test]
fn compose_config_directory_is_writable_for_priority_overrides() {
    // POST /api/priority replaces the config file atomically and
    // takes a guard lock beside it, so the daemon needs a writable
    // config directory: a read-only single-file bind mount refuses
    // every signed-in priority change. The directory bind persists
    // on the host across container restarts.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    assert!(compose.contains("- ./config:/etc/freshcrab/config:z"));
    assert!(!compose.contains("./config.yaml:/etc/freshcrab/config.yaml:ro"));
    assert!(compose.contains("- /etc/freshcrab/config/config.yaml"));
    let cfg = load_config("contrib/compose/config/config.yaml").unwrap();
    assert_eq!(cfg.api_bind, "0.0.0.0");
    // The guard-lock sidecar the priority write creates beside the
    // config is an operator file, never committed.
    let ignore = std::fs::read_to_string("contrib/compose/.gitignore").unwrap();
    assert!(ignore.lines().any(|line| line == "config/*.guard.lock"));
}

fn compose_service_networks(compose: &str, service: &str) -> Vec<String> {
    // The `networks: [...]` line inside one service block (services
    // are two-space indented under `services:`).
    let mut in_service = false;
    for line in compose.lines() {
        if line == format!("  {service}:") {
            in_service = true;
            continue;
        }
        if in_service && line.starts_with("  ") && !line.starts_with("    ") {
            break;
        }
        if in_service && line.trim_start().starts_with("networks: [") {
            let inner = line
                .trim_start()
                .trim_start_matches("networks: [")
                .trim_end_matches(']');
            return inner.split(", ").map(str::to_string).collect();
        }
    }
    panic!("no networks line for service {service}");
}

#[test]
fn compose_networks_isolate_each_service_pair() {
    // ruprogress-mcp in legacy mode serves every client that can
    // reach it under one shared Redmine key, and the daemon API
    // reads are unauthenticated: no service may share a network
    // with anything but its one intended peer. The UI bridges the
    // daemon network and the dashboard (caddy) network; each MCP
    // server sits alone on its own network for its clients to join.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    assert_eq!(
        compose_service_networks(&compose, "freshcrab"),
        ["freshcrab"]
    );
    assert_eq!(
        compose_service_networks(&compose, "freshcrab-ui"),
        ["freshcrab", "dashboard"]
    );
    assert_eq!(compose_service_networks(&compose, "caddy"), ["dashboard"]);
    assert_eq!(
        compose_service_networks(&compose, "bugwarden"),
        ["bugwarden"]
    );
    assert_eq!(
        compose_service_networks(&compose, "ruprogress-mcp"),
        ["ruprogress"]
    );
}

#[test]
fn compose_profile_variables_do_not_block_the_core_pair() {
    // Compose interpolates the whole file before profile filtering,
    // so a required (`:?`) variable in an optional profile breaks a
    // core-only start when the operator deleted the unused pin or
    // domain. Only the core image pin stays required; the caddy
    // service validates its domain at start, when its profile is on.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    for var in [
        "BUGWARDEN_VERSION",
        "RUPROGRESS_VERSION",
        "CADDY_VERSION",
        "FRESHCRAB_DOMAIN",
    ] {
        assert!(
            !compose.contains(&format!("${{{var}:?")),
            "{var} must not be required-interpolated"
        );
    }
    assert!(compose.contains("${FRESHCRAB_VERSION:?"));
    assert!(compose.contains("test -n \"$$FRESHCRAB_DOMAIN\""));
}

#[test]
fn compose_backup_directory_is_ignored() {
    // The documented backup writes state archives into ./backup
    // beside the operator files; they must never be committed.
    let ignore = std::fs::read_to_string("contrib/compose/.gitignore").unwrap();
    assert!(ignore.lines().any(|line| line == "backup/"));
}

#[test]
fn compose_secret_readability_is_host_ownership_not_a_remap() {
    // Docker Compose (and the docker-compose provider podman
    // compose delegates to) ignores uid/gid/mode on file secrets
    // outside Swarm and bind-mounts the host file as-is, so a
    // 0600 operator file is unreadable by the bugwarden and
    // ruprogress-mcp images' uid 65532 — and, under rootful
    // docker, by the uid-0 core services too: cap_drop: ALL
    // leaves uid 0 no DAC override, so ordinary permissions
    // bind it. The compose file must not claim a remap; the
    // README carries the working host-side ownership/ACL setup
    // per runtime and service uid (core files included), the
    // SELinux label every secret file needs on an enforcing
    // host (secret mounts have no relabel option), and a
    // readability probe run as the service uid under the
    // service's capability set.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    for remap in ["uid: \"65532\"", "gid: \"65532\"", "mode: 0400"] {
        assert!(
            !compose.contains(remap),
            "compose.yaml must not claim the ignored secret remap {remap}"
        );
    }
    // The OBS SSH-key bind mount relabels like every other
    // bind mount in the file.
    assert!(compose.contains("./secrets/obs_ssh_key:/run/secrets/obs_ssh_key:ro,z"));
    let readme = std::fs::read_to_string("contrib/compose/README.md").unwrap();
    for needle in [
        "podman unshare chown 65532:65532",
        "setfacl -m u:65532:r--",
        // Core secrets under rootful docker: the uid-0 ACL
        // grant per file, and the probe dropping all
        // capabilities like the services do (a probe with DAC
        // override would mask exactly this failure).
        "setfacl -m u:0:r-- secrets/obs_ssh_key",
        "setfacl -m u:0:r-- secrets/api_token.txt",
        "setfacl -m u:0:r-- secrets/ui_password_hash.txt",
        "--cap-drop ALL",
        "unreadable as uid 0 with cap_drop ALL",
        "container_file_t",
        "--user 65532:65532",
        "head -c 1 /run/secrets/redmine_api_key",
        "head -c 1 /run/secrets/bugzilla_api_key",
        // The bugwarden policy/audit config are read by uid 65532
        // too; they hold no secret and stay world-readable.
        "chmod 644 bugwarden-policy.toml bugwarden-audit.toml",
        // Both uid-65532 named volumes get the one-time chown.
        "freshcrab_ruprogress-attachments",
        // README bind mounts relabel like the compose ones.
        "-v \"$PWD/backup:/backup:z\"",
    ] {
        assert!(
            readme.contains(needle),
            "compose README must carry {needle}"
        );
    }
}

#[test]
fn compose_readme_secret_modes_and_backup_are_explicit() {
    // Secret modes must not depend on a umask set in an earlier
    // block: the UI/optional blocks and any later rotation shell
    // run without it, and a recreated secret under a default
    // umask would be world-readable. Every creation and rotation
    // step chmods 600 explicitly. The bugwarden policy is written
    // by the operator, so its 0644 chmod sits in its own fence
    // after the write instruction: a comment inside the setup
    // fence would still let a pasted block chmod a file that does
    // not exist yet and leave the policy written afterwards at a
    // restrictive umask's 0600. The SELinux fcontext entry must be
    // re-runnable (-m when it already exists), the backup must
    // stop every writing service and archive every volume,
    // caddy-config included, both READMEs list every operator
    // file (geectl/ aliases included), and every restart that
    // follows a stop or an upgrade re-enables the optional
    // profiles instead of silently coming back core-only.
    let readme = std::fs::read_to_string("contrib/compose/README.md").unwrap();
    assert!(
        !readme.contains("umask 077"),
        "secret modes must not rely on a umask from an earlier block"
    );
    for secret in [
        "obs_ssh_key",
        "gitea_token.txt",
        "api_token.txt",
        "ui_password_hash.txt",
        "bugzilla_api_key.txt",
        "redmine_api_key.txt",
    ] {
        assert!(
            readme.contains(&format!("chmod 600 secrets/{secret}")),
            "creation of {secret} must chmod 600 explicitly"
        );
    }
    // The OBS SSH key is a prose step too; it names the mode.
    assert!(readme.contains("`secrets/obs_ssh_key` at mode `0600`"));
    // Rotation, both runtimes: chmod 600 on the recreated file,
    // before the chown handover and before setfacl (a chmod after
    // setfacl rewrites the ACL mask and revokes the grant).
    assert!(readme.contains("remove, recreate, `chmod 600`, relabel, chown again"));
    assert!(readme.contains("`chmod 600` the recreated file before reapplying the ACL"));
    // Policy write instruction in prose, its chmod in a separate
    // fence after it; restore restates 0644.
    assert!(
        !readme.contains("# Write bugwarden-policy.toml"),
        "the policy write step must not be a comment inside the setup fence"
    );
    let write_policy = readme
        .find("Write `bugwarden-policy.toml` from `examples/policy.toml`")
        .expect("policy write step");
    let chmod_policy = readme
        .find("chmod 644 bugwarden-policy.toml bugwarden-audit.toml")
        .expect("policy chmod step");
    assert!(
        write_policy < chmod_policy,
        "bugwarden-policy.toml must be written before it is chmodded"
    );
    assert!(
        readme[write_policy..chmod_policy].contains("```sh"),
        "the policy chmod must be in its own fence after the write step"
    );
    assert!(readme.contains("`0644` the bugwarden policy/audit config"));
    // Re-running the SELinux label step must not fail on an
    // existing fcontext entry.
    assert!(readme.contains("semanage fcontext -a -t container_file_t"));
    assert!(readme.contains("semanage fcontext -m -t container_file_t"));
    // Backup stops every writing service (all profiles), archives
    // caddy-config with the rest, and the restart re-enables the
    // optional profiles that were running.
    assert!(readme.contains(
        "podman compose --profile core --profile bugwarden \\\n  --profile ruprogress --profile caddy stop"
    ));
    assert!(readme.contains("ruprogress-attachments caddy-data caddy-config; do"));
    // The operator-file list carries geectl/ (the [instances]
    // alias definitions), and the backup, upgrade and restore
    // restarts all re-enable the optional profiles. Phrases are
    // matched on whitespace-normalized text so a rewrap of either
    // README does not break the pin.
    let flat = readme.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("`secrets/`, `geectl/`,"),
        "backup operator files must include geectl/"
    );
    let profile_notes = flat
        .matches("re-enable the optional profiles that were running")
        .count()
        + flat
            .matches("re-enabling the optional profiles that were running")
            .count();
    assert!(
        profile_notes >= 3,
        "backup, upgrade and restore restarts must re-enable optional profiles, found {profile_notes}"
    );
    // The root README summary mirrors the compose README: every
    // writing service stopped, the full operator-file list, and
    // the restore restart re-enabling optional profiles.
    let root = std::fs::read_to_string("README.md").unwrap();
    let root_flat = root.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !root_flat.contains("taken with the daemon stopped"),
        "root backup summary must not claim only the daemon stops"
    );
    assert!(root_flat.contains("every writing service stopped"));
    assert!(
        root_flat.contains("`secrets/`, `geectl/`,"),
        "root backup operator files must include geectl/"
    );
    for operator_file in [
        "bugwarden.env",
        "bugwarden-policy.toml",
        "bugwarden-audit.toml",
    ] {
        assert!(
            root_flat.contains(operator_file),
            "root backup summary must list {operator_file}"
        );
    }
    assert!(root_flat.contains("re-enabling the optional profiles that were running"));
}

#[test]
fn compose_caddy_can_bind_the_low_ports() {
    // The caddy image runs as root with a file capability on the
    // binary and binds 80/443 inside the container. cap_drop: ALL
    // alone makes exec itself fail (and, on a runtime whose
    // ip_unprivileged_port_start is 1024, the bind would fail
    // too), so caddy re-adds the one capability it needs. The
    // README names the separate rootless host-side limit on
    // publishing 80/443.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    let caddy = compose
        .split("\n  caddy:\n")
        .nth(1)
        .expect("caddy service block");
    assert!(caddy.contains("cap_add:"));
    assert!(caddy.contains("- NET_BIND_SERVICE"));
    let readme = std::fs::read_to_string("contrib/compose/README.md").unwrap();
    assert!(readme.contains("net.ipv4.ip_unprivileged_port_start"));
}

#[test]
fn compose_caddy_uses_the_official_upstream_image() {
    // Caddy is the one Alpine-based service, deliberately: no
    // openSUSE caddy image is published, the Tumbleweed package
    // cannot carry the .env pin (the rolling repo serves only the
    // current snapshot), and a self-built image would own the
    // base rebuild cadence for a static binary. The compose file
    // and the README state the call so the next audit does not
    // re-derive it.
    let compose = std::fs::read_to_string("contrib/compose/compose.yaml").unwrap();
    let caddy = compose
        .split("\n  caddy:\n")
        .nth(1)
        .expect("caddy service block");
    assert!(caddy.contains("image: docker.io/library/caddy:"));
    assert!(compose.contains("no openSUSE caddy image is published"));
    let readme = std::fs::read_to_string("contrib/compose/README.md").unwrap();
    assert!(readme.contains("official upstream Caddy image"));
}

#[test]
fn compose_config_tmp_files_are_ignored() {
    // A priority write creates config.yaml.<pid>.<nanos>.<n>.tmp
    // beside the config before the atomic rename; a crash leaves
    // it behind as an operator file, never a commit.
    let ignore = std::fs::read_to_string("contrib/compose/.gitignore").unwrap();
    assert!(ignore.lines().any(|line| line == "config/*.tmp"));
}

#[test]
fn deployment_docs_state_the_live_worker_prerequisite() {
    // The opencode backend spawns worker containers with `podman
    // run`/`inspect`/`kill`; the image ships no Podman and neither
    // reference deployment provides a runtime endpoint, so live
    // opencode workers cannot spawn there. Both deployment READMEs
    // state it instead of letting a live run fail at dispatch.
    for path in ["contrib/compose/README.md", "contrib/quadlet/README.md"] {
        let readme = std::fs::read_to_string(path).unwrap();
        assert!(
            readme.contains("ships no Podman"),
            "{path} must state the image ships no Podman"
        );
        assert!(
            readme.contains("no runtime endpoint"),
            "{path} must state no runtime endpoint is provided"
        );
    }
}

#[test]
fn targets_parse_and_gate() {
    // Default: Factory only.
    let cfg = load_config_text("").unwrap();
    assert_eq!(cfg.targets, vec![Target::Factory]);

    // A maintained Leap target is implemented and gated to
    // testing mode with listed CVEs and an explicit package
    // list (see docs/leap-and-cve.md).
    let cfg = load_config_text("targets:\n  - leap-16.0\n").unwrap();
    assert_eq!(
        cfg.targets,
        vec![Target::Leap {
            version: "16.0".to_string()
        }]
    );
    assert!(cfg.targets[0].is_implemented());
    assert!(cfg.validate_targets(true).is_err());
    let cfg = load_config_text(
        "targets:\n  - leap-16.0\npackages:\n  - foo\nleap_cves:\n  - foo:CVE-2026-12345\n",
    )
    .unwrap();
    assert!(cfg.validate_targets(false).is_err());
    assert_eq!(cfg.validate_targets(true).unwrap(), cfg.target());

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
    // `require_int` checks both bounds: a value above u32::MAX
    // must not wrap silently through the `as u32` cast
    // (4294967296 becoming 0). The upper bound fails the load.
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
