//! Maintenance Gitea client selection: which instance's Gitea
//! client the maintainer scope and the maintenance arm read
//! through, judged fail-closed from the instance scan.

use super::*;

/// The outcome of selecting the Gitea client the maintainer scope
/// and the maintenance arm read through: the client with its
/// instance alias, or None with the reason the selection failed.
/// The reason tells a configuration error (a named pool host that
/// matches nothing, an unusable token, a client that would not
/// build, several buildable instances with no name) from a missing
/// token (`error` None — no Gitea credentials anywhere, so the
/// caller reports the no-token wording instead). The CLI
/// `--maintainer` path selects the same way (see
/// [`maintenance_gitea_client`]).
pub struct MaintenanceGiteaSelection<'a> {
    pub client: Option<(String, geectl::gitea::GiteaClient<'a>)>,
    pub error: Option<String>,
}

/// The Gitea client for the maintenance arm, from the instance
/// scan: the pool host named in config when it is set and
/// buildable (matched case-insensitively: a miscased name still
/// selects the instance, since config validation only rejects
/// whitespace), else the one instance whose Gitea client builds.
/// Logged loudly, because the choice is silent otherwise: a run
/// that files a Gitea maintenance pull request must say which
/// instance it files to. None when no instance carries buildable
/// Gitea credentials — the gateway then stays OBS-only and the
/// Gitea arm fails closed. More than one buildable instance with
/// no pool host named is also None, logged loudly: picking the
/// first would silently file to whichever instance happens to sort
/// first, and the pool host is the selection that matters — name
/// it in `maintenance_gitea_host` instead of guessing. A named
/// pool host matching two buildable Gitea instances is None
/// the same way: the alias does not name one instance. A named
/// pool host whose client does not build is None the same way,
/// with the name in the log. Returns the instance alias with the
/// client: the down-skip matches Gitea-routed entries against it.
/// Shared with the CLI forward-check, which selects the same way
/// with no pool host named, so the plain-credentials setup wires
/// the maintenance arm on the CLI path exactly as it does on the
/// daemon path.
/// The `error` tells a configuration error from a missing token
/// (see [`MaintenanceGiteaSelection`]).
pub fn select_maintenance_gitea_client<'a>(
    scan: &InstanceScan,
    geectl_http: &'a dyn geectl::http::HttpClient,
    pool_host: Option<&str>,
) -> MaintenanceGiteaSelection<'a> {
    let none = |error: Option<String>| MaintenanceGiteaSelection {
        client: None,
        error,
    };
    let mut buildable: Vec<(&Instance, geectl::gitea::GiteaClient<'a>)> = Vec::new();
    let mut failed = 0usize;
    let mut named_build_error: Option<String> = None;
    let mut unusable_tokens: Vec<String> = Vec::new();
    for instance in &scan.instances {
        if instance.gitea_credentials.is_none() {
            // A token that failed to resolve is a configuration
            // failure, not a missing token: keep its reason, so
            // the no-buildable fall-through below reports it
            // instead of reading as no token at all.
            if let Some(error) = &instance.gitea_error {
                unusable_tokens.push(format!(
                    "Gitea token unusable for {}: {}",
                    strip_newlines(&instance.alias),
                    strip_newlines(error)
                ));
            }
            continue;
        }
        let clients = instance_clients(geectl_http, instance);
        match clients.gitea {
            Some(gitea) => buildable.push((instance, gitea)),
            None => {
                failed += 1;
                if pool_host.is_some_and(|name| instance.alias.eq_ignore_ascii_case(name)) {
                    named_build_error = clients.gitea_error.as_deref().map(strip_newlines);
                }
                eprintln!(
                    "maintenance Gitea client: instance {} ({}) carries Gitea credentials but no client could be built{}",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url),
                    clients
                        .gitea_error
                        .as_deref()
                        .map(|e| format!(": {}", strip_newlines(e)))
                        .unwrap_or_default()
                );
            }
        }
    }
    if let Some(name) = pool_host.filter(|name| !name.is_empty()) {
        // Two buildable Gitea instances carrying the named
        // alias (or case variants of it) are ambiguous, even
        // on the same URL: refusing to guess, like the unnamed
        // multi-buildable arm below, instead of filing to
        // whichever instance enumerates first.
        let named: Vec<_> = buildable
            .into_iter()
            .filter(|(instance, _)| instance.alias.eq_ignore_ascii_case(name))
            .collect();
        if named.len() > 1 {
            let urls = named
                .iter()
                .map(|(instance, _)| {
                    format!(
                        "{} ({})",
                        strip_newlines(&instance.alias),
                        strip_newlines(&instance.url)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!(
                "maintenance Gitea client: pool host {} matches {} buildable Gitea instances ({urls}); refusing to pick one, so the maintenance Gitea arm is unavailable",
                strip_newlines(name),
                named.len()
            );
            return none(Some(format!(
                "pool host {name} matches {} buildable Gitea instances; refusing to pick one",
                named.len()
            )));
        }
        if let Some((instance, gitea)) = named.into_iter().next() {
            eprintln!(
                "maintenance Gitea client: using pool host {} ({})",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url)
            );
            return MaintenanceGiteaSelection {
                client: Some((instance.alias.clone(), gitea)),
                error: None,
            };
        }
        let error = match scan
            .instances
            .iter()
            .find(|instance| instance.alias.eq_ignore_ascii_case(name))
        {
            None => {
                // An unscannable instance is still configured: a
                // pool host naming one carries its diagnostic
                // instead of reading as an unknown host.
                if let Some(entry) = scan
                    .unscannable
                    .iter()
                    .find(|entry| entry.alias.eq_ignore_ascii_case(name))
                {
                    let (alias, reason) = (&entry.alias, &entry.reason);
                    let reason = format!(
                        "instance {} unscannable: {}",
                        strip_newlines(alias),
                        strip_newlines(reason)
                    );
                    eprintln!(
                        "maintenance Gitea client: pool host {} is unscannable: {reason}; the maintenance Gitea arm is unavailable",
                        strip_newlines(name)
                    );
                    Some(reason)
                } else {
                    eprintln!(
                        "maintenance Gitea client: pool host {} matches no configured instance; the maintenance Gitea arm is unavailable",
                        strip_newlines(name)
                    );
                    Some(format!("pool host {name} matches no configured instance"))
                }
            }
            Some(instance) if instance.gitea_credentials.is_none() => {
                eprintln!(
                    "maintenance Gitea client: pool host {} ({}) carries no Gitea credentials; the maintenance Gitea arm is unavailable",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url)
                );
                // A misconfigured token is a configuration error,
                // not a missing one: the enumeration kept the
                // reason on the instance, so the leg-level failure
                // names it instead of reading as no token.
                instance.gitea_error.as_ref().map(|e| {
                    format!(
                        "Gitea token unusable for pool host {}: {}",
                        strip_newlines(&instance.alias),
                        strip_newlines(e)
                    )
                })
            }
            Some(instance) => {
                eprintln!(
                    "maintenance Gitea client: pool host {} ({}) carries Gitea credentials but no client could be built; the maintenance Gitea arm is unavailable",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url)
                );
                Some(
                    named_build_error
                        .unwrap_or_else(|| "Gitea client could not be built".to_string()),
                )
            }
        };
        return none(error);
    }
    match buildable.len() {
        0 => {
            // An unscannable instance is still configured: its
            // diagnostic is a configuration error, not a missing
            // token — a Gitea-only instance with an unusable token
            // and no OBS credentials lands there, and this
            // fall-through would otherwise report a missing token.
            // The reasons are sanitized before they are logged or
            // carried, like the status view does for the same data.
            let mut reasons = unusable_tokens;
            reasons.extend(scan.unscannable.iter().map(|entry| {
                format!(
                    "instance {} unscannable: {}",
                    strip_newlines(&entry.alias),
                    strip_newlines(&entry.reason)
                )
            }));
            if failed > 0 || !reasons.is_empty() {
                if failed > 0 {
                    reasons.push(format!(
                        "{failed} Gitea instance(s) failed to build a client"
                    ));
                }
                let error = reasons.join("; ");
                eprintln!(
                    "maintenance Gitea client: {error}; the maintenance Gitea arm is unavailable"
                );
                none(Some(error))
            } else {
                eprintln!(
                    "maintenance Gitea client: no Gitea instance configured; the maintenance Gitea arm is unavailable"
                );
                none(None)
            }
        }
        1 => {
            let (instance, gitea) = buildable
                .into_iter()
                .next()
                .expect("one buildable instance");
            eprintln!(
                "maintenance Gitea client: using instance {} ({})",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url)
            );
            MaintenanceGiteaSelection {
                client: Some((instance.alias.clone(), gitea)),
                error: None,
            }
        }
        n => {
            eprintln!(
                "maintenance Gitea client: {n} Gitea instances are buildable ({}); refusing to pick one — set maintenance_gitea_host to name the pool host, so the maintenance Gitea arm is unavailable",
                buildable
                    .iter()
                    .map(|(instance, _)| format!(
                        "{} ({})",
                        strip_newlines(&instance.alias),
                        strip_newlines(&instance.url)
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            none(Some(format!(
                "{n} Gitea instances are buildable; refusing to pick one — set maintenance_gitea_host to name the pool host"
            )))
        }
    }
}

/// The Gitea client for the maintenance Gitea arm — and for the
/// CLI `--maintainer` scope, which selects the same way (see
/// [`select_maintenance_gitea_client`]): from the same instance
/// scan the review queue uses, for the pool host named in config
/// (`None` when it is unset). Returns the instance alias with the
/// client, for the down-skip's Gitea match, plus the reason the
/// selection failed when there is none — so a configuration error
/// reads as one, not as a missing token. None when the scan fails
/// — the gateway then stays OBS-only and the Gitea arm fails
/// closed.
pub fn maintenance_gitea_client<'a>(
    geectl_http: &'a dyn geectl::http::HttpClient,
    pool_host: Option<&str>,
) -> MaintenanceGiteaSelection<'a> {
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            let error = format!("cannot enumerate geectl instances: {e}");
            eprintln!("maintenance Gitea client: {error}");
            return MaintenanceGiteaSelection {
                client: None,
                error: Some(error),
            };
        }
    };
    select_maintenance_gitea_client(&scan, geectl_http, pool_host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::review_queue::{Instance, InstanceScan};
    use geectl::auth::Credentials;

    fn gitea_instance(alias: &str, url: &str) -> Instance {
        Instance {
            alias: alias.to_string(),
            alias_configured: false,
            url: url.to_string(),
            obs_credentials: None,
            gitea_credentials: Some(Credentials::Bearer {
                token: "test-token".into(),
            }),
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }
    }

    fn obs_only_instance(alias: &str, url: &str) -> Instance {
        Instance {
            alias: alias.to_string(),
            alias_configured: false,
            url: url.to_string(),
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
        }
    }

    #[test]
    fn maintenance_gitea_client_selects_the_one_buildable_instance() {
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                obs_only_instance("default", "https://api.opensuse.org"),
                gitea_instance("default", "https://src.opensuse.org"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection.client.expect("one buildable Gitea instance");
        assert_eq!(alias, "default");
        assert_eq!(client.base_url(), "https://src.opensuse.org");
    }

    #[test]
    fn maintenance_gitea_client_is_none_without_a_gitea_instance() {
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![obs_only_instance("default", "https://api.opensuse.org")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        // No Gitea instance at all is a missing token, not a
        // configuration error: the leg reports the no-token
        // wording.
        assert!(selection.error.is_none());
    }

    #[test]
    fn maintenance_gitea_client_fails_closed_on_two_buildable_instances() {
        // Two buildable Gitea instances: picking the first would
        // silently file to whichever sorts first, and the pool host
        // is the selection that matters — refuse rather than guess.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        // Several buildable instances with no name is a
        // configuration error: the leg names the refusal.
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("maintenance_gitea_host")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_selects_the_named_pool_host() {
        // Two buildable Gitea instances: the named pool host wins,
        // the other is ignored — no guessing, no first-sorted pick.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("other"));
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection.client.expect("named pool host is buildable");
        assert_eq!(alias, "other");
        assert_eq!(client.base_url(), "https://gitea.example.com");
    }

    #[test]
    fn maintenance_gitea_client_matches_the_pool_host_case_insensitively() {
        // A miscased maintenance_gitea_host still selects the
        // instance: the alias match is case-insensitive, since
        // config validation only rejects whitespace.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("OTHER"));
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection
            .client
            .expect("miscased pool host still matches the instance");
        assert_eq!(alias, "other");
        assert_eq!(client.base_url(), "https://gitea.example.com");
    }

    #[test]
    fn maintenance_gitea_client_refuses_a_pool_host_without_gitea_credentials() {
        // The pool host names an instance that carries no Gitea
        // credentials: it is not buildable, so the arm refuses
        // rather than falling back to the buildable instance.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                obs_only_instance("pool", "https://api.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("pool"));
        assert!(selection.client.is_none());
        // The named instance carries no token: a missing token,
        // not a configuration error.
        assert!(selection.error.is_none());
    }

    #[test]
    fn maintenance_gitea_client_refuses_an_unknown_pool_host() {
        // The pool host names no configured instance at all: the
        // arm refuses rather than falling back to the buildable one.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("other", "https://gitea.example.com")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("missing"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("matches no configured instance")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_refuses_a_pool_host_whose_client_fails_to_build() {
        // The pool host names an instance whose Gitea URL is not
        // a bare base, so no client builds for it: the arm refuses
        // rather than falling back to the buildable instance.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("bad", "not-a-url"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        // A client that would not build is a configuration
        // error, not a missing token.
        assert!(
            selection.error.is_some(),
            "a build failure must carry its reason"
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_on_the_named_pool_host() {
        // The pool host names an instance whose Gitea token is
        // misconfigured: the selection refuses, and the reason
        // names the token problem instead of reading as no token.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken, gitea_instance("other", "https://other.example.com")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("token file unreadable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_failed_builds_without_a_pool_host() {
        // No pool host named and the only Gitea instance would
        // not build: a configuration error, not a missing token.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("bad", "not-a-url")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("failed to build a client")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_without_a_pool_host() {
        // No pool host named and the sole Gitea instance's token
        // is unusable: a configuration error, not a missing
        // token. No repository lookup runs here.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection.error.as_deref().is_some_and(|e| {
                e.contains("token file unreadable") && !e.contains("failed to build")
            }),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_on_the_sole_named_pool_host() {
        // The pool host names the sole instance and its token is
        // unusable: the named path preserves the reason too. No
        // repository lookup runs here.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("token file unreadable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_preserves_unscannable_token_reason() {
        // A Gitea-only instance with an unusable token and no OBS
        // credentials lands in scan.unscannable, not
        // scan.instances — the selection must still carry its
        // diagnostic instead of reporting a missing token.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![obs_only_instance("default", "https://api.opensuse.org")],
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "gitea-only",
                "",
                None,
                "Gitea token unusable: token file unreadable",
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_preserves_unscannable_reason_from_enumeration() {
        // The actual enumeration path: a Gitea-only instance
        // whose token is unusable and which carries no OBS
        // credentials lands in scan.unscannable — the selection
        // carries that diagnostic through, not a missing token.
        let http = FakeHttpClient::new();
        let file_config = geectl::config::Config {
            instances: vec![(
                "gitea-only".to_string(),
                "https://src.opensuse.org".to_string(),
            )],
            ..geectl::config::Config::default()
        };
        let scan = crate::review_queue::enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|_| Ok(None),
            &|_| {
                Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    "token file unreadable".to_string(),
                ))
            },
        );
        assert!(
            scan.unscannable
                .iter()
                .any(|entry| entry.reason.contains("Gitea token unusable")),
            "scan: {scan:?}"
        );
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_reports_unscannable_pool_host_reason() {
        // The pool host names an unscannable instance: the
        // selection carries its diagnostic instead of reading as
        // an unknown host.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("other", "https://gitea.example.com")],
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "pool",
                "",
                None,
                "Gitea token unusable: token file unreadable",
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("pool"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_reports_unscannable_instance_without_credentials() {
        // The only configured instance is unscannable with no
        // credentials anywhere: the diagnostic names the instance
        // instead of reading as no Gitea instance configured.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![],
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "only",
                "",
                None,
                "no OBS credentials and no Gitea token configured for this instance",
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection.error.as_deref().is_some_and(|e| e
                .contains("no OBS credentials and no Gitea token configured for this instance")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_sanitizes_unscannable_reason() {
        // The carried diagnostic is sanitized before it is logged
        // or returned: a reason carrying newlines must not inject
        // extra log lines.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![],
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "gitea-only\nINJECTED",
                "",
                None,
                "Gitea token unusable: bad\nINJECTED",
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        let error = selection.error.expect("unscannable reason is carried");
        assert!(!error.contains('\n'), "error: {error:?}");
        assert!(
            error.contains("Gitea token unusable: badINJECTED"),
            "error: {error:?}"
        );
    }
}
